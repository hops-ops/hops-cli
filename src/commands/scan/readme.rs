//! The README at the root of what a scan writes: the page somebody reads
//! before they commit the files, apply them, or move one to managed mode.
//!
//! Every sentence is made from the scan's own result. One that could be
//! false for some scan (a Foundation that is not there, a plan check that
//! did not run, a file that is not observe-only) is written only when the
//! result says it.
//!
//! # What a repository gets, and what it does not
//! - The manifests, at the paths they always had, and this README.
//! - No ordering files. A Hops GitOps tree carries no apply waves and no
//!   kustomization: its directories say who owns a file, not when it is
//!   applied, and the reconciler applies everything and retries (KB
//!   `references/gitops-folder-convention`; `local/workbench/cluster_gitops.rs`
//!   collects every YAML file under the tree). So the order stated here is
//!   the contract, and it is the one `hops scan check apply` uses
//!   (`cluster::apply::order`).
//! - Not `report/`. It names the caller, holds everything that was read
//!   (the users of Identity Center among it), carries a time, is written
//!   anew by every scan and added to by `hops scan check`. It stays where
//!   its readers look for it, and [`GITIGNORE`] keeps it out of a commit.
//!
//! # Assumptions, and what breaks them
//! - Nobody is named here: not the caller, not a path of this machine.
//!   Account ids are, as they are in every file. What the files themselves
//!   hold about people is counted in "Before you share".
//! - Two generated XRs never share a kind and a name: the ledger says which
//!   XR adopted a resource by `Kind/name`. If two did, the count of
//!   adopted resources per file would be credited to the first.
//! - A nested `managementPolicies` decides for its part and wins over
//!   `spec.managementPolicies`. That is how the packages' templates read
//!   them today; the README says what to change, not that a package honours
//!   it, which is what the plan check is for.
//! - The Foundation package makes a provider config for each member
//!   account, named after the account (`core::MapCtx::provider_config_for`
//!   names them the same way when it writes the other files). Where the
//!   Foundation states no credentials for them, the package takes
//!   `PodIdentity`
//!   (`foundation/functions/render/000-state-init.yaml.gotmpl:146`).
//! - The AWS provider's assume-role chain takes a role ARN, an external id
//!   and session tags, and no session policy (provider-upjet-aws v2.11.0
//!   `apis/namespaced/v1beta1/types.go:53-74`).

use super::cluster::apply;
use super::core::{Disposition, Manifest};
use super::report::{adoption_percent, left_out_note, of_the_parts, plan_sentence};
use super::requirements;
use super::verify::plan::XrPlan;
use super::verify::Status;
use super::ScanResult;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// The `.gitignore` written next to the README.
pub const GITIGNORE: &str = "# Written by `hops scan`. The report names who scanned, holds everything\n# that was read, and is written anew by every scan and added to by\n# `hops scan check`: it stays next to the repository, not in it.\n/report/\n";

fn count(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

fn list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [most @ .., last] => format!("{} and {last}", most.join(", ")),
    }
}

/// `Kind/name`, as the ledger and the plan name a generated XR.
fn xr_of(document: &Value) -> String {
    format!(
        "{}/{}",
        document["kind"].as_str().unwrap_or("?"),
        document["metadata"]["name"].as_str().unwrap_or("?")
    )
}

/// Every string in `value`, with the path it is at (`spec.accounts[].email`).
fn strings<'v>(value: &'v Value, path: &str, into: &mut Vec<(String, &'v str)>) {
    match value {
        Value::Object(fields) => {
            for (key, field) in fields {
                strings(field, &format!("{path}.{key}"), into);
            }
        }
        Value::Array(items) => {
            for item in items {
                strings(item, &format!("{path}[]"), into);
            }
        }
        Value::String(text) => into.push((path.trim_start_matches('.').to_string(), text)),
        _ => {}
    }
}

/// `text` looks like an e-mail address: one `@` with something before it
/// and a dotted name after it, and nothing an address cannot hold.
fn looks_like_email(text: &str) -> bool {
    let Some((local, domain)) = text.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.contains('@')
        && domain.split('.').count() > 1
        && domain.split('.').all(|label| !label.is_empty())
        && !text.contains(|c: char| c.is_whitespace() || matches!(c, '/' | ':' | '{' | '"'))
}

/// An ARN of an IAM user or of a role session: both carry a name somebody chose.
fn names_a_principal(text: &str) -> bool {
    text.starts_with("arn:") && (text.contains(":user/") || text.contains(":assumed-role/"))
}

/// Where a document sets `managementPolicies`.
#[derive(Default)]
struct Policies {
    /// `spec.managementPolicies` is there.
    top: bool,
    /// Every other place it is set at.
    nested: usize,
    /// Places where it is anything but exactly `["Observe"]`.
    writable: Vec<String>,
}

fn policies(value: &Value, path: &str, into: &mut Policies) {
    match value {
        Value::Object(fields) => {
            for (key, field) in fields {
                let at = format!("{path}.{key}");
                if key == "managementPolicies" {
                    match at == ".spec.managementPolicies" {
                        true => into.top = true,
                        false => into.nested += 1,
                    }
                    if *field != serde_json::json!(["Observe"]) {
                        into.writable.push(at.trim_start_matches('.').to_string());
                    }
                } else {
                    policies(field, &at, into);
                }
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                policies(item, &format!("{path}[{index}]"), into);
            }
        }
        _ => {}
    }
}

/// What the plan check found for one generated file, in a table cell.
fn plan_cell(plan: Option<&XrPlan>) -> String {
    let Some(plan) = plan else {
        return "not rendered by the plan check".to_string();
    };
    let of = |status: Status| {
        plan.resources
            .iter()
            .filter(|resource| resource.status == status)
            .count()
    };
    let outside = of(Status::OutsideAws);
    let in_aws = plan.resources.len() - outside;
    let exact = of(Status::AdoptedExact);
    let mut cell = match (plan.problems.is_empty(), exact == in_aws, in_aws) {
        (true, true, 0) => "renders nothing in AWS".to_string(),
        (true, true, 1) => {
            "nothing would change: the 1 rendered AWS resource imports a live one exactly"
                .to_string()
        }
        (true, true, _) => format!(
            "nothing would change: all {in_aws} rendered AWS resources import a live one exactly"
        ),
        _ => {
            let mut parts = vec![format!(
                "**do not move yet**: {exact} of {in_aws} rendered AWS resources exact"
            )];
            for (status, what) in [
                (Status::AdoptedWithDifferences, "with differences"),
                (Status::WouldCreate, "importing nothing the scan saw"),
                (
                    Status::WouldNotFind,
                    "that would not find the live resource",
                ),
                (Status::NotObserveOnly, "not observe-only"),
                (Status::CouldNotCheck, "that could not be checked"),
            ] {
                if of(status) > 0 {
                    parts.push(format!("{} {what}", of(status)));
                }
            }
            if !plan.problems.is_empty() {
                parts.push(count(
                    plan.problems.len(),
                    "problem rendering it",
                    "problems rendering it",
                ));
            }
            parts.join("; ")
        }
    };
    if outside > 0 {
        let _ = write!(
            cell,
            " ({} outside AWS, which the plan check cannot see)",
            count(outside, "object", "objects")
        );
    }
    cell
}

/// One generated file, as the README describes it.
struct File<'m> {
    manifest: &'m Manifest,
    xr: String,
    adopted: usize,
    provider_config: Option<&'m str>,
    policies: Policies,
}

pub fn markdown(result: &ScanResult) -> String {
    let (adopted, misfit, out_of_scope) = result.ledger.counts();
    let organization = &result.inventory.organization;

    let mut adopted_by: BTreeMap<&str, usize> = BTreeMap::new();
    for entry in &result.ledger.entries {
        if let Disposition::Adopted { xr, .. } = &entry.disposition {
            *adopted_by.entry(xr.as_str()).or_default() += 1;
        }
    }
    // In the order they are applied in, which is the order of every table here.
    let documents: Vec<(String, Value)> = result
        .manifests
        .iter()
        .map(|manifest| (manifest.path.clone(), manifest.document.clone()))
        .collect();
    let files: Vec<File> = apply::order(&documents)
        .into_iter()
        .filter_map(|(path, _)| {
            result
                .manifests
                .iter()
                .find(|manifest| &manifest.path == path)
        })
        .map(|manifest| {
            let xr = xr_of(&manifest.document);
            let mut found = Policies::default();
            policies(&manifest.document, "", &mut found);
            File {
                manifest,
                // Credited once, should two files ever be the same XR.
                adopted: adopted_by.remove(xr.as_str()).unwrap_or(0),
                xr,
                provider_config: manifest.document["spec"]["providerConfigRef"]["name"].as_str(),
                policies: found,
            }
        })
        .collect();
    let in_no_file: usize = adopted_by.values().sum();
    let foundation = files
        .iter()
        .find(|file| file.manifest.document["kind"] == "Foundation");
    // The provider configs the Foundation makes: account name, account id.
    let member_configs: BTreeMap<&str, &str> = foundation
        .into_iter()
        .flat_map(|foundation| {
            foundation.manifest.document["spec"]["accounts"]
                .as_array()
                .into_iter()
                .flatten()
        })
        .filter_map(|account| {
            Some((
                account["name"].as_str()?,
                account["externalName"].as_str().unwrap_or("?"),
            ))
        })
        .collect();

    let mut md = String::new();
    match organization.present {
        true => {
            let _ = writeln!(
                md,
                "# AWS organization `{}` as Hops manifests\n",
                organization.id
            );
        }
        false => {
            let _ = writeln!(
                md,
                "# AWS account `{}` as Hops manifests\n",
                result.inventory.caller.account
            );
        }
    }
    let _ = writeln!(
        md,
        "Written by `hops scan`. A new scan writes this file again: edits to it do not last.\n"
    );

    let _ = writeln!(md, "## What this is\n");
    let source = match organization.present {
        true => format!(
            "AWS organization `{}` (management account `{}`)",
            organization.id, organization.management_account_id
        ),
        false => format!(
            "AWS account `{}`, which is in no organization the scan could read",
            result.inventory.caller.account
        ),
    };
    let _ = writeln!(
        md,
        "What `hops scan` read from {source}, written as Hops manifests: Crossplane composite resources (XRs), one in each file. Each is an import. It names resources that already exist in AWS and asks the control plane to observe them, so that Hops can show them and, later, manage them."
    );
    if let Some(note) = left_out_note(result) {
        let _ = writeln!(md, "\n{note}");
    }
    let writable: Vec<String> = files
        .iter()
        .flat_map(|file| {
            file.policies
                .writable
                .iter()
                .map(move |at| format!("`{at}` in `{}`", file.manifest.path))
        })
        .collect();
    let stated: usize = files
        .iter()
        .map(|file| file.policies.nested + usize::from(file.policies.top))
        .sum();
    let unstated: Vec<String> = files
        .iter()
        .filter(|file| !file.policies.top)
        .map(|file| format!("`{}`", file.manifest.path))
        .collect();
    if files.is_empty() {
        let _ = writeln!(md, "\nThis scan wrote no manifest: it adopted nothing.");
    } else if writable.is_empty() && unstated.is_empty() {
        let _ = writeln!(
            md,
            "\nThe scan only reads AWS, and the files as written only read it too: `managementPolicies` is `[Observe]` in every one of the {} they set it at. Nothing in AWS is created, changed or deleted by applying them. That changes only when somebody edits that field (see \"From observe-only to managed\").",
            count(stated, "place", "places")
        );
    } else {
        // Not something a scan writes. Said all the same, should a file ever be so.
        let _ = writeln!(md, "\n**Not every file is observe-only.** Applying these files as they are can write to AWS:\n");
        for at in &writable {
            let _ = writeln!(md, "- {at} is not `[Observe]`");
        }
        for file in &unstated {
            let _ = writeln!(md, "- {file} sets no `spec.managementPolicies`, and a package manages what it is not told to observe");
        }
    }

    let _ = writeln!(md, "\n## What was adopted and what was not\n");
    let _ = writeln!(md, "| | |\n|---|---:|");
    let _ = writeln!(
        md,
        "| Resources found, of kinds Hops models | {} |",
        adopted + misfit
    );
    let percent = adoption_percent(adopted, misfit).map_or(String::new(), |percent| {
        format!(" ({percent:.1}%{})", of_the_parts(result))
    });
    let _ = writeln!(
        md,
        "| Adopted: an observe-only import of it is in these files | {adopted}{percent} |"
    );
    let _ = writeln!(
        md,
        "| Did not fit: seen, and in none of these files | {misfit} |"
    );
    let _ = writeln!(md, "| Out of scope: seen and left alone | {out_of_scope} |");
    if !result.unread.is_empty() {
        let _ = writeln!(
            md,
            "\n{} got no answer. What they would have shown is in none of these numbers.",
            count(result.unread.len(), "AWS read", "AWS reads")
        );
    }
    let _ = writeln!(
        md,
        "\nThe {} are in {}, listed under \"The order to apply in\". Every resource, with the reason for each one that was not adopted, is in `report/report.md` (see \"The report\").",
        count(adopted, "adopted resource", "adopted resources"),
        count(files.len(), "file", "files")
    );
    match &result.plan {
        Some(plan) => {
            let _ = writeln!(md, "\nAdopted means an import was written. The plan check of this scan says how many of them are exact: {}", plan_sentence(result, plan));
        }
        None => {
            let _ = writeln!(
                md,
                "\nAdopted means an import was written. Whether each import is exact, so that managing it would change nothing, was not checked by this scan: it ran without `--plan`."
            );
        }
    }

    let _ = writeln!(md, "\n## What the control plane needs\n");
    let namespaces: Vec<String> = files
        .iter()
        .filter_map(|file| file.manifest.document["metadata"]["namespace"].as_str())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .map(|namespace| format!("`{namespace}`"))
        .collect();
    if !files.is_empty()
        && files
            .iter()
            .all(|file| file.manifest.document["metadata"]["namespace"].is_string())
    {
        let _ = writeln!(
            md,
            "- Crossplane 2 or later: every file is a namespaced composite resource."
        );
    }
    if !namespaces.is_empty() {
        let _ = writeln!(
            md,
            "- The {} {}, which the files put their XRs in. Nothing here creates a namespace.",
            if namespaces.len() == 1 {
                "namespace"
            } else {
                "namespaces"
            },
            list(&namespaces)
        );
    }
    // Provider configs nothing in these files makes.
    let mut given: BTreeMap<&str, Vec<&File>> = BTreeMap::new();
    for file in &files {
        if let Some(name) = file.provider_config {
            let own = foundation.is_some_and(|foundation| foundation.provider_config == Some(name));
            if own || !member_configs.contains_key(name) {
                given.entry(name).or_default().push(file);
            }
        }
    }
    for (name, users) in &given {
        let reaches = match foundation
            .is_some_and(|foundation| foundation.provider_config == Some(*name))
            && organization.present
        {
            true => format!(
                " with credentials for the management account `{}`",
                organization.management_account_id
            ),
            false => String::new(),
        };
        let _ = writeln!(
            md,
            "- An AWS provider config named `{name}`{reaches}: {} it. Nothing here creates it.",
            match users.as_slice() {
                [one] => format!("`{}` uses", one.manifest.path),
                many => format!("{} files use", many.len()),
            }
        );
    }
    if !given.is_empty() && !namespaces.is_empty() {
        let _ = writeln!(
            md,
            "- Each file names a `ProviderConfig`, which is namespaced, and looks for it in its own namespace: what is asked for above has to be in {}.",
            list(&namespaces)
        );
    }
    if let (Some(foundation), false) = (foundation, member_configs.is_empty()) {
        let spec = &foundation.manifest.document["spec"];
        let members = &spec["memberAccountsProviderConfigs"];
        // What the Foundation package takes where the file states nothing.
        let made_in = members["namespace"].as_str().unwrap_or("default");
        let through = spec["kubernetesProviderConfigRef"]["name"]
            .as_str()
            .unwrap_or("default");
        let role = members["roleName"]
            .as_str()
            .unwrap_or(super::domains::organization::ACCESS_ROLE);
        let _ = writeln!(
            md,
            "- A way into each member account. The Foundation makes one provider config per member account, and each of those assumes the role `{role}` in its account (`spec.memberAccountsProviderConfigs.roleName` of `{}`, or `roleName` of one account there). It makes them in the namespace `{made_in}` (`spec.memberAccountsProviderConfigs.namespace`), where the files that name one look for it.",
            foundation.manifest.path
        );
        // Accounts where that role is not known to be, by what is.
        let mut other = Vec::new();
        let (mut none_there, mut not_known) = (Vec::new(), Vec::new());
        for account in &organization.accounts {
            if !member_configs.values().any(|id| *id == account.id) {
                continue;
            }
            let named = format!("`{}` ({})", account.id, account.name);
            match (&account.own_role, account.access_role) {
                (Some(own), _) => other.push(format!("{named}: `{own}`")),
                (None, Some(true)) => {}
                (None, Some(false)) => none_there.push(named),
                (None, None) => not_known.push(named),
            }
        }
        if !other.is_empty() {
            let _ = writeln!(
                md,
                "- In {} of those accounts the scan found no role `{role}`, and read the account through another role, which `accounts[].roleName` names: {}. Check that it is one the control plane should use.",
                other.len(),
                other.join(", ")
            );
        }
        for (accounts, found) in [
            (none_there, "the scan found no such role there"),
            (
                not_known,
                "the scan could not see whether the role exists there",
            ),
        ] {
            if !accounts.is_empty() {
                let _ = writeln!(
                    md,
                    "- No role is known for {}: {found}, and it knows of no other. The provider config of each tries `{role}` all the same, and works only if that role exists and lets the control plane in. Make it there, or name one that does in `accounts[].roleName`.",
                    accounts.join(", ")
                );
            }
        }
        let _ = writeln!(
            md,
            "- Credentials those provider configs start from, before they assume the role. They come from `PodIdentity` unless `spec.memberAccountsProviderConfigs.credentials` is set, and `PodIdentity` works only on EKS: set it first if the control plane runs anywhere else. The scan does not set it, because nothing in AWS says where the control plane will run. The role in each account has to trust the identity these credentials belong to."
        );
        let _ = writeln!(
            md,
            "- The role `{role}` is assumed with everything it allows: the AWS provider has no way to cap the session with a policy. What keeps these files from changing anything is their `managementPolicies`, not the role."
        );
        let _ = writeln!(
            md,
            "- A Kubernetes provider config named `{through}` in the namespace `{}`, allowed to create AWS provider configs in `{made_in}`: the Foundation makes the member accounts' provider configs through it. Nothing here creates it.",
            foundation.manifest.document["metadata"]["namespace"].as_str().unwrap_or("default")
        );
    }
    if !result.notes.is_empty() {
        let _ = writeln!(
            md,
            "- Read the Notes of `report/report.md` before you apply: this scan has {}.",
            count(result.notes.len(), "note", "notes")
        );
    }
    let _ = writeln!(md, "\n### Hops packages, providers and functions\n");
    let _ = writeln!(
        md,
        "{}",
        requirements::markdown(result.requirements.as_ref(), &result.manifests).trim_end()
    );

    if !files.is_empty() {
        let _ = writeln!(md, "\n## The order to apply in\n");
        let waiting: Vec<&File> = files
            .iter()
            .filter(|file| {
                file.provider_config.is_some_and(|name| {
                    member_configs.contains_key(name) && !given.contains_key(name)
                })
            })
            .collect();
        match foundation {
            Some(foundation) if member_configs.is_empty() => {
                let _ = writeln!(
                    md,
                    "1. `{}` first. It lists no member account in this scan, so it makes no provider config for another file; it goes first because that is where `hops scan check apply` puts it.",
                    foundation.manifest.path
                );
                let _ = writeln!(md, "2. Then the others, in the order of the table: the order the scan wrote them in, which puts a cluster before its node groups and pod identities.");
            }
            Some(foundation) => {
                let _ = writeln!(
                    md,
                    "1. `{}` first. It is what makes the provider configs the other files reach their accounts through: one per member account, named after the account ({} in this scan). {} below {} one of them.",
                    foundation.manifest.path,
                    member_configs.len(),
                    count(waiting.len(), "file", "files"),
                    if waiting.len() == 1 { "names" } else { "name" }
                );
                let _ = writeln!(
                    md,
                    "2. Then the others, in the order of the table. It is the order the scan wrote them in, which puts a cluster before its node groups and pod identities."
                );
            }
            None => {
                let _ = writeln!(
                    md,
                    "There is no Foundation among these files, so none of them makes a provider config for another. Apply them in the order of the table: it is the order the scan wrote them in, which puts a cluster before its node groups and pod identities."
                );
            }
        }
        let _ = writeln!(
            md,
            "\n`hops scan check apply` applies them in this order. The order decides how soon things settle, not whether they do: an XR applied before its provider config exists is not refused, it is just not ready until the config is there. Nothing else in this tree states the order. There is no kustomization and no sync-wave annotation, because a Hops GitOps tree carries none: its directories say who owns a file, not when it is applied."
        );
        let _ = writeln!(
            md,
            "\n| | File | XR | Provider config | Resources adopted |\n|---:|---|---|---|---:|"
        );
        for (index, file) in files.iter().enumerate() {
            let config = match file.provider_config {
                None => "none named".to_string(),
                Some(name) if given.contains_key(name) => format!("`{name}`: yours, see above"),
                Some(name) => format!(
                    "`{name}`: made by the Foundation for account `{}`",
                    member_configs.get(name).copied().unwrap_or("?")
                ),
            };
            let _ = writeln!(
                md,
                "| {} | `{}` | `{}` | {config} | {} |",
                index + 1,
                file.manifest.path,
                file.xr,
                file.adopted
            );
        }
        if in_no_file > 0 {
            let _ = writeln!(
                md,
                "| | (the ledger names an XR that is in no file) | | | {in_no_file} |"
            );
        }
    }

    let _ = writeln!(md, "\n## How to check\n");
    let _ = writeln!(
        md,
        "- The plan check: the same scan again with `--plan --packages-dir <DIR>` added, into a new directory. After scanning it renders every file with the Hops packages under `<DIR>` and compares each rendered import with what the scan read. It reads no cluster and writes nothing to AWS; it needs the `crossplane` CLI and Docker. The result is `report/plan.md`, and it fills in the tables of this README."
    );
    let _ = writeln!(
        md,
        "- `hops scan check` applies the files, observe-only, to a disposable kind cluster and checks that they adopt what was scanned and change nothing. Its steps, in order: `install` (functions, providers with their controllers stopped, and the packages), `apply`, `start` (from here the cluster reads AWS), `cluster` (every managed resource the XRs composed), `stop`, and `mutations` (asks CloudTrail whether anything was written). It refuses any cluster but its own: the context has to be named `kind-hops-scan-check...`, in a kubeconfig that is not the default one. `hops scan check --help` has the flags of each step."
    );
    match &result.plan {
        Some(plan) => {
            let _ = writeln!(
                md,
                "\nThis scan ran the plan check: {} The table below has it file by file.",
                plan_sentence(result, plan)
            );
        }
        None => {
            let _ = writeln!(
                md,
                "\nThis scan ran neither. Nothing in these files has been rendered or applied yet."
            );
        }
    }

    if !files.is_empty() {
        let _ = writeln!(md, "\n## From observe-only to managed\n");
        let _ = writeln!(
            md,
            "A file is observe-only because of `managementPolicies`. `spec.managementPolicies` speaks for the whole XR. The same field further down (on one account, one subnet, one permission set) speaks for that part alone, and wins. To move one XR to managed:\n"
        );
        match &result.plan {
            Some(_) => {
                let _ = writeln!(
                    md,
                    "1. Find its file in the table below. Move it only if the plan check says nothing would change. For anything else, `report/plan.md` lists each resource and what differs: settle those first."
                );
            }
            None => {
                let _ = writeln!(
                    md,
                    "1. Run the plan check first (see \"How to check\"). This scan ran without it, so the table below cannot say of any file that managing it would change nothing. Do not move a file the plan check has not cleared."
                );
            }
        }
        let _ = writeln!(
            md,
            "2. In that file, change `managementPolicies` from `[Observe]` to `[\"*\"]`: at `spec.managementPolicies`, and at each nested place the table counts. A nested one left at `[Observe]` keeps its part read-only, which is also the way to move a file one part at a time."
        );
        let _ = writeln!(
            md,
            "3. Apply that one file and let the XR settle before you move the next."
        );
        let _ = writeln!(
            md,
            "\nA managed XR writes to AWS. Besides what its file says, the provider then puts its own tags on every resource that takes tags (`{}`). No file sets them, and the plan check does not count them as a change.",
            super::verify::compare::PROVIDER_TAGS.join("`, `")
        );
        let _ = writeln!(
            md,
            "\n| File | `managementPolicies` to change | Plan check of this scan |\n|---|---|---|"
        );
        for file in &files {
            let places = match (file.policies.top, file.policies.nested) {
                (true, 0) => "`spec.managementPolicies`".to_string(),
                (true, nested) => format!("`spec.managementPolicies` and {nested} nested"),
                (false, nested) => format!("{nested} nested; none at `spec.managementPolicies`"),
            };
            let plan = match &result.plan {
                None => "not checked".to_string(),
                Some(plan) => {
                    plan_cell(plan.xrs.iter().find(|xr| xr.manifest == file.manifest.path))
                }
            };
            let _ = writeln!(md, "| `{}` | {places} | {plan} |", file.manifest.path);
        }
    }

    let _ = writeln!(md, "\n## Before you share this repository\n");
    let _ = writeln!(
        md,
        "This README names nobody: who ran the scan is in the report, not here. The files are another matter. They hold what AWS holds, and some of that is about people:\n"
    );
    for file in &files {
        let mut found = Vec::new();
        strings(&file.manifest.document, "", &mut found);
        let mut emails: BTreeMap<&str, usize> = BTreeMap::new();
        for (path, text) in &found {
            if looks_like_email(text) {
                *emails.entry(path.as_str()).or_default() += 1;
            }
        }
        if !emails.is_empty() {
            let total: usize = emails.values().sum();
            let at: Vec<String> = emails
                .iter()
                .map(|(path, count)| format!("`{path}` ({count})"))
                .collect();
            let _ = writeln!(
                md,
                "- `{}` holds {} that {} like an e-mail address, at {}.",
                file.manifest.path,
                count(total, "value", "values"),
                if total == 1 { "looks" } else { "look" },
                list(&at)
            );
        }
        let principals = found
            .iter()
            .filter(|(_, text)| names_a_principal(text))
            .count();
        if principals > 0 {
            let _ = writeln!(
                md,
                "- `{}` holds {} of an IAM user or a role session, which carries a name somebody chose.",
                file.manifest.path,
                count(principals, "ARN", "ARNs")
            );
        }
    }
    if let Some(foundation) = foundation {
        let spec = &foundation.manifest.document["spec"];
        let accounts = spec["accounts"].as_array().map_or(0, Vec::len);
        let users = spec["identityCenter"]["users"]
            .as_array()
            .map_or(0, Vec::len);
        if accounts > 0 {
            let _ = writeln!(
                md,
                "- The e-mail address of each of the {} is in `{}` by necessity: it is part of what identifies an account, and a Foundation cannot adopt one without it.",
                count(accounts, "member account", "member accounts"),
                foundation.manifest.path
            );
        }
        if users > 0 {
            let _ = writeln!(
                md,
                "- So are the {} of IAM Identity Center, with their names: they are resources the Foundation adopts.",
                count(users, "user", "users")
            );
        }
        // What `domains::identity_center` states of a user beyond names and an address.
        let has_details = |user: &&Value| {
            let mut fields = user["forProvider"].as_object().into_iter().flatten();
            fields.any(|(field, _)| field != "userName" && field != "emails")
        };
        let profiled = spec["identityCenter"]["users"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(has_details)
            .count();
        if profiled > 0 {
            let _ = writeln!(
                md,
                "- For {profiled} of those users `forProvider` also holds personal details: a job title, a phone number, a postal address, whatever was entered in AWS. Left out, they would be removed there once the user is managed."
            );
        }
    }
    let _ = writeln!(md, "- Account ids, resource ids and ARNs are in every file. They are how an import finds its resource.");
    let _ = writeln!(
        md,
        "- Tags, names and descriptions are copied as they are in AWS. Whatever somebody once wrote into one is here: search the files before you publish them."
    );
    let _ = writeln!(
        md,
        "- `report/` is not part of the repository (next section)."
    );

    let _ = writeln!(md, "\n## The report\n");
    let mut also = Vec::new();
    if result.plan.is_some() {
        also.push("`plan.md` (the plan check, resource by resource)".to_string());
    }
    if result.terraform.is_some() {
        also.push(
            "`leave-terraform.md` (what these files take over from Terraform, and how)".to_string(),
        );
    }
    let _ = writeln!(
        md,
        "`report/`, next to these files, is the scan's account of itself: `report.md` (start there), `report.json` (the same for programs) and `inventory.json` (everything that was read){}.",
        match also.is_empty() {
            true => String::new(),
            false => format!(", and from this scan also {}", list(&also)),
        }
    );
    let _ = writeln!(
        md,
        "\nIt is not meant to be committed, and the `.gitignore` written with this README leaves it out. It names the identity that scanned, it holds everything read from AWS whether adopted or not, it carries the time of the scan, every scan writes it anew, and `hops scan check` adds its own results to it. Leave it where it is all the same: `hops scan check` reads `report/report.json` from this directory."
    );

    let _ = writeln!(md, "\n## Scanning again\n");
    let _ = writeln!(
        md,
        "The files carry no date and nothing else that differs from one run to the next. The same organization, scanned again with the same flags and the same version of `hops`, gives the same files byte for byte unless something in AWS changed. So a new scan is a diff: scan into an empty directory (the scan refuses one that is not empty), replace the files of this tree with the result, so that a file the new scan no longer writes goes too, and `git diff` shows what changed in AWS."
    );
    // Where a VPC is written: `domains/network/mod.rs`.
    let listed = foundation.is_some_and(|file| {
        file.manifest.document["spec"]["networks"]
            .as_array()
            .is_some_and(|networks| !networks.is_empty())
    });
    if listed
        || files
            .iter()
            .any(|file| file.manifest.document["kind"] == "Network")
    {
        let _ = writeln!(
            md,
            "\nA VPC can change places between two scans. It is written either as one of the Foundation's `spec.networks` or as a `Network` in a file of its own under `networks/`, never as both. Which one depends on its shape and on the IPAM pools it takes its ranges from, so when one of those changes, a new scan may write it in the other place. Its XR and the resources under it then usually have other names, and the old place has to go: take the new Foundation and the new `networks/` together, and remove the file the new scan no longer writes. Left next to the new one, it makes two XRs import the same VPC. Before the old place goes, make sure that everything in it is still, or again, `[Observe]`: removing an XR that is allowed to delete can delete the VPC."
        );
    }
    md
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scan::verify::plan::{PlanReport, ResourcePlan};
    use crate::commands::scan::{report, scan, synth, write_output, ScanOptions};
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    /// The made-up organization, scanned as `hops scan --demo` scans it.
    fn demo() -> ScanResult {
        let options = ScanOptions {
            only: Vec::new(),
            name: "acme",
            namespace: "default",
            provider_config: "default",
            regions: synth::DEMO_REGIONS
                .iter()
                .map(|region| region.to_string())
                .collect(),
        };
        scan(&synth::acme(), &options).unwrap()
    }

    /// The cells of the table row whose first cell names `file`, under `heading`.
    fn row<'t>(readme: &'t str, heading: &str, file: &str) -> Vec<&'t str> {
        let section = readme
            .split(&format!("\n## {heading}\n"))
            .nth(1)
            .unwrap_or_else(|| panic!("no section {heading}"));
        let section = section.split("\n## ").next().unwrap();
        let rows: Vec<&str> = section
            .lines()
            .filter(|line| line.starts_with('|') && line.contains(&format!("| `{file}` |")))
            .collect();
        assert_eq!(rows.len(), 1, "{file} under {heading}: {rows:?}");
        rows[0]
            .trim_matches('|')
            .split(" | ")
            .map(str::trim)
            .collect()
    }

    #[test]
    fn the_readme_of_the_demo_states_the_numbers_of_its_report() {
        let result = demo();
        let (report, readme) = (report::json(&result), markdown(&result));
        let summary = &report["summary"];
        let (adopted, misfit, out_of_scope) = (
            summary["adopted"].as_u64().unwrap(),
            summary["misfit"].as_u64().unwrap(),
            summary["outOfScope"].as_u64().unwrap(),
        );
        // The demo adopts, misfits and leaves out: none of the numbers is a zero that proves nothing.
        assert!(adopted > 0 && misfit > 0 && out_of_scope > 0);
        for line in [
            format!(
                "| Resources found, of kinds Hops models | {} |",
                adopted + misfit
            ),
            format!(
                "| Adopted: an observe-only import of it is in these files | {adopted} ({:.1}%) |",
                summary["adoptionPercent"].as_f64().unwrap()
            ),
            format!("| Did not fit: seen, and in none of these files | {misfit} |"),
            format!("| Out of scope: seen and left alone | {out_of_scope} |"),
            format!(
                "{} AWS reads got no answer.",
                report["unread"].as_array().unwrap().len()
            ),
            format!(
                "The {adopted} adopted resources are in {} files,",
                report["files"].as_array().unwrap().len()
            ),
            format!(
                "# AWS organization `{}` as Hops manifests",
                report["organization"].as_str().unwrap()
            ),
            format!(
                "this scan has {} note.",
                report["notes"].as_array().unwrap().len()
            ),
        ] {
            assert!(
                readme.contains(&line),
                "the README lacks `{line}`:\n{readme}"
            );
        }

        // File by file: every file of the report, once, in the order it is
        // applied in, with the resources the ledger says it adopted.
        let mut by_xr: BTreeMap<&str, u64> = BTreeMap::new();
        for resource in report["resources"].as_array().unwrap() {
            if let Some(xr) = resource["disposition"]["xr"]
                .as_str()
                .or(resource["xr"].as_str())
            {
                *by_xr.entry(xr).or_default() += 1;
            }
        }
        let mut sum = 0;
        let mut numbers = Vec::new();
        for file in report["files"].as_array().unwrap() {
            let cells = row(&readme, "The order to apply in", file.as_str().unwrap());
            let xr = cells[2].trim_matches('`');
            let count: u64 = cells[4].parse().unwrap();
            assert_eq!(Some(&count), by_xr.get(xr), "{xr}");
            sum += count;
            numbers.push(cells[0].parse::<usize>().unwrap());
            // No plan check ran, and the README does not pretend one did.
            assert_eq!(
                row(
                    &readme,
                    "From observe-only to managed",
                    file.as_str().unwrap()
                )[2],
                "not checked"
            );
        }
        assert_eq!(
            sum, adopted,
            "the files' counts add up to the adopted total"
        );
        assert_eq!(
            numbers,
            (1..=numbers.len()).collect::<Vec<_>>(),
            "the report lists the files in the order they are applied in"
        );
        assert!(row(&readme, "The order to apply in", "foundation/acme.yaml")[0] == "1");
        assert!(
            readme.contains("1. `foundation/acme.yaml` first."),
            "{readme}"
        );

        // What was not worked out is said, not filled in.
        assert!(readme.contains("### Hops packages, providers and functions\n\nNot verified. This scan ran without `--plan`"), "{readme}");
        assert!(
            readme.contains("was not checked by this scan: it ran without `--plan`."),
            "{readme}"
        );
        assert!(readme.contains("This scan ran neither."), "{readme}");
        assert!(
            !readme.contains("v2.11.0"),
            "no provider version is named without a package to read it from"
        );
        // Every place a file sets the field is `[Observe]`, and the count is of the files as written.
        let places: usize = result
            .manifests
            .iter()
            .map(|manifest| {
                serde_yaml::to_string(&manifest.document)
                    .unwrap()
                    .matches("managementPolicies:\n")
                    .count()
            })
            .sum();
        assert!(readme.contains(&format!("`managementPolicies` is `[Observe]` in every one of the {places} places they set it at")), "{readme}");
    }

    #[test]
    fn the_readme_names_nobody_and_says_what_in_the_files_is_about_people() {
        let result = demo();
        let readme = markdown(&result);
        let caller = &result.inventory.caller.arn;
        assert!(
            caller.contains("assumed-role/"),
            "the demo's caller is a session with a name: {caller}"
        );
        assert!(
            !readme.contains(caller.as_str())
                && !readme.contains("assumed-role")
                && !readme.contains(":user/")
        );
        let session = caller.rsplit('/').next().unwrap();
        assert!(!readme
            .split(|c: char| !c.is_alphanumeric())
            .any(|word| word == session && session != "scan"));
        // No address, though the files hold some: they are counted, not copied.
        let words =
            || readme.split(|c: char| c.is_whitespace() || matches!(c, '`' | '(' | ')' | ','));
        assert_eq!(
            words()
                .filter(|word| looks_like_email(word))
                .collect::<Vec<_>>(),
            Vec::<&str>::new()
        );
        assert!(!words().any(|word| word.starts_with("/Users")
            || word.starts_with("/home")
            || word.starts_with("/private")
            || word.starts_with("/var")
            || word.starts_with("/tmp")));

        let foundation = serde_yaml::to_string(&result.manifests[0].document).unwrap();
        let emails = foundation
            .lines()
            .filter(|line| {
                line.trim_start().starts_with("email: ")
                    || line.trim_start().starts_with("- email: ")
            })
            .count();
        assert!(emails >= 9, "{emails}");
        assert!(readme.contains("`foundation/acme.yaml` holds 18 values that look like an e-mail address, at `spec.accounts[].email` (10),"), "{readme}");
        assert!(readme.contains("The e-mail address of each of the 10 member accounts is in `foundation/acme.yaml` by necessity"), "{readme}");
        assert!(
            readme.contains("So are the 6 users of IAM Identity Center, with their names"),
            "{readme}"
        );
        assert!(
            readme.contains("- For 2 of those users `forProvider` also holds personal details"),
            "{readme}"
        );
        for detail in ["Staff Engineer", "7946", "Example Street", "Bobby"] {
            assert!(
                foundation.contains(detail) && !readme.contains(detail),
                "{detail}"
            );
        }

        // An address is told from what only holds an @.
        for (text, is) in [
            ("alice@acme.example", true),
            ("aws+logs@acme.example", true),
            ("arn:aws:iam::1:role/a@b.c", false),
            ("a@b", false),
            ("@acme.example", false),
            ("two words@acme.example", false),
            ("a@b@c.d", false),
            ("a@b..c", false),
        ] {
            assert_eq!(looks_like_email(text), is, "{text}");
        }
        assert!(
            names_a_principal("arn:aws:iam::111111111111:user/alice")
                && names_a_principal("arn:aws:sts::1:assumed-role/Admin/alice")
        );
        assert!(
            !names_a_principal("arn:aws:iam::111111111111:role/Admin")
                && !names_a_principal("user/alice")
        );
        let mut result = result;
        result.manifests[1].document["spec"]["admins"] =
            json!(["arn:aws:iam::111111111111:user/alice"]);
        let readme = markdown(&result);
        assert!(
            readme.contains(&format!(
                "- `{}` holds 1 ARN of an IAM user or a role session",
                result.manifests[1].path
            )),
            "{readme}"
        );
        assert!(!readme.contains("user/alice"));
    }

    /// Every file under `dir`, by its path from there.
    fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
        fn read(root: &Path, dir: &Path, into: &mut BTreeMap<String, Vec<u8>>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                match path.is_dir() {
                    true => read(root, &path, into),
                    false => {
                        into.insert(
                            path.strip_prefix(root)
                                .unwrap()
                                .to_string_lossy()
                                .into_owned(),
                            std::fs::read(&path).unwrap(),
                        );
                    }
                }
            }
        }
        let mut found = BTreeMap::new();
        read(dir, dir, &mut found);
        found
    }

    fn temp_dir() -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("hops-scan-readme-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn two_scans_of_one_organization_write_the_same_bytes_outside_the_report() {
        let dir = temp_dir();
        let (first, mut second) = (demo(), demo());
        // A scan a while later: the time of day is the one thing that moved.
        second.inventory.security.scanned_at = first.inventory.security.scanned_at + 3600;
        write_output(&dir.join("first"), &first).unwrap();
        write_output(&dir.join("second"), &second).unwrap();
        let (first, second) = (files(&dir.join("first")), files(&dir.join("second")));
        assert_eq!(
            first.keys().collect::<Vec<_>>(),
            second.keys().collect::<Vec<_>>()
        );

        let outside = |files: &BTreeMap<String, Vec<u8>>| {
            files
                .iter()
                .filter(|(path, _)| !path.starts_with("report/"))
                .map(|(path, bytes)| (path.clone(), bytes.clone()))
                .collect::<BTreeMap<_, _>>()
        };
        let committed = outside(&first);
        for (path, bytes) in &committed {
            assert!(
                second.get(path) == Some(bytes),
                "{path} differs between two scans of the same organization"
            );
        }
        // What a repository gets: the manifests the report lists, and the two files for whoever commits them.
        let mut expected: Vec<String> = demo()
            .manifests
            .into_iter()
            .map(|manifest| manifest.path)
            .collect();
        expected.extend([".gitignore".to_string(), "README.md".to_string()]);
        expected.sort();
        assert_eq!(committed.keys().cloned().collect::<Vec<_>>(), expected);
        // The time is in the report, which the `.gitignore` keeps out of a commit.
        assert!(first["report/inventory.json"] != second["report/inventory.json"]);
        assert!(String::from_utf8_lossy(&committed[".gitignore"])
            .lines()
            .any(|line| line == "/report/"));
        assert_eq!(first["README.md"], markdown(&demo()).into_bytes());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_file_that_can_write_is_not_called_observe_only() {
        let mut result = demo();
        assert!(markdown(&result).contains("the files as written only read it too"));
        // One subnet of one network, and a file with nothing at the top.
        let network = result
            .manifests
            .iter()
            .position(|manifest| {
                manifest.document["kind"] == "Network"
                    && manifest.document["spec"]["subnets"].is_array()
            })
            .expect("a network of the demo lists its subnets");
        let nested = {
            let mut found = Policies::default();
            policies(&result.manifests[network].document, "", &mut found);
            assert!(found.top && found.nested > 0 && found.writable.is_empty());
            found.nested
        };
        let path = result.manifests[network].path.clone();
        let subnets = result.manifests[network].document["spec"]["subnets"]
            .as_array_mut()
            .unwrap();
        subnets[0]["managementPolicies"] = json!(["Observe", "Update"]);
        let last = result.manifests.len() - 1;
        let bare = result.manifests[last].path.clone();
        result.manifests[last].document["spec"]
            .as_object_mut()
            .unwrap()
            .remove("managementPolicies");

        let readme = markdown(&result);
        assert!(
            !readme.contains("the files as written only read it too"),
            "{readme}"
        );
        assert!(readme.contains("**Not every file is observe-only.** Applying these files as they are can write to AWS:"), "{readme}");
        assert!(
            readme.contains(&format!(
                "- `spec.subnets[0].managementPolicies` in `{path}` is not `[Observe]`"
            )),
            "{readme}"
        );
        assert!(
            readme.contains(&format!("- `{bare}` sets no `spec.managementPolicies`")),
            "{readme}"
        );
        assert_eq!(
            row(&readme, "From observe-only to managed", &path)[1],
            format!("`spec.managementPolicies` and {nested} nested")
        );
        assert_eq!(
            row(&readme, "From observe-only to managed", &bare)[1],
            "0 nested; none at `spec.managementPolicies`"
        );
    }

    #[test]
    fn the_order_is_stated_from_the_provider_configs_the_files_name() {
        let result = demo();
        let readme = markdown(&result);
        let waiting = result.manifests.len() - 1;
        assert!(readme.contains(&format!("named after the account (10 in this scan). {waiting} files below name one of them.")), "{readme}");
        assert!(readme.contains("- An AWS provider config named `default` with credentials for the management account `111111111111`: `foundation/acme.yaml` uses it. Nothing here creates it."), "{readme}");
        let dev = row(
            &readme,
            "The order to apply in",
            "networks/dev/us-east-1/dev.yaml",
        );
        assert_eq!(
            dev[3],
            "`dev`: made by the Foundation for account `999999999999`"
        );
        assert_eq!(
            row(&readme, "The order to apply in", "foundation/acme.yaml")[3],
            "`default`: yours, see above"
        );
        // Stated here and nowhere else: no ordering file is written.
        assert!(readme.contains("There is no kustomization and no sync-wave annotation"));
        assert!(!result
            .manifests
            .iter()
            .any(|manifest| manifest.path.contains("kustomization")));
        assert!(!readme.contains("Check before you apply"));

        // Without the Foundation nothing makes those provider configs.
        let mut alone = demo();
        alone
            .manifests
            .retain(|manifest| manifest.document["kind"] != "Foundation");
        let readme = markdown(&alone);
        assert!(readme.contains("There is no Foundation among these files, so none of them makes a provider config for another."), "{readme}");
        assert!(
            readme.contains(
                "- An AWS provider config named `dev`: 6 files use it. Nothing here creates it."
            ),
            "{readme}"
        );
        assert_eq!(
            row(
                &readme,
                "The order to apply in",
                "networks/dev/us-east-1/dev.yaml"
            )[3],
            "`dev`: yours, see above"
        );
        assert!(
            !readme.contains("member account")
                || !readme.contains("A way into each member account"),
            "{readme}"
        );
        // The resources the Foundation adopted are in no file now, and are not lost from the sum.
        // The line has what the Foundation's own row had, and makes up the
        // adopted total with the rows that are left.
        let count = |cell: &str| {
            cell.parse::<usize>()
                .unwrap_or_else(|_| panic!("no number: {cell}"))
        };
        let (_, line) = readme
            .split_once("\n| | (the ledger names an XR that is in no file) | | | ")
            .expect("the line of what is in no file");
        let in_no_file = count(line.split(" |").next().unwrap());
        assert_eq!(
            in_no_file,
            count(
                row(
                    &markdown(&result),
                    "The order to apply in",
                    "foundation/acme.yaml"
                )[4]
            )
        );
        let left: usize = alone
            .manifests
            .iter()
            .map(|manifest| count(row(&readme, "The order to apply in", &manifest.path)[4]))
            .sum();
        let adopted = alone
            .ledger
            .entries
            .iter()
            .filter(|entry| matches!(entry.disposition, Disposition::Adopted { .. }))
            .count();
        assert!(in_no_file > 0 && left > 0);
        assert_eq!(in_no_file + left, adopted);

        // The scan states where the Foundation makes them: the README says
        // where that is, and has nothing left to ask the reader to check.
        // (`scan::tests` scans into another namespace.)
        let readme = markdown(&result);
        assert!(readme.contains("It makes them in the namespace `default` (`spec.memberAccountsProviderConfigs.namespace`), where the files that name one look for it."), "{readme}");
        assert!(readme.contains("- A Kubernetes provider config named `default` in the namespace `default`, allowed to create AWS provider configs in `default`:"), "{readme}");
        assert!(
            readme.contains("what is asked for above has to be in `default`."),
            "{readme}"
        );

        // Nothing adopted: nothing to order, nothing to move.
        let mut empty = demo();
        empty.manifests.clear();
        let readme = markdown(&empty);
        assert!(
            readme.contains("This scan wrote no manifest: it adopted nothing."),
            "{readme}"
        );
        assert!(
            !readme.contains("## The order to apply in")
                && !readme.contains("## From observe-only to managed"),
            "{readme}"
        );
    }

    #[test]
    fn a_vpc_that_may_change_places_is_told_where_there_is_one() {
        let said = |result: &ScanResult| {
            let readme = markdown(result);
            let section = readme
                .split("\n## Scanning again\n")
                .nth(1)
                .expect("the section on scanning again");
            let said = section.contains("\nA VPC can change places between two scans.");
            assert_eq!(
                said,
                section.contains("it makes two XRs import the same VPC."),
                "{section}"
            );
            assert_eq!(
                said,
                section.contains("removing an XR that is allowed to delete can delete the VPC."),
                "{section}"
            );
            said
        };
        let own = |manifest: &Manifest| manifest.document["kind"] == "Network";
        let mut result = demo();
        assert!(
            result.manifests.iter().any(own)
                && result.manifests[0].document["spec"]["networks"]
                    .as_array()
                    .is_some_and(|networks| !networks.is_empty())
        );
        assert!(said(&result));
        // One in either place is enough.
        result.manifests.retain(|manifest| !own(manifest));
        assert!(said(&result));
        result.manifests[0].document["spec"]
            .as_object_mut()
            .unwrap()
            .remove("networks");
        assert!(!said(&result));
        let mut result = demo();
        result.manifests.retain(own);
        assert!(said(&result));
    }

    #[test]
    fn the_way_into_the_member_accounts_is_stated_with_what_it_does_not_guard() {
        let mut aws = synth::acme();
        aws.member_role = Some("scanners/ReadOnlyScan".to_string());
        let options = ScanOptions {
            only: vec!["organization alone".to_string()],
            name: "acme",
            namespace: "default",
            provider_config: "default",
            regions: Vec::new(),
        };
        for (result, role) in [
            (demo(), "OrganizationAccountAccessRole"),
            (scan(&aws, &options).unwrap(), "scanners/ReadOnlyScan"),
        ] {
            let readme = markdown(&result);
            // The role the Foundation states, not the package's default.
            assert_eq!(
                result.manifests[0].document["spec"]["memberAccountsProviderConfigs"]["roleName"],
                role
            );
            assert!(readme.contains(&format!("assumes the role `{role}` in its account (`spec.memberAccountsProviderConfigs.roleName` of `foundation/acme.yaml`, or `roleName` of one account there).")), "{readme}");
            assert!(readme.contains(&format!("- The role `{role}` is assumed with everything it allows: the AWS provider has no way to cap the session with a policy. What keeps these files from changing anything is their `managementPolicies`, not the role.")), "{readme}");
            // The scan states no credentials, and the README says what that means.
            assert!(
                result.manifests[0].document["spec"]["memberAccountsProviderConfigs"]
                    .get("credentials")
                    .is_none()
            );
            assert!(readme.contains("They come from `PodIdentity` unless `spec.memberAccountsProviderConfigs.credentials` is set, and `PodIdentity` works only on EKS"), "{readme}");
        }

        // No member account, no way into one to speak of.
        let mut alone = demo();
        alone.manifests[0].document["spec"]
            .as_object_mut()
            .unwrap()
            .remove("accounts");
        let readme = markdown(&alone);
        assert!(
            !readme.contains("PodIdentity` unless")
                && !readme.contains("is assumed with everything it allows"),
            "{readme}"
        );
    }

    #[test]
    fn an_account_whose_role_is_not_known_is_named() {
        // The one account of the demo without the role was read through another.
        let readme = markdown(&demo());
        assert!(readme.contains("- In 1 of those accounts the scan found no role `OrganizationAccountAccessRole`, and read the account through another role, which `accounts[].roleName` names: `131313131313` (Legacy App): `LegacyReadOnly`. Check that it is one the control plane should use."), "{readme}");
        assert!(!readme.contains("No role is known for"), "{readme}");

        // Not found, no other known; and not known either way.
        let mut result = demo();
        for account in &mut result.inventory.organization.accounts {
            match account.id.as_str() {
                "131313131313" => account.own_role = None,
                // Neither of these is in the Foundation, so no provider config is made for them.
                "111111111111" | "151515151515" => account.access_role = None,
                "121212121212" => account.access_role = None,
                _ => {}
            }
        }
        let readme = markdown(&result);
        let tries = "and it knows of no other. The provider config of each tries `OrganizationAccountAccessRole` all the same, and works only if that role exists and lets the control plane in.";
        assert!(readme.contains(&format!("- No role is known for `131313131313` (Legacy App): the scan found no such role there, {tries}")), "{readme}");
        assert!(readme.contains(&format!("- No role is known for `121212121212` (Sandbox): the scan could not see whether the role exists there, {tries}")), "{readme}");
        assert!(!readme.contains("through another role"), "{readme}");
    }

    fn rendered(name: &str, status: Status) -> ResourcePlan {
        ResourcePlan {
            owner: "Network/edge".to_string(),
            api_version: "ec2.aws.m.upbound.io/v1beta1".to_string(),
            kind: "Subnet".to_string(),
            name: name.to_string(),
            resource_name: name.to_string(),
            external_name: None,
            template: Vec::new(),
            management_policies: vec!["Observe".to_string()],
            status,
            detail: String::new(),
            live: None,
            differences: Vec::new(),
            blocks: None,
            write_only: Vec::new(),
            provider_tags: Vec::new(),
        }
    }

    #[test]
    fn the_plan_check_says_file_by_file_what_may_move() {
        let mut result = demo();
        let paths: Vec<String> = result
            .manifests
            .iter()
            .map(|manifest| manifest.path.clone())
            .collect();
        let xr = |file: &str, statuses: &[Status], problems: &[&str]| XrPlan {
            xr: "x".to_string(),
            manifest: file.to_string(),
            resources: statuses
                .iter()
                .enumerate()
                .map(|(index, status)| rendered(&format!("r{index}"), *status))
                .collect(),
            problems: problems.iter().map(|problem| problem.to_string()).collect(),
            ..XrPlan::default()
        };
        let mut plan = PlanReport::default();
        plan.xrs = vec![
            xr(
                &paths[0],
                &[
                    Status::AdoptedExact,
                    Status::AdoptedExact,
                    Status::OutsideAws,
                ],
                &[],
            ),
            xr(
                &paths[1],
                &[
                    Status::AdoptedExact,
                    Status::AdoptedWithDifferences,
                    Status::WouldCreate,
                    Status::WouldNotFind,
                    Status::CouldNotCheck,
                    Status::NotObserveOnly,
                ],
                &[],
            ),
            xr(&paths[2], &[Status::AdoptedExact], &["did not settle"]),
            xr(&paths[3], &[Status::OutsideAws], &[]),
            xr(&paths[5], &[Status::AdoptedExact], &[]),
            // paths[4] was not rendered at all.
        ];
        let headline = plan.headline.sentence();
        result.plan = Some(plan);
        let readme = markdown(&result);
        let cell = |file: &str| row(&readme, "From observe-only to managed", file)[2].to_string();
        assert_eq!(cell(&paths[0]), "nothing would change: all 2 rendered AWS resources import a live one exactly (1 object outside AWS, which the plan check cannot see)");
        assert_eq!(
            cell(&paths[1]),
            "**do not move yet**: 1 of 6 rendered AWS resources exact; 1 with differences; 1 importing nothing the scan saw; 1 that would not find the live resource; 1 not observe-only; 1 that could not be checked"
        );
        // Exact as far as it rendered is not exact.
        assert_eq!(
            cell(&paths[2]),
            "**do not move yet**: 1 of 1 rendered AWS resources exact; 1 problem rendering it"
        );
        assert_eq!(
            cell(&paths[3]),
            "renders nothing in AWS (1 object outside AWS, which the plan check cannot see)"
        );
        assert_eq!(cell(&paths[4]), "not rendered by the plan check");
        assert_eq!(
            cell(&paths[5]),
            "nothing would change: the 1 rendered AWS resource imports a live one exactly"
        );
        assert!(
            readme.contains(&format!(
                "This scan ran the plan check: {headline} The table below has it file by file."
            )),
            "{readme}"
        );
        assert!(
            readme.contains("Move it only if the plan check says nothing would change."),
            "{readme}"
        );
        assert!(readme.contains("`report.md` (start there), `report.json` (the same for programs) and `inventory.json` (everything that was read), and from this scan also `plan.md`"), "{readme}");
        assert!(
            !readme.contains("not checked |") && !readme.contains("This scan ran neither"),
            "{readme}"
        );
    }
}
