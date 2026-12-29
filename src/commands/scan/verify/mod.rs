//! The offline plan check: if the XRs a scan generated were applied, which
//! managed resources would their compositions produce, and does each one
//! match the live resource it claims to import? Needs no cluster and no AWS.
//!
//! For every generated XR, [`check`]:
//! 1. renders it through its package's composition (`render`), recursing
//!    into composed Hops XRs and feeding observed state back until the
//!    result stops changing (`expand`);
//! 2. judges every rendered managed resource against the scan's inventory
//!    (`plan`, `compare`, `live`);
//! 3. reports the outcome per resource and the headline: live resources
//!    adopted with zero planned change, out of all live resources of kinds
//!    Hops models (the ledger's adopted + misfit).
//!
//! Packages are looked up by the kind of each XR, in the packages directory
//! [`check`] is given; a kind can be taken from another checkout instead (a
//! package's unreleased branch) by naming that checkout as an override.
//!
//! A managed resource counts as adopted with zero planned change only when
//! all of this holds:
//! - `spec.managementPolicies` is exactly `["Observe"]`;
//! - it carries a `crossplane.io/external-name` naming a live resource in the
//!   inventory;
//! - every field its composition sets under `spec.forProvider` equals the
//!   live value, by the rules in `compare`.
//!
//! Anything the check cannot establish counts against the number, never for
//! it: an unregistered kind, an unresolved reference, a field the scan does
//! not read, a composition that fails to render or does not settle, and a
//! managed resource that renders no external name (a provider derives the
//! identity of some kinds from their fields; which, is not modelled).
//!
//! # Assumptions
//! - The environment has the `crossplane` CLI and a Docker daemon (see
//!   `render`). Without them [`check`] returns an error that says which is
//!   missing; it never reports a plan it did not compute.
//! - Packages are read from the working tree as it is. Nothing under the
//!   packages directory is written.
//! - A managed resource outside AWS (a `kubernetes.m.crossplane.io` Object,
//!   a Helm release) is assumed to apply as rendered and is observed ready.
//!   It is listed, not judged: this check cannot see a cluster.
//! - `spec.initProvider` is not compared: it only takes part in a create,
//!   which an observe-only import never does.
//! - A live resource that a managed resource imports is observed `Ready`
//!   and `Synced`, whatever its management policies: the steady state after
//!   a successful import.
//!
//! # Limits
//! - References (`...Ref`, `...Selector`) are not resolved. A resource that
//!   sets a field through one is never counted as exact.
//! - A render is given no required (extra) resources and no environment
//!   configs. No package under `xrs/aws` asks for any today; one that did
//!   would render as if they were absent.
//! - The answer is for the packages in the working tree, not for whatever
//!   package versions a cluster has installed.
//!
//! # Adding a kind (for domain builders)
//! A managed resource kind is checked once it has an entry in
//! `live::KINDS`. Until then every resource of that kind is reported as
//! "could not be checked", is never observed ready, and so hides whatever its
//! composition renders after it. To add one:
//! 1. In `live.rs`, write one function
//!    `fn(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live>`
//!    that finds the live resource by the id the provider uses as external
//!    name and returns a [`live::Live`]:
//!    - `resource`: the same `core::Resource` kind and id your domain's `map`
//!      gave the ledger (set account and region if your ledger entries do);
//!    - `at_provider`: the provider's `status.atProvider` for it, in the
//!      provider's field names (the camelCase of the Terraform attribute:
//!      `cidrBlock`, `vpcId`, `tags`), holding only what your inventory
//!      knows. Compositions read these to gate and to wire ids, so include
//!      the ones your package's templates read;
//!    - `unread`: top-level `forProvider` fields your domain does not
//!      collect (so a rendered value is reported as unread, not as absent).
//!    Return `None` when the inventory has no such resource.
//! 2. Add one `Kind { group, kind, sets, live }` line to `live::KINDS`.
//!    `sets` lists the `forProvider` lists whose order AWS ignores.

// Nothing here is called until the lead wires `check` into the command.
#![allow(dead_code)]

mod compare;
mod expand;
mod live;
mod packages;
mod plan;
mod render;

use self::expand::{Driver, MAX_PASSES};
use self::packages::Packages;
pub use self::plan::PlanReport;
use self::render::{CrossplaneRender, Renderer};
use super::ScanResult;
use std::path::{Path, PathBuf};

/// Renders every generated XR and compares it with what the scan saw.
///
/// `packages_dir` is the directory holding the Hops packages (`xrs` or
/// `xrs/aws`, or an export of them). Each directory in `overrides` holds
/// package checkouts that replace, kind by kind, the ones under
/// `packages_dir`: this is how a kind is rendered from an unreleased branch
/// (a package's git worktree) while the rest come from elsewhere.
///
/// The error is about the environment (no packages, no `crossplane`, no
/// Docker); what goes wrong with a single XR is in the report, under that
/// XR's problems.
pub fn check(result: &ScanResult, packages_dir: &Path, overrides: &[PathBuf]) -> Result<PlanReport, String> {
    let packages = Packages::discover_with(packages_dir, overrides)?;
    let renderer = CrossplaneRender::new()?;
    Ok(check_with(result, &packages, &renderer))
}

fn check_with(result: &ScanResult, packages: &Packages, renderer: &dyn Renderer) -> PlanReport {
    let inventory = &result.inventory;
    let at_provider = |resource: &serde_json::Value| plan::observed_at_provider(resource, inventory);
    let driver = Driver {
        packages,
        renderer,
        at_provider: &at_provider,
        max_passes: MAX_PASSES,
    };
    let xrs = result
        .manifests
        .iter()
        .map(|manifest| plan::xr_plan(&manifest.path, &driver.expand(&manifest.document), inventory))
        .collect();
    plan::report(xrs, &result.ledger)
}

#[cfg(test)]
mod tests {
    use super::expand::tests::{composed, FakeRenderer, ORGANIZATIONS};
    use super::packages::tests::{temp_dir, write_package};
    use super::plan::Status;
    use super::render::{parse_output, Rendered};
    use super::*;
    use crate::commands::scan::{scan, synth, ScanOptions};
    use serde_json::{json, Value};
    use std::collections::BTreeMap;
    use std::time::Instant;

    pub fn demo_scan() -> ScanResult {
        let options = ScanOptions {
            name: "acme",
            namespace: "default",
            provider_config: "default",
            regions: Vec::new(),
            // The organization is always scanned; naming no real domain
            // leaves it alone, which is all these tests model.
            only: vec!["organization alone".to_string()],
        };
        scan(&synth::acme(), &options).unwrap()
    }

    fn managed(kind: &str, name: &str, external_name: Option<&str>, policies: Value, for_provider: Value) -> Value {
        let mut resource = composed(
            ORGANIZATIONS,
            kind,
            name,
            name,
            json!({ "managementPolicies": policies, "forProvider": for_provider }),
        );
        if let Some(external_name) = external_name {
            resource["metadata"]["annotations"]["crossplane.io/external-name"] = json!(external_name);
        }
        resource
    }

    /// One managed resource for every outcome, against the demo organization.
    fn every_outcome() -> Vec<Value> {
        let observe = json!(["Observe"]);
        vec![
            managed("Organization", "acme", Some("o-acme0demo1"), observe.clone(), json!({
                "featureSet": "ALL",
                // Another order than the inventory holds: AWS treats these as a set.
                "awsServiceAccessPrincipals": ["sso.amazonaws.com", "ram.amazonaws.com", "ipam.amazonaws.com", "cloudtrail.amazonaws.com"],
                "enabledPolicyTypes": ["SERVICE_CONTROL_POLICY"],
            })),
            managed("OrganizationalUnit", "ou-security", Some("ou-demo-security"), observe.clone(), json!({
                "name": "Security", "parentId": "r-demo",
            })),
            managed("Account", "log-archive", Some("222222222222"), observe.clone(), json!({
                "name": "log-archive", "email": "aws+logs@acme.example", "parentId": "ou-demo-security",
                "tags": { "hops.ops.com.ai/managed": "true" },
            })),
            managed("Account", "audit", Some("333333333333"), json!(["*"]), json!({
                "name": "Audit", "email": "aws+audit@acme.example",
            })),
            managed("Account", "ghost", Some("000000000000"), observe.clone(), json!({ "name": "Ghost" })),
            managed("DelegatedAdministrator", "delegated-admin-0", None, observe.clone(), json!({
                "servicePrincipal": "ipam.amazonaws.com",
            })),
            managed("Policy", "scp", Some("p-demo"), observe.clone(), json!({ "name": "scp" })),
            composed("kubernetes.m.crossplane.io/v1alpha1", "Object", "acme-pc-audit", "account-pc-audit", json!({
                "managementPolicies": ["*"],
                "forProvider": { "manifest": { "kind": "ProviderConfig" } },
            })),
            // The management account: live, but the scan left it out of scope.
            managed("Account", "management", Some("111111111111"), observe, json!({ "name": "Management" })),
        ]
    }

    fn check_fixed(result: &ScanResult, resources: Vec<Value>) -> PlanReport {
        let dir = temp_dir();
        write_package(&dir, "foundation", "Foundation", "");
        let packages = Packages::discover(&dir).unwrap();
        let renderer = FakeRenderer::new(move |xr: &Value, _: &BTreeMap<String, Value>| {
            Ok(Rendered { xr: xr.clone(), resources: resources.clone() })
        });
        let report = check_with(result, &packages, &renderer);
        std::fs::remove_dir_all(dir).unwrap();
        report
    }

    fn status_of(report: &PlanReport, name: &str) -> Status {
        report.xrs[0]
            .resources
            .iter()
            .find(|resource| resource.name == name)
            .unwrap_or_else(|| panic!("no managed resource {name}"))
            .status
    }

    #[test]
    fn every_managed_resource_gets_exactly_one_outcome() {
        let result = demo_scan();
        let report = check_fixed(&result, every_outcome());

        assert_eq!(report.xrs.len(), 1);
        assert_eq!(report.xrs[0].xr, "Foundation/acme");
        assert_eq!(report.xrs[0].manifest, "foundation/acme.yaml");
        assert_eq!(report.xrs[0].problems, Vec::<String>::new());
        for (name, status) in [
            ("acme", Status::AdoptedExact),
            ("ou-security", Status::AdoptedExact),
            ("log-archive", Status::AdoptedWithDifferences),
            ("audit", Status::NotObserveOnly),
            ("ghost", Status::WouldCreate),
            ("delegated-admin-0", Status::NoExternalName),
            ("scp", Status::CouldNotCheck),
            ("acme-pc-audit", Status::OutsideAws),
            ("management", Status::AdoptedExact),
        ] {
            assert_eq!(status_of(&report, name), status, "{name}");
        }
        let totals = &report.totals;
        assert_eq!(totals.managed_resources, 9);
        assert_eq!(
            (totals.adopted_exact, totals.adopted_with_differences, totals.would_create, totals.no_external_name),
            (3, 1, 1, 1)
        );
        assert_eq!((totals.not_observe_only, totals.could_not_check, totals.outside_aws), (1, 1, 1));
        assert_eq!(report.unchecked_kinds, BTreeMap::from([("Policy.organizations.aws.m.upbound.io".to_string(), 1)]));
    }

    #[test]
    fn the_headline_counts_live_resources_the_ledger_adopted_and_the_plan_proves_exact() {
        let result = demo_scan();
        let (adopted, misfit, _) = result.ledger.counts();
        let report = check_fixed(&result, every_outcome());

        // The organization and one OU. The exact management account is not
        // counted: the ledger did not adopt it.
        assert_eq!(report.headline.exact, 2);
        assert_eq!(report.headline.modeled, adopted + misfit);
        assert_eq!(report.headline.percent, Some(200.0 / (adopted + misfit) as f64));

        // Adopted by the ledger, imported by nothing rendered: everything but
        // the organization, the Security OU, and the two accounts.
        assert_eq!(report.adopted_but_not_imported.len(), adopted - 4);
        assert!(report
            .adopted_but_not_imported
            .iter()
            .any(|resource| resource.kind == "organizations:delegated-administrator"));

        assert_eq!(report.imported_but_not_adopted.len(), 1);
        assert_eq!(report.imported_but_not_adopted[0].live.id, "111111111111");
        assert_eq!(report.imported_but_not_adopted[0].ledger, "out of scope");
    }

    #[test]
    fn findings_say_what_is_wrong() {
        let report = check_fixed(&demo_scan(), every_outcome());
        let resources = &report.xrs[0].resources;
        let named = |name: &str| resources.iter().find(|resource| resource.name == name).unwrap();

        let log_archive = named("log-archive");
        let paths: Vec<&str> = log_archive.differences.iter().map(|d| d.path.as_str()).collect();
        assert_eq!(paths, vec!["spec.forProvider.name", "spec.forProvider.tags[hops.ops.com.ai/managed]"]);
        assert_eq!(log_archive.differences[0].live, Some(json!("Log Archive")));

        // Not observe-only is the finding, even though it does import a live account.
        let audit = named("audit");
        assert!(audit.detail.starts_with("managementPolicies is [*]"), "{}", audit.detail);
        assert_eq!(audit.live.as_ref().unwrap().id, "333333333333");

        assert!(named("ghost").detail.contains("no live Account with the id `000000000000`"));
        assert!(named("delegated-admin-0").detail.contains("no external name"));
        assert!(named("scp").detail.contains("no plan check is registered for Policy.organizations.aws.m.upbound.io"));
    }

    #[test]
    fn absent_management_policies_mean_every_action() {
        let mut resources = every_outcome();
        resources[0]["spec"].as_object_mut().unwrap().remove("managementPolicies");
        let report = check_fixed(&demo_scan(), resources);
        assert_eq!(status_of(&report, "acme"), Status::NotObserveOnly);
        assert_eq!(report.headline.exact, 1);
    }

    #[test]
    fn an_empty_external_name_is_no_external_name() {
        let mut resources = every_outcome();
        resources[1]["metadata"]["annotations"]["crossplane.io/external-name"] = json!("");
        let report = check_fixed(&demo_scan(), resources);
        assert_eq!(status_of(&report, "ou-security"), Status::NoExternalName);
    }

    #[test]
    fn two_imports_of_one_live_resource_must_both_be_exact() {
        let mut resources = every_outcome();
        resources.push(managed("OrganizationalUnit", "ou-security-again", Some("ou-demo-security"), json!(["Observe"]), json!({
            "name": "security",
        })));
        let report = check_fixed(&demo_scan(), resources);
        assert_eq!(report.headline.exact, 1, "only the organization is still proven exact");
    }

    #[test]
    fn an_xr_that_cannot_be_rendered_is_a_problem_and_proves_nothing() {
        let result = demo_scan();
        let dir = temp_dir();
        write_package(&dir, "foundation", "Foundation", "");
        let packages = Packages::discover(&dir).unwrap();
        let renderer = FakeRenderer::new(|_: &Value, _: &BTreeMap<String, Value>| Err("template: line 3: boom".to_string()));

        let report = check_with(&result, &packages, &renderer);

        assert_eq!(report.headline.exact, 0);
        assert_eq!(report.totals.problems, 1);
        assert_eq!(report.xrs[0].problems, vec!["Foundation/acme: pass 1: template: line 3: boom"]);
        let markdown = report.markdown();
        assert!(markdown.contains("This plan is incomplete (problems: 1;"), "{markdown}");
        assert!(markdown.contains("template: line 3: boom"), "{markdown}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_generated_xr_without_a_package_is_a_problem() {
        let result = demo_scan();
        let dir = temp_dir();
        write_package(&dir, "account", "Account", "");
        let packages = Packages::discover(&dir).unwrap();
        let renderer = FakeRenderer::new(|_: &Value, _: &BTreeMap<String, Value>| Err("never called".to_string()));
        let report = check_with(&result, &packages, &renderer);
        assert_eq!(report.xrs[0].problems, vec!["Foundation/acme: no package defines Foundation/acme"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_scan_that_saw_nothing_hops_models_has_no_percentage() {
        let report = plan::report(Vec::new(), &crate::commands::scan::core::Ledger::default());
        assert_eq!(report.headline, plan::Headline::default());
        assert!(report.markdown().contains("found no live resources of kinds Hops models"));
    }

    #[test]
    fn the_report_reads_as_markdown_and_serializes() {
        let report = check_fixed(&demo_scan(), every_outcome());
        let markdown = report.markdown();
        for expected in [
            "2 of 19 live resources of kinds Hops models would be adopted with zero planned change (10.5%).",
            "| Adopted, with differences | 1 |",
            "| `Foundation/acme` | `foundation/acme.yaml` | 9 | 3 | 0 |",
            "### Not observe-only",
            "- 1 `Account`, for example `audit` in Foundation/acme: managementPolicies is [*]",
            "### Imports nothing the scan saw",
            "- 1 `DelegatedAdministrator`, for example `delegated-admin-0` in Foundation/acme: renders no external name, so what it would import is unknown",
            "- 6 organizations:account, for example organizations:account `444444444444` (Network)",
            "| `Account` | `spec.forProvider.name` | 1 | `log-archive` | `\"log-archive\"` | `\"Log Archive\"` |",
            "| `Account` | `spec.forProvider.tags[hops.ops.com.ai/managed]` | 1 | `log-archive` | `\"true\"` | not read by the scan |",
            "- `Policy.organizations.aws.m.upbound.io`: 1",
            "- 1 `Object` (`acme-pc-audit`): managementPolicies is [*]; it writes to a cluster, not to AWS",
            "### Adopted by the scan, imported by nothing",
            "- organizations:account `111111111111` (Management) (out of scope), by Foundation/acme > Account/management",
        ] {
            assert!(markdown.contains(expected), "missing `{expected}` in:\n{markdown}");
        }

        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["headline"]["exact"], 2);
        assert_eq!(json["xrs"][0]["resources"][2]["status"], "adopted-with-differences");
        assert_eq!(json["xrs"][0]["resources"][2]["differences"][0]["why"], "differs");
        assert_eq!(json["xrs"][0]["resources"][2]["live"]["id"], "222222222222");
    }

    // ------------------------------------------------------------------
    // Tests below run `crossplane render`, so they need the crossplane CLI,
    // a Docker daemon, and the Hops packages. Run them with:
    //
    //   cargo test --bin hops-cli scan::verify -- --ignored --nocapture
    //
    // Where the packages come from:
    //   HOPS_PACKAGES_DIR       directory holding the packages; default:
    //                           `xrs/aws` next to an ancestor of this crate
    //   HOPS_PACKAGE_OVERRIDES  colon-separated package checkouts that
    //                           replace, kind by kind, the ones above
    // ------------------------------------------------------------------

    fn packages_dir() -> PathBuf {
        if let Ok(dir) = std::env::var("HOPS_PACKAGES_DIR") {
            return PathBuf::from(dir);
        }
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .map(|ancestor| ancestor.join("xrs/aws"))
            .find(|candidate| candidate.is_dir())
            .expect("set HOPS_PACKAGES_DIR to the directory holding the Hops packages")
    }

    fn package_overrides() -> Vec<PathBuf> {
        std::env::var("HOPS_PACKAGE_OVERRIDES")
            .unwrap_or_default()
            .split(':')
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
            .collect()
    }

    /// `up composition render` stamps conditions with the clock and
    /// `crossplane render` with a fixed date.
    fn without_transition_times(mut value: Value) -> Value {
        match &mut value {
            Value::Object(fields) => {
                fields.remove("lastTransitionTime");
                for (_, field) in fields.iter_mut() {
                    *field = without_transition_times(field.take());
                }
            }
            Value::Array(items) => {
                for item in items.iter_mut() {
                    *item = without_transition_times(item.take());
                }
            }
            _ => {}
        }
        value
    }

    /// The evidence that inline templates through the stock
    /// function-go-templating render what `up`'s built function renders.
    ///
    /// `fixtures/foundation-acme.xr.yaml` is a Foundation (the demo
    /// organization before the other domains were added) and
    /// `fixtures/foundation-acme-first-pass.up.yaml` is what
    /// `up composition render --include-full-xr` printed for it with nothing
    /// observed, run on a copy of `xrs/aws/foundation` at commit 7499739
    /// (branch fix/member-account-providerconfig-disable). The test holds
    /// only against that commit's templates: point HOPS_PACKAGES_DIR (or an
    /// override) at them, and regenerate both files when comparing another.
    #[test]
    #[ignore = "needs crossplane, Docker and the foundation package at commit 7499739"]
    fn crossplane_render_matches_up_composition_render() {
        let xr: Value = serde_yaml::from_str(include_str!("fixtures/foundation-acme.xr.yaml")).unwrap();
        let packages = Packages::discover_with(&packages_dir(), &package_overrides()).unwrap();
        let package = packages.find(&xr).unwrap().expect("the foundation package");
        let renderer = CrossplaneRender::new().unwrap();

        let started = Instant::now();
        let rendered = renderer.render(package, &xr, &[]).unwrap();
        println!("one crossplane render: {:.1?}", started.elapsed());

        let expected = parse_output(include_str!("fixtures/foundation-acme-first-pass.up.yaml"), &xr).unwrap();
        assert_eq!(rendered.resources.len(), 1, "first layer: the Organization XR");
        assert_eq!(without_transition_times(rendered.xr), without_transition_times(expected.xr));
        assert_eq!(rendered.resources, expected.resources);
    }

    /// The driver feeds an XR's own status back only to packages whose
    /// templates may read it. This lists the ones that may (the plan stays
    /// right either way; each of their XRs costs a render pass more).
    #[test]
    #[ignore = "needs the Hops packages"]
    fn which_packages_may_read_their_own_status() {
        let packages = Packages::discover_with(&packages_dir(), &package_overrides()).unwrap();
        for kind in ["Foundation", "Organization", "Account"] {
            let xr = json!({ "apiVersion": "aws.hops.ops.com.ai/v1alpha1", "kind": kind });
            let package = packages.find(&xr).unwrap().unwrap_or_else(|| panic!("no package for {kind}"));
            println!("{kind}: {} reads its own status: {}", package.root.display(), package.reads_own_status);
            assert!(!package.reads_own_status, "{kind}");
        }
    }

    /// Runs the plan check on a whole scan and prints the report. This is
    /// how to run it until `check` is wired into `hops scan`:
    ///
    ///   HOPS_SCAN_REPLAY=<dir saved by --record>   (unset: the demo organization)
    ///   HOPS_SCAN_NAME=<--name of that scan>       (default: acme)
    ///   HOPS_SCAN_REGIONS=us-east-1,eu-west-1      (default: as `hops scan` would)
    ///   HOPS_SCAN_ONLY=network,eks                 (default: every domain)
    ///   HOPS_SCAN_DUMP_DEMO=<dir>                  (writes the demo's answers there, in
    ///                                               the layout HOPS_SCAN_REPLAY reads)
    ///   HOPS_PLAN_OUT=<dir>                        (writes plan.md and plan.json there)
    ///   cargo test --bin hops-cli scan::verify::tests::plan_for_a_scan -- --ignored --nocapture
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn plan_for_a_scan() {
        let list = |name: &str| -> Vec<String> {
            std::env::var(name)
                .unwrap_or_default()
                .split(',')
                .filter(|item| !item.is_empty())
                .map(str::to_string)
                .collect()
        };
        let name = std::env::var("HOPS_SCAN_NAME").unwrap_or_else(|_| "acme".to_string());
        let replay = std::env::var("HOPS_SCAN_REPLAY").ok();
        let mut regions = list("HOPS_SCAN_REGIONS");
        if replay.is_none() && regions.is_empty() {
            regions = synth::DEMO_REGIONS.iter().map(|region| region.to_string()).collect();
        }
        let options = ScanOptions {
            name: &name,
            namespace: "default",
            provider_config: "default",
            regions,
            only: list("HOPS_SCAN_ONLY"),
        };
        let result = match &replay {
            Some(dir) => {
                assert!(Path::new(dir).is_dir(), "HOPS_SCAN_REPLAY {dir} is not a directory");
                scan(&crate::commands::scan::aws::ReplayAws::new(PathBuf::from(dir)), &options)
            }
            None => {
                let demo = synth::acme();
                if let Ok(dir) = std::env::var("HOPS_SCAN_DUMP_DEMO") {
                    demo.dump(Path::new(&dir)).unwrap();
                }
                scan(&demo, &options)
            }
        }
        .unwrap();
        println!("{} generated XRs", result.manifests.len());

        let started = Instant::now();
        let report = check(&result, &packages_dir(), &package_overrides()).unwrap();
        let elapsed = started.elapsed();
        println!("{}", report.markdown());
        println!("plan check: {elapsed:.1?} for {} render passes", report.totals.render_passes);
        if let Ok(out) = std::env::var("HOPS_PLAN_OUT") {
            std::fs::create_dir_all(&out).unwrap();
            std::fs::write(Path::new(&out).join("plan.md"), report.markdown()).unwrap();
            std::fs::write(
                Path::new(&out).join("plan.json"),
                serde_json::to_string_pretty(&report).unwrap(),
            )
            .unwrap();
        }
        assert_eq!(report.xrs.len(), result.manifests.len(), "every generated XR is in the plan");
    }
}
