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
//! - the identifier the provider would look it up by (its
//!   `crossplane.io/external-name`, or what the provider derives from its
//!   fields; see `identity`) names a live resource in the inventory;
//! - every field its composition sets under `spec.forProvider` and
//!   `spec.initProvider` equals the live value, by the rules in `compare`,
//!   after its references are resolved (`references`);
//! - no field it leaves out is one the provider would then change
//!   (`compare`, "What silence means").
//!
//! And a live resource counts as proven only when every managed resource
//! that imports it does, and none that is part of it is one the provider
//! could not find (`plan::ResourcePlan::blocks`: an IAM role with a
//! `RolePolicyAttachment` rendered without an external name), or that is not
//! there yet (a route the route table does not have).
//!
//! # What is decided rather than measured
//! Each of these is a rule someone chose; `compare` gives the source of
//! each, and the report states them under "What was assumed":
//! - a declared IAM policy document is compared by meaning (`policy`);
//! - a parameter AWS never returns is not a difference; the report lists
//!   it with the value the package sets, because that value takes effect on
//!   the next create or update;
//! - which fields a composition may not leave out is declared per kind from
//!   the Terraform schema (`unstated:` in `live`); a field nobody declared is
//!   not looked at;
//! - the provider's own `crossplane-*` tags are nobody's difference; the
//!   report says how many live resources would have them rewritten;
//! - `ClusterAuth.eks` changes nothing in AWS and is listed as outside it,
//!   on a line of its own, because it is not observe-only: it writes a
//!   Secret with cluster credentials (`plan::NOT_AWS_RESOURCES`).
//!
//! Anything the check cannot establish counts against the number, never for
//! it: an unregistered kind, an unresolved reference, a field the scan does
//! not read, a composition that fails to render or does not settle, and a
//! managed resource whose identifier is not rendered and cannot be derived.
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
//! - A live resource that a managed resource imports is observed `Ready`
//!   and `Synced`, whatever its management policies: the steady state after
//!   a successful import.
//!
//! # Limits
//! - References (`...Ref`, `...Selector`) are resolved only within what the
//!   plan rendered (`references`); one that points elsewhere, or at several
//!   resources, stays unresolved and its resource is not counted as exact.
//! - How the provider identifies a resource and what a reference copies
//!   are read from one provider version (`identity`, `references`), not
//!   from the version a cluster runs.
//! - A render is given no required (extra) resources and no environment
//!   configs. No package under `xrs/aws` asks for any today; one that did
//!   would render as if they were absent.
//! - The answer is for the packages in the working tree, not for whatever
//!   package versions a cluster has installed.
//!
//! # Adding a kind (for domain builders)
//! A managed resource kind is checked once its domain's file under `live/`
//! has an entry for it: one function and one line. `live/mod.rs` says how,
//! and `testing.rs` has the helpers to test it.

pub(super) mod compare;
pub(super) mod expand;
pub(super) mod identity;
pub(super) mod live;
pub(super) mod packages;
pub(super) mod plan;
mod policy;
pub(super) mod references;
pub(super) mod render;
#[cfg(test)]
pub(crate) mod testing;

use self::expand::{Driver, MAX_PASSES};
use self::packages::Packages;
pub use self::plan::{PlanReport, Status};
use self::render::{CrossplaneRender, Renderer};
use super::ScanResult;
use std::path::{Path, PathBuf};

/// A plan check that is ready to run: the packages are found, and
/// `crossplane` and Docker answer. Made before a scan, so that a missing
/// tool is reported before the scan spends an hour reading AWS.
///
/// `packages_dir` is the directory holding the Hops packages (`xrs/aws`, or
/// an export of it). Each directory in `overrides` holds package checkouts
/// that replace, kind by kind, the ones under `packages_dir`: this is how a
/// kind is rendered from an unreleased branch (a package's git worktree)
/// while the rest come from elsewhere.
///
/// An error from `new` is about the environment (no packages, no
/// `crossplane`, no Docker); what goes wrong with a single XR is in the
/// report, under that XR's problems.
pub struct Checker {
    packages: Packages,
    renderer: CrossplaneRender,
}

impl Checker {
    pub fn new(packages_dir: Option<&Path>, overrides: &[PathBuf]) -> Result<Self, String> {
        let packages = Packages::discover_with(packages_dir, overrides)?;
        let renderer = CrossplaneRender::new()?;
        Ok(Self { packages, renderer })
    }

    pub fn check(&self, result: &ScanResult) -> PlanReport {
        check_with(result, &self.packages, &self.renderer, &|_| true)
    }

    /// The packages the plan is made with.
    pub fn packages(&self) -> &Packages {
        &self.packages
    }
}

/// The plan of the generated XRs `keep` accepts.
fn check_with(
    result: &ScanResult,
    packages: &Packages,
    renderer: &dyn Renderer,
    keep: &dyn Fn(&serde_json::Value) -> bool,
) -> PlanReport {
    let inventory = &result.inventory;
    // The Foundation's own provider config, as the scan wrote it.
    let ambiguous = result
        .manifests
        .iter()
        .find(|manifest| manifest.document["kind"] == "Foundation")
        .and_then(|foundation| foundation.document["spec"]["providerConfigRef"]["name"].as_str())
        .and_then(|own| {
            let member_account = live::ambiguous_provider_config(inventory, own)?;
            Some(plan::Ambiguous {
                provider_config: own.to_string(),
                member_account,
            })
        });
    let ambiguous = ambiguous.as_ref();
    let at_provider = |resource: &serde_json::Value, siblings: &[serde_json::Value]| {
        plan::observed_at_provider(resource, siblings, inventory, ambiguous)
    };
    let driver = Driver {
        packages,
        renderer,
        at_provider: &at_provider,
        max_passes: MAX_PASSES,
    };
    let expansions: Vec<_> = result
        .manifests
        .iter()
        .filter(|manifest| keep(&manifest.document))
        .map(|manifest| (manifest, driver.expand(&manifest.document)))
        .collect();
    // Judged only once everything is rendered: a reference may point at a
    // resource another generated XR composes.
    let mut rendered = Vec::new();
    for (_, expansion) in &expansions {
        plan::rendered(expansion, &expand::label(&expansion.xr), &mut rendered);
    }
    let pool: Vec<references::Rendered> = rendered
        .iter()
        .map(|(owner, resource)| references::Rendered { owner, resource })
        .collect();
    let context = plan::Context {
        inventory,
        pool: &pool,
        packages,
        ambiguous,
    };
    let xrs = expansions
        .iter()
        .map(|(manifest, expansion)| plan::xr_plan(&manifest.path, expansion, &context))
        .collect();
    let mut report = plan::report(xrs, &result.ledger);
    for (manifest, expansion) in &expansions {
        composed_xrs(expansion, &manifest.path, &mut report.composed_xrs);
    }
    report
}

/// The Hops XRs an expansion composed, at any depth, as rendered.
fn composed_xrs(
    expansion: &expand::Expansion,
    manifest: &str,
    into: &mut Vec<(String, serde_json::Value)>,
) {
    for composed in &expansion.composed {
        if let expand::Composed::Xr(xr, child) = composed {
            into.push((manifest.to_string(), xr.clone()));
            composed_xrs(child, manifest, into);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::compare::Why;
    use super::expand::tests::{composed, FakeRenderer, ORGANIZATIONS};
    use super::packages::tests::{temp_dir, write_package};
    use super::plan::Status;
    use super::render::{parse_output, Rendered};
    use super::testing::{demo, demo_organization as demo_scan, package_overrides, packages_dir};
    use super::*;
    use crate::commands::scan::{scan, synth, ScanOptions};
    use serde_json::{json, Value};
    use std::collections::BTreeMap;
    use std::time::Instant;

    fn managed(
        kind: &str,
        name: &str,
        external_name: Option<&str>,
        policies: Value,
        for_provider: Value,
    ) -> Value {
        let mut resource = composed(
            ORGANIZATIONS,
            kind,
            name,
            name,
            json!({ "managementPolicies": policies, "forProvider": for_provider }),
        );
        if let Some(external_name) = external_name {
            resource["metadata"]["annotations"]["crossplane.io/external-name"] =
                json!(external_name);
        }
        resource
    }

    /// One managed resource for every outcome, against the demo organization.
    fn every_outcome() -> Vec<Value> {
        let observe = json!(["Observe"]);
        vec![
            managed(
                "Organization",
                "acme",
                Some("o-acme0demo1"),
                observe.clone(),
                json!({
                    "featureSet": "ALL",
                    // Another order than the inventory holds: AWS treats these as a set.
                    "awsServiceAccessPrincipals": ["sso.amazonaws.com", "ram.amazonaws.com", "ipam.amazonaws.com", "cloudtrail.amazonaws.com"],
                    "enabledPolicyTypes": ["SERVICE_CONTROL_POLICY", "TAG_POLICY"],
                }),
            ),
            managed(
                "OrganizationalUnit",
                "ou-security",
                Some("ou-demo-security"),
                observe.clone(),
                json!({
                    "name": "Security", "parentId": "r-demo",
                }),
            ),
            managed(
                "Account",
                "log-archive",
                Some("222222222222"),
                observe.clone(),
                json!({
                    "name": "log-archive", "email": "aws+logs@acme.example", "parentId": "ou-demo-security",
                    "tags": { "hops.ops.com.ai/managed": "true" },
                }),
            ),
            managed(
                "Account",
                "audit",
                Some("333333333333"),
                json!(["*"]),
                json!({
                    "name": "Audit", "email": "aws+audit@acme.example",
                }),
            ),
            managed(
                "Account",
                "ghost",
                Some("000000000000"),
                observe.clone(),
                json!({ "name": "Ghost" }),
            ),
            managed(
                "DelegatedAdministrator",
                "delegated-admin-0",
                None,
                observe.clone(),
                json!({
                    "servicePrincipal": "ipam.amazonaws.com",
                }),
            ),
            managed(
                "ResourcePolicy",
                "delegation",
                Some("rp-demo"),
                observe.clone(),
                json!({ "content": "{}" }),
            ),
            composed(
                "kubernetes.m.crossplane.io/v1alpha1",
                "Object",
                "acme-pc-audit",
                "account-pc-audit",
                json!({
                    "managementPolicies": ["*"],
                    "forProvider": { "manifest": { "kind": "ProviderConfig" } },
                }),
            ),
            // The management account: live, but the scan left it out of scope
            // and reads no tags of it, so what leaving them out does is not known.
            managed(
                "Account",
                "management",
                Some("111111111111"),
                observe,
                json!({ "name": "Management" }),
            ),
        ]
    }

    fn check_fixed(result: &ScanResult, resources: Vec<Value>) -> PlanReport {
        let dir = temp_dir();
        // The fake renderer ignores it; the check reads it to say where a kind is written.
        let template = "---\napiVersion: organizations.aws.m.upbound.io/v1beta1\nkind: OrganizationalUnit\nmetadata: {}\n";
        write_package(&dir, "foundation", "Foundation", template);
        let packages = Packages::discover(&dir).unwrap();
        let renderer = FakeRenderer::new(move |xr: &Value, _: &BTreeMap<String, Value>| {
            Ok(Rendered {
                xr: xr.clone(),
                resources: resources.clone(),
            })
        });
        let report = check_with(result, &packages, &renderer, &|_| true);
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
            ("delegated-admin-0", Status::CouldNotCheck),
            ("delegation", Status::CouldNotCheck),
            ("acme-pc-audit", Status::OutsideAws),
            ("management", Status::AdoptedWithDifferences),
        ] {
            assert_eq!(status_of(&report, name), status, "{name}");
        }
        let totals = &report.totals;
        assert_eq!(totals.managed_resources, 9);
        assert_eq!(
            (
                totals.adopted_exact,
                totals.adopted_with_differences,
                totals.would_create,
                totals.would_not_find
            ),
            (2, 2, 1, 0)
        );
        assert_eq!(
            (
                totals.not_observe_only,
                totals.could_not_check,
                totals.outside_aws
            ),
            (1, 2, 1)
        );
        assert_eq!(
            report.unchecked_kinds,
            BTreeMap::from([(
                "ResourcePolicy.organizations.aws.m.upbound.io".to_string(),
                1
            )])
        );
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
        assert_eq!(
            report.headline.percent,
            Some(200.0 / (adopted + misfit) as f64)
        );

        // Adopted by the ledger, imported by nothing rendered: everything but
        // the organization, the Security OU, and the two accounts.
        assert_eq!(report.adopted_but_not_imported.len(), adopted - 4);
        assert!(report
            .adopted_but_not_imported
            .iter()
            .any(|missing| missing.live.kind == "organizations:delegated-administrator"));

        assert_eq!(report.imported_but_not_adopted.len(), 1);
        assert_eq!(report.imported_but_not_adopted[0].live.id, "111111111111");
        assert_eq!(report.imported_but_not_adopted[0].ledger, "out of scope");
    }

    #[test]
    fn findings_say_what_is_wrong() {
        let report = check_fixed(&demo_scan(), every_outcome());
        let resources = &report.xrs[0].resources;
        let named = |name: &str| {
            resources
                .iter()
                .find(|resource| resource.name == name)
                .unwrap()
        };

        let log_archive = named("log-archive");
        let paths: Vec<&str> = log_archive
            .differences
            .iter()
            .map(|d| d.path.as_str())
            .collect();
        assert_eq!(
            paths,
            vec![
                "spec.forProvider.name",
                "spec.forProvider.tags[hops.ops.com.ai/managed]"
            ]
        );
        assert_eq!(log_archive.differences[0].live, Some(json!("Log Archive")));

        // Not observe-only is the finding, even though it does import a live account.
        let audit = named("audit");
        assert!(
            audit.detail.starts_with("managementPolicies is [*]"),
            "{}",
            audit.detail
        );
        assert_eq!(audit.live.as_ref().unwrap().id, "333333333333");

        assert!(named("ghost")
            .detail
            .contains("no live Account with the id `000000000000`"));
        assert!(named("delegated-admin-0")
            .detail
            .contains("`accountId` is not set"));
        assert!(named("delegation").detail.contains(
            "no plan check is registered for ResourcePolicy.organizations.aws.m.upbound.io"
        ));
    }

    #[test]
    fn absent_management_policies_mean_every_action() {
        let mut resources = every_outcome();
        resources[0]["spec"]
            .as_object_mut()
            .unwrap()
            .remove("managementPolicies");
        let report = check_fixed(&demo_scan(), resources);
        assert_eq!(status_of(&report, "acme"), Status::NotObserveOnly);
        assert_eq!(report.headline.exact, 1);
    }

    #[test]
    fn an_empty_external_name_is_no_external_name_at_all() {
        let mut resources = every_outcome();
        resources[1]["metadata"]["annotations"]["crossplane.io/external-name"] = json!("");
        let report = check_fixed(&demo_scan(), resources);
        assert_eq!(status_of(&report, "ou-security"), Status::WouldNotFind);
    }

    #[test]
    fn two_imports_of_one_live_resource_must_both_be_exact() {
        let mut resources = every_outcome();
        resources.push(managed(
            "OrganizationalUnit",
            "ou-security-again",
            Some("ou-demo-security"),
            json!(["Observe"]),
            json!({
                "name": "security",
            }),
        ));
        let report = check_fixed(&demo_scan(), resources);
        assert_eq!(
            report.headline.exact, 1,
            "only the organization is still proven exact"
        );
    }

    #[test]
    fn an_xr_that_cannot_be_rendered_is_a_problem_and_proves_nothing() {
        let result = demo_scan();
        let dir = temp_dir();
        write_package(&dir, "foundation", "Foundation", "");
        let packages = Packages::discover(&dir).unwrap();
        let renderer = FakeRenderer::new(|_: &Value, _: &BTreeMap<String, Value>| {
            Err("template: line 3: boom".to_string())
        });

        let report = check_with(&result, &packages, &renderer, &|_| true);

        assert_eq!(report.headline.exact, 0);
        assert_eq!(report.totals.problems, 1);
        assert_eq!(
            report.xrs[0].problems,
            vec!["Foundation/acme: pass 1: template: line 3: boom"]
        );
        let markdown = report.markdown();
        assert!(
            markdown.contains("This plan is incomplete (problems: 1;"),
            "{markdown}"
        );
        assert!(markdown.contains("template: line 3: boom"), "{markdown}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_generated_xr_without_a_package_is_a_problem() {
        let result = demo_scan();
        let dir = temp_dir();
        write_package(&dir, "account", "Account", "");
        let packages = Packages::discover(&dir).unwrap();
        let renderer = FakeRenderer::new(|_: &Value, _: &BTreeMap<String, Value>| {
            Err("never called".to_string())
        });
        let report = check_with(&result, &packages, &renderer, &|_| true);
        assert_eq!(
            report.xrs[0].problems,
            vec!["Foundation/acme: no package defines Foundation/acme"]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_scan_that_saw_nothing_hops_models_has_no_percentage() {
        let report = plan::report(Vec::new(), &crate::commands::scan::core::Ledger::default());
        assert_eq!(report.headline, plan::Headline::default());
        assert!(report
            .markdown()
            .contains("found no live resources of kinds Hops models"));
    }

    #[test]
    fn the_report_reads_as_markdown_and_serializes() {
        let report = check_fixed(&demo_scan(), every_outcome());
        let markdown = report.markdown();
        for expected in [
            "Of 44 live resources of kinds Hops models, the scan adopted 43 (wrote an import), and 2 of those are proven to plan no change once rendered: 4.5% of the 44.",
            "| Adopted, but its rendered import is not exact | 2 |",
            "| Adopted, but nothing rendered is known to import it | 39 |",
            "| Adopted, with differences | 2 |",
            "| `Foundation/acme` | `foundation/acme.yaml` | 9 | 2 | 0 |",
            "### Not observe-only",
            "- 1 `Account`, for example `audit` in Foundation/acme: managementPolicies is [*]",
            "### Imports nothing the scan saw",
            "- 1 `DelegatedAdministrator`, for example `delegated-admin-0` in Foundation/acme: its identifier is not known: the provider derives the identifier of a DelegatedAdministrator from its fields, and `accountId` is not set",
            "| organizations:account | `Foundation/acme` | 8 | `444444444444` (Network) at `spec.accounts` | Foundation/acme rendered 4 Account.organizations.aws.m.upbound.io, none known to be this one: 4 with another id |",
"| organizations:delegated-administrator | `Foundation/acme` | 3 | `141414141414/cloudtrail.amazonaws.com` at `spec.delegatedAdministrators` | Foundation/acme rendered 1 DelegatedAdministrator.organizations.aws.m.upbound.io, none known to be this one: 1 whose identifier could not be worked out |",
            "| `Account` | `spec.forProvider.name` | 1 | `log-archive` | `\"log-archive\"` | `\"Log Archive\"` |",
            "| `Account` | `spec.forProvider.tags[hops.ops.com.ai/managed]` | 1 | `log-archive` | `\"true\"` | no live value |",
            "- `ResourcePolicy.organizations.aws.m.upbound.io`: 1",
            "- 1 `Object` (`acme-pc-audit`): managementPolicies is [*]; it writes to a cluster, not to AWS",
            "### Adopted by the scan, imported by nothing",
            "| organizations:account | `Foundation/acme` | 1 | `111111111111` (Management), by `Account/management` | out of scope |",
        ] {
            assert!(markdown.contains(expected), "missing `{expected}` in:\n{markdown}");
        }

        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["headline"]["exact"], 2);
        assert_eq!(
            json["xrs"][0]["resources"][2]["status"],
            "adopted-with-differences"
        );
        assert_eq!(
            json["xrs"][0]["resources"][2]["differences"][0]["why"],
            "differs"
        );
        assert_eq!(json["xrs"][0]["resources"][2]["live"]["id"], "222222222222");
    }

    #[test]
    fn a_policy_import_is_exact_only_with_its_own_id_its_meaning_and_its_target() {
        let result = demo_scan();
        let observe = || json!(["Observe"]);
        let policy = |name: &str, id: Option<&str>, content: Value| {
            managed(
                "Policy",
                name,
                id,
                observe(),
                json!({
                    "name": "deny-leaving-the-organization", "type": "SERVICE_CONTROL_POLICY", "content": content, "tags": {},
                }),
            )
        };
        // The external name is what the package wrote; the provider goes by the fields.
        let attachment = |name: &str, target: &str, policy: &str| {
            managed(
                "PolicyAttachment",
                name,
                Some("r-demo:p-demo0001"),
                observe(),
                json!({ "targetId": target, "policyId": policy }),
            )
        };
        let leaving = "{\n  \"Version\": \"2012-10-17\",\n  \"Statement\": [\n    { \"Sid\": \"DenyLeaving\", \"Effect\": \"Deny\", \"Action\": \"organizations:LeaveOrganization\", \"Resource\": \"*\" }\n  ]\n}\n";
        let report = check_fixed(
            &result,
            vec![
                policy("written-another-way", Some("p-demo0001"), json!(leaving)),
                policy(
                    "another-action",
                    Some("p-demo0001"),
                    json!(leaving.replace("LeaveOrganization", "CreateAccount")),
                ),
                policy("another-policy", Some("p-demo0002"), json!(leaving)),
                policy("no-such-policy", Some("p-demo9999"), json!(leaving)),
                policy("no-id", None, json!(leaving)),
                policy("aws-own", Some("p-FullAWSAccess"), json!(leaving)),
                attachment("on-the-root", "r-demo", "p-demo0001"),
                attachment("on-another-unit", "ou-demo-prod", "p-demo0001"),
                attachment("of-another-policy", "r-demo", "p-demo0002"),
            ],
        );
        for (name, status) in [
            ("written-another-way", Status::AdoptedExact),
            ("another-action", Status::AdoptedWithDifferences),
            ("another-policy", Status::AdoptedWithDifferences),
            ("no-such-policy", Status::WouldCreate),
            ("no-id", Status::WouldNotFind),
            ("aws-own", Status::AdoptedWithDifferences),
            ("on-the-root", Status::AdoptedExact),
            ("on-another-unit", Status::WouldCreate),
            ("of-another-policy", Status::WouldCreate),
        ] {
            assert_eq!(status_of(&report, name), status, "{name}");
        }
        let differences = |name: &str| {
            let resource = report.xrs[0]
                .resources
                .iter()
                .find(|resource| resource.name == name)
                .unwrap();
            resource
                .differences
                .iter()
                .map(|found| (found.path.as_str(), found.why))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            differences("another-action"),
            [("spec.forProvider.content", Why::Differs)]
        );
        // That one has a description, which the package does not state.
        assert_eq!(
            differences("another-policy"),
            [
                ("spec.forProvider.content", Why::Differs),
                ("spec.forProvider.description", Why::Unstated),
                ("spec.forProvider.name", Why::Differs)
            ]
        );
    }

    #[test]
    fn a_field_left_out_that_the_provider_would_change_is_not_exact() {
        // Live, it aggregates for 60 seconds; the provider's default is 600.
        let flow_log = |name: &str, for_provider: Value| {
            in_data(
                "ec2.aws.m.upbound.io",
                "FlowLog",
                name,
                Some("fl-0e440001"),
                json!(["Observe"]),
                for_provider,
            )
        };
        // And a subnet whose answer is from before EC2 had DNS64.
        let mut result = demo();
        for scan in &mut result.inventory.network.regions {
            scan.subnets
                .iter_mut()
                .for_each(|subnet| subnet.settings.clear());
        }
        let report = check_fixed(
            &result,
            vec![
                flow_log("silent", json!({ "region": "eu-west-1" })),
                flow_log(
                    "stated",
                    json!({ "region": "eu-west-1", "maxAggregationInterval": 60 }),
                ),
                in_data(
                    "ec2.aws.m.upbound.io",
                    "Subnet",
                    "untold",
                    Some("subnet-0e770001pria"),
                    json!(["Observe"]),
                    json!({ "region": "eu-west-1" }),
                ),
            ],
        );
        let interval = |name: &str| {
            let found = &resource_of(&report, name).differences;
            found
                .iter()
                .find(|difference| difference.path == "spec.forProvider.maxAggregationInterval")
                .cloned()
        };
        let found = interval("silent").expect("the interval is left out");
        assert_eq!((found.why, found.live), (Why::Unstated, Some(json!(60))));
        assert_eq!(interval("stated"), None);
        assert_eq!(
            resource_of(&report, "silent").status,
            Status::AdoptedWithDifferences
        );
        // The reason outlives the notes about references, and is in the report.
        assert_eq!(
            found.note.as_deref(),
            Some("not set: the provider would plan `600`")
        );
        let markdown = report.markdown();
        assert!(
            markdown.contains("| `FlowLog` | `spec.forProvider.maxAggregationInterval` | 1 | `silent` | not set: the provider would plan `600` | `60` |"),
            "{markdown}"
        );
        assert!(markdown.contains("| `spec.forProvider.enableDns64` | 1 | `untold` | not set: the provider would plan no value | not read by the scan |"), "{markdown}");
        assert_eq!(report.headline.exact, 0);
    }

    #[test]
    fn a_resource_the_provider_could_not_find_is_a_package_gap_with_its_template() {
        let mut resources = every_outcome();
        resources[1]["metadata"]["annotations"]["crossplane.io/external-name"] = Value::Null;
        let report = check_fixed(&demo_scan(), resources);
        let unit = report.xrs[0]
            .resources
            .iter()
            .find(|resource| resource.name == "ou-security")
            .unwrap();
        assert_eq!(unit.status, Status::WouldNotFind);
        assert!(unit.detail.starts_with("would not find the live resource: the package renders no external name and the provider cannot derive one"));
        assert!(unit.detail.contains("provider-upjet-aws v2.11.0 config/externalname.go line 2310: `aws_organizations_organizational_unit` is `config.IdentifierFromProvider`"), "{}", unit.detail);
        assert_eq!(unit.template.len(), 1);
        assert!(
            unit.template[0].ends_with("foundation/functions/render/100-main.yaml.gotmpl:3"),
            "{:?}",
            unit.template
        );
        assert_eq!(unit.external_name, None);
        assert_eq!(report.totals.would_not_find, 1);
        let markdown = report.markdown();
        assert!(markdown.contains("### Would not find the live resource"));
        assert!(
            markdown.contains("foundation/functions/render/100-main.yaml.gotmpl:3`"),
            "{markdown}"
        );
        // It is not counted as adopted with zero planned change.
        assert_eq!(report.headline.exact, 1);
    }

    /// A managed resource of the account the demo's `data-prod` provider
    /// config reaches (777777777777).
    fn in_data(
        group: &str,
        kind: &str,
        name: &str,
        external_name: Option<&str>,
        policies: Value,
        for_provider: Value,
    ) -> Value {
        let mut resource = composed(
            &format!("{group}/v1beta1"),
            kind,
            name,
            name,
            json!({
                "managementPolicies": policies,
                "forProvider": for_provider,
                "providerConfigRef": { "name": "data-prod", "kind": "ProviderConfig" },
            }),
        );
        resource["metadata"]["namespace"] = json!("default");
        if let Some(external_name) = external_name {
            resource["metadata"]["annotations"]["crossplane.io/external-name"] =
                json!(external_name);
        }
        resource
    }

    fn resource_of<'r>(report: &'r PlanReport, name: &str) -> &'r plan::ResourcePlan {
        report
            .xrs
            .iter()
            .flat_map(|xr| &xr.resources)
            .find(|resource| resource.name == name)
            .unwrap_or_else(|| panic!("no managed resource {name}"))
    }

    const IAM: &str = "iam.aws.m.upbound.io";
    const EKS: &str = "eks.aws.m.upbound.io";

    #[test]
    fn a_live_resource_is_not_proven_while_a_part_of_it_cannot_be_found() {
        let observe = json!(["Observe"]);
        let identified = |name: &str, id: Option<&str>, policy: &str| {
            in_data(
                IAM,
                "RolePolicyAttachment",
                name,
                id,
                observe.clone(),
                json!({
                    "role": "data-controlplane",
                    "policyArn": format!("arn:aws:iam::aws:policy/{policy}"),
                }),
            )
        };
        let attachment = |name: &str, policy: &str| identified(name, None, policy);
        // The import that stands for the role: an attachment of it that can
        // be found. The role's own import is not exact, whatever it states:
        // the scan does not read two of the fields it leaves out.
        let found = identified(
            "found",
            Some("data-controlplane/arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"),
            "AmazonEKSClusterPolicy",
        );
        let result = demo();
        let alone = check_fixed(&result, vec![found.clone()]);
        assert_eq!(resource_of(&alone, "found").status, Status::AdoptedExact);

        let report = check_fixed(
            &result,
            vec![
                found,
                attachment("cluster-policy", "AmazonEKSClusterPolicy"),
                // Not attached to the live role: it stands in nothing's way.
                attachment("not-attached", "AmazonSSMManagedInstanceCore"),
            ],
        );
        let found = resource_of(&report, "cluster-policy");
        assert_eq!(found.status, Status::WouldNotFind);
        assert_eq!(found.live, None);
        let blocked = found.blocks.as_ref().expect("the role it is attached to");
        assert_eq!(
            (blocked.kind.as_str(), blocked.id.as_str()),
            (
                "iam:role",
                "arn:aws:iam::777777777777:role/data-controlplane"
            )
        );
        assert!(
            found.detail.ends_with("the external name it needs is `data-controlplane/arn:aws:iam::aws:policy/AmazonEKSClusterPolicy`, and until it has one iam:role `arn:aws:iam::777777777777:role/data-controlplane` is not proven"),
            "{}",
            found.detail
        );
        assert_eq!(resource_of(&report, "not-attached").blocks, None);
        // The other still renders exact; it is the headline that holds the role back.
        assert_eq!(resource_of(&report, "found").status, Status::AdoptedExact);
        assert_eq!(report.headline.exact + 1, alone.headline.exact);
        assert_eq!(report.headline.not_exact, alone.headline.not_exact + 1);
        let markdown = report.markdown();
        assert!(
            markdown.contains("- iam:role `arn:aws:iam::777777777777:role/data-controlplane`: 1 `RolePolicyAttachment` (`cluster-policy`)"),
            "{markdown}"
        );
        assert_eq!(
            serde_json::to_value(found).unwrap()["blocks"]["id"],
            "arn:aws:iam::777777777777:role/data-controlplane"
        );
    }

    /// One import of every shape of IPAM and share the demo has: as it is,
    /// which is exact, and with one thing wrong, which never is.
    #[test]
    fn a_wrong_import_of_an_ipam_shape_is_never_exact() {
        let pool = |tail: &str| format!("ipam-pool-0a1b2c3d4e5f6a7b{tail}");
        let team = |tail: &str| format!("ipam-pool-0d0e0f0a0b0c0d0e{tail}");
        let pool_arn = |tail: &str| format!("arn:aws:ec2::444444444444:ipam-pool/{}", pool(tail));
        let vpc = |id: &str, owner: &str, region: &str| json!({ "resourceId": id, "resourceOwner": owner, "resourceRegion": region, "resourceType": "vpc" });
        let byoip = "arn:aws:ram:us-east-1:444444444444:resource-share/5c6d7e8f-9a0b-4c1d-8e2f-3a4b5c6d7e8f";
        let with_principal =
            |principal: &str| json!({ "resourceShareArn": byoip, "principal": principal });
        let unit = "arn:aws:organizations::111111111111:ou/o-acme0demo1/ou-demo-prod";

        // What it is, kind, provider config, external name, fields; and the
        // field that is wrong, with its wrong value.
        let mut cases = [
            (
                "second-ipam",
                "VPCIpam",
                "dev",
                "ipam-0d0e0f0a0b0c0d0e0".to_string(),
                json!({ "tier": "free" }),
                "tier",
                json!("advanced"),
            ),
            // Three deep: the pool above its parent is not its parent.
            (
                "third-level",
                "VPCIpamPool",
                "dev",
                team("c"),
                json!({ "sourceIpamPoolId": team("b") }),
                "sourceIpamPoolId",
                json!(team("a")),
            ),
            // A pool with two CIDRs: the name of one, the range of the other.
            (
                "one-of-two-cidrs",
                "VPCIpamPoolCidr",
                "network",
                format!("10.16.0.0/12_{}", pool("c")),
                json!({ "cidr": "10.16.0.0/12", "ipamPoolId": pool("c") }),
                "cidr",
                json!("10.32.0.0/12"),
            ),
            (
                "public-ipv4",
                "VPCIpamPool",
                "network",
                pool("1"),
                json!({ "publicIpSource": "amazon" }),
                "publicIpSource",
                json!("byoip"),
            ),
            (
                "advertisable",
                "VPCIpamPool",
                "network",
                pool("4"),
                json!({ "publiclyAdvertisable": true }),
                "publiclyAdvertisable",
                json!(false),
            ),
            (
                "planning-pool",
                "VPCIpamPool",
                "network",
                pool("6"),
                json!({ "sourceResource": vpc("vpc-0a880001", "888888888888", "us-east-1") }),
                // The account of the IPAM, not of the VPC.
                "sourceResource",
                vpc("vpc-0a880001", "444444444444", "us-east-1"),
            ),
            (
                "planning-cidr",
                "VPCIpamPoolCidr",
                "network",
                format!("10.5.0.0/16_{}", pool("6")),
                json!({ "cidr": "10.5.0.0/16", "ipamPoolId": pool("6") }),
                "ipamPoolId",
                json!(pool("b")),
            ),
            (
                "planning-in-the-ipam",
                "VPCIpamPool",
                "network",
                pool("3"),
                json!({ "sourceResource": vpc("vpc-0e440001", "444444444444", "eu-west-1") }),
                "sourceResource",
                vpc("vpc-0e440001", "444444444444", "us-east-1"),
            ),
            (
                "account",
                "PrincipalAssociation",
                "network",
                format!("{byoip},888888888888"),
                with_principal("888888888888"),
                "principal",
                json!("999999999999"),
            ),
            (
                "unit",
                "PrincipalAssociation",
                "network",
                format!("{byoip},{unit}"),
                with_principal(unit),
                "principal",
                json!(format!("{unit}-2")),
            ),
            (
                "invited",
                "PrincipalAssociation",
                "network",
                format!("{byoip},210987654321"),
                with_principal("210987654321"),
                "principal",
                json!("210987654322"),
            ),
            (
                "pool-not-adopted",
                "ResourceAssociation",
                "network",
                format!("{byoip},{}", pool_arn("0")),
                json!({ "resourceShareArn": byoip, "resourceArn": pool_arn("0") }),
                "resourceArn",
                json!(pool_arn("1")),
            ),
        ];
        let import =
            |name: String, kind: &str, config: &str, external_name: &str, fields: &Value| {
                let group = if kind.starts_with("VPC") {
                    "ec2.aws.m.upbound.io"
                } else {
                    "ram.aws.m.upbound.io"
                };
                let mut resource = in_data(
                    group,
                    kind,
                    &name,
                    Some(external_name),
                    json!(["Observe"]),
                    fields.clone(),
                );
                resource["spec"]["providerConfigRef"]["name"] = json!(config);
                resource
            };
        // The cases name the fields that make the shape. What they leave out
        // and the provider would change, the check says, and is stated here.
        let bare = cases
            .iter()
            .map(|(name, kind, config, external_name, fields, ..)| {
                import(name.to_string(), kind, config, external_name, fields)
            });
        let bare = check_fixed(&demo(), bare.collect());
        for (name, _, _, _, fields, ..) in &mut cases {
            for left_out in &resource_of(&bare, name).differences {
                assert_eq!(left_out.why, Why::Unstated, "{name}: {left_out:?}");
                let field = left_out.path.strip_prefix("spec.forProvider.").unwrap();
                fields[field] = left_out.live.clone().unwrap();
            }
        }
        let mut resources = Vec::new();
        for (name, kind, config, external_name, fields, field, wrong) in &cases {
            resources.push(import(
                format!("{name}-right"),
                kind,
                config,
                external_name,
                fields,
            ));
            let mut bent = fields.clone();
            bent[*field] = wrong.clone();
            resources.push(import(
                format!("{name}-wrong"),
                kind,
                config,
                external_name,
                &bent,
            ));
            // Through a provider config that reaches another account.
            resources.push(import(
                format!("{name}-elsewhere"),
                kind,
                "data-prod",
                external_name,
                fields,
            ));
        }
        // The CIDR of a planning pool, named as if in the pool above it.
        let fields = json!({ "cidr": "10.5.0.0/16", "ipamPoolId": pool("6") });
        resources.push(import(
            "misnamed".to_string(),
            "VPCIpamPoolCidr",
            "network",
            &format!("10.5.0.0/16_{}", pool("b")),
            &fields,
        ));

        let report = check_fixed(&demo(), resources);
        for (name, kind, _, _, _, field, _) in &cases {
            let right = resource_of(&report, &format!("{name}-right"));
            assert_eq!(
                right.status,
                Status::AdoptedExact,
                "{name}: {} {:?}",
                right.detail,
                right.differences
            );
            let wrong = resource_of(&report, &format!("{name}-wrong"));
            if kind.ends_with("Association") {
                // Its fields are its name: with one wrong it is another one.
                assert_eq!(
                    wrong.status,
                    Status::WouldCreate,
                    "{name}: {}",
                    wrong.detail
                );
            } else {
                assert_eq!(
                    wrong.status,
                    Status::AdoptedWithDifferences,
                    "{name}: {}",
                    wrong.detail
                );
                assert_eq!(
                    wrong.differences.len(),
                    1,
                    "{name}: {:?}",
                    wrong.differences
                );
                assert!(
                    wrong.differences[0]
                        .path
                        .starts_with(&format!("spec.forProvider.{field}")),
                    "{:?}",
                    wrong.differences
                );
            }
            assert_eq!(
                resource_of(&report, &format!("{name}-elsewhere")).status,
                Status::WouldCreate,
                "{name}"
            );
        }
        assert_eq!(resource_of(&report, "misnamed").status, Status::WouldCreate);
    }

    #[test]
    fn a_kind_that_changes_nothing_in_aws_is_outside_it_and_said_to_write() {
        let auth = in_data(
            EKS,
            "ClusterAuth",
            "data-auth",
            None,
            json!(["*"]),
            json!({ "clusterName": "data", "region": "eu-west-1" }),
        );
        let report = check_fixed(&demo(), vec![auth]);
        let auth = resource_of(&report, "data-auth");
        assert_eq!(auth.status, Status::OutsideAws);
        assert_eq!(report.totals.not_observe_only, 0);
        let line = "- 1 `ClusterAuth` (`data-auth`): managementPolicies is [*]; it changes nothing in AWS, but it is not observe-only: as soon as it is applied it writes a Secret holding a kubeconfig with credentials for the cluster into the control plane";
        let markdown = report.markdown();
        assert!(markdown.contains(line), "{markdown}");
        // While expanding it is observed as applied, like anything outside AWS.
        let inventory = &demo().inventory;
        let resource = in_data(
            EKS,
            "ClusterAuth",
            "data-auth",
            None,
            json!(["*"]),
            json!({ "clusterName": "data" }),
        );
        assert_eq!(
            plan::observed_at_provider(&resource, &[], inventory, None),
            Some(json!({ "clusterName": "data" }))
        );
    }

    #[test]
    fn what_aws_never_returns_is_listed_with_the_value_the_package_sets() {
        let key = in_data(
            "kms.aws.m.upbound.io",
            "Key",
            "secrets",
            Some("9f8e7d6c-5b4a-4c3d-9e2f-1a0b9c8d7e6f"),
            json!(["Observe"]),
            json!({
                "region": "eu-west-1",
                "deletionWindowInDays": 7,
            }),
        );
        let report = check_fixed(&demo(), vec![key]);
        let key = resource_of(&report, "secrets");
        // Nothing it sets is a difference; what it leaves out is another matter.
        assert!(
            key.differences
                .iter()
                .all(|difference| difference.rendered.is_null()),
            "{:?}",
            key.differences
        );
        assert_eq!(key.write_only.len(), 1);
        assert_eq!(
            key.write_only[0].path,
            "spec.forProvider.deletionWindowInDays"
        );
        let markdown = report.markdown();
        assert!(
            markdown.contains("### Set by the package, cannot be read back from AWS"),
            "{markdown}"
        );
        assert!(
            markdown.contains(
                "| `Key` | `spec.forProvider.deletionWindowInDays` | 1 | `7` | nothing |"
            ),
            "{markdown}"
        );
        let json = serde_json::to_value(key).unwrap();
        assert_eq!(json["writeOnly"][0]["rendered"], 7);
    }

    #[test]
    fn the_providers_tags_are_not_compared_and_their_rewrite_is_counted() {
        let cluster = |name: &str| {
            in_data(
                EKS,
                "Cluster",
                name,
                Some("data"),
                json!(["Observe"]),
                json!({
                    "region": "eu-west-1",
                    "version": "1.32",
                    "tags": {
                        "Name": "data",
                        "cost-center": "data-platform",
                        "environment": "prod",
                        "hops.ops.com.ai/ekscluster": "data",
                        "hops.ops.com.ai/managed": "true",
                    },
                }),
            )
        };
        // The live cluster was `data`, under provider config `data-prod`.
        let report = check_fixed(&demo(), vec![cluster("data-cluster")]);
        let found = resource_of(&report, "data-cluster");
        // The fields it leaves out are differences; no tag is one.
        assert!(
            found
                .differences
                .iter()
                .all(|difference| !difference.path.contains("tags")),
            "{:?}",
            found.differences
        );
        let rewrites: Vec<(&str, &str)> = found
            .provider_tags
            .iter()
            .map(|tag| (tag.key.as_str(), tag.would_write.as_str()))
            .collect();
        assert_eq!(rewrites, [("crossplane-name", "data-cluster")]);
        let markdown = report.markdown();
        assert!(
            markdown.contains("### The provider's own tags"),
            "{markdown}"
        );
        assert!(
            markdown.contains("1 live resources already carry one of them with another value than would be written, and would have it rewritten. For example Cluster `data-cluster`: `crossplane-name` is `\"data\"` and would become `data-cluster`."),
            "{markdown}"
        );
        // A resource the tagger would tag alike keeps its tags: the statement
        // stays, with no count.
        let report = check_fixed(&demo(), vec![cluster("data")]);
        assert_eq!(resource_of(&report, "data").provider_tags, Vec::new());
        let markdown = report.markdown();
        assert!(markdown.contains("No live resource the plan imports carries one of them with another value than would be written."));
    }

    #[test]
    fn references_are_resolved_before_a_resource_is_identified_and_compared() {
        let observe = json!(["Observe"]);
        let mut account = managed(
            "Account",
            "log-archive",
            Some("222222222222"),
            observe.clone(),
            json!({
                "name": "Log Archive",
                // Not a reference the provider resolves: it stays, with the reason.
                "parentIdRef": { "name": "ou-security" },
            }),
        );
        let network = managed(
            "Account",
            "network",
            Some("444444444444"),
            observe.clone(),
            json!({ "name": "Network" }),
        );
        account["spec"]["initProvider"] = json!({ "email": "someone-else@acme.example" });
        let delegated = |account: &str| {
            // The provider derives this identifier from fields, one of them a reference.
            managed(
                "DelegatedAdministrator",
                &format!("delegated-{account}"),
                None,
                observe.clone(),
                json!({
                    "servicePrincipal": "ipam.amazonaws.com",
                    "accountIdRef": { "name": account },
                }),
            )
        };
        let resources = vec![
            account,
            network,
            delegated("network"),
            delegated("log-archive"),
            delegated("nobody"),
        ];
        let report = check_fixed(&demo_scan(), resources);
        let named = |name: &str| {
            report.xrs[0]
                .resources
                .iter()
                .find(|resource| resource.name == name)
                .unwrap()
        };

        // Resolved, identified, found live and compared, with no external name rendered.
        let found = named("delegated-network");
        assert_eq!(
            found.external_name.as_deref(),
            Some("444444444444/ipam.amazonaws.com")
        );
        assert_eq!(
            (found.status, found.differences.len()),
            (Status::AdoptedExact, 0)
        );
        assert_eq!(
            found.live.as_ref().unwrap().kind,
            "organizations:delegated-administrator"
        );
        // Resolved to an account that is not a delegated administrator.
        let other = named("delegated-log-archive");
        assert_eq!(
            other.external_name.as_deref(),
            Some("222222222222/ipam.amazonaws.com")
        );
        assert_eq!(other.status, Status::WouldCreate);
        // Not resolvable, so not identifiable; the reason travels with it.
        let lost = named("delegated-nobody");
        assert_eq!(
            (lost.status, lost.external_name.as_deref()),
            (Status::CouldNotCheck, None)
        );
        assert!(
            lost.detail.contains("`accountId` is not set"),
            "{}",
            lost.detail
        );
        assert!(lost.detail.contains("`spec.forProvider.accountIdRef` is unresolved: no Account named `nobody` was rendered"), "{}", lost.detail);

        let account = named("log-archive");
        assert_eq!(account.status, Status::AdoptedWithDifferences);
        let found: Vec<(&str, Why)> = account
            .differences
            .iter()
            .map(|d| (d.path.as_str(), d.why))
            .collect();
        assert_eq!(
            found,
            [
                ("spec.forProvider.parentIdRef", Why::Reference),
                ("spec.initProvider.email", Why::Differs)
            ]
        );
        assert!(account.differences[0]
            .note
            .as_deref()
            .unwrap()
            .contains("no resolver for it is known"));
        assert_eq!(
            account.differences[1].live,
            Some(json!("aws+logs@acme.example"))
        );
    }

    #[test]
    fn a_provider_config_named_like_a_member_account_proves_nothing() {
        let mut scan = demo_scan();
        scan.manifests[0].document["spec"]["providerConfigRef"]["name"] = json!("log-archive");
        let mut resources = every_outcome();
        for resource in &mut resources {
            resource["spec"]["providerConfigRef"] =
                json!({ "name": "log-archive", "kind": "ProviderConfig" });
        }
        // One that uses another provider config is judged as ever.
        resources[1]["spec"]["providerConfigRef"]["name"] = json!("default");
        let report = check_fixed(&scan, resources);
        assert_eq!(status_of(&report, "ou-security"), Status::AdoptedExact);
        let organization = report.xrs[0]
            .resources
            .iter()
            .find(|resource| resource.name == "acme")
            .unwrap();
        assert_eq!(organization.status, Status::CouldNotCheck);
        assert_eq!(
            organization.detail,
            "which account it is in is not known: provider config `log-archive` is the Foundation's own and also the one the Foundation creates for member account 222222222222"
        );
        assert_eq!(report.headline.exact, 1);
    }

    #[test]
    fn the_three_figures_add_up() {
        let report = check_fixed(&demo_scan(), every_outcome());
        let headline = &report.headline;
        assert_eq!(
            (headline.modeled, headline.adopted, headline.exact),
            (44, 43, 2)
        );
        assert_eq!(
            headline.adopted,
            headline.exact + headline.not_exact + headline.not_imported
        );
        assert_eq!(headline.not_imported, report.adopted_but_not_imported.len());
    }

    #[test]
    fn what_was_not_imported_says_which_xr_and_why() {
        let scan = demo_scan();
        // Nothing of the kind rendered at all: a gate, or no resource for it.
        let report = check_fixed(
            &scan,
            every_outcome()
                .into_iter()
                .filter(|resource| resource["kind"] != "OrganizationalUnit")
                .collect(),
        );
        let unit = report
            .adopted_but_not_imported
            .iter()
            .find(|missing| missing.live.kind == "organizations:organizational-unit")
            .unwrap();
        assert_eq!(
            (unit.xr.as_str(), unit.path.as_str()),
            ("Foundation/acme", "spec.organizationalUnits")
        );
        assert!(
            unit.reason
                .contains("rendered no OrganizationalUnit.organizations.aws.m.upbound.io"),
            "{}",
            unit.reason
        );
        assert!(
            unit.reason
                .contains("(2 of its resources could not be checked"),
            "{}",
            unit.reason
        );

        // Rendered, but without an external name.
        let mut resources = every_outcome();
        resources[1]["metadata"]["annotations"]["crossplane.io/external-name"] = Value::Null;
        let report = check_fixed(&scan, resources);
        let unit = report
            .adopted_but_not_imported
            .iter()
            .find(|missing| missing.live.kind == "organizations:organizational-unit")
            .unwrap();
        assert!(
            unit.reason
                .contains("1 without an external name, which the provider could not find"),
            "{}",
            unit.reason
        );

        // A ledger kind no registered managed resource kind imports.
        let mut ledger = crate::commands::scan::core::Ledger::default();
        ledger.adopted(
            crate::commands::scan::core::Resource::new("test:thing", "t-1"),
            "Foundation/acme",
            "spec.things",
        );
        let report = plan::report(check_fixed(&scan, every_outcome()).xrs, &ledger);
        assert_eq!(
            report.adopted_but_not_imported[0].reason,
            "no managed resource kind is registered as importing test:thing, so the check cannot tell whether Foundation/acme renders one (of its 9 managed resources, 2 could not be checked and 0 would not be found)"
        );

        // The XR that adopted it was not rendered.
        let report = check_with(
            &scan,
            &Packages::default(),
            &FakeRenderer::new(|_: &Value, _: &BTreeMap<String, Value>| Err("unused".to_string())),
            &|_| false,
        );
        assert!(report.adopted_but_not_imported[0]
            .reason
            .contains("is not among the XRs this check rendered"));
    }

    #[test]
    fn the_scan_report_carries_the_plan_only_when_there_is_one() {
        use crate::commands::scan::{report, write_output};
        let mut result = demo_scan();
        assert!(report::markdown(&result).contains("Not yet checked"));
        assert_eq!(report::json(&result)["summary"]["planChecked"], false);
        assert_eq!(report::json(&result)["plan"], Value::Null);

        result.plan = Some(check_fixed(&result, every_outcome()));
        let markdown = report::markdown(&result);
        assert!(!markdown.contains("Not yet checked"));
        assert!(
            markdown.contains(
                "### Plan check\n\nOf 44 live resources of kinds Hops models, the scan adopted 43"
            ),
            "{markdown}"
        );
        assert!(markdown.contains("| Proven: its rendered import plans no change | 2 |"));
        // The findings are in plan.md, not repeated here.
        assert!(!markdown.contains("### Differences"));
        let json = report::json(&result);
        assert_eq!(json["summary"]["planChecked"], true);
        assert_eq!(json["plan"]["headline"]["exact"], 2);
        assert_eq!(
            json["plan"]["adoptedButNotImported"][0]["xr"],
            "Foundation/acme"
        );

        let dir = temp_dir();
        write_output(&dir.join("with"), &result).unwrap();
        assert!(std::fs::read_to_string(dir.join("with/report/plan.md"))
            .unwrap()
            .contains("### Differences"));
        result.plan = None;
        write_output(&dir.join("without"), &result).unwrap();
        assert!(!dir.join("without/report/plan.md").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn asking_for_a_plan_without_packages_fails_before_anything_is_read() {
        use crate::commands::scan::{run, ScanArgs};
        let dir = temp_dir();
        let args = |packages_dir: Option<PathBuf>| ScanArgs {
            output: dir.join("out"),
            profile: None,
            regions: Vec::new(),
            member_role: None,
            account_profiles: Vec::new(),
            record: None,
            replay: None,
            demo: true,
            only: Vec::new(),
            concurrency: 1,
            name: Some("acme".to_string()),
            namespace: Some("default".to_string()),
            provider_config: Some("default".to_string()),
            plan: true,
            packages_dir,
            packages: Vec::new(),
            terraform_state: Vec::new(),
            pricing: None,
        };
        let error = run(&args(None)).unwrap_err().to_string();
        assert!(error.contains("--plan needs the Hops packages"), "{error}");
        let error = run(&args(Some(dir.join("missing"))))
            .unwrap_err()
            .to_string();
        assert!(error.contains("does not exist"), "{error}");
        // Nothing was scanned or written on the way to either error.
        assert!(!dir.join("out").exists());
        std::fs::remove_dir_all(dir).unwrap();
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
        let xr: Value =
            serde_yaml::from_str(include_str!("fixtures/foundation-acme.xr.yaml")).unwrap();
        let packages =
            Packages::discover_with(Some(&packages_dir()), &package_overrides()).unwrap();
        let package = packages.find(&xr).unwrap().expect("the foundation package");
        let renderer = CrossplaneRender::new().unwrap();

        let started = Instant::now();
        let rendered = renderer.render(package, &xr, &[]).unwrap();
        println!("one crossplane render: {:.1?}", started.elapsed());

        let expected = parse_output(
            include_str!("fixtures/foundation-acme-first-pass.up.yaml"),
            &xr,
        )
        .unwrap();
        assert_eq!(
            rendered.resources.len(),
            1,
            "first layer: the Organization XR"
        );
        assert_eq!(
            without_transition_times(rendered.xr),
            without_transition_times(expected.xr)
        );
        assert_eq!(rendered.resources, expected.resources);
    }

    /// The driver feeds an XR's own status back only to packages whose
    /// templates may read it. This lists the ones that may (the plan stays
    /// right either way; each of their XRs costs a render pass more).
    #[test]
    #[ignore = "needs the Hops packages"]
    fn which_packages_may_read_their_own_status() {
        let packages =
            Packages::discover_with(Some(&packages_dir()), &package_overrides()).unwrap();
        for kind in ["Foundation", "Organization", "Account"] {
            let xr = json!({ "apiVersion": "aws.hops.ops.com.ai/v1alpha1", "kind": kind });
            let package = packages
                .find(&xr)
                .unwrap()
                .unwrap_or_else(|| panic!("no package for {kind}"));
            println!(
                "{kind}: {} reads its own status: {}",
                package.root.display(),
                package.reads_own_status
            );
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
            regions = synth::DEMO_REGIONS
                .iter()
                .map(|region| region.to_string())
                .collect();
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
                assert!(
                    Path::new(dir).is_dir(),
                    "HOPS_SCAN_REPLAY {dir} is not a directory"
                );
                scan(
                    &crate::commands::scan::aws::ReplayAws::new(PathBuf::from(dir)),
                    &options,
                )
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
        let report = Checker::new(Some(&packages_dir()), &package_overrides())
            .unwrap()
            .check(&result);
        let elapsed = started.elapsed();
        println!("{}", report.markdown());
        println!(
            "plan check: {elapsed:.1?} for {} render passes",
            report.totals.render_passes
        );
        if let Ok(out) = std::env::var("HOPS_PLAN_OUT") {
            std::fs::create_dir_all(&out).unwrap();
            std::fs::write(Path::new(&out).join("plan.md"), report.markdown()).unwrap();
            std::fs::write(
                Path::new(&out).join("plan.json"),
                serde_json::to_string_pretty(&report).unwrap(),
            )
            .unwrap();
        }
        assert_eq!(
            report.xrs.len(),
            result.manifests.len(),
            "every generated XR is in the plan"
        );
    }
}
