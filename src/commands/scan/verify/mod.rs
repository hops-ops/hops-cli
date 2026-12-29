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
//! A managed resource kind is checked once its domain's file under `live/`
//! has an entry for it: one function and one line. `live/mod.rs` says how,
//! and `testing.rs` has the helpers to test it.

mod compare;
mod expand;
mod live;
mod packages;
mod plan;
mod render;
#[cfg(test)]
pub(crate) mod testing;

use self::expand::{Driver, MAX_PASSES};
use self::packages::Packages;
pub use self::plan::PlanReport;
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
}

/// The plan of the generated XRs `keep` accepts.
fn check_with(
    result: &ScanResult,
    packages: &Packages,
    renderer: &dyn Renderer,
    keep: &dyn Fn(&serde_json::Value) -> bool,
) -> PlanReport {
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
        .filter(|manifest| keep(&manifest.document))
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
    use super::testing::{demo_organization as demo_scan, package_overrides, packages_dir};
    use crate::commands::scan::{scan, synth, ScanOptions};
    use serde_json::{json, Value};
    use std::collections::BTreeMap;
    use std::time::Instant;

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
            .any(|missing| missing.live.kind == "organizations:delegated-administrator"));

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

        let report = check_with(&result, &packages, &renderer, &|_| true);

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
        let report = check_with(&result, &packages, &renderer, &|_| true);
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
            "Of 19 live resources of kinds Hops models, the scan adopted 15 (wrote an import), and 2 of those are proven to plan no change once rendered: 10.5% of the 19.",
            "| Adopted, but its rendered import is not exact | 2 |",
            "| Adopted, but nothing rendered is known to import it | 11 |",
            "| Adopted, with differences | 1 |",
            "| `Foundation/acme` | `foundation/acme.yaml` | 9 | 3 | 0 |",
            "### Not observe-only",
            "- 1 `Account`, for example `audit` in Foundation/acme: managementPolicies is [*]",
            "### Imports nothing the scan saw",
            "- 1 `DelegatedAdministrator`, for example `delegated-admin-0` in Foundation/acme: renders no external name, so what it would import is unknown",
            "| organizations:account | `Foundation/acme` | 6 | `444444444444` (Network) at `spec.accounts` | Foundation/acme rendered 4 Account.organizations.aws.m.upbound.io, none of them with this id |",
            "| organizations:delegated-administrator | `Foundation/acme` | 1 | `444444444444/ipam.amazonaws.com` at `spec.delegatedAdministrators` | no managed resource kind is registered as importing organizations:delegated-administrator, so the check cannot tell whether Foundation/acme renders one (of its 9 managed resources, 1 could not be checked and 1 have no external name) |",
            "| `Account` | `spec.forProvider.name` | 1 | `log-archive` | `\"log-archive\"` | `\"Log Archive\"` |",
            "| `Account` | `spec.forProvider.tags[hops.ops.com.ai/managed]` | 1 | `log-archive` | `\"true\"` | not read by the scan |",
            "- `Policy.organizations.aws.m.upbound.io`: 1",
            "- 1 `Object` (`acme-pc-audit`): managementPolicies is [*]; it writes to a cluster, not to AWS",
            "### Adopted by the scan, imported by nothing",
            "| organizations:account | `Foundation/acme` | 1 | `111111111111` (Management), by `Account/management` | out of scope |",
        ] {
            assert!(markdown.contains(expected), "missing `{expected}` in:\n{markdown}");
        }

        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["headline"]["exact"], 2);
        assert_eq!(json["xrs"][0]["resources"][2]["status"], "adopted-with-differences");
        assert_eq!(json["xrs"][0]["resources"][2]["differences"][0]["why"], "differs");
        assert_eq!(json["xrs"][0]["resources"][2]["live"]["id"], "222222222222");
    }

    #[test]
    fn the_three_figures_add_up() {
        let report = check_fixed(&demo_scan(), every_outcome());
        let headline = &report.headline;
        assert_eq!((headline.modeled, headline.adopted, headline.exact), (19, 15, 2));
        assert_eq!(headline.adopted, headline.exact + headline.not_exact + headline.not_imported);
        assert_eq!(headline.not_imported, report.adopted_but_not_imported.len());
    }

    #[test]
    fn what_was_not_imported_says_which_xr_and_why() {
        let scan = demo_scan();
        // Nothing of the kind rendered at all: a gate, or no resource for it.
        let report = check_fixed(&scan, every_outcome().into_iter().filter(|resource| resource["kind"] != "OrganizationalUnit").collect());
        let unit = report
            .adopted_but_not_imported
            .iter()
            .find(|missing| missing.live.kind == "organizations:organizational-unit")
            .unwrap();
        assert_eq!((unit.xr.as_str(), unit.path.as_str()), ("Foundation/acme", "spec.organizationalUnits"));
        assert!(unit.reason.contains("rendered no OrganizationalUnit.organizations.aws.m.upbound.io"), "{}", unit.reason);
        assert!(unit.reason.contains("(1 of its resources could not be checked"), "{}", unit.reason);

        // Rendered, but without an external name.
        let mut resources = every_outcome();
        resources[1]["metadata"]["annotations"]["crossplane.io/external-name"] = Value::Null;
        let report = check_fixed(&scan, resources);
        let unit = report
            .adopted_but_not_imported
            .iter()
            .find(|missing| missing.live.kind == "organizations:organizational-unit")
            .unwrap();
        assert!(unit.reason.contains("without an external name (1 of them)"), "{}", unit.reason);

        // The XR that adopted it was not rendered.
        let report = check_with(&scan, &Packages::default(), &FakeRenderer::new(|_: &Value, _: &BTreeMap<String, Value>| Err("unused".to_string())), &|_| false);
        assert!(report.adopted_but_not_imported[0].reason.contains("is not among the XRs this check rendered"));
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
        assert!(markdown.contains("### Plan check\n\nOf 19 live resources of kinds Hops models, the scan adopted 15"), "{markdown}");
        assert!(markdown.contains("| Proven: its rendered import plans no change | 2 |"));
        // The findings are in plan.md, not repeated here.
        assert!(!markdown.contains("### Differences"));
        let json = report::json(&result);
        assert_eq!(json["summary"]["planChecked"], true);
        assert_eq!(json["plan"]["headline"]["exact"], 2);
        assert_eq!(json["plan"]["adoptedButNotImported"][0]["xr"], "Foundation/acme");

        let dir = temp_dir();
        write_output(&dir.join("with"), &result).unwrap();
        assert!(std::fs::read_to_string(dir.join("with/report/plan.md")).unwrap().contains("### Differences"));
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
            name: "acme".to_string(),
            namespace: "default".to_string(),
            provider_config: "default".to_string(),
            plan: true,
            packages_dir,
            packages: Vec::new(),
        };
        let error = run(&args(None)).unwrap_err().to_string();
        assert!(error.contains("--plan needs the Hops packages"), "{error}");
        let error = run(&args(Some(dir.join("missing")))).unwrap_err().to_string();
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
        let xr: Value = serde_yaml::from_str(include_str!("fixtures/foundation-acme.xr.yaml")).unwrap();
        let packages = Packages::discover_with(Some(&packages_dir()), &package_overrides()).unwrap();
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
        let packages = Packages::discover_with(Some(&packages_dir()), &package_overrides()).unwrap();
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
        let report = Checker::new(Some(&packages_dir()), &package_overrides()).unwrap().check(&result);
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
