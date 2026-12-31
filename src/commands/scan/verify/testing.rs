//! What a domain's tests of its kinds need. Test-only.
//!
//! Two patterns; `live/organization.rs` has one test of each to copy.
//!
//! Without Docker (most of your tests): a scan result in, a `Live` out.
//!
//! ```ignore
//! let result = demo();                       // or scan your own MemoryAws
//! let live = subnet(&result.inventory, "subnet-0a110001puba", &rendered).unwrap();
//! assert_eq!(live.at_provider["cidrBlock"], "10.11.0.0/20");
//! ```
//!
//! With Docker, `crossplane` and the packages (`#[ignore]`): render the
//! generated XRs of your kinds and look at what the check made of them.
//!
//! ```ignore
//! let report = plan_of(&demo(), &["Network"]);
//! for resource in under(&report, "Network") { ... resource.status ... }
//! ```
//!
//! Where the packages come from, for the Docker tests:
//! - `HOPS_PACKAGES_DIR`: directory holding one checkout per package;
//!   default: `xrs/aws` next to an ancestor of this crate;
//! - `HOPS_PACKAGE_OVERRIDES`: colon-separated package checkouts that
//!   replace, kind by kind, the ones above (an unreleased branch's worktree).
//!
//! ```text
//! HOPS_PACKAGES_DIR=<dir> HOPS_PACKAGE_OVERRIDES=<dir>:<dir> \
//!   cargo test --bin hops-cli scan::verify::live::network -- --ignored --nocapture
//! ```

use super::compare::{Difference, Why};
pub use super::plan::{PlanReport, ResourcePlan, Status};
use super::{check_with, Checker};
use crate::commands::scan::{scan, synth, ScanOptions, ScanResult};
use std::path::{Path, PathBuf};

fn demo_only(only: &[&str]) -> ScanResult {
    let options = ScanOptions {
        name: "acme",
        namespace: "default",
        provider_config: "default",
        regions: synth::DEMO_REGIONS
            .iter()
            .map(|region| region.to_string())
            .collect(),
        only: only.iter().map(|name| name.to_string()).collect(),
    };
    scan(&synth::acme(), &options).expect("the demo organization scans")
}

/// The demo organization, every domain, as `hops scan --demo` scans it.
pub fn demo() -> ScanResult {
    demo_only(&[])
}

/// The demo organization with only the organization scanned: the Foundation
/// holds the organization, its units and accounts, and nothing else.
pub fn demo_organization() -> ScanResult {
    // The organization is always scanned; naming no real domain leaves it alone.
    demo_only(&["organization alone"])
}

pub fn packages_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("HOPS_PACKAGES_DIR") {
        return PathBuf::from(dir);
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .map(|ancestor| ancestor.join("xrs/aws"))
        .find(|candidate| candidate.is_dir())
        .expect("set HOPS_PACKAGES_DIR to the directory holding the Hops packages")
}

pub fn package_overrides() -> Vec<PathBuf> {
    std::env::var("HOPS_PACKAGE_OVERRIDES")
        .unwrap_or_default()
        .split(':')
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .collect()
}

/// The plan of the generated XRs of these kinds (`&["Network"]`,
/// `&["Foundation"]`), rendered with the packages the environment names.
/// The headline and the ledger lists still cover the whole scan, so assert
/// on the resources, not on the totals. Needs Docker and `crossplane`.
pub fn plan_of(result: &ScanResult, xr_kinds: &[&str]) -> PlanReport {
    let checker = Checker::new(Some(&packages_dir()), &package_overrides())
        .expect("crossplane, Docker and the packages");
    check_with(result, &checker.packages, &checker.renderer, &|xr| {
        xr_kinds.contains(&xr["kind"].as_str().unwrap_or_default())
    })
}

/// What is known to differ of a resource: its differences but for the fields
/// it leaves out that the scan does not read. Those say what the scan has
/// yet to read; they do not say that an import is wrong.
pub fn known_differences(resource: &ResourcePlan) -> Vec<&Difference> {
    let unread =
        |difference: &&Difference| difference.why == Why::NotRead && difference.rendered.is_null();
    resource
        .differences
        .iter()
        .filter(|difference| !unread(difference))
        .collect()
}

/// The managed resources composed under XRs of `xr_kind`, at any depth:
/// `under(&report, "IdentityCenter")` finds the ones below
/// `Foundation/acme > IdentityCenter/acme-identity-center`.
pub fn under<'r>(report: &'r PlanReport, xr_kind: &str) -> Vec<&'r ResourcePlan> {
    let prefix = format!("{xr_kind}/");
    report
        .xrs
        .iter()
        .flat_map(|xr| &xr.resources)
        .filter(|resource| {
            resource
                .owner
                .split(" > ")
                .any(|owner| owner.starts_with(&prefix))
        })
        .collect()
}
