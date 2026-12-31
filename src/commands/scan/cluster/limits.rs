//! What a scan can say, before anything is applied, about an XR too large
//! for Crossplane to reconcile with its stock settings.
//!
//! Crossplane sends a composition function every resource the XR composes,
//! as observed and as desired so far, and takes every desired resource
//! back. Both messages have a limit. Measured on a kind cluster (Crossplane
//! v2.5.0, function-go-templating v0.12.3, function-auto-ready v0.7.5) with
//! an Identity Center of account assignments, before any provider observed
//! anything:
//! - a request of 4,584,096 bytes for 1,033 composed resources was refused
//!   by the function (`grpc: received message larger than max`), and one
//!   for 833 was not;
//! - with the functions' limit raised, an answer of 4,402,826 bytes for
//!   3,533 composed resources was refused by Crossplane, and one for 3,283
//!   was not.
//!
//! # Assumptions
//! - An XR composes at least one resource for each live resource the scan
//!   adopted into it: the count is a floor, and so is the estimate.
//! - A resource costs what an account assignment did. An observed resource
//!   costs more (its `status.atProvider` is sent too), which was not
//!   measured: the warning starts at half the limit for that reason.
//! - A Foundation composes one XR for its Identity Center, one for its
//!   IPAM, one for each network, and one for everything else it holds.

use crate::commands::scan::core::{Disposition, Ledger};
use std::collections::BTreeMap;

/// What a function accepts in one request unless started with another
/// `--max-recv-message-size`, and what Crossplane accepts in one answer.
const MESSAGE_LIMIT: usize = 4 * 1024 * 1024;
/// 4,584,096 bytes for 1,033 composed resources.
const REQUEST_BYTES_PER_RESOURCE: usize = 4_437;
/// 4,402,826 bytes for 3,533 composed resources.
const ANSWER_BYTES_PER_RESOURCE: usize = 1_246;

/// The XR that composes what the scan adopted at `path` of `xr`, and what
/// to call it.
fn composer(xr: &str, path: &str) -> String {
    if !xr.starts_with("Foundation/") {
        return format!("`{xr}`");
    }
    let section = path.strip_prefix("spec.").unwrap_or(path);
    let name = section.split(['.', '[']).next().unwrap_or_default();
    match name {
        "identityCenter" | "ipam" | "ramShares" => format!("`{xr}` (`spec.{name}`)"),
        // One XR for each: `networks[tools].vpc` is of `networks[tools]`.
        "networks" => format!(
            "`{xr}` (`spec.{}`)",
            section.split_inclusive(']').next().unwrap_or(section)
        ),
        _ => format!("`{xr}` (its organization, units and accounts)"),
    }
}

/// One note for each generated XR that would, by estimate, be too large to
/// reconcile with stock settings, or close to it.
pub fn notes(ledger: &Ledger) -> Vec<String> {
    let mut composed: BTreeMap<String, usize> = BTreeMap::new();
    for entry in &ledger.entries {
        if let Disposition::Adopted { xr, path } = &entry.disposition {
            *composed.entry(composer(xr, path)).or_default() += 1;
        }
    }
    let megabytes = |bytes: usize| format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0));
    composed
        .into_iter()
        .filter(|(_, count)| count * REQUEST_BYTES_PER_RESOURCE > MESSAGE_LIMIT / 2)
        .map(|(composer, count)| {
            let request = count * REQUEST_BYTES_PER_RESOURCE;
            let mut note = format!(
                "{composer} imports {count} resources that one XR composes. By estimate (about {:.1} kB for each resource, measured before any was observed, and a resource costs more once it is) Crossplane sends each composition function about {} for it, and a function accepts 4 MB unless told otherwise: ",
                REQUEST_BYTES_PER_RESOURCE as f64 / 1000.0,
                megabytes(request)
            );
            note.push_str(match request > MESSAGE_LIMIT {
                true => "the XR would not reconcile (`grpc: received message larger than max`).",
                false => "the XR may stop reconciling once its resources are observed.",
            });
            note.push_str(" Before applying, start every function its composition uses with a larger `--max-recv-message-size` (in MB), through the `DeploymentRuntimeConfig` the Functions name.");
            if count * ANSWER_BYTES_PER_RESOURCE > MESSAGE_LIMIT {
                let _ = std::fmt::Write::write_fmt(
                    &mut note,
                    format_args!(
                        " That is not enough here: a function's answer holds about {:.2} kB for each resource, about {} for this XR, and Crossplane itself accepts 4 MiB, with no setting for it in 2.5. About {} resources is the most one XR can compose.",
                        ANSWER_BYTES_PER_RESOURCE as f64 / 1000.0,
                        megabytes(count * ANSWER_BYTES_PER_RESOURCE),
                        MESSAGE_LIMIT / ANSWER_BYTES_PER_RESOURCE / 100 * 100
                    ),
                );
            }
            note
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scan::core::Resource;

    fn ledger(adopted: &[(&str, &str, usize)]) -> Ledger {
        let mut ledger = Ledger::default();
        for (xr, path, count) in adopted {
            for index in 0..*count {
                ledger.adopted(
                    Resource::new("made-up", &format!("{xr}-{path}-{index}")),
                    xr,
                    path,
                );
            }
        }
        ledger
    }

    #[test]
    fn an_xr_of_ordinary_size_gets_no_note() {
        // 472 resources are just under half the limit; the demo's largest XR has 49.
        assert_eq!(
            notes(&ledger(&[
                ("Foundation/acme", "spec.identityCenter.assignments", 472),
                ("Network/edge", "spec.subnets[a]", 30)
            ])),
            Vec::<String>::new()
        );
        assert_eq!(
            notes(&crate::commands::scan::verify::testing::demo().ledger),
            Vec::<String>::new()
        );
    }

    #[test]
    fn what_a_foundation_adopts_is_counted_by_the_xr_that_composes_it() {
        // 300 in each of two networks and 300 units are three XRs, none large;
        // the 500 of the Identity Center are one.
        let notes = notes(&ledger(&[
            (
                "Foundation/acme",
                "spec.networks[tools].vpc.externalName",
                300,
            ),
            (
                "Foundation/acme",
                "spec.networks[edge].subnets[a].externalName",
                300,
            ),
            ("Foundation/acme", "spec.organizationalUnits", 200),
            ("Foundation/acme", "spec.accounts", 100),
            ("Foundation/acme", "spec.identityCenter.groups", 100),
            ("Foundation/acme", "spec.identityCenter.assignments", 400),
        ]));
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].starts_with("`Foundation/acme` (`spec.identityCenter`) imports 500 resources that one XR composes. By estimate (about 4.4 kB for each resource"), "{}", notes[0]);
        assert!(notes[0].contains("about 2.1 MB for it, and a function accepts 4 MB unless told otherwise: the XR may stop reconciling once its resources are observed."), "{}", notes[0]);
        assert!(
            notes[0].contains("`--max-recv-message-size`") && !notes[0].contains("not enough"),
            "{}",
            notes[0]
        );
    }

    #[test]
    fn the_note_says_when_the_stock_limit_is_passed_and_when_no_setting_helps() {
        // What was measured: 833 composed resources fit a request, 1,033 did not.
        let over = notes(&ledger(&[
            ("Foundation/acme", "spec.identityCenter.assignments", 1_033),
            ("Network/big", "spec.subnets[a]", 833),
        ]));
        assert_eq!(over.len(), 2);
        assert!(
            over[0].contains("about 4.4 MB for it")
                && over[0].contains("the XR would not reconcile"),
            "{}",
            over[0]
        );
        assert!(!over[0].contains("not enough"), "{}", over[0]);
        assert!(
            over[1].starts_with("`Network/big` imports 833 resources")
                && over[1].contains("may stop reconciling"),
            "{}",
            over[1]
        );

        // And 3,283 fit an answer where 3,533 did not.
        let fits = notes(&ledger(&[(
            "Foundation/acme",
            "spec.identityCenter.assignments",
            3_283,
        )]));
        assert!(!fits[0].contains("not enough"), "{}", fits[0]);
        let beyond = notes(&ledger(&[(
            "Foundation/acme",
            "spec.identityCenter.assignments",
            3_533,
        )]));
        assert!(
            beyond[0].ends_with("That is not enough here: a function's answer holds about 1.25 kB for each resource, about 4.2 MB for this XR, and Crossplane itself accepts 4 MiB, with no setting for it in 2.5. About 3300 resources is the most one XR can compose."),
            "{}",
            beyond[0]
        );
    }
}
