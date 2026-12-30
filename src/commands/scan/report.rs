//! The human and machine readable account of one scan.
//!
//! The report states only what the scan measured. Anything not measured yet
//! (a domain that is not scanned, the plan check, the score) is named as such
//! instead of being shown as a number.

use super::core::{Disposition, Entry};
use super::domains;
use super::pricing;
use super::requirements;
use super::tfstate;
use super::ScanResult;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// The pricing template a scan without `--pricing` writes next to the report.
pub const PRICING_TEMPLATE: &str = "pricing.example.yaml";

/// Share of resources Hops models that the scan wrote an import for.
/// `None` when there is nothing to take a share of.
pub fn adoption_percent(adopted: usize, misfit: usize) -> Option<f64> {
    let modelled = adopted + misfit;
    (modelled > 0).then(|| adopted as f64 * 100.0 / modelled as f64)
}

fn by_kind(entries: &[Entry]) -> BTreeMap<&str, (usize, usize, usize)> {
    let mut kinds: BTreeMap<&str, (usize, usize, usize)> = BTreeMap::new();
    for entry in entries {
        let counts = kinds.entry(entry.resource.kind.as_str()).or_default();
        match entry.disposition {
            Disposition::Adopted { .. } => counts.0 += 1,
            Disposition::Misfit { .. } => counts.1 += 1,
            Disposition::OutOfScope { .. } => counts.2 += 1,
        }
    }
    kinds
}

/// Id, name and where it lives, so two resources with the same id in
/// different accounts or regions can be told apart.
fn label(entry: &Entry) -> String {
    let resource = &entry.resource;
    let mut label = format!("`{}`", resource.id);
    if let Some(name) = &resource.name {
        label.push_str(&format!(" ({name})"));
    }
    let place: Vec<&str> = [resource.account.as_deref(), resource.region.as_deref()]
        .into_iter()
        .flatten()
        .collect();
    if !place.is_empty() {
        label.push_str(&format!(" in {}", place.join(" ")));
    }
    label
}

pub fn markdown(result: &ScanResult) -> String {
    let (adopted, misfit, out_of_scope) = result.ledger.counts();
    let mut md = String::new();
    let _ = writeln!(md, "# Hops scan report\n");
    let _ = writeln!(md, "Scanned as `{}`.", result.inventory.caller.arn);
    if result.inventory.organization.present {
        let _ = writeln!(md, "Organization `{}`.", result.inventory.organization.id);
    } else {
        let _ = writeln!(md, "No AWS organization was readable with these credentials.");
    }

    let _ = writeln!(md, "\n## Result\n");
    match adoption_percent(adopted, misfit) {
        Some(percent) => {
            let _ = writeln!(
                md,
                "{adopted} of {} resources Hops models were written as observe-only imports ({percent:.1}%). {misfit} did not fit. {out_of_scope} more were seen and left out of scope.",
                adopted + misfit
            );
        }
        None => {
            let _ = writeln!(md, "The scan found no resources Hops models.");
        }
    }
    match &result.plan {
        Some(plan) => {
            let _ = writeln!(md, "\n{}", plan.summary_markdown().trim_end());
        }
        None => {
            let _ = writeln!(
                md,
                "\nNot yet checked: whether each import shows zero planned change once rendered. Treat the figure above as \"an import was written\", not \"the import is exact\"."
            );
        }
    }

    let _ = writeln!(md, "\n| Kind | Adopted | Did not fit | Out of scope |");
    let _ = writeln!(md, "|---|---:|---:|---:|");
    for (kind, (a, m, o)) in by_kind(&result.ledger.entries) {
        let _ = writeln!(md, "| {kind} | {a} | {m} | {o} |");
    }

    let _ = writeln!(md, "\n## What this scan covers\n");
    for (what, scanned) in domains::coverage() {
        let state = if scanned { "scanned" } else { "not scanned yet" };
        let _ = writeln!(md, "- {what}: {state}");
    }
    match &result.terraform {
        Some(terraform) => {
            let _ = writeln!(md, "- Terraform state: {} read", tfstate::files(terraform.files.len()));
        }
        None => {
            let _ = writeln!(md, "- Terraform state: not read yet");
        }
    }
    match &result.pricing {
        Some(_) => {
            let _ = writeln!(md, "- Price to move to managed mode: set from the pricing file given; see the end of this report");
        }
        None => {
            let _ = writeln!(md, "- Price to move to managed mode: not set, no pricing file was given; see the end of this report");
        }
    }
    let _ = writeln!(
        md,
        "\nThe scan only reads. It is able to make {} AWS operations, all of them reads; any other operation is refused before it runs.",
        // Distinct: two domains may both read with the same operation.
        domains::operations().collect::<BTreeSet<_>>().len()
    );

    if domains::security::SCANNED {
        let _ = writeln!(md, "\n{}", domains::security::score(&result.inventory).markdown().trim_end());
    }

    if let Some(terraform) = &result.terraform {
        let _ = writeln!(md, "\n{}", terraform.summary_markdown().trim_end());
    }

    if !result.notes.is_empty() {
        let _ = writeln!(md, "\n## Notes\n");
        let _ = writeln!(md, "What to know before applying the generated manifests that is not the fate of one resource.\n");
        for note in &result.notes {
            let _ = writeln!(md, "- {note}");
        }
    }

    let noted: Vec<(&Entry, &String)> =
        result.ledger.entries.iter().filter_map(|entry| Some((entry, entry.note.as_ref()?))).collect();
    if !noted.is_empty() {
        let _ = writeln!(md, "\n## Adopted, and worth a look\n");
        let _ = writeln!(md, "Written as imports like the rest. Before you let Hops manage them, decide whether you still want them.\n");
        for (entry, note) in noted {
            let _ = writeln!(md, "- {} {}: {note}", entry.resource.kind, label(entry));
        }
    }

    let misfits: Vec<&Entry> = result
        .ledger
        .entries
        .iter()
        .filter(|entry| matches!(entry.disposition, Disposition::Misfit { .. }))
        .collect();
    if !misfits.is_empty() {
        let _ = writeln!(md, "\n## Did not fit\n");
        for entry in misfits {
            if let Disposition::Misfit { reason } = &entry.disposition {
                let _ = writeln!(md, "- {} {}: {reason}", entry.resource.kind, label(entry));
            }
        }
    }

    let skipped: Vec<&Entry> = result
        .ledger
        .entries
        .iter()
        .filter(|entry| matches!(entry.disposition, Disposition::OutOfScope { .. }))
        .collect();
    if !skipped.is_empty() {
        let _ = writeln!(md, "\n## Out of scope\n");
        for entry in skipped {
            if let Disposition::OutOfScope { reason } = &entry.disposition {
                let _ = writeln!(md, "- {} {}: {reason}", entry.resource.kind, label(entry));
            }
        }
    }

    if !result.unread.is_empty() {
        let _ = writeln!(md, "\n## Could not read\n");
        let _ = writeln!(
            md,
            "These reads got no answer, so whatever they would have shown is missing from everything above.\n"
        );
        for unread in &result.unread {
            let _ = writeln!(md, "- `{}`: {} {}", unread.call, unread.code, unread.message);
        }
    }

    if !result.ledger.errors.is_empty() {
        let _ = writeln!(md, "\n## Scanner errors\n");
        for error in &result.ledger.errors {
            let _ = writeln!(md, "- {error}");
        }
    }

    let _ = writeln!(md, "\n## Files\n");
    for manifest in &result.manifests {
        let _ = writeln!(md, "- `{}`", manifest.path);
    }

    let _ = writeln!(md, "\n## What the files need installed\n");
    let _ = writeln!(md, "{}", requirements::markdown(result.requirements.as_ref(), &result.manifests).trim_end());

    let counted = pricing::Counted {
        adopted,
        files: result.manifests.len(),
        misfit,
        out_of_scope,
        unread: result.unread.len(),
    };
    let _ = writeln!(md, "\n{}", pricing::price(&result.ledger, result.pricing.as_ref()).markdown(&counted, PRICING_TEMPLATE).trim_end());
    md
}

pub fn json(result: &ScanResult) -> Value {
    let (adopted, misfit, out_of_scope) = result.ledger.counts();
    let kinds: BTreeMap<&str, Value> = by_kind(&result.ledger.entries)
        .into_iter()
        .map(|(kind, (a, m, o))| (kind, json!({ "adopted": a, "misfit": m, "outOfScope": o })))
        .collect();
    let mut report = json!({
        "caller": result.inventory.caller,
        "organization": result.inventory.organization.present.then_some(&result.inventory.organization.id),
        "summary": {
            "adopted": adopted,
            "misfit": misfit,
            "outOfScope": out_of_scope,
            "adoptionPercent": adoption_percent(adopted, misfit),
            "planChecked": result.plan.is_some(),
        },
        "plan": result.plan,
        // Null when no package was looked at (a scan without `--plan`).
        "requirements": result.requirements,
        // The units are always counted; rates, amounts and the total are
        // null when no pricing file was given.
        "price": pricing::price(&result.ledger, result.pricing.as_ref()),
        "kinds": kinds,
        "securityScore": domains::security::score(&result.inventory),
        "coverage": domains::coverage()
            .iter()
            .map(|(what, scanned)| json!({ "what": what, "scanned": scanned }))
            .collect::<Vec<_>>(),
        "notes": result.notes,
        "resources": result.ledger.entries,
        "unread": result.unread,
        "errors": result.ledger.errors,
        "files": result.manifests.iter().map(|manifest| &manifest.path).collect::<Vec<_>>(),
    });
    // Only with `--terraform-state`: without it the report is as it was.
    if let Some(terraform) = &result.terraform {
        report["terraformState"] = json!(terraform.summary());
    }
    report
}
