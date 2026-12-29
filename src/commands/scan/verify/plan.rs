//! The plan: every managed resource the generated XRs would compose, judged
//! against the live resource it imports, and the headline number that
//! follows from it.

use super::compare::{differences, Difference, Why};
use super::expand::{label, Composed, Expansion};
use super::live::{importers_of, kind_of, Live};
use super::packages::group_of;
use super::render::RESOURCE_NAME_ANNOTATION;
use crate::commands::scan::core::{Disposition, Ledger, Resource};
use crate::commands::scan::domains::Inventory;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt::Write as _;

const EXTERNAL_NAME_ANNOTATION: &str = "crossplane.io/external-name";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    /// Observe-only, imports a live resource, and nothing it sets differs.
    AdoptedExact,
    /// Observe-only and imports a live resource, but not every field it
    /// sets is known to equal the live value.
    AdoptedWithDifferences,
    /// Not a resource of an AWS provider (a Kubernetes object, a Helm
    /// release): it writes to a cluster, which this check cannot see.
    OutsideAws,
    /// An AWS kind with no entry in the registry yet.
    CouldNotCheck,
    /// Renders no external name, so this check cannot tell what it would
    /// import. Some provider kinds derive their identity from the fields
    /// they are given and need none; which do is not modelled here.
    NoExternalName,
    /// Its external name is not a live resource the scan saw. With `Create`
    /// allowed it would make one; observe-only, it would never become ready.
    WouldCreate,
    /// `managementPolicies` is not exactly `["Observe"]`: applying it could
    /// write to AWS.
    NotObserveOnly,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourcePlan {
    /// The XRs that compose it, outermost first: `Foundation/acme > Organization/acme`.
    pub owner: String,
    pub api_version: String,
    pub kind: String,
    pub name: String,
    pub resource_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_name: Option<String>,
    pub management_policies: Vec<String>,
    pub status: Status,
    /// Why, for every status but adopted-exact.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
    /// The live resource it imports, as the scan's ledger names it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live: Option<Resource>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub differences: Vec<Difference>,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct XrPlan {
    pub xr: String,
    /// The generated file it came from.
    pub manifest: String,
    /// Render passes of this XR and every XR below it.
    pub render_passes: usize,
    /// Composed objects that are neither managed resources nor XRs.
    pub other_objects: usize,
    /// Why this XR's plan is incomplete. Empty when every XR in it settled.
    pub problems: Vec<String>,
    pub resources: Vec<ResourcePlan>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Headline {
    /// Live resources of kinds Hops models: adopted + did not fit, from the ledger.
    pub modeled: usize,
    /// Of `modeled`: the scan wrote an import for it (the ledger's adopted).
    pub adopted: usize,
    /// Of `adopted`: proven. A rendered managed resource imports it, and
    /// every one that does plans no change.
    pub exact: usize,
    /// Of `adopted`: a rendered managed resource imports it, but not exactly.
    pub not_exact: usize,
    /// Of `adopted`: no rendered managed resource is known to import it.
    pub not_imported: usize,
    /// `None` when there is nothing to take a share of.
    pub percent: Option<f64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Totals {
    pub managed_resources: usize,
    pub adopted_exact: usize,
    pub adopted_with_differences: usize,
    pub outside_aws: usize,
    pub could_not_check: usize,
    pub no_external_name: usize,
    pub would_create: usize,
    pub not_observe_only: usize,
    pub render_passes: usize,
    pub problems: usize,
}

/// A rendered import of a live resource the ledger does not count as adopted.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Unledgered {
    /// The XRs that compose the managed resource, outermost first.
    pub xr: String,
    pub managed_resource: String,
    pub live: Resource,
    /// `misfit`, `out of scope` or `not in the ledger`.
    pub ledger: String,
}

/// A live resource the scan adopted that no rendered managed resource is
/// known to import.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NotImported {
    pub live: Resource,
    /// The generated XR the ledger says adopted it, and where in its spec.
    pub xr: String,
    pub path: String,
    /// The likely reason, from what that XR rendered.
    pub reason: String,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanReport {
    pub headline: Headline,
    pub totals: Totals,
    pub xrs: Vec<XrPlan>,
    /// AWS kinds rendered that the registry has no entry for, with how many
    /// of each: the to-do list for the registry.
    pub unchecked_kinds: BTreeMap<String, usize>,
    /// Adopted according to the ledger, yet no rendered managed resource
    /// imports them: the mapper and the composition disagree.
    pub adopted_but_not_imported: Vec<NotImported>,
    /// The disagreement the other way round.
    pub imported_but_not_adopted: Vec<Unledgered>,
}

pub fn external_name(resource: &Value) -> Option<&str> {
    resource["metadata"]["annotations"][EXTERNAL_NAME_ANNOTATION]
        .as_str()
        .filter(|name| !name.is_empty())
}

/// True for the API groups of AWS providers (`ec2.aws.m.upbound.io`).
pub fn is_aws(group: &str) -> bool {
    group.split('.').any(|part| part == "aws")
}

/// The live resource a rendered managed resource imports, or why there is none.
fn imported(resource: &Value, inventory: &Inventory) -> Result<(Live, &'static [&'static str]), (Status, String)> {
    let group = group_of(resource["apiVersion"].as_str().unwrap_or_default());
    let kind = resource["kind"].as_str().unwrap_or_default();
    let Some(external_name) = external_name(resource) else {
        return Err((
            Status::NoExternalName,
            "renders no external name, so what it would import is unknown".to_string(),
        ));
    };
    let Some(known) = kind_of(group, kind) else {
        return Err((
            Status::CouldNotCheck,
            format!("no plan check is registered for {kind}.{group}"),
        ));
    };
    match (known.live)(inventory, external_name, resource) {
        Some(live) => Ok((live, known.sets)),
        None => Err((
            Status::WouldCreate,
            format!("the scan saw no live {kind} with the id `{external_name}`"),
        )),
    }
}

/// What the cluster would observe as `status.atProvider` of a rendered
/// managed resource: the live resource it imports. A resource outside AWS is
/// assumed applied as rendered, since this check cannot see the cluster.
pub fn observed_at_provider(resource: &Value, inventory: &Inventory) -> Option<Value> {
    if !is_aws(group_of(resource["apiVersion"].as_str().unwrap_or_default())) {
        return Some(resource["spec"]["forProvider"].clone());
    }
    imported(resource, inventory).ok().map(|(live, _)| live.at_provider)
}

pub fn evaluate(resource: &Value, inventory: &Inventory, owner: &str) -> ResourcePlan {
    let api_version = resource["apiVersion"].as_str().unwrap_or_default();
    // Crossplane's default when the field is absent is every action.
    let management_policies: Vec<String> = match resource["spec"]["managementPolicies"].as_array() {
        Some(policies) => policies
            .iter()
            .map(|policy| policy.as_str().map_or_else(|| policy.to_string(), str::to_string))
            .collect(),
        None => vec!["*".to_string()],
    };
    let mut plan = ResourcePlan {
        owner: owner.to_string(),
        api_version: api_version.to_string(),
        kind: resource["kind"].as_str().unwrap_or_default().to_string(),
        name: resource["metadata"]["name"].as_str().unwrap_or_default().to_string(),
        resource_name: resource["metadata"]["annotations"][RESOURCE_NAME_ANNOTATION]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        external_name: external_name(resource).map(str::to_string),
        management_policies,
        status: Status::AdoptedExact,
        detail: String::new(),
        live: None,
        differences: Vec::new(),
    };
    let policies = format!("managementPolicies is [{}]", plan.management_policies.join(", "));

    if !is_aws(group_of(api_version)) {
        plan.status = Status::OutsideAws;
        plan.detail = format!("{policies}; it writes to a cluster, not to AWS");
        return plan;
    }
    match imported(resource, inventory) {
        Ok((live, sets)) => {
            plan.differences = differences(&resource["spec"]["forProvider"], &live, sets);
            plan.live = Some(live.resource);
            if !plan.differences.is_empty() {
                plan.status = Status::AdoptedWithDifferences;
                plan.detail = format!("{} of the fields it sets are not known to equal live", plan.differences.len());
            }
        }
        Err((status, detail)) => {
            plan.status = status;
            plan.detail = detail;
        }
    }
    // The worst finding wins, and keeps what was learned on the way to it.
    if plan.management_policies != ["Observe"] {
        plan.status = Status::NotObserveOnly;
        plan.detail = if plan.detail.is_empty() {
            policies
        } else {
            format!("{policies}; {}", plan.detail)
        };
    }
    plan
}

pub fn xr_plan(manifest: &str, expansion: &Expansion, inventory: &Inventory) -> XrPlan {
    let mut plan = XrPlan {
        xr: label(&expansion.xr),
        manifest: manifest.to_string(),
        ..XrPlan::default()
    };
    let owner = plan.xr.clone();
    collect(expansion, &owner, inventory, &mut plan);
    plan
}

fn collect(expansion: &Expansion, owner: &str, inventory: &Inventory, plan: &mut XrPlan) {
    plan.render_passes += expansion.passes;
    plan.problems
        .extend(expansion.problems.iter().map(|problem| format!("{owner}: {problem}")));
    for composed in &expansion.composed {
        match composed {
            Composed::Managed(resource) => plan.resources.push(evaluate(resource, inventory, owner)),
            Composed::Xr(resource, child) => {
                collect(child, &format!("{owner} > {}", label(resource)), inventory, plan);
            }
            Composed::Other(_) => plan.other_objects += 1,
        }
    }
}

/// A ledger entry and an import name the same live resource. Account and
/// region must agree only where both sides state them.
fn same_resource(entry: &Resource, live: &Resource) -> bool {
    let agree = |a: &Option<String>, b: &Option<String>| a.is_none() || b.is_none() || a == b;
    entry.kind == live.kind
        && entry.id == live.id
        && agree(&entry.account, &live.account)
        && agree(&entry.region, &live.region)
}

/// Why nothing rendered is known to import a live resource of ledger kind
/// `ledger` that the generated XR `xr` adopted. A likely reason, from what
/// that XR rendered: the check does not know which managed resource the
/// composition means for an import.
fn why_not_imported(xrs: &[XrPlan], xr: &str, ledger: &str) -> String {
    let below = format!("{xr} > ");
    let rendered: Vec<&ResourcePlan> = xrs
        .iter()
        .flat_map(|plan| &plan.resources)
        .filter(|resource| resource.owner == xr || resource.owner.starts_with(&below))
        .collect();
    if rendered.is_empty() {
        return if xrs.iter().any(|plan| plan.xr == xr) {
            format!("{xr} rendered no managed resources")
        } else {
            format!("{xr} is not among the XRs this check rendered")
        };
    }
    let count = |status: Status| rendered.iter().filter(|resource| resource.status == status).count();
    let importers = importers_of(ledger);
    if importers.is_empty() {
        return format!(
            "no managed resource kind is registered as importing {ledger}, so the check cannot tell whether {xr} renders one (of its {} managed resources, {} could not be checked and {} have no external name)",
            rendered.len(),
            count(Status::CouldNotCheck),
            count(Status::NoExternalName)
        );
    }
    let kinds = importers.join(" or ");
    let of_kind: Vec<&&ResourcePlan> = rendered
        .iter()
        .filter(|resource| importers.contains(&format!("{}.{}", resource.kind, group_of(&resource.api_version))))
        .collect();
    if of_kind.is_empty() {
        let gate = match count(Status::CouldNotCheck) {
            0 => String::new(),
            blind => format!(" ({blind} of its resources could not be checked, so they were never observed ready)"),
        };
        return format!(
            "{xr} rendered no {kinds}: its composition has no managed resource for this import, or renders it only after something this check did not observe ready{gate}"
        );
    }
    if of_kind.iter().all(|resource| resource.status == Status::NoExternalName) {
        return format!("{xr} renders {kinds} without an external name ({} of them)", of_kind.len());
    }
    format!("{xr} rendered {} {kinds}, none of them with this id", of_kind.len())
}

pub fn report(xrs: Vec<XrPlan>, ledger: &Ledger) -> PlanReport {
    let mut report = PlanReport { xrs, ..PlanReport::default() };
    let mut imports: Vec<(&ResourcePlan, &Resource)> = Vec::new();
    for xr in &report.xrs {
        report.totals.render_passes += xr.render_passes;
        report.totals.problems += xr.problems.len();
        for resource in &xr.resources {
            report.totals.managed_resources += 1;
            let count = match resource.status {
                Status::AdoptedExact => &mut report.totals.adopted_exact,
                Status::AdoptedWithDifferences => &mut report.totals.adopted_with_differences,
                Status::OutsideAws => &mut report.totals.outside_aws,
                Status::CouldNotCheck => &mut report.totals.could_not_check,
                Status::NoExternalName => &mut report.totals.no_external_name,
                Status::WouldCreate => &mut report.totals.would_create,
                Status::NotObserveOnly => &mut report.totals.not_observe_only,
            };
            *count += 1;
            if resource.status == Status::CouldNotCheck {
                let kind = format!("{}.{}", resource.kind, group_of(&resource.api_version));
                *report.unchecked_kinds.entry(kind).or_default() += 1;
            }
            if let Some(live) = &resource.live {
                imports.push((resource, live));
            }
        }
    }

    let (adopted, misfit, _) = ledger.counts();
    for entry in &ledger.entries {
        let Disposition::Adopted { xr, path } = &entry.disposition else {
            continue;
        };
        let mut statuses = imports
            .iter()
            .filter(|(_, live)| same_resource(&entry.resource, live))
            .map(|(resource, _)| resource.status)
            .peekable();
        if statuses.peek().is_none() {
            report.adopted_but_not_imported.push(NotImported {
                live: entry.resource.clone(),
                xr: xr.clone(),
                path: path.clone(),
                reason: why_not_imported(&report.xrs, xr, &entry.resource.kind),
            });
        } else if statuses.all(|status| status == Status::AdoptedExact) {
            report.headline.exact += 1;
        } else {
            report.headline.not_exact += 1;
        }
    }
    for (resource, live) in &imports {
        let entry = ledger
            .entries
            .iter()
            .find(|entry| same_resource(&entry.resource, live));
        let state = match entry.map(|entry| &entry.disposition) {
            Some(Disposition::Adopted { .. }) => continue,
            Some(Disposition::Misfit { .. }) => "misfit",
            Some(Disposition::OutOfScope { .. }) => "out of scope",
            None => "not in the ledger",
        };
        report.imported_but_not_adopted.push(Unledgered {
            xr: resource.owner.clone(),
            managed_resource: format!("{} > {}/{}", resource.owner, resource.kind, resource.name),
            // The ledger's own entry, when there is one: it carries the name.
            live: entry.map_or_else(|| (*live).clone(), |entry| entry.resource.clone()),
            ledger: state.to_string(),
        });
    }
    report.headline.modeled = adopted + misfit;
    report.headline.adopted = adopted;
    report.headline.not_imported = report.adopted_but_not_imported.len();
    report.headline.percent =
        (report.headline.modeled > 0).then(|| report.headline.exact as f64 * 100.0 / report.headline.modeled as f64);
    report
}

fn code(value: &Value) -> String {
    format!("`{}`", value.to_string().replace('|', "\\|"))
}

fn live_name(resource: &Resource) -> String {
    match &resource.name {
        Some(name) if !name.is_empty() => format!("`{}` ({name})", resource.id),
        _ => format!("`{}`", resource.id),
    }
}

impl Headline {
    /// The three figures and how they relate, in one sentence.
    pub fn sentence(&self) -> String {
        match self.percent {
            Some(percent) => format!(
                "Of {} live resources of kinds Hops models, the scan adopted {} (wrote an import), and {} of those are proven to plan no change once rendered: {percent:.1}% of the {}.",
                self.modeled, self.adopted, self.exact, self.modeled
            ),
            None => "The scan found no live resources of kinds Hops models.".to_string(),
        }
    }
}

impl PlanReport {
    fn with_status(&self, status: Status) -> impl Iterator<Item = &ResourcePlan> {
        self.xrs
            .iter()
            .flat_map(|xr| &xr.resources)
            .filter(move |resource| resource.status == status)
    }

    /// One line per kind: the JSON report lists every resource.
    fn list(&self, md: &mut String, title: &str, intro: &str, status: Status) {
        let mut kinds: BTreeMap<&str, Vec<&ResourcePlan>> = BTreeMap::new();
        for resource in self.with_status(status) {
            kinds.entry(resource.kind.as_str()).or_default().push(resource);
        }
        if kinds.is_empty() {
            return;
        }
        let _ = writeln!(md, "\n### {title}\n\n{intro}\n");
        for (kind, resources) in kinds {
            let first = resources[0];
            let _ = writeln!(
                md,
                "- {} `{kind}`, for example `{}` in {}: {}",
                resources.len(),
                first.name,
                first.owner,
                first.detail
            );
        }
    }

    /// The figures alone, for the scan report; `markdown` has every finding.
    pub fn summary_markdown(&self) -> String {
        let mut md = "### Plan check\n\n".to_string();
        self.summary(&mut md);
        let _ = writeln!(md, "\nEvery finding is in `plan.md`, next to this report.");
        md
    }

    pub fn markdown(&self) -> String {
        let mut md = "## Plan check\n\n".to_string();
        self.summary(&mut md);
        self.findings(&mut md);
        md
    }

    fn summary(&self, md: &mut String) {
        let totals = &self.totals;
        let _ = writeln!(md, "{}", self.headline.sentence());
        let headline = &self.headline;
        if headline.modeled > 0 {
            let _ = writeln!(md, "\n| Live resources | |\n|---|---:|");
            for (what, count) in [
                ("Of kinds Hops models (adopted + did not fit)", headline.modeled),
                ("Adopted: the scan wrote an import", headline.adopted),
                ("Proven: its rendered import plans no change", headline.exact),
                ("Adopted, but its rendered import is not exact", headline.not_exact),
                ("Adopted, but nothing rendered is known to import it", headline.not_imported),
            ] {
                let _ = writeln!(md, "| {what} | {count} |");
            }
        }
        if totals.problems > 0 || totals.could_not_check > 0 {
            let _ = writeln!(
                md,
                "\nThis plan is incomplete (problems: {}; resources of kinds that cannot be checked yet: {}). The number above counts only what was proven.",
                totals.problems, totals.could_not_check
            );
        }
        let _ = writeln!(
            md,
            "\nThe generated XRs render {} managed resources ({} render passes):\n",
            totals.managed_resources, totals.render_passes
        );
        let _ = writeln!(md, "| Outcome | Managed resources |\n|---|---|");
        for (outcome, count) in [
            ("Adopted, nothing would change", totals.adopted_exact),
            ("Adopted, with differences", totals.adopted_with_differences),
            ("Imports nothing the scan saw", totals.would_create),
            ("No external name", totals.no_external_name),
            ("Not observe-only", totals.not_observe_only),
            ("Could not be checked", totals.could_not_check),
            ("Outside AWS", totals.outside_aws),
        ] {
            let _ = writeln!(md, "| {outcome} | {count} |");
        }
    }

    fn findings(&self, md: &mut String) {

        let _ = writeln!(
            md,
            "\n| Generated XR | File | Managed resources | Nothing would change | Problems |\n|---|---|---|---|---|"
        );
        for xr in &self.xrs {
            let exact = xr
                .resources
                .iter()
                .filter(|resource| resource.status == Status::AdoptedExact)
                .count();
            let _ = writeln!(
                md,
                "| `{}` | `{}` | {} | {exact} | {} |",
                xr.xr,
                xr.manifest,
                xr.resources.len(),
                xr.problems.len()
            );
        }

        self.list(
            md,
            "Not observe-only",
            "Applying these could write to AWS.",
            Status::NotObserveOnly,
        );
        self.list(
            md,
            "Imports nothing the scan saw",
            "The external name is not a live resource the scan saw. Where creating is allowed, applying would create one.",
            Status::WouldCreate,
        );
        self.list(
            md,
            "No external name",
            "These render no external name, so this check cannot tell which live resource they would import, if any. A provider derives the identity of some kinds from their fields; that is not modelled, so none of these counts as adopted.",
            Status::NoExternalName,
        );

        // One row per kind and field: an organization with two hundred
        // accounts has the same few differences two hundred times. The JSON
        // report lists every resource.
        let mut fields: BTreeMap<(&str, &str, &str), (usize, &ResourcePlan, &Difference)> = BTreeMap::new();
        for resource in self.xrs.iter().flat_map(|xr| &xr.resources) {
            for difference in &resource.differences {
                let live = match difference.why {
                    Why::Differs => "",
                    Why::NoLiveValue => "no live value",
                    Why::NotRead => "not read by the scan",
                    Why::Reference => "a reference; not resolved",
                };
                fields
                    .entry((resource.kind.as_str(), difference.path.as_str(), live))
                    .or_insert((0, resource, difference))
                    .0 += 1;
            }
        }
        if !fields.is_empty() {
            let _ = writeln!(
                md,
                "\n### Differences\n\nFields the composition sets that are not known to equal the live resource, by kind and field, each with the first resource it was found on.\n"
            );
            let _ = writeln!(
                md,
                "| Kind | Field | Managed resources | For example | Rendered | Live |\n|---|---|---|---|---|---|"
            );
            for ((kind, path, live), (count, resource, difference)) in fields {
                let live = difference.live.as_ref().map_or_else(|| live.to_string(), code);
                let rendered = match &difference.rendered {
                    Value::Null => "not set".to_string(),
                    rendered => code(rendered),
                };
                let _ = writeln!(
                    md,
                    "| `{kind}` | `{path}` | {count} | `{}` | {rendered} | {live} |",
                    resource.name
                );
            }
        }

        if !self.unchecked_kinds.is_empty() {
            let _ = writeln!(
                md,
                "\n### Could not be checked\n\nThe plan check has no entry for these kinds yet, so their resources are neither compared nor observed ready, and anything rendered only after them is missing.\n"
            );
            for (kind, count) in &self.unchecked_kinds {
                let _ = writeln!(md, "- `{kind}`: {count}");
            }
        }
        let mut outside: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
        for resource in self.with_status(Status::OutsideAws) {
            outside
                .entry((resource.kind.as_str(), resource.detail.as_str()))
                .or_default()
                .push(&resource.name);
        }
        if !outside.is_empty() {
            let _ = writeln!(
                md,
                "\n### Outside AWS\n\nThese write to a cluster. The plan check assumes they apply as rendered and does not judge them.\n"
            );
            for ((kind, detail), names) in outside {
                let shown: Vec<String> = names.iter().take(3).map(|name| format!("`{name}`")).collect();
                let more = match names.len().saturating_sub(shown.len()) {
                    0 => String::new(),
                    more => format!(" and {more} more"),
                };
                let _ = writeln!(md, "- {} `{kind}` ({}{more}): {detail}", names.len(), shown.join(", "));
            }
        }

        // One line per kind, XR and reason; the JSON report lists every resource.
        if !self.adopted_but_not_imported.is_empty() {
            let _ = writeln!(
                md,
                "\n### Adopted by the scan, imported by nothing\n\nThe scan wrote an import for each of these, but no rendered managed resource is known to import it. By kind and generated XR, with the likely reason.\n"
            );
            let mut groups: BTreeMap<(&str, &str, &str), Vec<&NotImported>> = BTreeMap::new();
            for missing in &self.adopted_but_not_imported {
                groups
                    .entry((missing.live.kind.as_str(), missing.xr.as_str(), missing.reason.as_str()))
                    .or_default()
                    .push(missing);
            }
            let _ = writeln!(md, "| Kind | Generated XR | Live resources | For example | Likely reason |\n|---|---|---:|---|---|");
            for ((kind, xr, reason), missing) in groups {
                let first = missing[0];
                let _ = writeln!(
                    md,
                    "| {kind} | `{xr}` | {} | {} at `{}` | {reason} |",
                    missing.len(),
                    live_name(&first.live).replace('|', "\\|"),
                    first.path
                );
            }
        }
        if !self.imported_but_not_adopted.is_empty() {
            let _ = writeln!(
                md,
                "\n### Imported, but not adopted by the scan\n\nA rendered managed resource imports each of these, but the scan did not record it as adopted. By kind, composing XR and what the ledger says.\n"
            );
            let mut groups: BTreeMap<(&str, &str, &str), Vec<&Unledgered>> = BTreeMap::new();
            for unledgered in &self.imported_but_not_adopted {
                groups
                    .entry((unledgered.live.kind.as_str(), unledgered.xr.as_str(), unledgered.ledger.as_str()))
                    .or_default()
                    .push(unledgered);
            }
            let _ = writeln!(md, "| Kind | Composed under | Live resources | For example | Ledger |\n|---|---|---:|---|---|");
            for ((kind, xr, ledger), unledgered) in groups {
                let first = unledgered[0];
                let _ = writeln!(
                    md,
                    "| {kind} | `{xr}` | {} | {}, by `{}` | {ledger} |",
                    unledgered.len(),
                    live_name(&first.live).replace('|', "\\|"),
                    first.managed_resource.rsplit(" > ").next().unwrap_or_default()
                );
            }
        }

        let problems: Vec<&String> = self.xrs.iter().flat_map(|xr| &xr.problems).collect();
        if !problems.is_empty() {
            let _ = writeln!(md, "\n### Problems\n");
            for problem in problems {
                let _ = writeln!(md, "- {problem}");
            }
        }
    }
}
