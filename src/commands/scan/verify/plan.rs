//! The plan: every managed resource the generated XRs would compose, judged
//! against the live resource it imports, and the headline number that
//! follows from it.

use super::compare::{
    differences_at, Difference, Why, WriteOnly, OPENID_URL_ASSUMED, PROVIDER_TAGS,
};
use super::expand::{label, Composed, Expansion};
use super::identity::{self, identify, needed, rule_of, Identity};
use super::live::{importers_of, kind_of, part_of, Kind, Live};
use super::packages::group_of;
use super::packages::Packages;
use super::references::{Rendered, Resolver};
use super::render::RESOURCE_NAME_ANNOTATION;
use crate::commands::scan::core::{Disposition, Ledger, Resource};
use crate::commands::scan::domains::Inventory;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    /// Observe-only, imports a live resource, and nothing it sets or leaves
    /// out would change it.
    AdoptedExact,
    /// Observe-only and imports a live resource, but not every field it
    /// sets is known to equal the live value, or it leaves out one the
    /// provider would then change.
    AdoptedWithDifferences,
    /// Not a resource of an AWS provider (a Kubernetes object, a Helm
    /// release): it writes to a cluster, which this check cannot see.
    OutsideAws,
    /// Not established: an AWS kind with no entry in the registry yet, or a
    /// resource whose identifier could not be worked out. `detail` says which.
    CouldNotCheck,
    /// AWS assigns this kind's identifier and the package renders no
    /// external name, so the provider could not find the live resource: a
    /// gap in the package.
    WouldNotFind,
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
    /// What the provider would look it up by: the rendered annotation, or
    /// the identifier `identity` derives. Absent when that is not known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_name: Option<String>,
    /// Where the package's templates write this kind, `<file>:<line>`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub template: Vec<String>,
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
    /// The live resource this would import if the provider could find it:
    /// set for a would-not-find resource whose identifier is a function of
    /// its fields. Or the live resource it would become a part of: set for a
    /// would-create one that is a line of another (`live::part_of`). That
    /// live resource cannot count as proven meanwhile.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocks: Option<Resource>,
    /// Parameters it sets that no AWS API returns: not compared, listed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub write_only: Vec<WriteOnly>,
    /// Tags of the provider's own that the live resource carries with
    /// another value than the provider would write once it manages this.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub provider_tags: Vec<TagRewrite>,
}

impl ResourcePlan {
    /// The live resource that is proven only if this managed resource is
    /// exact: the one it imports, or the one it would import if the
    /// provider could find it. Whoever asks "is this live resource proven"
    /// must ask it of these, as the headline does.
    pub fn stands_for(&self) -> Option<&Resource> {
        self.live.as_ref().or(self.blocks.as_ref())
    }
}

/// One of the provider's own tags (`compare::PROVIDER_TAGS`) on a live
/// resource, and what the provider's tagger would make of it.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TagRewrite {
    pub key: String,
    pub live: Value,
    pub would_write: String,
}

/// Kinds in an AWS provider's API group that change nothing in AWS, with
/// what they do instead. `ClusterAuth`: its controller only reads the
/// cluster (`eks:DescribeCluster`), presigns a token and returns connection
/// details (provider-upjet-aws v2.11.0
/// `internal/controller/namespaced/eks/clusterauth/controller.go:162-239`).
const NOT_AWS_RESOURCES: &[(&str, &str, &str)] = &[(
    "eks.aws.m.upbound.io",
    "ClusterAuth",
    "it changes nothing in AWS, but it is not observe-only: as soon as it is applied it writes a Secret holding a kubeconfig with credentials for the cluster into the control plane",
)];

fn not_an_aws_resource(group: &str, kind: &str) -> Option<&'static str> {
    NOT_AWS_RESOURCES
        .iter()
        .find(|(known_group, known_kind, _)| *known_group == group && *known_kind == kind)
        .map(|(_, _, what)| *what)
}

/// Why a rendered managed resource imports nothing.
struct Missing {
    status: Status,
    detail: String,
    external_name: Option<String>,
    blocks: Option<Resource>,
}

impl Missing {
    fn new(status: Status, detail: String, external_name: Option<String>) -> Self {
        Self {
            status,
            detail,
            external_name,
            blocks: None,
        }
    }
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
    pub would_not_find: usize,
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
    /// Every Hops XR the generated ones compose, at any depth, as its
    /// parent's templates rendered it, with the generated file it came
    /// from. Not part of the report: `requirements` checks each against
    /// the XRD of its package.
    #[serde(skip)]
    pub composed_xrs: Vec<(String, Value)>,
}

/// True for the API groups of AWS providers (`ec2.aws.m.upbound.io`).
pub fn is_aws(group: &str) -> bool {
    group.split('.').any(|part| part == "aws")
}

/// What the comparison of one managed resource needs besides the resource.
pub struct Context<'a> {
    pub inventory: &'a Inventory,
    /// Every managed resource the plan rendered: references resolve among them.
    pub pool: &'a [Rendered<'a>],
    pub packages: &'a Packages,
    pub ambiguous: Option<&'a Ambiguous>,
}

/// A provider config name that is both the Foundation's own and the one the
/// Foundation creates for a member account (`live::ambiguous_provider_config`).
pub struct Ambiguous {
    pub provider_config: String,
    pub member_account: String,
}

/// The live resource a rendered managed resource imports, or why there is
/// none. `resource` has its references resolved.
fn imported(
    resource: &Value,
    inventory: &Inventory,
    ambiguous: Option<&Ambiguous>,
) -> Result<(String, Live, &'static Kind), Missing> {
    let group = group_of(resource["apiVersion"].as_str().unwrap_or_default());
    let kind = resource["kind"].as_str().unwrap_or_default();
    let config = &resource["spec"]["providerConfigRef"];
    if let Some(ambiguous) = ambiguous.filter(|ambiguous| {
        config["name"] == ambiguous.provider_config.as_str()
            && config["kind"]
                .as_str()
                .is_none_or(|kind| kind == "ProviderConfig")
    }) {
        return Err(Missing::new(
            Status::CouldNotCheck,
            format!(
                "which account it is in is not known: provider config `{}` is the Foundation's own and also the one the Foundation creates for member account {}",
                ambiguous.provider_config, ambiguous.member_account
            ),
            None,
        ));
    }
    let external_name = match identify(resource) {
        Identity::Found(name) => name,
        Identity::Unfindable => {
            let source = rule_of(group, kind)
                .map(|rule| {
                    format!(
                        " ({} line {}: `{}` is `{}`)",
                        identity::SOURCE,
                        rule.line,
                        rule.terraform,
                        rule.how
                    )
                })
                .unwrap_or_default();
            let mut missing = Missing::new(
                Status::WouldNotFind,
                format!(
                    "would not find the live resource: the package renders no external name and the provider cannot derive one{source}"
                ),
                None,
            );
            // The identifier is a function of its fields: say what it is not finding.
            if let (Some(id), Some(known)) = (needed(resource), kind_of(group, kind)) {
                if let Some(live) = (known.live)(inventory, &id, resource) {
                    let _ = write!(
                        missing.detail,
                        "; the external name it needs is `{id}`, and until it has one {} `{}` is not proven",
                        live.resource.kind, live.resource.id
                    );
                    missing.blocks = Some(live.resource);
                }
            }
            return Err(missing);
        }
        Identity::Unknown(why) => {
            return Err(Missing::new(
                Status::CouldNotCheck,
                format!("its identifier is not known: {why}"),
                None,
            ))
        }
    };
    let Some(known) = kind_of(group, kind) else {
        return Err(Missing::new(
            Status::CouldNotCheck,
            format!("no plan check is registered for {kind}.{group}"),
            Some(external_name),
        ));
    };
    match (known.live)(inventory, &external_name, resource) {
        Some(live) => Ok((external_name, live, known)),
        None => Err(Missing {
            // A route in a table, say: with one more, the table is not as it is.
            blocks: part_of(inventory, group, kind, &external_name, resource),
            ..Missing::new(
                Status::WouldCreate,
                format!("the scan saw no live {kind} with the id `{external_name}`"),
                Some(external_name),
            )
        }),
    }
}

/// What the cluster would observe as `status.atProvider` of a rendered
/// managed resource: the live resource it imports. A resource outside AWS
/// (one of another provider, or a kind in `NOT_AWS_RESOURCES`) is assumed
/// applied as rendered, since this check cannot see the cluster.
///
/// `siblings` are the resources its XR rendered in the same pass; a
/// reference to a resource another XR composes is not resolved here (it is
/// when the finished plan is judged), so a resource identified only through
/// one is not observed ready while expanding.
pub fn observed_at_provider(
    resource: &Value,
    siblings: &[Value],
    inventory: &Inventory,
    ambiguous: Option<&Ambiguous>,
) -> Option<Value> {
    let group = group_of(resource["apiVersion"].as_str().unwrap_or_default());
    if !is_aws(group)
        || not_an_aws_resource(group, resource["kind"].as_str().unwrap_or_default()).is_some()
    {
        return Some(resource["spec"]["forProvider"].clone());
    }
    let pool: Vec<Rendered> = siblings
        .iter()
        .map(|resource| Rendered {
            owner: "",
            resource,
        })
        .collect();
    let resolved = Resolver {
        inventory,
        pool: &pool,
    }
    .resolve(resource, "");
    imported(&resolved.resource, inventory, ambiguous)
        .ok()
        .map(|(_, live, _)| live.at_provider)
}

pub fn evaluate(
    resource: &Value,
    owner: &str,
    template: Vec<String>,
    context: &Context,
) -> ResourcePlan {
    let api_version = resource["apiVersion"].as_str().unwrap_or_default();
    // Crossplane's default when the field is absent is every action.
    let management_policies: Vec<String> = match resource["spec"]["managementPolicies"].as_array() {
        Some(policies) => policies
            .iter()
            .map(|policy| {
                policy
                    .as_str()
                    .map_or_else(|| policy.to_string(), str::to_string)
            })
            .collect(),
        None => vec!["*".to_string()],
    };
    let mut plan = ResourcePlan {
        owner: owner.to_string(),
        api_version: api_version.to_string(),
        kind: resource["kind"].as_str().unwrap_or_default().to_string(),
        name: resource["metadata"]["name"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        resource_name: resource["metadata"]["annotations"][RESOURCE_NAME_ANNOTATION]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        external_name: None,
        template,
        management_policies,
        status: Status::AdoptedExact,
        detail: String::new(),
        live: None,
        differences: Vec::new(),
        blocks: None,
        write_only: Vec::new(),
        provider_tags: Vec::new(),
    };
    let policies = format!(
        "managementPolicies is [{}]",
        plan.management_policies.join(", ")
    );

    if !is_aws(group_of(api_version)) {
        plan.status = Status::OutsideAws;
        plan.detail = format!("{policies}; it writes to a cluster, not to AWS");
        return plan;
    }
    if let Some(what) = not_an_aws_resource(group_of(api_version), &plan.kind) {
        plan.status = Status::OutsideAws;
        plan.detail = format!("{policies}; {what}");
        return plan;
    }
    let resolver = Resolver {
        inventory: context.inventory,
        pool: context.pool,
    };
    let resolved = resolver.resolve(resource, owner);
    match imported(&resolved.resource, context.inventory, context.ambiguous) {
        Ok((external_name, live, known)) => {
            plan.external_name = Some(external_name);
            for root in ["forProvider", "initProvider"] {
                let parameters = &resolved.resource["spec"][root];
                if parameters.is_object() {
                    let compared =
                        differences_at(&format!("spec.{root}"), parameters, &live, known.sets);
                    plan.differences.extend(compared.differences);
                    plan.write_only.extend(compared.write_only);
                }
            }
            plan.provider_tags = tag_rewrites(&resolved.resource, &live);
            for difference in &mut plan.differences {
                if let Some(unresolved) = resolved.unresolved.get(&difference.path) {
                    difference.note = Some(unresolved.clone());
                }
            }
            plan.live = Some(live.resource);
            if !plan.differences.is_empty() {
                plan.status = Status::AdoptedWithDifferences;
                plan.detail = format!(
                    "{} fields are not known to stay as they are live",
                    plan.differences.len()
                );
            }
        }
        Err(missing) => {
            plan.status = missing.status;
            plan.detail = missing.detail;
            // An identifier that could not be derived usually waits on a reference.
            if missing.external_name.is_none() && missing.status == Status::CouldNotCheck {
                for (path, why) in &resolved.unresolved {
                    let _ = write!(plan.detail, "; `{path}` is unresolved: {why}");
                }
            }
            plan.external_name = missing.external_name;
            plan.blocks = missing.blocks;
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

/// The provider's own tags the live resource carries with another value
/// than the tagger would write for this managed resource: its kind and
/// group lower-cased, its name, its namespace, and its provider config's
/// name and kind (`GetExternalTags`, see `compare`). A tag whose new value
/// is not known from the rendered resource (no namespace rendered) is left
/// out.
fn tag_rewrites(resource: &Value, live: &Live) -> Vec<TagRewrite> {
    let Some(tags) = live.at_provider["tags"].as_object() else {
        return Vec::new();
    };
    let kind = format!(
        "{}.{}",
        resource["kind"].as_str().unwrap_or_default(),
        group_of(resource["apiVersion"].as_str().unwrap_or_default())
    )
    .to_lowercase();
    let text = |value: &Value| {
        value
            .as_str()
            .filter(|text| !text.is_empty())
            .map(str::to_string)
    };
    let config = &resource["spec"]["providerConfigRef"];
    let would_write = [
        Some(kind),
        text(&resource["metadata"]["name"]),
        text(&resource["metadata"]["namespace"]),
        text(&config["name"]),
        text(&config["kind"]),
    ];
    PROVIDER_TAGS
        .iter()
        .zip(would_write)
        .filter_map(|(key, would_write)| {
            let (live, would_write) = (tags.get(*key)?, would_write?);
            (live.as_str() != Some(would_write.as_str())).then(|| TagRewrite {
                key: key.to_string(),
                live: live.clone(),
                would_write,
            })
        })
        .collect()
}

/// Every managed resource an expansion rendered, with the XRs that compose
/// it: the pool references resolve in.
pub fn rendered<'a>(expansion: &'a Expansion, owner: &str, into: &mut Vec<(String, &'a Value)>) {
    for composed in &expansion.composed {
        match composed {
            Composed::Managed(resource) => into.push((owner.to_string(), resource)),
            Composed::Xr(resource, child) => {
                rendered(child, &format!("{owner} > {}", label(resource)), into)
            }
            Composed::Other(_) => {}
        }
    }
}

pub fn xr_plan(manifest: &str, expansion: &Expansion, context: &Context) -> XrPlan {
    let mut plan = XrPlan {
        xr: label(&expansion.xr),
        manifest: manifest.to_string(),
        ..XrPlan::default()
    };
    let owner = plan.xr.clone();
    collect(expansion, &owner, context, &mut plan);
    plan
}

fn collect(expansion: &Expansion, owner: &str, context: &Context, plan: &mut XrPlan) {
    plan.render_passes += expansion.passes;
    plan.problems.extend(
        expansion
            .problems
            .iter()
            .map(|problem| format!("{owner}: {problem}")),
    );
    for composed in &expansion.composed {
        match composed {
            Composed::Managed(resource) => {
                let group = group_of(resource["apiVersion"].as_str().unwrap_or_default());
                let kind = resource["kind"].as_str().unwrap_or_default();
                let template = match context.packages.find(&expansion.xr) {
                    Ok(Some(package)) if is_aws(group) => package.renders(group, kind),
                    _ => Vec::new(),
                };
                plan.resources
                    .push(evaluate(resource, owner, template, context));
            }
            Composed::Xr(resource, child) => {
                collect(
                    child,
                    &format!("{owner} > {}", label(resource)),
                    context,
                    plan,
                );
            }
            Composed::Other(_) => plan.other_objects += 1,
        }
    }
}

/// A ledger entry and an import name the same live resource. Account and
/// region must agree only where both sides state them.
pub fn same_resource(entry: &Resource, live: &Resource) -> bool {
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
    let count = |status: Status| {
        rendered
            .iter()
            .filter(|resource| resource.status == status)
            .count()
    };
    let importers = importers_of(ledger);
    if importers.is_empty() {
        return format!(
            "no managed resource kind is registered as importing {ledger}, so the check cannot tell whether {xr} renders one (of its {} managed resources, {} could not be checked and {} would not be found)",
            rendered.len(),
            count(Status::CouldNotCheck),
            count(Status::WouldNotFind)
        );
    }
    let kinds = importers.join(" or ");
    let of_kind: Vec<&&ResourcePlan> = rendered
        .iter()
        .filter(|resource| {
            importers.contains(&format!(
                "{}.{}",
                resource.kind,
                group_of(&resource.api_version)
            ))
        })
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
    let of = |status: Status| {
        of_kind
            .iter()
            .filter(|resource| resource.status == status)
            .count()
    };
    let (unfindable, unknown) = (of(Status::WouldNotFind), of(Status::CouldNotCheck));
    let mut parts = Vec::new();
    match of_kind.len() - unfindable - unknown {
        0 => {}
        others => parts.push(format!("{others} with another id")),
    }
    if unfindable > 0 {
        parts.push(format!(
            "{unfindable} without an external name, which the provider could not find"
        ));
    }
    if unknown > 0 {
        parts.push(format!(
            "{unknown} whose identifier could not be worked out"
        ));
    }
    format!(
        "{xr} rendered {} {kinds}, none known to be this one: {}",
        of_kind.len(),
        parts.join(", ")
    )
}

pub fn report(xrs: Vec<XrPlan>, ledger: &Ledger) -> PlanReport {
    let mut report = PlanReport {
        xrs,
        ..PlanReport::default()
    };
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
                Status::WouldNotFind => &mut report.totals.would_not_find,
                Status::WouldCreate => &mut report.totals.would_create,
                Status::NotObserveOnly => &mut report.totals.not_observe_only,
            };
            *count += 1;
            let group = group_of(&resource.api_version);
            if resource.status == Status::CouldNotCheck && kind_of(group, &resource.kind).is_none()
            {
                let kind = format!("{}.{group}", resource.kind);
                *report.unchecked_kinds.entry(kind).or_default() += 1;
            }
            // A resource that cannot be found still stands between the live
            // resource it is part of and "proven".
            if let Some(live) = resource.stands_for() {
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
    report.headline.percent = (report.headline.modeled > 0)
        .then(|| report.headline.exact as f64 * 100.0 / report.headline.modeled as f64);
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
            kinds
                .entry(resource.kind.as_str())
                .or_default()
                .push(resource);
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
            let templates: std::collections::BTreeSet<&String> = resources
                .iter()
                .flat_map(|resource| &resource.template)
                .collect();
            for template in templates {
                let _ = writeln!(md, "  - `{template}`");
            }
        }
    }

    /// Parameters no AWS API returns, by kind and field.
    fn write_only(&self, md: &mut String) {
        let mut fields: BTreeMap<(&str, &str), Vec<(&ResourcePlan, &WriteOnly)>> = BTreeMap::new();
        for resource in self.xrs.iter().flat_map(|xr| &xr.resources) {
            for parameter in &resource.write_only {
                fields
                    .entry((resource.kind.as_str(), parameter.path.as_str()))
                    .or_default()
                    .push((resource, parameter));
            }
        }
        if fields.is_empty() {
            return;
        }
        let _ = writeln!(
            md,
            "\n### Set by the package, cannot be read back from AWS\n\nNo AWS API returns these parameters, so nothing here was compared and none of it counts as a difference: the provider keeps what the spec says and plans no change. The value still takes effect on the next create or update of the resource. Where the scan could tell from elsewhere what AWS holds, that is shown.\n"
        );
        let _ = writeln!(md, "| Kind | Parameter | Managed resources | The package sets | The scan read elsewhere |\n|---|---|---:|---|---|");
        for ((kind, path), found) in fields {
            let mut values: Vec<String> = found
                .iter()
                .map(|(_, parameter)| code(&parameter.rendered))
                .collect();
            values.sort();
            values.dedup();
            let more = match values.len().saturating_sub(3) {
                0 => String::new(),
                more => format!(" and {more} more"),
            };
            let held = found
                .iter()
                .filter(|(_, parameter)| parameter.held.is_some())
                .count();
            let other = found.iter().find(|(_, parameter)| {
                parameter
                    .held
                    .as_ref()
                    .is_some_and(|held| *held != parameter.rendered)
            });
            let read = match (held, other) {
                (0, _) => "nothing".to_string(),
                (held, None) => format!("the same, for {held}"),
                (_, Some((resource, parameter))) => format!(
                    "another value for `{}`: {} where the package sets {}",
                    resource.name,
                    parameter.held.as_ref().map(code).unwrap_or_default(),
                    code(&parameter.rendered)
                ),
            };
            let _ = writeln!(
                md,
                "| `{kind}` | `{path}` | {} | {}{more} | {read} |",
                found.len(),
                values
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }

    /// What the provider's tagger will do, stated once.
    fn provider_tags(&self, md: &mut String) {
        let carrying: Vec<&ResourcePlan> = self
            .xrs
            .iter()
            .flat_map(|xr| &xr.resources)
            .filter(|resource| !resource.provider_tags.is_empty())
            .collect();
        let _ = writeln!(
            md,
            "\n### The provider's own tags\n\nThe provider tags every resource it manages with {}, taken from the managed resource's kind, name, namespace and provider config. It does not do so while a resource is observe-only. The first time one of these resources is managed (any management policy beyond `Observe`), the provider adds these tags to it, and rewrites them where the live resource already carries another value.",
            PROVIDER_TAGS.map(|tag| format!("`{tag}`")).join(", ")
        );
        // Several managed resources may import one live resource.
        let mut live: Vec<&Resource> = carrying
            .iter()
            .filter_map(|resource| resource.live.as_ref())
            .collect();
        live.sort_by_key(|resource| {
            (
                &resource.kind,
                &resource.account,
                &resource.region,
                &resource.id,
            )
        });
        live.dedup_by(|a, b| same_resource(a, b));
        match carrying.first() {
            None => {
                let _ = writeln!(md, "\nNo live resource the plan imports carries one of them with another value than would be written.");
            }
            Some(first) => {
                let rewrite = &first.provider_tags[0];
                let _ = writeln!(
                    md,
                    "\n{} live resources already carry one of them with another value than would be written, and would have it rewritten. For example {} `{}`: `{}` is {} and would become `{}`.",
                    live.len(),
                    first.kind,
                    first.name,
                    rewrite.key,
                    code(&rewrite.live),
                    rewrite.would_write
                );
                let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
                for resource in &carrying {
                    *kinds.entry(resource.kind.as_str()).or_default() += 1;
                }
                let _ = writeln!(md);
                for (kind, count) in kinds {
                    let _ = writeln!(md, "- {count} `{kind}`");
                }
            }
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
                (
                    "Of kinds Hops models (adopted + did not fit)",
                    headline.modeled,
                ),
                ("Adopted: the scan wrote an import", headline.adopted),
                (
                    "Proven: its rendered import plans no change",
                    headline.exact,
                ),
                (
                    "Adopted, but its rendered import is not exact",
                    headline.not_exact,
                ),
                (
                    "Adopted, but nothing rendered is known to import it",
                    headline.not_imported,
                ),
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
            ("Would not find the live resource", totals.would_not_find),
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

        let _ = writeln!(
            md,
            "\n### What was assumed\n\nThe rules this check judged by. Each is a reading of the provider's code at one version, not something confirmed against a cluster.\n\n\
- **Identifiers.** How the provider finds each kind (its external name, the object's name, or its own fields) is read from {source}.\n\
- **References.** A field set through a `*Ref` or `*Selector` is resolved within the resources this plan rendered, to what the provider's resolver would copy.\n\
- **Policy documents** are compared by meaning, as the provider's diff suppression does (hashicorp/awspolicyequivalence v1.8.0): whitespace, key order, statement order, a single value or a list of one, the letter case of `Effect`, and an account id or that account's root ARN as a principal make no difference. Which fields are policy documents is declared per kind.\n\
- **Other JSON documents** (an organization policy's `content`) are compared as JSON, as the provider's diff suppression does (`verify.SuppressEquivalentJSONDiffs`): whitespace and the order of an object's keys make no difference, anything else does.\n\
- **Parameters AWS never returns** are not compared: the provider starts an import from the spec's parameters and reads back only what AWS returns, so it plans nothing for them. They are listed below with the value the package sets.\n\
- {openid_url}\n\
- **Fields left out.** The provider plans from the spec before it fills in what the spec does not have, so a field left out is a planned change when the Terraform schema gives it a default other than the live value, or neither a default nor a value of the provider's own. Which fields those are is declared per kind, read in terraform-provider-aws at 582d6d5ef287. Any other field the composition does not set is not looked at.\n\
- **The provider's own tags** ({tags}) are ignored on both sides of every tag comparison: the provider writes them, no composition does. What happens to them is stated below.\n\
- **Tags and other maps** are replaced whole, so a live entry the composition does not set is a difference; live `aws:` tags are ignored. Lists are compared in order unless the kind declares them a set.",
            source = identity::SOURCE,
            openid_url = OPENID_URL_ASSUMED,
            tags = PROVIDER_TAGS.map(|tag| format!("`{tag}`")).join(", "),
        );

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
            "Would not find the live resource",
            "A gap in the package: AWS assigns the identifier of these kinds, the package renders no external name for them, and the provider has nothing to derive one from. Each counts against the figure.",
            Status::WouldNotFind,
        );

        // Which live resource each one stands in the way of.
        let mut blocked: BTreeMap<(&str, &str), Vec<&ResourcePlan>> = BTreeMap::new();
        for resource in self.xrs.iter().flat_map(|xr| &xr.resources) {
            if let Some(live) = &resource.blocks {
                blocked
                    .entry((live.kind.as_str(), live.id.as_str()))
                    .or_default()
                    .push(resource);
            }
        }
        if !blocked.is_empty() {
            let _ = writeln!(
                md,
                "\nLive resources that are not counted as proven while a managed resource that is part of them cannot be found:\n"
            );
            for ((kind, id), resources) in blocked {
                let names: Vec<String> = resources
                    .iter()
                    .take(3)
                    .map(|resource| format!("`{}`", resource.name))
                    .collect();
                let more = match resources.len().saturating_sub(names.len()) {
                    0 => String::new(),
                    more => format!(" and {more} more"),
                };
                let _ = writeln!(
                    md,
                    "- {kind} `{id}`: {} `{}` ({}{more})",
                    resources.len(),
                    resources[0].kind,
                    names.join(", ")
                );
            }
        }

        // One row per kind and field: an organization with two hundred
        // accounts has the same few differences two hundred times. The JSON
        // report lists every resource.
        let mut fields: BTreeMap<(&str, &str, &str), (usize, &ResourcePlan, &Difference)> =
            BTreeMap::new();
        for resource in self.xrs.iter().flat_map(|xr| &xr.resources) {
            for difference in &resource.differences {
                let live = match difference.why {
                    Why::Differs => "",
                    Why::NoLiveValue | Why::Unstated => "no live value",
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
                "\n### Differences\n\nFields that are not known to stay as they are live, by kind and field, each with the first resource it was found on: fields the composition sets to something else, and fields it does not set that the provider would then change.\n"
            );
            let _ = writeln!(
                md,
                "| Kind | Field | Managed resources | For example | Rendered | Live |\n|---|---|---|---|---|---|"
            );
            for ((kind, path, live), (count, resource, difference)) in fields {
                let live = difference
                    .live
                    .as_ref()
                    .map_or_else(|| live.to_string(), code);
                let rendered = match (&difference.rendered, &difference.note) {
                    (Value::Null, Some(note)) => note.replace('|', "\\|"),
                    (Value::Null, None) => "not set".to_string(),
                    (rendered, _) => code(rendered),
                };
                let _ = writeln!(
                    md,
                    "| `{kind}` | `{path}` | {count} | `{}` | {rendered} | {live} |",
                    resource.name
                );
            }
        }

        self.write_only(md);
        self.provider_tags(md);

        self.list(
            md,
            "Could not be checked",
            "Not established either way. A resource of a kind with no entry in the plan check is neither compared nor observed ready, so anything rendered only after it is missing.",
            Status::CouldNotCheck,
        );
        if !self.unchecked_kinds.is_empty() {
            let _ = writeln!(md, "\nKinds with no entry in the plan check yet:\n");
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
                let shown: Vec<String> = names
                    .iter()
                    .take(3)
                    .map(|name| format!("`{name}`"))
                    .collect();
                let more = match names.len().saturating_sub(shown.len()) {
                    0 => String::new(),
                    more => format!(" and {more} more"),
                };
                let _ = writeln!(
                    md,
                    "- {} `{kind}` ({}{more}): {detail}",
                    names.len(),
                    shown.join(", ")
                );
                let templates: std::collections::BTreeSet<&String> = self
                    .with_status(Status::OutsideAws)
                    .filter(|resource| resource.kind == kind && resource.detail == detail)
                    .flat_map(|resource| &resource.template)
                    .collect();
                for template in templates {
                    let _ = writeln!(md, "  - `{template}`");
                }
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
                    .entry((
                        missing.live.kind.as_str(),
                        missing.xr.as_str(),
                        missing.reason.as_str(),
                    ))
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
                    .entry((
                        unledgered.live.kind.as_str(),
                        unledgered.xr.as_str(),
                        unledgered.ledger.as_str(),
                    ))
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
                    first
                        .managed_resource
                        .rsplit(" > ")
                        .next()
                        .unwrap_or_default()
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
