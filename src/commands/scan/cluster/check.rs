//! The cluster check: every managed resource the applied XRs composed in a
//! real control plane, judged against what its provider really observed.
//!
//! For each one it establishes, from the cluster's own objects:
//! - whether `spec.managementPolicies` is exactly `["Observe"]`;
//! - `Synced` and `Ready`, with the provider's message when one is false;
//! - whether the provider found the live resource: an external name and a
//!   populated `status.atProvider`;
//! - the differences between `spec.forProvider` (and `spec.initProvider`)
//!   and that **observed** `status.atProvider`, the fields left out whose
//!   silence the provider reads as a value included.
//!
//! The comparison is the plan check's own (`verify::compare`, with the
//! rules each kind declares in `verify::live`): the same comparer, fed the
//! provider's observation where the plan check feeds what the scan read. So
//! the two can be laid side by side, and where they disagree the offline
//! model is wrong about that resource ([`Disagreement`]). They agree on a
//! resource only when both say the same of the same fields for the same
//! reason: two that call it "not exact", each over something else, do not.
//!
//! # Fields left out
//! For a field the spec does not state, the provider's observation is the
//! live value, and better evidence than the scan's own reading: it is what
//! the provider will plan from. So it answers, where it has the field. Where
//! it has not, the scan's reading is asked, because an empty list and a field
//! nobody read look alike there (`verify::compare`, "A field left out, in a
//! real cluster"). A field the two read differently is reported as such
//! ([`Finding::disputed`]) even if either reading means no change: finding
//! those is what this check is for.
//!
//! Which live resource a managed resource stands for is also the plan
//! check's answer (`verify::plan::evaluate` on the object as it is in the
//! cluster): its identifier by `verify::identity`, its references by
//! `verify::references`, its ledger id by the registry, and the rule that an
//! IAM role is not proven while an attachment of it cannot be found.
//!
//! # How "no diff" is established
//! By the comparison above, because the provider says nothing itself. For an
//! observe-only resource of a Terraform plugin SDK kind (most AWS kinds) the
//! provider does not compute a diff at all: `Observe` skips it when the
//! policies are exactly `["Observe"]` and reports the resource up to date
//! (upjet v2.5.1 `pkg/controller/external_tfpluginsdk.go:546-557`, the same
//! at 4f0ed97a93f0, which provider-upjet-aws v2.11.0 pins). For a Terraform
//! plugin framework kind it does compute one
//! (`external_tfpluginfw.go:757`), but the only trace is a debug log line of
//! the managed reconciler, "Skipping update due to managementPolicies"
//! (crossplane-runtime v2.5.0 `pkg/reconciler/managed/reconciler.go:1655-1657`).
//! No condition, annotation or event carries it. What the cluster does say
//! is whether the resource exists: an observe-only resource that is not
//! found gets `Synced=False` with "external resource does not exist"
//! (`reconciler.go:1314-1316`), which is reported here as not found.
//!
//! The provider binary can also be asked directly: `provider internal
//! diff-server` serves `upjet.diff.v1alpha1.PlanService/Plan`, which plans
//! a desired object against an observed one without calling AWS. It is not
//! used here. Tried with made-up objects in a pod with no route out of the
//! cluster (provider-aws-organizations v2.11.0): it answers no-op for an
//! equal pair and names the field of an unequal one, but answers no-op for
//! any pair whose desired policies are `["Observe"]`, so each object would
//! have to be sent as fully managed; an equal `Account` still comes back
//! as an update, with four changes of origin `ORIGIN_PROVIDER` (defaults
//! and Crossplane's own tags) to tell from the one of origin
//! `ORIGIN_DESIRED_STATE`; it resolves no references; and it is one 600 MB
//! process for each provider and account. It would be a second opinion on
//! the comparison above, at that cost.
//!
//! # Assumptions
//! - The XRs were applied from the scan output this is given, into the
//!   cluster this is pointed at. An XR of the scan that is not in the
//!   cluster is a problem in the report, not an error.
//! - Composed resources are found through `spec.crossplane.resourceRefs`
//!   (Crossplane 2), and an object is an XR when the cluster has an XRD for
//!   its kind. What an XR has not composed yet is not seen.
//! - `status.atProvider` has every field of `spec.forProvider` by the same
//!   name, except sensitive ones (upjet generates both from one Terraform
//!   schema, the one to be a superset of the other: 4f0ed97a93f0
//!   `pkg/types/field.go:372-387`).
//! - An observe-only resource is not late-initialized, so its
//!   `spec.forProvider` holds what its composition set plus what Crossplane
//!   resolved from references.
//! - Nothing is counted for a resource no provider has reconciled: with no
//!   provider running, every resource is "not observed" and the figure is 0.
//! - Only a resource of an AWS provider can change AWS, so only those must
//!   be observe-only. Anything else an XR composes (a Kubernetes `Object`,
//!   a Helm release, a `Usage`) is "outside AWS", as in the plan check:
//!   listed with what it writes, not counted, and not a failure.
//! - Once `start` has written provider configs, a resource whose provider
//!   config is not among them had no credentials and is "not checked". The
//!   Foundation's own provider config is the management account's.

use super::install::{provider_pods, AWS_CONFIG_API_VERSION};
use super::kube::{Cluster, Unread};
use super::ScanOutput;
use crate::commands::scan::core::Resource;
use crate::commands::scan::verify::compare::{
    differences_observed, same_reading, Difference, Disputed, Why, WriteOnly, OPENID_URL_ASSUMED,
};
use crate::commands::scan::verify::expand::label;
use crate::commands::scan::verify::live::{ambiguous_provider_config, kind_of, Live};
use crate::commands::scan::verify::packages::{group_of, Packages};
use crate::commands::scan::verify::plan::{
    self, same_resource, Ambiguous, Context, ResourcePlan, Status,
};
use crate::commands::scan::verify::references::{Rendered, Resolver};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

pub const RESOURCE_NAME_ANNOTATION: &str = "crossplane.io/composition-resource-name";
/// What the managed reconciler says of an observe-only resource that does
/// not exist (crossplane-runtime v2.5.0 `reconciler.go:75`).
const NOT_EXIST: &str = "external resource does not exist";
const XRD_API_VERSION: &str = "apiextensions.crossplane.io/v2";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    /// Observe-only, found by its provider, nothing it sets differs from
    /// what the provider observed, and nothing it leaves out would change.
    ObservedExact,
    /// Observe-only and found, but a field it sets differs from the
    /// observation, or one it leaves out would change or is not known not to.
    ObservedWithDifferences,
    /// Observe-only and found, but of a kind the plan check has no rules
    /// for: compared without them, and not counted.
    UnknownKind,
    /// Its provider looked and says the live resource does not exist.
    NotFound,
    /// Its provider tried to observe it and failed; the message says why.
    ObserveFailed,
    /// No provider has reconciled it: it has no `Synced` condition.
    NotObserved,
    /// The run had no credentials for its account: the provider config it
    /// names is not in the cluster.
    NotChecked,
    /// Not a resource of an AWS provider: it writes to a cluster or only
    /// exists in the control plane, whatever its policies.
    OutsideAws,
    /// A resource of an AWS provider whose `managementPolicies` is not
    /// exactly `["Observe"]`.
    NotObserveOnly,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Condition {
    pub status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub message: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    /// The XRs that compose it, outermost first: `Foundation/acme > Organization/acme`.
    pub owner: String,
    pub api_version: String,
    pub kind: String,
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub namespace: String,
    pub resource_name: String,
    /// False for a composed object that is not a managed resource (a `Usage`).
    pub managed: bool,
    pub management_policies: Vec<String>,
    pub observe_only: bool,
    /// Whether it is a resource of an AWS provider that changes AWS.
    pub aws: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub synced: Option<Condition>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ready: Option<Condition>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_name: Option<String>,
    /// An external name and a populated `status.atProvider`.
    pub found: bool,
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
    /// The live resource it stands for, as the scan's ledger names it: the
    /// one it imports, or the one that is not proven while this is not found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live: Option<Resource>,
    /// `spec.forProvider` and `spec.initProvider` against the observed `status.atProvider`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub differences: Vec<Difference>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub write_only: Vec<WriteOnly>,
    /// Fields it leaves out that the scan and its provider read differently.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub disputed: Vec<Disputed>,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct XrFinding {
    pub xr: String,
    pub manifest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub synced: Option<Condition>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ready: Option<Condition>,
    /// XRs it composes, itself included.
    pub xrs: usize,
    pub managed_resources: usize,
    /// Composed objects that are neither XRs nor managed resources. They
    /// are listed with the resources, as outside AWS.
    pub other_objects: usize,
    /// The XRs among those, itself included, whose `Ready` is False, by
    /// the path that names them as owners.
    pub not_ready: Vec<String>,
    pub problems: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Headline {
    /// Live resources of kinds Hops models: adopted + did not fit, from the ledger.
    pub modeled: usize,
    /// Of `modeled`: the scan wrote an import for it.
    pub adopted: usize,
    /// Of `adopted`: every managed resource that stands for it is in the
    /// cluster, observe-only, found, and has zero differences.
    pub observed_exact: usize,
    /// Of `adopted`: a managed resource stands for it, but not all of that.
    pub not_exact: usize,
    /// Of `adopted`: no managed resource in the cluster stands for it.
    pub not_in_cluster: usize,
    /// Of `adopted`: a managed resource stands for it, in an account the
    /// run had no credentials for. Not in `not_exact`.
    pub not_checked: usize,
    pub percent: Option<f64>,
    /// `observed_exact` of the adopted that are in the cluster with
    /// credentials (`observed_exact + not_exact`).
    pub percent_of_checkable: Option<f64>,
}

/// One resource the offline plan check and the cluster do not agree on.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Disagreement {
    pub owner: String,
    pub kind: String,
    pub resource_name: String,
    /// The plan's status, or `absent` when the plan rendered no such resource.
    pub plan: String,
    /// The cluster's outcome, or `absent` when the cluster composed none.
    pub cluster: String,
    pub what: String,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanComparison {
    /// Managed resources both have, and the cluster has a verdict on.
    pub compared: usize,
    /// Of `compared`: the same verdict, and the same reasons for it.
    pub agree: usize,
    /// Of `agree`: both say nothing differs.
    pub agree_exact: usize,
    /// Of `agree`: both report the same fields, each for the same reason and
    /// with the same live value.
    pub agree_with_differences: usize,
    /// Both have it, but no provider observed it, so there is nothing to compare.
    pub not_observed: usize,
    /// Both have it, but the run had no credentials for its account.
    pub not_checked: usize,
    /// Composed objects that are not managed resources, by kind. The plan
    /// check lists managed resources only, so these are in the cluster alone.
    pub not_managed: BTreeMap<String, usize>,
    /// What the plan check rendered and the cluster has not composed, where
    /// the cause is visible.
    pub waiting: Vec<Waiting>,
    /// Where the two verdicts differ, or are the same for other reasons, or
    /// one side has a managed resource the other has not and nothing in the
    /// cluster says why.
    pub disagreements: Vec<Disagreement>,
}

/// Resources the plan check rendered that the cluster has not composed,
/// under an XR that is not Ready while resources it composes have not been
/// observed. A composition renders some resources only from what others
/// were observed as, and the plan check renders as if all were.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Waiting {
    /// The XR that is not Ready: the resources' own, or the nearest above it.
    pub xr: String,
    /// How many rendered resources under it are not composed.
    pub resources: usize,
    /// Of what it composes: not checked for lack of credentials, not
    /// reconciled by any provider, and not observed by one that tried.
    pub not_checked: usize,
    pub not_observed: usize,
    pub could_not_observe: usize,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterReport {
    pub context: String,
    /// Provider controller pods that were running when the cluster was read.
    pub provider_pods: Vec<String>,
    /// The scan was one of some parts only (`--only`), so the headline is too.
    pub partial: bool,
    pub headline: Headline,
    pub outcomes: BTreeMap<String, usize>,
    pub xrs: Vec<XrFinding>,
    pub resources: Vec<Finding>,
    /// Absent when the scan's report has no plan check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<PlanComparison>,
}

impl ClusterReport {
    pub fn not_observe_only(&self) -> impl Iterator<Item = &Finding> {
        self.resources
            .iter()
            .filter(|finding| finding.outcome == Outcome::NotObserveOnly)
    }
}

/// One ledger entry, as `report.json` lists it under `resources`.
pub struct LedgerEntry {
    pub resource: Resource,
    /// `adopted`, `misfit` or `outOfScope`.
    pub state: String,
}

pub fn ledger(report: &Value) -> Vec<LedgerEntry> {
    let text = |value: &Value| value.as_str().map(str::to_string);
    report["resources"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| LedgerEntry {
            resource: Resource {
                kind: text(&entry["kind"]).unwrap_or_default(),
                id: text(&entry["id"]).unwrap_or_default(),
                name: text(&entry["name"]),
                account: text(&entry["account"]),
                region: text(&entry["region"]),
            },
            state: text(&entry["state"]).unwrap_or_default(),
        })
        .collect()
}

fn condition(resource: &Value, kind: &str) -> Option<Condition> {
    let found = resource["status"]["conditions"]
        .as_array()?
        .iter()
        .find(|condition| condition["type"] == kind)?;
    let text = |key: &str| found[key].as_str().unwrap_or_default().to_string();
    Some(Condition {
        status: text("status"),
        reason: text("reason"),
        message: text("message"),
    })
}

fn is_populated(value: &Value) -> bool {
    value.as_object().is_some_and(|fields| !fields.is_empty())
}

/// A composed resource that is not an XR, as the cluster holds it, and the
/// XRs that compose it.
struct Composed {
    owner: String,
    resource: Value,
}

/// Reads kinds from the cluster once each. A kind that could not be read
/// ends the check: nothing can be said of what composes it or is of it. One
/// the cluster does not serve was read, and has no objects.
struct Reader<'a> {
    cluster: &'a dyn Cluster,
    /// The objects, or the API server's answer that it has no such kind.
    lists: BTreeMap<(String, String, String), Result<Vec<Value>, String>>,
    xr_kinds: BTreeSet<(String, String)>,
}

impl Reader<'_> {
    /// The object, or why there is none.
    fn get(
        &mut self,
        api_version: &str,
        kind: &str,
        namespace: &str,
        name: &str,
    ) -> Result<Result<Option<Value>, String>, String> {
        let key = (
            api_version.to_string(),
            kind.to_string(),
            namespace.to_string(),
        );
        if !self.lists.contains_key(&key) {
            let listed = match self.cluster.list(
                api_version,
                kind,
                Some(namespace).filter(|namespace| !namespace.is_empty()),
            ) {
                Ok(objects) => Ok(objects),
                Err(Unread::NotServed(error)) => Err(error),
                Err(Unread::Failed(error)) => {
                    return Err(format!("cannot read {kind} in the cluster: {error}"))
                }
            };
            self.lists.insert(key.clone(), listed);
        }
        Ok(match &self.lists[&key] {
            Ok(objects) => Ok(objects
                .iter()
                .find(|object| object["metadata"]["name"] == name)
                .cloned()),
            Err(error) => Err(error.clone()),
        })
    }

    /// Everything `xr` composes, at any depth.
    fn walk(
        &mut self,
        xr: &Value,
        owner: &str,
        depth: usize,
        into: &mut Vec<Composed>,
        finding: &mut XrFinding,
    ) -> Result<(), String> {
        finding.xrs += 1;
        // Far deeper than any package nests; stops a composition composing itself.
        if depth > 8 {
            finding
                .problems
                .push(format!("{owner}: XRs are nested too deep to follow"));
            return Ok(());
        }
        let namespace = xr["metadata"]["namespace"].as_str().unwrap_or_default();
        for reference in xr["spec"]["crossplane"]["resourceRefs"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let text = |key: &str| reference[key].as_str().unwrap_or_default();
            let (api_version, kind, name) = (text("apiVersion"), text("kind"), text("name"));
            let namespace = reference["namespace"].as_str().unwrap_or(namespace);
            let object = match self.get(api_version, kind, namespace, name)? {
                Ok(Some(object)) => object,
                Ok(None) => {
                    finding.problems.push(format!(
                        "{owner}: composes {kind}/{name}, which is not in the cluster"
                    ));
                    continue;
                }
                Err(error) => {
                    finding
                        .problems
                        .push(format!("{owner}: cannot read {kind}/{name}: {error}"));
                    continue;
                }
            };
            if self
                .xr_kinds
                .contains(&(group_of(api_version).to_string(), kind.to_string()))
            {
                let below = format!("{owner} > {}", label(&object));
                if condition(&object, "Ready").is_some_and(|ready| ready.status == "False") {
                    finding.not_ready.push(below.clone());
                }
                for (which, status) in [
                    ("Synced", condition(&object, "Synced")),
                    ("Ready", condition(&object, "Ready")),
                ] {
                    if let Some(status) = status
                        .filter(|status| status.status == "False" && !status.message.is_empty())
                    {
                        finding
                            .problems
                            .push(format!("{below}: {which} is False: {}", status.message));
                    }
                }
                self.walk(&object, &below, depth + 1, into, finding)?;
            } else {
                match object["spec"]["forProvider"].is_object() {
                    true => finding.managed_resources += 1,
                    false => finding.other_objects += 1,
                }
                into.push(Composed {
                    owner: owner.to_string(),
                    resource: object,
                });
            }
        }
        Ok(())
    }
}

fn is_set(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(_) => true,
    }
}

/// Drops every reference Crossplane has resolved: a `...Ref`, `...Refs` or
/// `...Selector` beside the field it fills, when that field is set. In a
/// cluster the field holds what the reference resolved to, and the field is
/// what is compared. A reference whose field is not set is left for
/// `verify::references`, which reports it.
///
/// The field a reference fills is named after it: `vpcIdRef` fills `vpcId`,
/// `subnetIdRefs` fills `subnetIds`, `principalIdFromGroupRef` fills
/// `principalId` (upjet generates the names so).
fn drop_resolved(value: &mut Value) {
    match value {
        Value::Array(items) => items.iter_mut().for_each(drop_resolved),
        Value::Object(fields) => {
            let resolved: Vec<String> = fields
                .keys()
                .filter(|key| {
                    let Some(base) = ["Selector", "Refs", "Ref"]
                        .iter()
                        .find_map(|suffix| key.strip_suffix(suffix))
                    else {
                        return false;
                    };
                    let short = base
                        .rfind("From")
                        .map(|at| &base[..at])
                        .filter(|short| !short.is_empty());
                    [Some(base), short]
                        .into_iter()
                        .flatten()
                        .filter(|name| !name.is_empty())
                        .any(|name| {
                            is_set(fields.get(name)) || is_set(fields.get(&format!("{name}s")))
                        })
                })
                .cloned()
                .collect();
            for key in resolved {
                fields.remove(&key);
            }
            fields.values_mut().for_each(drop_resolved);
        }
        _ => {}
    }
}

fn policies_of(resource: &Value) -> Vec<String> {
    // Crossplane's default when the field is absent is every action.
    match resource["spec"]["managementPolicies"].as_array() {
        Some(policies) => policies
            .iter()
            .map(|policy| {
                policy
                    .as_str()
                    .map_or_else(|| policy.to_string(), str::to_string)
            })
            .collect(),
        None => vec!["*".to_string()],
    }
}

/// What a composed resource outside AWS writes and where, in a sentence.
/// `plan_says` is the plan check's sentence for the same object.
fn writes(resource: &Value, policies: &[String], plan_says: &str) -> String {
    let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
    let kind = text(&resource["kind"]);
    let parameters = &resource["spec"]["forProvider"];
    if !parameters.is_object() {
        return match kind.as_str() {
            "Usage" => "a Crossplane `Usage`, not a managed resource: it keeps one composed resource from being deleted while another uses it, in the control plane only".to_string(),
            _ => format!(
                "a `{kind}.{}` object, not a managed resource: it exists in the control plane only, and no provider acts on it",
                group_of(resource["apiVersion"].as_str().unwrap_or_default())
            ),
        };
    }
    let does = match policies {
        [only] if only == "*" => "it creates, updates and deletes".to_string(),
        [only] if only == "Observe" => "it only reads".to_string(),
        _ => format!(
            "with managementPolicies [{}] it acts on",
            policies.join(", ")
        ),
    };
    let reference = &resource["spec"]["providerConfigRef"];
    let through = format!(
        "through the provider config `{}/{}`",
        reference["kind"]
            .as_str()
            .unwrap_or("ClusterProviderConfig"),
        reference["name"].as_str().unwrap_or("default")
    );
    let manifest = &parameters["manifest"];
    if kind == "Object" && manifest.is_object() {
        let written = text(&manifest["kind"]);
        let mut sentence = format!(
            "writes to a cluster, not to AWS: {does} the `{written}` `{}`",
            text(&manifest["metadata"]["name"])
        );
        if let Some(namespace) = manifest["metadata"]["namespace"].as_str() {
            let _ = write!(sentence, " in namespace `{namespace}`");
        }
        let _ = write!(sentence, ", {through}");
        if let Some(role) = manifest["spec"]["assumeRoleChain"][0]["roleARN"].as_str() {
            let _ = write!(
                sentence,
                "; that {written} has an AWS provider assume `{role}` with credentials from `{}`",
                text(&manifest["spec"]["credentials"]["source"])
            );
        }
        return sentence;
    }
    if kind == "Release" && parameters["chart"].is_object() {
        return format!(
            "writes to a cluster, not to AWS: {does} the Helm release of chart `{}` in namespace `{}`, {through}",
            text(&parameters["chart"]["name"]),
            text(&parameters["namespace"])
        );
    }
    plan_says.to_string()
}

/// What is wrong with an observed resource, by kind of finding: a field it
/// sets is one thing, a field it leaves out another.
fn summary(differences: &[Difference]) -> String {
    let count = |of: fn(Why) -> bool| {
        differences
            .iter()
            .filter(|difference| of(difference.why))
            .count()
    };
    [
        (count(|why| matches!(why, Why::Differs | Why::NoLiveValue)), "of the fields it sets differ from what the provider observed"),
        (count(|why| why == Why::Reference), "of the fields it sets are references Crossplane has not resolved"),
        (count(|why| why == Why::Unstated), "of the fields it leaves out are not what the provider would then plan"),
        (count(|why| why == Why::NotRead), "of the fields it leaves out were not reported by the provider, so what is live is not known"),
    ]
    .into_iter()
    .filter(|(count, _)| *count > 0)
    .map(|(count, what)| format!("{count} {what}"))
    .collect::<Vec<_>>()
    .join("; ")
}

/// Judges one composed resource as the cluster holds it. `offline` is the
/// plan check's reading of the same object, for what it stands for;
/// `scanned` what the scan read of the live resource, if it has it.
fn judge(
    owner: &str,
    resource: &Value,
    resolved: &Value,
    offline: &ResourcePlan,
    scanned: Option<&Live>,
) -> Finding {
    let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
    let metadata = &resource["metadata"];
    let api_version = text(&resource["apiVersion"]);
    let kind = text(&resource["kind"]);
    let group = group_of(&api_version);
    let managed = resource["spec"]["forProvider"].is_object();
    // An object that is not a managed resource has no policies.
    let management_policies = if managed {
        policies_of(resource)
    } else {
        Vec::new()
    };
    let at_provider = &resource["status"]["atProvider"];
    let external_name = metadata["annotations"]["crossplane.io/external-name"]
        .as_str()
        .filter(|name| !name.is_empty())
        .map(str::to_string);
    let mut finding = Finding {
        owner: owner.to_string(),
        name: text(&metadata["name"]),
        namespace: text(&metadata["namespace"]),
        resource_name: text(&metadata["annotations"][RESOURCE_NAME_ANNOTATION]),
        managed,
        observe_only: management_policies == ["Observe"],
        aws: managed && offline.status != Status::OutsideAws,
        synced: condition(resource, "Synced"),
        ready: condition(resource, "Ready"),
        found: external_name.is_some() && is_populated(at_provider),
        external_name,
        outcome: Outcome::NotObserved,
        detail: String::new(),
        live: offline.stands_for().cloned(),
        differences: Vec::new(),
        write_only: Vec::new(),
        disputed: Vec::new(),
        management_policies,
        api_version: api_version.clone(),
        kind: kind.clone(),
    };
    let policies = format!(
        "managementPolicies is [{}]",
        finding.management_policies.join(", ")
    );
    let failed = finding
        .synced
        .as_ref()
        .filter(|synced| synced.status == "False")
        .cloned();

    if !finding.aws {
        finding.outcome = Outcome::OutsideAws;
        finding.detail = writes(resource, &finding.management_policies, &offline.detail);
    } else if finding.found {
        let known = kind_of(group, &kind);
        let observed = Live {
            // Only the observation is used by the comparison.
            resource: Resource::new("", ""),
            at_provider: at_provider.clone(),
            // Nothing says which fields a provider did not read: the
            // comparison tells by what is missing.
            unread: &[],
        };
        for root in ["forProvider", "initProvider"] {
            let parameters = &resolved["spec"][root];
            if parameters.is_object() {
                let sets = known.map_or(&[][..], |known| known.sets);
                let compared = differences_observed(
                    &format!("spec.{root}"),
                    parameters,
                    &observed,
                    scanned,
                    sets,
                );
                finding.differences.extend(compared.differences);
                finding.write_only.extend(compared.write_only);
                finding.disputed.extend(compared.disputed);
            }
        }
        finding.outcome = match (known, finding.differences.is_empty()) {
            (None, _) => Outcome::UnknownKind,
            (Some(_), true) => Outcome::ObservedExact,
            (Some(_), false) => Outcome::ObservedWithDifferences,
        };
        finding.detail = match finding.outcome {
            Outcome::UnknownKind => format!(
                "no plan check is registered for {kind}.{group}: compared without its rules ({} differences), and not counted",
                finding.differences.len()
            ),
            Outcome::ObservedWithDifferences => summary(&finding.differences),
            _ => String::new(),
        };
        if finding.live.is_none() && known.is_some() {
            let _ = write!(
                finding.detail,
                "{}the provider found it, but the scan's inventory has no such resource: {}",
                if finding.detail.is_empty() { "" } else { "; " },
                offline.detail
            );
        }
    } else if let Some(synced) = failed {
        finding.outcome = if synced.message.contains(NOT_EXIST) {
            Outcome::NotFound
        } else {
            Outcome::ObserveFailed
        };
        finding.detail = format!("Synced is False ({}): {}", synced.reason, synced.message);
    } else if finding.synced.is_some() {
        // Reconciled without an error, and still nothing observed.
        finding.outcome = Outcome::NotFound;
        finding.detail = match &finding.external_name {
            Some(_) => "its provider reconciled it but reports no status.atProvider".to_string(),
            None => {
                "its provider reconciled it, but it has no external name to be found by".to_string()
            }
        };
    } else {
        finding.detail = "no provider has reconciled it: it has no Synced condition".to_string();
    }
    // The worst finding wins, and keeps what was learned on the way to it.
    // Only a resource of an AWS provider can write to AWS.
    if finding.aws && !finding.observe_only {
        finding.outcome = Outcome::NotObserveOnly;
        finding.detail = match finding.detail.is_empty() {
            true => policies,
            false => format!("{policies}; {}", finding.detail),
        };
    }
    finding
}

/// The AWS provider configs in the cluster: kind, namespace and name.
type ProviderConfigs = BTreeSet<(String, String, String)>;

/// Why `resource` could not be checked, when the run gave no credentials
/// for its account: `start` wrote provider configs, and not the one it
/// names. `own` is the provider config of the account the scan ran in.
fn no_credentials(resource: &Value, configs: &ProviderConfigs, own: &str) -> Option<String> {
    // Before `start` nothing has credentials, and nothing claims a check.
    if configs.is_empty() {
        return None;
    }
    let reference = &resource["spec"]["providerConfigRef"];
    let kind = reference["kind"]
        .as_str()
        .unwrap_or("ClusterProviderConfig");
    let name = reference["name"].as_str().unwrap_or("default");
    let namespace = match kind {
        "ProviderConfig" => resource["metadata"]["namespace"]
            .as_str()
            .unwrap_or_default(),
        _ => "",
    };
    if configs.contains(&(kind.to_string(), namespace.to_string(), name.to_string())) {
        return None;
    }
    let account = if name == own {
        "the management account".to_string()
    } else {
        format!("the account `{name}`")
    };
    Some(format!("not checked: no credentials for {account} (its provider config `{kind}/{name}` is not in the cluster)"))
}

fn outcome_name(outcome: Outcome) -> String {
    serde_json::to_value(outcome)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// The figure the owner asked for: of the live resources of kinds Hops
/// models, how many are adopted and observed in the cluster with zero
/// differences. A live resource counts only when every managed resource
/// that stands for it is observed exact.
fn headline(entries: &[LedgerEntry], findings: &[Finding]) -> Headline {
    let mut headline = Headline::default();
    for entry in entries {
        match entry.state.as_str() {
            "adopted" => {}
            "misfit" => {
                headline.modeled += 1;
                continue;
            }
            _ => continue,
        }
        headline.modeled += 1;
        headline.adopted += 1;
        let outcomes = findings
            .iter()
            .filter(|finding| {
                finding
                    .live
                    .as_ref()
                    .is_some_and(|live| same_resource(&entry.resource, live))
            })
            .map(|finding| finding.outcome);
        let outcomes: Vec<Outcome> = outcomes.collect();
        if outcomes.is_empty() {
            headline.not_in_cluster += 1;
        } else if outcomes.contains(&Outcome::NotChecked) {
            headline.not_checked += 1;
        } else if outcomes
            .iter()
            .all(|outcome| *outcome == Outcome::ObservedExact)
        {
            headline.observed_exact += 1;
        } else {
            headline.not_exact += 1;
        }
    }
    let percent = |of: usize| (of > 0).then(|| headline.observed_exact as f64 * 100.0 / of as f64);
    headline.percent = percent(headline.modeled);
    headline.percent_of_checkable = percent(headline.observed_exact + headline.not_exact);
    headline
}

/// What the plan check's status and the cluster's outcome say about the
/// same thing, or `None` when the cluster has no verdict to compare.
fn verdicts(planned: &Value, outcome: Outcome) -> Option<(&'static str, &'static str)> {
    let plan = match planned["status"].as_str().unwrap_or_default() {
        "adopted-exact" => "exact",
        "adopted-with-differences" => "differences",
        "would-create" | "would-not-find" => "not found",
        "not-observe-only" => "not observe-only",
        "outside-aws" => "outside AWS",
        _ => "unchecked",
    };
    let cluster = match outcome {
        Outcome::ObservedExact => "exact",
        Outcome::ObservedWithDifferences => "differences",
        Outcome::NotFound => "not found",
        Outcome::NotObserveOnly => "not observe-only",
        Outcome::OutsideAws => "outside AWS",
        Outcome::UnknownKind => "unchecked",
        Outcome::NotObserved | Outcome::ObserveFailed | Outcome::NotChecked => return None,
    };
    Some((plan, cluster))
}

/// Fields as the report names them.
fn fields<'a>(paths: impl IntoIterator<Item = &'a str>) -> String {
    paths
        .into_iter()
        .map(|path| format!("`{path}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Where the plan check's differences and the cluster's part for a resource
/// both call exact or not, or `None` when they say the same of the same
/// fields. Both lists as the reports hold them. Values are not repeated here,
/// so that a report can group by the sentence.
fn parted(
    planned: &Value,
    finding: &Finding,
    plan_says: &str,
    cluster_says: &str,
) -> Option<String> {
    let observed = serde_json::to_value(&finding.differences).unwrap_or_default();
    let by_path = |differences: &Value| -> BTreeMap<String, Value> {
        let path = |difference: &Value| difference["path"].as_str().map(str::to_string);
        differences
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|difference| Some((path(difference)?, difference.clone())))
            .collect()
    };
    let (plan, cluster) = (by_path(&planned["differences"]), by_path(&observed));
    // What one side has and the other has not: the paths known to differ, the
    // ones nobody read and the unresolved references, each with its sentence.
    let one_sided = |side: &BTreeMap<String, Value>, sentences: [&str; 3]| {
        let class = |difference: &Value| match difference["why"].as_str() {
            Some("not-read") => 1,
            Some("reference") => 2,
            _ => 0,
        };
        let of = |wanted: usize| {
            fields(
                side.iter()
                    .filter(|(_, difference)| class(difference) == wanted)
                    .map(|(path, _)| path.as_str()),
            )
        };
        let said: Vec<String> = (0..3)
            .map(|class| (of(class), sentences[class]))
            .filter(|(paths, _)| !paths.is_empty())
            .map(|(paths, said)| said.replace("{}", &paths))
            .collect();
        said.join("; ")
    };
    let disputed = fields(
        finding
            .disputed
            .iter()
            .map(|disputed| disputed.path.as_str()),
    );
    match (plan_says, cluster_says) {
        ("exact", "exact") if disputed.is_empty() => None,
        ("exact", "exact") => Some(format!("both call it exact, but the scan and the provider read other values for {disputed}, which it leaves out")),
        ("exact", _) => Some(format!(
            "the plan check proved it exact; {}",
            one_sided(&cluster, ["the provider observed other values for {}", "the provider did not report {}", "Crossplane has not resolved {}"])
        )),
        (_, "exact") => Some(one_sided(&plan, [
            "the plan check reported differences at {}; the provider observed none",
            "the scan did not read {}; the provider observed what it would plan",
            "the plan check could not resolve {}; in the cluster nothing differs",
        ])),
        _ if !plan.keys().eq(cluster.keys()) => {
            let only = |a: &BTreeMap<String, Value>, b: &BTreeMap<String, Value>| fields(a.keys().filter(|path| !b.contains_key(*path)).map(String::as_str));
            Some(format!(
                "both report differences, at other fields: only the plan check at [{}], only the cluster at [{}]",
                only(&plan, &cluster),
                only(&cluster, &plan)
            ))
        }
        _ => {
            let sets = kind_of(group_of(&finding.api_version), &finding.kind).map_or(&[][..], |known| known.sets);
            let shared = || plan.iter().map(|(path, planned)| (path.as_str(), planned, &cluster[path]));
            let reasons: Vec<String> = shared()
                .filter(|(_, planned, observed)| planned["why"] != observed["why"])
                .map(|(path, planned, observed)| format!("`{path}` is {} to the plan check and {} to the cluster", reason(planned), reason(observed)))
                .collect();
            let values = fields(shared().filter(|(path, planned, observed)| {
                planned["why"] == observed["why"] && !same_reading(path, planned.get("live"), observed.get("live"), sets)
            }).map(|(path, _, _)| path));
            let values = (!values.is_empty()).then(|| format!("the scan and the provider read other live values for {values}"));
            let said: Vec<String> = reasons.into_iter().chain(values).collect();
            match (said.is_empty(), disputed.is_empty()) {
                (false, _) => Some(format!("both report the same fields, for other reasons: {}", said.join("; "))),
                (true, false) => Some(format!("both report the same differences, but the scan and the provider read other values for {disputed}, which it leaves out")),
                (true, true) => None,
            }
        }
    }
}

/// Why a field is reported, in words.
fn reason(difference: &Value) -> &'static str {
    match difference["why"].as_str().unwrap_or_default() {
        "differs" => "set to another value than the live one",
        "no-live-value" => "set where live has no value",
        "not-read" => "not read",
        "reference" => "an unresolved reference",
        "unstated" => "left out and would change",
        _ => "reported for no stated reason",
    }
}

/// Lays the cluster's findings beside the plan check's, resource by
/// resource. They are matched by the XRs that compose them, their kind and
/// their composition resource name, which both sides carry.
fn compare_with_plan(plan: &Value, findings: &[Finding], xrs: &[XrFinding]) -> PlanComparison {
    type Key = (String, String, String);
    let mut comparison = PlanComparison::default();
    let mut planned: BTreeMap<Key, &Value> = BTreeMap::new();
    for resource in plan["xrs"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|xr| xr["resources"].as_array().into_iter().flatten())
    {
        let text = |key: &str| resource[key].as_str().unwrap_or_default().to_string();
        planned.insert(
            (text("owner"), text("kind"), text("resourceName")),
            resource,
        );
    }
    let mut disagree = |key: &Key, plan: &str, cluster: &str, what: String| {
        comparison.disagreements.push(Disagreement {
            owner: key.0.clone(),
            kind: key.1.clone(),
            resource_name: key.2.clone(),
            plan: plan.to_string(),
            cluster: cluster.to_string(),
            what,
        });
    };
    let mut seen = BTreeSet::new();
    let (mut compared, mut agree, mut not_observed, mut not_checked) = (0, 0, 0, 0);
    let (mut agree_exact, mut agree_with_differences) = (0, 0);
    let mut not_managed: BTreeMap<String, usize> = BTreeMap::new();
    for finding in findings {
        let key = (
            finding.owner.clone(),
            finding.kind.clone(),
            finding.resource_name.clone(),
        );
        seen.insert(key.clone());
        let outcome = outcome_name(finding.outcome);
        let Some(resource) = planned.get(&key) else {
            match finding.managed {
                true => disagree(
                    &key,
                    "absent",
                    &outcome,
                    "the cluster composed it; the plan check rendered no such resource".to_string(),
                ),
                false => *not_managed.entry(finding.kind.clone()).or_default() += 1,
            }
            continue;
        };
        let status = resource["status"].as_str().unwrap_or_default();
        let Some((plan_says, cluster_says)) = verdicts(resource, finding.outcome) else {
            match finding.outcome {
                Outcome::NotChecked => not_checked += 1,
                _ => not_observed += 1,
            }
            continue;
        };
        compared += 1;
        let judged = |says: &str| matches!(says, "exact" | "differences");
        let parted = match judged(plan_says) && judged(cluster_says) {
            true => parted(resource, finding, plan_says, cluster_says),
            false if plan_says == cluster_says => None,
            false => Some(format!(
                "the plan check says {plan_says}, the cluster says {cluster_says}: {}",
                finding.detail
            )),
        };
        match (parted, cluster_says) {
            (Some(what), _) => {
                disagree(&key, status, &outcome, what);
                continue;
            }
            (None, "exact") => agree_exact += 1,
            (None, "differences") => agree_with_differences += 1,
            (None, _) => {}
        }
        agree += 1;
    }
    // What an XR that is not Ready still waits for, of all it composes at any depth.
    let not_ready: BTreeSet<&str> = xrs
        .iter()
        .flat_map(|xr| &xr.not_ready)
        .map(String::as_str)
        .collect();
    let waits_for = |xr: &str| {
        let mut waiting = Waiting {
            xr: xr.to_string(),
            ..Waiting::default()
        };
        for finding in findings
            .iter()
            .filter(|finding| finding.owner == xr || finding.owner.starts_with(&format!("{xr} > ")))
        {
            match finding.outcome {
                Outcome::NotChecked => waiting.not_checked += 1,
                Outcome::NotObserved => waiting.not_observed += 1,
                Outcome::ObserveFailed | Outcome::NotFound => waiting.could_not_observe += 1,
                _ => {}
            }
        }
        (waiting.not_checked + waiting.not_observed + waiting.could_not_observe > 0)
            .then_some(waiting)
    };
    let mut waiting: BTreeMap<String, Waiting> = BTreeMap::new();
    for (key, resource) in &planned {
        if seen.contains(key) {
            continue;
        }
        // Its own XR, then each one above it.
        let mut owners = vec![key.0.as_str()];
        while let Some((above, _)) = owners[owners.len() - 1].rsplit_once(" > ") {
            owners.push(above);
        }
        match owners
            .into_iter()
            .filter(|owner| not_ready.contains(owner))
            .find_map(waits_for)
        {
            Some(cause) => waiting.entry(cause.xr.clone()).or_insert(cause).resources += 1,
            None => {
                let status = resource["status"].as_str().unwrap_or_default();
                disagree(
                    key,
                    status,
                    "absent",
                    "the plan check rendered it; the cluster composed no such resource".to_string(),
                );
            }
        }
    }
    comparison.not_managed = not_managed;
    comparison.waiting = waiting.into_values().collect();
    comparison.compared = compared;
    comparison.agree = agree;
    comparison.agree_exact = agree_exact;
    comparison.agree_with_differences = agree_with_differences;
    comparison.not_observed = not_observed;
    comparison.not_checked = not_checked;
    comparison
}

/// An error means something could not be read, and that nothing is known:
/// there is no report of the rest, which could pass for all there is.
pub fn check(cluster: &dyn Cluster, scan: &ScanOutput) -> Result<ClusterReport, String> {
    let mut reader = Reader {
        cluster,
        lists: BTreeMap::new(),
        xr_kinds: BTreeSet::new(),
    };
    for definition in cluster.list(XRD_API_VERSION, "CompositeResourceDefinition", None)? {
        let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
        reader.xr_kinds.insert((
            text(&definition["spec"]["group"]),
            text(&definition["spec"]["names"]["kind"]),
        ));
    }

    let mut report = ClusterReport {
        context: cluster.context().to_string(),
        provider_pods: provider_pods(cluster)?,
        partial: scan.report["summary"]["partial"] == true,
        ..ClusterReport::default()
    };
    let mut composed = Vec::new();
    for (path, manifest) in &scan.manifests {
        let mut finding = XrFinding {
            xr: label(manifest),
            manifest: path.clone(),
            ..XrFinding::default()
        };
        let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
        let (api_version, kind) = (text(&manifest["apiVersion"]), text(&manifest["kind"]));
        let (namespace, name) = (
            text(&manifest["metadata"]["namespace"]),
            text(&manifest["metadata"]["name"]),
        );
        match reader.get(&api_version, &kind, &namespace, &name)? {
            Ok(Some(xr)) => {
                finding.synced = condition(&xr, "Synced");
                finding.ready = condition(&xr, "Ready");
                if finding
                    .ready
                    .as_ref()
                    .is_some_and(|ready| ready.status == "False")
                {
                    finding.not_ready.push(finding.xr.clone());
                }
                if finding.synced.is_none() {
                    finding.problems.push(format!(
                        "{}: Crossplane has not reconciled it: it has no Synced condition",
                        finding.xr
                    ));
                }
                if let Some(synced) = finding
                    .synced
                    .as_ref()
                    .filter(|synced| synced.status == "False")
                {
                    finding.problems.push(format!(
                        "{}: Synced is False: {}",
                        finding.xr, synced.message
                    ));
                }
                let owner = finding.xr.clone();
                reader.walk(&xr, &owner, 0, &mut composed, &mut finding)?;
            }
            Ok(None) => finding.problems.push(format!(
                "{}: not in the cluster; apply {path} first",
                finding.xr
            )),
            Err(error) => finding
                .problems
                .push(format!("{}: cannot read it: {error}", finding.xr)),
        }
        report.xrs.push(finding);
    }

    // Judged only once everything is read: a reference may point at a
    // resource another XR composes.
    let pool: Vec<Rendered> = composed
        .iter()
        .map(|composed| Rendered {
            owner: &composed.owner,
            resource: &composed.resource,
        })
        .collect();
    let ambiguous = scan
        .manifests
        .iter()
        .find(|(_, manifest)| manifest["kind"] == "Foundation")
        .and_then(|(_, foundation)| foundation["spec"]["providerConfigRef"]["name"].as_str())
        .and_then(|own| {
            let member_account = ambiguous_provider_config(&scan.inventory, own)?;
            Some(Ambiguous {
                provider_config: own.to_string(),
                member_account,
            })
        });
    let own = scan
        .manifests
        .iter()
        .find(|(_, manifest)| manifest["kind"] == "Foundation")
        .and_then(|(_, foundation)| foundation["spec"]["providerConfigRef"]["name"].as_str())
        .unwrap_or("default");
    let mut configs = ProviderConfigs::new();
    for kind in ["ProviderConfig", "ClusterProviderConfig"] {
        let listed = match cluster.list(AWS_CONFIG_API_VERSION, kind, None) {
            Ok(listed) => listed,
            // A cluster that does not serve the kind has none.
            Err(Unread::NotServed(_)) => Vec::new(),
            Err(Unread::Failed(error)) => {
                return Err(format!("cannot read {kind} in the cluster: {error}"))
            }
        };
        for config in listed {
            // One a later `start` removed stays, marked, while it is in use.
            if !config["metadata"]["deletionTimestamp"].is_null() {
                continue;
            }
            let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
            configs.insert((
                kind.to_string(),
                text(&config["metadata"]["namespace"]),
                text(&config["metadata"]["name"]),
            ));
        }
    }
    let packages = Packages::default();
    let context = Context {
        inventory: &scan.inventory,
        pool: &pool,
        packages: &packages,
        ambiguous: ambiguous.as_ref(),
    };
    let resolver = Resolver {
        inventory: &scan.inventory,
        pool: &pool,
    };
    for composed in &composed {
        let offline = plan::evaluate(&composed.resource, &composed.owner, Vec::new(), &context);
        // Crossplane leaves a resolved reference beside the field it filled;
        // the comparison wants the field alone.
        let mut fields = composed.resource.clone();
        for root in ["forProvider", "initProvider"] {
            drop_resolved(&mut fields["spec"][root]);
        }
        let resolved = resolver.resolve(&fields, &composed.owner);
        // What the scan read of the live resource this imports.
        let scanned = offline.live.as_ref().and_then(|_| {
            let known = kind_of(group_of(&offline.api_version), &offline.kind)?;
            (known.live)(
                &scan.inventory,
                offline.external_name.as_deref()?,
                &resolved.resource,
            )
        });
        let mut finding = judge(
            &composed.owner,
            &composed.resource,
            &resolved.resource,
            &offline,
            scanned.as_ref(),
        );
        for difference in &mut finding.differences {
            if let Some(unresolved) = resolved.unresolved.get(&difference.path) {
                difference.note = Some(unresolved.clone());
            }
        }
        // Not a failure to observe, and not "not found": nobody could look.
        if finding.aws && !finding.found && finding.outcome != Outcome::NotObserveOnly {
            if let Some(why) = no_credentials(&composed.resource, &configs, own) {
                finding.outcome = Outcome::NotChecked;
                finding.detail = why;
            }
        }
        *report
            .outcomes
            .entry(outcome_name(finding.outcome))
            .or_default() += 1;
        report.resources.push(finding);
    }
    report.headline = headline(&ledger(&scan.report), &report.resources);
    if scan.report["plan"].is_object() {
        report.plan = Some(compare_with_plan(
            &scan.report["plan"],
            &report.resources,
            &report.xrs,
        ));
    }
    Ok(report)
}

fn code(value: &Value) -> String {
    format!("`{}`", value.to_string().replace('|', "\\|"))
}

impl Headline {
    pub fn sentence(&self) -> String {
        let Some(percent) = self.percent else {
            return "The scan found no live resources of kinds Hops models.".to_string();
        };
        let mut sentence = format!(
            "Of {} live resources of kinds Hops models, {} are adopted and observed in the cluster with zero differences: {percent:.1}%.",
            self.modeled, self.observed_exact
        );
        // A run without credentials for some account says what it could check.
        if self.not_checked > 0 {
            let _ = write!(
                sentence,
                " {} of the {} adopted are in an account this run had no credentials for and were not checked. Of the {} that are in the cluster and could be checked, {} are observed with zero differences",
                self.not_checked,
                self.adopted,
                self.observed_exact + self.not_exact,
                self.observed_exact
            );
            match self.percent_of_checkable {
                Some(percent) => {
                    let _ = write!(sentence, ": {percent:.1}%.");
                }
                None => sentence.push('.'),
            }
        }
        sentence
    }
}

impl ClusterReport {
    fn with(&self, outcome: Outcome) -> Vec<&Finding> {
        self.resources
            .iter()
            .filter(|finding| finding.outcome == outcome)
            .collect()
    }

    /// One line per kind and reason; the JSON report lists every resource.
    fn list(&self, md: &mut String, title: &str, intro: &str, findings: Vec<&Finding>) {
        if findings.is_empty() {
            return;
        }
        let _ = writeln!(md, "\n### {title}\n\n{intro}\n");
        Self::grouped(md, findings);
    }

    fn grouped(md: &mut String, findings: Vec<&Finding>) {
        let mut groups: BTreeMap<(&str, &str), Vec<&Finding>> = BTreeMap::new();
        for finding in findings {
            groups
                .entry((finding.kind.as_str(), finding.detail.as_str()))
                .or_default()
                .push(finding);
        }
        for ((kind, detail), findings) in groups {
            let names: Vec<String> = findings
                .iter()
                .take(3)
                .map(|finding| format!("`{}`", finding.name))
                .collect();
            let more = match findings.len().saturating_sub(names.len()) {
                0 => String::new(),
                more => format!(" and {more} more"),
            };
            let _ = writeln!(
                md,
                "- {} `{kind}` ({}{more}, under {}): {detail}",
                findings.len(),
                names.join(", "),
                findings[0].owner
            );
        }
    }

    pub fn markdown(&self) -> String {
        let mut md = format!(
            "## Cluster check\n\nRead from the cluster `{}`.\n\n",
            self.context
        );
        let headline = &self.headline;
        let _ = writeln!(md, "{}", headline.sentence());
        if self.partial {
            let _ = writeln!(md, "\nThat is of the parts scanned: the scan's `--only` left out others, which `report.md` names.");
        }
        if headline.modeled > 0 {
            let _ = writeln!(md, "\n| Live resources | |\n|---|---:|");
            for (what, count) in [
                (
                    "Of kinds Hops models (adopted + did not fit)",
                    headline.modeled,
                ),
                ("Adopted: the scan wrote an import", headline.adopted),
                (
                    "Observed in the cluster with zero differences",
                    headline.observed_exact,
                ),
                (
                    "Adopted, in the cluster, but not observed exact",
                    headline.not_exact,
                ),
                (
                    "Adopted, but not checked: no credentials for its account",
                    headline.not_checked,
                ),
                (
                    "Adopted, but no managed resource in the cluster stands for it",
                    headline.not_in_cluster,
                ),
            ] {
                let _ = writeln!(md, "| {what} | {count} |");
            }
        }
        let not_observe_only: Vec<&Finding> = self.not_observe_only().collect();
        let outside = self.with(Outcome::OutsideAws);
        let aws = self.resources.len() - outside.len();
        let _ = writeln!(
            md,
            "\n**Observe-only:** {}{}",
            match not_observe_only.len() {
                0 => format!("all {aws} managed resources of AWS providers have managementPolicies exactly [Observe]."),
                count => format!("{count} of {aws} managed resources of AWS providers are NOT observe-only; they are listed below, and this check fails."),
            },
            match outside.len() {
                0 => String::new(),
                count => format!(" {count} composed resources are outside AWS and are not held to that; they are listed below with what they write."),
            }
        );
        let _ = writeln!(
            md,
            "\n**Provider controllers running when this was read:** {}",
            match self.provider_pods.len() {
                0 => "none, so no managed resource can have been observed and nothing can have reached AWS.".to_string(),
                _ => self.provider_pods.iter().map(|pod| format!("`{pod}`")).collect::<Vec<_>>().join(", "),
            }
        );

        let _ = writeln!(
            md,
            "\nThe applied XRs compose {} resources that are not XRs:\n",
            self.resources.len()
        );
        let _ = writeln!(md, "| Outcome | Resources |\n|---|---:|");
        for (name, outcome) in [
            ("Observed, nothing differs", Outcome::ObservedExact),
            (
                "Observed, with differences",
                Outcome::ObservedWithDifferences,
            ),
            (
                "Observed, of a kind with no rules (not counted)",
                Outcome::UnknownKind,
            ),
            ("Not found by its provider", Outcome::NotFound),
            ("Its provider could not observe it", Outcome::ObserveFailed),
            (
                "Not observed: no provider reconciled it",
                Outcome::NotObserved,
            ),
            (
                "Not checked: no credentials for its account",
                Outcome::NotChecked,
            ),
            ("Outside AWS: not counted, not judged", Outcome::OutsideAws),
            (
                "Of an AWS provider and not observe-only",
                Outcome::NotObserveOnly,
            ),
        ] {
            let _ = writeln!(md, "| {name} | {} |", self.with(outcome).len());
        }

        let _ = writeln!(md, "\n| Applied XR | File | Synced | Ready | XRs | Managed resources | Problems |\n|---|---|---|---|---:|---:|---:|");
        for xr in &self.xrs {
            let status = |condition: &Option<Condition>| {
                condition
                    .as_ref()
                    .map_or("none", |condition| condition.status.as_str())
                    .to_string()
            };
            let _ = writeln!(
                md,
                "| `{}` | `{}` | {} | {} | {} | {} | {} |",
                xr.xr,
                xr.manifest,
                status(&xr.synced),
                status(&xr.ready),
                xr.xrs,
                xr.managed_resources,
                xr.problems.len()
            );
        }

        self.list(
            &mut md,
            "Not observe-only",
            "Resources of an AWS provider whose `managementPolicies` is not exactly `[Observe]`: each could write to AWS, and this check fails.",
            not_observe_only,
        );
        self.list(
            &mut md,
            "Not checked: no credentials",
            "The run had no credentials for the account these are in, so no provider could look. They are neither found nor not found, and not a failure.",
            self.with(Outcome::NotChecked),
        );
        self.list(
            &mut md,
            "Not found by its provider",
            "The provider looked for the live resource and did not find it.",
            self.with(Outcome::NotFound),
        );
        self.list(
            &mut md,
            "Its provider could not observe it",
            "The provider's own message says why.",
            self.with(Outcome::ObserveFailed),
        );

        // One row per kind, field and reason, as the plan check prints them.
        let mut found: BTreeMap<(&str, &str, &str), (usize, &Finding, &Difference)> =
            BTreeMap::new();
        for finding in &self.resources {
            for difference in &finding.differences {
                let observed = match difference.why {
                    Why::Differs => "",
                    Why::NoLiveValue | Why::Unstated => "nothing",
                    Why::NotRead => "not reported by the provider",
                    Why::Reference => "a reference; not resolved",
                };
                found
                    .entry((finding.kind.as_str(), difference.path.as_str(), observed))
                    .or_insert((0, finding, difference))
                    .0 += 1;
            }
        }
        if !found.is_empty() {
            let _ = writeln!(
                md,
                "\n### Differences\n\nBy kind and field, each with the first resource it was found on: fields a managed resource sets that differ from what its provider observed, and fields it leaves out that the provider would then change, or did not report.\n"
            );
            let _ = writeln!(md, "| Kind | Field | Managed resources | For example | Set | Observed |\n|---|---|---:|---|---|---|");
            for ((kind, path, observed), (count, finding, difference)) in found {
                let observed = difference
                    .live
                    .as_ref()
                    .map_or_else(|| observed.to_string(), code);
                let set = match (&difference.rendered, &difference.note) {
                    (Value::Null, Some(note)) => note.replace('|', "\\|"),
                    (Value::Null, None) => "not set".to_string(),
                    (set, _) => code(set),
                };
                let _ = writeln!(
                    md,
                    "| `{kind}` | `{path}` | {count} | `{}` | {set} | {observed} |",
                    finding.name
                );
            }
        }
        // A value the provider does not report is not the value of the example.
        let mut disputed: BTreeMap<(&str, &str, bool), (usize, &Finding, &Disputed)> =
            BTreeMap::new();
        for finding in &self.resources {
            for dispute in &finding.disputed {
                disputed
                    .entry((
                        finding.kind.as_str(),
                        dispute.path.as_str(),
                        dispute.provider.is_none(),
                    ))
                    .or_insert((0, finding, dispute))
                    .0 += 1;
            }
        }
        if !disputed.is_empty() {
            let _ = writeln!(
                md,
                "\n### Read differently by the scan and the provider\n\nFields a managed resource leaves out, for which the scan read one live value and its provider observed another, or reported none; by kind and field, each with the first resource it was found on. The verdicts above go by the provider. Each of these is an error in how the scan reads that field, or a change made to the live resource since the scan.\n"
            );
            let _ = writeln!(md, "| Kind | Field | Managed resources | For example | The scan read | The provider observed |\n|---|---|---:|---|---|---|");
            for ((kind, path, _), (count, finding, dispute)) in disputed {
                let scan = dispute
                    .scan
                    .as_ref()
                    .map_or_else(|| "nothing".to_string(), code);
                let provider = dispute
                    .provider
                    .as_ref()
                    .map_or_else(|| "not reported".to_string(), code);
                let _ = writeln!(
                    md,
                    "| `{kind}` | `{path}` | {count} | `{}` | {scan} | {provider} |",
                    finding.name
                );
            }
        }
        let _ = writeln!(
            md,
            "\n### What was assumed\n\nFields are compared by the offline plan check's rules, which its report states under the same heading. Among them:\n\n- {OPENID_URL_ASSUMED}\n- **Fields left out** are judged by what the provider observed. It leaves an empty list or block out of what it reports, so a field that is missing there counts as having no value only if the scan read it and found none; otherwise it is not known, and counts as a difference."
        );
        self.list(
            &mut md,
            "Observed, of a kind with no rules",
            "Compared without the kind's rules (which lists are sets, which fields AWS never returns), so its differences prove nothing either way.",
            self.with(Outcome::UnknownKind),
        );
        if !outside.is_empty() {
            let _ = writeln!(
                md,
                "\n### Outside AWS\n\nNot resources of an AWS provider: nothing here can change AWS, whatever its policies. They are not counted in the figure above and not judged. This check's own cluster never starts the Kubernetes and Helm providers, so nothing below was written in it; a control plane that runs them writes it.\n"
            );
            // A managed resource of another provider, each with what it writes.
            let (managed, others): (Vec<&Finding>, Vec<&Finding>) =
                outside.into_iter().partition(|finding| finding.managed);
            for finding in managed {
                let _ = writeln!(
                    md,
                    "- `{}` `{}` (under {}): {}",
                    finding.kind, finding.name, finding.owner, finding.detail
                );
            }
            Self::grouped(&mut md, others);
        }
        self.list(
            &mut md,
            "Not observed",
            "No provider has reconciled these, so nothing is known about them.",
            self.with(Outcome::NotObserved),
        );

        if let Some(plan) = &self.plan {
            let _ = writeln!(
                md,
                "\n### Against the offline plan check\n\nOf the managed resources both the plan check rendered and the cluster composed, the cluster has a verdict on {} and the two agree on {}. {} were not observed, so there is nothing to compare.{}",
                plan.compared,
                plan.agree,
                plan.not_observed,
                match plan.not_checked {
                    0 => String::new(),
                    count => format!(" {count} were not checked: the run had no credentials for their account."),
                },
            );
            if plan.agree > 0 {
                let _ = writeln!(
                    md,
                    "\nOf the {} they agree on, both find {} with nothing differing and {} with the same fields differing for the same reasons; {} are not found, not observe-only, outside AWS or of a kind with no rules to both.",
                    plan.agree,
                    plan.agree_exact,
                    plan.agree_with_differences,
                    plan.agree - plan.agree_exact - plan.agree_with_differences
                );
            }
            if !plan.not_managed.is_empty() {
                let kinds: Vec<String> = plan
                    .not_managed
                    .iter()
                    .map(|(kind, count)| format!("{count} `{kind}`"))
                    .collect();
                let _ = writeln!(
                    md,
                    "\nThe cluster also composed {} that are not managed resources. The plan check lists managed resources only, so it has none of them, and that is expected; they are under Outside AWS above.",
                    kinds.join(", ")
                );
            }
            if !plan.waiting.is_empty() {
                let _ = writeln!(
                    md,
                    "\n{} resources the plan check rendered are not composed yet, and the cluster shows why: their XR is not Ready, and resources it composes have not been observed. A composition renders some resources only from what others were observed as; the plan check renders as if all were.\n",
                    plan.waiting.iter().map(|waiting| waiting.resources).sum::<usize>()
                );
                for waiting in &plan.waiting {
                    let causes: Vec<String> = [
                        (waiting.not_checked, "not checked for lack of credentials"),
                        (waiting.not_observed, "not reconciled by any provider"),
                        (
                            waiting.could_not_observe,
                            "not observed by the provider that tried",
                        ),
                    ]
                    .into_iter()
                    .filter(|(count, _)| *count > 0)
                    .map(|(count, what)| format!("{count} {what}"))
                    .collect();
                    let _ = writeln!(
                        md,
                        "- {} under `{}`, which is not Ready; of what it composes, {}",
                        waiting.resources,
                        waiting.xr,
                        causes.join(", ")
                    );
                }
            }
            let _ = writeln!(
                md,
                "\n{}\n",
                match plan.disagreements.len() {
                    0 => "The two disagree on nothing else.".to_string(),
                    count => format!("They disagree on {count}: the verdicts differ, or are the same for other reasons, or one has a managed resource the other has not and nothing in the cluster says why."),
                }
            );
            // By the sentence too where it says which fields, so that no other
            // field hides behind the example. Any other holds a message of
            // the provider's for that one resource.
            let mut groups: BTreeMap<(&str, &str, &str, &str), Vec<&Disagreement>> =
                BTreeMap::new();
            for disagreement in &plan.disagreements {
                let by_field = disagreement.plan.starts_with("adopted-")
                    && disagreement.cluster.starts_with("observed-");
                let what = if by_field {
                    disagreement.what.as_str()
                } else {
                    ""
                };
                groups
                    .entry((
                        disagreement.kind.as_str(),
                        disagreement.plan.as_str(),
                        disagreement.cluster.as_str(),
                        what,
                    ))
                    .or_default()
                    .push(disagreement);
            }
            if !groups.is_empty() {
                let _ = writeln!(md, "| Kind | Plan check | Cluster | Managed resources | For example | What |\n|---|---|---|---:|---|---|");
            }
            for ((kind, plan, cluster, _), found) in groups {
                let first = found[0];
                let _ = writeln!(
                    md,
                    "| `{kind}` | {plan} | {cluster} | {} | `{}` under {} | {} |",
                    found.len(),
                    first.resource_name,
                    first.owner,
                    first.what.replace('|', "\\|")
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
        md
    }
}

#[cfg(test)]
mod tests {
    use super::super::kube::tests::MemoryCluster;
    use super::*;
    use crate::commands::scan::domains::Inventory;
    use crate::commands::scan::verify::testing::demo;
    use crate::commands::scan::{report, ScanResult};
    use serde_json::json;

    const ORGANIZATIONS: &str = "organizations.aws.m.upbound.io/v1beta1";
    const HOPS: &str = "aws.hops.ops.com.ai/v1alpha1";

    fn output(result: &ScanResult) -> ScanOutput {
        ScanOutput {
            manifests: result
                .manifests
                .iter()
                .map(|manifest| (manifest.path.clone(), manifest.document.clone()))
                .collect(),
            inventory: serde_json::from_value(serde_json::to_value(&result.inventory).unwrap())
                .unwrap(),
            report: report::json(result),
        }
    }

    fn synced() -> Value {
        json!([
            { "type": "Synced", "status": "True", "reason": "ReconcileSuccess" },
            { "type": "Ready", "status": "True", "reason": "Available" },
        ])
    }

    /// A managed resource as a provider leaves it after observing `observed`.
    fn managed(
        api_version: &str,
        kind: &str,
        name: &str,
        external_name: Option<&str>,
        policies: Value,
        for_provider: Value,
        observed: Option<Value>,
    ) -> Value {
        let mut resource = json!({
            "apiVersion": api_version,
            "kind": kind,
            "metadata": { "name": name, "namespace": "default", "annotations": { RESOURCE_NAME_ANNOTATION: name } },
            "spec": {
                "managementPolicies": policies,
                "forProvider": for_provider,
                "providerConfigRef": { "name": "default", "kind": "ProviderConfig" },
            },
        });
        if let Some(external_name) = external_name {
            resource["metadata"]["annotations"]["crossplane.io/external-name"] =
                json!(external_name);
        }
        if let Some(observed) = observed {
            resource["status"] = json!({ "atProvider": observed, "conditions": synced() });
        }
        resource
    }

    /// `resource` stating the tags its provider observed, as the scan writes
    /// an import of a tagged live resource.
    fn tagged(mut resource: Value, tags: Value) -> Value {
        resource["spec"]["forProvider"]["tags"] = tags.clone();
        resource["status"]["atProvider"]["tags"] = tags;
        resource
    }

    /// The demo's tags of its Workloads unit and its audit account.
    fn workloads_tags() -> Value {
        json!({ "Owner": "Team: Platform" })
    }

    fn definition(group: &str, kind: &str) -> Value {
        json!({
            "apiVersion": XRD_API_VERSION,
            "kind": "CompositeResourceDefinition",
            "metadata": { "name": format!("{}s.{group}", kind.to_lowercase()) },
            "spec": { "group": group, "names": { "kind": kind } },
        })
    }

    fn reference(resource: &Value) -> Value {
        json!({ "apiVersion": resource["apiVersion"], "kind": resource["kind"], "name": resource["metadata"]["name"] })
    }

    /// The demo's Foundation in a cluster, composing `resources` through an
    /// Organization XR, as real Crossplane leaves them.
    fn cluster_with(result: &ScanResult, resources: Vec<Value>) -> MemoryCluster {
        let mut foundation = result.manifests[0].document.clone();
        let organization = json!({
            "apiVersion": HOPS,
            "kind": "Organization",
            "metadata": { "name": "acme", "namespace": "default", "annotations": { RESOURCE_NAME_ANNOTATION: "organization" } },
            "spec": { "crossplane": { "resourceRefs": resources.iter().map(reference).collect::<Vec<_>>() } },
            "status": { "conditions": synced() },
        });
        foundation["spec"]["crossplane"] = json!({ "resourceRefs": [reference(&organization)] });
        foundation["status"] = json!({ "conditions": synced() });
        let mut objects = vec![
            definition("aws.hops.ops.com.ai", "Foundation"),
            definition("aws.hops.ops.com.ai", "Organization"),
            foundation,
            organization,
        ];
        objects.extend(resources);
        MemoryCluster {
            objects,
            ..MemoryCluster::default()
        }
    }

    fn named<'r>(report: &'r ClusterReport, name: &str) -> &'r Finding {
        report
            .resources
            .iter()
            .find(|finding| finding.name == name)
            .unwrap_or_else(|| panic!("no managed resource {name}"))
    }

    /// One managed resource for every outcome, against the demo organization.
    fn every_outcome() -> Vec<Value> {
        let observe = json!(["Observe"]);
        let unit = |name: &str, id: &str, set: &str, observed: Option<Value>| {
            managed(
                ORGANIZATIONS,
                "OrganizationalUnit",
                name,
                Some(id),
                observe.clone(),
                json!({ "name": set, "parentId": "r-demo" }),
                observed,
            )
        };
        vec![
            // Found, and what it sets is what the provider observed.
            unit(
                "ou-security",
                "ou-demo-security",
                "Security",
                Some(
                    json!({ "id": "ou-demo-security", "name": "Security", "parentId": "r-demo", "arn": "arn:aws:organizations::111111111111:ou/o-acme0demo1/ou-demo-security" }),
                ),
            ),
            // Found, with a difference the scan could not have known.
            tagged(
                unit(
                    "ou-workloads",
                    "ou-demo-workloads",
                    "Workloads",
                    Some(
                        json!({ "id": "ou-demo-workloads", "name": "workloads", "parentId": "r-demo" }),
                    ),
                ),
                workloads_tags(),
            ),
            // Its provider looked and found nothing.
            {
                let mut gone = unit("ou-gone", "ou-demo-gone", "Gone", None);
                gone["status"] = json!({ "conditions": [{ "type": "Synced", "status": "False", "reason": "ReconcileError", "message": "observe failed: external resource does not exist" }] });
                gone
            },
            // Its provider could not look.
            {
                let mut denied = unit("ou-infrastructure", "ou-demo-infra", "Infrastructure", None);
                denied["status"] = json!({ "conditions": [{ "type": "Synced", "status": "False", "reason": "ReconcileError", "message": "observe failed: AccessDeniedException: not authorized to perform: organizations:DescribeOrganizationalUnit" }] });
                denied
            },
            // No provider ran.
            unit("ou-prod", "ou-demo-prod", "Prod", None),
            // Could write to AWS, whatever the provider observed.
            tagged(
                managed(
                    ORGANIZATIONS,
                    "Account",
                    "audit",
                    Some("333333333333"),
                    json!(["Observe", "Update"]),
                    json!({ "name": "Audit" }),
                    Some(json!({ "id": "333333333333", "name": "Audit" })),
                ),
                json!({ "Compliance": "SOC 2" }),
            ),
            // A kind the plan check has no rules for.
            managed(
                ORGANIZATIONS,
                "ResourcePolicy",
                "delegation",
                Some("rp-demo"),
                observe.clone(),
                json!({ "content": "{}" }),
                Some(json!({ "id": "rp-demo", "content": "{}" })),
            ),
            // Other providers' resources: a member account's provider config
            // as the Foundation composes it, and one that only reads.
            managed(
                "kubernetes.m.crossplane.io/v1alpha1",
                "Object",
                "acme-pc-audit",
                None,
                json!(["*"]),
                json!({ "manifest": {
                "apiVersion": "aws.m.upbound.io/v1beta1",
                "kind": "ProviderConfig",
                "metadata": { "name": "audit", "namespace": "default" },
                "spec": {
                    "assumeRoleChain": [{ "roleARN": "arn:aws:iam::333333333333:role/OrganizationAccountAccessRole" }],
                    "credentials": { "source": "PodIdentity" },
                },
            } }),
                None,
            ),
            managed(
                "kubernetes.m.crossplane.io/v1alpha1",
                "Object",
                "acme-watch",
                None,
                observe,
                json!({ "manifest": { "kind": "ConfigMap", "metadata": { "name": "watched" } } }),
                None,
            ),
        ]
    }

    #[test]
    fn every_managed_resource_gets_exactly_one_outcome() {
        let result = demo();
        let report = check(&cluster_with(&result, every_outcome()), &output(&result)).unwrap();
        for (name, outcome) in [
            ("ou-security", Outcome::ObservedExact),
            ("ou-workloads", Outcome::ObservedWithDifferences),
            ("ou-gone", Outcome::NotFound),
            ("ou-infrastructure", Outcome::ObserveFailed),
            ("ou-prod", Outcome::NotObserved),
            ("audit", Outcome::NotObserveOnly),
            ("delegation", Outcome::UnknownKind),
            // Not of an AWS provider: outside AWS, whatever its policies.
            ("acme-pc-audit", Outcome::OutsideAws),
            ("acme-watch", Outcome::OutsideAws),
        ] {
            assert_eq!(
                named(&report, name).outcome,
                outcome,
                "{name}: {}",
                named(&report, name).detail
            );
        }
        assert_eq!(report.resources.len(), 9);
        assert_eq!(report.outcomes.values().sum::<usize>(), 9);
        assert_eq!(
            (
                report.outcomes["not-observe-only"],
                report.outcomes["outside-aws"]
            ),
            (1, 2)
        );
        let foundation = &report.xrs[0];
        assert_eq!(
            (
                foundation.xr.as_str(),
                foundation.xrs,
                foundation.managed_resources
            ),
            ("Foundation/acme", 2, 9)
        );
        assert_eq!(foundation.problems, Vec::<String>::new());
        // Each is composed by the Organization the Foundation composes.
        assert!(report
            .resources
            .iter()
            .all(|finding| finding.owner == "Foundation/acme > Organization/acme"));
    }

    #[test]
    fn findings_say_what_the_cluster_said() {
        let result = demo();
        let report = check(&cluster_with(&result, every_outcome()), &output(&result)).unwrap();

        let exact = named(&report, "ou-security");
        assert!(exact.found && exact.observe_only && exact.aws);
        assert_eq!(exact.external_name.as_deref(), Some("ou-demo-security"));
        assert_eq!(
            exact.live.as_ref().unwrap().kind,
            "organizations:organizational-unit"
        );
        assert_eq!(exact.synced.as_ref().unwrap().status, "True");

        // The live value is the provider's, not the scan's (which read `Workloads`).
        let differs = named(&report, "ou-workloads");
        assert_eq!(differs.differences.len(), 1);
        assert_eq!(differs.differences[0].path, "spec.forProvider.name");
        assert_eq!(differs.differences[0].live, Some(json!("workloads")));
        assert_eq!(
            differs.detail,
            "1 of the fields it sets differ from what the provider observed"
        );

        let gone = named(&report, "ou-gone");
        assert!(!gone.found);
        assert_eq!(
            gone.detail,
            "Synced is False (ReconcileError): observe failed: external resource does not exist"
        );
        assert!(named(&report, "ou-infrastructure")
            .detail
            .contains("AccessDeniedException"));
        assert_eq!(
            named(&report, "ou-prod").detail,
            "no provider has reconciled it: it has no Synced condition"
        );

        // Not observe-only is the finding, whatever else is true of it.
        let audit = named(&report, "audit");
        assert_eq!(audit.detail, "managementPolicies is [Observe, Update]");
        assert!(audit.found && !audit.observe_only);
        assert_eq!(audit.live.as_ref().unwrap().id, "333333333333");
        // Only a resource of an AWS provider fails the check.
        let names: Vec<&str> = report
            .not_observe_only()
            .map(|finding| finding.name.as_str())
            .collect();
        assert_eq!(names, ["audit"]);

        let unknown = named(&report, "delegation");
        assert!(
            unknown.detail.starts_with(
                "no plan check is registered for ResourcePolicy.organizations.aws.m.upbound.io"
            ),
            "{}",
            unknown.detail
        );
        assert_eq!(unknown.live, None);
    }

    #[test]
    fn absent_management_policies_are_not_observe_only() {
        let result = demo();
        let mut resources = every_outcome();
        resources[0]["spec"]
            .as_object_mut()
            .unwrap()
            .remove("managementPolicies");
        let report = check(&cluster_with(&result, resources), &output(&result)).unwrap();
        let unit = named(&report, "ou-security");
        assert_eq!(
            (unit.outcome, unit.detail.as_str()),
            (Outcome::NotObserveOnly, "managementPolicies is [*]")
        );
    }

    #[test]
    fn the_headline_counts_live_resources_observed_with_zero_differences() {
        let result = demo();
        let (adopted, misfit, _) = result.ledger.counts();
        let scan = output(&result);
        let report = check(&cluster_with(&result, every_outcome()), &scan).unwrap();
        let headline = &report.headline;
        assert_eq!(
            (headline.modeled, headline.adopted),
            (adopted + misfit, adopted)
        );
        // The Security OU alone. The Workloads OU differs, the audit account
        // is not observe-only, Infrastructure could not be observed and Prod
        // was not. (`ou-demo-gone` is no live resource at all.)
        assert_eq!(headline.observed_exact, 1);
        assert_eq!(headline.not_exact, 4);
        assert_eq!(
            headline.adopted,
            headline.observed_exact + headline.not_exact + headline.not_in_cluster
        );
        assert_eq!(headline.percent, Some(100.0 / (adopted + misfit) as f64));
        assert_eq!(
            headline.sentence(),
            format!("Of {} live resources of kinds Hops models, 1 are adopted and observed in the cluster with zero differences: {:.1}%.", adopted + misfit, 100.0 / (adopted + misfit) as f64)
        );

        // A second managed resource for the same live resource must be exact too.
        let mut resources = every_outcome();
        let mut again = resources[0].clone();
        again["metadata"]["name"] = json!("ou-security-again");
        again["spec"]["forProvider"]["name"] = json!("security");
        resources.push(again);
        let report = check(&cluster_with(&result, resources), &scan).unwrap();
        assert_eq!(report.headline.observed_exact, 0);
    }

    #[test]
    fn the_report_on_a_scan_of_some_parts_says_so() {
        let result = demo();
        let mut scan = output(&result);
        for partial in [true, false] {
            scan.report["summary"]["partial"] = json!(partial);
            let report = check(&cluster_with(&result, every_outcome()), &scan).unwrap();
            assert_eq!(serde_json::to_value(&report).unwrap()["partial"], partial);
            assert_eq!(
                report.markdown().contains(
                    "%.\n\nThat is of the parts scanned: the scan's `--only` left out others"
                ),
                partial,
                "{}",
                report.markdown()
            );
        }
    }

    #[test]
    fn a_resolved_reference_is_compared_by_the_field_it_filled() {
        let result = demo();
        let observe = json!(["Observe"]);
        // As Crossplane leaves it: the reference, and the id it resolved to.
        let account = managed(
            ORGANIZATIONS,
            "Account",
            "log-archive",
            Some("222222222222"),
            observe.clone(),
            json!({
                "name": "Log Archive",
                "parentId": "ou-demo-security",
                "parentIdRef": { "name": "ou-security" },
            }),
            Some(
                json!({ "id": "222222222222", "name": "Log Archive", "parentId": "ou-demo-security" }),
            ),
        );
        let report = check(&cluster_with(&result, vec![account]), &output(&result)).unwrap();
        let account = named(&report, "log-archive");
        assert_eq!(
            (account.outcome, account.differences.len()),
            (Outcome::ObservedExact, 0),
            "{:?}",
            account.differences
        );
    }

    #[test]
    fn an_oidc_provider_url_observed_without_its_scheme_is_not_a_difference() {
        let result = demo();
        let provider = result
            .inventory
            .eks
            .oidc_providers
            .first()
            .expect("the demo has an OIDC provider");
        assert!(provider.url.starts_with("oidc.eks."), "{}", provider.url);
        // As a real provider leaves it: the spec says `https://`, which the
        // provider's schema demands; the observation is IAM's answer, which
        // has no scheme (provider-aws-iam on a real OIDC provider).
        let oidc = |name: &str, url: String| {
            let resource = managed(
                "iam.aws.m.upbound.io/v1beta1",
                "OpenIDConnectProvider",
                name,
                Some(&provider.arn),
                json!(["Observe"]),
                json!({
                    "clientIdList": ["sts.amazonaws.com"],
                    "thumbprintList": ["9e99a48a9960b14926bb7f3b02e22da2b0ab7280"],
                    "url": url,
                }),
                Some(json!({
                    "arn": provider.arn,
                    "id": provider.arn,
                    "clientIdList": ["sts.amazonaws.com"],
                    "thumbprintList": ["9e99a48a9960b14926bb7f3b02e22da2b0ab7280"],
                    "url": provider.url,
                })),
            );
            tagged(resource, json!(provider.tags))
        };
        let same = oidc("data-oidc", format!("https://{}", provider.url));
        // Only the scheme is forgiven: another issuer is a difference.
        let other = oidc(
            "other-oidc",
            format!("https://{}", provider.url.replace("/id/", "/id/0")),
        );
        let report = check(&cluster_with(&result, vec![same, other]), &output(&result)).unwrap();
        let same = named(&report, "data-oidc");
        assert_eq!(
            (same.outcome, same.differences.len()),
            (Outcome::ObservedExact, 0),
            "{:?}",
            same.differences
        );
        let other = named(&report, "other-oidc");
        assert_eq!(other.outcome, Outcome::ObservedWithDifferences);
        assert_eq!(other.differences.len(), 1, "{:?}", other.differences);
        assert_eq!(other.differences[0].path, "spec.forProvider.url");
        assert_eq!(other.differences[0].live, Some(json!(provider.url)));
        // And the report says which rule made the first one equal.
        let markdown = report.markdown();
        assert!(
            markdown.contains("### What was assumed") && markdown.contains("`suppressOpenIDURL`"),
            "{markdown}"
        );
    }

    #[test]
    fn only_a_reference_whose_field_is_set_is_dropped() {
        let mut parameters = json!({
            "vpcId": "vpc-1", "vpcIdRef": { "name": "a" }, "vpcIdSelector": { "matchLabels": {} },
            "subnetIds": ["subnet-1"], "subnetIdRefs": [{ "name": "b" }],
            "principalId": "p-1", "principalIdFromGroupRef": { "name": "c" },
            "roleArnRef": { "name": "d" },
            "kmsKeyId": "", "kmsKeyIdRef": { "name": "e" },
            "rule": [{ "targetArn": "arn", "targetArnSelector": {} }],
            "preference": "x", "Ref": 1,
        });
        drop_resolved(&mut parameters);
        assert_eq!(
            parameters,
            json!({
                "vpcId": "vpc-1",
                "subnetIds": ["subnet-1"],
                "principalId": "p-1",
                "roleArnRef": { "name": "d" },
                "kmsKeyId": "", "kmsKeyIdRef": { "name": "e" },
                "rule": [{ "targetArn": "arn" }],
                "preference": "x", "Ref": 1,
            })
        );
    }

    #[test]
    fn what_the_provider_tagger_and_aws_add_to_tags_is_not_a_difference() {
        let result = demo();
        let account = managed(
            ORGANIZATIONS,
            "Account",
            "log-archive",
            Some("222222222222"),
            json!(["Observe"]),
            json!({
                "name": "Log Archive",
                "tags": { "team": "platform" },
            }),
            Some(json!({
                "id": "222222222222",
                "name": "Log Archive",
                "tags": { "team": "platform", "crossplane-name": "log-archive", "aws:cloudformation:stack-name": "x" },
                "tagsAll": { "team": "platform", "extra": "from provider config" },
            })),
        );
        let mut extra = account.clone();
        extra["metadata"]["name"] = json!("log-archive-2");
        extra["status"]["atProvider"]["tags"]["owner"] = json!("someone");
        let report = check(
            &cluster_with(&result, vec![account, extra]),
            &output(&result),
        )
        .unwrap();
        assert_eq!(
            named(&report, "log-archive").outcome,
            Outcome::ObservedExact
        );
        // A tag the resource does not set would be removed: the plan check's rule.
        let differs = named(&report, "log-archive-2");
        assert_eq!(differs.outcome, Outcome::ObservedWithDifferences);
        assert_eq!(differs.differences[0].path, "spec.forProvider.tags.owner");
    }

    #[test]
    fn an_xr_that_is_not_in_the_cluster_or_composes_what_is_missing_is_a_problem() {
        let result = demo();
        let mut cluster = cluster_with(&result, every_outcome());
        // The Organization names a resource that was never created.
        let organization = cluster
            .objects
            .iter_mut()
            .find(|object| object["kind"] == "Organization")
            .unwrap();
        organization["spec"]["crossplane"]["resourceRefs"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "apiVersion": ORGANIZATIONS, "kind": "OrganizationalUnit", "name": "ou-never",
            }));
        organization["status"]["conditions"][0] = json!({ "type": "Synced", "status": "False", "reason": "ReconcileError", "message": "cannot compose resources" });
        let report = check(&cluster, &output(&result)).unwrap();
        assert_eq!(report.xrs[0].problems, [
            "Foundation/acme > Organization/acme: Synced is False: cannot compose resources",
            "Foundation/acme > Organization/acme: composes OrganizationalUnit/ou-never, which is not in the cluster",
        ]);
        // Every other generated XR was never applied.
        assert!(report.xrs.len() > 1);
        for xr in &report.xrs[1..] {
            assert_eq!(
                xr.problems,
                [format!(
                    "{}: not in the cluster; apply {} first",
                    xr.xr, xr.manifest
                )]
            );
        }
        let markdown = report.markdown();
        assert!(markdown.contains("### Problems\n\n- Foundation/acme > Organization/acme: Synced is False: cannot compose resources"), "{markdown}");
    }

    #[test]
    fn what_could_not_be_read_ends_the_check_and_is_never_nothing_to_report() {
        let result = demo();
        let good = cluster_with(&result, every_outcome());
        let complete = check(&good, &output(&result)).unwrap();
        let read = good.listed.lock().unwrap().clone();
        for kind in [
            "CompositeResourceDefinition",
            "Pod",
            "Foundation",
            "Organization",
            "OrganizationalUnit",
            "ProviderConfig",
            "ClusterProviderConfig",
        ] {
            assert!(read.contains(kind), "{kind} is not in {read:?}");
        }
        let without = |kind: &str, unread: Unread| {
            let mut cluster = cluster_with(&result, every_outcome());
            cluster.unreadable.insert(kind.to_string(), unread);
            check(&cluster, &output(&result))
        };
        // Whichever read it is, there is no report to mistake for a whole one.
        for kind in &read {
            let error = without(kind, Unread::Failed("connection reset by peer".to_string()))
                .err()
                .unwrap_or_else(|| panic!("{kind} was not read, and the check passed"));
            assert!(
                error.contains("connection reset by peer"),
                "{kind}: {error}"
            );
        }
        // That the cluster has no such kind is an answer: no provider
        // configs, and what is composed of it is missing.
        let none = without(
            "ClusterProviderConfig",
            Unread::NotServed("no such kind".to_string()),
        )
        .unwrap();
        assert_eq!(none.outcomes, complete.outcomes);
        let missing = without(
            "OrganizationalUnit",
            Unread::NotServed("no such kind".to_string()),
        )
        .unwrap();
        assert!(
            missing.xrs[0].problems.iter().any(|problem| problem
                .contains("cannot read OrganizationalUnit/ou-security: no such kind")),
            "{:?}",
            missing.xrs[0].problems
        );
        assert!(missing.headline.observed_exact < complete.headline.observed_exact);
    }

    #[test]
    fn running_provider_controllers_are_named() {
        let result = demo();
        let mut cluster = cluster_with(&result, Vec::new());
        let pod = |name: &str, labels: Value, phase: &str| {
            json!({
                "apiVersion": "v1", "kind": "Pod",
                "metadata": { "name": name, "namespace": "crossplane-system", "labels": labels },
                "status": { "phase": phase },
            })
        };
        cluster.objects.push(pod(
            "crossplane-abc",
            json!({ "app": "crossplane" }),
            "Running",
        ));
        cluster.objects.push(pod(
            "function-go-templating-1",
            json!({ "pkg.crossplane.io/function": "function-go-templating" }),
            "Running",
        ));
        let report = check(&cluster, &output(&result)).unwrap();
        assert_eq!(report.provider_pods, Vec::<String>::new());
        assert!(report.markdown().contains("**Provider controllers running when this was read:** none, so no managed resource can have been observed"));

        cluster.objects.push(pod(
            "provider-aws-ec2-1",
            json!({ "pkg.crossplane.io/provider": "provider-aws-ec2" }),
            "Running",
        ));
        cluster.objects.push(pod(
            "provider-aws-iam-0",
            json!({ "pkg.crossplane.io/provider": "provider-aws-iam" }),
            "Succeeded",
        ));
        let report = check(&cluster, &output(&result)).unwrap();
        assert_eq!(report.provider_pods, ["provider-aws-ec2-1"]);
    }

    /// The plan check's findings for the resources of [`every_outcome`], as
    /// `report.json` holds them.
    fn plan(resources: Vec<(&str, &str, &str, Vec<&str>)>) -> Value {
        let resources: Vec<Value> = resources
            .into_iter()
            .map(|(kind, name, status, paths)| json!({
                "owner": "Foundation/acme > Organization/acme",
                "kind": kind,
                "name": name,
                "resourceName": name,
                // As the plan check writes the demo's: only the provider
                // configs the Foundation composes may write.
                "managementPolicies": if name == "acme-pc-audit" { json!(["*"]) } else { json!(["Observe"]) },
                "status": status,
                // Each as if the scan had read what the provider observes of `ou-workloads`.
                "differences": paths.into_iter().map(|path| json!({ "path": path, "rendered": "Workloads", "live": "workloads", "why": "differs" })).collect::<Vec<_>>(),
            }))
            .collect();
        json!({ "xrs": [{ "xr": "Foundation/acme", "resources": resources }] })
    }

    #[test]
    fn every_resource_the_plan_check_and_the_cluster_disagree_on_is_listed() {
        let result = demo();
        let mut scan = output(&result);
        assert!(
            check(&cluster_with(&result, every_outcome()), &scan)
                .unwrap()
                .plan
                .is_none(),
            "no plan, no comparison"
        );

        scan.report["plan"] = plan(vec![
            ("OrganizationalUnit", "ou-security", "adopted-exact", vec![]),
            // The scan read `Workloads`; the provider observed `workloads`.
            (
                "OrganizationalUnit",
                "ou-workloads",
                "adopted-exact",
                vec![],
            ),
            ("OrganizationalUnit", "ou-gone", "adopted-exact", vec![]),
            (
                "OrganizationalUnit",
                "ou-infrastructure",
                "adopted-exact",
                vec![],
            ),
            (
                "OrganizationalUnit",
                "ou-prod",
                "adopted-with-differences",
                vec!["spec.forProvider.name"],
            ),
            ("Account", "audit", "not-observe-only", vec![]),
            // Outside AWS to both, whatever its policies.
            ("Object", "acme-pc-audit", "outside-aws", vec![]),
            ("Object", "acme-watch", "outside-aws", vec![]),
            // Rendered offline, never composed.
            ("Account", "network", "adopted-exact", vec![]),
        ]);
        let report = check(&cluster_with(&result, every_outcome()), &scan).unwrap();
        let plan = report.plan.as_ref().unwrap();
        // ou-prod and ou-infrastructure have no verdict in the cluster.
        assert_eq!((plan.compared, plan.agree, plan.not_observed), (6, 4, 2));
        let found: Vec<(&str, &str, &str)> = plan
            .disagreements
            .iter()
            .map(|d| {
                (
                    d.resource_name.as_str(),
                    d.plan.as_str(),
                    d.cluster.as_str(),
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                ("ou-workloads", "adopted-exact", "observed-with-differences"),
                ("ou-gone", "adopted-exact", "not-found"),
                ("delegation", "absent", "unknown-kind"),
                ("network", "adopted-exact", "absent"),
            ]
        );
        assert_eq!(plan.disagreements[0].what, "the plan check proved it exact; the provider observed other values for `spec.forProvider.name`");
        assert_eq!(
            plan.disagreements[3].what,
            "the plan check rendered it; the cluster composed no such resource"
        );
        let markdown = report.markdown();
        assert!(markdown.contains("the cluster has a verdict on 6 and the two agree on 4. 2 were not observed, so there is nothing to compare.\n"), "{markdown}");
        assert!(markdown.contains("\nThey disagree on 4: the verdicts differ, or are the same for other reasons, or one has a managed resource the other has not and nothing in the cluster says why.\n"), "{markdown}");
        assert!(markdown.contains("| `OrganizationalUnit` | adopted-exact | observed-with-differences | 1 | `ou-workloads` under Foundation/acme > Organization/acme |"), "{markdown}");
    }

    #[test]
    fn what_is_expected_or_explained_is_told_apart_from_a_disagreement() {
        let result = demo();
        let mut scan = output(&result);
        let observe = json!(["Observe"]);
        let exact = managed(
            ORGANIZATIONS,
            "OrganizationalUnit",
            "ou-security",
            Some("ou-demo-security"),
            observe.clone(),
            json!({ "name": "Security", "parentId": "r-demo" }),
            Some(json!({ "id": "ou-demo-security", "name": "Security", "parentId": "r-demo" })),
        );
        let unobserved = managed(
            ORGANIZATIONS,
            "OrganizationalUnit",
            "ou-prod",
            Some("ou-demo-prod"),
            observe,
            json!({ "name": "Prod", "parentId": "r-demo" }),
            None,
        );
        // Composed by the cluster alone: not a managed resource, and a managed one.
        let usage = json!({ "apiVersion": "protection.crossplane.io/v1beta1", "kind": "Usage", "metadata": { "name": "acme-keeps", "namespace": "default" }, "spec": {} });
        let object = managed(
            "kubernetes.m.crossplane.io/v1alpha1",
            "Object",
            "acme-extra",
            None,
            json!(["*"]),
            json!({ "manifest": { "kind": "ConfigMap", "metadata": { "name": "extra" } } }),
            None,
        );
        scan.report["plan"] = plan(vec![
            ("OrganizationalUnit", "ou-security", "adopted-exact", vec![]),
            ("OrganizationalUnit", "ou-prod", "adopted-exact", vec![]),
            // Rendered offline, from what the Organization would be observed as.
            ("Account", "network", "adopted-exact", vec![]),
            ("Account", "audit", "adopted-exact", vec![]),
        ]);
        let not_ready = |cluster: &mut MemoryCluster| {
            let organization = cluster
                .objects
                .iter_mut()
                .find(|object| object["kind"] == "Organization")
                .unwrap();
            organization["status"]["conditions"][1] = json!({ "type": "Ready", "status": "False", "reason": "Creating", "message": "Unready resources: ou-prod" });
        };

        // The Organization is not Ready and one of its resources is not observed.
        let mut cluster = cluster_with(
            &result,
            vec![exact.clone(), unobserved, usage.clone(), object.clone()],
        );
        not_ready(&mut cluster);
        let report = check(&cluster, &scan).unwrap();
        let compared = report.plan.as_ref().unwrap();
        assert_eq!(
            compared.not_managed,
            BTreeMap::from([("Usage".to_string(), 1)])
        );
        assert_eq!(
            compared.waiting,
            [Waiting {
                xr: "Foundation/acme > Organization/acme".to_string(),
                resources: 2,
                not_checked: 0,
                not_observed: 1,
                could_not_observe: 0
            }]
        );
        // Only the managed resource the plan check knows nothing of is left.
        let left: Vec<(&str, &str, &str)> = compared
            .disagreements
            .iter()
            .map(|d| {
                (
                    d.resource_name.as_str(),
                    d.plan.as_str(),
                    d.cluster.as_str(),
                )
            })
            .collect();
        assert_eq!(left, [("acme-extra", "absent", "outside-aws")]);
        let markdown = report.markdown();
        for expected in [
            "The cluster also composed 1 `Usage` that are not managed resources. The plan check lists managed resources only, so it has none of them, and that is expected;",
            "2 resources the plan check rendered are not composed yet, and the cluster shows why:",
            "- 2 under `Foundation/acme > Organization/acme`, which is not Ready; of what it composes, 1 not reconciled by any provider",
            "They disagree on 1: ",
        ] {
            assert!(markdown.contains(expected), "missing `{expected}` in:\n{markdown}");
        }

        // Not Ready with everything it composes observed explains nothing,
        // and neither does an XR that is Ready.
        let mut cluster = cluster_with(&result, vec![exact.clone(), usage.clone()]);
        not_ready(&mut cluster);
        let unexplained = |report: &ClusterReport| {
            let compared = report.plan.as_ref().unwrap();
            (
                compared.waiting.len(),
                compared
                    .disagreements
                    .iter()
                    .filter(|d| d.cluster == "absent")
                    .count(),
            )
        };
        assert_eq!(unexplained(&check(&cluster, &scan).unwrap()), (0, 3));
        let mut scan_ready = scan;
        scan_ready.report["plan"] = plan(vec![(
            "OrganizationalUnit",
            "ou-security",
            "adopted-exact",
            vec![],
        )]);
        let report = check(&cluster_with(&result, vec![exact, usage]), &scan_ready).unwrap();
        assert_eq!(report.plan.as_ref().unwrap().disagreements, Vec::new());
        assert!(
            report
                .markdown()
                .contains("The two disagree on nothing else."),
            "{}",
            report.markdown()
        );
    }

    #[test]
    fn differences_at_other_fields_are_a_disagreement_and_the_same_fields_are_not() {
        let result = demo();
        let mut scan = output(&result);
        scan.report["plan"] = plan(vec![(
            "OrganizationalUnit",
            "ou-workloads",
            "adopted-with-differences",
            vec!["spec.forProvider.name"],
        )]);
        let resources = || vec![every_outcome().remove(1)];
        let report = check(&cluster_with(&result, resources()), &scan).unwrap();
        assert_eq!(report.plan.as_ref().unwrap().disagreements, Vec::new());

        scan.report["plan"] = plan(vec![(
            "OrganizationalUnit",
            "ou-workloads",
            "adopted-with-differences",
            vec!["spec.forProvider.tags.team"],
        )]);
        let report = check(&cluster_with(&result, resources()), &scan).unwrap();
        assert_eq!(
            report.plan.unwrap().disagreements[0].what,
            "both report differences, at other fields: only the plan check at [`spec.forProvider.tags.team`], only the cluster at [`spec.forProvider.name`]"
        );
    }

    /// The demo's Organization, which states nothing, as its provider reports
    /// it, and the scan's reading of it as `scan` leaves that.
    fn silent_organization(
        observed: Value,
        scan: impl Fn(&mut Inventory),
    ) -> (ScanOutput, ClusterReport) {
        let result = demo();
        let mut output = output(&result);
        let organization = &mut output.inventory.organization;
        assert_eq!(organization.id, "o-acme0demo1");
        // As a new organization is: what silence plans, and nothing more.
        organization.feature_set = "ALL".to_string();
        organization.service_principals = Vec::new();
        organization
            .roots
            .iter_mut()
            .for_each(|root| root.policy_types = Vec::new());
        scan(&mut output.inventory);
        let mut at_provider = json!({ "id": "o-acme0demo1", "arn": "arn:aws:organizations::111111111111:organization/o-acme0demo1" });
        at_provider
            .as_object_mut()
            .unwrap()
            .extend(observed.as_object().unwrap().clone());
        let organization = managed(
            ORGANIZATIONS,
            "Organization",
            "acme-org",
            Some("o-acme0demo1"),
            json!(["Observe"]),
            json!({}),
            Some(at_provider),
        );
        let report = check(&cluster_with(&result, vec![organization]), &output).unwrap();
        (output, report)
    }

    const PRINCIPALS: &str = "spec.forProvider.awsServiceAccessPrincipals";
    const FEATURES: &str = "spec.forProvider.featureSet";

    /// The one finding of [`silent_organization`]: the outcome, its
    /// differences, and the readings that are not the same.
    fn silence(
        observed: Value,
        scan: impl Fn(&mut Inventory),
    ) -> (
        Outcome,
        Vec<(String, Why, Option<Value>, Option<String>)>,
        Vec<Disputed>,
    ) {
        let (_, report) = silent_organization(observed, scan);
        let finding = named(&report, "acme-org").clone();
        assert_eq!(
            finding.live.as_ref().map(|live| live.id.as_str()),
            Some("o-acme0demo1")
        );
        assert!(finding
            .differences
            .iter()
            .all(|difference| difference.rendered.is_null()));
        let found = finding
            .differences
            .into_iter()
            .map(|difference| {
                (
                    difference.path,
                    difference.why,
                    difference.live,
                    difference.note,
                )
            })
            .collect();
        (finding.outcome, found, finding.disputed)
    }

    fn disputed(path: &str, scan: Option<Value>, provider: Option<Value>) -> Disputed {
        Disputed {
            path: path.to_string(),
            scan,
            provider,
        }
    }

    #[test]
    fn a_field_left_out_is_judged_by_what_the_provider_observed() {
        let as_scanned = |_: &mut Inventory| {};
        // Live is what silence plans. The empty lists are not in `atProvider`,
        // as a provider leaves them, and the scan read that there are none.
        assert_eq!(
            silence(json!({ "featureSet": "ALL" }), as_scanned),
            (Outcome::ObservedExact, vec![], vec![])
        );

        // Live is something else, to both.
        let billing = |inventory: &mut Inventory| {
            inventory.organization.feature_set = "CONSOLIDATED_BILLING".to_string()
        };
        let would_change = |live: &str| {
            (
                FEATURES.to_string(),
                Why::Unstated,
                Some(json!(live)),
                Some("not set: the provider would plan `ALL`".to_string()),
            )
        };
        assert_eq!(
            silence(json!({ "featureSet": "CONSOLIDATED_BILLING" }), billing),
            (
                Outcome::ObservedWithDifferences,
                vec![would_change("CONSOLIDATED_BILLING")],
                vec![]
            )
        );
        // The same list in another order is the same list where the kind says so.
        let shared = |inventory: &mut Inventory| {
            inventory.organization.service_principals = vec![
                "ram.amazonaws.com".to_string(),
                "sso.amazonaws.com".to_string(),
            ]
        };
        let (outcome, found, read_differently) = silence(
            json!({ "featureSet": "ALL", "awsServiceAccessPrincipals": ["sso.amazonaws.com", "ram.amazonaws.com"] }),
            shared,
        );
        assert_eq!(
            (outcome, found.len(), read_differently),
            (Outcome::ObservedWithDifferences, 1, vec![])
        );
        assert_eq!(
            (found[0].0.as_str(), found[0].1, found[0].3.as_deref()),
            (
                PRINCIPALS,
                Why::Unstated,
                Some("not set: the provider would plan no value")
            )
        );
    }

    #[test]
    fn a_field_left_out_that_the_provider_does_not_report_is_not_read_unless_the_scan_saw_none() {
        let not_read = |note: &str| {
            vec![(
                PRINCIPALS.to_string(),
                Why::NotRead,
                None,
                Some(note.to_string()),
            )]
        };
        let unread =
            |inventory: &mut Inventory| inventory.organization.service_principals_unread = true;
        // Nobody read it. Not "no value", which a bare rule would let pass.
        assert_eq!(
            silence(json!({ "featureSet": "ALL" }), unread),
            (
                Outcome::ObservedWithDifferences,
                not_read("not set: the provider would plan no value"),
                vec![]
            )
        );
        // The provider alone read it, and that is enough.
        assert_eq!(
            silence(
                json!({ "featureSet": "ALL", "awsServiceAccessPrincipals": [] }),
                unread
            ),
            (Outcome::ObservedExact, vec![], vec![])
        );
        // The scan read a value the provider says nothing about.
        let shared = |inventory: &mut Inventory| {
            inventory.organization.service_principals = vec!["sso.amazonaws.com".to_string()]
        };
        assert_eq!(
            silence(json!({ "featureSet": "ALL" }), shared),
            (
                Outcome::ObservedWithDifferences,
                not_read("not set: the provider would plan no value"),
                vec![disputed(
                    PRINCIPALS,
                    Some(json!(["sso.amazonaws.com"])),
                    None
                )]
            )
        );
        // Also when what the scan read is what silence plans.
        let (outcome, found, read_differently) = silence(json!({}), |_| {});
        assert_eq!(
            (outcome, found[0].0.as_str(), found[0].1),
            (Outcome::ObservedWithDifferences, FEATURES, Why::NotRead)
        );
        assert_eq!(
            read_differently,
            [disputed(FEATURES, Some(json!("ALL")), None)]
        );
    }

    #[test]
    fn a_field_left_out_that_the_scan_and_the_provider_read_differently_is_said_to_be() {
        // Exact by the provider, whose word counts; the scan would have it change.
        let billing = |inventory: &mut Inventory| {
            inventory.organization.feature_set = "CONSOLIDATED_BILLING".to_string()
        };
        assert_eq!(
            silence(json!({ "featureSet": "ALL" }), billing),
            (
                Outcome::ObservedExact,
                vec![],
                vec![disputed(
                    FEATURES,
                    Some(json!("CONSOLIDATED_BILLING")),
                    Some(json!("ALL"))
                )]
            )
        );
        // The other way round: what only the provider saw.
        let (_, report) = silent_organization(
            json!({ "featureSet": "ALL", "awsServiceAccessPrincipals": ["sso.amazonaws.com"] }),
            |_| {},
        );
        let finding = named(&report, "acme-org");
        assert_eq!(
            finding.detail,
            "1 of the fields it leaves out are not what the provider would then plan"
        );
        assert_eq!(
            finding.disputed,
            [disputed(
                PRINCIPALS,
                Some(json!([])),
                Some(json!(["sso.amazonaws.com"]))
            )]
        );
        let markdown = report.markdown();
        for expected in [
            "| `Organization` | `spec.forProvider.awsServiceAccessPrincipals` | 1 | `acme-org` | not set: the provider would plan no value | `[\"sso.amazonaws.com\"]` |",
            "### Read differently by the scan and the provider",
            "| `Organization` | `spec.forProvider.awsServiceAccessPrincipals` | 1 | `acme-org` | `[]` | `[\"sso.amazonaws.com\"]` |",
        ] {
            assert!(markdown.contains(expected), "missing `{expected}` in:\n{markdown}");
        }
        assert_eq!(
            serde_json::to_value(finding).unwrap()["disputed"],
            json!([{ "path": PRINCIPALS, "scan": [], "provider": ["sso.amazonaws.com"] }])
        );
    }

    #[test]
    fn a_reading_the_provider_does_not_report_is_not_listed_as_the_one_it_does() {
        let result = demo();
        let unit = |name: &str, id: &str, title: &str, observed: Option<Value>| {
            let mut at_provider = json!({ "id": id, "name": title, "parentId": "r-demo" });
            if let Some(tags) = observed {
                at_provider["tags"] = tags;
            }
            managed(
                ORGANIZATIONS,
                "OrganizationalUnit",
                name,
                Some(id),
                json!(["Observe"]),
                json!({ "name": title, "parentId": "r-demo" }),
                Some(at_provider),
            )
        };
        let units = vec![
            unit("ou-prod", "ou-demo-prod", "prod", None),
            unit(
                "ou-workloads",
                "ou-demo-workloads",
                "Workloads",
                Some(json!({ "Owner": "nobody" })),
            ),
        ];
        let markdown = check(&cluster_with(&result, units), &output(&result))
            .unwrap()
            .markdown();
        for expected in [
            "| `OrganizationalUnit` | `spec.forProvider.tags` | 1 | `ou-workloads` | `{\"Owner\":\"Team: Platform\"}` | `{\"Owner\":\"nobody\"}` |",
            "| `OrganizationalUnit` | `spec.forProvider.tags` | 1 | `ou-prod` | `{\"Environment\":\"prod\"}` | not reported |",
        ] {
            assert!(markdown.contains(expected), "missing `{expected}` in:\n{markdown}");
        }
    }

    #[test]
    fn every_kind_of_finding_about_one_resource_is_told_apart() {
        let (_, report) = silent_organization(
            json!({ "featureSet": "CONSOLIDATED_BILLING" }),
            |inventory| inventory.organization.service_principals_unread = true,
        );
        let finding = named(&report, "acme-org");
        assert_eq!(
            finding.detail,
            "1 of the fields it leaves out are not what the provider would then plan; 1 of the fields it leaves out were not reported by the provider, so what is live is not known"
        );
        let markdown = report.markdown();
        for expected in [
            "| `Organization` | `spec.forProvider.awsServiceAccessPrincipals` | 1 | `acme-org` | not set: the provider would plan no value | not reported by the provider |",
            "| `Organization` | `spec.forProvider.featureSet` | 1 | `acme-org` | not set: the provider would plan `ALL` | `\"CONSOLIDATED_BILLING\"` |",
        ] {
            assert!(markdown.contains(expected), "missing `{expected}` in:\n{markdown}");
        }

        // A field it sets and a reference are neither.
        let result = demo();
        let account = tagged(
            managed(
                ORGANIZATIONS,
                "Account",
                "log-archive",
                Some("222222222222"),
                json!(["Observe"]),
                json!({
                    "name": "log archive",
                    "parentIdRef": { "name": "nowhere" },
                }),
                Some(
                    json!({ "id": "222222222222", "name": "Log Archive", "parentId": "ou-demo-security" }),
                ),
            ),
            json!({}),
        );
        let report = check(&cluster_with(&result, vec![account]), &output(&result)).unwrap();
        let account = named(&report, "log-archive");
        assert_eq!(account.detail, "1 of the fields it sets differ from what the provider observed; 1 of the fields it sets are references Crossplane has not resolved");
        // The reference says why, and nothing else is given a reason it has not.
        assert_eq!(
            account
                .differences
                .iter()
                .map(|difference| (difference.path.as_str(), difference.note.is_some()))
                .collect::<Vec<_>>(),
            [
                ("spec.forProvider.name", false),
                ("spec.forProvider.parentIdRef", true),
            ]
        );
    }

    #[test]
    fn tags_left_out_are_judged_by_the_live_tags_the_provider_observed() {
        let result = demo();
        let unit = |name: &str, id: &str, observed: Option<Value>| {
            let mut at_provider = json!({ "id": id, "name": "Security", "parentId": "r-demo" });
            if let Some(tags) = observed {
                at_provider["tags"] = tags;
            }
            managed(
                ORGANIZATIONS,
                "OrganizationalUnit",
                name,
                Some(id),
                json!(["Observe"]),
                json!({ "name": "Security", "parentId": "r-demo" }),
                Some(at_provider),
            )
        };
        let of = |observed: Option<Value>, scanned: Value| {
            let mut scan = output(&result);
            let known = scan
                .inventory
                .organization
                .units
                .iter_mut()
                .find(|unit| unit.id == "ou-demo-security")
                .unwrap();
            known.tags = serde_json::from_value(scanned).unwrap();
            let report = check(
                &cluster_with(
                    &result,
                    vec![unit("ou-security", "ou-demo-security", observed)],
                ),
                &scan,
            )
            .unwrap();
            let finding = named(&report, "ou-security").clone();
            let found: Vec<(Why, Option<Value>)> = finding
                .differences
                .iter()
                .map(|difference| {
                    assert_eq!(
                        (difference.path.as_str(), difference.note.as_deref()),
                        (
                            "spec.forProvider.tags",
                            Some("not set: the provider would plan its own tags alone")
                        )
                    );
                    (difference.why, difference.live.clone())
                })
                .collect();
            (found, finding.disputed)
        };
        let team = json!({ "team": "data" });
        // Live tags would go. AWS's own and the provider's are nobody's
        // difference, and not a disagreement: the provider drops the first.
        assert_eq!(
            of(
                Some(json!({ "team": "data", "crossplane-name": "x" })),
                json!({ "team": "data", "aws:cloudformation:stack-name": "s" })
            ),
            (vec![(Why::Unstated, Some(team.clone()))], vec![])
        );
        // An untagged resource has no `tags` in `atProvider`.
        assert_eq!(of(None, json!({})), (vec![], vec![]));
        assert_eq!(
            of(None, json!({ "aws:cloudformation:stack-name": "s" })),
            (vec![], vec![])
        );
        // Nobody knows.
        assert_eq!(of(None, json!(null)), (vec![(Why::NotRead, None)], vec![]));
        // One of the two is wrong.
        let path = "spec.forProvider.tags";
        assert_eq!(
            of(None, team.clone()),
            (
                vec![(Why::NotRead, None)],
                vec![disputed(path, Some(team.clone()), None)]
            )
        );
        assert_eq!(
            of(Some(team.clone()), json!({})),
            (
                vec![(Why::Unstated, Some(team.clone()))],
                vec![disputed(path, Some(json!({})), Some(team.clone()))]
            )
        );
        assert_eq!(
            of(Some(team.clone()), json!({ "team": "web" })),
            (
                vec![(Why::Unstated, Some(team.clone()))],
                vec![disputed(path, Some(json!({ "team": "web" })), Some(team))]
            )
        );

        // One the scan has not: whether the kind has tags is not known here.
        let report = check(
            &cluster_with(&result, vec![unit("ou-new", "ou-demo-new", None)]),
            &output(&result),
        )
        .unwrap();
        let new = named(&report, "ou-new");
        assert_eq!(
            (
                new.differences.len(),
                new.disputed.len(),
                new.live.is_none()
            ),
            (0, 0, true),
            "{:?}",
            new.differences
        );
    }

    #[test]
    fn two_that_are_not_exact_for_other_reasons_do_not_agree() {
        let planned = |status: &str, differences: Value| {
            json!({ "xrs": [{ "xr": "Foundation/acme", "resources": [{
                "owner": "Foundation/acme > Organization/acme", "kind": "Organization", "name": "acme-org", "resourceName": "acme-org",
                "managementPolicies": ["Observe"], "status": status, "differences": differences,
            }] }] })
        };
        let compared =
            |observed: Value, scan: &dyn Fn(&mut Inventory), status: &str, differences: Value| {
                let (mut output, _) = silent_organization(observed.clone(), scan);
                output.report["plan"] = planned(status, differences);
                let result = demo();
                let mut at_provider = observed;
                at_provider["id"] = json!("o-acme0demo1");
                let organization = managed(
                    ORGANIZATIONS,
                    "Organization",
                    "acme-org",
                    Some("o-acme0demo1"),
                    json!(["Observe"]),
                    json!({}),
                    Some(at_provider),
                );
                let report = check(&cluster_with(&result, vec![organization]), &output).unwrap();
                let markdown = report.markdown();
                let plan = report.plan.unwrap();
                assert_eq!(
                    (plan.compared, plan.agree + plan.disagreements.len()),
                    (1, 1)
                );
                let what = plan
                    .disagreements
                    .first()
                    .map(|disagreement| disagreement.what.clone());
                // Whatever they disagree on is in the report, in full.
                assert!(
                    what.iter().all(|what| markdown.contains(what.as_str())),
                    "{markdown}"
                );
                (
                    plan.agree_exact,
                    plan.agree_with_differences,
                    what,
                    markdown,
                )
            };
        let shared = |principals: &'static [&'static str]| {
            move |inventory: &mut Inventory| {
                inventory.organization.service_principals = principals
                    .iter()
                    .map(|principal| principal.to_string())
                    .collect()
            }
        };
        let difference = |why: &str, live: Value| json!([{ "path": PRINCIPALS, "rendered": null, "live": live, "why": why, "note": "not set: the provider would plan no value" }]);
        let observed = json!({ "featureSet": "ALL", "awsServiceAccessPrincipals": ["b.amazonaws.com", "a.amazonaws.com"] });

        // The same field, for the same reason, with the same live value.
        let (exact, differ, what, markdown) = compared(
            observed.clone(),
            &shared(&["a.amazonaws.com", "b.amazonaws.com"]),
            "adopted-with-differences",
            difference("unstated", json!(["a.amazonaws.com", "b.amazonaws.com"])),
        );
        assert_eq!((exact, differ, what), (0, 1, None));
        assert!(markdown.contains("Of the 1 they agree on, both find 0 with nothing differing and 1 with the same fields differing for the same reasons; 0 are not found"), "{markdown}");

        // The same field: the scan did not read it, the provider did.
        let unread =
            |inventory: &mut Inventory| inventory.organization.service_principals_unread = true;
        let (exact, differ, what, _) = compared(
            observed.clone(),
            &unread,
            "adopted-with-differences",
            json!([{ "path": PRINCIPALS, "rendered": null, "why": "not-read" }]),
        );
        assert_eq!((exact, differ), (0, 0));
        assert_eq!(what.unwrap(), format!("both report the same fields, for other reasons: `{PRINCIPALS}` is not read to the plan check and left out and would change to the cluster"));

        // The same field and reason, but another live value.
        let (_, differ, what, markdown) = compared(
            observed.clone(),
            &shared(&["a.amazonaws.com"]),
            "adopted-with-differences",
            difference("unstated", json!(["a.amazonaws.com"])),
        );
        assert_eq!(differ, 0);
        assert_eq!(what.unwrap(), format!("both report the same fields, for other reasons: the scan and the provider read other live values for `{PRINCIPALS}`"));
        assert!(
            markdown.contains(
                "| `[\"a.amazonaws.com\"]` | `[\"b.amazonaws.com\",\"a.amazonaws.com\"]` |"
            ),
            "{markdown}"
        );

        // The same difference, beside a field that is one to neither and that
        // the two read differently.
        let mislabelled = |inventory: &mut Inventory| {
            shared(&["a.amazonaws.com", "b.amazonaws.com"])(inventory);
            inventory.organization.feature_set = "CONSOLIDATED_BILLING".to_string();
        };
        let (_, differ, what, _) = compared(
            observed.clone(),
            &mislabelled,
            "adopted-with-differences",
            difference("unstated", json!(["a.amazonaws.com", "b.amazonaws.com"])),
        );
        assert_eq!((differ, what.unwrap()), (0, format!("both report the same differences, but the scan and the provider read other values for `{FEATURES}`, which it leaves out")));

        // What the scan did not read, the provider observed as harmless.
        let (_, _, what, _) = compared(
            json!({ "featureSet": "ALL", "awsServiceAccessPrincipals": [] }),
            &unread,
            "adopted-with-differences",
            json!([{ "path": PRINCIPALS, "rendered": null, "why": "not-read" }]),
        );
        assert_eq!(
            what.unwrap(),
            format!(
                "the scan did not read `{PRINCIPALS}`; the provider observed what it would plan"
            )
        );
        // Proven offline, and not reported in the cluster.
        let (_, _, what, _) = compared(
            json!({ "awsServiceAccessPrincipals": [] }),
            &shared(&[]),
            "adopted-exact",
            json!([]),
        );
        assert_eq!(
            what.unwrap(),
            format!("the plan check proved it exact; the provider did not report `{FEATURES}`")
        );

        // Both exact, by the same reading and by another.
        let nothing = json!({ "featureSet": "ALL" });
        let (exact, _, what, _) =
            compared(nothing.clone(), &shared(&[]), "adopted-exact", json!([]));
        assert_eq!((exact, what), (1, None));
        let billing = |inventory: &mut Inventory| {
            inventory.organization.feature_set = "CONSOLIDATED_BILLING".to_string()
        };
        let (exact, _, what, _) = compared(nothing, &billing, "adopted-exact", json!([]));
        assert_eq!((exact, what.unwrap()), (0, format!("both call it exact, but the scan and the provider read other values for `{FEATURES}`, which it leaves out")));
    }

    /// Tier 1 of the final check, without AWS: what real Crossplane composes
    /// from a scan's output while no provider observes anything, against
    /// what the plan check's renderer composes from the same packages when
    /// nothing is observed either. They must be the same managed resources,
    /// with the same policies and external names.
    ///
    /// ```text
    /// scripts/scan-check.sh up      --kubeconfig <file> --output <scan dir> --packages-dir <dir> --package <dir>...
    /// scripts/scan-check.sh offline --kubeconfig <file> --output <scan dir>
    /// HOPS_SCAN_CHECK_OUTPUT=<scan dir> HOPS_PACKAGES_DIR=<dir> HOPS_PACKAGE_OVERRIDES=<dir>:<dir> \
    ///   cargo test --bin hops-cli scan::cluster::check::tests::crossplane_composes -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "needs Docker, crossplane, the packages, and HOPS_SCAN_CHECK_OUTPUT: a scan output `hops scan check cluster` reported on with no provider running"]
    fn crossplane_composes_what_the_plan_check_renders_before_anything_is_observed() {
        use crate::commands::scan::verify::expand::{Driver, MAX_PASSES};
        use crate::commands::scan::verify::render::CrossplaneRender;
        use crate::commands::scan::verify::testing::{package_overrides, packages_dir};

        let root = std::path::PathBuf::from(
            std::env::var("HOPS_SCAN_CHECK_OUTPUT").expect("set HOPS_SCAN_CHECK_OUTPUT"),
        );
        let scan = ScanOutput::load(&root).unwrap();
        let cluster: Value = serde_json::from_str(
            &std::fs::read_to_string(root.join("report/cluster.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            cluster["providerPods"],
            json!([]),
            "a provider was running: this compares what is composed before anything is observed"
        );

        let packages =
            Packages::discover_with(Some(&packages_dir()), &package_overrides()).unwrap();
        let renderer = CrossplaneRender::new().unwrap();
        // Nothing is observed: no provider runs, of AWS or of anything else.
        let unobserved = |_: &Value, _: &[Value]| None;
        let driver = Driver {
            packages: &packages,
            renderer: &renderer,
            at_provider: &unobserved,
            max_passes: MAX_PASSES,
        };
        let expansions: Vec<_> = scan
            .manifests
            .iter()
            .map(|(_, manifest)| driver.expand(manifest))
            .collect();
        let mut rendered = Vec::new();
        for expansion in &expansions {
            assert_eq!(expansion.problems, Vec::<String>::new());
            plan::rendered(expansion, &label(&expansion.xr), &mut rendered);
        }
        // Owner, kind, composition resource name, name, policies, external name.
        type Row = (String, String, String, String, String, String);
        let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
        let from_render: BTreeSet<Row> = rendered
            .iter()
            .map(|(owner, resource)| {
                let annotations = &resource["metadata"]["annotations"];
                (
                    owner.clone(),
                    text(&resource["kind"]),
                    text(&annotations[RESOURCE_NAME_ANNOTATION]),
                    text(&resource["metadata"]["name"]),
                    if resource["spec"]["forProvider"].is_object() {
                        policies_of(resource).join(",")
                    } else {
                        String::new()
                    },
                    text(&annotations["crossplane.io/external-name"]),
                )
            })
            .collect();
        let from_cluster: BTreeSet<Row> = cluster["resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| {
                let policies: Vec<String> = finding["managementPolicies"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(text)
                    .collect();
                (
                    text(&finding["owner"]),
                    text(&finding["kind"]),
                    text(&finding["resourceName"]),
                    text(&finding["name"]),
                    policies.join(","),
                    text(&finding["externalName"]),
                )
            })
            .collect();
        println!(
            "rendered with nothing observed: {} managed resources; composed in the cluster: {}",
            from_render.len(),
            from_cluster.len()
        );
        for row in from_render.difference(&from_cluster) {
            println!("only rendered: {row:?}");
        }
        for row in from_cluster.difference(&from_render) {
            println!("only in the cluster: {row:?}");
        }
        assert!(
            from_render == from_cluster,
            "the cluster and the renderer compose different managed resources; see above"
        );
    }

    #[test]
    fn what_is_outside_aws_is_listed_with_what_it_writes_and_fails_nothing() {
        let result = demo();
        let observe = json!(["Observe"]);
        let mut resources: Vec<Value> = every_outcome()
            .into_iter()
            .filter(|resource| resource["kind"] == "Object")
            .collect();
        resources.push(managed(
            "helm.m.crossplane.io/v1beta1",
            "Release",
            "acme-agent",
            None,
            json!(["*"]),
            json!({ "chart": { "name": "agent" }, "namespace": "kube-system" }),
            None,
        ));
        // Composed, and not a managed resource: no policies at all.
        resources.push(json!({
            "apiVersion": "protection.crossplane.io/v1beta1",
            "kind": "Usage",
            "metadata": { "name": "acme-keeps-role", "namespace": "default" },
            "spec": { "of": { "kind": "Role" }, "by": { "kind": "Cluster" } },
        }));
        // What the plan check knows as changing nothing in AWS, of an AWS provider's group.
        resources.push(managed(
            "eks.aws.m.upbound.io/v1beta1",
            "ClusterAuth",
            "acme-auth",
            None,
            json!(["*"]),
            json!({ "clusterName": "data" }),
            None,
        ));
        resources.push(managed(
            ORGANIZATIONS,
            "OrganizationalUnit",
            "ou-prod",
            Some("ou-demo-prod"),
            observe,
            json!({ "name": "Prod", "parentId": "r-demo" }),
            None,
        ));
        let report = check(&cluster_with(&result, resources), &output(&result)).unwrap();

        assert_eq!(report.outcomes["outside-aws"], 5);
        assert_eq!(
            report.not_observe_only().count(),
            0,
            "nothing outside AWS fails the check"
        );
        assert_eq!(
            (report.xrs[0].managed_resources, report.xrs[0].other_objects),
            (5, 1)
        );
        assert_eq!(
            named(&report, "acme-agent").detail,
            "writes to a cluster, not to AWS: it creates, updates and deletes the Helm release of chart `agent` in namespace `kube-system`, through the provider config `ProviderConfig/default`"
        );
        let usage = named(&report, "acme-keeps-role");
        assert_eq!(usage.management_policies, Vec::<String>::new());
        assert!(
            usage
                .detail
                .starts_with("a Crossplane `Usage`, not a managed resource"),
            "{}",
            usage.detail
        );
        // The plan check's own sentence for a kind it lists.
        let auth = named(&report, "acme-auth");
        assert!(
            !auth.aws && auth.detail.starts_with("managementPolicies is [*]; "),
            "{}",
            auth.detail
        );
        // None of them stands for a live resource, so none is in the figure.
        assert!(report
            .resources
            .iter()
            .filter(|finding| finding.outcome == Outcome::OutsideAws)
            .all(|finding| finding.live.is_none()));
        let markdown = report.markdown();
        assert!(markdown.contains("**Observe-only:** all 1 managed resources of AWS providers have managementPolicies exactly [Observe]. 5 composed resources are outside AWS"), "{markdown}");
        assert!(markdown.contains("- 1 `Usage` (`acme-keeps-role`, under Foundation/acme > Organization/acme): a Crossplane `Usage`"), "{markdown}");
    }

    fn provider_config(name: &str) -> Value {
        json!({ "apiVersion": AWS_CONFIG_API_VERSION, "kind": "ProviderConfig", "metadata": { "name": name, "namespace": "default" } })
    }

    #[test]
    fn a_resource_whose_account_had_no_credentials_is_not_checked() {
        let result = demo();
        let mut scan = output(&result);
        let observe = json!(["Observe"]);
        let unit = |name: &str, id: &str, set: &str| {
            managed(
                ORGANIZATIONS,
                "OrganizationalUnit",
                name,
                Some(id),
                observe.clone(),
                json!({ "name": set, "parentId": "r-demo" }),
                None,
            )
        };
        let mut resources = vec![
            // As a provider leaves one whose provider config it cannot find.
            {
                let mut unit = unit("ou-security", "ou-demo-security", "Security");
                unit["status"] = json!({ "conditions": [{ "type": "Synced", "status": "False", "reason": "ReconcileError", "message": "connect failed: cannot get referenced ProviderConfig" }] });
                unit
            },
            // Or one no provider got to.
            unit("ou-prod", "ou-demo-prod", "Prod"),
            // Could write to AWS: a failure with or without credentials.
            managed(
                ORGANIZATIONS,
                "Account",
                "audit",
                Some("333333333333"),
                json!(["*"]),
                json!({ "name": "Audit" }),
                None,
            ),
            // A member account the run had credentials for: found, exact.
            tagged(
                managed(
                    ORGANIZATIONS,
                    "OrganizationalUnit",
                    "ou-workloads",
                    Some("ou-demo-workloads"),
                    observe.clone(),
                    json!({ "name": "Workloads", "parentId": "r-demo" }),
                    Some(
                        json!({ "id": "ou-demo-workloads", "name": "Workloads", "parentId": "r-demo" }),
                    ),
                ),
                workloads_tags(),
            ),
            // And another account that had none.
            unit("ou-infrastructure", "ou-demo-infra", "Infrastructure"),
        ];
        resources[3]["spec"]["providerConfigRef"]["name"] = json!("network");
        resources[4]["spec"]["providerConfigRef"]["name"] = json!("sandbox");
        scan.report["plan"] = plan(vec![
            ("OrganizationalUnit", "ou-security", "adopted-exact", vec![]),
            ("OrganizationalUnit", "ou-prod", "adopted-exact", vec![]),
            (
                "OrganizationalUnit",
                "ou-workloads",
                "adopted-exact",
                vec![],
            ),
        ]);

        // Before `start`, nothing has credentials and nothing is called unchecked.
        let before = check(&cluster_with(&result, resources.clone()), &scan).unwrap();
        assert_eq!(before.outcomes.get("not-checked"), None);
        assert_eq!(named(&before, "ou-prod").outcome, Outcome::NotObserved);

        // `start` with member sections only: no provider config named `default`.
        let mut cluster = cluster_with(&result, resources);
        cluster.objects.push(provider_config("network"));
        // Left by an earlier run and removed by this one, but still in use.
        let mut going = provider_config("default");
        going["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
        cluster.objects.push(going);
        let report = check(&cluster, &scan).unwrap();
        for name in ["ou-security", "ou-prod"] {
            let unit = named(&report, name);
            assert_eq!(unit.outcome, Outcome::NotChecked, "{name}");
            assert_eq!(unit.detail, "not checked: no credentials for the management account (its provider config `ProviderConfig/default` is not in the cluster)");
        }
        assert_eq!(
            named(&report, "ou-infrastructure").detail,
            "not checked: no credentials for the account `sandbox` (its provider config `ProviderConfig/sandbox` is not in the cluster)"
        );
        assert_eq!(named(&report, "audit").outcome, Outcome::NotObserveOnly);
        assert_eq!(
            named(&report, "ou-workloads").outcome,
            Outcome::ObservedExact
        );

        let headline = &report.headline;
        assert_eq!(
            (
                headline.observed_exact,
                headline.not_exact,
                headline.not_checked
            ),
            (1, 1, 3)
        );
        assert_eq!(
            headline.adopted,
            headline.observed_exact
                + headline.not_exact
                + headline.not_checked
                + headline.not_in_cluster
        );
        assert_eq!(headline.percent_of_checkable, Some(50.0));
        assert!(
            headline.sentence().ends_with(&format!(
                " 3 of the {} adopted are in an account this run had no credentials for and were not checked. Of the 2 that are in the cluster and could be checked, 1 are observed with zero differences: 50.0%.",
                headline.adopted
            )),
            "{}",
            headline.sentence()
        );
        // The plan comparison covers what could be checked.
        let plan = report.plan.as_ref().unwrap();
        assert_eq!(
            (
                plan.compared,
                plan.agree,
                plan.not_observed,
                plan.not_checked
            ),
            (1, 1, 0, 2)
        );
        let markdown = report.markdown();
        for expected in [
            "| Not checked: no credentials for its account | 3 |",
            "| Adopted, but not checked: no credentials for its account | 3 |",
            "### Not checked: no credentials",
            "- 2 `OrganizationalUnit` (`ou-security`, `ou-prod`, under Foundation/acme > Organization/acme): not checked: no credentials for the management account",
            "2 were not checked: the run had no credentials for their account.",
        ] {
            assert!(markdown.contains(expected), "missing `{expected}` in:\n{markdown}");
        }
        assert!(
            !markdown.contains("### Not found by its provider")
                && !markdown.contains("### Its provider could not observe it"),
            "{markdown}"
        );
    }

    #[test]
    fn the_report_reads_as_markdown_and_serializes() {
        let result = demo();
        let report = check(&cluster_with(&result, every_outcome()), &output(&result)).unwrap();
        let markdown = report.markdown();
        for expected in [
            "Read from the cluster `kind-hops-scan-check-test`.",
            "| Observed in the cluster with zero differences | 1 |",
            "**Observe-only:** 1 of 7 managed resources of AWS providers are NOT observe-only; they are listed below, and this check fails. 2 composed resources are outside AWS and are not held to that; they are listed below with what they write.",
            "| Observed, nothing differs | 1 |",
            "| Outside AWS: not counted, not judged | 2 |",
            "| Of an AWS provider and not observe-only | 1 |",
            "| `Foundation/acme` | `foundation/acme.yaml` | True | True | 2 | 9 | 0 |",
            "### Not observe-only",
            "- 1 `Account` (`audit`, under Foundation/acme > Organization/acme): managementPolicies is [Observe, Update]",
            "### Outside AWS",
            "- `Object` `acme-pc-audit` (under Foundation/acme > Organization/acme): writes to a cluster, not to AWS: it creates, updates and deletes the `ProviderConfig` `audit` in namespace `default`, through the provider config `ProviderConfig/default`; that ProviderConfig has an AWS provider assume `arn:aws:iam::333333333333:role/OrganizationAccountAccessRole` with credentials from `PodIdentity`",
            "- `Object` `acme-watch` (under Foundation/acme > Organization/acme): writes to a cluster, not to AWS: it only reads the `ConfigMap` `watched`, through the provider config `ProviderConfig/default`",
            "### Not found by its provider",
            "| `OrganizationalUnit` | `spec.forProvider.name` | 1 | `ou-workloads` | `\"Workloads\"` | `\"workloads\"` |",
        ] {
            assert!(markdown.contains(expected), "missing `{expected}` in:\n{markdown}");
        }
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["headline"]["observedExact"], 1);
        assert_eq!(json["resources"][1]["outcome"], "observed-with-differences");
        assert_eq!(json["resources"][1]["differences"][0]["live"], "workloads");
        assert_eq!(json["resources"][0]["live"]["id"], "ou-demo-security");
        assert_eq!(json["providerPods"], json!([]));
    }
}
