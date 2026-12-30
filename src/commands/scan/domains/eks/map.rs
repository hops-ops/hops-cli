//! Maps the EKS inventory onto `AutoEKSCluster`, `EKSCluster`, `EKSNodeGroup`
//! and `PodIdentity` manifests that import what exists, observe-only.
//!
//! # State what is
//! Next to each resource's `externalName` the packages take a `forProvider`
//! object whose keys replace the whole value the composition writes for that
//! key. So an import does not rest on what a composition would have written:
//! every value a composition writes on a resource, and that the scan read, is
//! stated from AWS (tags, trust policies, policy documents, descriptions,
//! authentication mode, client ids and thumbprints, the node access entry's
//! type), and so are a role's or policy's real name and path. Left to the
//! spec's own fields is what they carry exactly (version, subnets, endpoint
//! access, add-on versions, a node group's sizes and labels).
//!
//! What no composition writes is stated when the resource has it and the
//! provider would take it away for not being said: a description, a longer
//! session, log types, security groups, a key's rotation, a node group's
//! update strategy, an association's session policy. At the value the
//! provider plans by itself it is left out, so a manifest names only what is
//! out of the ordinary. `verify/live/eks.rs` has that value of each field
//! (`unstated:`), and the plan check reports one that is neither stated nor
//! at it.
//!
//! Tags are stated whole on every tagged resource, `{}` for none: the live
//! map without the keys nobody can state (`stated_tags`). `spec.tags` is
//! never written, and a manifest's name no longer has to repeat a Hops tag;
//! it still does when the resource carries one, so that what Hops created
//! keeps its name.
//!
//! `clusterAuth.enabled: false` in every cluster: nothing inside the cluster
//! is read, so no `ClusterAuth` and none of the provider configs and
//! Kubernetes objects that hang off it are asked for.
//!
//! # What still decides whether a cluster fits
//! A cluster XR renders these AWS resources unless the spec switches them
//! off. Each must exist, or importing would create it. Template lines are
//! those of the packages at eks-cluster 44fa442, auto-eks-cluster 78d8402,
//! irsa 496f808, eks-node-group 48a80c7 and pod-identity e96b002
//! (`functions/render/`):
//!
//! | rendered | `EKSCluster` | `AutoEKSCluster` |
//! |---|---|---|
//! | cluster `Role` | `10-iam-roles:9` | `10-iam-roles:9` |
//! | node `Role` | `10-iam-roles:49`, unless `iam.nodeRole.enabled: false` | `10-iam-roles:48` |
//! | their `RolePolicyAttachment`s | `30-iam-attachments:9-18` | `30-iam-attachments:17-156` |
//! | node `AccessEntry` | `60-access:11`, unless `iam.nodeRole.accessEntry.enabled: false` | `60-access:13`, and its `AmazonEKSAutoNodePolicy` at `:37`, unless the same |
//! | KMS `Key` and `Alias` | `40-kms:11`, `:37`, unless `encryptionEnabled: false` | the same, unless `kms.enabled: false` |
//! | a customer managed `Policy`, attached | IPv6 node role only: `20-iam-policies:10` | `20-iam-policies:9`, unless `iam.resourceTaggingPolicy.enabled: false` |
//!
//! What the spec can switch off is switched off when the cluster has none of
//! it, or has it otherwise than the package renders it. What the cluster has
//! instead is then only referred to:
//!
//! - The node role of an `EKSCluster` is one that has an access entry and
//!   all the package attaches; else that of a node group that has all of it
//!   (no entry: none in authentication mode `CONFIG_MAP`, where EKS refuses
//!   them, or none made; the nodes then come in through the `aws-auth`
//!   ConfigMap, which is inside the cluster and not read). Without one, the
//!   cluster is imported without a node role: its access entries all go into
//!   `spec.accessEntries`, and the first `EKSNodeGroup` that uses a role
//!   imports it, since it attaches nothing. A role with an entry that only
//!   self-managed nodes use is then a misfit of its own; without an entry no
//!   API the scan reads names it.
//! - The node role of an `AutoEKSCluster` without an access entry, or whose
//!   entry lacks `AmazonEKSAutoNodePolicy`: that entry goes into
//!   `spec.accessEntries`.
//! - The KMS key, when it is not the cluster's own: it is in another account
//!   or region, has no alias, or several clusters use it and it has not the
//!   alias Hops gives this one's (`alias/<cluster>-secrets`). It is stated in
//!   `forProvider.encryptionConfig`, and is a misfit of its own if it was
//!   read.
//! - The customer managed policy of an Auto Mode cluster role: the console
//!   makes none.
//!
//! So a cluster does not fit when its cluster role lacks one of the
//! attachments, or, Auto Mode, its node role does or there is none. The
//! other reasons: its account is outside the Foundation; its name cannot
//! name Kubernetes objects; it is in another partition than `aws`, which the
//! templates write into every IAM ARN
//! (`eks-cluster/005-state-ekscluster:68-72`,
//! `auto-eks-cluster/005-state-automode:23-25`); one of these roles or
//! policies is already imported by another manifest (each XR renders its
//! own, and two XRs would then own one resource); something could not be
//! read.
//!
//! Rendered only when the spec asks, and so a misfit on its own that leaves
//! the cluster fitting: the IAM OIDC provider, further access entries, and
//! the add-ons: for `EKSCluster` five by a field of their own, any other,
//! and every one of an `AutoEKSCluster`, by name in `addons.additional`.
//!
//! # The roles of add-ons
//! An add-on's service account role is stated by ARN in the cluster's
//! manifest, and imported by an `IRSA`, which always renders `Role`,
//! `Policy` and attachment (`irsa/100-role:3`, `200-policy:3`,
//! `300-attachment:3`). So it can be imported when its trust policy is for
//! one service account of the cluster's OIDC provider and it has a customer
//! managed policy attached; what else it has, further policies attached and
//! inline ones, is stated on the role. A role with only policies AWS manages,
//! as most add-ons have, is a misfit of its own.
//!
//! The IRSA is the one `EKSCluster` nests for the EBS CSI driver
//! (`70-oidc-irsa:254`) when the cluster has an OIDC provider; else, and for
//! any other add-on, `addon_roles` writes an `IRSA`. That comes after every
//! cluster, node group and pod identity has its roles, so none of them has
//! a second owner. The cluster itself need not fit.
//!
//! # What nothing imports
//! `leftovers` gives every other role, key, launch template and customer
//! managed policy that a cluster, a part of it or one of these roles names a
//! ledger entry of its own: a misfit, because it is in use. Out of scope are
//! only what a cluster or node group that does not run uses, roles AWS makes,
//! and what is in an account outside the organization. Attachments and inline
//! policies are part of their role, adopted or not, and have no entry.
//!
//! Where a template writes a value unquoted, a name that YAML reads as a
//! number or keyword cannot be stated (`plain`): role external names
//! (`10-iam-roles:16`, `:55` or `:56`, `irsa/100-role:9`,
//! `eks-node-group/100-node-role:16`, `pod-identity/100-iam-role:14`), the
//! IRSA policy's (`irsa/200-policy:9`), the key id (`40-kms:18`), a node
//! group's name (`eks-node-group/300-node-group:18`) and a pod identity's
//! namespace and service account
//! (`pod-identity/200-pod-identity-association:33`, `:39`).
//!
//! `bootstrapClusterCreatorAdminPermissions` is stated `true`, as the
//! compositions write it: EKS takes it at creation and never reports it, and
//! the provider keeps the spec's value without planning a change (see
//! `verify/live/eks.rs`).
//!
//! Node groups and pod identity associations are separate XRs that name their
//! cluster, so they are mapped whether or not the cluster itself fits. An
//! `EKSNodeGroup` always refers to its role by ARN (`nodeRole.create: false`,
//! which renders the role without attachments) and imports the role as well
//! when nothing else owns it; it refers to a launch template as the live node
//! group does and does not import the template. A `PodIdentity` always
//! imports its role.

use super::collect::key_arn_parts;
use super::{
    aws_made, role_name, AccessEntry, AccessPolicy, Addon, Cluster, Inventory, Key, NodeGroup, OidcProvider,
    PodIdentityAssociation, Policy, Reference, Role, Tags,
};
use crate::commands::scan::core::{observe_only, Manifest, MapCtx, Names, Resource};
use crate::commands::scan::domains;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

const API_VERSION: &str = "aws.hops.ops.com.ai/v1alpha1";
/// Add-ons `EKSCluster` has a field for: (spec key, EKS add-on name), from
/// `eks-cluster/functions/render/85-addons.yaml.gotmpl:10-16`.
const ADDONS: [(&str, &str); 5] = [
    ("vpcCni", "vpc-cni"),
    ("coredns", "coredns"),
    ("kubeProxy", "kube-proxy"),
    ("podIdentityAgent", "eks-pod-identity-agent"),
    ("ebsCsi", "aws-ebs-csi-driver"),
];
/// What the `EKSNodeGroup` XRD accepts in `nodeGroup.capacityType` and in a
/// taint's `effect`. Anything else is stated in `nodeGroup.forProvider`.
const CAPACITY_TYPES: [&str; 2] = ["ON_DEMAND", "SPOT"];
const TAINT_EFFECTS: [&str; 3] = ["NO_SCHEDULE", "NO_EXECUTE", "PREFER_NO_SCHEDULE"];
/// Tags the provider writes on every resource it manages, from the managed
/// resource's own kind, name, namespace and provider config. No spec can
/// state them, and the plan check ignores them on both sides.
const PROVIDER_TAGS: [&str; 5] = [
    "crossplane-kind",
    "crossplane-name",
    "crossplane-namespace",
    "crossplane-providerconfig",
    "crossplane-providerconfig-kind",
];

pub fn map(inventory: &domains::Inventory, out: &mut MapCtx) {
    let eks = &inventory.eks;
    let mut mapper = Mapper::new(eks, out);
    for cluster in &eks.clusters {
        mapper.cluster(cluster);
    }
    for cluster in &eks.clusters {
        mapper.addon_roles(cluster);
    }
    let organization = inventory.organization.accounts.iter().map(|account| account.id.as_str()).collect();
    mapper.leftovers(eks, &organization);
}

/// A lowercase RFC 1123 label.
fn k8s_name(name: &str) -> bool {
    let alphanumeric = |ch: char| ch.is_ascii_lowercase() || ch.is_ascii_digit();
    name.len() <= 63
        && name.starts_with(alphanumeric)
        && name.ends_with(alphanumeric)
        && name.chars().all(|ch| alphanumeric(ch) || ch == '-')
}

/// Whether the templates can write `text` unquoted. They do that with most
/// names, and YAML then reads `123`, `true`, `no` or `a: b` as something
/// other than the text.
fn plain(text: &str) -> bool {
    const YAML_1_1_WORDS: [&str; 9] = ["y", "n", "yes", "no", "on", "off", "true", "false", "null"];
    !YAML_1_1_WORDS.contains(&text.to_ascii_lowercase().as_str())
        && text.trim() == text
        && matches!(serde_yaml::from_str(text), Ok(serde_yaml::Value::String(parsed)) if parsed == text)
}

/// A name the compositions can use for the Kubernetes objects they derive
/// from it and write unquoted.
fn safe_name(name: &str) -> bool {
    k8s_name(name) && plain(name)
}

/// The name Hops gave the XR that created a resource, kept in its tags.
fn hops_name<'t>(tags: &'t Tags, kind: &str) -> Option<&'t str> {
    let name = tags.get(&format!("hops.ops.com.ai/{}", kind.to_lowercase()))?;
    safe_name(name).then_some(name.as_str())
}

/// The tags an import states: all but the ones nobody can state. The
/// provider never sends an `aws:` tag and its read leaves them out
/// (`IgnoreSystem` in `internal/provider/sdkv2/tags_interceptor.go:55` and
/// `:102` of upbound/terraform-provider-aws at 70894c6370d2), so a stated one
/// would be a difference for ever; its own five it writes itself.
fn stated_tags(tags: &Tags) -> Value {
    let stated: Map<String, Value> = tags
        .iter()
        .filter(|(key, _)| !key.starts_with("aws:") && !PROVIDER_TAGS.contains(&key.as_str()))
        .map(|(key, value)| (key.clone(), json!(value)))
        .collect();
    Value::Object(stated)
}

/// What an import states for a role: each value the compositions write on a
/// `Role`, and what a role has that they do not write (path, description,
/// session duration, permissions boundary), as they are in AWS. `None` when
/// the trust policy was not read as a document.
fn role_stated(role: &Role) -> Option<Map<String, Value>> {
    if !role.trust_policy.is_object() {
        return None;
    }
    let mut stated = Map::new();
    stated.insert("assumeRolePolicy".to_string(), json!(role.trust_policy.to_string()));
    stated.insert("tags".to_string(), stated_tags(&role.tags));
    if role.path != "/" {
        stated.insert("path".to_string(), json!(role.path));
    }
    if let Some(description) = &role.description {
        stated.insert("description".to_string(), json!(description));
    }
    if let Some(seconds) = role.max_session_duration.filter(|seconds| *seconds != 3600) {
        stated.insert("maxSessionDuration".to_string(), json!(seconds));
    }
    if let Some(boundary) = &role.permissions_boundary {
        stated.insert("permissionsBoundary".to_string(), json!(boundary));
    }
    Some(stated)
}

/// `{externalName, forProvider}` for a role, or why it cannot be written.
fn role_import(role: &Role) -> Result<Value, String> {
    match role_stated(role) {
        Some(stated) => Ok(json!({ "externalName": role.name, "forProvider": stated })),
        None => Err(format!("the trust policy of the role {} could not be read", role.name)),
    }
}

/// `{externalName, forProvider}` for a customer managed policy whose
/// document was read: the document, the tags, the path and the description,
/// as they are in AWS.
fn policy_import(policy: &Policy) -> Option<Value> {
    let mut stated = Map::new();
    let document = policy.document.as_ref().filter(|document| document.is_object())?;
    stated.insert("policy".to_string(), json!(document.to_string()));
    stated.insert("tags".to_string(), stated_tags(&policy.tags));
    if !policy.path.is_empty() && policy.path != "/" {
        stated.insert("path".to_string(), json!(policy.path));
    }
    if let Some(description) = &policy.description {
        stated.insert("description".to_string(), json!(description));
    }
    Some(json!({ "externalName": policy.name, "forProvider": stated }))
}

/// One path segment that cannot leave the output directory, whatever AWS
/// said the name was.
fn segment(text: &str) -> String {
    let safe: String = text
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() || "._-".contains(ch) { ch } else { '_' })
        .collect();
    if safe.chars().all(|ch| ch == '.') {
        format!("_{safe}")
    } else {
        safe
    }
}

/// The kind of XR that imports `cluster`, and the manifest's name: that of
/// the Hops tag the cluster carries, when it has one.
fn manifest_of(cluster: &Cluster) -> (&'static str, &str) {
    let kind = if cluster.auto_mode.compute == Some(true) { "AutoEKSCluster" } else { "EKSCluster" };
    (kind, hops_name(&cluster.tags, kind).unwrap_or(&cluster.name))
}

fn service_role(addon: &Addon) -> Option<&str> {
    addon.service_account_role_arn.as_deref().filter(|arn| !arn.is_empty())
}

/// The namespace and name of the one service account that the trust policy
/// of an add-on's role lets in through the OIDC provider of `cluster`.
fn irsa_subject<'r>(role: &'r Role, cluster: &Cluster) -> Result<(&'r str, &'r str), String> {
    // IAM answers a list of one as either.
    fn only(value: &Value) -> Option<&Value> {
        match value {
            Value::Array(items) => <&[Value; 1]>::try_from(items.as_slice()).ok().map(|[item]| item),
            other => Some(other),
        }
    }
    let issuer = cluster.oidc_issuer.trim_start_matches("https://");
    let provider = format!("arn:aws:iam::{}:oidc-provider/{issuer}", cluster.account);
    let statement = only(&role.trust_policy["Statement"]).unwrap_or(&Value::Null);
    if statement["Principal"] != json!({ "Federated": provider }) {
        return Err(format!(
            "its trust policy is not one statement for {provider}, the OIDC provider of the cluster {}, as that of an IRSA is",
            cluster.name
        ));
    }
    let subject = format!("{issuer}:sub");
    ["StringEquals", "StringLike"]
        .into_iter()
        .filter_map(|test| only(&statement["Condition"][test][&subject])?.as_str())
        .filter_map(|account| account.strip_prefix("system:serviceaccount:")?.split_once(':'))
        .find(|(namespace, name)| k8s_name(namespace) && !name.is_empty() && !name.contains(['*', '?']))
        .ok_or_else(|| "its trust policy does not name one service account, and an IRSA is for one".to_string())
}

/// The inline policies of `role`, as a `Role` states them. `None` without
/// any, or when they could not be read.
fn inline_stated(role: &Role) -> Option<Value> {
    let inline = role.inline_policies.as_ref().filter(|inline| !inline.is_empty())?;
    let policies = inline.iter().map(|policy| json!({ "name": policy.name, "policy": policy.document.to_string() }));
    Some(policies.collect())
}

/// What an import states for any add-on: its version, configuration values,
/// tags, service account role and associations.
fn addon_setting(cluster: &Cluster, addon: &Addon) -> Result<Value, String> {
    if addon.version.is_empty() {
        return Err("its version could not be read".to_string());
    }
    let mut setting = json!({ "version": addon.version, "forProvider": { "tags": stated_tags(&addon.tags) } });
    if let Some(values) = addon.configuration_values.as_deref().filter(|values| !values.is_empty()) {
        setting["configurationValues"] = json!(values);
    }
    // The provider removes a role that is not stated, and the add-on then has
    // the node role's permissions.
    if let Some(role) = service_role(addon) {
        setting["forProvider"]["serviceAccountRoleArn"] = json!(role);
    }
    // The associations the add-on owns are its own to state: the add-on
    // creates and removes them. One the scan did not read is left out, and
    // the plan check then says so.
    let associations = cluster.addon_pod_identities(addon).unwrap_or_default();
    if !associations.is_empty() {
        setting["forProvider"]["podIdentityAssociation"] = associations
            .iter()
            .map(|association| json!({ "roleArn": association.role_arn, "serviceAccount": association.service_account }))
            .collect();
    }
    Ok(setting)
}

/// An entry of `spec.addons.additional`, which `kind` has.
fn additional_addon(cluster: &Cluster, addon: &Addon, kind: &str) -> Result<Value, String> {
    // The Addon is named <cluster>-<name>, with `_` as `-` and in lower case
    // (eks-cluster 85-addons.yaml.gotmpl:20, auto-eks-cluster
    // 65-addons.yaml.gotmpl:11).
    if !addon.name.is_ascii() || !k8s_name(&addon.name.replace('_', "-").to_ascii_lowercase()) {
        return Err(format!(
            "its name \"{}\" is not one spec.addons.additional of {kind} accepts (letters, digits, hyphens and underscores, 63 at most)",
            addon.name
        ));
    }
    let mut item = addon_setting(cluster, addon)?;
    item["name"] = json!(addon.name);
    Ok(item)
}

/// `spec.addons.<key>` for an add-on `EKSCluster` has a field for.
fn own_addon(key: &str, mut setting: Value) -> Value {
    setting["enabled"] = json!(true);
    // EKSCluster gives CoreDNS {"computeType":"Fargate"} unless other values
    // are set (000-state-init.yaml.gotmpl:134 and :149); the empty value
    // stated here replaces that.
    if key == "coredns" && setting.get("configurationValues").is_none() {
        setting["forProvider"]["configurationValues"] = json!("");
    }
    setting
}

/// The access entries of roles that nodes use, but the cluster's own.
fn node_entries(cluster: &Cluster) -> impl Iterator<Item = &AccessEntry> {
    cluster.access_entries.iter().filter(|entry| {
        entry.entry_type.starts_with("EC2")
            && entry.principal_arn != cluster.role_arn
            && role_name(&entry.principal_arn, &cluster.account).is_some()
    })
}

/// Why a cluster does not import a node role that it could, but for another.
fn one_node_role(kind: &str, cluster: &str) -> String {
    format!("nodes of the cluster {cluster} use it, but {kind} imports one node role, which is another, and no node group's manifest imports it")
}

/// The ARNs of the customer managed policies attached to `role`: the
/// account's own, not the ones AWS manages.
fn own_policies(role: &Role) -> Vec<&str> {
    let attached = role.attached_policies.iter().flatten().map(String::as_str);
    attached.filter(|arn| own_policy_of(&role.account, arn)).collect()
}

fn own_policy_of(account: &str, arn: &str) -> bool {
    arn.contains(&format!(":iam::{account}:policy/"))
}

fn short(arn: &str) -> &str {
    arn.rsplit('/').next().unwrap_or(arn)
}

fn or_none(text: &str) -> &str {
    if text.is_empty() {
        "not set"
    } else {
        text
    }
}

// How the ledger identifies each kind of resource. The plan check's
// synthesizers (`verify/live/eks.rs`) return the same identities.

pub(crate) fn cluster_resource(cluster: &Cluster) -> Resource {
    child("eks:cluster", &cluster.arn, &cluster.name, cluster)
}

fn child(kind: &str, id: &str, name: &str, cluster: &Cluster) -> Resource {
    Resource::new(kind, id)
        .named(name)
        .in_account(&cluster.account)
        .in_region(&cluster.region)
}

pub(crate) fn addon_resource(cluster: &Cluster, addon: &Addon) -> Resource {
    child("eks:addon", &addon.arn, &format!("{}/{}", cluster.name, addon.name), cluster)
}

pub(crate) fn entry_resource(cluster: &Cluster, entry: &AccessEntry) -> Resource {
    child("eks:access-entry", &entry.arn, &entry.principal_arn, cluster)
}

pub(crate) fn nodegroup_resource(cluster: &Cluster, nodegroup: &NodeGroup) -> Resource {
    let name = format!("{}/{}", cluster.name, nodegroup.name);
    child("eks:nodegroup", &nodegroup.arn, &name, cluster)
}

pub(crate) fn role_resource(role: &Role) -> Resource {
    Resource::new("iam:role", &role.arn).named(&role.name).in_account(&role.account)
}

pub(crate) fn policy_resource(policy: &Policy) -> Resource {
    Resource::new("iam:policy", &policy.arn).named(&policy.name).in_account(&policy.account)
}

pub(crate) fn key_resource(key: &Key) -> Resource {
    Resource::new("kms:key", &key.arn).in_account(&key.account).in_region(&key.region)
}

pub(crate) fn provider_resource(provider: &OidcProvider) -> Resource {
    Resource::new("iam:oidc-provider", &provider.arn).in_account(&provider.account)
}

/// Something `cluster` names that was not read, as it would be identified
/// if it had been.
fn unread_resource(cluster: &Cluster, reference: &Reference) -> Resource {
    let resource = Resource::new(reference.kind, reference.id);
    let mut arn = reference.id.split(':').skip(3);
    match (reference.kind, arn.next(), arn.next()) {
        ("iam:role", _, Some(account)) => resource.named(short(reference.id)).in_account(account),
        ("kms:key", Some(region), Some(account)) => resource.in_account(account).in_region(region),
        _ => resource.in_account(&cluster.account).in_region(&cluster.region),
    }
}

/// What adopting one cluster writes and accounts for.
struct Plan {
    spec: Map<String, Value>,
    /// (resource, where in the spec its import lives)
    adopted: Vec<(Resource, String)>,
    /// (resource, why it is left out of an otherwise fitting cluster)
    rejected: Vec<(Resource, String)>,
    /// (ARN of a role or key the cluster only refers to, why it does not
    /// import it)
    unowned: Vec<(String, String)>,
}

struct Mapper<'a, 'o> {
    out: &'o mut MapCtx,
    /// (account, role name) -> role
    roles: BTreeMap<(&'a str, &'a str), &'a Role>,
    /// Policy ARN -> customer managed policy
    policies: BTreeMap<&'a str, &'a Policy>,
    /// Key ARN, as clusters refer to it -> key
    keys: BTreeMap<&'a str, &'a Key>,
    /// (account, issuer without scheme) -> provider
    providers: BTreeMap<(&'a str, &'a str), &'a OidcProvider>,
    /// Role ARN -> number of pod identity associations that use it.
    role_uses: BTreeMap<&'a str, usize>,
    /// Ids of resources that already have a ledger entry. A role, key or
    /// provider can be referred to from several places but is owned once.
    accounted: BTreeSet<String>,
    /// Names of the clusters adopted so far.
    cluster_names: BTreeSet<&'a str>,
    /// Names taken by `Role` managed resources, which share one namespace
    /// across accounts: the ones cluster XRs derive from the cluster name,
    /// and the ones given to node group and pod identity roles.
    role_names: BTreeSet<String>,
    /// Role ARN -> why the node group that uses it did not import it.
    declined: BTreeMap<String, String>,
    /// Role or key ARN -> why the imported cluster that refers to it did not
    /// import it. Another manifest may.
    unowned: BTreeMap<String, String>,
    /// ARN of a cluster or node group nothing is generated for -> whether
    /// that puts what it uses out of scope, and why.
    blocked: BTreeMap<&'a str, (bool, String)>,
    /// Id of a resource that no manifest imports -> whether it is out of
    /// scope.
    left: BTreeMap<String, bool>,
    /// Key ARN -> number of clusters that encrypt with it.
    key_uses: BTreeMap<&'a str, usize>,
    /// Role ARN -> the add-ons (`<cluster>/<add-on>`) whose service account
    /// has it.
    addon_users: BTreeMap<&'a str, Vec<String>>,
    cluster_xrs: Names,
    node_group_xrs: Names,
    pod_identity_xrs: Names,
    irsa_xrs: Names,
}

impl<'a, 'o> Mapper<'a, 'o> {
    fn new(eks: &'a Inventory, out: &'o mut MapCtx) -> Self {
        let mut role_uses: BTreeMap<&str, usize> = BTreeMap::new();
        for association in eks.clusters.iter().flat_map(|cluster| &cluster.pod_identities) {
            *role_uses.entry(association.role_arn.as_str()).or_default() += 1;
        }
        let mut key_uses: BTreeMap<&str, usize> = BTreeMap::new();
        for cluster in &eks.clusters {
            let keys: BTreeSet<&str> = cluster.encryption.iter().map(|one| one.key_arn.as_str()).collect();
            for key in keys {
                *key_uses.entry(key).or_default() += 1;
            }
        }
        let mut addon_users: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for cluster in &eks.clusters {
            for addon in &cluster.addons {
                if let Some(role) = service_role(addon) {
                    addon_users.entry(role).or_default().push(format!("{}/{}", cluster.name, addon.name));
                }
            }
        }
        Self {
            out,
            roles: eks
                .roles
                .iter()
                .map(|role| ((role.account.as_str(), role.name.as_str()), role))
                .collect(),
            policies: eks.policies.iter().map(|policy| (policy.arn.as_str(), policy)).collect(),
            keys: eks.keys.iter().map(|key| (key.arn.as_str(), key)).collect(),
            providers: eks
                .oidc_providers
                .iter()
                .map(|provider| ((provider.account.as_str(), provider.url.as_str()), provider))
                .collect(),
            role_uses,
            accounted: BTreeSet::new(),
            cluster_names: BTreeSet::new(),
            role_names: eks
                .clusters
                .iter()
                .flat_map(|cluster| {
                    ["controlplane", "node", "fargate", "karpenter", "ebs-csi"]
                        .map(|suffix| format!("{}-{suffix}", cluster.name))
                })
                .collect(),
            declined: BTreeMap::new(),
            unowned: BTreeMap::new(),
            blocked: BTreeMap::new(),
            left: BTreeMap::new(),
            key_uses,
            addon_users,
            cluster_xrs: Names::default(),
            node_group_xrs: Names::default(),
            pod_identity_xrs: Names::default(),
            irsa_xrs: Names::default(),
        }
    }

    /// Takes `name` for a `Role` managed resource, or says why it cannot
    /// have it.
    fn claim_role_name(&mut self, name: &str) -> Result<(), String> {
        if !k8s_name(name) {
            Err(format!("{name} is not a Kubernetes name of at most 63 characters"))
        } else if !self.role_names.insert(name.to_string()) {
            Err(format!("another object in the namespace is already named {name}"))
        } else {
            Ok(())
        }
    }

    fn role(&self, account: &str, arn: &str) -> Option<&'a Role> {
        self.roles.get(&(account, role_name(arn, account)?)).copied()
    }

    fn provider(&self, cluster: &Cluster) -> Option<&'a OidcProvider> {
        let issuer = cluster.oidc_issuer.trim_start_matches("https://");
        self.providers.get(&(cluster.account.as_str(), issuer)).copied()
    }

    /// Records a resource that a generated manifest leaves out.
    fn leave(&mut self, resource: Resource, out_of_scope: bool, reason: &str) {
        self.accounted.insert(resource.id.clone());
        self.left.insert(resource.id.clone(), out_of_scope);
        if out_of_scope {
            self.out.ledger.out_of_scope(resource, reason);
        } else {
            self.out.ledger.misfit(resource, reason);
        }
    }

    /// Directory of everything generated for `cluster`'s account and region.
    fn directory(&self, cluster: &Cluster) -> String {
        let account = self.out.accounts.get(&cluster.account).unwrap_or(&cluster.account);
        format!("clusters/{}/{}", segment(account), segment(&cluster.region))
    }

    fn manifest(&mut self, path: String, kind: &str, name: &str, spec: Map<String, Value>) {
        self.out.manifests.push(Manifest {
            path,
            document: json!({
                "apiVersion": API_VERSION,
                "kind": kind,
                "metadata": { "name": name, "namespace": self.out.namespace },
                "spec": spec,
            }),
        });
    }

    fn cluster(&mut self, cluster: &'a Cluster) {
        let (kind, label) = manifest_of(cluster);
        let resource = cluster_resource(cluster);

        let Some(provider_config) = self.out.provider_config_for(&cluster.account) else {
            let reason = "its AWS account is not one of the Foundation's accounts, so no generated manifest can reach it";
            self.out.ledger.misfit(resource, reason);
            self.leave_parts(cluster, false, reason);
            self.leave_separate(cluster, false, reason);
            self.blocked.insert(&cluster.arn, (false, reason.to_string()));
            return;
        };
        if !matches!(cluster.status.as_str(), "ACTIVE" | "UPDATING") {
            self.out.ledger.out_of_scope(
                resource,
                format!("its status is {}; only running clusters are imported", or_none(&cluster.status)),
            );
            let reason = format!("its cluster {} is not running", cluster.name);
            self.leave_parts(cluster, true, &reason);
            self.leave_separate(cluster, true, &reason);
            self.blocked.insert(&cluster.arn, (true, reason));
            return;
        }

        let fit = self.fit(cluster, kind, &provider_config).and_then(|plan| {
            // Taken only by clusters that fit, so that one that does not
            // cannot push a fitting one off its name.
            let assigned = self.cluster_xrs.assign(&cluster.arn, label, "cluster");
            if assigned == label {
                Ok(plan)
            } else {
                Err(vec![format!("another imported cluster already has the manifest name {label}")])
            }
        });
        let cluster_type = match fit {
            Ok(plan) => {
                let xr = format!("{kind}/{label}");
                self.out.ledger.adopted(resource, &xr, "spec");
                for (resource, path) in plan.adopted {
                    self.accounted.insert(resource.id.clone());
                    self.out.ledger.adopted(resource, &xr, &path);
                }
                for (resource, reason) in plan.rejected {
                    self.leave(resource, false, &reason);
                }
                for (arn, reason) in plan.unowned {
                    self.unowned.entry(arn).or_insert(reason);
                }
                let path = format!("{}/{}.yaml", self.directory(cluster), segment(&cluster.name));
                self.manifest(path, kind, label, plan.spec);
                self.cluster_names.insert(&cluster.name);
                if kind == "AutoEKSCluster" {
                    "autoEksCluster"
                } else {
                    "eksCluster"
                }
            }
            Err(reasons) => {
                self.out.ledger.misfit(resource, reasons.join("; "));
                let reason = format!("its cluster {} does not fit {kind}", cluster.name);
                self.leave_parts(cluster, false, &reason);
                self.leave_shared(cluster, &reason);
                "external"
            }
        };

        for nodegroup in &cluster.nodegroups {
            self.node_group(cluster, nodegroup, label, cluster_type, &provider_config);
        }
        for association in &cluster.pod_identities {
            self.pod_identity(cluster, association, label, &provider_config);
        }
    }

    /// Leaves out the add-ons and access entries, which only a cluster XR
    /// could have imported.
    fn leave_parts(&mut self, cluster: &Cluster, out_of_scope: bool, reason: &str) {
        for addon in &cluster.addons {
            self.leave(addon_resource(cluster, addon), out_of_scope, reason);
        }
        for entry in &cluster.access_entries {
            self.leave(entry_resource(cluster, entry), out_of_scope, reason);
        }
    }

    /// Leaves out the node groups and pod identity associations of a cluster
    /// nothing can be generated for.
    fn leave_separate(&mut self, cluster: &Cluster, out_of_scope: bool, reason: &str) {
        for nodegroup in &cluster.nodegroups {
            self.leave(nodegroup_resource(cluster, nodegroup), out_of_scope, reason);
        }
        for association in &cluster.pod_identities {
            self.leave(association_resource(cluster, association), out_of_scope, reason);
        }
    }

    /// Says why a cluster that does not fit does not import its roles, key
    /// and OIDC provider. Another manifest may.
    fn leave_shared(&mut self, cluster: &Cluster, reason: &str) {
        let roles = [cluster.role_arn.as_str(), cluster.auto_mode.node_role_arn.as_str()]
            .into_iter()
            .chain(node_entries(cluster).map(|entry| entry.principal_arn.as_str()))
            .filter_map(|arn| Some(self.role(&cluster.account, arn)?.arn.clone()));
        let keys = cluster.encryption.iter().map(|encryption| encryption.key_arn.clone());
        let provider = self.provider(cluster).map(|provider| provider.arn.clone());
        for arn in roles.chain(keys).chain(provider).collect::<Vec<_>>() {
            self.unowned.entry(arn).or_insert_with(|| reason.to_string());
        }
    }

    /// The spec that states this cluster as it is, or every reason an
    /// import would create or change something.
    fn fit(&self, cluster: &'a Cluster, kind: &str, provider_config: &str) -> Result<Plan, Vec<String>> {
        let auto = kind == "AutoEKSCluster";
        let name = cluster.name.as_str();
        let account = cluster.account.as_str();
        // Where the package renders what a reason names.
        let package = if auto { "auto-eks-cluster" } else { "eks-cluster" };
        let at = |lines: &str| format!("{package} functions/render/{lines}");
        let mut why: Vec<String> = Vec::new();
        let mut spec = Map::new();
        let mut stated = Map::new();
        let mut adopted: Vec<(Resource, String)> = Vec::new();
        let mut rejected: Vec<(Resource, String)> = Vec::new();
        let mut unowned: Vec<(String, String)> = Vec::new();
        // Roles and policies this cluster already imports once.
        let mut used: BTreeSet<&str> = BTreeSet::new();

        if !safe_name(name) {
            why.push(format!(
                "its name \"{name}\" is not a lowercase Kubernetes name (letters, digits and hyphens, 63 at most, not a number or a YAML keyword), and {kind} names the objects it creates after the cluster"
            ));
        } else if self.cluster_names.contains(name) {
            why.push(format!(
                "another imported cluster is also named {name}; the packages name the objects they create after the cluster, so two clusters with one name cannot share a namespace"
            ));
        }
        if !cluster.arn.starts_with("arn:aws:") {
            why.push(format!(
                "it is not in the aws partition; {kind} writes arn:aws: into every IAM ARN it computes ({}), so its roles and policies would not be found",
                at(if auto { "005-state-automode.yaml.gotmpl:23-25" } else { "005-state-ekscluster.yaml.gotmpl:68-72" })
            ));
        }
        if cluster.unread.iter().any(|part| part == "access entries") {
            why.push("the scan could not read its access entries".to_string());
        }
        if !auto && cluster.unread.iter().any(|part| part == "add-ons") {
            why.push("the scan could not read its add-ons".to_string());
        }
        if cluster.version.is_empty() {
            why.push("its Kubernetes version could not be read".to_string());
        }
        if cluster.subnet_ids.is_empty() {
            why.push("its subnets could not be read".to_string());
        }
        if cluster.authentication_mode.is_empty() {
            why.push("its authentication mode could not be read".to_string());
        }
        stated.insert(
            "accessConfig".to_string(),
            // The second is never reported by EKS; this is what the
            // compositions write (see the module documentation).
            json!({ "authenticationMode": cluster.authentication_mode, "bootstrapClusterCreatorAdminPermissions": true }),
        );
        stated.insert("tags".to_string(), stated_tags(&cluster.tags));
        // No template writes any of these, so a cluster that has them loses
        // them to the silence.
        if !cluster.enabled_log_types.is_empty() {
            stated.insert("enabledClusterLogTypes".to_string(), json!(cluster.enabled_log_types));
        }
        for (key, block) in [
            ("outpostConfig", &cluster.outpost_config),
            ("remoteNetworkConfig", &cluster.remote_network_config),
            ("zonalShiftConfig", &cluster.zonal_shift_config),
        ] {
            if let Some(block) = block {
                stated.insert(key.to_string(), block.clone());
            }
        }
        match (cluster.endpoint_private_access, cluster.endpoint_public_access) {
            (Some(private), Some(public)) => {
                spec.insert("privateAccess".to_string(), json!(private));
                spec.insert("publicAccess".to_string(), json!(public));
                // The block is stated whole or not at all. AutoEKSCluster's
                // 000-state-init.yaml.gotmpl:92 reads privateAccess with
                // `| default true`, which turns a stated false back on, and
                // neither template writes the cluster's own security groups.
                let groups = &cluster.security_group_ids;
                if (auto && !private) || !groups.is_empty() {
                    let mut vpc = json!({
                        "endpointPrivateAccess": private,
                        "endpointPublicAccess": public,
                        "subnetIds": cluster.subnet_ids,
                    });
                    if !groups.is_empty() {
                        vpc["securityGroupIds"] = json!(groups);
                    }
                    stated.insert("vpcConfig".to_string(), vpc);
                }
            }
            _ => why.push("its API endpoint access could not be read".to_string()),
        }

        let mut ipv6 = false;
        if auto {
            let mode = &cluster.auto_mode;
            stated.insert(
                "computeConfig".to_string(),
                json!({ "enabled": true, "nodePools": mode.node_pools, "nodeRoleArn": mode.node_role_arn }),
            );
            // A block EKS did not answer is stated empty: the provider holds
            // none, and the template would write `enabled: true`.
            stated.insert(
                "kubernetesNetworkConfig".to_string(),
                mode.load_balancing.map_or_else(|| json!({}), |enabled| json!({ "elasticLoadBalancing": { "enabled": enabled } })),
            );
            stated.insert(
                "storageConfig".to_string(),
                mode.block_storage.map_or_else(|| json!({}), |enabled| json!({ "blockStorage": { "enabled": enabled } })),
            );
        } else {
            match cluster.ip_family.as_str() {
                "" | "ipv4" => {}
                "ipv6" => ipv6 = true,
                other => why.push(format!("its IP family is {other}; EKSCluster knows ipv4 and ipv6")),
            }
            // Required by the XRD whenever externalName is set.
            spec.insert("ipFamily".to_string(), json!(if ipv6 { "ipv6" } else { "ipv4" }));
        }

        // Secrets encryption: the KMS key and one of its aliases. A key that
        // is not the cluster's own is stated by ARN, and neither is rendered.
        let mut own_key = false;
        match cluster.encryption.as_slice() {
            // AutoEKSCluster reads encryptionEnabled with `| default true`,
            // which turns a stated false back on; this is what leaves the
            // key out (000-state-init.yaml.gotmpl:60).
            [] if auto => {
                spec.insert("kms".to_string(), json!({ "enabled": false }));
            }
            [] => {}
            [one] if !one.key_arn.is_empty() => {
                stated.insert(
                    "encryptionConfig".to_string(),
                    json!({ "provider": { "keyArn": one.key_arn }, "resources": one.resources }),
                );
                match self.key_fit(cluster, kind, &one.key_arn) {
                    Ok((key, kms)) => {
                        own_key = true;
                        spec.insert("kms".to_string(), kms);
                        adopted.push((key_resource(key), "spec.kms".to_string()));
                    }
                    Err(reason) => {
                        if auto {
                            spec.insert("kms".to_string(), json!({ "enabled": false }));
                        }
                        unowned.push((one.key_arn.clone(), format!("the cluster {name} encrypts its secrets with it and states it by ARN, without importing it: {reason}")));
                    }
                }
            }
            _ => why.push(format!(
                "its encryption configuration is not one entry with one KMS key; {kind} renders one Key ({})",
                at("40-kms.yaml.gotmpl:11")
            )),
        }
        // In EKSCluster this renders the Key and the Alias; in AutoEKSCluster
        // `kms.enabled` does, and this says what is so.
        spec.insert("encryptionEnabled".to_string(), json!(if auto { !cluster.encryption.is_empty() } else { own_key }));

        // IAM roles and what the composition attaches to them. The customer
        // managed policy a composition renders is attached by construction:
        // it is chosen among the role's attachments below.
        let managed = |policy: &str| format!("arn:aws:iam::aws:policy/{policy}");
        let (cluster_policies, node_policies, attachments) = if auto {
            (
                vec![
                    managed("AmazonEKSBlockStoragePolicy"),
                    managed("AmazonEKSClusterPolicy"),
                    managed("AmazonEKSComputePolicy"),
                    managed("AmazonEKSLoadBalancingPolicy"),
                    managed("AmazonEKSNetworkingPolicy"),
                ],
                vec![
                    managed("AmazonEC2ContainerRegistryPullOnly"),
                    managed("AmazonEKSWorkerNodeMinimalPolicy"),
                ],
                at("30-iam-attachments.yaml.gotmpl:17-156"),
            )
        } else {
            let mut node = vec![
                managed("AmazonEKSWorkerNodePolicy"),
                managed("AmazonEC2ContainerRegistryPullOnly"),
            ];
            if !ipv6 {
                node.push(managed("AmazonEKS_CNI_Policy"));
            }
            (vec![managed("AmazonEKSClusterPolicy")], node, at("30-iam-attachments.yaml.gotmpl:9-18"))
        };
        let cluster_role = self.role_fit(account, &cluster.role_arn, "cluster", (kind, &cluster_policies, &attachments));
        let node_cni_policy = format!("{name}-node-cni-ipv6");
        // `None`: the cluster has no node role of its own.
        let node_role = if auto {
            let arn = &cluster.auto_mode.node_role_arn;
            unowned.extend(
                node_entries(cluster)
                    .filter(|entry| entry.principal_arn != *arn)
                    .map(|entry| (entry.principal_arn.clone(), one_node_role(kind, name))),
            );
            Some(self.role_fit(account, arn, "node", (kind, &node_policies, &attachments)))
        } else {
            // The role to import is one that has an access entry: the one
            // Hops would have named, else a Linux one, else the first that
            // fits. Without one (EKS keeps no entries for a cluster that only
            // uses the aws-auth ConfigMap), it is the role of a node group
            // that fits. When none does, the node groups' own manifests
            // import their roles.
            let hops_role = format!("arn:aws:iam::{account}:role/{name}-node");
            let fits = |arn: &str| {
                let role = self.role_fit(account, arn, "node", (kind, &node_policies, &attachments))?;
                let mut why: Vec<String> = role_import(role).err().into_iter().collect();
                if ipv6 {
                    why.extend(self.own_policy(role, &node_cni_policy, &used).err().map(|reason| {
                        format!(
                            "{reason}; for an IPv6 cluster EKSCluster renders the Policy {node_cni_policy} next to the role ({}, {})",
                            at("20-iam-policies.yaml.gotmpl:10"),
                            at("30-iam-attachments.yaml.gotmpl:15")
                        )
                    }));
                }
                if why.is_empty() { Ok(role) } else { Err(why) }
            };
            let mut candidates: Vec<&AccessEntry> = node_entries(cluster).collect();
            candidates.sort_by_key(|entry| {
                (entry.principal_arn != hops_role, entry.entry_type != "EC2_LINUX", entry.principal_arn.as_str())
            });
            let mut chosen: Option<&Role> = None;
            for entry in candidates {
                match fits(&entry.principal_arn) {
                    Ok(role) if chosen.is_none() => chosen = Some(role),
                    Ok(role) => unowned.push((role.arn.clone(), one_node_role(kind, name))),
                    Err(reasons) => unowned.push((
                        entry.principal_arn.clone(),
                        format!("{}, and no node group's manifest imports it", reasons.join("; ")),
                    )),
                }
            }
            chosen
                .or_else(|| {
                    cluster
                        .nodegroups
                        .iter()
                        .filter(|nodegroup| nodegroup.node_role_arn != cluster.role_arn)
                        .filter_map(|nodegroup| fits(&nodegroup.node_role_arn).ok())
                        .min_by_key(|role| (role.arn != hops_role, role.arn.as_str()))
                })
                .map(Ok)
        };
        // EKSCluster is never given the cluster's own role for a node role.
        if let (Ok(control), Some(Ok(node))) = (&cluster_role, &node_role) {
            if control.arn == node.arn {
                why.push(format!(
                    "its cluster role and node role are the same role, {}; {kind} renders two Role resources ({}), which would both manage it",
                    node.name,
                    at("10-iam-roles.yaml.gotmpl:9 and :48")
                ));
            }
        }
        // The node role's access entry, when it is as the composition renders
        // it: AutoEKSCluster's comes with a policy. Any other goes into
        // spec.accessEntries.
        let node_entry = node_role.as_ref().and_then(|role| role.as_ref().ok()).and_then(|role| {
            let auto_node_policy = |policy: &AccessPolicy| {
                policy.policy_arn == "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAutoNodePolicy" && policy.scope == "cluster"
            };
            cluster
                .access_entries
                .iter()
                .find(|entry| entry.principal_arn == role.arn)
                .filter(|entry| !auto || entry.policies.iter().flatten().any(auto_node_policy))
        });
        let mut iam = Map::new();
        for (key, role) in [("controlPlaneRole", Some(cluster_role)), ("nodeRole", node_role)] {
            let role = match role {
                Some(Ok(role)) => role,
                Some(Err(reasons)) => {
                    why.extend(reasons);
                    continue;
                }
                None => {
                    iam.insert(key.to_string(), json!({ "enabled": false }));
                    continue;
                }
            };
            let mut import = match role_import(role) {
                Ok(import) => import,
                Err(reason) => {
                    why.push(reason);
                    continue;
                }
            };
            used.insert(&role.arn);
            adopted.push((role_resource(role), format!("spec.iam.{key}")));
            // The customer managed policy the composition renders for this
            // role and attaches to it. AutoEKSCluster can leave out its own.
            let rendered = match (key, auto) {
                ("controlPlaneRole", true) if own_policies(role).is_empty() => {
                    iam.insert("resourceTaggingPolicy".to_string(), json!({ "enabled": false }));
                    None
                }
                ("controlPlaneRole", true) => Some((
                    "resourceTaggingPolicy",
                    format!("{name}-resource-tagging"),
                    format!(
                        "{}, {}, {}",
                        at("005-state-automode.yaml.gotmpl:31"),
                        at("20-iam-policies.yaml.gotmpl:9"),
                        at("30-iam-attachments.yaml.gotmpl:113")
                    ),
                )),
                ("nodeRole", false) if ipv6 => Some((
                    "nodeCniIpv6Policy",
                    node_cni_policy.clone(),
                    format!("{}, {}", at("20-iam-policies.yaml.gotmpl:10"), at("30-iam-attachments.yaml.gotmpl:15")),
                )),
                _ => None,
            };
            if let Some((policy_key, default_name, lines)) = rendered {
                match self.own_policy(role, &default_name, &used) {
                    Ok((policy, policy_import)) => {
                        used.insert(&policy.arn);
                        iam.insert(policy_key.to_string(), policy_import);
                        adopted.push((policy_resource(policy), format!("spec.iam.{policy_key}")));
                    }
                    // One that is attached but not importable is not switched
                    // off: that would leave it out without a word.
                    Err(reason) => why.push(format!(
                        "{reason}; {kind} renders the Policy {default_name} and attaches it to that role ({lines}), so importing would create one. The cluster fits once such a policy is attached to that role and readable"
                    )),
                }
            }
            if key == "nodeRole" {
                import["accessEntry"] = match node_entry {
                    Some(entry) => json!({ "forProvider": { "type": entry.entry_type, "tags": stated_tags(&entry.tags) } }),
                    None => json!({ "enabled": false }),
                };
            }
            iam.insert(key.to_string(), import);
        }
        spec.insert("iam".to_string(), Value::Object(iam));

        // Access entries: the node role's is rendered by the composition
        // itself, every other one goes into spec.accessEntries.
        let entry_types: &[&str] = if auto {
            &["STANDARD", "EC2"]
        } else {
            &["STANDARD", "EC2_LINUX", "EC2_WINDOWS", "FARGATE_LINUX"]
        };
        let node_arn = node_entry.map(|entry| entry.principal_arn.as_str());
        let mut entries = Vec::new();
        for entry in &cluster.access_entries {
            let resource = entry_resource(cluster, entry);
            let Some(policies) = &entry.policies else {
                why.push(format!(
                    "the scan could not read the access policies of {}",
                    entry.principal_arn
                ));
                continue;
            };
            if Some(entry.principal_arn.as_str()) == node_arn {
                adopted.push((resource, "spec.iam.nodeRole.accessEntry".to_string()));
                continue;
            }
            if !entry_types.contains(&entry.entry_type.as_str()) {
                rejected.push((
                    resource,
                    format!(
                        "its type {} is not one {kind} accepts in spec.accessEntries ({})",
                        or_none(&entry.entry_type),
                        entry_types.join(", ")
                    ),
                ));
                continue;
            }
            if let Some(policy) = policies
                .iter()
                .find(|policy| !matches!(policy.scope.as_str(), "cluster" | "namespace"))
            {
                rejected.push((
                    resource,
                    format!(
                        "the scope {} of its policy {} is neither cluster nor namespace",
                        or_none(&policy.scope),
                        short(&policy.policy_arn)
                    ),
                ));
                continue;
            }
            let mut item = json!({
                "principalArn": entry.principal_arn,
                "type": entry.entry_type,
                "forProvider": { "tags": stated_tags(&entry.tags) },
            });
            if !entry.kubernetes_groups.is_empty() {
                item["kubernetesGroups"] = json!(entry.kubernetes_groups);
            }
            if !policies.is_empty() {
                item["accessPolicies"] = policies
                    .iter()
                    .map(|policy| {
                        let mut scope = json!({ "type": policy.scope });
                        if !policy.namespaces.is_empty() {
                            scope["namespaces"] = json!(policy.namespaces);
                        }
                        json!({ "policyArn": policy.policy_arn, "accessScope": scope })
                    })
                    .collect();
            }
            entries.push(item);
            adopted.push((resource, "spec.accessEntries".to_string()));
        }
        if !entries.is_empty() {
            spec.insert("accessEntries".to_string(), Value::Array(entries));
        }

        // The IAM OIDC provider is optional in both packages.
        let provider = self.provider(cluster);
        match provider {
            Some(provider) => {
                spec.insert(
                    "oidc".to_string(),
                    json!({
                        "enabled": true,
                        "externalName": provider.arn,
                        "forProvider": {
                            "clientIdList": provider.client_ids,
                            "thumbprintList": provider.thumbprints,
                            "tags": stated_tags(&provider.tags),
                        },
                    }),
                );
                adopted.push((provider_resource(provider), "spec.oidc".to_string()));
            }
            // EKSCluster creates a provider unless told not to.
            None if !auto => {
                spec.insert("oidc".to_string(), json!({ "enabled": false }));
            }
            None => {}
        }

        let mut addons = Map::new();
        if !auto {
            for (key, addon_name) in ADDONS {
                let setting = match cluster.addons.iter().find(|addon| addon.name == addon_name) {
                    None => json!({ "enabled": false }),
                    Some(addon) => match addon_setting(cluster, addon) {
                        Ok(setting) => {
                            adopted.push((addon_resource(cluster, addon), format!("spec.addons.{key}")));
                            own_addon(key, setting)
                        }
                        Err(reason) => {
                            rejected.push((addon_resource(cluster, addon), reason));
                            json!({ "enabled": false })
                        }
                    },
                };
                addons.insert(key.to_string(), setting);
            }
        }
        // The role and policy of the EBS CSI driver are imported with the
        // IRSA EKSCluster renders, when they are what it renders. Else, and
        // for any other add-on, the role is only stated here.
        if let Some(setting) = addons.get_mut("ebsCsi").filter(|setting| setting["enabled"] == json!(true)) {
            let addon = cluster.addons.iter().find(|addon| addon.name == "aws-ebs-csi-driver");
            setting["irsa"] = json!({ "enabled": false });
            // EKSCluster renders it only with the cluster's OIDC provider
            // (005-state-ekscluster.yaml.gotmpl:30).
            let addon = addon.filter(|_| provider.is_some());
            if let Some((role, policy, irsa)) = addon.and_then(|addon| self.irsa_fit(cluster, addon, &used)) {
                used.insert(&role.arn);
                used.insert(&policy.arn);
                adopted.push((role_resource(role), "spec.addons.ebsCsi.irsa.role".to_string()));
                adopted.push((policy_resource(policy), "spec.addons.ebsCsi.irsa.policy".to_string()));
                setting["irsa"] = irsa;
                // The composition writes the ARN of that role.
                if let Some(stated) = setting["forProvider"].as_object_mut() {
                    stated.remove("serviceAccountRoleArn");
                }
            }
        }
        // Any other add-on goes by its name.
        let mut additional = Vec::new();
        for addon in &cluster.addons {
            if !auto && ADDONS.iter().any(|(_, known)| *known == addon.name) {
                continue;
            }
            match additional_addon(cluster, addon, kind) {
                Ok(item) => {
                    additional.push(item);
                    adopted.push((addon_resource(cluster, addon), "spec.addons.additional".to_string()));
                }
                Err(reason) => rejected.push((addon_resource(cluster, addon), reason)),
            }
        }
        if !additional.is_empty() {
            addons.insert("additional".to_string(), Value::Array(additional));
        }
        if !addons.is_empty() {
            spec.insert("addons".to_string(), Value::Object(addons));
        }

        if !why.is_empty() {
            return Err(why);
        }

        spec.insert("managementPolicies".to_string(), observe_only());
        spec.insert("externalName".to_string(), json!(name));
        spec.insert("clusterName".to_string(), json!(name));
        spec.insert("region".to_string(), json!(cluster.region));
        spec.insert("accountId".to_string(), json!(account));
        spec.insert("version".to_string(), json!(cluster.version));
        spec.insert("subnetIds".to_string(), json!(cluster.subnet_ids));
        spec.insert(
            "providerConfigRef".to_string(),
            json!({ "name": provider_config, "kind": "ProviderConfig" }),
        );
        spec.insert("forProvider".to_string(), Value::Object(stated));
        // What lives inside the cluster cannot be seen from the AWS API, so
        // none of it is asked for: without the ClusterAuth, neither package
        // renders a provider config or a Kubernetes object.
        let off = json!({ "enabled": false });
        spec.insert("clusterAuth".to_string(), off.clone());
        spec.insert("storage".to_string(), json!({ "defaultClass": off }));
        if auto {
            // 000-state-init.yaml.gotmpl:145 reads this through `| default
            // true`, which turns `false` back on; what keeps the NodeClass
            // and NodePool from rendering is the ClusterAuth being off
            // (005-state-automode.yaml.gotmpl:47). This says what is meant.
            spec.insert("nodeConfig".to_string(), off);
        } else {
            // Fargate profiles and Karpenter's AWS side are not read either.
            spec.insert("fargate".to_string(), off.clone());
            spec.insert("karpenter".to_string(), off);
        }
        Ok(Plan { spec, adopted, rejected, unowned })
    }

    /// The role at `arn`, when a cluster XR can import it: it was read, no
    /// other manifest owns it, and every policy the composition attaches to
    /// it (`policies`, rendered at `lines`) is attached already.
    fn role_fit(
        &self,
        account: &str,
        arn: &str,
        what: &str,
        (kind, policies, lines): (&str, &[String], &str),
    ) -> Result<&'a Role, Vec<String>> {
        let Some(role) = self.role(account, arn) else {
            let package = if kind == "AutoEKSCluster" { "auto-eks-cluster" } else { "eks-cluster" };
            return Err(vec![format!(
                "its {what} role {} could not be read (it no longer exists, the read was denied, or it belongs to another account); {kind} always renders that Role ({package} functions/render/10-iam-roles.yaml.gotmpl:{}) and would create one",
                or_none(arn),
                if what == "cluster" { 9 } else { 48 }
            )]);
        };
        let mut why = Vec::new();
        if !plain(&role.name) {
            why.push(format!(
                "the name of its {what} role {} reads as a number or keyword in YAML, where the package writes it unquoted",
                role.name
            ));
        }
        if self.accounted.contains(&role.arn) {
            why.push(format!(
                "its {what} role {} is already imported by another cluster or manifest; {kind} renders a Role of its own for each cluster, and two manifests would then own one role",
                role.name
            ));
        }
        match &role.attached_policies {
            None => why.push(format!(
                "the policies attached to its {what} role {} could not be read",
                role.name
            )),
            Some(attached) => {
                // Only a node role of EKSCluster can be left out.
                let (always, fix) = if (what, kind) == ("node", "EKSCluster") {
                    ("renders that attachment with the role", "")
                } else {
                    ("always renders that attachment", ". The cluster fits once the policy is attached to the role")
                };
                for policy in policies.iter().filter(|policy| !attached.contains(policy)) {
                    why.push(format!(
                        "its {what} role {} does not have the policy {} attached; {kind} {always} ({lines}) and would attach it{fix}",
                        role.name,
                        short(policy)
                    ));
                }
            }
        }
        if why.is_empty() {
            Ok(role)
        } else {
            Err(why)
        }
    }

    /// The customer managed policy attached to `role` that an import takes
    /// for the one a composition renders and attaches, and its
    /// `{externalName, forProvider}`: the policy named `preferred`, as Hops
    /// names it, else the first by ARN. Only a policy the scan read whole and
    /// that nothing else imports can be one; without one, what is in the way.
    fn own_policy(
        &self,
        role: &Role,
        preferred: &str,
        used: &BTreeSet<&str>,
    ) -> Result<(&'a Policy, Value), String> {
        let attached = own_policies(role);
        attached
            .iter()
            .filter_map(|arn| self.policies.get(*arn).copied())
            .filter(|policy| plain(&policy.name))
            .filter(|policy| !self.accounted.contains(&policy.arn) && !used.contains(policy.arn.as_str()))
            .filter_map(|policy| Some((policy, policy_import(policy)?)))
            .min_by_key(|(policy, _)| (policy.name != preferred, policy.arn.as_str()))
            .ok_or_else(|| {
                if attached.is_empty() {
                    format!("its role {} has no customer managed policy attached", role.name)
                } else {
                    let names: Vec<&str> = attached.iter().map(|arn| short(arn)).collect();
                    format!(
                        "the customer managed policies attached to its role {} ({}) could not be read with their documents, or another manifest already imports them",
                        role.name,
                        names.join(", ")
                    )
                }
            })
    }

    /// The key at `arn` and `spec.kms` for it, when it is the cluster's own
    /// and its XR can import it together with one of its aliases.
    fn key_fit(&self, cluster: &Cluster, kind: &str, arn: &str) -> Result<(&'a Key, Value), String> {
        let package = if kind == "AutoEKSCluster" { "auto-eks-cluster" } else { "eks-cluster" };
        let Some(key) = self.keys.get(arn).copied() else {
            let elsewhere = key_arn_parts(arn)
                .is_some_and(|(region, account, _)| region != cluster.region || account != cluster.account);
            return Err(if elsewhere { "it is a key of another account or region" } else { "it could not be read" }.to_string());
        };
        if !plain(&key.id) {
            return Err("its id reads as a number or keyword in YAML, where the package writes it unquoted".to_string());
        }
        if self.accounted.contains(&key.arn) {
            return Err("another manifest imports it".to_string());
        }
        let Some(tags) = &key.tags else {
            return Err("its tags could not be read".to_string());
        };
        let Some(aliases) = &key.aliases else {
            return Err("its aliases could not be read".to_string());
        };
        // The alias Hops would have made, else the first by name.
        let hops_alias = format!("alias/{}-secrets", cluster.name);
        let Some(alias) = aliases.iter().min_by_key(|alias| (**alias != hops_alias, alias.as_str())) else {
            return Err(format!(
                "it has no alias, and {kind} renders an Alias next to a Key ({package} functions/render/40-kms.yaml.gotmpl:37), so importing would create {hops_alias}. It can be imported once it has an alias"
            ));
        };
        // A key made for one cluster is that cluster's, whatever else uses
        // it; any other key that several use is nobody's.
        let uses = self.key_uses.get(arn).copied().unwrap_or(0);
        if uses > 1 && *alias != hops_alias {
            return Err(format!(
                "{uses} clusters encrypt with it, so it is not one cluster's to manage, and {kind} renders a Key of its own for each ({package} functions/render/40-kms.yaml.gotmpl:11)"
            ));
        }
        let mut stated = json!({ "description": key.description, "tags": stated_tags(tags) });
        // Neither template writes these. What a key is by default is left
        // out; a rotation that was not read is left out too, and the plan
        // check then says so.
        if key.rotation == Some(true) {
            stated["enableKeyRotation"] = json!(true);
        }
        if key.enabled == Some(false) {
            stated["isEnabled"] = json!(false);
        }
        for (field, value, default) in [
            ("customerMasterKeySpec", key.spec.as_str(), "SYMMETRIC_DEFAULT"),
            ("keyUsage", key.usage.as_str(), "ENCRYPT_DECRYPT"),
            ("customKeyStoreId", key.custom_key_store_id.as_deref().unwrap_or_default(), ""),
            ("xksKeyId", key.xks_key_id.as_deref().unwrap_or_default(), ""),
        ] {
            if !value.is_empty() && value != default {
                stated[field] = json!(value);
            }
        }
        Ok((
            key,
            json!({ "externalName": key.id, "forProvider": stated, "alias": { "externalName": alias } }),
        ))
    }

    /// The role and policy of the EBS CSI driver, and `spec.addons.ebsCsi.irsa`
    /// for them, when they are what the IRSA that EKSCluster renders for the
    /// driver would import (70-oidc-irsa.yaml.gotmpl:254).
    fn irsa_fit(&self, cluster: &Cluster, addon: &Addon, used: &BTreeSet<&str>) -> Option<(&'a Role, &'a Policy, Value)> {
        let role = self.role(&cluster.account, service_role(addon)?)?;
        if !plain(&role.name) || self.accounted.contains(&role.arn) || used.contains(role.arn.as_str()) {
            return None;
        }
        let (policy, policy_import) = self.own_policy(role, &format!("{}-ebs-csi", cluster.name), used).ok()?;
        Some((role, policy, json!({ "role": role_import(role).ok()?, "policy": policy_import })))
    }

    /// Imports the service account roles of a cluster's add-ons that nothing
    /// above owns, each with an `IRSA`, or says why that cannot be. Whether
    /// the cluster fits does not matter to it.
    fn addon_roles(&mut self, cluster: &'a Cluster) {
        let Some(provider_config) = self.out.provider_config_for(&cluster.account) else { return };
        if self.blocked.contains_key(cluster.arn.as_str()) {
            return;
        }
        for addon in &cluster.addons {
            let Some(arn) = service_role(addon) else { continue };
            // `leftovers` says of a role that it could not be read.
            let Some(role) = self.role(&cluster.account, arn).filter(|role| !self.accounted.contains(&role.arn)) else {
                continue;
            };
            if let Err(why) = self.irsa(cluster, addon, role, &provider_config) {
                let users = self.addon_users.get(arn).map(|users| users.join(", ")).unwrap_or_default();
                let reason = format!("it is the service account role of the add-on {users}, and no manifest imports it: {why}");
                self.unowned.entry(role.arn.clone()).or_insert(reason);
            }
        }
    }

    fn irsa(&mut self, cluster: &Cluster, addon: &Addon, role: &'a Role, provider_config: &str) -> Result<(), String> {
        if !plain(&role.name) {
            return Err("its name reads as a number or keyword in YAML, where IRSA writes it unquoted (irsa functions/render/100-role.yaml.gotmpl:9)".to_string());
        }
        let (namespace, service_account) = irsa_subject(role, cluster)?;
        let Some(attached) = &role.attached_policies else {
            return Err("the policies attached to it could not be read".to_string());
        };
        // Hops gives the policy of an IRSA the name of its role.
        let (policy, mut policy_spec) = self.own_policy(role, &role.name, &BTreeSet::new()).map_err(|reason| {
            let example = attached.first().filter(|_| own_policies(role).is_empty());
            let managed = example.map(|arn| format!(" (an AWS managed policy such as {} is not one)", short(arn)));
            format!(
                "{reason}{}, and IRSA always renders a Policy and attaches it (irsa functions/render/200-policy.yaml.gotmpl:3, 300-attachment.yaml.gotmpl:3)",
                managed.unwrap_or_default()
            )
        })?;
        let mut role_spec = role_import(role)?;

        let preferred = hops_name(&role.tags, "IRSA")
            .map(str::to_string)
            .unwrap_or_else(|| format!("{}-{}", manifest_of(cluster).1, addon.name));
        let name = self.irsa_xrs.assign(&role.arn, &preferred, "irsa");
        self.claim_role_name(&name)
            .map_err(|reason| format!("IRSA would name its Role resource {name}, and {reason}"))?;
        let xr = format!("IRSA/{name}");

        // IRSA attaches the one policy. What more the role has is stated on
        // the role, in full, as PodIdentity states it.
        if attached.len() > 1 {
            let attached: BTreeSet<&String> = attached.iter().collect();
            role_spec["forProvider"]["managedPolicyArns"] = json!(attached);
        }
        if let Some(inline) = inline_stated(role) {
            role_spec["forProvider"]["inlinePolicy"] = inline;
        }
        // The document has a field of its own, which IRSA requires.
        if let Some(document) = policy_spec["forProvider"].as_object_mut().and_then(|stated| stated.remove("policy")) {
            policy_spec["document"] = document;
        }
        // By default IRSA puts the cluster's name before the XR's.
        role_spec["nameOverride"] = json!(name);
        policy_spec["nameOverride"] = json!(name);

        let mut spec = Map::new();
        spec.insert("managementPolicies".to_string(), observe_only());
        spec.insert(
            "providerConfigRef".to_string(),
            json!({ "name": provider_config, "kind": "ProviderConfig" }),
        );
        spec.insert("accountId".to_string(), json!(cluster.account));
        if safe_name(&cluster.name) {
            spec.insert("clusterName".to_string(), json!(cluster.name));
        }
        spec.insert("oidc".to_string(), json!(cluster.oidc_issuer.trim_start_matches("https://")));
        spec.insert("serviceAccount".to_string(), json!({ "name": service_account, "namespace": namespace }));
        spec.insert("role".to_string(), role_spec);
        spec.insert("policy".to_string(), policy_spec);

        for (resource, path) in [(role_resource(role), "spec.role"), (policy_resource(policy), "spec.policy")] {
            self.accounted.insert(resource.id.clone());
            self.out.ledger.adopted(resource, &xr, path);
        }
        let path = format!(
            "{}/{}/irsas/{}.yaml",
            self.directory(cluster),
            segment(&cluster.name),
            segment(&addon.name)
        );
        self.manifest(path, "IRSA", &name, spec);
        Ok(())
    }

    fn node_group(
        &mut self,
        cluster: &'a Cluster,
        nodegroup: &'a NodeGroup,
        cluster_label: &str,
        cluster_type: &str,
        provider_config: &str,
    ) {
        let resource = nodegroup_resource(cluster, nodegroup);
        if !matches!(nodegroup.status.as_str(), "ACTIVE" | "UPDATING" | "DEGRADED") {
            let reason = format!("its status is {}; only running node groups are imported", or_none(&nodegroup.status));
            self.leave(resource, true, &reason);
            let reason = format!("the node group {}/{} that uses it is not running", cluster.name, nodegroup.name);
            self.blocked.insert(&nodegroup.arn, (true, reason));
            return;
        }
        let scaling = nodegroup.scaling.clone().unwrap_or_default();
        let template = nodegroup.launch_template.as_ref();
        let misfit = if template.is_some_and(|template| template.id.is_empty() && template.name.is_empty()) {
            Some("it uses a launch template whose id and name could not be read".to_string())
        } else if nodegroup.capacity_type.is_empty() {
            Some("its capacity type could not be read".to_string())
        } else if nodegroup.scaling.is_none() {
            Some("its scaling configuration could not be read".to_string())
        } else if scaling.max < 1 {
            Some(format!("its maximum size is {}; EKSNodeGroup needs at least 1", scaling.max))
        } else if nodegroup.subnet_ids.is_empty() || nodegroup.node_role_arn.is_empty() {
            Some("its subnets or node role could not be read".to_string())
        } else if !plain(&nodegroup.name) {
            Some(format!(
                "its name \"{}\" reads as a number or keyword in YAML, where EKSNodeGroup writes it unquoted (eks-node-group functions/render/300-node-group.yaml.gotmpl:18)",
                nodegroup.name
            ))
        } else {
            None
        };
        let role = self
            .role(&cluster.account, &nodegroup.node_role_arn)
            .filter(|role| !self.accounted.contains(&role.arn));
        // The manifest is named after the node group's Hops tag when it has
        // one, and the NodeGroup resource after the manifest. Taken only by
        // node groups that fit.
        let name = misfit.is_none().then(|| {
            let preferred = hops_name(&nodegroup.tags, "EKSNodeGroup")
                .map(str::to_string)
                .unwrap_or_else(|| format!("{cluster_label}-{}", nodegroup.name));
            self.node_group_xrs.assign(&nodegroup.arn, &preferred, "nodegroup")
        });
        let name = match (misfit, name) {
            (None, Some(name)) if plain(&name) => name,
            (misfit, name) => {
                let reason = misfit.unwrap_or_else(|| {
                    format!(
                        "the manifest name {} reads as a number in YAML, where EKSNodeGroup writes it unquoted",
                        name.unwrap_or_default()
                    )
                });
                if let Some(role) = role {
                    self.declined.entry(role.arn.clone()).or_insert_with(|| {
                        format!("the node group {}/{} that uses it does not fit", cluster.name, nodegroup.name)
                    });
                }
                self.leave(resource, false, &reason);
                return;
            }
        };
        let xr = format!("EKSNodeGroup/{name}");

        // The role is referred to by ARN, which always renders exactly, and
        // `create: false` renders no attachments. The first node group that
        // uses a role nothing else owns also imports it.
        let mut node_role = json!({ "create": false, "arn": nodegroup.node_role_arn });
        if let Some(role) = role {
            // The Role resource is named <manifest>-node
            // (000-state-init.yaml.gotmpl:42).
            let import = if !plain(&role.name) {
                Err("its name reads as a number or keyword in YAML, where EKSNodeGroup writes it unquoted (eks-node-group functions/render/100-node-role.yaml.gotmpl:16)".to_string())
            } else {
                self.claim_role_name(&format!("{name}-node"))
                    .map_err(|reason| format!("EKSNodeGroup would name its Role resource {name}-node, and {reason}"))
                    .and_then(|()| role_import(role))
            };
            match import {
                Ok(import) => {
                    node_role["externalName"] = import["externalName"].clone();
                    node_role["forProvider"] = import["forProvider"].clone();
                    self.accounted.insert(role.arn.clone());
                    self.out.ledger.adopted(role_resource(role), &xr, "spec.nodeRole");
                }
                Err(reason) => {
                    self.declined
                        .entry(role.arn.clone())
                        .or_insert(format!("{reason}; node groups refer to it by ARN instead"));
                }
            }
        }

        let mut group = json!({
            // The managed resource is named after this; the real name is the external name.
            "name": name,
            "externalName": nodegroup.name,
            "scaling": { "minSize": scaling.min, "desiredSize": scaling.desired, "maxSize": scaling.max },
        });
        // Where the template writes a value unquoted or the XRD knows a few
        // values only, what it cannot carry is stated whole instead.
        let mut stated = Map::new();
        stated.insert("tags".to_string(), stated_tags(&nodegroup.tags));
        if CAPACITY_TYPES.contains(&nodegroup.capacity_type.as_str()) {
            group["capacityType"] = json!(nodegroup.capacity_type);
        } else {
            stated.insert("capacityType".to_string(), json!(nodegroup.capacity_type));
        }
        if !nodegroup.instance_types.is_empty() {
            group["instanceTypes"] = json!(nodegroup.instance_types);
        }
        if !nodegroup.labels.is_empty() {
            group["labels"] = json!(nodegroup.labels);
        }
        if !nodegroup.taints.is_empty() {
            let taints: Vec<Value> = nodegroup
                .taints
                .iter()
                .map(|taint| {
                    let mut item = json!({ "key": taint.key, "effect": taint.effect });
                    if let Some(value) = &taint.value {
                        item["value"] = json!(value);
                    }
                    item
                })
                .collect();
            let writable = nodegroup.taints.iter().all(|taint| {
                TAINT_EFFECTS.contains(&taint.effect.as_str())
                    && plain(&taint.key)
                    && taint.value.as_ref().is_none_or(|value| plain(value))
            });
            if writable {
                group["taints"] = Value::Array(taints);
            } else {
                stated.insert("taint".to_string(), Value::Array(taints));
            }
        }
        if let Some(update) = nodegroup.update_config.as_ref().filter(|update| **update != json!({})) {
            // The XRD's nodeGroup.updateConfig has no updateStrategy, and the
            // provider would remove the one the node group has.
            if update.get("updateStrategy").is_some() {
                stated.insert("updateConfig".to_string(), update.clone());
            } else {
                group["updateConfig"] = update.clone();
            }
        }
        if let Some(pool) = &nodegroup.warm_pool_config {
            stated.insert("warmPoolConfig".to_string(), pool.clone());
        }
        for (key, value) in [
            ("amiType", &nodegroup.ami_type),
            ("releaseVersion", &nodegroup.release_version),
        ] {
            if value.is_empty() {
            } else if plain(value) {
                group[key] = json!(value);
            } else {
                stated.insert(key.to_string(), json!(value));
            }
        }
        // 300-node-group.yaml.gotmpl:74 writes nodeGroup.version unquoted, so
        // "1.30" would reach the provider as the number 1.3.
        if !nodegroup.version.is_empty() {
            stated.insert("version".to_string(), json!(nodegroup.version));
        }
        if let Some(size) = nodegroup.disk_size.filter(|size| *size > 0) {
            group["diskSize"] = json!(size);
        }
        if let Some(remote) = &nodegroup.remote_access {
            let mut access = Map::new();
            if let Some(key) = &remote.ec2_ssh_key {
                access.insert("ec2SshKey".to_string(), json!(key));
            }
            if !remote.source_security_groups.is_empty() {
                access.insert("sourceSecurityGroupIds".to_string(), json!(remote.source_security_groups));
            }
            if !access.is_empty() {
                group["remoteAccess"] = Value::Object(access);
            }
        }
        // The node group's own reference to its launch template, as it is.
        // The template is not imported: EKSNodeGroup renders a
        // LaunchTemplate only when spec.launchTemplate.enabled says so
        // (000-state-init.yaml.gotmpl:83), and that stays off.
        if let Some(template) = template {
            let mut reference = Map::new();
            // The provider takes the id or the name, not both.
            if template.id.is_empty() {
                reference.insert("name".to_string(), json!(template.name));
            } else {
                reference.insert("id".to_string(), json!(template.id));
            }
            if !template.version.is_empty() {
                reference.insert("version".to_string(), json!(template.version));
            }
            stated.insert("launchTemplate".to_string(), Value::Object(reference));
        }
        group["forProvider"] = Value::Object(stated);

        let mut spec = Map::new();
        spec.insert("managementPolicies".to_string(), observe_only());
        spec.insert(
            "providerConfigRef".to_string(),
            json!({ "name": provider_config, "kind": "ProviderConfig" }),
        );
        spec.insert("cluster".to_string(), json!({ "name": cluster.name, "type": cluster_type }));
        spec.insert("region".to_string(), json!(cluster.region));
        spec.insert("accountId".to_string(), json!(cluster.account));
        spec.insert("subnetIds".to_string(), json!(nodegroup.subnet_ids));
        spec.insert("nodeRole".to_string(), node_role);
        spec.insert("nodeGroup".to_string(), group);

        self.out.ledger.adopted(resource, &xr, "spec.nodeGroup");
        let path = format!(
            "{}/{}/node-groups/{}.yaml",
            self.directory(cluster),
            segment(&cluster.name),
            segment(&nodegroup.name)
        );
        self.manifest(path, "EKSNodeGroup", &name, spec);
    }

    fn pod_identity(
        &mut self,
        cluster: &Cluster,
        association: &PodIdentityAssociation,
        cluster_label: &str,
        provider_config: &str,
    ) {
        let resource = association_resource(cluster, association);
        if let Some(owner) = &association.owner_arn {
            let reason = format!("it belongs to {owner}, which creates and removes it");
            self.leave(resource, true, &reason);
            return;
        }
        let role = self.role(&cluster.account, &association.role_arn);
        let uses = self.role_uses.get(association.role_arn.as_str()).copied().unwrap_or(0);
        let misfit = match role {
            _ if !safe_name(&cluster.name) => Some(format!(
                "its cluster's name \"{}\" is not a lowercase Kubernetes name, and PodIdentity names the objects it creates after the cluster",
                cluster.name
            )),
            _ if association.namespace.is_empty() || association.service_account.is_empty() => {
                Some("its namespace or service account could not be read".to_string())
            }
            _ if !(plain(&association.namespace) && plain(&association.service_account)) => Some(
                "its namespace or service account reads as a number or keyword in YAML, where PodIdentity writes it unquoted (pod-identity functions/render/200-pod-identity-association.yaml.gotmpl:33 and :39)"
                    .to_string(),
            ),
            None => Some(format!(
                "its role {} could not be read, or belongs to another account",
                or_none(&association.role_arn)
            )),
            Some(role) if uses > 1 => Some(format!(
                "its role {} serves {uses} pod identity associations; PodIdentity renders a Role of its own for each (pod-identity functions/render/100-iam-role.yaml.gotmpl:8), and two manifests would then own one role",
                role.name
            )),
            Some(role) if self.accounted.contains(&role.arn) => Some(format!(
                "its role {} is also used by a cluster or node group, which owns it",
                role.name
            )),
            Some(role) if !plain(&role.name) => Some(format!(
                "the name of its role {} reads as a number or keyword in YAML, where PodIdentity writes it unquoted (pod-identity functions/render/100-iam-role.yaml.gotmpl:14)",
                role.name
            )),
            Some(role) => role_import(role).err(),
        };
        let role = match (misfit, role) {
            (None, Some(role)) => role,
            (misfit, role) => {
                let reason = misfit.unwrap_or_default();
                if let Some(role) = role.filter(|role| !self.accounted.contains(&role.arn)) {
                    let because = format!("the pod identity association that uses it does not fit: {reason}");
                    self.leave(role_resource(role), false, &because);
                }
                self.leave(resource, false, &reason);
                return;
            }
        };

        // The manifest is named after the role's Hops tag when it has one.
        // The Role resource is named <cluster>-<manifest>
        // (000-state-init.yaml.gotmpl: `$roleNameDefault`).
        let preferred = hops_name(&role.tags, "PodIdentity").map(str::to_string).unwrap_or_else(|| {
            format!("{cluster_label}-{}-{}", association.namespace, association.service_account)
        });
        let name = self.pod_identity_xrs.assign(&association.arn, &preferred, "podidentity");
        let role_resource_name = format!("{}-{name}", cluster.name);
        if let Err(reason) = self.claim_role_name(&role_resource_name) {
            let reason = format!("PodIdentity would name its Role resource {role_resource_name}, and {reason}");
            let because = format!("the pod identity association that uses it does not fit: {reason}");
            self.leave(role_resource(role), false, &because);
            self.leave(resource, false, &reason);
            return;
        }
        let xr = format!("PodIdentity/{name}");

        let mut spec = Map::new();
        spec.insert("managementPolicies".to_string(), observe_only());
        spec.insert(
            "providerConfigRef".to_string(),
            json!({ "name": provider_config, "kind": "ProviderConfig" }),
        );
        spec.insert("region".to_string(), json!(cluster.region));
        spec.insert("clusterName".to_string(), json!(cluster.name));
        spec.insert(
            "serviceAccount".to_string(),
            json!({ "name": association.service_account, "namespace": association.namespace }),
        );
        let mut stated = role_stated(role).unwrap_or_default();
        // The template writes none of these on the association.
        let mut own = json!({ "tags": stated_tags(&association.tags) });
        if association.disable_session_tags {
            own["disableSessionTags"] = json!(true);
        }
        if let Some(policy) = &association.policy {
            own["policy"] = json!(policy);
        }
        if let Some(target) = &association.target_role_arn {
            own["targetRoleArn"] = json!(target);
        }
        spec.insert("association".to_string(), json!({ "externalName": association.id, "forProvider": own }));
        // Both lists are exclusive in the composition, so they are written
        // only when the scan read them in full; left out, nothing is managed.
        if let Some(attached) = role.attached_policies.as_ref().filter(|attached| !attached.is_empty()) {
            let mut attached = attached.clone();
            attached.sort();
            spec.insert("managedPolicyArns".to_string(), json!(attached));
        }
        if let Some(policies) = inline_stated(role) {
            // 100-iam-role.yaml.gotmpl:43 writes each name unquoted.
            if role.inline_policies.iter().flatten().all(|policy| plain(&policy.name)) {
                spec.insert("inlinePolicy".to_string(), policies);
            } else {
                stated.insert("inlinePolicy".to_string(), policies);
            }
        }
        spec.insert("role".to_string(), json!({ "externalName": role.name, "forProvider": stated }));

        self.accounted.insert(role.arn.clone());
        self.out.ledger.adopted(resource, &xr, "spec.association");
        self.out.ledger.adopted(role_resource(role), &xr, "spec.role");
        let path = format!(
            "{}/{}/pod-identities/{}.{}.yaml",
            self.directory(cluster),
            segment(&cluster.name),
            segment(&association.namespace),
            segment(&association.service_account)
        );
        self.manifest(path, "PodIdentity", &name, spec);
    }

    /// Accounts for every role, key, launch template and customer managed
    /// policy that is named somewhere and that nothing above owns, read or
    /// not, and for the OIDC providers. `organization` has the ids of the
    /// organization's accounts, or nothing when it could not be read.
    fn leftovers(&mut self, eks: &'a Inventory, organization: &BTreeSet<&str>) {
        let mut references: Vec<(&Cluster, Reference, Option<(bool, String)>)> = Vec::new();
        for cluster in &eks.clusters {
            for reference in cluster.references() {
                let blocked = self.blocked.get(cluster.arn.as_str()).or_else(|| self.blocked.get(reference.of));
                let blocked = blocked.cloned();
                references.push((cluster, reference, blocked));
            }
        }
        // What something that runs uses is in use, whatever else names it.
        references.sort_by_key(|(_, _, blocked)| matches!(blocked, Some((true, _))));
        for (cluster, reference, blocked) in references {
            let role = self.role(&cluster.account, reference.id).map(role_resource);
            let key = self.keys.get(reference.id).map(|key| key_resource(key));
            let read = role.or(key);
            let unread = read.is_none();
            let resource = read.unwrap_or_else(|| unread_resource(cluster, &reference));
            if self.accounted.contains(&resource.id) || eks.gone.contains(reference.id) {
                continue;
            }
            let account = resource.account.as_deref().unwrap_or_default();
            let by = &reference.by;
            let (out_of_scope, reason) = if let Some(why) = aws_made(&resource.id) {
                (true, why.to_string())
            } else if account != cluster.account && !organization.is_empty() && !organization.contains(account) {
                (true, format!("{by} refers to it, but it is in the account {account}, which is not in the organization"))
            } else if let Some(blocked) = blocked {
                blocked
            } else {
                let known = self.declined.remove(&resource.id).or_else(|| self.unowned.remove(&resource.id));
                let why = reference.why.unwrap_or(if unread {
                    "it could not be read, or belongs to another account"
                } else {
                    "what refers to it is not what would import it"
                });
                (false, known.unwrap_or_else(|| format!("{by} refers to it, and no manifest imports it: {why}")))
            };
            self.leave(resource, out_of_scope, &reason);
        }

        // A policy is in use when one of its roles is.
        let mut roles: Vec<&Role> = eks.roles.iter().collect();
        roles.sort_by_key(|role| self.left.get(&role.arn) == Some(&true));
        for role in roles {
            let attached = own_policies(role).into_iter().map(|arn| (arn, "it is attached to the role"));
            let boundary = role.permissions_boundary.as_deref().filter(|arn| own_policy_of(&role.account, arn));
            let boundary = boundary.map(|arn| (arn, "it is the permissions boundary of the role"));
            for (arn, how) in attached.chain(boundary) {
                if self.accounted.contains(arn) {
                    continue;
                }
                let resource = Resource::new("iam:policy", arn).named(short(arn)).in_account(&role.account);
                let why = match self.left.get(&role.arn) {
                    Some(true) => "which is out of scope too",
                    Some(false) => "and no manifest imports either of them",
                    None => "whose manifest does not render it: an IRSA and a cluster render at most one customer managed policy for a role, an EKSNodeGroup and a PodIdentity none",
                };
                let out_of_scope = self.left.get(&role.arn) == Some(&true);
                self.leave(resource, out_of_scope, &format!("{how} {}, {why}", role.name));
            }
        }

        for provider in &eks.oidc_providers {
            if self.accounted.contains(&provider.arn) {
                continue;
            }
            let cluster = eks.clusters.iter().find(|cluster| self.provider(cluster).is_some_and(|its| its.arn == provider.arn));
            let blocked = cluster.and_then(|cluster| self.blocked.get(cluster.arn.as_str())).cloned();
            let (out_of_scope, reason) = blocked
                .or_else(|| Some((false, self.unowned.remove(&provider.arn)?)))
                .unwrap_or_else(|| {
                    let gone = "no scanned cluster has this issuer; its cluster may be gone, or in a region that was not scanned";
                    (true, gone.to_string())
                });
            self.leave(provider_resource(provider), out_of_scope, &reason);
        }
    }
}

pub(crate) fn association_resource(cluster: &Cluster, association: &PodIdentityAssociation) -> Resource {
    let name = format!(
        "{}/{}/{}",
        cluster.name, association.namespace, association.service_account
    );
    child("eks:pod-identity-association", &association.arn, &name, cluster)
}
