//! Maps the EKS inventory onto `AutoEKSCluster`, `EKSCluster`, `EKSNodeGroup`
//! and `PodIdentity` manifests.
//!
//! A cluster XR renders these AWS resources whatever the spec says, so each
//! must already exist exactly as rendered, or the cluster is a misfit:
//!
//! | rendered                               | imported through                    |
//! |----------------------------------------|-------------------------------------|
//! | `Cluster`                              | `spec.externalName`                 |
//! | cluster `Role`, node `Role`            | `spec.iam.*.externalName`           |
//! | `RolePolicyAttachment`s on both        | no field; the policies must already |
//! |                                        | be attached to the imported roles   |
//! | KMS `Key` and `Alias <name>-secrets`   | `spec.kms.externalName`; the alias  |
//! |                                        | by its fixed name                   |
//! | node `AccessEntry` (+ Auto policy)     | no field; found by cluster and role |
//! | Auto only: `Policy <name>-resource-    | no field; found by its fixed name,  |
//! | tagging` and its attachment            | must be attached to the cluster role|
//!
//! and these only when the spec asks: the IAM OIDC provider
//! (`spec.oidc.externalName`), further access entries (`spec.accessEntries`),
//! and for `EKSCluster` its five add-ons (`spec.addons`) and the EBS CSI IRSA
//! role (fixed name `<name>-ebs-csi`). One of those that does not match is a
//! misfit on its own and is switched off in the spec; the cluster still fits.
//!
//! Fixed values the compositions write that a spec cannot change, each a
//! reason a cluster does not fit: authentication mode `API`, and for Auto
//! Mode the node pool list `[general-purpose]`, the node role ARN
//! `<name>-node`, private endpoint access and secrets encryption on
//! (`| default true` in the template turns `false` back on).
//!
//! Both compositions also write `bootstrapClusterCreatorAdminPermissions:
//! true`. EKS takes that at creation and never reports it, so no cluster is
//! turned away for it: what a cluster was created with cannot be read, and
//! the provider keeps the spec's value without planning a change (see
//! `verify/live/eks.rs`).
//!
//! Tags: every composition writes `Name` (the managed resource's name),
//! `hops.ops.com.ai/managed: "true"` and `hops.ops.com.ai/<kind>: <XR name>`
//! on each taggable resource it renders, next to `spec.tags`, and no spec can
//! leave them out. So a resource is imported only when its live tags are
//! exactly those (`Tagging`), which is why an XR is named after the kind tag
//! of the resource it imports. What Hops did not create does not carry them
//! and is a misfit that says which tags an import would add.
//!
//! Node groups and pod identity associations are separate XRs that name their
//! cluster, so they are mapped whether or not the cluster itself fits. An
//! `EKSNodeGroup` always refers to its role by ARN and imports the role as
//! well only when its own XR made it; a `PodIdentity` always imports its role.

use super::collect::key_arn_parts;
use super::{
    role_name, AccessEntry, Addon, Cluster, Inventory, Key, NodeGroup, OidcProvider, PodIdentityAssociation, Policy,
    Role, Tags,
};
use crate::commands::scan::core::{dns_label, observe_only, Manifest, MapCtx, Names, Resource};
use crate::commands::scan::domains;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

const API_VERSION: &str = "aws.hops.ops.com.ai/v1alpha1";
const OIDC_CLIENT: &str = "sts.amazonaws.com";
const OIDC_THUMBPRINT: &str = "9e99a48a9960b14926bb7f3b02e22da2b0ab7280";
/// Add-ons `EKSCluster` models: (spec key, EKS add-on name, the name the
/// package gives the managed resource, after the cluster's).
const ADDONS: [(&str, &str, &str); 5] = [
    ("vpcCni", "vpc-cni", "vpc-cni"),
    ("coredns", "coredns", "coredns"),
    ("kubeProxy", "kube-proxy", "kube-proxy"),
    ("podIdentityAgent", "eks-pod-identity-agent", "pod-identity-agent"),
    ("ebsCsi", "aws-ebs-csi-driver", "ebs-csi"),
];
const TAINT_EFFECTS: [&str; 3] = ["NO_SCHEDULE", "NO_EXECUTE", "PREFER_NO_SCHEDULE"];

pub fn map(inventory: &domains::Inventory, out: &mut MapCtx) {
    let eks = &inventory.eks;
    let mut mapper = Mapper::new(eks, out);
    for cluster in &eks.clusters {
        mapper.cluster(cluster);
    }
    mapper.leftovers(eks);
}

/// A policy document in a form where two documents IAM treats alike compare
/// equal: a one-element list is its element, and list order does not count.
pub(super) fn canonical(value: &Value) -> Value {
    match value {
        Value::Array(items) => {
            let mut items: Vec<Value> = items.iter().map(canonical).collect();
            items.sort_by_key(Value::to_string);
            items.dedup();
            if items.len() == 1 {
                items.remove(0)
            } else {
                Value::Array(items)
            }
        }
        Value::Object(map) => Value::Object(map.iter().map(|(key, value)| (key.clone(), canonical(value))).collect()),
        other => other.clone(),
    }
}

/// The trust policy every composition writes for a role one AWS service assumes.
fn service_trust(service: &str, actions: &[&str]) -> Value {
    json!({
        "Version": "2012-10-17",
        "Statement": [{ "Effect": "Allow", "Principal": { "Service": service }, "Action": actions }],
    })
}

fn node_trust() -> Value {
    service_trust("ec2.amazonaws.com", &["sts:AssumeRole"])
}

/// From `pod-identity/functions/render/100-iam-role.yaml.gotmpl`.
fn pod_identity_trust() -> Value {
    json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "AllowEksAuthToAssumeRoleForPodIdentity",
            "Effect": "Allow",
            "Principal": { "Service": "pods.eks.amazonaws.com" },
            "Action": ["sts:AssumeRole", "sts:TagSession"],
        }],
    })
}

/// A lowercase RFC 1123 label.
fn k8s_name(name: &str) -> bool {
    dns_label(name).as_deref() == Some(name)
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

const MANAGED_TAG: &str = "hops.ops.com.ai/managed";

fn kind_tag(kind: &str) -> String {
    format!("hops.ops.com.ai/{}", kind.to_lowercase())
}

/// Tags the provider and AWS add on their own; no composition writes them.
fn foreign_tag(key: &str) -> bool {
    key.starts_with("aws:") || key.starts_with("crossplane-")
}

/// The tags an XR writes on everything it manages: `Name`, its Hops tags and
/// `spec.tags`. A spec cannot leave the first two out or change them, so a
/// resource is imported unchanged only when it already carries exactly these.
struct Tagging {
    /// (tag key, XR name): the XR's own, and its parent's for a nested XR.
    owners: Vec<(String, String)>,
    /// What goes into `spec.tags`.
    custom: Tags,
}

impl Tagging {
    /// For an XR of `kind` named `xr` whose own resource is tagged `live`:
    /// what is not the package's or the provider's becomes `spec.tags`.
    fn new(kind: &str, xr: &str, live: &Tags) -> Self {
        let owner = kind_tag(kind);
        let custom = live
            .iter()
            .filter(|(key, _)| !foreign_tag(key) && *key != "Name" && *key != MANAGED_TAG && **key != owner)
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        Self {
            owners: vec![(owner, xr.to_string())],
            custom,
        }
    }

    /// The tags of the IRSA named `name` that this XR renders, which adds
    /// its own Hops tag to the ones it is handed.
    fn irsa(&self, name: &str) -> Self {
        let mut owners = self.owners.clone();
        owners.push((kind_tag("IRSA"), name.to_string()));
        Self {
            owners,
            custom: self.custom.clone(),
        }
    }

    /// What the XR writes on a resource whose `Name` tag is `name`.
    fn expected(&self, name: &str) -> Tags {
        let mut tags = self.custom.clone();
        tags.insert("Name".to_string(), name.to_string());
        tags.insert(MANAGED_TAG.to_string(), "true".to_string());
        tags.extend(self.owners.iter().cloned());
        tags
    }

    /// What importing a resource tagged `live` would do to its tags, in
    /// words, or `None` when it would do nothing.
    fn changes(&self, name: &str, live: &Tags) -> Option<String> {
        let expected = self.expected(name);
        let keys = |tags: &Tags, keep: &dyn Fn(&String, &String) -> bool| -> Vec<String> {
            tags.iter()
                .filter(|(key, value)| !foreign_tag(key) && keep(key, value))
                .map(|(key, _)| key.clone())
                .collect()
        };
        let parts = [
            ("add", keys(&expected, &|key, _| !live.contains_key(key))),
            ("change", keys(&expected, &|key, value| live.get(key).is_some_and(|live| live != value))),
            ("remove", keys(live, &|key, _| !expected.contains_key(key))),
        ]
        .into_iter()
        .filter(|(_, keys)| !keys.is_empty())
        .map(|(verb, keys)| format!("{verb} the tags {}", keys.join(", ")))
        .collect::<Vec<_>>();
        (!parts.is_empty()).then(|| parts.join(", "))
    }

    fn spec(&self) -> Option<Value> {
        (!self.custom.is_empty()).then(|| json!(self.custom))
    }
}

/// Why a resource whose tags an import would change is left out.
fn untagged(subject: &str, package: &str, changes: &str) -> String {
    format!("{subject} does not carry exactly the tags {package} writes on what it manages; importing it would {changes}")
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

/// What adopting one cluster writes and accounts for.
struct Plan {
    spec: Map<String, Value>,
    /// (resource, where in the spec its import lives)
    adopted: Vec<(Resource, String)>,
    /// (resource, why it is left out of an otherwise fitting cluster)
    rejected: Vec<(Resource, String)>,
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
    /// Role ARN -> why the manifest that uses it did not import it.
    declined: BTreeMap<String, String>,
    cluster_xrs: Names,
    node_group_xrs: Names,
    /// Names of the `NodeGroup` managed resources, which share one namespace.
    node_group_names: BTreeSet<String>,
    pod_identity_xrs: Names,
}

impl<'a, 'o> Mapper<'a, 'o> {
    fn new(eks: &'a Inventory, out: &'o mut MapCtx) -> Self {
        let mut role_uses: BTreeMap<&str, usize> = BTreeMap::new();
        for association in eks.clusters.iter().flat_map(|cluster| &cluster.pod_identities) {
            *role_uses.entry(association.role_arn.as_str()).or_default() += 1;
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
            cluster_xrs: Names::default(),
            node_group_xrs: Names::default(),
            node_group_names: BTreeSet::new(),
            pod_identity_xrs: Names::default(),
        }
    }

    /// Whether a `Role` managed resource can be given this name. The role's
    /// `Name` tag is written from it.
    fn claim_role_name(&mut self, name: &str) -> bool {
        k8s_name(name) && self.role_names.insert(name.to_string())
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
        let kind = if cluster.auto_mode.compute { "AutoEKSCluster" } else { "EKSCluster" };
        // The XR is named after the Hops tag the cluster carries, because the
        // package writes that tag from the XR's name.
        let label = hops_name(&cluster.tags, kind).unwrap_or(&cluster.name).to_string();
        let resource = cluster_resource(cluster);

        let Some(provider_config) = self.out.provider_config_for(&cluster.account) else {
            let reason = "its AWS account is not one of the Foundation's accounts, so no generated manifest can reach it";
            self.out.ledger.misfit(resource, reason);
            self.leave_parts(cluster, false, reason);
            self.leave_separate(cluster, false, reason);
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
            return;
        }

        let fit = self.fit(cluster, kind, &label, &provider_config).and_then(|plan| {
            // Taken only by clusters that fit, so that one that does not
            // cannot push a fitting one off its name.
            let assigned = self.cluster_xrs.assign(&cluster.arn, &label, "cluster");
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
                let path = format!("{}/{}.yaml", self.directory(cluster), segment(&cluster.name));
                self.manifest(path, kind, &label, plan.spec);
                self.cluster_names.insert(&cluster.name);
                if kind == "AutoEKSCluster" {
                    "autoEksCluster"
                } else {
                    "eksCluster"
                }
            }
            Err(reasons) => {
                self.out.ledger.misfit(resource, reasons.join("; "));
                self.leave_parts(cluster, false, &format!("its cluster {} does not fit {kind}", cluster.name));
                "external"
            }
        };

        for nodegroup in &cluster.nodegroups {
            self.node_group(cluster, nodegroup, &label, cluster_type, &provider_config);
        }
        for association in &cluster.pod_identities {
            self.pod_identity(cluster, association, &label, &provider_config);
        }
    }

    /// Leaves out everything that only a cluster XR could have imported.
    fn leave_parts(&mut self, cluster: &'a Cluster, out_of_scope: bool, reason: &str) {
        for addon in &cluster.addons {
            self.leave(addon_resource(cluster, addon), out_of_scope, reason);
        }
        for entry in &cluster.access_entries {
            self.leave(entry_resource(cluster, entry), out_of_scope, reason);
        }
        // Roles only the cluster XR could have imported. One that a node
        // group or pod identity association of the cluster uses is theirs.
        let elsewhere: BTreeSet<&str> = cluster
            .nodegroups
            .iter()
            .map(|nodegroup| nodegroup.node_role_arn.as_str())
            .chain(cluster.pod_identities.iter().map(|association| association.role_arn.as_str()))
            .collect();
        let node_entries = cluster
            .access_entries
            .iter()
            .filter(|entry| entry.entry_type.starts_with("EC2"))
            .map(|entry| entry.principal_arn.as_str());
        let addon_roles = cluster
            .addons
            .iter()
            .filter(|addon| addon.name == "aws-ebs-csi-driver")
            .filter_map(|addon| addon.service_account_role_arn.as_deref());
        let roles: Vec<Resource> = [cluster.role_arn.as_str(), cluster.auto_mode.node_role_arn.as_str()]
            .into_iter()
            .chain(node_entries)
            .chain(addon_roles)
            .filter(|arn| !elsewhere.contains(arn))
            .filter_map(|arn| self.role(&cluster.account, arn))
            .map(role_resource)
            .collect();
        let keys = cluster
            .encryption
            .iter()
            .filter_map(|encryption| self.keys.get(encryption.key_arn.as_str()))
            .map(|key| key_resource(key));
        let provider = self.provider(cluster).map(provider_resource);
        let shared: Vec<Resource> = roles.into_iter().chain(keys).chain(provider).collect();
        for resource in shared {
            if !self.accounted.contains(&resource.id) {
                self.leave(resource, out_of_scope, reason);
            }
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
        let roles: Vec<Resource> = cluster
            .nodegroups
            .iter()
            .map(|nodegroup| nodegroup.node_role_arn.as_str())
            .chain(cluster.pod_identities.iter().map(|association| association.role_arn.as_str()))
            .filter_map(|arn| self.role(&cluster.account, arn))
            .map(role_resource)
            .collect();
        for resource in roles {
            if !self.accounted.contains(&resource.id) {
                self.leave(resource, out_of_scope, reason);
            }
        }
    }

    /// The spec that renders to exactly this cluster, or every reason there
    /// is none.
    fn fit(&self, cluster: &'a Cluster, kind: &str, xr: &str, provider_config: &str) -> Result<Plan, Vec<String>> {
        let auto = kind == "AutoEKSCluster";
        let name = cluster.name.as_str();
        let account = cluster.account.as_str();
        let tagging = Tagging::new(kind, xr, &cluster.tags);
        let mut why: Vec<String> = Vec::new();
        let mut spec = Map::new();
        let mut adopted: Vec<(Resource, String)> = Vec::new();
        let mut rejected: Vec<(Resource, String)> = Vec::new();

        if !safe_name(name) {
            why.push(format!(
                "its name \"{name}\" is not a lowercase Kubernetes name (letters, digits and hyphens, 63 at most, not a number or a YAML keyword), and {kind} names the objects it creates after the cluster"
            ));
        } else if self.cluster_names.contains(name) {
            why.push(format!(
                "another imported cluster is also named {name}; the packages name the objects they create after the cluster, so two clusters with one name cannot share a namespace"
            ));
        }
        if let Some(changes) = tagging.changes(name, &cluster.tags) {
            why.push(untagged("it", kind, &changes));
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
        if cluster.authentication_mode != "API" {
            why.push(format!(
                "its authentication mode is {}; {kind} always writes API",
                or_none(&cluster.authentication_mode)
            ));
        }
        match (cluster.endpoint_private_access, cluster.endpoint_public_access) {
            (Some(private), Some(public)) => {
                if auto && !private {
                    why.push("its private API endpoint is off, which AutoEKSCluster cannot express".to_string());
                }
                spec.insert("privateAccess".to_string(), json!(private));
                spec.insert("publicAccess".to_string(), json!(public));
            }
            _ => why.push("its API endpoint access could not be read".to_string()),
        }

        let mut ipv6 = false;
        if auto {
            let mode = &cluster.auto_mode;
            if mode.node_pools != ["general-purpose"] {
                why.push(format!(
                    "its built-in Auto Mode node pools are [{}]; AutoEKSCluster always sets [general-purpose]",
                    mode.node_pools.join(", ")
                ));
            }
            if !(mode.block_storage && mode.load_balancing) {
                why.push(
                    "Auto Mode block storage or load balancing is off; AutoEKSCluster switches all of Auto Mode on"
                        .to_string(),
                );
            }
            if mode.node_role_arn != format!("arn:aws:iam::{account}:role/{name}-node") {
                why.push(format!(
                    "its Auto Mode node role is {}; AutoEKSCluster always uses a role named {name}-node",
                    or_none(&mode.node_role_arn)
                ));
            }
        } else {
            match cluster.ip_family.as_str() {
                "" | "ipv4" => {}
                "ipv6" => ipv6 = true,
                other => why.push(format!("its IP family is {other}; EKSCluster knows ipv4 and ipv6")),
            }
            // Required by the XRD whenever externalName is set.
            spec.insert("ipFamily".to_string(), json!(if ipv6 { "ipv6" } else { "ipv4" }));
        }

        // Secrets encryption: the KMS key and its alias.
        match cluster.encryption.as_slice() {
            [] if auto => why.push(
                "its secrets are not encrypted with a KMS key; AutoEKSCluster cannot leave that off and would create a key"
                    .to_string(),
            ),
            [] => {}
            [one] if one.resources == ["secrets"] && !one.key_arn.is_empty() => {
                match self.key_fit(cluster, &one.key_arn, &tagging) {
                    Ok(key) => {
                        spec.insert("kms".to_string(), json!({ "externalName": key.id }));
                        adopted.push((key_resource(key), "spec.kms".to_string()));
                    }
                    Err(reasons) => why.extend(reasons),
                }
            }
            _ => why.push(format!(
                "its encryption configuration is not the single secrets entry {kind} writes"
            )),
        }
        spec.insert("encryptionEnabled".to_string(), json!(!cluster.encryption.is_empty()));

        // IAM roles and what the composition attaches to them.
        let managed = |policy: &str| format!("arn:aws:iam::aws:policy/{policy}");
        let own = |policy: String| format!("arn:aws:iam::{account}:policy/{policy}");
        let (cluster_policies, node_policies) = if auto {
            (
                vec![
                    managed("AmazonEKSBlockStoragePolicy"),
                    managed("AmazonEKSClusterPolicy"),
                    managed("AmazonEKSComputePolicy"),
                    managed("AmazonEKSLoadBalancingPolicy"),
                    managed("AmazonEKSNetworkingPolicy"),
                    // Rendered whenever tags reach the NodeClass, and the
                    // default tags always do.
                    own(format!("{name}-resource-tagging")),
                ],
                vec![
                    managed("AmazonEC2ContainerRegistryPullOnly"),
                    managed("AmazonEKSWorkerNodeMinimalPolicy"),
                ],
            )
        } else {
            (
                vec![managed("AmazonEKSClusterPolicy")],
                vec![
                    managed("AmazonEKSWorkerNodePolicy"),
                    managed("AmazonEC2ContainerRegistryPullOnly"),
                    if ipv6 {
                        own(format!("{name}-node-cni-ipv6"))
                    } else {
                        managed("AmazonEKS_CNI_Policy")
                    },
                ],
            )
        };
        let cluster_role = self.role_fit(
            account,
            &cluster.role_arn,
            "cluster",
            &service_trust("eks.amazonaws.com", &["sts:AssumeRole", "sts:TagSession"]),
            &cluster_policies,
            (&tagging, &format!("{name}-controlplane")),
        );
        let node_tags = (&tagging, &format!("{name}-node"));
        let node_role = if auto {
            self.role_fit(account, &cluster.auto_mode.node_role_arn, "node", &node_trust(), &node_policies, node_tags)
        } else {
            // EKSCluster always renders a node role and an EC2_LINUX access
            // entry for it, so the role to import is one that has such an
            // entry: the one Hops would have named, else the first that fits.
            let hops_role = format!("arn:aws:iam::{account}:role/{name}-node");
            let mut candidates: Vec<&str> = cluster
                .access_entries
                .iter()
                .filter(|entry| entry.entry_type == "EC2_LINUX")
                .map(|entry| entry.principal_arn.as_str())
                .collect();
            candidates.sort_by_key(|arn| (*arn != hops_role, *arn));
            let mut fits: Vec<Result<&Role, Vec<String>>> = candidates
                .iter()
                .map(|arn| self.role_fit(account, arn, "node", &node_trust(), &node_policies, node_tags))
                .collect();
            match fits.iter().position(Result::is_ok) {
                Some(index) => fits.swap_remove(index),
                None if fits.is_empty() => Err(vec![format!(
                    "it has no node role to import (no access entry of type EC2_LINUX); EKSCluster always creates a role named {name}-node"
                )]),
                None => fits.swap_remove(0),
            }
        };
        let node_arn: Option<&str> = match (&node_role, auto) {
            (_, true) => Some(&cluster.auto_mode.node_role_arn),
            (Ok(role), false) => Some(&role.arn),
            (Err(_), false) => None,
        };
        let mut boundary: Option<&str> = None;
        match (&cluster_role, &node_role) {
            (Ok(control), Ok(node)) if control.arn == node.arn => {
                why.push(format!("its cluster role and node role are the same role, {}", node.name));
            }
            (Ok(control), Ok(node)) if control.permissions_boundary != node.permissions_boundary => {
                why.push(format!(
                    "its cluster role and node role have different permissions boundaries; {kind} sets one for both"
                ));
            }
            (Ok(control), Ok(_)) => boundary = control.permissions_boundary.as_deref(),
            _ => {}
        }
        if let Some(boundary) = boundary {
            spec.insert("permissionsBoundary".to_string(), json!(boundary));
        }
        let mut iam = Map::new();
        for (key, role) in [("controlPlaneRole", cluster_role), ("nodeRole", node_role)] {
            match role {
                Ok(role) => {
                    iam.insert(key.to_string(), json!({ "externalName": role.name }));
                    adopted.push((role_resource(role), format!("spec.iam.{key}")));
                    // The policy the composition renders for this role and
                    // attaches to it; that it is attached is part of the fit.
                    let rendered = match (key, auto) {
                        ("controlPlaneRole", true) => Some((format!("{name}-resource-tagging"), "tagging policy")),
                        ("nodeRole", false) if ipv6 => Some((format!("{name}-node-cni-ipv6"), "IPv6 CNI policy")),
                        _ => None,
                    };
                    let policy = rendered.and_then(|(policy, what)| Some((self.policies.get(own(policy).as_str())?, what)));
                    if let Some((policy, what)) = policy {
                        adopted.push((policy_resource(policy), format!("spec.iam.{key} (its {what})")));
                    }
                }
                Err(reasons) => why.extend(reasons),
            }
        }
        spec.insert("iam".to_string(), Value::Object(iam));

        // Access entries: the node role's is rendered by the composition
        // itself, every other one goes into spec.accessEntries.
        let node_type = if auto { "EC2" } else { "EC2_LINUX" };
        let entry_types: &[&str] = if auto {
            &["STANDARD", "EC2"]
        } else {
            &["STANDARD", "EC2_LINUX", "EC2_WINDOWS", "FARGATE_LINUX"]
        };
        let mut node_entry = false;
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
                node_entry = true;
                if entry.entry_type != node_type {
                    why.push(format!(
                        "the access entry of its node role has type {}; {kind} writes {node_type}",
                        or_none(&entry.entry_type)
                    ));
                }
                let auto_node_policy = policies.iter().any(|policy| {
                    policy.policy_arn == "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAutoNodePolicy"
                        && policy.scope == "cluster"
                });
                if auto && !auto_node_policy {
                    why.push(
                        "the access entry of its node role lacks AmazonEKSAutoNodePolicy for the whole cluster; AutoEKSCluster would associate it"
                            .to_string(),
                    );
                }
                adopted.push((resource, "spec.iam.nodeRole (its access entry)".to_string()));
                continue;
            }
            if !entry_types.contains(&entry.entry_type.as_str()) {
                rejected.push((
                    resource,
                    format!(
                        "its type {} is not one {kind} accepts ({})",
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
            let mut item = json!({ "principalArn": entry.principal_arn, "type": entry.entry_type });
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
        if let (Some(arn), false) = (node_arn, node_entry) {
            why.push(format!(
                "it has no access entry for its node role {}; {kind} would create one",
                or_none(arn)
            ));
        }
        if !entries.is_empty() {
            spec.insert("accessEntries".to_string(), Value::Array(entries));
        }

        // The IAM OIDC provider is optional in both packages.
        let provider = self.provider(cluster);
        let provider_misfit = provider.and_then(|provider| {
            let as_written = provider.client_ids == [OIDC_CLIENT]
                && matches!(provider.thumbprints.as_slice(), [one] if one.eq_ignore_ascii_case(OIDC_THUMBPRINT));
            if as_written {
                tagging.changes(name, &provider.tags).map(|changes| untagged("it", kind, &changes))
            } else {
                Some(format!(
                    "its client IDs or thumbprints are not the ones {kind} writes ({OIDC_CLIENT} and {OIDC_THUMBPRINT})"
                ))
            }
        });
        let oidc = provider.is_some() && provider_misfit.is_none();
        match (provider, provider_misfit) {
            (Some(provider), None) => {
                spec.insert(
                    "oidc".to_string(),
                    json!({ "enabled": true, "externalName": provider.arn }),
                );
                adopted.push((provider_resource(provider), "spec.oidc".to_string()));
            }
            (provider, misfit) => {
                if let (Some(provider), Some(reason)) = (provider, misfit) {
                    rejected.push((provider_resource(provider), reason));
                }
                // EKSCluster creates a provider unless told not to.
                if !auto {
                    spec.insert("oidc".to_string(), json!({ "enabled": false }));
                }
            }
        }

        if auto {
            for addon in &cluster.addons {
                rejected.push((
                    addon_resource(cluster, addon),
                    "AutoEKSCluster has no place for EKS add-ons".to_string(),
                ));
            }
        } else {
            let mut addons = Map::new();
            for (key, addon_name, resource) in ADDONS {
                let setting = match cluster.addons.iter().find(|addon| addon.name == addon_name) {
                    None => json!({ "enabled": false }),
                    Some(addon) => match self.addon_fit(cluster, (key, resource), addon, oidc, boundary, &tagging) {
                        Ok((setting, role)) => {
                            adopted.push((addon_resource(cluster, addon), format!("spec.addons.{key}")));
                            adopted.extend(
                                role.map(|role| (role_resource(role), "spec.addons.ebsCsi (its IAM role)".to_string())),
                            );
                            // The policy the nested IRSA renders next to the role.
                            let policy = role.and_then(|_| self.policies.get(own(format!("{name}-ebs-csi")).as_str()));
                            adopted.extend(policy.map(|policy| {
                                (policy_resource(policy), "spec.addons.ebsCsi (its IAM policy)".to_string())
                            }));
                            setting
                        }
                        Err(reason) => {
                            rejected.push((addon_resource(cluster, addon), reason));
                            json!({ "enabled": false })
                        }
                    },
                };
                addons.insert(key.to_string(), setting);
            }
            for addon in &cluster.addons {
                if !ADDONS.iter().any(|(_, known, _)| *known == addon.name) {
                    rejected.push((
                        addon_resource(cluster, addon),
                        format!(
                            "EKSCluster only models the add-ons {}",
                            ADDONS.map(|(_, known, _)| known).join(", ")
                        ),
                    ));
                }
            }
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
        if let Some(tags) = tagging.spec() {
            spec.insert("tags".to_string(), tags);
        }
        // What lives inside the cluster cannot be seen from the AWS API, so
        // none of it is asked for.
        let off = json!({ "enabled": false });
        spec.insert("storage".to_string(), json!({ "defaultClass": off }));
        if auto {
            // Package gap: 000-state-init.yaml.gotmpl reads this through
            // `| default true`, which turns `false` back on, so today the
            // NodeClass and NodePool objects are rendered all the same. They
            // are Kubernetes objects, observe-only like the rest, and no AWS
            // resource; this says what is meant for when the package has
            // `hasKey` there.
            spec.insert("nodeConfig".to_string(), off);
        } else {
            // Fargate profiles and Karpenter's AWS side are not read either.
            spec.insert("fargate".to_string(), off.clone());
            spec.insert("karpenter".to_string(), off);
        }
        Ok(Plan { spec, adopted, rejected })
    }

    /// The role at `arn`, when importing it as a role with this trust policy
    /// and these attached policies would change nothing.
    fn role_fit(
        &self,
        account: &str,
        arn: &str,
        what: &str,
        trust: &Value,
        policies: &[String],
        (tagging, name_tag): (&Tagging, &String),
    ) -> Result<&'a Role, Vec<String>> {
        let Some(role) = self.role(account, arn) else {
            return Err(vec![format!("its {what} role {} could not be read", or_none(arn))]);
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
                "its {what} role {} is also used by another cluster or manifest; the package gives each cluster its own roles",
                role.name
            ));
        }
        if canonical(&role.trust_policy) != canonical(trust) {
            why.push(format!(
                "the trust policy of its {what} role {} is not the one the package writes",
                role.name
            ));
        }
        if let Some(changes) = tagging.changes(name_tag, &role.tags) {
            why.push(untagged(&format!("its {what} role {}", role.name), "the package", &changes));
        }
        match &role.attached_policies {
            None => why.push(format!(
                "the policies attached to its {what} role {} could not be read",
                role.name
            )),
            Some(attached) => {
                for policy in policies.iter().filter(|policy| !attached.contains(policy)) {
                    why.push(format!(
                        "its {what} role {} does not have the policy {} attached; the package would attach it",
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

    /// The key at `arn`, when importing it with the alias the composition
    /// renders would change nothing.
    fn key_fit(&self, cluster: &Cluster, arn: &str, tagging: &Tagging) -> Result<&'a Key, Vec<String>> {
        let Some(key) = self.keys.get(arn).copied() else {
            let elsewhere = key_arn_parts(arn)
                .is_some_and(|(region, account, _)| region != cluster.region || account != cluster.account);
            return Err(vec![if elsewhere {
                format!("its secrets are encrypted with a key of another account or region ({arn}), which the package cannot import")
            } else {
                format!("its secrets encryption key {arn} could not be read")
            }]);
        };
        let mut why = Vec::new();
        if self.accounted.contains(&key.arn) {
            why.push(format!(
                "its KMS key {} also encrypts another cluster; the package gives each cluster its own key",
                key.id
            ));
        }
        let description = format!("Encryption key for EKS secrets in cluster {}", cluster.name);
        if key.description != description {
            why.push(format!(
                "the description of its KMS key {} is not \"{description}\", which the package writes",
                key.id
            ));
        }
        match &key.tags {
            None => why.push(format!("the tags of its KMS key {} could not be read", key.id)),
            Some(tags) => {
                if let Some(changes) = tagging.changes(&format!("{}-secrets", cluster.name), tags) {
                    why.push(untagged(&format!("its KMS key {}", key.id), "the package", &changes));
                }
            }
        }
        let alias = format!("alias/{}-secrets", cluster.name);
        match &key.aliases {
            None => why.push(format!("the aliases of its KMS key {} could not be read", key.id)),
            Some(aliases) if !aliases.contains(&alias) => why.push(format!(
                "its KMS key {} has no alias {alias}; the package would create it",
                key.id
            )),
            Some(_) => {}
        }
        if why.is_empty() {
            Ok(key)
        } else {
            Err(why)
        }
    }

    /// `spec.addons.<key>` for a live add-on, and for the EBS CSI driver the
    /// IRSA role the composition renders next to it.
    fn addon_fit(
        &self,
        cluster: &Cluster,
        (key, resource): (&str, &str),
        addon: &Addon,
        oidc: bool,
        boundary: Option<&str>,
        tagging: &Tagging,
    ) -> Result<(Value, Option<&'a Role>), String> {
        if addon.version.is_empty() {
            return Err("its version could not be read".to_string());
        }
        if let Some(changes) = tagging.changes(&format!("{}-{resource}", cluster.name), &addon.tags) {
            return Err(untagged("it", "EKSCluster", &changes));
        }
        let mut setting = json!({ "enabled": true, "version": addon.version });
        match &addon.configuration_values {
            Some(values) => setting["configurationValues"] = json!(values),
            None if key == "coredns" => {
                return Err(
                    "it has no configuration values; EKSCluster gives CoreDNS {\"computeType\":\"Fargate\"} unless other values are set"
                        .to_string(),
                )
            }
            None => {}
        }
        if key != "ebsCsi" {
            return Ok((setting, None));
        }

        // 70-oidc-irsa renders an IRSA named <cluster>-ebs-csi and 85-addons
        // hands its role to the add-on; nothing else can be expressed.
        let name = &cluster.name;
        let account = &cluster.account;
        if !oidc {
            return Err(
                "EKSCluster gives the EBS CSI driver an IAM role through the cluster's IAM OIDC provider, which was not imported"
                    .to_string(),
            );
        }
        let expected = format!("arn:aws:iam::{account}:role/{name}-ebs-csi");
        let live = addon.service_account_role_arn.as_deref().unwrap_or_default();
        if live != expected {
            return Err(format!(
                "its IAM role is {}; EKSCluster always gives it a role named {name}-ebs-csi",
                or_none(live)
            ));
        }
        let Some(role) = self.role(account, live) else {
            return Err(format!("its IAM role {name}-ebs-csi could not be read"));
        };
        let issuer = cluster.oidc_issuer.trim_start_matches("https://").trim_end_matches('/');
        let trust = json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": { "Federated": format!("arn:aws:iam::{account}:oidc-provider/{issuer}") },
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": { "StringEquals": {
                    format!("{issuer}:sub"): "system:serviceaccount:kube-system:ebs-csi-controller-sa",
                }},
            }],
        });
        let policy = format!("arn:aws:iam::{account}:policy/{name}-ebs-csi");
        if self.accounted.contains(&role.arn) {
            Err(format!("its IAM role {} is also used by another cluster or manifest", role.name))
        } else if canonical(&role.trust_policy) != canonical(&trust) {
            Err(format!(
                "the trust policy of its IAM role {} is not the one EKSCluster writes",
                role.name
            ))
        } else if !role.attached_policies.as_ref().is_some_and(|attached| attached.contains(&policy)) {
            Err(format!(
                "its IAM role {} does not have the policy {name}-ebs-csi attached; EKSCluster would create and attach it",
                role.name
            ))
        } else if let Some(changes) = tagging
            .irsa(&format!("{name}-ebs-csi"))
            .changes(&format!("{name}-ebs-csi"), &role.tags)
        {
            Err(untagged(&format!("its IAM role {}", role.name), "EKSCluster", &changes))
        } else if role.permissions_boundary.as_deref() != boundary {
            Err(format!(
                "its IAM role {} and the cluster's roles have different permissions boundaries",
                role.name
            ))
        } else {
            Ok((setting, Some(role)))
        }
    }

    fn node_group(
        &mut self,
        cluster: &Cluster,
        nodegroup: &NodeGroup,
        cluster_label: &str,
        cluster_type: &str,
        provider_config: &str,
    ) {
        let resource = nodegroup_resource(cluster, nodegroup);
        if !matches!(nodegroup.status.as_str(), "ACTIVE" | "UPDATING" | "DEGRADED") {
            let reason = format!("its status is {}; only running node groups are imported", or_none(&nodegroup.status));
            self.leave(resource, true, &reason);
            return;
        }
        let scaling = nodegroup.scaling.clone().unwrap_or_default();
        let misfit = if let Some(template) = &nodegroup.launch_template {
            Some(format!(
                "it uses the launch template {}; the scan does not read launch templates yet, so it cannot write an import that matches",
                or_none(if template.id.is_empty() { &template.name } else { &template.id })
            ))
        } else if !matches!(nodegroup.capacity_type.as_str(), "ON_DEMAND" | "SPOT") {
            Some(format!(
                "its capacity type is {}; EKSNodeGroup knows ON_DEMAND and SPOT",
                or_none(&nodegroup.capacity_type)
            ))
        } else if nodegroup.scaling.is_none() {
            Some("its scaling configuration could not be read".to_string())
        } else if scaling.max < 1 {
            Some(format!("its maximum size is {}; EKSNodeGroup needs at least 1", scaling.max))
        } else if nodegroup.subnet_ids.is_empty() || nodegroup.node_role_arn.is_empty() {
            Some("its subnets or node role could not be read".to_string())
        } else if let Some(taint) = nodegroup
            .taints
            .iter()
            .find(|taint| !TAINT_EFFECTS.contains(&taint.effect.as_str()))
        {
            Some(format!(
                "its taint {} has the effect {}, which EKSNodeGroup does not know",
                taint.key,
                or_none(&taint.effect)
            ))
        } else {
            // 300-node-group.yaml.gotmpl writes these unquoted.
            let unquoted = [&nodegroup.name, &nodegroup.ami_type, &nodegroup.release_version]
                .into_iter()
                .chain(nodegroup.taints.iter().flat_map(|taint| [Some(&taint.key), taint.value.as_ref()]).flatten());
            unquoted
                .filter(|text| !text.is_empty())
                .find(|text| !plain(text))
                .map(|text| format!("\"{text}\" reads as a number or keyword in YAML, where EKSNodeGroup writes it unquoted"))
        };
        // The XR is named after the node group's Hops tag and its managed
        // resource after the Name tag, because that is where the package
        // writes those tags from.
        let name = hops_name(&nodegroup.tags, "EKSNodeGroup")
            .map(str::to_string)
            .unwrap_or_else(|| format!("{cluster_label}-{}", nodegroup.name));
        let resource_name = match nodegroup.tags.get("Name") {
            Some(tag) if safe_name(tag) => tag.clone(),
            _ => nodegroup.name.clone(),
        };
        let tagging = Tagging::new("EKSNodeGroup", &name, &nodegroup.tags);
        let misfit = misfit
            .or_else(|| {
                tagging
                    .changes(&resource_name, &nodegroup.tags)
                    .map(|changes| untagged("it", "EKSNodeGroup", &changes))
            })
            .or_else(|| {
                // Both names are fixed by the tags, and taken only by node
                // groups that fit.
                if self.node_group_names.contains(&resource_name) {
                    return Some(format!("another imported node group already has the resource name {resource_name}"));
                }
                if self.node_group_xrs.assign(&nodegroup.arn, &name, "nodegroup") != name {
                    return Some(format!("another imported node group already has the manifest name {name}"));
                }
                self.node_group_names.insert(resource_name.clone());
                None
            });
        let role = self
            .role(&cluster.account, &nodegroup.node_role_arn)
            .filter(|role| !self.accounted.contains(&role.arn));
        if let Some(reason) = misfit {
            if let Some(role) = role {
                self.declined.entry(role.arn.clone()).or_insert_with(|| {
                    format!("the node group {}/{} that uses it does not fit", cluster.name, nodegroup.name)
                });
            }
            self.leave(resource, false, &reason);
            return;
        }
        let xr = format!("EKSNodeGroup/{name}");

        // The role is referred to by ARN, which always renders exactly. The
        // first node group that uses a role nothing else owns also imports
        // it, when the role is what the package would have written.
        let mut node_role = json!({ "create": false, "arn": nodegroup.node_role_arn });
        if let Some(role) = role {
            let name_tag = role.tags.get("Name").map(String::as_str).unwrap_or_default();
            let declined = if canonical(&role.trust_policy) != canonical(&node_trust()) {
                Some("its trust policy is not the one EKSNodeGroup writes for a node role".to_string())
            } else if !plain(&role.name) {
                Some("its name reads as a number or keyword in YAML, where EKSNodeGroup writes it unquoted".to_string())
            } else if let Some(changes) = tagging.changes(name_tag, &role.tags) {
                Some(untagged("it", "EKSNodeGroup", &changes))
            } else if !self.claim_role_name(name_tag) {
                Some(format!("its Name tag \"{name_tag}\" cannot name another object in the namespace"))
            } else {
                None
            };
            match declined {
                None => {
                    node_role["externalName"] = json!(role.name);
                    // The managed resource's name, and so the Name tag.
                    node_role["name"] = json!(name_tag);
                    if let Some(boundary) = &role.permissions_boundary {
                        node_role["permissionsBoundary"] = json!(boundary);
                    }
                    self.accounted.insert(role.arn.clone());
                    self.out.ledger.adopted(role_resource(role), &xr, "spec.nodeRole");
                }
                Some(reason) => {
                    self.declined
                        .entry(role.arn.clone())
                        .or_insert(format!("{reason}; node groups refer to it by ARN instead"));
                }
            }
        }

        let mut group = json!({
            // The managed resource is named after this; the real name is the external name.
            "name": resource_name,
            "externalName": nodegroup.name,
            "capacityType": nodegroup.capacity_type,
            "scaling": { "minSize": scaling.min, "desiredSize": scaling.desired, "maxSize": scaling.max },
        });
        if !nodegroup.instance_types.is_empty() {
            group["instanceTypes"] = json!(nodegroup.instance_types);
        }
        if !nodegroup.labels.is_empty() {
            group["labels"] = json!(nodegroup.labels);
        }
        if !nodegroup.taints.is_empty() {
            group["taints"] = nodegroup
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
        }
        if !nodegroup.update_config.is_empty() {
            group["updateConfig"] = json!(nodegroup.update_config);
        }
        // Not `version`: the template writes it unquoted, so "1.30" would
        // reach the provider as the number 1.3. The release version pins the
        // same thing.
        for (key, value) in [
            ("amiType", &nodegroup.ami_type),
            ("releaseVersion", &nodegroup.release_version),
        ] {
            if !value.is_empty() {
                group[key] = json!(value);
            }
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
        if let Some(tags) = tagging.spec() {
            spec.insert("tags".to_string(), tags);
        }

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
                "its namespace or service account reads as a number or keyword in YAML, where PodIdentity writes it unquoted"
                    .to_string(),
            ),
            None => Some(format!(
                "its role {} could not be read, or belongs to another account",
                or_none(&association.role_arn)
            )),
            Some(role) if uses > 1 => Some(format!(
                "its role {} serves {uses} pod identity associations; PodIdentity makes one role for each",
                role.name
            )),
            Some(role) if self.accounted.contains(&role.arn) => Some(format!(
                "its role {} is also used by a cluster or node group, which owns it",
                role.name
            )),
            Some(role) if canonical(&role.trust_policy) != canonical(&pod_identity_trust()) => Some(format!(
                "the trust policy of its role {} is not the one PodIdentity writes",
                role.name
            )),
            Some(role)
                if !plain(&role.name)
                    || role.inline_policies.iter().flatten().any(|policy| !plain(&policy.name)) =>
            {
                Some(format!(
                    "the name of its role {} or of one of its inline policies reads as a number or keyword in YAML, where PodIdentity writes it unquoted",
                    role.name
                ))
            }
            Some(_) => None,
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

        // The XR is named after the role's Hops tag and the role's managed
        // resource after its Name tag: the package writes both tags from
        // those names.
        let name = hops_name(&role.tags, "PodIdentity").map(str::to_string).unwrap_or_else(|| {
            format!("{cluster_label}-{}-{}", association.namespace, association.service_account)
        });
        let name_tag = role.tags.get("Name").map(String::as_str).unwrap_or_default();
        let tagging = Tagging::new("PodIdentity", &name, &role.tags);
        let misfit = if let Some(changes) = tagging.changes(name_tag, &role.tags) {
            Some(untagged(&format!("its role {}", role.name), "PodIdentity", &changes))
        } else if !self.claim_role_name(name_tag) {
            Some(format!(
                "the Name tag \"{name_tag}\" of its role {} cannot name another object in the namespace",
                role.name
            ))
        } else if self.pod_identity_xrs.assign(&association.arn, &name, "podidentity") != name {
            Some(format!("another imported pod identity already has the manifest name {name}"))
        } else {
            None
        };
        if let Some(reason) = misfit {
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
        spec.insert("role".to_string(), json!({ "externalName": role.name }));
        // The managed resource's name, and so the Name tag.
        spec.insert("roleNameOverride".to_string(), json!(name_tag));
        spec.insert("association".to_string(), json!({ "externalName": association.id }));
        // Both lists are exclusive in the composition, so they are written
        // only when the scan read them in full; left out, nothing is managed.
        if let Some(attached) = role.attached_policies.as_ref().filter(|attached| !attached.is_empty()) {
            let mut attached = attached.clone();
            attached.sort();
            spec.insert("managedPolicyArns".to_string(), json!(attached));
        }
        if let Some(inline) = role.inline_policies.as_ref().filter(|inline| !inline.is_empty()) {
            let policies: Vec<Value> = inline
                .iter()
                .map(|policy| json!({ "name": policy.name, "policy": policy.document.to_string() }))
                .collect();
            spec.insert("inlinePolicy".to_string(), Value::Array(policies));
        }
        if let Some(boundary) = &role.permissions_boundary {
            spec.insert("permissionsBoundaryArn".to_string(), json!(boundary));
        }
        if let Some(tags) = tagging.spec() {
            spec.insert("tags".to_string(), tags);
        }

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

    /// Roles, policies, providers and keys that were read but that nothing above owns.
    fn leftovers(&mut self, eks: &Inventory) {
        for role in &eks.roles {
            if self.accounted.contains(&role.arn) {
                continue;
            }
            match self.declined.remove(&role.arn) {
                Some(reason) => self.leave(role_resource(role), false, &reason),
                None => self.leave(
                    role_resource(role),
                    true,
                    "an access entry, add-on or pod identity association refers to it, but no generated manifest owns it",
                ),
            }
        }
        for policy in &eks.policies {
            if !self.accounted.contains(&policy.arn) {
                self.leave(
                    policy_resource(policy),
                    true,
                    "a customer managed policy attached to a role the scan read; no generated manifest renders it",
                );
            }
        }
        for provider in &eks.oidc_providers {
            if !self.accounted.contains(&provider.arn) {
                self.leave(
                    provider_resource(provider),
                    true,
                    "no scanned cluster has this issuer; its cluster may be gone, or in a region that was not scanned",
                );
            }
        }
        for key in &eks.keys {
            if !self.accounted.contains(&key.arn) {
                self.leave(key_resource(key), true, "no generated manifest owns it");
            }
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
