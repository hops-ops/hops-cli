//! EKS clusters and what hangs off them: managed node groups, add-ons, access
//! entries, pod identity associations, the IAM roles they use, the cluster's
//! secrets-encryption key and its IAM OIDC provider.
//!
//! What they map onto (packages under `xrs/aws/`):
//! - a cluster running EKS Auto Mode -> `AutoEKSCluster` (`auto-eks-cluster`)
//! - any other cluster -> `EKSCluster` (`eks-cluster`)
//! - a managed node group -> its own `EKSNodeGroup` (`eks-node-group`); neither
//!   cluster package renders node groups
//! - a pod identity association and its role -> `PodIdentity` (`pod-identity`)
//! - the IAM role an add-on's service account assumes through the cluster's
//!   OIDC provider -> `IRSA` (`irsa`), when it has a policy of the account's
//!   own; `EKSCluster` renders the one of the EBS CSI driver itself
//!
//! Both cluster packages render much more than the cluster, and most of it
//! unconditionally. A cluster is adopted when every AWS resource its
//! composition would render already exists; what each is like is stated in
//! the manifest from what the scan read, so nothing depends on Hops having
//! created it. Otherwise the cluster is a misfit and the reason says what an
//! import would create. `map.rs` holds that, template by template.
//!
//! Assumptions:
//! - Only the AWS API is read. What lives inside a cluster (Karpenter
//!   NodePools and NodeClasses, Helm releases, StorageClasses) is invisible,
//!   so every in-cluster part of a composition is switched off in the spec
//!   rather than guessed.
//! - Every role, KMS key and launch template that a cluster or something in
//!   it names ([`Cluster::references`]) ends in the ledger once, also when it
//!   could not be read or nothing can import it. Only what AWS says does not
//!   exist (`Inventory::gone`) is left out.
//! - Not read in this version: Fargate profiles, launch templates, the
//!   Karpenter interruption queue and its IAM role, IRSA roles that no add-on
//!   names. `fargate` and `karpenter` are switched off in an `EKSCluster` so
//!   the composition renders none of them; a node group that uses a launch
//!   template states the reference EKS reports (id and version) and leaves
//!   the template itself alone.
//! - Security groups and log groups are in no count: no Hops package has one.
//! - The compositions hard-code the `aws` partition in the ARNs they write,
//!   so a cluster in another partition is a misfit.
//! - Tags: a manifest states the whole tag map of each resource it imports,
//!   without the keys nobody can state: `aws:` tags, which the provider
//!   neither sends nor reports, and the five `crossplane-*` tags it writes
//!   itself.
//! - A customer managed policy attached to a role the scan reads is read
//!   too: both cluster packages and the IRSA of the EBS CSI driver render
//!   one and attach it. An import takes a policy attached to the role for
//!   it, under its real name and path and with its document stated.
//! - A subnet shared from another account is referred to by id like any other.
//!
//! What would break this: an AWS answer whose shape differs from the AWS CLI
//! documentation. Unknown shapes are noted as unread or turn the resource
//! into a misfit; nothing here indexes or unwraps AWS data in a way that can
//! panic.

mod collect;
// Used by tests, and by `--demo` once `synth::acme()` calls it.
mod demo;
mod map;

#[cfg(test)]
mod tests;

pub use collect::collect;
// Unused until `synth::acme()` calls it.
pub use demo::demo;
#[cfg(test)]
pub(crate) use demo::demo_with_edge_cases;
pub use map::map;
pub(crate) use map::{
    addon_resource, association_resource, cluster_resource, entry_resource, key_resource, nodegroup_resource,
    policy_resource, provider_resource, role_resource,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const SCANNED: bool = true;

pub const OPERATIONS: &[(&str, &str)] = &[
    ("eks", "list-clusters"),
    ("eks", "describe-cluster"),
    ("eks", "list-nodegroups"),
    ("eks", "describe-nodegroup"),
    ("eks", "list-addons"),
    ("eks", "describe-addon"),
    ("eks", "list-access-entries"),
    ("eks", "describe-access-entry"),
    ("eks", "list-associated-access-policies"),
    ("eks", "list-pod-identity-associations"),
    ("eks", "describe-pod-identity-association"),
    ("iam", "get-role"),
    ("iam", "list-attached-role-policies"),
    ("iam", "list-role-policies"),
    ("iam", "get-role-policy"),
    ("iam", "get-policy"),
    ("iam", "get-policy-version"),
    ("iam", "list-open-id-connect-providers"),
    ("iam", "get-open-id-connect-provider"),
    ("kms", "describe-key"),
    ("kms", "get-key-rotation-status"),
    ("kms", "list-aliases"),
    ("kms", "list-resource-tags"),
];

type Tags = BTreeMap<String, String>;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Inventory {
    /// In the order accounts and regions were scanned, then by name.
    pub clusters: Vec<Cluster>,
    /// IAM roles that clusters and what is in them refer to, in their own
    /// account, but for the ones AWS makes ([`aws_made`]).
    pub roles: Vec<Role>,
    /// Customer managed policies attached to those roles.
    pub policies: Vec<Policy>,
    /// IAM OIDC providers whose URL is an EKS cluster issuer.
    pub oidc_providers: Vec<OidcProvider>,
    /// KMS keys that encrypt cluster secrets.
    pub keys: Vec<Key>,
    /// ARNs of roles and keys that something still names and AWS says do not
    /// exist.
    pub gone: BTreeSet<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Cluster {
    pub account: String,
    pub region: String,
    pub name: String,
    pub arn: String,
    pub status: String,
    pub version: String,
    pub role_arn: String,
    /// The API server URL. Not a secret; the compositions wait for it before
    /// they render what needs a running cluster.
    pub endpoint: String,
    pub subnet_ids: Vec<String>,
    /// The security group EKS made for the cluster.
    pub cluster_security_group_id: String,
    /// `None` when the answer did not say; never assumed.
    pub endpoint_public_access: Option<bool>,
    pub endpoint_private_access: Option<bool>,
    pub public_access_cidrs: Vec<String>,
    /// Security groups given to the cluster next to the one EKS made.
    pub security_group_ids: Vec<String>,
    pub ip_family: String,
    /// Control plane log types that are switched on.
    pub enabled_log_types: Vec<String>,
    pub encryption: Vec<Encryption>,
    pub authentication_mode: String,
    pub auto_mode: AutoMode,
    pub upgrade_support_type: String,
    /// `outpostConfig`, `remoteNetworkConfig` and `zonalShiftConfig` as the
    /// provider holds them. `None` when `describe-cluster` answered without
    /// the block; one that is there and off is a block for the provider too.
    pub outpost_config: Option<Value>,
    pub remote_network_config: Option<Value>,
    pub zonal_shift_config: Option<Value>,
    /// With its `https://` prefix, as EKS reports it.
    pub oidc_issuer: String,
    pub tags: Tags,
    pub nodegroups: Vec<NodeGroup>,
    pub addons: Vec<Addon>,
    pub access_entries: Vec<AccessEntry>,
    pub pod_identities: Vec<PodIdentityAssociation>,
    /// Kinds of children a read failed for ("access entries", ...). The lists
    /// above are then incomplete, and mapping must not read them as complete.
    pub unread: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Encryption {
    pub resources: Vec<String>,
    pub key_arn: String,
}

/// The three parts of EKS Auto Mode. `compute` decides which package fits.
/// Each is `None` when `describe-cluster` answered without its block
/// (`computeConfig`, `storageConfig.blockStorage`,
/// `kubernetesNetworkConfig.elasticLoadBalancing`): off, like `false`, but
/// the provider then reports no block either.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoMode {
    pub compute: Option<bool>,
    pub node_pools: Vec<String>,
    pub node_role_arn: String,
    pub block_storage: Option<bool>,
    pub load_balancing: Option<bool>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeGroup {
    pub name: String,
    pub arn: String,
    pub status: String,
    pub capacity_type: String,
    pub node_role_arn: String,
    pub subnet_ids: Vec<String>,
    pub scaling: Option<Scaling>,
    pub instance_types: Vec<String>,
    pub ami_type: String,
    pub release_version: String,
    pub version: String,
    pub disk_size: Option<i64>,
    pub labels: Tags,
    pub taints: Vec<Taint>,
    /// `updateConfig` and `warmPoolConfig` as the provider holds them.
    pub update_config: Option<Value>,
    pub warm_pool_config: Option<Value>,
    pub launch_template: Option<LaunchTemplate>,
    pub remote_access: Option<RemoteAccess>,
    pub tags: Tags,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Scaling {
    pub min: i64,
    pub desired: i64,
    pub max: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Taint {
    pub key: String,
    pub value: Option<String>,
    pub effect: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LaunchTemplate {
    pub id: String,
    pub name: String,
    pub version: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RemoteAccess {
    pub ec2_ssh_key: Option<String>,
    pub source_security_groups: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Addon {
    pub name: String,
    pub arn: String,
    pub status: String,
    pub version: String,
    pub configuration_values: Option<String>,
    pub service_account_role_arn: Option<String>,
    /// ARNs of the pod identity associations the add-on owns. What each is
    /// for is in the cluster's (`Cluster::addon_pod_identities`).
    pub pod_identity_associations: Vec<String>,
    pub tags: Tags,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AccessEntry {
    pub principal_arn: String,
    pub arn: String,
    /// STANDARD, EC2_LINUX, EC2_WINDOWS, FARGATE_LINUX, EC2 (Auto Mode), ...
    pub entry_type: String,
    pub kubernetes_groups: Vec<String>,
    pub username: String,
    pub tags: Tags,
    /// `None` when the associated policies could not be read.
    pub policies: Option<Vec<AccessPolicy>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AccessPolicy {
    pub policy_arn: String,
    /// `cluster` or `namespace`.
    pub scope: String,
    pub namespaces: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PodIdentityAssociation {
    pub id: String,
    pub arn: String,
    pub namespace: String,
    pub service_account: String,
    pub role_arn: String,
    /// Set when another resource (an EKS add-on) created the association.
    pub owner_arn: Option<String>,
    pub disable_session_tags: bool,
    /// The session policy, as the JSON text EKS holds.
    pub policy: Option<String>,
    pub target_role_arn: Option<String>,
    pub tags: Tags,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Role {
    pub account: String,
    pub name: String,
    pub arn: String,
    /// `Path` of `get-role`; what its ARN holds when the answer had none.
    pub path: String,
    /// The trust policy document, as JSON.
    pub trust_policy: Value,
    pub description: Option<String>,
    /// In seconds.
    pub max_session_duration: Option<i64>,
    pub permissions_boundary: Option<String>,
    pub tags: Tags,
    /// ARNs of attached managed policies. `None` when they could not be read.
    pub attached_policies: Option<Vec<String>>,
    /// `None` when they could not be read.
    pub inline_policies: Option<Vec<InlinePolicy>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct InlinePolicy {
    pub name: String,
    pub document: Value,
}

/// A customer managed IAM policy.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    pub account: String,
    pub name: String,
    pub arn: String,
    pub path: String,
    pub description: Option<String>,
    /// The default version's document, as JSON. `None` when it could not be
    /// read.
    pub document: Option<Value>,
    pub tags: Tags,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OidcProvider {
    pub account: String,
    pub arn: String,
    /// Without `https://`, as IAM reports it.
    pub url: String,
    pub client_ids: Vec<String>,
    pub thumbprints: Vec<String>,
    pub tags: Tags,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Key {
    pub account: String,
    pub region: String,
    pub id: String,
    /// The ARN the cluster refers to the key by.
    pub arn: String,
    pub description: String,
    /// `KeySpec`, `KeyUsage` and `Enabled` of `describe-key`.
    pub spec: String,
    pub usage: String,
    pub enabled: Option<bool>,
    /// Whether KMS rotates the key material. `None` when it was not read.
    pub rotation: Option<bool>,
    /// Set for a key that lives in a custom key store.
    pub custom_key_store_id: Option<String>,
    /// Set for a key whose material is in an external key store.
    pub xks_key_id: Option<String>,
    /// Alias names (`alias/...`). `None` when they could not be read.
    pub aliases: Option<Vec<String>>,
    /// `None` when they could not be read.
    pub tags: Option<Tags>,
}

impl Cluster {
    /// The associations `addon` owns, as the provider resolves them: by the
    /// id each ARN ends with (`flattenAddonPodIdentityAssociations`,
    /// `internal/service/eks/addon.go:453` of upbound/terraform-provider-aws
    /// at 582d6d5ef287). `None` when the scan did not read one of them.
    pub(crate) fn addon_pod_identities(&self, addon: &Addon) -> Option<Vec<&PodIdentityAssociation>> {
        addon
            .pod_identity_associations
            .iter()
            .map(|arn| {
                let id = arn.rsplit('/').next()?;
                self.pod_identities.iter().find(|association| association.id == id)
            })
            .collect()
    }

    /// Every role, key and launch template the cluster and what is in it
    /// name, one for each place that does.
    pub(crate) fn references(&self) -> Vec<Reference<'_>> {
        let name = &self.name;
        let cluster = || format!("the cluster {name}");
        let role = |id, by, why| Reference { kind: "iam:role", id, of: &self.arn, by, why };
        let mut found = vec![
            role(self.role_arn.as_str(), cluster(), None),
            role(self.auto_mode.node_role_arn.as_str(), cluster(), None),
        ];
        for nodegroup in &self.nodegroups {
            let by = format!("the node group {name}/{}", nodegroup.name);
            if let Some(template) = &nodegroup.launch_template {
                found.push(Reference {
                    kind: "ec2:launch-template",
                    of: &nodegroup.arn,
                    id: if template.id.is_empty() { &template.name } else { &template.id },
                    by: by.clone(),
                    why: Some("the scan does not read launch templates, and EKSNodeGroup states the one a node group uses by id"),
                });
            }
            found.push(Reference { of: &nodegroup.arn, ..role(&nodegroup.node_role_arn, by, None) });
        }
        for entry in &self.access_entries {
            // Node roles show up as EC2-type access entries even when no
            // managed node group uses them (Karpenter, self-managed nodes).
            let why = match entry.entry_type.as_str() {
                kind if kind.starts_with("EC2") => None,
                "FARGATE_LINUX" => Some("Fargate pods run as it, and the scan does not read Fargate profiles"),
                _ => Some("it only has access to the cluster, and no Hops package renders such a role"),
            };
            found.push(role(&entry.principal_arn, format!("an access entry of the cluster {name}"), why));
        }
        for addon in &self.addons {
            let arn = addon.service_account_role_arn.as_deref().unwrap_or_default();
            found.push(role(arn, format!("the add-on {name}/{}", addon.name), None));
        }
        for association in &self.pod_identities {
            let itself = || format!("the pod identity association {name}/{}/{}", association.namespace, association.service_account);
            found.push(match &association.owner_arn {
                None => role(&association.role_arn, itself(), None),
                Some(owner) => {
                    let addon = owner.split_once(":addon/").and_then(|(_, path)| path.rsplit_once('/'));
                    let by = addon.map_or_else(itself, |(addon, _)| format!("the add-on {addon}"));
                    role(&association.role_arn, by, Some("it has the role through a pod identity association that it creates and removes itself, and PodIdentity imports a role only together with an association (pod-identity functions/render/200-pod-identity-association.yaml.gotmpl:9)"))
                }
            });
            let target = association.target_role_arn.as_deref().unwrap_or_default();
            found.push(role(target, itself(), Some("the association's own role assumes it in turn, and PodIdentity only states its ARN")));
        }
        for encryption in &self.encryption {
            found.push(Reference { kind: "kms:key", ..role(&encryption.key_arn, cluster(), None) });
        }
        // An access entry can also be an IAM user's.
        found.retain(|one| !one.id.is_empty() && (one.kind != "iam:role" || one.id.contains(":role/")));
        found
    }
}

/// A role, key or launch template that a cluster or something in it names.
pub(crate) struct Reference<'a> {
    /// Its kind in the ledger.
    pub kind: &'static str,
    /// Its ARN; the id of a launch template, or its name without one.
    pub id: &'a str,
    /// ARN of the cluster or node group it is in use by, while that runs.
    pub of: &'a str,
    /// What names it.
    pub by: String,
    /// Why no manifest imports it when nothing else names it. `None` when
    /// the manifest of what names it would.
    pub why: Option<&'static str>,
}

/// Why the role at `arn` is AWS's own to manage, if it is.
fn aws_made(arn: &str) -> Option<&'static str> {
    if arn.contains(":role/aws-reserved/sso.amazonaws.com/") {
        Some("IAM Identity Center makes it from a permission set, and changes it with the permission set")
    } else if arn.contains(":role/aws-service-role/") {
        Some("it is a service-linked role, which AWS makes and manages")
    } else {
        None
    }
}

/// Name of the IAM role `arn` names, when it is a role of `account`.
fn role_name<'a>(arn: &'a str, account: &str) -> Option<&'a str> {
    let (head, path) = arn.split_once(":role/")?;
    let name = path.rsplit('/').next().filter(|name| !name.is_empty())?;
    (head.starts_with("arn:") && head.ends_with(&format!(":iam::{account}"))).then_some(name)
}

/// The path of the IAM role `arn` names: `/` unless it has one, else the
/// text between `role` and the name, with both slashes.
fn role_path(arn: &str) -> &str {
    let resource = arn.split_once(":role").map_or("", |(_, resource)| resource);
    match resource.rfind('/') {
        Some(last) if resource.starts_with('/') => &resource[..=last],
        _ => "/",
    }
}
