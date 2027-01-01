//! EKS clusters and what hangs off them: managed node groups, Fargate
//! profiles, add-ons, access entries, pod identity associations, what
//! Karpenter has in AWS, the IAM roles all of these use, the cluster's
//! secrets-encryption key and its IAM OIDC provider.
//!
//! What they map onto (packages under `xrs/aws/`):
//! - a cluster running EKS Auto Mode -> `AutoEKSCluster` (`auto-eks-cluster`)
//! - any other cluster -> `EKSCluster` (`eks-cluster`)
//! - a managed node group -> its own `EKSNodeGroup` (`eks-node-group`); neither
//!   cluster package renders node groups
//! - Fargate profiles, and Karpenter's interruption queue, EventBridge rules
//!   and EC2 Spot service-linked role -> the cluster's `EKSCluster`;
//!   `AutoEKSCluster` renders neither
//! - a role and the pod identity associations of one cluster that have it ->
//!   `PodIdentity` (`pod-identity`)
//! - the IAM role any one service account assumes through the cluster's OIDC
//!   provider, be it an add-on's, Karpenter's or a workload's -> `IRSA`
//!   (`irsa`), with a policy of the account's own that it has; `EKSCluster`
//!   renders the ones of the EBS CSI driver and of Karpenter itself, when they
//!   have such a policy
//!
//! Both cluster packages render much more than the cluster, and most of it
//! unconditionally. A cluster is adopted when every AWS resource its
//! composition would render already exists; what each is like is stated in
//! the manifest from what the scan read, so nothing depends on Hops having
//! created it. Otherwise the cluster is a misfit and the reason says what an
//! import would create. `map.rs` holds that, template by template.
//!
//! # What is Karpenter's
//! Karpenter runs inside a cluster, and nothing in the EKS API names what it
//! has in AWS. The scan does not go by names; it follows what makes Karpenter
//! work, and what `eks-cluster` writes too:
//!
//! 1. The controller's role is one that the service account `karpenter` of
//!    the cluster gets: the trust policy lets it in through the cluster's OIDC
//!    provider, or a pod identity association gives it the role. `karpenter`
//!    is the name the Helm chart, eksctl, terraform-aws-modules and
//!    `eks-cluster` (`000-state-init`) use, in whatever namespace.
//! 2. The interruption queue is one that a policy of that role allows it to
//!    receive messages from, by its ARN. A pattern ties nothing.
//! 3. A rule that sends to that queue is one of its rules.
//! 4. The role of the nodes it starts is one that a policy of the
//!    controller's role allows it to pass on (`iam:PassRole`), by its ARN.
//! 5. The account's EC2 Spot service-linked role, once there is a controller.
//!
//! So a queue or rule without such a chain is never read, and is in no
//! count: it is not known to be anything of EKS. That includes those of a
//! controller with another service account name, or one that has its
//! permissions from the node role.
//!
//! No message is ever read from a queue: `sqs receive-message` is refused by
//! `aws.rs`, and only the attributes and tags are read.
//!
//! Assumptions:
//! - Only the AWS API is read. What lives inside a cluster (Karpenter
//!   NodePools and NodeClasses, Helm releases, StorageClasses) is invisible,
//!   so every in-cluster part of a composition is switched off in the spec
//!   rather than guessed.
//! - Every role, KMS key, queue and launch template that a cluster or
//!   something in it names ([`Inventory::references`]) ends in the ledger once,
//!   also when it could not be read or nothing can import it. Only what AWS
//!   says does not exist (`Inventory::gone`) is left out.
//! - Fargate profiles that cannot be read make an `EKSCluster` a misfit, as
//!   add-ons do: `fargate.enabled: false` would say that there are none. Roles
//!   that cannot be listed do not: what the scan ties to Karpenter is never
//!   all that a cluster may have, and the failed read is reported.
//! - The role of a service account is found by its trust policy, among the
//!   roles of the cluster's own account. One in another account, which has an
//!   OIDC provider of its own for the issuer, is not looked for.
//! - Not read in this version: launch templates. A node group that uses one
//!   states the reference EKS reports (id and version) and leaves the template
//!   itself alone.
//! - A queue's policy, the alias a key is imported with and the target a rule
//!   is imported with have no ledger entry of their own: they belong to the
//!   queue, the key and the rule, as a policy attachment belongs to its role.
//!   The other aliases and targets of these have one each.
//! - The ingress rules of the security group EKS makes for a cluster are read,
//!   because `AutoEKSCluster` renders those. The group itself, its egress
//!   rules, every other security group and log groups are in no count: no
//!   Hops package has one.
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
    addon_resource, association_resource, cluster_resource, entry_resource, ingress_resource,
    key_resource, nodegroup_resource, policy_resource, profile_resource, provider_resource,
    queue_resource, role_resource, rule_resource,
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
    ("eks", "list-fargate-profiles"),
    ("eks", "describe-fargate-profile"),
    ("iam", "list-roles"),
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
    ("sqs", "get-queue-url"),
    ("sqs", "get-queue-attributes"),
    ("sqs", "list-queue-tags"),
    ("events", "list-rule-names-by-target"),
    ("events", "describe-rule"),
    ("events", "list-targets-by-rule"),
    ("events", "list-tags-for-resource"),
    ("ec2", "describe-security-group-rules"),
];

type Tags = BTreeMap<String, String>;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Inventory {
    /// In the order accounts and regions were scanned, then by name.
    pub clusters: Vec<Cluster>,
    /// IAM roles that clusters and what is in them refer to, in their own
    /// account, but for the ones AWS makes ([`aws_made`]). Of those only the
    /// EC2 Spot role of an account where Karpenter runs.
    pub roles: Vec<Role>,
    /// Customer managed policies attached to those roles.
    pub policies: Vec<Policy>,
    /// IAM OIDC providers whose URL is an EKS cluster issuer.
    pub oidc_providers: Vec<OidcProvider>,
    /// KMS keys that encrypt cluster secrets.
    pub keys: Vec<Key>,
    /// The interruption queues of Karpenter (see the module documentation).
    pub queues: Vec<Queue>,
    /// EventBridge rules that send to one of them.
    pub rules: Vec<Rule>,
    /// ARNs of roles, keys and queues that something still names and AWS says
    /// do not exist.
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
    /// What it lets in, by id.
    pub ingress_rules: Vec<IngressRule>,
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
    pub fargate_profiles: Vec<FargateProfile>,
    /// ARNs of the roles of the account whose trust policy lets service
    /// accounts in through the cluster's OIDC provider, sorted: those of
    /// add-ons and of Karpenter among them.
    pub service_account_role_arns: Vec<String>,
    pub karpenter: Karpenter,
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

/// An ingress rule of a cluster's security group.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct IngressRule {
    pub id: String,
    /// What it lets in, under the names and in the types the provider gives
    /// them: `ipProtocol`, one of four sources, and what else it has. Ports
    /// that say "all" (-1) are left out, as the provider reads them.
    pub settings: Value,
    pub tags: Tags,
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
pub struct FargateProfile {
    pub name: String,
    pub arn: String,
    pub status: String,
    pub role_arn: String,
    pub subnet_ids: Vec<String>,
    pub selectors: Vec<FargateSelector>,
    pub tags: Tags,
}

/// The pods a Fargate profile takes: those of a namespace that have all the
/// labels.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FargateSelector {
    pub namespace: String,
    pub labels: Tags,
}

/// What ties Karpenter's AWS side to a cluster. All empty when nothing says
/// that Karpenter runs in it.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Karpenter {
    /// ARNs of the roles the cluster's service account `karpenter` gets.
    pub role_arns: Vec<String>,
    /// ARNs of the queues a policy of those roles lets it receive from.
    pub queue_arns: Vec<String>,
    /// ARNs of the roles a policy of those roles lets it start nodes with.
    pub node_role_arns: Vec<String>,
    /// ARN of the account's EC2 Spot service-linked role, when it has one.
    pub spot_role_arn: Option<String>,
}

/// An SQS queue. Its messages are never read.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Queue {
    pub account: String,
    pub region: String,
    pub name: String,
    pub arn: String,
    pub url: String,
    /// The settings SQS answered, under the names and in the types the
    /// provider gives them. `None` when they could not be read.
    pub settings: Option<Value>,
    /// The queue policy, as JSON; `None` for a queue that has none.
    pub policy: Option<Value>,
    /// ARN of the customer key that encrypts the queue, when the queue names
    /// it by ARN or id, and of the queue that takes what it cannot deliver.
    pub key_arn: Option<String>,
    pub dead_letter_arn: Option<String>,
    /// `None` when they could not be read.
    pub tags: Option<Tags>,
}

/// An EventBridge rule on the default event bus, the only one AWS services
/// send their events to.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Rule {
    pub account: String,
    pub region: String,
    pub name: String,
    pub arn: String,
    pub description: Option<String>,
    /// As the JSON text EventBridge holds.
    pub event_pattern: Option<String>,
    pub schedule_expression: Option<String>,
    pub role_arn: Option<String>,
    /// `ENABLED`, `DISABLED` or
    /// `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS`. Empty for a rule that
    /// could not be read: then only its name is known.
    pub state: String,
    /// ARNs of the queues of Karpenter it sends to.
    pub queue_arns: Vec<String>,
    /// `None` when they could not be read.
    pub targets: Option<Vec<Target>>,
    /// `None` when they could not be read.
    pub tags: Option<Tags>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Target {
    pub id: String,
    pub arn: String,
    /// What else the target has, as the provider holds it.
    pub settings: Value,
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
    pub(crate) fn addon_pod_identities(
        &self,
        addon: &Addon,
    ) -> Option<Vec<&PodIdentityAssociation>> {
        addon
            .pod_identity_associations
            .iter()
            .map(|arn| {
                let id = arn.rsplit('/').next()?;
                self.pod_identities
                    .iter()
                    .find(|association| association.id == id)
            })
            .collect()
    }

    /// Every role, key, queue and launch template the cluster and what is in
    /// it name, one for each place that does.
    pub(crate) fn references(&self) -> Vec<Reference<'_>> {
        let name = &self.name;
        let cluster = || format!("the cluster {name}");
        let role = |id, by, why| Reference {
            kind: "iam:role",
            id,
            of: &self.arn,
            by,
            why,
        };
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
            found.push(Reference {
                of: &nodegroup.arn,
                ..role(&nodegroup.node_role_arn, by, None)
            });
        }
        for profile in &self.fargate_profiles {
            let by = format!("the Fargate profile {name}/{}", profile.name);
            found.push(Reference {
                of: &profile.arn,
                ..role(&profile.role_arn, by, None)
            });
        }
        let karpenter = || format!("Karpenter in the cluster {name}");
        for arn in self
            .karpenter
            .role_arns
            .iter()
            .chain(&self.karpenter.spot_role_arn)
        {
            found.push(role(arn, karpenter(), None));
        }
        for arn in &self.karpenter.node_role_arns {
            found.push(role(
                arn,
                format!("Karpenter, for the nodes it starts in the cluster {name},"),
                None,
            ));
        }
        for arn in &self.karpenter.queue_arns {
            found.push(Reference {
                kind: "sqs:queue",
                ..role(arn, karpenter(), None)
            });
        }
        for entry in &self.access_entries {
            // Node roles show up as EC2-type access entries even when no
            // managed node group uses them (Karpenter, self-managed nodes).
            let why = match entry.entry_type.as_str() {
                kind if kind.starts_with("EC2") => None,
                "FARGATE_LINUX" => Some("the entry is for Fargate pods, and no Fargate profile that the scan read runs its pods as it"),
                _ => Some("it only has access to the cluster, and no Hops package renders such a role"),
            };
            found.push(role(
                &entry.principal_arn,
                format!("an access entry of the cluster {name}"),
                why,
            ));
        }
        for addon in &self.addons {
            let arn = addon
                .service_account_role_arn
                .as_deref()
                .unwrap_or_default();
            found.push(role(arn, format!("the add-on {name}/{}", addon.name), None));
        }
        for association in &self.pod_identities {
            let itself = || {
                format!(
                    "the pod identity association {name}/{}/{}",
                    association.namespace, association.service_account
                )
            };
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
            found.push(Reference {
                kind: "kms:key",
                ..role(&encryption.key_arn, cluster(), None)
            });
        }
        for arn in &self.service_account_role_arns {
            found.push(role(
                arn,
                format!("the trust policy for the cluster {name}"),
                None,
            ));
        }
        // An access entry can also be an IAM user's.
        found.retain(|one| {
            !one.id.is_empty() && (one.kind != "iam:role" || one.id.contains(":role/"))
        });
        found
    }
}

impl Inventory {
    /// What `cluster` and everything in it name, and what its interruption
    /// queues and their rules name in turn.
    pub(crate) fn references<'a>(&'a self, cluster: &'a Cluster) -> Vec<Reference<'a>> {
        let mut found = cluster.references();
        for queue_arn in &cluster.karpenter.queue_arns {
            let name = queue_arn.rsplit(':').next().unwrap_or_default();
            let queue = self.queues.iter().find(|queue| queue.arn == *queue_arn);
            let mut names = |kind, id: &'a str, by: String, why| {
                found.push(Reference {
                    kind,
                    id,
                    of: &cluster.arn,
                    by,
                    why: Some(why),
                })
            };
            let by_queue = || {
                format!(
                    "the interruption queue {name} of the cluster {}",
                    cluster.name
                )
            };
            if let Some(key) = queue.and_then(|queue| queue.key_arn.as_deref()) {
                names("kms:key", key, by_queue(), "the queue states the key that encrypts it, and no Hops package renders a key for a queue");
            }
            if let Some(other) = queue.and_then(|queue| queue.dead_letter_arn.as_deref()) {
                names("sqs:queue", other, by_queue(), "it takes the messages that queue could not deliver, and EKSCluster renders one queue");
            }
            for rule in self.rules_to(queue_arn) {
                names(
                    "events:rule",
                    &rule.arn,
                    format!("Karpenter in the cluster {}", cluster.name),
                    "the queue it sends to is not imported either",
                );
                let of_targets = rule
                    .targets
                    .iter()
                    .flatten()
                    .filter_map(|target| target.settings["roleArn"].as_str());
                for role in rule.role_arn.as_deref().into_iter().chain(of_targets) {
                    let by = format!("the EventBridge rule {}", rule.name);
                    names(
                        "iam:role",
                        role,
                        by,
                        "the rule states it by ARN, and no Hops package renders a role for a rule",
                    );
                }
            }
        }
        found
    }

    /// The rules that send to the queue at `arn`.
    pub(crate) fn rules_to<'a>(&'a self, arn: &'a str) -> impl Iterator<Item = &'a Rule> {
        self.rules
            .iter()
            .filter(move |rule| rule.queue_arns.iter().any(|queue| queue == arn))
    }
}

/// A role, key, queue, rule or launch template that a cluster or something
/// in it names.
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

/// The end of the ARN of the service-linked role EC2 Spot uses. The one role
/// AWS makes that a Hops package renders: `EKSCluster`, for Karpenter
/// (`25-iam-service-linked-roles.yaml.gotmpl:13`).
const SPOT_ROLE: &str = ":role/aws-service-role/spot.amazonaws.com/AWSServiceRoleForEC2Spot";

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
