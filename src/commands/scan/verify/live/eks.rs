//! EKS clusters, node groups, pod identities and the IAM and KMS resources
//! they own: the managed resource kinds `EKSCluster`, `AutoEKSCluster`,
//! `EKSNodeGroup`, `PodIdentity` and `IRSA`, nested in an `EKSCluster` or
//! not, render, from `domains::eks::Inventory`.
//!
//! # How the provider names each kind
//! Read from `config/externalname.go` of provider-upjet-aws **v2.5.0** (the
//! version `eks-node-group` pins; the other packages pin `^v2`), and for the
//! Terraform id from `internal/service/{eks,iam,kms}` of
//! `upbound/terraform-provider-aws`. `verify/identity.rs` holds the same
//! rules for v2.11.0. Each synthesizer takes the string the provider would
//! look the resource up by:
//!
//! | kind | external name | rule (line of `externalname.go`) |
//! |---|---|---|
//! | `Role.iam` | role name | `config.NameAsIdentifier` (1508) |
//! | `Policy.iam` | policy name; the id is `arn:<partition>:iam::<account>:policy<forProvider.path or />`+name | `iamPolicy()` (1506) |
//! | `RolePolicyAttachment.iam` | `<role name>/<policy ARN>` | `config.IdentifierFromProvider` (1513); the Terraform id |
//! | `OpenIDConnectProvider.iam` | provider ARN | `config.IdentifierFromProvider` (1504) |
//! | `Key.kms` | key id | `config.IdentifierFromProvider` (1742) |
//! | `Alias.kms` | alias name, with or without `alias/` | `kmsAlias()` (1734) |
//! | `Cluster.eks` | cluster name | `config.NameAsIdentifier` (1259) |
//! | `Addon.eks` | `<cluster>:<addon>` | `FormattedIdentifierFromProvider(":", "cluster_name", "addon_name")` (1257) |
//! | `AccessEntry.eks` | `<cluster>:<principal ARN>` | `TemplatedStringAsIdentifierWithNoName` (1252) |
//! | `AccessPolicyAssociation.eks` | `<cluster>#<principal ARN>#<policy ARN>` | `TemplatedStringAsIdentifierWithNoName` (1254) |
//! | `NodeGroup.eks` | node group name; the cluster is `forProvider.clusterName` | `TemplatedStringAsIdentifier("node_group_name", "{{ .parameters.cluster_name }}:{{ .external_name }}")` (1266) |
//! | `PodIdentityAssociation.eks` | association id (`a-...`) | `eksPodIdentityAssociation()` (109) |
//!
//! # Kinds without a ledger kind of their own
//! The scan accounts for a role, not for each of its policy attachments; for
//! a key, not for each alias; for an access entry, not for each policy
//! associated with it. A `RolePolicyAttachment` therefore imports its role,
//! an `Alias` its key and an `AccessPolicyAssociation` its access entry: the
//! role counts as exact only when the role and every attachment rendered for
//! it are.
//!
//! # Not registered
//! - `ClusterAuth.eks`: not an AWS resource. A generated spec states
//!   `clusterAuth.enabled: false`, so neither it nor the provider configs
//!   and Kubernetes objects that hang off it are rendered.
//! - `FargateProfile.eks`, `ServiceLinkedRole.iam`, `Queue.sqs`,
//!   `QueuePolicy.sqs`, `Rule.cloudwatchevents`, `Target.cloudwatchevents`,
//!   `SecurityGroupIngressRule.ec2`, `LaunchTemplate.ec2`: rendered only for
//!   Fargate, Karpenter, extra security group rules or a custom launch
//!   template, none of which a generated spec switches on, and not read.
//!
//! # What the provider reports and the scan cannot know
//! AWS returns no value for these, so none is synthesized: the cluster's
//! `bootstrapSelfManagedAddons` and
//! `accessConfig.bootstrapClusterCreatorAdminPermissions`, an add-on's
//! `resolveConflictsOnCreate` and `resolveConflictsOnUpdate`, a key's
//! `deletionWindowInDays`. The provider
//! starts an import from the parameters of the spec and its read does not
//! overwrite them (`internal/service/eks/cluster.go:1163`,
//! `internal/service/eks/addon.go`, `internal/service/kms/key.go:40` of
//! upbound/terraform-provider-aws at 582d6d5ef287), so it reports what the
//! spec says and plans nothing. Each is declared `write-only:` on its
//! `Kind` line: not compared, and listed in the plan with the value the
//! package sets.
//!
//! For the creator's admin permissions: `eks describe-cluster` answers
//! `accessConfig` with `authenticationMode` alone, and the Terraform read
//! says so and puts back what the configuration holds
//! (`resourceClusterFlatten`, `internal/service/eks/cluster.go:985-995`, and
//! `flattenAccessConfigResponse`, `:1804-1820`, of
//! upbound/terraform-provider-aws at 70894c6370d2: "isn't returned from the
//! AWS API"). So whether a live cluster was created with or without them is
//! not known to the scan, to the provider or to this check.
//!
//! # Policy documents
//! A role's `assumeRolePolicy`, the `policy` of each of its inline policies
//! and an IAM policy's `policy` are declared `policy:` on their `Kind`
//! lines and compared by meaning, as the provider does
//! (`internal/service/iam/role.go:86` and `:134`, `policy.go:98`).
//!
//! # Assumptions
//! - Names repeat across accounts and regions. A resource is looked up in
//!   the region it renders (`forProvider.region`, when the kind has one) and
//!   in the account its provider config reaches (`live::account_of`).
//!   Without a provider config, only a name that one live resource has is
//!   an answer.
//! - Policy documents are reported the way the provider reports them, as
//!   JSON text. The text is the document AWS returned, compact, with keys in
//!   order; it is not rewritten to look like a template's (the comparison
//!   reads both as documents).
//! - An OIDC provider's `url` is reported as IAM returns it, without a
//!   scheme: the provider stores `output.Url` as it is
//!   (`internal/service/iam/openid_connect_provider.go:143`). A spec has to
//!   say `https://`; that the two are the same is the provider's
//!   `suppressOpenIDURL` (`:70`, `internal/service/iam/diff.go:12`),
//!   declared `openid-url:url` on the `Kind` line.
//! - A cluster's `computeConfig`, `storageConfig` and
//!   `kubernetesNetworkConfig.elasticLoadBalancing` are reported only when
//!   `describe-cluster` answered them: the provider's flatteners return
//!   nothing for a block EKS leaves out
//!   (`internal/service/eks/cluster.go:1754`, `:1911`, `:2016`), and
//!   `enabled: false` for one that is there and off.
//! - A cluster has at most one encryption configuration (EKS allows no
//!   more); the first is reported.
//! - Tags are reported whole, the provider's own `crossplane-*` tags and
//!   AWS's `aws:` ones included; the comparison leaves both out, as the
//!   provider's read does with the second
//!   (`internal/provider/sdkv2/tags_interceptor.go:102` of
//!   upbound/terraform-provider-aws at 70894c6370d2).
//! - A node group's `warmPoolConfig` is reported when EKS answers the block,
//!   on or off, and without the `enabled` inside: the provider's block has no
//!   such field and is there either way (`flattenWarmPoolConfig`,
//!   `internal/service/eks/node_group.go:1342`).
//! - A role's `path` is `Path` of `get-role`, as the provider stores it
//!   (`resourceRoleFlatten`, `internal/service/iam/role.go:752`). The
//!   provider reads a role by name alone, so a spec that states no path
//!   finds the role and plans to replace it under `/`: the path is reported
//!   so that this is a difference.
//!
//! # What is not from an AWS answer
//! Checked against each kind's read function in
//! upbound/terraform-provider-aws at 70894c6370d2 (`internal/service/`):
//! - `region`, everywhere: the region the scan read the resource in. The
//!   provider's is the spec's own parameter, and a resource is only looked
//!   up in the region its spec names.
//! - `id`, everywhere: the provider's identifier, never a parameter.
//! - `RolePolicyAttachment` `role` and `policyArn`: the two halves of the
//!   external name, once the role is found with that policy attached. The
//!   provider's read sets neither (`iam/role_policy_attachment.go:76-100`);
//!   it keeps what the import gave it.
//! - `AccessPolicyAssociation` `clusterName`, `principalArn` and
//!   `policyArn`: likewise the parts of the identifier
//!   (`eks/access_policy_association.go:158-161`); the access entry and its
//!   policy are found by them in what the scan read.
//! - `Alias` `arn`: its key's ARN with `alias/<name>` for `key/<id>`; the
//!   provider has `AliasArn` of `list-aliases` (`kms/alias.go:215`), which
//!   the scan does not keep. Not a parameter. `targetKeyId` is the id of the
//!   key the alias was listed under, as `TargetKeyId` is (`:219`).
//! - A node group's taint without a value has `value: ""`, as the provider
//!   writes it (`eks/node_group.go:1290`).

use super::{account_of, Kind, Live};
use crate::commands::scan::domains::eks::{
    addon_resource, association_resource, cluster_resource, entry_resource, key_resource, nodegroup_resource,
    policy_resource, provider_resource, role_resource, Cluster, Key, NodeGroup, PodIdentityAssociation,
    Role,
};
use crate::commands::scan::domains::Inventory;
use serde_json::{json, Value};

const EKS: &str = "eks.aws.m.upbound.io";
const IAM: &str = "iam.aws.m.upbound.io";
const KMS: &str = "kms.aws.m.upbound.io";

pub(super) const KINDS: &[Kind] = &[
    Kind {
        group: IAM,
        kind: "Role",
        ledger: "iam:role",
        sets: &[
            "managedPolicyArns",
            "inlinePolicy",
            "policy:assumeRolePolicy",
            "policy:inlinePolicy.policy",
            // `resourceRoleFlatten`, `internal/service/iam/role.go:743-775`.
            "unstated:description",
            "unstated:maxSessionDuration=3600",
            "unstated:path=/",
            "unstated:permissionsBoundary",
        ],
        live: role,
    },
    Kind {
        group: IAM,
        kind: "Policy",
        ledger: "iam:policy",
        // A policy is found by its path, so one left out needs no rule.
        sets: &["policy:policy", "unstated:description"],
        live: policy,
    },
    Kind {
        group: IAM,
        kind: "RolePolicyAttachment",
        ledger: "iam:role",
        sets: &[],
        live: role_policy_attachment,
    },
    Kind {
        group: IAM,
        kind: "OpenIDConnectProvider",
        ledger: "iam:oidc-provider",
        sets: &["clientIdList", "openid-url:url"],
        live: oidc_provider,
    },
    Kind {
        group: KMS,
        kind: "Key",
        ledger: "kms:key",
        sets: &[
            "write-only:deletionWindowInDays",
            // `resourceKeyFlatten`, `internal/service/kms/key.go:749-780`.
            "unstated:customKeyStoreId",
            "unstated:customerMasterKeySpec=SYMMETRIC_DEFAULT",
            "unstated:enableKeyRotation",
            "unstated:isEnabled=true",
            "unstated:keyUsage=ENCRYPT_DECRYPT",
            "unstated:xksKeyId",
        ],
        live: key,
    },
    Kind {
        group: KMS,
        kind: "Alias",
        ledger: "kms:key",
        sets: &[],
        live: alias,
    },
    Kind {
        group: EKS,
        kind: "Cluster",
        ledger: "eks:cluster",
        sets: &[
            "enabledClusterLogTypes",
            "computeConfig.nodePools",
            "encryptionConfig.resources",
            "outpostConfig.outpostArns",
            "remoteNetworkConfig.remoteNodeNetworks.cidrs",
            "remoteNetworkConfig.remotePodNetworks.cidrs",
            "vpcConfig.publicAccessCidrs",
            "vpcConfig.securityGroupIds",
            "vpcConfig.subnetIds",
            "write-only:bootstrapSelfManagedAddons",
            "write-only:accessConfig.bootstrapClusterCreatorAdminPermissions",
            // `resourceClusterFlatten`, `internal/service/eks/cluster.go:1147-1230`.
            // No answer has these two. Left out, the first is read as `false`
            // (`:1163`) and planned as `true`, the second read as `true`
            // (`flattenAccessConfigResponse`, `:2333`) and planned as nothing:
            // refused either way, whatever the cluster was made with.
            "unstated:bootstrapSelfManagedAddons=true",
            "unstated:accessConfig.bootstrapClusterCreatorAdminPermissions",
            "unstated:computeConfig.nodePools",
            "unstated:computeConfig.nodeRoleArn",
            "unstated:enabledClusterLogTypes",
            "unstated:encryptionConfig",
            "unstated:outpostConfig",
            "unstated:outpostConfig.controlPlanePlacement",
            "unstated:outpostConfig.controlPlanePlacement.groupName",
            "unstated:remoteNetworkConfig",
            "unstated:remoteNetworkConfig.remoteNodeNetworks",
            "unstated:remoteNetworkConfig.remoteNodeNetworks.cidrs",
            "unstated:remoteNetworkConfig.remotePodNetworks",
            "unstated:remoteNetworkConfig.remotePodNetworks.cidrs",
            "unstated:storageConfig.blockStorage",
            "unstated:vpcConfig.endpointPrivateAccess",
            "unstated:vpcConfig.endpointPublicAccess=true",
            "unstated:vpcConfig.securityGroupIds",
            "unstated:zonalShiftConfig",
            "unstated:zonalShiftConfig.enabled",
        ],
        live: cluster,
    },
    Kind {
        group: EKS,
        kind: "Addon",
        ledger: "eks:addon",
        sets: &[
            "write-only:resolveConflictsOnCreate",
            "write-only:resolveConflictsOnUpdate",
            "podIdentityAssociation",
            // `resourceAddonFlatten`, `internal/service/eks/addon.go:371-397`.
            "unstated:podIdentityAssociation",
            "unstated:serviceAccountRoleArn",
        ],
        live: addon,
    },
    Kind {
        group: EKS,
        kind: "AccessEntry",
        ledger: "eks:access-entry",
        sets: &["kubernetesGroups", "unstated:type=STANDARD"],
        live: access_entry,
    },
    Kind {
        group: EKS,
        kind: "AccessPolicyAssociation",
        ledger: "eks:access-entry",
        sets: &["accessScope.namespaces", "unstated:accessScope.namespaces"],
        live: access_policy_association,
    },
    Kind {
        group: EKS,
        kind: "NodeGroup",
        ledger: "eks:nodegroup",
        // `labels` is a map: the provider replaces it whole.
        sets: &[
            "subnetIds",
            "taint",
            "remoteAccess.sourceSecurityGroupIds",
            "labels",
            // `resourceNodeGroupFlatten`, `internal/service/eks/node_group.go:677-736`.
            "unstated:labels",
            "unstated:launchTemplate",
            "unstated:remoteAccess",
            "unstated:remoteAccess.ec2SshKey",
            "unstated:remoteAccess.sourceSecurityGroupIds",
            "unstated:taint",
            "unstated:taint.value",
            "unstated:updateConfig.maxUnavailable",
            "unstated:updateConfig.maxUnavailablePercentage",
            "unstated:updateConfig.updateStrategy",
            "unstated:warmPoolConfig",
        ],
        live: node_group,
    },
    Kind {
        group: EKS,
        kind: "PodIdentityAssociation",
        ledger: "eks:pod-identity-association",
        // `internal/service/eks/pod_identity_association.go:75-132`. `policy`
        // is compared by meaning (`:111`, `IAMPolicy.StringSemanticEquals`,
        // `internal/framework/types/iam_policy.go:121`).
        sets: &["policy:policy", "unstated:disableSessionTags", "unstated:policy", "unstated:targetRoleArn"],
        live: pod_identity_association,
    },
];

fn parameter<'r>(rendered: &'r Value, name: &str) -> Option<&'r str> {
    rendered["spec"]["forProvider"][name].as_str()
}

/// Of the live resources that share an external name, each with its account,
/// the one in the account the rendered resource's provider config reaches.
/// Two of them there name neither.
fn reached<T>(inventory: &Inventory, rendered: &Value, found: Vec<(&str, T)>) -> Option<T> {
    // No provider config is no account to go by.
    let account = account_of(inventory, rendered);
    let mut reachable = found
        .into_iter()
        .filter(|(holder, _)| account.as_deref().is_none_or(|account| account == *holder))
        .map(|(_, resource)| resource);
    let only = reachable.next()?;
    reachable.next().is_none().then_some(only)
}

/// `object` without the fields the inventory has no value for.
fn known(mut object: Value) -> Value {
    if let Some(fields) = object.as_object_mut() {
        fields.retain(|_, value| !value.is_null());
    }
    object
}

fn find_role<'i>(inventory: &'i Inventory, rendered: &Value, name: &str) -> Option<&'i Role> {
    let found = inventory
        .eks
        .roles
        .iter()
        .filter(|role| role.name == name)
        .map(|role| (role.account.as_str(), role))
        .collect();
    reached(inventory, rendered, found)
}

fn role(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let role = find_role(inventory, rendered, external_name)?;
    let inline: Option<Vec<Value>> = role.inline_policies.as_ref().map(|policies| {
        policies
            .iter()
            .map(|policy| json!({ "name": policy.name, "policy": policy.document.to_string() }))
            .collect()
    });
    Some(Live {
        resource: role_resource(role),
        at_provider: known(json!({
            "id": role.name,
            "arn": role.arn,
            "path": (!role.path.is_empty()).then_some(&role.path),
            "assumeRolePolicy": (!role.trust_policy.is_null()).then(|| role.trust_policy.to_string()),
            "description": role.description,
            "maxSessionDuration": role.max_session_duration,
            "permissionsBoundary": role.permissions_boundary,
            "managedPolicyArns": role.attached_policies,
            "inlinePolicy": inline,
            "tags": role.tags,
        })),
        // What a read failed for.
        unread: match (&role.attached_policies, &role.inline_policies) {
            (Some(_), Some(_)) => &[],
            (Some(_), None) => &["inlinePolicy"],
            (None, Some(_)) => &["managedPolicyArns"],
            (None, None) => &["managedPolicyArns", "inlinePolicy"],
        },
    })
}

fn policy(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    // The provider builds the ARN it reads from the account, the path the
    // resource sets (`/` when it sets none) and the name: `iamPolicy()`.
    let path = parameter(rendered, "path").unwrap_or("/");
    let found = inventory
        .eks
        .policies
        .iter()
        .filter(|policy| policy.name == external_name && policy.path == path)
        .map(|policy| (policy.account.as_str(), policy))
        .collect();
    let policy = reached(inventory, rendered, found)?;
    Some(Live {
        resource: policy_resource(policy),
        at_provider: known(json!({
            "id": policy.arn,
            "arn": policy.arn,
            "path": policy.path,
            "description": policy.description,
            "policy": policy.document.as_ref().map(Value::to_string),
            "tags": policy.tags,
        })),
        unread: if policy.document.is_some() { &[] } else { &["policy"] },
    })
}

fn role_policy_attachment(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    // A role name has no `/`; a policy ARN has at least one.
    let (name, policy_arn) = external_name.split_once('/')?;
    let role = find_role(inventory, rendered, name)?;
    role.attached_policies.as_ref()?.iter().find(|arn| *arn == policy_arn)?;
    Some(Live {
        resource: role_resource(role),
        at_provider: json!({ "id": external_name, "role": role.name, "policyArn": policy_arn }),
        unread: &[],
    })
}

fn oidc_provider(inventory: &Inventory, external_name: &str, _: &Value) -> Option<Live> {
    // The ARN names the account.
    let provider = inventory.eks.oidc_providers.iter().find(|provider| provider.arn == external_name)?;
    Some(Live {
        resource: provider_resource(provider),
        at_provider: json!({
            "id": provider.arn,
            "arn": provider.arn,
            "url": provider.url,
            "clientIdList": provider.client_ids,
            "thumbprintList": provider.thumbprints,
            "tags": provider.tags,
        }),
        unread: &[],
    })
}

/// The key in the rendered region and reachable account that `holds` accepts.
fn find_key<'i>(inventory: &'i Inventory, rendered: &Value, holds: impl Fn(&Key) -> bool) -> Option<&'i Key> {
    let region = parameter(rendered, "region");
    let found = inventory
        .eks
        .keys
        .iter()
        .filter(|key| region.is_none_or(|region| key.region == region) && holds(key))
        .map(|key| (key.account.as_str(), key))
        .collect();
    reached(inventory, rendered, found)
}

fn key(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let key = find_key(inventory, rendered, |key| key.id == external_name)?;
    Some(Live {
        resource: key_resource(key),
        at_provider: known(json!({
            "id": key.id,
            "keyId": key.id,
            "arn": key.arn,
            "region": key.region,
            "description": key.description,
            "customerMasterKeySpec": (!key.spec.is_empty()).then_some(&key.spec),
            "keyUsage": (!key.usage.is_empty()).then_some(&key.usage),
            "isEnabled": key.enabled,
            "enableKeyRotation": key.rotation,
            "customKeyStoreId": key.custom_key_store_id,
            "xksKeyId": key.xks_key_id,
            "tags": key.tags,
        })),
        // What a read failed for, or a recording made before the scan asked
        // for the rotation does not have.
        unread: match (&key.rotation, &key.tags) {
            (Some(_), Some(_)) => &[],
            (Some(_), None) => &["tags"],
            (None, Some(_)) => &["enableKeyRotation"],
            (None, None) => &["enableKeyRotation", "tags"],
        },
    })
}

fn alias(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let name = format!("alias/{}", external_name.strip_prefix("alias/").unwrap_or(external_name));
    let has = |key: &Key| key.aliases.as_ref().is_some_and(|aliases| aliases.contains(&name));
    let key = find_key(inventory, rendered, has)?;
    // An alias ARN is its key's with `alias/<name>` for `key/<id>`.
    let arn = key.arn.rsplit_once(":key/").map(|(prefix, _)| format!("{prefix}:{name}"));
    Some(Live {
        resource: key_resource(key),
        at_provider: known(json!({
            "id": name,
            "arn": arn,
            "region": key.region,
            "targetKeyId": key.id,
            "targetKeyArn": key.arn,
        })),
        unread: &[],
    })
}

fn find_cluster<'i>(inventory: &'i Inventory, rendered: &Value, name: &str) -> Option<&'i Cluster> {
    let region = parameter(rendered, "region");
    let found = inventory
        .eks
        .clusters
        .iter()
        .filter(|cluster| cluster.name == name && region.is_none_or(|region| cluster.region == region))
        .map(|cluster| (cluster.account.as_str(), cluster))
        .collect();
    reached(inventory, rendered, found)
}

fn cluster(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let cluster = find_cluster(inventory, rendered, external_name)?;
    let auto = &cluster.auto_mode;
    let encryption = cluster
        .encryption
        .first()
        .map(|encryption| json!({ "provider": { "keyArn": encryption.key_arn }, "resources": encryption.resources }));
    Some(Live {
        resource: cluster_resource(cluster),
        at_provider: known(json!({
            "id": cluster.name,
            "arn": cluster.arn,
            "region": cluster.region,
            "status": cluster.status,
            "endpoint": cluster.endpoint,
            "version": cluster.version,
            "roleArn": cluster.role_arn,
            "accessConfig": { "authenticationMode": cluster.authentication_mode },
            "vpcConfig": known(json!({
                "subnetIds": cluster.subnet_ids,
                "clusterSecurityGroupId": cluster.cluster_security_group_id,
                "endpointPublicAccess": cluster.endpoint_public_access,
                "endpointPrivateAccess": cluster.endpoint_private_access,
                "publicAccessCidrs": cluster.public_access_cidrs,
                "securityGroupIds": cluster.security_group_ids,
            })),
            "kubernetesNetworkConfig": known(json!({
                "ipFamily": cluster.ip_family,
                "elasticLoadBalancing": auto.load_balancing.map(|enabled| json!({ "enabled": enabled })),
            })),
            "computeConfig": auto.compute.map(|enabled| json!({
                "enabled": enabled,
                "nodePools": auto.node_pools,
                "nodeRoleArn": auto.node_role_arn,
            })),
            "storageConfig": auto.block_storage.map(|enabled| json!({ "blockStorage": { "enabled": enabled } })),
            "encryptionConfig": encryption,
            "enabledClusterLogTypes": cluster.enabled_log_types,
            "outpostConfig": cluster.outpost_config,
            "remoteNetworkConfig": cluster.remote_network_config,
            "zonalShiftConfig": cluster.zonal_shift_config,
            "upgradePolicy": { "supportType": cluster.upgrade_support_type },
            "identity": [{ "oidc": [{ "issuer": cluster.oidc_issuer }] }],
            "tags": cluster.tags,
        })),
        // No answer of EKS has either: see the module documentation.
        unread: &["accessConfig.bootstrapClusterCreatorAdminPermissions", "bootstrapSelfManagedAddons"],
    })
}

fn addon(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    // A cluster name has no `:`.
    let (cluster_name, addon_name) = external_name.split_once(':')?;
    let cluster = find_cluster(inventory, rendered, cluster_name)?;
    let addon = cluster.addons.iter().find(|addon| addon.name == addon_name)?;
    let associations: Option<Vec<Value>> = cluster.addon_pod_identities(addon).map(|associations| {
        associations
            .iter()
            .map(|association| json!({ "roleArn": association.role_arn, "serviceAccount": association.service_account }))
            .collect()
    });
    // `None`: the scan did not read one the add-on names.
    let unread: &[&str] = if associations.is_some() { &[] } else { &["podIdentityAssociation"] };
    Some(Live {
        resource: addon_resource(cluster, addon),
        at_provider: known(json!({
            "id": external_name,
            "arn": addon.arn,
            "region": cluster.region,
            "clusterName": cluster.name,
            "addonName": addon.name,
            "addonVersion": addon.version,
            "configurationValues": addon.configuration_values,
            "serviceAccountRoleArn": addon.service_account_role_arn,
            "podIdentityAssociation": associations,
            "tags": addon.tags,
        })),
        unread,
    })
}

fn access_entry(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let (cluster_name, principal_arn) = external_name.split_once(':')?;
    let cluster = find_cluster(inventory, rendered, cluster_name)?;
    let entry = cluster
        .access_entries
        .iter()
        .find(|entry| entry.principal_arn == principal_arn)?;
    Some(Live {
        resource: entry_resource(cluster, entry),
        at_provider: json!({
            "id": external_name,
            "accessEntryArn": entry.arn,
            "region": cluster.region,
            "clusterName": cluster.name,
            "principalArn": entry.principal_arn,
            "type": entry.entry_type,
            "kubernetesGroups": entry.kubernetes_groups,
            "userName": entry.username,
            "tags": entry.tags,
        }),
        unread: &[],
    })
}

fn access_policy_association(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    // Neither a cluster name nor an ARN has a `#`.
    let mut parts = external_name.split('#');
    let (cluster_name, principal_arn, policy_arn) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let cluster = find_cluster(inventory, rendered, cluster_name)?;
    let entry = cluster
        .access_entries
        .iter()
        .find(|entry| entry.principal_arn == principal_arn)?;
    // `None`: the entry's policies could not be read.
    let policy = entry.policies.as_ref()?.iter().find(|policy| policy.policy_arn == policy_arn)?;
    Some(Live {
        resource: entry_resource(cluster, entry),
        at_provider: json!({
            "id": external_name,
            "region": cluster.region,
            "clusterName": cluster.name,
            "principalArn": entry.principal_arn,
            "policyArn": policy.policy_arn,
            "accessScope": { "type": policy.scope, "namespaces": policy.namespaces },
        }),
        unread: &[],
    })
}

fn node_group(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let (region, cluster_name) = (parameter(rendered, "region"), parameter(rendered, "clusterName"));
    let found: Vec<(&str, (&Cluster, &NodeGroup))> = inventory
        .eks
        .clusters
        .iter()
        .filter(|cluster| region.is_none_or(|region| cluster.region == region))
        .filter(|cluster| cluster_name.is_none_or(|name| cluster.name == name))
        .flat_map(|cluster| {
            let named = cluster.nodegroups.iter().filter(|group| group.name == external_name);
            named.map(move |group| (cluster.account.as_str(), (cluster, group)))
        })
        .collect();
    let (cluster, group) = reached(inventory, rendered, found)?;
    let taints: Vec<Value> = group
        .taints
        .iter()
        .map(|taint| json!({ "key": taint.key, "value": taint.value.as_deref().unwrap_or_default(), "effect": taint.effect }))
        .collect();
    Some(Live {
        resource: nodegroup_resource(cluster, group),
        at_provider: known(json!({
            "id": format!("{}:{}", cluster.name, group.name),
            "arn": group.arn,
            "region": cluster.region,
            "status": group.status,
            "clusterName": cluster.name,
            "capacityType": group.capacity_type,
            "nodeRoleArn": group.node_role_arn,
            "subnetIds": group.subnet_ids,
            "scalingConfig": group.scaling.as_ref().map(|scaling| json!({
                "minSize": scaling.min,
                "desiredSize": scaling.desired,
                "maxSize": scaling.max,
            })),
            "instanceTypes": group.instance_types,
            "amiType": group.ami_type,
            "releaseVersion": group.release_version,
            "version": group.version,
            "diskSize": group.disk_size,
            "labels": group.labels,
            "taint": taints,
            "updateConfig": group.update_config,
            "warmPoolConfig": group.warm_pool_config,
            "launchTemplate": group.launch_template.as_ref().map(|template| json!({
                "id": template.id,
                "name": template.name,
                "version": template.version,
            })),
            "remoteAccess": group.remote_access.as_ref().map(|access| known(json!({
                "ec2SshKey": access.ec2_ssh_key,
                "sourceSecurityGroupIds": access.source_security_groups,
            }))),
            "tags": group.tags,
        })),
        unread: &[],
    })
}

fn pod_identity_association(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let region = parameter(rendered, "region");
    let found: Vec<(&str, (&Cluster, &PodIdentityAssociation))> = inventory
        .eks
        .clusters
        .iter()
        .filter(|cluster| region.is_none_or(|region| cluster.region == region))
        .flat_map(|cluster| {
            let identified = cluster.pod_identities.iter().filter(|association| association.id == external_name);
            identified.map(move |association| (cluster.account.as_str(), (cluster, association)))
        })
        .collect();
    let (cluster, association) = reached(inventory, rendered, found)?;
    Some(Live {
        resource: association_resource(cluster, association),
        at_provider: known(json!({
            "id": association.id,
            "associationId": association.id,
            "associationArn": association.arn,
            "region": cluster.region,
            "clusterName": cluster.name,
            "namespace": association.namespace,
            "serviceAccount": association.service_account,
            "roleArn": association.role_arn,
            "disableSessionTags": association.disable_session_tags,
            "policy": association.policy,
            "targetRoleArn": association.target_role_arn,
            "tags": association.tags,
        })),
        unread: &[],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scan::core::{Disposition, MapCtx, Resource};
    use crate::commands::scan::domains::organization;
    use crate::commands::scan::verify::compare::{differences, Difference, Why};
    use crate::commands::scan::verify::testing::{demo, plan_of, under, Status};
    use std::collections::BTreeSet;

    const STOREFRONT: &str = "666666666666";
    const DATA: &str = "777777777777";
    const DEV: &str = "999999999999";

    /// What the synthesizers read of a rendered resource, with `parameters`
    /// next to its region.
    fn rendered_with(region: &str, provider_config: &str, parameters: Value) -> Value {
        let mut for_provider = json!({ "region": region });
        if let (Some(fields), Some(more)) = (for_provider.as_object_mut(), parameters.as_object()) {
            fields.extend(more.clone());
        }
        json!({
            "spec": {
                "forProvider": for_provider,
                "providerConfigRef": { "name": provider_config, "kind": "ProviderConfig" },
            },
        })
    }

    fn rendered(region: &str, provider_config: &str) -> Value {
        rendered_with(region, provider_config, json!({}))
    }

    fn kind(name: &str) -> &'static Kind {
        KINDS.iter().find(|kind| kind.kind == name).unwrap()
    }

    /// Where what a rendered `forProvider` states differs from the live
    /// resource, and why.
    fn differing(kind_name: &str, live: &Live, for_provider: Value) -> Vec<(String, Why)> {
        let found = differences(&for_provider, live, kind(kind_name).sets).into_iter();
        found.filter(|difference| !is_left_out(difference)).map(|difference| (difference.path, difference.why)).collect()
    }

    /// The fields `for_provider` leaves out that the provider would change,
    /// or that the scan does not know it would not.
    fn left_out(kind_name: &str, live: &Live, for_provider: Value) -> Vec<(String, Why)> {
        let found = differences(&for_provider, live, kind(kind_name).sets).into_iter();
        found.filter(is_left_out).map(|difference| (difference.path, difference.why)).collect()
    }

    fn is_left_out(difference: &Difference) -> bool {
        difference.why == Why::Unstated || (difference.why == Why::NotRead && difference.rendered.is_null())
    }

    fn at(path: &str, why: Why) -> (String, Why) {
        (format!("spec.forProvider.{path}"), why)
    }

    /// The provider config of the Foundation the demo scan generates that
    /// reaches `account`.
    fn provider_config(inventory: &Inventory, account: &str) -> Option<String> {
        let mut foundation = MapCtx::new("acme", "default", "default");
        organization::map(inventory, &mut foundation);
        foundation.provider_config_for(account)
    }

    // Whatever a synthesizer finds is the resource the ledger holds, name,
    // account and region included, and nothing the scan adopted is out of
    // the synthesizers' reach.
    #[test]
    fn every_live_resource_is_found_under_its_ledger_identity() {
        let result = demo();
        let inventory = &result.inventory;
        let mut found: Vec<Resource> = Vec::new();
        let mut find = |live: Option<Live>, what: String| {
            let live = live.unwrap_or_else(|| panic!("{what} is not found"));
            assert!(live.at_provider["id"].is_string(), "{what} has no id");
            found.push(live.resource);
        };

        for cluster in &inventory.eks.clusters {
            let Some(config) = provider_config(inventory, &cluster.account) else {
                // Not in the Foundation: no provider config reaches it.
                assert!(super::cluster(inventory, &cluster.name, &rendered(&cluster.region, "default")).is_none());
                continue;
            };
            let here = rendered(&cluster.region, &config);
            let name = &cluster.name;
            find(super::cluster(inventory, name, &here), format!("cluster {name}"));
            for addon in &cluster.addons {
                let id = format!("{name}:{}", addon.name);
                find(super::addon(inventory, &id, &here), format!("add-on {id}"));
            }
            for entry in &cluster.access_entries {
                let id = format!("{name}:{}", entry.principal_arn);
                find(access_entry(inventory, &id, &here), format!("access entry {id}"));
                for policy in entry.policies.iter().flatten() {
                    let id = format!("{name}#{}#{}", entry.principal_arn, policy.policy_arn);
                    find(access_policy_association(inventory, &id, &here), format!("access policy {id}"));
                }
            }
            for group in &cluster.nodegroups {
                let of_cluster = rendered_with(&cluster.region, &config, json!({ "clusterName": name }));
                find(node_group(inventory, &group.name, &of_cluster), format!("node group {name}/{}", group.name));
            }
            for association in &cluster.pod_identities {
                find(
                    pod_identity_association(inventory, &association.id, &here),
                    format!("association {}", association.id),
                );
            }
        }
        for policy in &inventory.eks.policies {
            let Some(config) = provider_config(inventory, &policy.account) else { continue };
            // The provider reads the ARN it builds from the path the resource sets.
            let here = rendered_with("", &config, json!({ "path": policy.path }));
            find(super::policy(inventory, &policy.name, &here), format!("policy {}", policy.name));
        }
        for role in &inventory.eks.roles {
            let Some(config) = provider_config(inventory, &role.account) else { continue };
            let here = rendered("", &config);
            find(super::role(inventory, &role.name, &here), format!("role {}", role.name));
            for policy in role.attached_policies.iter().flatten() {
                let id = format!("{}/{policy}", role.name);
                find(role_policy_attachment(inventory, &id, &here), format!("attachment {id}"));
            }
        }
        for provider in &inventory.eks.oidc_providers {
            find(oidc_provider(inventory, &provider.arn, &Value::Null), format!("provider {}", provider.arn));
        }
        for key in &inventory.eks.keys {
            let Some(config) = provider_config(inventory, &key.account) else { continue };
            let here = rendered(&key.region, &config);
            find(super::key(inventory, &key.id, &here), format!("key {}", key.id));
            for alias in key.aliases.iter().flatten() {
                find(super::alias(inventory, alias, &here), format!("alias {alias}"));
            }
        }

        let ledger: Vec<&Resource> = result.ledger.entries.iter().map(|entry| &entry.resource).collect();
        for resource in &found {
            assert!(ledger.contains(&resource), "{resource:?} is not what the ledger holds");
        }
        let kinds: BTreeSet<&str> = KINDS.iter().map(|kind| kind.ledger).collect();
        let mut adopted = 0;
        for entry in &result.ledger.entries {
            if kinds.contains(entry.resource.kind.as_str()) && matches!(entry.disposition, Disposition::Adopted { .. }) {
                assert!(found.contains(&entry.resource), "adopted and out of reach: {:?}", entry.resource);
                adopted += 1;
            }
        }
        assert_eq!(adopted, 74);
    }

    #[test]
    fn a_cluster_and_what_it_owns_are_synthesized_from_the_inventory() {
        let result = demo();
        let inventory = &result.inventory;
        let ireland = rendered("eu-west-1", "data-prod");

        let data = cluster(inventory, "data", &ireland).expect("the data cluster");
        assert_eq!(data.resource.id, "arn:aws:eks:eu-west-1:777777777777:cluster/data");
        assert_eq!(
            (data.resource.account.as_deref(), data.resource.region.as_deref()),
            (Some(DATA), Some("eu-west-1"))
        );
        let observed = &data.at_provider;
        assert_eq!(observed["id"], "data");
        assert_eq!(observed["status"], "ACTIVE");
        assert_eq!(observed["version"], "1.32");
        assert_eq!(observed["roleArn"], "arn:aws:iam::777777777777:role/data-controlplane");
        // What the compositions wait for before they render the rest.
        assert!(observed["endpoint"].as_str().unwrap().starts_with("https://"));
        let issuer = observed["identity"][0]["oidc"][0]["issuer"].as_str().unwrap();
        assert!(issuer.starts_with("https://oidc.eks.eu-west-1.amazonaws.com/id/"));
        assert!(observed["vpcConfig"]["clusterSecurityGroupId"].as_str().unwrap().starts_with("sg-"));
        // Whether the creator was made admin is never reported by EKS.
        assert_eq!(observed["accessConfig"], json!({ "authenticationMode": "API" }));
        assert_eq!(observed["vpcConfig"]["endpointPublicAccess"], false);
        assert_eq!(observed["vpcConfig"]["endpointPrivateAccess"], true);
        assert_eq!(observed["vpcConfig"]["subnetIds"].as_array().unwrap().len(), 3);
        assert_eq!(
            observed["encryptionConfig"],
            json!({
                "provider": { "keyArn": "arn:aws:kms:eu-west-1:777777777777:key/9f8e7d6c-5b4a-4c3d-9e2f-1a0b9c8d7e6f" },
                "resources": ["secrets"],
            })
        );
        assert_eq!(observed["kubernetesNetworkConfig"]["ipFamily"], "ipv4");
        // A block the answer has and is off is reported off; one it does not
        // have is not reported, as the provider reports none.
        assert_eq!(observed["kubernetesNetworkConfig"]["elasticLoadBalancing"], json!({ "enabled": false }));
        assert!(observed.get("computeConfig").is_none() && observed.get("storageConfig").is_none());
        let off = json!({ "computeConfig": { "enabled": false }, "kubernetesNetworkConfig": { "elasticLoadBalancing": { "enabled": false } } });
        assert_eq!(
            differing("Cluster", &data, off),
            [at("computeConfig.enabled", Why::NoLiveValue)]
        );
        // The provider's own tags are live tags like any other.
        assert_eq!(observed["tags"]["crossplane-name"], "data");
        // No API returns it, so there is nothing to report.
        assert!(observed.get("bootstrapSelfManagedAddons").is_none());

        let storefront = cluster(inventory, "storefront", &rendered("us-east-1", "storefront-prod")).expect("the Auto Mode cluster");
        assert_eq!(
            storefront.at_provider["computeConfig"],
            json!({
                "enabled": true,
                "nodePools": ["general-purpose"],
                "nodeRoleArn": "arn:aws:iam::666666666666:role/storefront-node",
            })
        );
        assert_eq!(storefront.at_provider["storageConfig"], json!({ "blockStorage": { "enabled": true } }));
        assert_eq!(storefront.at_provider["kubernetesNetworkConfig"]["elasticLoadBalancing"], json!({ "enabled": true }));

        // By name, in the region it renders and the account its provider config reaches.
        assert!(cluster(inventory, "data", &rendered("us-east-1", "data-prod")).is_none());
        assert!(cluster(inventory, "data", &rendered("eu-west-1", "dev")).is_none());
        assert!(cluster(inventory, "arn:aws:eks:eu-west-1:777777777777:cluster/data", &ireland).is_none());

        let cni = addon(inventory, "data:vpc-cni", &ireland).expect("an add-on");
        assert_eq!(cni.resource.kind, "eks:addon");
        assert_eq!(
            cni.at_provider,
            json!({
                "id": "data:vpc-cni",
                "arn": "arn:aws:eks:eu-west-1:777777777777:addon/data/vpc-cni/5ac8b1c2-demo",
                "region": "eu-west-1",
                "clusterName": "data",
                "addonName": "vpc-cni",
                "addonVersion": "v1.19.5-eksbuild.1",
                "configurationValues": "{\"env\":{\"ENABLE_PREFIX_DELEGATION\":\"true\"}}",
                "podIdentityAssociation": [
                    { "roleArn": "arn:aws:iam::777777777777:role/data-vpc-cni", "serviceAccount": "aws-node" },
                ],
                "tags": {
                    "Name": "data-vpc-cni",
                    "cost-center": "data-platform",
                    "environment": "prod",
                    "hops.ops.com.ai/ekscluster": "data",
                    "hops.ops.com.ai/managed": "true",
                },
            })
        );
        let ebs = addon(inventory, "data:aws-ebs-csi-driver", &ireland).expect("the add-on with a role");
        assert_eq!(ebs.at_provider["serviceAccountRoleArn"], "arn:aws:iam::777777777777:role/data-ebs-csi");
        assert_eq!(ebs.at_provider["podIdentityAssociation"], json!([]));
        assert!(cni.unread.is_empty() && ebs.unread.is_empty());
        // By the add-on's own name, not the package's name for it.
        assert!(addon(inventory, "data:ebs-csi", &ireland).is_none());
        assert!(addon(inventory, "data", &ireland).is_none());
        assert!(addon(inventory, "storefront:vpc-cni", &ireland).is_none());

        let node = "data:arn:aws:iam::777777777777:role/data-node";
        let entry = access_entry(inventory, node, &ireland).expect("the node access entry");
        assert_eq!(entry.resource.kind, "eks:access-entry");
        assert_eq!(entry.at_provider["id"], node);
        assert_eq!(entry.at_provider["principalArn"], "arn:aws:iam::777777777777:role/data-node");
        assert_eq!(entry.at_provider["type"], "EC2_LINUX");
        assert_eq!(entry.at_provider["kubernetesGroups"], json!([]));
        assert_eq!(entry.at_provider["tags"], json!({}));
        assert!(access_entry(inventory, "data:arn:aws:iam::777777777777:role/nobody", &ireland).is_none());

        let virginia = rendered("us-east-1", "storefront-prod");
        let developer = "arn:aws:iam::666666666666:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Developer_0a9b8c7d6e5f4a3b";
        let edit = format!("storefront#{developer}#arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy");
        let policy = access_policy_association(inventory, &edit, &virginia).expect("an associated access policy");
        // An association is accounted for by its access entry.
        assert_eq!(policy.resource, access_entry(inventory, &format!("storefront:{developer}"), &virginia).unwrap().resource);
        assert_eq!(
            policy.at_provider,
            json!({
                "id": edit,
                "region": "us-east-1",
                "clusterName": "storefront",
                "principalArn": developer,
                "policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy",
                "accessScope": { "type": "namespace", "namespaces": ["storefront", "checkout"] },
            })
        );
        let view = format!("storefront#{developer}#arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy");
        assert!(access_policy_association(inventory, &view, &virginia).is_none());
        assert!(access_policy_association(inventory, &format!("{edit}#more"), &virginia).is_none());
        assert!(access_policy_association(inventory, &format!("storefront:{developer}"), &virginia).is_none());

        let checkout = pod_identity_association(inventory, "a-0storefront1checkout", &virginia).expect("the association");
        assert_eq!(checkout.resource.kind, "eks:pod-identity-association");
        assert_eq!(
            checkout.at_provider,
            json!({
                "id": "a-0storefront1checkout",
                "associationId": "a-0storefront1checkout",
                "associationArn": "arn:aws:eks:us-east-1:666666666666:podidentityassociation/storefront/a-0storefront1checkout",
                "region": "us-east-1",
                "clusterName": "storefront",
                "namespace": "storefront",
                "serviceAccount": "checkout",
                "roleArn": "arn:aws:iam::666666666666:role/storefront-checkout",
                "disableSessionTags": true,
                "policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"dynamodb:*\",\"sts:AssumeRole\"],\"Resource\":\"*\"}]}",
                "targetRoleArn": "arn:aws:iam::777777777777:role/orders-reader",
                "tags": { "team": "storefront" },
            })
        );
        assert!(pod_identity_association(inventory, "a-0storefront1checkout", &ireland).is_none());
        assert!(pod_identity_association(inventory, "a-gone", &virginia).is_none());
    }

    #[test]
    fn a_node_group_is_found_by_its_name_in_the_cluster_it_renders() {
        let mut result = demo();
        let of = |cluster: &str| rendered_with("eu-west-1", "data-prod", json!({ "clusterName": cluster }));

        let workers = node_group(&result.inventory, "workers", &of("data")).expect("the node group");
        assert_eq!(workers.resource.kind, "eks:nodegroup");
        assert_eq!(workers.resource.name.as_deref(), Some("data/workers"));
        let observed = &workers.at_provider;
        assert_eq!(observed["id"], "data:workers");
        assert_eq!(observed["scalingConfig"], json!({ "minSize": 2, "desiredSize": 3, "maxSize": 6 }));
        assert_eq!(observed["nodeRoleArn"], "arn:aws:iam::777777777777:role/data-node");
        assert_eq!(observed["labels"], json!({ "workload": "general" }));
        assert_eq!(observed["updateConfig"], json!({ "maxUnavailable": 1, "updateStrategy": "DEFAULT" }));
        assert!(workers.unread.is_empty());
        assert_eq!(observed["diskSize"], 20);
        // Nothing the node group does not have.
        assert!(observed.get("launchTemplate").is_none() && observed.get("remoteAccess").is_none());
        let batch = node_group(&result.inventory, "Spot_Batch", &of("data")).expect("the console's node group");
        assert_eq!(
            batch.at_provider["taint"],
            json!([{ "key": "dedicated", "value": "batch", "effect": "NO_SCHEDULE" }])
        );
        // By its own name, not the id Terraform gives it.
        assert!(node_group(&result.inventory, "data:workers", &of("data")).is_none());
        assert!(node_group(&result.inventory, "workers", &of("storefront")).is_none());

        let gpu = node_group(&result.inventory, "gpu", &rendered_with("eu-west-1", "dev", json!({ "clusterName": "dev" })));
        assert_eq!(
            gpu.expect("a node group with a launch template").at_provider["launchTemplate"],
            json!({ "id": "lt-0d3v9pu0000000001", "name": "dev-gpu", "version": "4" })
        );

        // A second cluster of the account and region with a node group of the same name.
        let mut twin = result.inventory.eks.clusters.iter().find(|cluster| cluster.name == "data").unwrap().clone();
        twin.name = "data-2".to_string();
        twin.nodegroups[0].arn = "arn:aws:eks:eu-west-1:777777777777:nodegroup/data-2/workers/1".to_string();
        result.inventory.eks.clusters.push(twin);
        let inventory = &result.inventory;
        assert_eq!(node_group(inventory, "workers", &of("data")).unwrap().at_provider["id"], "data:workers");
        assert_eq!(node_group(inventory, "workers", &of("data-2")).unwrap().at_provider["id"], "data-2:workers");
        // Without a cluster the name says nothing.
        assert!(node_group(inventory, "workers", &rendered("eu-west-1", "data-prod")).is_none());
    }

    #[test]
    fn roles_keys_and_the_oidc_provider_are_synthesized_from_the_inventory() {
        let result = demo();
        let inventory = &result.inventory;
        let storefront = rendered("us-east-1", "storefront-prod");
        let data = rendered("eu-west-1", "data-prod");

        let checkout = role(inventory, "storefront-checkout", &storefront).expect("the pod identity role");
        assert_eq!(checkout.resource.id, "arn:aws:iam::666666666666:role/storefront-checkout");
        assert_eq!(checkout.resource.account.as_deref(), Some(STOREFRONT));
        let observed = &checkout.at_provider;
        assert_eq!(observed["id"], "storefront-checkout");
        assert_eq!(observed["arn"], "arn:aws:iam::666666666666:role/storefront-checkout");
        assert_eq!(observed["managedPolicyArns"], json!(["arn:aws:iam::aws:policy/AmazonSQSFullAccess"]));
        // Policy documents as the provider reports them: JSON text.
        let trust: Value = serde_json::from_str(observed["assumeRolePolicy"].as_str().unwrap()).unwrap();
        assert_eq!(trust["Statement"][0]["Principal"]["Service"], "pods.eks.amazonaws.com");
        assert_eq!(observed["inlinePolicy"][0]["name"], "orders-table");
        let inline: Value = serde_json::from_str(observed["inlinePolicy"][0]["policy"].as_str().unwrap()).unwrap();
        assert_eq!(inline["Statement"][0]["Resource"], "arn:aws:dynamodb:us-east-1:666666666666:table/orders");
        assert_eq!(observed["tags"]["hops.ops.com.ai/podidentity"], "checkout");
        assert!(observed.get("permissionsBoundary").is_none());
        assert!(observed.get("description").is_none());
        assert_eq!(observed["maxSessionDuration"], 3600);
        assert!(checkout.unread.is_empty());
        // The inline policies of every role are read; this one has none.
        let node = role(inventory, "data-node", &data).expect("a node role");
        assert_eq!(node.at_provider["inlinePolicy"], json!([]));
        assert!(node.unread.is_empty());
        // By name, not ARN, in the account the provider config reaches.
        assert!(role(inventory, "arn:aws:iam::666666666666:role/storefront-checkout", &storefront).is_none());
        assert!(role(inventory, "storefront-checkout", &data).is_none());

        let ssm = "data-node/arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore";
        let attachment = role_policy_attachment(inventory, ssm, &data).expect("an attachment");
        // An attachment is accounted for by its role.
        assert_eq!(attachment.resource, node.resource);
        assert_eq!(
            attachment.at_provider,
            json!({ "id": ssm, "role": "data-node", "policyArn": "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore" })
        );
        // The policy the role's IRSA renders: found by name, known by its ARN.
        let csi = policy(inventory, "data-ebs-csi", &data).expect("a customer managed policy");
        assert_eq!(csi.resource.kind, "iam:policy");
        assert_eq!(csi.resource.id, "arn:aws:iam::777777777777:policy/data-ebs-csi");
        assert_eq!(csi.at_provider["id"], csi.resource.id);
        assert_eq!(csi.at_provider["arn"], csi.resource.id);
        assert_eq!(csi.at_provider["path"], "/");
        assert_eq!(csi.at_provider["tags"]["hops.ops.com.ai/irsa"], "data-ebs-csi");
        let document: Value = serde_json::from_str(csi.at_provider["policy"].as_str().unwrap()).unwrap();
        assert_eq!(document["Statement"][0]["Action"].as_array().unwrap().len(), 15);
        assert!(csi.at_provider.get("description").is_none());
        assert!(policy(inventory, &csi.resource.id, &data).is_none());
        assert!(policy(inventory, "data-ebs-csi", &storefront).is_none());
        assert!(policy(inventory, "AmazonEKSClusterPolicy", &data).is_none());
        // Under another path the provider would read another ARN.
        let elsewhere = rendered_with("eu-west-1", "data-prod", json!({ "path": "/team/" }));
        assert!(policy(inventory, "data-ebs-csi", &elsewhere).is_none());
        // A policy under a path is found only by a resource that sets it.
        let dev = |parameters: Value| rendered_with("eu-west-1", "dev", parameters);
        assert!(policy(inventory, "dev-ebs-kms", &dev(json!({}))).is_none());
        let kms = policy(inventory, "dev-ebs-kms", &dev(json!({ "path": "/platform/" }))).expect("a policy under a path");
        assert_eq!(kms.at_provider["arn"], "arn:aws:iam::999999999999:policy/platform/dev-ebs-kms");
        assert_eq!(kms.at_provider["path"], "/platform/");
        // A role is found by name whatever its path, and reports the path.
        let under_path = role(inventory, "dev-eks-cluster", &dev(json!({}))).expect("a role under a path");
        assert_eq!(under_path.at_provider["arn"], "arn:aws:iam::999999999999:role/platform/dev-eks-cluster");
        assert_eq!(under_path.at_provider["path"], "/platform/");
        assert_eq!(node.at_provider["path"], "/");
        let stated = json!({ "path": "/platform/", "tags": {} });
        assert_eq!(differing("Role", &under_path, stated), Vec::<(String, Why)>::new());
        assert_eq!(differing("Role", &under_path, json!({ "path": "/" })), [at("path", Why::Differs)]);
        // CloudFormation's tag on a role eksctl made is not a spec's to state.
        let eksctl = role(inventory, "dev-eks-nodes", &dev(json!({}))).expect("a role eksctl made");
        assert_eq!(eksctl.at_provider["tags"]["aws:cloudformation:stack-name"], "eksctl-dev-nodegroup-gpu");
        assert_eq!(differing("Role", &eksctl, json!({ "tags": {} })), Vec::<(String, Why)>::new());

        let absent = "data-controlplane/arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore";
        assert!(role_policy_attachment(inventory, absent, &data).is_none());
        assert!(role_policy_attachment(inventory, "data-node", &data).is_none());

        let id = "9f8e7d6c-5b4a-4c3d-9e2f-1a0b9c8d7e6f";
        let secrets = key(inventory, id, &data).expect("the key");
        assert_eq!(secrets.resource.id, format!("arn:aws:kms:eu-west-1:777777777777:key/{id}"));
        assert_eq!(secrets.at_provider["id"], id);
        assert_eq!(secrets.at_provider["keyId"], id);
        assert_eq!(secrets.at_provider["arn"], secrets.resource.id);
        assert_eq!(secrets.at_provider["description"], "Encryption key for EKS secrets in cluster data");
        assert_eq!(secrets.at_provider["tags"]["Name"], "data-secrets");
        // No API returns the deletion window of a key that is not being deleted.
        assert!(secrets.at_provider.get("deletionWindowInDays").is_none());
        assert!(key(inventory, id, &rendered("us-east-1", "data-prod")).is_none());
        assert!(key(inventory, &secrets.resource.id, &data).is_none());

        // With or without the prefix, as the provider takes it.
        for name in ["data-secrets", "alias/data-secrets", "data-platform"] {
            let alias = alias(inventory, name, &data).expect("an alias");
            // An alias is accounted for by its key.
            assert_eq!(alias.resource, secrets.resource);
            assert_eq!(alias.at_provider["targetKeyId"], id);
            assert_eq!(alias.at_provider["targetKeyArn"], secrets.resource.id);
        }
        let named = alias(inventory, "data-secrets", &data).unwrap();
        assert_eq!(named.at_provider["id"], "alias/data-secrets");
        assert_eq!(named.at_provider["arn"], "arn:aws:kms:eu-west-1:777777777777:alias/data-secrets");
        assert!(alias(inventory, "storefront-secrets", &data).is_none());

        let arn = &inventory.eks.oidc_providers.iter().find(|provider| provider.account == DATA).unwrap().arn;
        let provider = oidc_provider(inventory, arn, &data).expect("the OIDC provider");
        assert_eq!(provider.resource.kind, "iam:oidc-provider");
        assert_eq!(provider.at_provider["id"], *arn);
        // The cluster names its issuer with the scheme; IAM returns the
        // provider's URL without, and so does the provider.
        let issuer = cluster(inventory, "data", &data).unwrap().at_provider["identity"][0]["oidc"][0]["issuer"].clone();
        let issuer = issuer.as_str().unwrap();
        assert!(issuer.starts_with("https://oidc.eks.eu-west-1.amazonaws.com/id/"));
        assert_eq!(provider.at_provider["url"], issuer.trim_start_matches("https://"));
        assert_eq!(provider.at_provider["clientIdList"], json!(["sts.amazonaws.com"]));
        assert_eq!(provider.at_provider["thumbprintList"], json!(["9e99a48a9960b14926bb7f3b02e22da2b0ab7280"]));
        assert!(oidc_provider(inventory, issuer, &data).is_none());
    }

    #[test]
    fn a_name_in_several_accounts_is_found_in_the_one_the_provider_config_reaches() {
        let mut result = demo();
        let eks = &mut result.inventory.eks;
        // The storefront cluster, its roles and its key again in Dev and in the management account.
        for account in [DEV, "111111111111"] {
            let moved = |text: &str| text.replace(STOREFRONT, account);
            let mut cluster = eks.clusters.iter().find(|cluster| cluster.name == "storefront").unwrap().clone();
            cluster.account = account.to_string();
            cluster.arn = moved(&cluster.arn);
            eks.clusters.push(cluster);
            for mut role in eks.roles.clone().into_iter().filter(|role| role.account == STOREFRONT) {
                role.account = account.to_string();
                role.arn = moved(&role.arn);
                eks.roles.push(role);
            }
            let mut key = eks.keys.iter().find(|key| key.account == STOREFRONT).unwrap().clone();
            key.account = account.to_string();
            key.arn = moved(&key.arn);
            eks.keys.push(key);
        }
        // A cluster in Partner Lab, which is not in the Foundation.
        let mut lab = eks.clusters[0].clone();
        (lab.account, lab.name) = ("151515151515".to_string(), "lab".to_string());
        let lab_region = lab.region.clone();
        eks.clusters.push(lab);
        let inventory = &result.inventory;
        let account = |live: Option<Live>| live.and_then(|live| live.resource.account);
        let key_id = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";

        for (config, expected) in [
            ("storefront-prod", STOREFRONT),
            ("dev", DEV),
            // Any other name is the Foundation's own, which reaches the management account.
            ("default", "111111111111"),
            ("org-root", "111111111111"),
        ] {
            let here = rendered("us-east-1", config);
            assert_eq!(account(cluster(inventory, "storefront", &here)).as_deref(), Some(expected), "{config}");
            assert_eq!(account(role(inventory, "storefront-node", &here)).as_deref(), Some(expected), "{config}");
            assert_eq!(account(key(inventory, key_id, &here)).as_deref(), Some(expected), "{config}");
            assert_eq!(account(alias(inventory, "storefront-secrets", &here)).as_deref(), Some(expected), "{config}");
            let attached = "storefront-node/arn:aws:iam::aws:policy/AmazonEKSWorkerNodeMinimalPolicy";
            assert_eq!(account(role_policy_attachment(inventory, attached, &here)).as_deref(), Some(expected));
            let association = pod_identity_association(inventory, "a-0storefront1checkout", &here);
            assert_eq!(account(association).as_deref(), Some(expected), "{config}");
        }
        // A provider config that reaches an account without the resource imports nothing.
        assert!(cluster(inventory, "storefront", &rendered("us-east-1", "data-prod")).is_none());
        // With no provider config a name three accounts have names none of them,
        assert!(cluster(inventory, "storefront", &json!({ "spec": { "forProvider": { "region": "us-east-1" } } })).is_none());
        assert!(role(inventory, "storefront-node", &Value::Null).is_none());
        // and a name one account has names that one.
        assert_eq!(account(role(inventory, "data-node", &Value::Null)).as_deref(), Some(DATA));
        // Legacy App is in the Foundation, whether or not its cluster fits.
        assert_eq!(account(cluster(inventory, "legacy", &rendered("us-east-1", "legacy-app"))).as_deref(), Some("131313131313"));
        // Partner Lab is not: no provider config reaches its cluster.
        assert!(cluster(inventory, "lab", &rendered(&lab_region, "partner-lab")).is_none());
        assert!(cluster(inventory, "lab", &rendered(&lab_region, "default")).is_none());
    }

    #[test]
    fn what_the_scan_could_not_read_is_not_made_up() {
        let mut result = demo();
        let eks = &mut result.inventory.eks;
        let data = rendered("eu-west-1", "data-prod");
        for role in eks.roles.iter_mut().filter(|role| role.name == "data-node") {
            role.attached_policies = None;
            role.trust_policy = Value::Null;
        }
        for role in eks.roles.iter_mut().filter(|role| role.name == "data-controlplane") {
            role.inline_policies = None;
        }
        for key in eks.keys.iter_mut().filter(|key| key.account == DATA) {
            key.aliases = None;
            key.tags = None;
            key.rotation = None;
        }
        for policy in eks.policies.iter_mut().filter(|policy| policy.account == DATA) {
            policy.document = None;
        }
        for cluster in eks.clusters.iter_mut().filter(|cluster| cluster.name == "data") {
            cluster.endpoint_public_access = None;
            cluster.encryption.clear();
            cluster.pod_identities.clear();
            for entry in &mut cluster.access_entries {
                entry.policies = None;
            }
        }
        let inventory = &result.inventory;

        let node = role(inventory, "data-node", &data).expect("the role is still there");
        assert!(node.at_provider.get("managedPolicyArns").is_none());
        assert!(node.at_provider.get("assumeRolePolicy").is_none());
        assert_eq!(node.unread, ["managedPolicyArns"]);
        let control_plane = role(inventory, "data-controlplane", &data).expect("the role is still there");
        assert!(control_plane.at_provider.get("inlinePolicy").is_none());
        assert_eq!(control_plane.unread, ["inlinePolicy"]);
        let attached = "data-node/arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy";
        assert!(role_policy_attachment(inventory, attached, &data).is_none());

        let csi = policy(inventory, "data-ebs-csi", &data).expect("the policy is still there");
        assert!(csi.at_provider.get("policy").is_none());
        assert_eq!(csi.unread, ["policy"]);

        let secrets = key(inventory, "9f8e7d6c-5b4a-4c3d-9e2f-1a0b9c8d7e6f", &data).expect("the key is still there");
        assert!(secrets.at_provider.get("tags").is_none());
        assert!(secrets.at_provider.get("enableKeyRotation").is_none());
        assert_eq!(secrets.unread, ["enableKeyRotation", "tags"]);
        let silent = left_out("Key", &secrets, json!({}));
        assert_eq!(silent, [at("enableKeyRotation", Why::NotRead), at("tags", Why::NotRead)]);
        assert!(alias(inventory, "data-secrets", &data).is_none());

        // The add-on names an association; what it is was not read.
        let cni = addon(inventory, "data:vpc-cni", &data).expect("the add-on is still there");
        assert!(cni.at_provider.get("podIdentityAssociation").is_none());
        assert_eq!(cni.unread, ["podIdentityAssociation"]);
        let kube_proxy = addon(inventory, "data:kube-proxy", &data).expect("an add-on without associations");
        assert!(kube_proxy.unread.is_empty());

        let observed = cluster(inventory, "data", &data).unwrap().at_provider;
        assert_eq!(observed["accessConfig"], json!({ "authenticationMode": "API" }));
        assert!(observed["vpcConfig"].get("endpointPublicAccess").is_none());
        assert!(observed.get("encryptionConfig").is_none());
        let admin = "arn:aws:iam::777777777777:role/platform-admin";
        assert!(access_entry(inventory, &format!("data:{admin}"), &data).is_some());
        let policy = format!("data#{admin}#arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy");
        assert!(access_policy_association(inventory, &policy, &data).is_none());

        // No EKS inventory at all.
        let empty = Inventory::default();
        for known in KINDS {
            assert!((known.live)(&empty, "data", &data).is_none(), "{}", known.kind);
            assert!((known.live)(&empty, "", &Value::Null).is_none(), "{}", known.kind);
        }
    }

    // What each package renders for a resource Hops created, next to the
    // live resource: nothing it states differs, and what it leaves out is
    // named. The packages' fixed values that no API returns are not
    // compared, policy documents are read as documents, and the provider's
    // own tags on the demo cluster are not a composition's to set.
    #[test]
    fn the_comparison_reads_the_synthesized_values_the_way_the_templates_set_them() {
        let result = demo();
        let inventory = &result.inventory;
        let data = rendered("eu-west-1", "data-prod");
        let hops_tags = |name: &str| {
            json!({
                "Name": name,
                "cost-center": "data-platform",
                "environment": "prod",
                "hops.ops.com.ai/ekscluster": "data",
                "hops.ops.com.ai/managed": "true",
            })
        };
        let none: Vec<(String, Why)> = Vec::new();

        // eks-cluster 50-cluster, with the subnets in another order than live.
        let live = cluster(inventory, "data", &data).unwrap();
        let mut subnets = live.at_provider["vpcConfig"]["subnetIds"].as_array().unwrap().clone();
        subnets.reverse();
        let for_provider = json!({
            "accessConfig": { "authenticationMode": "API", "bootstrapClusterCreatorAdminPermissions": true },
            "bootstrapSelfManagedAddons": false,
            "encryptionConfig": {
                "provider": { "keyArn": "arn:aws:kms:eu-west-1:777777777777:key/9f8e7d6c-5b4a-4c3d-9e2f-1a0b9c8d7e6f" },
                "resources": ["secrets"],
            },
            "kubernetesNetworkConfig": { "ipFamily": "ipv4" },
            "region": "eu-west-1",
            "tags": hops_tags("data"),
            "version": "1.32",
            "vpcConfig": { "endpointPrivateAccess": true, "endpointPublicAccess": false, "subnetIds": subnets },
        });
        assert!(live.at_provider["tags"]["crossplane-name"].is_string(), "the demo cluster carries the provider's tags");
        assert_eq!(differing("Cluster", &live, for_provider.clone()), none);
        // What the template has no word for and this cluster has; it has no
        // `outpostConfig`, and nothing is said of that.
        let sorted = |mut found: Vec<(String, Why)>| {
            found.sort_by(|a, b| a.0.cmp(&b.0));
            found
        };
        assert_eq!(
            sorted(left_out("Cluster", &live, for_provider)),
            ["enabledClusterLogTypes", "remoteNetworkConfig", "vpcConfig.securityGroupIds", "zonalShiftConfig"]
                .map(|field| at(field, Why::Unstated))
        );

        // auto-eks-cluster 50-cluster.
        let live = cluster(inventory, "storefront", &rendered("us-east-1", "storefront-prod")).unwrap();
        let for_provider = json!({
            "accessConfig": { "authenticationMode": "API", "bootstrapClusterCreatorAdminPermissions": true },
            "bootstrapSelfManagedAddons": false,
            "computeConfig": {
                "enabled": true,
                "nodePools": ["general-purpose"],
                "nodeRoleArn": "arn:aws:iam::666666666666:role/storefront-node",
            },
            "kubernetesNetworkConfig": { "elasticLoadBalancing": { "enabled": true } },
            "storageConfig": { "blockStorage": { "enabled": true } },
            "region": "us-east-1",
            "version": "1.33",
            "vpcConfig": { "endpointPrivateAccess": true, "endpointPublicAccess": true },
        });
        assert_eq!(differing("Cluster", &live, for_provider.clone()), none);
        assert_eq!(
            sorted(left_out("Cluster", &live, for_provider)),
            ["enabledClusterLogTypes", "encryptionConfig", "tags", "zonalShiftConfig"].map(|field| at(field, Why::Unstated))
        );

        // eks-cluster 85-addons.
        let live = addon(inventory, "data:vpc-cni", &data).unwrap();
        let for_provider = json!({
            "addonName": "vpc-cni",
            "addonVersion": "v1.19.5-eksbuild.1",
            "clusterName": "data",
            "configurationValues": "{\"env\":{\"ENABLE_PREFIX_DELEGATION\":\"true\"}}",
            "region": "eu-west-1",
            "resolveConflictsOnCreate": "OVERWRITE",
            "resolveConflictsOnUpdate": "OVERWRITE",
            "tags": hops_tags("data-vpc-cni"),
        });
        assert_eq!(differing("Addon", &live, for_provider.clone()), none);
        assert_eq!(left_out("Addon", &live, for_provider), [at("podIdentityAssociation", Why::Unstated)]);

        // eks-cluster 40-kms: the key, and its alias once the reference is the key's id.
        let live = key(inventory, "9f8e7d6c-5b4a-4c3d-9e2f-1a0b9c8d7e6f", &data).unwrap();
        let for_provider = json!({
            "deletionWindowInDays": 7,
            "description": "Encryption key for EKS secrets in cluster data",
            "region": "eu-west-1",
            "tags": hops_tags("data-secrets"),
        });
        assert_eq!(differing("Key", &live, for_provider.clone()), none);
        assert_eq!(left_out("Key", &live, for_provider), none);
        let live = alias(inventory, "data-secrets", &data).unwrap();
        let for_provider = json!({ "region": "eu-west-1", "targetKeyId": "9f8e7d6c-5b4a-4c3d-9e2f-1a0b9c8d7e6f" });
        assert_eq!(differing("Alias", &live, for_provider), none);

        // eks-cluster 10-iam-roles: the same document, in the template's layout.
        let live = role(inventory, "data-controlplane", &data).unwrap();
        let template = "{\n  \"Version\": \"2012-10-17\",\n  \"Statement\": [\n    {\n      \"Effect\": \"Allow\",\n      \"Principal\": {\n        \"Service\": [\"eks.amazonaws.com\"]\n      },\n      \"Action\": [\"sts:AssumeRole\", \"sts:TagSession\"]\n    }\n  ]\n}\n";
        let for_provider = json!({ "assumeRolePolicy": template, "tags": hops_tags("data-controlplane") });
        assert_eq!(differing("Role", &live, for_provider.clone()), none);
        assert_eq!(left_out("Role", &live, for_provider), none);
        // Another principal is another document.
        let other = json!({ "assumeRolePolicy": template.replace("eks.amazonaws.com", "ec2.amazonaws.com") });
        assert_eq!(differing("Role", &live, other), [at("assumeRolePolicy", Why::Differs)]);
        // eks-cluster 30-iam-attachments, once its references are the role's name.
        let attached = "data-controlplane/arn:aws:iam::aws:policy/AmazonEKSClusterPolicy";
        let live = role_policy_attachment(inventory, attached, &data).unwrap();
        let for_provider = json!({ "policyArn": "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy", "role": "data-controlplane" });
        assert_eq!(differing("RolePolicyAttachment", &live, for_provider), none);

        // eks-cluster 70-oidc-irsa.
        let provider = inventory.eks.oidc_providers.iter().find(|provider| provider.account == DATA).unwrap();
        let live = oidc_provider(inventory, &provider.arn, &data).unwrap();
        let for_provider = json!({
            "clientIdList": ["sts.amazonaws.com"],
            "tags": hops_tags("data"),
            "thumbprintList": ["9e99a48a9960b14926bb7f3b02e22da2b0ab7280"],
            "url": format!("https://{}", provider.url),
        });
        // The URL differs by its scheme alone, which the provider's
        // `suppressOpenIDURL` does not count: the kind declares it.
        assert_eq!(live.at_provider["url"], provider.url);
        assert_eq!(differing("OpenIDConnectProvider", &live, for_provider.clone()), none);
        assert_eq!(
            differences(&for_provider, &live, &["clientIdList"]).into_iter().map(|found| found.path).collect::<Vec<_>>(),
            ["spec.forProvider.url"]
        );
        let elsewhere = json!({ "url": format!("https://{}", provider.url.replace("eu-west-1", "us-east-1")) });
        assert_eq!(differing("OpenIDConnectProvider", &live, elsewhere), [at("url", Why::Differs)]);

        // eks-cluster 60-access: an entry the spec lists, and the node role's once its reference is the ARN.
        let admin = "arn:aws:iam::777777777777:role/platform-admin";
        let live = access_entry(inventory, &format!("data:{admin}"), &data).unwrap();
        let for_provider = json!({ "clusterName": "data", "principalArn": admin, "region": "eu-west-1", "type": "STANDARD" });
        assert_eq!(differing("AccessEntry", &live, for_provider), none);
        let live = access_entry(inventory, "data:arn:aws:iam::777777777777:role/data-node", &data).unwrap();
        let for_provider = json!({
            "clusterName": "data",
            "principalArn": "arn:aws:iam::777777777777:role/data-node",
            "region": "eu-west-1",
            "type": "EC2_LINUX",
        });
        assert_eq!(differing("AccessEntry", &live, for_provider), none);
        // auto-eks-cluster 60-access, with the namespaces in another order than live.
        let virginia = rendered("us-east-1", "storefront-prod");
        let developer = "arn:aws:iam::666666666666:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Developer_0a9b8c7d6e5f4a3b";
        let edit = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy";
        let live = access_policy_association(inventory, &format!("storefront#{developer}#{edit}"), &virginia).unwrap();
        let for_provider = |namespaces: Value| {
            json!({
                "accessScope": { "type": "namespace", "namespaces": namespaces },
                "clusterName": "storefront",
                "policyArn": edit,
                "principalArn": developer,
                "region": "us-east-1",
            })
        };
        assert_eq!(differing("AccessPolicyAssociation", &live, for_provider(json!(["checkout", "storefront"]))), none);
        assert_eq!(
            differing("AccessPolicyAssociation", &live, for_provider(json!(["checkout"]))),
            [at("accessScope.namespaces", Why::Differs)]
        );

        // eks-node-group 300-node-group.
        let of_dev = rendered_with("eu-west-1", "dev", json!({ "clusterName": "dev" }));
        let live = node_group(inventory, "general", &of_dev).unwrap();
        let mut subnets = live.at_provider["subnetIds"].as_array().unwrap().clone();
        subnets.reverse();
        let for_provider = json!({
            "region": "eu-west-1",
            "clusterName": "dev",
            "subnetIds": subnets,
            "capacityType": "ON_DEMAND",
            "nodeRoleArn": "arn:aws:iam::999999999999:role/dev-general-node",
            "scalingConfig": { "minSize": 2, "desiredSize": 3, "maxSize": 6 },
            "instanceTypes": ["t3.large"],
            "updateConfig": { "maxUnavailable": 1 },
            "amiType": "AL2023_x86_64_STANDARD",
            "releaseVersion": "1.31.7-20250519",
            "diskSize": 20,
            "tags": { "Name": "general", "hops.ops.com.ai/eksnodegroup": "dev-general", "hops.ops.com.ai/managed": "true" },
        });
        assert_eq!(differing("NodeGroup", &live, for_provider.clone()), none);
        // A node group Hops did not create has none of those tags: the tags
        // a package would write differ, the empty map an import states does not.
        let live = node_group(inventory, "gpu", &of_dev).unwrap();
        let stamped: Vec<String> = differing("NodeGroup", &live, json!({ "tags": for_provider["tags"] }))
            .into_iter()
            .map(|(path, _)| path)
            .collect();
        assert_eq!(stamped.len(), 3, "{stamped:?}");
        assert!(stamped.iter().all(|path| path.starts_with("spec.forProvider.tags")), "{stamped:?}");
        assert_eq!(differing("NodeGroup", &live, json!({ "tags": {} })), none);

        // pod-identity 200-pod-identity-association, once its selector is the role's ARN.
        let live = pod_identity_association(inventory, "a-0storefront1checkout", &virginia).unwrap();
        let for_provider = json!({
            "clusterName": "storefront",
            "namespace": "storefront",
            "region": "us-east-1",
            "roleArn": "arn:aws:iam::666666666666:role/storefront-checkout",
            "serviceAccount": "checkout",
        });
        assert_eq!(differing("PodIdentityAssociation", &live, for_provider), none);
    }

    // Every field the EKS templates have no word for, on a live resource of
    // the demo that has it: left out it is a difference, stated as it is
    // live it is none, stated otherwise it is one again.
    #[test]
    fn a_field_the_templates_do_not_write_is_a_difference_until_it_is_stated_right() {
        let mut result = demo();
        let eks = &mut result.inventory.eks;
        // What no demo resource has.
        for key in eks.keys.iter_mut().filter(|key| key.account == DATA) {
            key.enabled = Some(false);
            key.spec = "HMAC_256".to_string();
            key.usage = "GENERATE_VERIFY_MAC".to_string();
            key.custom_key_store_id = Some("cks-1234567890abcdef0".to_string());
            key.xks_key_id = Some("bb8562717f809024".to_string());
        }
        for cluster in eks.clusters.iter_mut().filter(|cluster| cluster.name == "dev") {
            cluster.outpost_config = Some(json!({
                "controlPlaneInstanceType": "m5.large",
                "controlPlanePlacement": { "groupName": "eks" },
                "outpostArns": ["arn:aws:outposts:eu-west-1:999999999999:outpost/op-1"],
            }));
        }
        let inventory = &result.inventory;
        let data = rendered("eu-west-1", "data-prod");
        let dev = rendered("eu-west-1", "dev");
        let virginia = rendered("us-east-1", "storefront-prod");
        let group_of = |account: &str, cluster: &str| rendered_with("eu-west-1", account, json!({ "clusterName": cluster }));
        let data_cluster = || cluster(inventory, "data", &data);
        let data_key = || key(inventory, "9f8e7d6c-5b4a-4c3d-9e2f-1a0b9c8d7e6f", &data);
        let checkout = || pod_identity_association(inventory, "a-0storefront1checkout", &virginia);
        let administrator = "storefront:arn:aws:iam::666666666666:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_1f2e3d4c5b6a7980";
        let cases = [
            ("Role", role(inventory, "dev-ebs-csi-driver", &dev), "description", json!("another")),
            ("Role", role(inventory, "dev-ebs-csi-driver", &dev), "maxSessionDuration", json!(3600)),
            (
                "Policy",
                policy(inventory, "dev-ebs-kms", &rendered_with("", "dev", json!({ "path": "/platform/" }))),
                "description",
                json!("another"),
            ),
            ("Key", key(inventory, "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d", &virginia), "enableKeyRotation", json!(false)),
            ("Key", data_key(), "isEnabled", json!(true)),
            ("Key", data_key(), "customerMasterKeySpec", json!("SYMMETRIC_DEFAULT")),
            ("Key", data_key(), "keyUsage", json!("ENCRYPT_DECRYPT")),
            ("Key", data_key(), "customKeyStoreId", json!("cks-another")),
            ("Key", data_key(), "xksKeyId", json!("another")),
            ("Cluster", data_cluster(), "enabledClusterLogTypes", json!(["api", "audit"])),
            ("Cluster", data_cluster(), "zonalShiftConfig", json!({ "enabled": true })),
            (
                "Cluster",
                data_cluster(),
                "remoteNetworkConfig",
                json!({ "remoteNodeNetworks": { "cidrs": ["192.168.40.0/24"] }, "remotePodNetworks": { "cidrs": ["192.168.64.0/18"] } }),
            ),
            // The block without one of its parts.
            (
                "Cluster",
                data_cluster(),
                "remoteNetworkConfig",
                json!({ "remoteNodeNetworks": { "cidrs": ["192.168.41.0/24", "192.168.40.0/24"] } }),
            ),
            ("Cluster", cluster(inventory, "dev", &dev), "outpostConfig", json!({ "controlPlaneInstanceType": "m5.xlarge" })),
            (
                "Cluster",
                data_cluster(),
                "encryptionConfig",
                json!({ "provider": { "keyArn": "arn:aws:kms:eu-west-1:777777777777:key/another" }, "resources": ["secrets"] }),
            ),
            (
                "Addon",
                addon(inventory, "data:aws-ebs-csi-driver", &data),
                "serviceAccountRoleArn",
                json!("arn:aws:iam::777777777777:role/another"),
            ),
            ("Addon", addon(inventory, "data:vpc-cni", &data), "podIdentityAssociation", json!([])),
            (
                "Addon",
                addon(inventory, "data:vpc-cni", &data),
                "podIdentityAssociation",
                json!([{ "roleArn": "arn:aws:iam::777777777777:role/data-node", "serviceAccount": "aws-node" }]),
            ),
            ("AccessEntry", access_entry(inventory, administrator, &virginia), "tags", json!({})),
            (
                "NodeGroup",
                node_group(inventory, "general", &group_of("dev", "dev")),
                "warmPoolConfig",
                json!({ "minSize": 1, "poolState": "RUNNING" }),
            ),
            ("PodIdentityAssociation", checkout(), "disableSessionTags", json!(false)),
            ("PodIdentityAssociation", checkout(), "policy", json!("{\"Version\":\"2012-10-17\",\"Statement\":[]}")),
            ("PodIdentityAssociation", checkout(), "targetRoleArn", json!("arn:aws:iam::777777777777:role/another")),
            ("PodIdentityAssociation", checkout(), "tags", json!({ "team": "checkout" })),
        ];
        for (kind_name, live, field, wrong) in cases {
            let live = live.unwrap_or_else(|| panic!("{kind_name} with {field}"));
            let case = format!("{kind_name} {field}");
            let about = |for_provider: Value| -> Vec<Why> {
                let path = format!("spec.forProvider.{field}");
                let found = differences(&for_provider, &live, kind(kind_name).sets).into_iter();
                found.filter(|difference| difference.path.starts_with(&path)).map(|difference| difference.why).collect()
            };
            assert_eq!(about(json!({})), [Why::Unstated], "{case}");
            let right = live.at_provider[field].clone();
            assert_eq!(about(json!({ field: right })), [], "{case}");
            assert!(!about(json!({ field: wrong })).is_empty(), "{case} stated as {wrong}");
        }

        // Inside a block the templates write: the block states it or loses it.
        let live = data_cluster().unwrap();
        let vpc = |groups: Value| json!({ "vpcConfig": { "endpointPrivateAccess": true, "endpointPublicAccess": false, "securityGroupIds": groups } });
        assert_eq!(differing("Cluster", &live, vpc(json!(["sg-0da7a0000000bee00", "sg-0da7a00000000c0de"]))), []);
        assert_eq!(
            differing("Cluster", &live, vpc(json!(["sg-0da7a0000000bee00"]))),
            [at("vpcConfig.securityGroupIds", Why::Differs)]
        );
        let live = node_group(inventory, "workers", &group_of("data-prod", "data")).unwrap();
        let update = |update: Value| {
            let found = differences(&json!({ "updateConfig": update }), &live, kind("NodeGroup").sets);
            let of_update = found.into_iter().filter(|difference| difference.path.contains("updateConfig"));
            of_update.map(|difference| (difference.path, difference.why)).collect::<Vec<_>>()
        };
        assert_eq!(update(json!({ "maxUnavailable": 1, "updateStrategy": "DEFAULT" })), []);
        assert_eq!(update(json!({ "maxUnavailable": 1 })), [at("updateConfig.updateStrategy", Why::Unstated)]);
        assert_eq!(
            update(json!({ "maxUnavailable": 1, "updateStrategy": "MINIMAL" })),
            [at("updateConfig.updateStrategy", Why::Differs)]
        );
    }

    // Whichever add-on it is: a role that is live and not stated is removed by
    // the provider, one that is stated and not live is added.
    #[test]
    fn the_role_of_any_addon_is_a_difference_until_it_is_stated() {
        const FIELD: &str = "serviceAccountRoleArn";
        let mut result = demo();
        let clusters = &mut result.inventory.eks.clusters;
        let data = clusters.iter_mut().find(|cluster| cluster.name == "data").unwrap();
        for addon in &mut data.addons {
            addon.service_account_role_arn = Some(format!("arn:aws:iam::777777777777:role/{}", addon.name));
        }
        let names: Vec<String> = data.addons.iter().map(|addon| addon.name.clone()).collect();
        for known in ["vpc-cni", "coredns", "kube-proxy", "eks-pod-identity-agent", "aws-ebs-csi-driver", "amazon-cloudwatch-observability"] {
            assert!(names.iter().any(|name| name == known), "{known}");
        }
        let about = |inventory: &Inventory, name: &str, stated: Value| -> Vec<(String, Why)> {
            let live = addon(inventory, &format!("data:{name}"), &rendered("eu-west-1", "data-prod")).unwrap();
            let found = differences(&stated, &live, kind("Addon").sets).into_iter();
            found.map(|difference| (difference.path, difference.why)).filter(|(path, _)| path.contains(FIELD)).collect()
        };
        for name in &names {
            let role = format!("arn:aws:iam::777777777777:role/{name}");
            assert_eq!(about(&result.inventory, name, json!({})), [at(FIELD, Why::Unstated)], "{name}");
            assert_eq!(about(&result.inventory, name, json!({ FIELD: role })), [], "{name}");
            assert_eq!(about(&result.inventory, name, json!({ FIELD: "another" })), [at(FIELD, Why::Differs)], "{name}");
        }
        let data = result.inventory.eks.clusters.iter_mut().find(|cluster| cluster.name == "data").unwrap();
        data.addons.iter_mut().for_each(|addon| addon.service_account_role_arn = None);
        for name in &names {
            assert_eq!(about(&result.inventory, name, json!({})), [], "{name}");
            assert!(!about(&result.inventory, name, json!({ FIELD: "another" })).is_empty(), "{name}");
        }
    }

    // Run with the packages the generated specs target (see `testing.rs`):
    //
    //   HOPS_PACKAGES_DIR=<dir> HOPS_PACKAGE_OVERRIDES=<dir>:<dir> \
    //     cargo test --bin hops-cli scan::verify::live::eks -- --ignored --nocapture
    //
    // Every managed resource the EKS packages render for a generated spec
    // imports a resource the scan adopted and plans no change.
    const XRS: [&str; 5] = ["EKSCluster", "AutoEKSCluster", "EKSNodeGroup", "PodIdentity", "IRSA"];

    /// The resources rendered for the manifests of `XRS`, each once: an
    /// EKSCluster has an IRSA of its own.
    fn rendered_for(report: &crate::commands::scan::verify::testing::PlanReport) -> Vec<&crate::commands::scan::verify::testing::ResourcePlan> {
        XRS.iter()
            .flat_map(|xr| under(report, xr).into_iter().filter(move |resource| resource.owner.starts_with(&format!("{xr}/"))))
            .collect()
    }

    /// The resources rendered under the EKS XRs, every one exact.
    fn all_right(report: &crate::commands::scan::verify::testing::PlanReport) -> Vec<&crate::commands::scan::verify::testing::ResourcePlan> {
        for xr in &report.xrs {
            assert_eq!(xr.problems, Vec::<String>::new(), "{}", xr.xr);
        }
        let resources = rendered_for(report);
        for resource in &resources {
            println!("{}/{}: {:?} {} {:?}", resource.kind, resource.name, resource.status, resource.detail, resource.differences);
        }
        // Parameters no API returns are listed, not compared.
        let set_only = |kind: &str| -> &[&str] {
            match kind {
                "Cluster" => &["accessConfig.bootstrapClusterCreatorAdminPermissions", "bootstrapSelfManagedAddons"],
                "Key" => &["deletionWindowInDays"],
                "Addon" => &["resolveConflictsOnCreate", "resolveConflictsOnUpdate"],
                _ => &[],
            }
        };
        for resource in &resources {
            let name = format!("{}/{}", resource.kind, resource.name);
            assert_eq!(resource.status, Status::AdoptedExact, "{name}: {} {:?}", resource.detail, resource.differences);
            assert_eq!(resource.management_policies, ["Observe"], "{name}");
            let live = resource.live.as_ref().unwrap_or_else(|| panic!("{name} imports nothing"));
            assert!(live.kind.starts_with("eks:") || live.kind.starts_with("iam:") || live.kind == "kms:key", "{name}");
            let listed: Vec<&str> = resource
                .write_only
                .iter()
                .map(|parameter| parameter.path.trim_start_matches("spec.forProvider."))
                .collect();
            assert_eq!(listed, set_only(&resource.kind), "{name}");
            // No attachment, alias or policy association holds its role, key
            // or access entry back from counting as proven.
            assert!(resource.blocks.is_none(), "{name}");
        }
        // The demo's `data` cluster carries the provider's tags with the values
        // the tagger would write for this managed resource: nothing to rewrite.
        assert!(resources.iter().all(|resource| resource.provider_tags.is_empty()));

        let mine = |kind: &str| KINDS.iter().any(|known| known.ledger == kind);
        // Nothing rendered imports a resource the scan did not adopt.
        let unledgered: Vec<_> = report.imported_but_not_adopted.iter().filter(|import| mine(&import.live.kind)).collect();
        assert!(unledgered.is_empty(), "{unledgered:?}");
        // And everything the scan adopted for these XRs is imported.
        let not_imported: Vec<_> = report.adopted_but_not_imported.iter().filter(|missing| mine(&missing.live.kind)).collect();
        assert!(not_imported.is_empty(), "{not_imported:?}");
        resources
    }

    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn every_rendered_cluster_resource_imports_what_the_scan_adopted_and_plans_no_change() {
        let result = demo();
        let report = plan_of(&result, &XRS);
        let resources = all_right(&report);
        let count = |kind: &str| resources.iter().filter(|resource| resource.kind == kind).count();
        // Seven clusters with everything they own, a pod identity, six node
        // groups, three of them with their own role, and the role and policy
        // of an add-on. Two clusters have no node role, two a key that is not
        // theirs, two no tagging policy, one no IRSA for its EBS CSI driver:
        // none of those is rendered.
        // No ClusterAuth, and so no provider config for the cluster itself:
        // the specs switch it off.
        let rendered = [
            ("Cluster", 7),
            ("Role", 20),
            ("Policy", 4),
            ("RolePolicyAttachment", 35),
            ("Key", 2),
            ("Alias", 2),
            ("OpenIDConnectProvider", 3),
            ("Addon", 16),
            ("AccessEntry", 15),
            ("AccessPolicyAssociation", 8),
            ("NodeGroup", 6),
            ("PodIdentityAssociation", 1),
        ];
        for (kind, expected) in rendered {
            assert_eq!(count(kind), expected, "{kind}");
        }
        assert_eq!(resources.len(), rendered.iter().map(|(_, expected)| expected).sum::<usize>());
    }

    /// The demo with the clusters of `domains::eks::demo_with_edge_cases`.
    fn edge_cases() -> crate::commands::scan::ScanResult {
        use crate::commands::scan::{scan, synth, ScanOptions};
        let mut aws = synth::acme();
        crate::commands::scan::domains::eks::demo_with_edge_cases(&mut aws);
        let options = ScanOptions {
            name: "acme",
            namespace: "default",
            provider_config: "default",
            regions: synth::DEMO_REGIONS.iter().map(|region| region.to_string()).collect(),
            only: vec!["eks".to_string()],
        };
        scan(&aws, &options).expect("the demo organization scans")
    }

    // The same for five clusters that have what the demo's do not: an Auto
    // Mode cluster without a private endpoint, an IPv6 cluster, roles and
    // policies under paths and with permissions boundaries, a node group whose
    // capacity type and taint the spec cannot carry, an inline policy whose
    // name YAML reads as a number, a node role without an access entry, a
    // cluster without a node role that has access entries, add-ons by name, a
    // key of two clusters, an EBS CSI driver with a pod identity and one
    // without a role, an Auto Mode node role without an access entry
    // (`domains::eks::demo_with_edge_cases`).
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn what_the_packages_would_fix_or_derive_is_stated_and_plans_no_change() {
        let result = edge_cases();
        // The clusters, their node groups and the pod identity are adopted.
        let adopted: BTreeSet<&str> = result
            .ledger
            .entries
            .iter()
            .filter_map(|entry| match &entry.disposition {
                Disposition::Adopted { xr, .. } => Some(xr.as_str()),
                _ => None,
            })
            .collect();
        for xr in [
            "AutoEKSCluster/checkout",
            "EKSCluster/edge",
            "EKSCluster/billing",
            "EKSCluster/archive",
            "AutoEKSCluster/moved",
            "EKSNodeGroup/edge-gpu-block",
            "EKSNodeGroup/edge-remote",
            "PodIdentity/checkout-payments-ledger",
        ] {
            assert!(adopted.contains(xr), "{xr} is not adopted: {adopted:?}");
        }
        let report = plan_of(&result, &XRS);
        let resources = all_right(&report);
        let under_edge = |xr: &str| resources.iter().filter(|resource| resource.owner.contains(xr)).count();
        // Cluster, key and alias, two roles with eight attachments, the
        // tagging policy, the node access entry and its policy.
        assert_eq!(under_edge("AutoEKSCluster/checkout"), 16);
        // Cluster, two roles with four attachments, the CNI policy, two
        // access entries and one add-on.
        assert_eq!(under_edge("EKSCluster/edge"), 11);
        assert_eq!(under_edge("EKSNodeGroup/edge-gpu-block"), 1);
        // The node group and the role it imports.
        assert_eq!(under_edge("EKSNodeGroup/edge-remote"), 2);
        // The association and its role, which holds its policies itself.
        assert_eq!(under_edge("PodIdentity/checkout-payments-ledger"), 2);
        // Cluster, two roles with four attachments and two add-ons; no access
        // entry, and no key. The other node group has a role of its own.
        assert_eq!(under_edge("EKSCluster/billing"), 9);
        assert_eq!(under_edge("EKSNodeGroup/billing-batch"), 2);
        assert_eq!(under_edge("EKSNodeGroup/billing-main"), 1);
        // Cluster and its role with one attachment, an access entry with its
        // policy, three add-ons; no key.
        assert_eq!(under_edge("EKSCluster/archive"), 8);
        // Cluster, two roles with seven attachments, two add-ons.
        assert_eq!(under_edge("AutoEKSCluster/moved"), 12);
    }

    /// Changes the spec of the generated cluster `name`.
    fn mistake(result: &mut crate::commands::scan::ScanResult, name: &str, wrong: impl Fn(&mut Value)) {
        let manifests = result
            .manifests
            .iter_mut()
            .filter(|manifest| matches!(manifest.document["kind"].as_str(), Some("EKSCluster" | "AutoEKSCluster" | "IRSA")));
        let mut named = manifests.filter(|manifest| manifest.document["metadata"]["name"] == name);
        let spec = &mut named.next().unwrap_or_else(|| panic!("no cluster or IRSA {name}")).document["spec"];
        let before = spec.clone();
        wrong(spec);
        assert_ne!(*spec, before, "{name}: no mistake");
    }

    /// Every resource that is not exact: XR, kind, external name, status and
    /// the fields that differ.
    fn not_exact(report: &crate::commands::scan::verify::testing::PlanReport) -> Vec<(&str, &str, &str, Status, Vec<&str>)> {
        let mut found: Vec<(&str, &str, &str, Status, Vec<&str>)> = Vec::new();
        for resource in rendered_for(report) {
            if resource.status != Status::AdoptedExact {
                let paths = resource.differences.iter().map(|difference| difference.path.trim_start_matches("spec.forProvider."));
                let name = resource.external_name.as_deref().unwrap_or("unknown");
                found.push((resource.owner.as_str(), resource.kind.as_str(), name, resource.status, paths.collect()));
            }
        }
        found.sort_by_key(|(owner, kind, name, ..)| (*owner, *kind, *name));
        found
    }

    /// What the ledger calls adopted and no rendered resource imports.
    fn missing(report: &crate::commands::scan::verify::testing::PlanReport) -> Vec<(&str, &str)> {
        let mine = |kind: &str| KINDS.iter().any(|known| known.ledger == kind);
        let mut missing: Vec<(&str, &str)> = report
            .adopted_but_not_imported
            .iter()
            .filter(|missing| mine(&missing.live.kind))
            .map(|missing| (missing.live.kind.as_str(), missing.live.id.split("/9cc7b1a2").next().unwrap_or_default()))
            .collect();
        missing.sort();
        missing
    }

    // Of each shape an import can switch off or name, one that is wrong. None
    // may count as exact, and what is no longer imported is said.
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn a_wrong_import_of_what_a_cluster_has_not_is_never_exact() {
        let mut result = edge_cases();
        let mut spec_of = |name: &str, wrong: &dyn Fn(&mut Value)| mistake(&mut result, name, wrong);
        // A node role, and an access entry for one, that are not there.
        spec_of("legacy", &|spec| spec["iam"]["nodeRole"]["enabled"] = json!(true));
        spec_of("billing", &|spec| spec["iam"]["nodeRole"]["accessEntry"]["enabled"] = json!(true));
        // A node role that is there, said not to be.
        spec_of("edge", &|spec| spec["iam"]["nodeRole"] = json!({ "enabled": false }));
        // Of add-ons by name: another version, a role left out, one that is
        // not installed, no associations, and one not listed.
        spec_of("archive", &|spec| {
            let addons = &mut spec["addons"]["additional"];
            addons[0]["version"] = json!("v2.0.0-eksbuild.2");
            addons[0]["forProvider"].as_object_mut().unwrap().remove("serviceAccountRoleArn");
            addons[1]["name"] = json!("kubecost-kubecost");
        });
        spec_of("data", &|spec| {
            spec["addons"]["additional"][0]["forProvider"].as_object_mut().unwrap().remove("podIdentityAssociation");
        });
        // No key where there is one; a tagging policy and a key where there
        // are none.
        spec_of("storefront", &|spec| {
            spec["kms"] = json!({ "enabled": false });
            spec["forProvider"].as_object_mut().unwrap().remove("encryptionConfig");
        });
        spec_of("shop", &|spec| {
            spec["iam"]["resourceTaggingPolicy"]["enabled"] = json!(true);
            spec["kms"]["enabled"] = json!(true);
        });

        let report = plan_of(&result, &XRS);
        let tagging = "AmazonEKSAutoClusterRole/arn:aws:iam::888888888888:policy/shop-resource-tagging";
        let attached = ["AmazonEC2ContainerRegistryPullOnly", "AmazonEKSWorkerNodePolicy", "AmazonEKS_CNI_Policy"]
            .map(|policy| format!("legacy-node/arn:aws:iam::aws:policy/{policy}"));
        assert_eq!(
            not_exact(&report),
            [
                ("AutoEKSCluster/shop", "Alias", "shop-secrets", Status::WouldCreate, vec![]),
                ("AutoEKSCluster/shop", "Key", "unknown", Status::WouldNotFind, vec![]),
                ("AutoEKSCluster/shop", "Policy", "shop-resource-tagging", Status::WouldCreate, vec![]),
                ("AutoEKSCluster/shop", "RolePolicyAttachment", tagging, Status::WouldCreate, vec![]),
                ("AutoEKSCluster/storefront", "Cluster", "storefront", Status::AdoptedWithDifferences, vec!["encryptionConfig"]),
                (
                    "EKSCluster/archive",
                    "Addon",
                    "archive:aws-mountpoint-s3-csi-driver",
                    Status::AdoptedWithDifferences,
                    vec!["addonVersion", "serviceAccountRoleArn"]
                ),
                ("EKSCluster/archive", "Addon", "archive:kubecost-kubecost", Status::WouldCreate, vec![]),
                (
                    "EKSCluster/billing",
                    "AccessEntry",
                    "billing:arn:aws:iam::131313131313:role/nodes/billing-nodes",
                    Status::WouldCreate,
                    vec![]
                ),
                (
                    "EKSCluster/data",
                    "Addon",
                    "data:amazon-cloudwatch-observability",
                    Status::AdoptedWithDifferences,
                    vec!["podIdentityAssociation"]
                ),
                // Its principal is the ARN of a role that is not there.
                ("EKSCluster/legacy", "AccessEntry", "unknown", Status::CouldNotCheck, vec![]),
                ("EKSCluster/legacy", "Role", "legacy-node", Status::WouldCreate, vec![]),
                ("EKSCluster/legacy", "RolePolicyAttachment", attached[0].as_str(), Status::WouldCreate, vec![]),
                ("EKSCluster/legacy", "RolePolicyAttachment", attached[1].as_str(), Status::WouldCreate, vec![]),
                ("EKSCluster/legacy", "RolePolicyAttachment", attached[2].as_str(), Status::WouldCreate, vec![]),
            ]
        );
        // The `shop` cluster and its access entries wait for the key.
        assert_eq!(
            missing(&report),
            [
                ("eks:access-entry", "arn:aws:eks:us-east-1:777777777777:access-entry/edge/role/777777777777/edge-nodes"),
                ("eks:access-entry", "arn:aws:eks:us-east-1:888888888888:access-entry/shop/role/888888888888/AmazonEKSAutoNodeRole"),
                ("eks:access-entry", "arn:aws:eks:us-east-1:888888888888:access-entry/shop/role/888888888888/staging-admin"),
                ("eks:addon", "arn:aws:eks:eu-west-1:131313131313:addon/archive/kubecost_kubecost/5ac8b1c2-demo"),
                ("eks:cluster", "arn:aws:eks:us-east-1:888888888888:cluster/shop"),
                ("iam:policy", "arn:aws:iam::777777777777:policy/edge-cni-v6"),
                ("iam:role", "arn:aws:iam::777777777777:role/edge-nodes"),
                ("kms:key", "arn:aws:kms:us-east-1:666666666666:key/1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"),
            ]
        );
    }

    // The same for what is stated in place of a resource the packages would
    // render: the node role, the key, the role of an add-on.
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn a_wrong_import_of_what_is_stated_instead_is_never_exact() {
        let mut result = edge_cases();
        let mut spec_of = |name: &str, wrong: &dyn Fn(&mut Value)| mistake(&mut result, name, wrong);
        let remove = |value: &mut Value, key: &str| assert!(value.as_object_mut().unwrap().remove(key).is_some(), "{key}");
        let node = "eksctl-tools-nodegroup-main-NodeInstanceRole-4PZ7T9RB6C1M";
        let driver = "eksctl-tools-addon-aws-ebs-csi-driver-Role1-3XM8B2QV5T0R";
        spec_of("tools", &|spec| {
            // The node role that lacks an attachment, imported by the cluster.
            spec["iam"]["nodeRole"] = json!({ "externalName": node, "accessEntry": { "enabled": false } });
            // The CNI plugin's role left out, and the driver's imported with
            // an IRSA, whose policy is not there.
            remove(&mut spec["addons"]["vpcCni"]["forProvider"], "serviceAccountRoleArn");
            spec["addons"]["ebsCsi"]["irsa"] = json!({ "role": { "externalName": driver } });
            remove(&mut spec["addons"]["ebsCsi"]["forProvider"], "serviceAccountRoleArn");
            // The key, which has no alias.
            spec["encryptionEnabled"] = json!(true);
            spec["kms"] = json!({ "externalName": "7d1c2b3a-4f5e-4a6b-9c8d-2e3f4a5b6c7d" });
        });
        spec_of("lab", &|spec| {
            // The node role's entry has not the policy this renders with it.
            spec["iam"]["nodeRole"]["accessEntry"]["enabled"] = json!(true);
            spec["accessEntries"].as_array_mut().unwrap().remove(1);
            let addons = &mut spec["addons"]["additional"];
            remove(&mut addons[0]["forProvider"], "serviceAccountRoleArn");
            remove(&mut addons[0], "configurationValues");
            addons[1]["name"] = json!("metrics");
            // Another key.
            spec["forProvider"]["encryptionConfig"]["provider"]["keyArn"] = json!("arn:aws:kms:eu-west-1:121212121212:key/abc");
        });
        // An access entry that is not there, and an add-on not listed.
        spec_of("moved", &|spec| {
            spec["iam"]["nodeRole"]["accessEntry"]["enabled"] = json!(true);
            spec["addons"]["additional"].as_array_mut().unwrap().remove(0);
        });
        // The driver without its pod identity, and with a role it has not;
        // and a key left out.
        spec_of("billing", &|spec| remove(&mut spec["addons"]["ebsCsi"]["forProvider"], "podIdentityAssociation"));
        spec_of("archive", &|spec| {
            spec["addons"]["ebsCsi"]["forProvider"]["serviceAccountRoleArn"] = json!("arn:aws:iam::131313131313:role/another");
            remove(&mut spec["forProvider"], "encryptionConfig");
        });

        let report = plan_of(&result, &XRS);
        let (differs, creates) = (Status::AdoptedWithDifferences, Status::WouldCreate);
        let (tools, irsa) = ("EKSCluster/tools", "EKSCluster/tools > IRSA/tools-ebs-csi");
        let auto_nodes = |cluster: &str, role: &str| format!("{cluster}#{role}#arn:aws:eks::aws:cluster-access-policy/AmazonEKSAutoNodePolicy");
        let lab_nodes = auto_nodes("lab", "arn:aws:iam::121212121212:role/lab-auto-nodes");
        let moved_nodes = auto_nodes("moved", "arn:aws:iam::999999999999:role/moved-nodes");
        let attached = |policy: &str| format!("{node}/arn:aws:iam::aws:policy/{policy}");
        let (pull, cni) = (attached("AmazonEC2ContainerRegistryPullOnly"), attached("AmazonEKS_CNI_Policy"));
        let own_policy = format!("{driver}/arn:aws:iam::555555555555:policy/tools-ebs-csi");
        let hops = ["tags[hops.ops.com.ai/ekscluster]", "tags[hops.ops.com.ai/managed]"];
        let eksctl = "tags[alpha.eksctl.io/cluster-name]";
        assert_eq!(
            not_exact(&report),
            [
                ("AutoEKSCluster/lab", "AccessPolicyAssociation", lab_nodes.as_str(), creates, vec![]),
                ("AutoEKSCluster/lab", "Addon", "lab:amazon-cloudwatch-observability", differs, vec!["serviceAccountRoleArn"]),
                ("AutoEKSCluster/lab", "Addon", "lab:metrics", creates, vec![]),
                ("AutoEKSCluster/lab", "Cluster", "lab", differs, vec!["encryptionConfig.provider.keyArn"]),
                ("AutoEKSCluster/moved", "AccessEntry", "moved:arn:aws:iam::999999999999:role/moved-nodes", creates, vec![]),
                ("AutoEKSCluster/moved", "AccessPolicyAssociation", moved_nodes.as_str(), creates, vec![]),
                ("EKSCluster/archive", "Addon", "archive:aws-ebs-csi-driver", differs, vec!["serviceAccountRoleArn"]),
                ("EKSCluster/archive", "Cluster", "archive", differs, vec!["encryptionConfig"]),
                ("EKSCluster/billing", "Addon", "billing:aws-ebs-csi-driver", differs, vec!["podIdentityAssociation"]),
                (tools, "Addon", "tools:vpc-cni", differs, vec!["serviceAccountRoleArn"]),
                (tools, "Alias", "tools-secrets", creates, vec![]),
                (tools, "Key", "7d1c2b3a-4f5e-4a6b-9c8d-2e3f4a5b6c7d", differs, vec!["description", "tags.Name", "tags.team", hops[0], hops[1]]),
                (tools, "Role", node, differs, vec!["tags.Name", eksctl, hops[0], hops[1]]),
                (tools, "RolePolicyAttachment", pull.as_str(), creates, vec![]),
                (tools, "RolePolicyAttachment", cni.as_str(), creates, vec![]),
                (irsa, "Policy", "tools-ebs-csi", creates, vec![]),
                (irsa, "Role", driver, differs, vec!["tags.Name", eksctl, hops[0], "tags[hops.ops.com.ai/irsa]", hops[1]]),
                (irsa, "RolePolicyAttachment", own_policy.as_str(), creates, vec![]),
            ]
        );
        assert_eq!(
            missing(&report),
            [
                ("eks:addon", "arn:aws:eks:eu-west-1:121212121212:addon/lab/metrics-server/5ac8b1c2-demo"),
                ("eks:addon", "arn:aws:eks:us-east-1:999999999999:addon/moved/coredns/5ac8b1c2-demo"),
            ]
        );
    }

    // The same for the role of an add-on.
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn a_wrong_import_of_the_role_of_an_addon_is_never_exact() {
        let mut result = edge_cases();
        // A policy looked for without its path, and one of the two policies
        // attached left out.
        mistake(&mut result, "tools-vpc-cni", |spec| {
            assert!(spec["policy"]["forProvider"].as_object_mut().unwrap().remove("path").is_some());
            spec["role"]["forProvider"]["managedPolicyArns"].as_array_mut().unwrap().remove(1);
        });
        // Another role, which is there, and a document that says less.
        mistake(&mut result, "archive-aws-mountpoint-s3-csi-driver", |spec| {
            spec["role"]["externalName"] = json!("archive-cluster");
            spec["policy"]["document"] = json!("{\"Version\":\"2012-10-17\",\"Statement\":[]}");
        });
        let report = plan_of(&result, &["IRSA"]);
        let (differs, creates) = (Status::AdoptedWithDifferences, Status::WouldCreate);
        let (tools, archive) = ("IRSA/tools-vpc-cni", "IRSA/archive-aws-mountpoint-s3-csi-driver");
        let role = "eksctl-tools-addon-vpc-cni-Role1-6WD1K4NE9U7A";
        let attached = format!("{role}/arn:aws:iam::555555555555:policy/tools-cni-metrics");
        let trust_and_more = vec!["assumeRolePolicy", "description", "inlinePolicy", "maxSessionDuration", "permissionsBoundary"];
        assert_eq!(
            not_exact(&report),
            [
                (archive, "Policy", "archive-buckets", differs, vec!["policy"]),
                (archive, "Role", "archive-cluster", differs, trust_and_more),
                (archive, "RolePolicyAttachment", "archive-cluster/arn:aws:iam::131313131313:policy/archive-buckets", creates, vec![]),
                (tools, "Policy", "tools-cni-metrics", creates, vec![]),
                (tools, "Role", role, differs, vec!["managedPolicyArns"]),
                (tools, "RolePolicyAttachment", attached.as_str(), creates, vec![]),
            ]
        );
    }
}
