//! Reads EKS and the IAM and KMS resources clusters refer to.
//!
//! Every failed read is noted (`Ctx::read`) and leaves a hole the inventory
//! can show: a cluster that could not be described is absent, a child list
//! that could not be read is named in `Cluster::unread`, a role whose
//! policies could not be listed has `None` there. Mapping reads those holes
//! as "unknown", never as "nothing there". What a cluster names and AWS says
//! does not exist is in `Inventory::gone`.

use super::{
    aws_made, role_name, role_path, AccessEntry, AccessPolicy, Addon, AutoMode, Cluster, Encryption, InlinePolicy, Inventory, Key,
    LaunchTemplate, NodeGroup, OidcProvider, PodIdentityAssociation, Policy, RemoteAccess, Role, Scaling, Tags, Taint,
};
use crate::commands::scan::aws::{AwsCall, AwsError};
use crate::commands::scan::core::Ctx;
use crate::commands::scan::domains::Scope;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// IAM is global: its calls carry no region.
pub(super) fn call(service: &str, operation: &str, account: &str, region: Option<&str>) -> AwsCall {
    let call = AwsCall::new(service, operation).account(account);
    match region {
        Some(region) => call.region(region),
        None => call,
    }
}

fn unexpected(ctx: &Ctx, call: &AwsCall, key: &str) {
    ctx.note_unread(
        call,
        &AwsError::new("UnexpectedAnswer", format!("the answer has no `{key}` of the expected type")),
    );
}

/// The object under `key`, or `None` after noting why there is none.
fn object(ctx: &Ctx, call: AwsCall, key: &str) -> Option<Value> {
    let answer = ctx.read(call.clone())?;
    match answer.get(key) {
        Some(value) if value.is_object() => Some(value.clone()),
        _ => {
            unexpected(ctx, &call, key);
            None
        }
    }
}

/// The list under `key`. A failed read is `None`; an answer without the key
/// is an empty list, which is how "nothing there" can look.
fn list(ctx: &Ctx, call: AwsCall, key: &str) -> Option<Vec<Value>> {
    let answer = ctx.read(call.clone())?;
    match answer.get(key) {
        None | Some(Value::Null) => Some(Vec::new()),
        Some(Value::Array(items)) => Some(items.clone()),
        Some(_) => {
            unexpected(ctx, &call, key);
            None
        }
    }
}

/// A list of names, sorted and without repeats.
fn names(ctx: &Ctx, call: AwsCall, key: &str) -> Option<Vec<String>> {
    let names: BTreeSet<String> = list(ctx, call, key)?
        .iter()
        .filter_map(|name| name.as_str().map(str::to_string))
        .collect();
    Some(names.into_iter().collect())
}

fn text(value: &Value, key: &str) -> String {
    value[key].as_str().unwrap_or_default().to_string()
}

fn some_text(value: &Value, key: &str) -> Option<String> {
    value[key].as_str().filter(|text| !text.is_empty()).map(str::to_string)
}

fn texts(value: &Value) -> Vec<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item.as_str().map(str::to_string))
        .collect()
}

/// The `fields` a block of the answer has, under the names both EKS and the
/// provider give them. `None` when the block is not there.
fn block(answered: &Value, fields: &[&str]) -> Option<Value> {
    let answered = answered.as_object()?;
    let known = answered.iter().filter(|(key, value)| fields.contains(&key.as_str()) && !value.is_null());
    Some(Value::Object(known.map(|(key, value)| (key.clone(), value.clone())).collect()))
}

/// `remoteNetworkConfig`: EKS answers each kind of network as a list with one
/// entry at most, which the provider's parameters hold as one block.
fn remote_networks(answered: &Value) -> Option<Value> {
    answered.is_object().then(|| {
        let mut networks = Map::new();
        for kind in ["remoteNodeNetworks", "remotePodNetworks"] {
            let entries = answered[kind].as_array().into_iter().flatten();
            let cidrs: Vec<String> = entries.flat_map(|entry| texts(&entry["cidrs"])).collect();
            if !cidrs.is_empty() {
                networks.insert(kind.to_string(), json!({ "cidrs": cidrs }));
            }
        }
        Value::Object(networks)
    })
}

/// EKS tags and labels: a JSON object of strings.
fn string_map(value: &Value) -> Tags {
    value
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(key, value)| Some((key.clone(), value.as_str()?.to_string())))
        .collect()
}

/// IAM tags: a list of `{Key, Value}`.
fn tag_list(value: &Value) -> Tags {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|tag| Some((tag["Key"].as_str()?.to_string(), text(tag, "Value"))))
        .collect()
}

pub fn collect(ctx: &Ctx, scope: &Scope) -> Inventory {
    // Accounts side by side, and in each its regions, and in each its clusters.
    let accounts = ctx.for_each_parallel(scope.accounts(), |ctx, account| {
        let regions = ctx.for_each_parallel(ctx.regions(&account), |ctx, region| {
            let listed = names(ctx, call("eks", "list-clusters", &account, Some(&region)), "clusters");
            ctx.for_each_parallel(listed.unwrap_or_default(), |ctx, name| cluster(ctx, &account, &region, &name))
        });
        let clusters: Vec<Cluster> = regions.into_iter().flatten().flatten().collect();
        // IAM and KMS are read only for what clusters refer to, so an account
        // without clusters costs one call per region.
        let mut read = Inventory::default();
        if !clusters.is_empty() {
            read.roles = existing(roles(ctx, &account, &clusters), &mut read.gone);
            read.policies = policies(ctx, &account, &read.roles);
            read.keys = existing(keys(ctx, &account, &clusters), &mut read.gone);
            read.oidc_providers = oidc_providers(ctx, &account);
            read.clusters = clusters;
        }
        read
    });
    let mut inventory = Inventory::default();
    for account in accounts {
        inventory.roles.extend(account.roles);
        inventory.policies.extend(account.policies);
        inventory.keys.extend(account.keys);
        inventory.oidc_providers.extend(account.oidc_providers);
        inventory.gone.extend(account.gone);
        inventory.clusters.extend(account.clusters);
    }
    inventory
}

/// Why something a cluster names was not read.
enum Missing {
    /// AWS says that there is nothing at this ARN.
    Gone(String),
    Unread,
}

/// `object` for the thing at `arn`. That there is no such thing is noted as
/// a failed read too: something still names it.
fn find(ctx: &Ctx, call: AwsCall, key: &str, arn: &str) -> Result<Value, Missing> {
    match ctx.try_read(&call) {
        Ok(answer) if answer[key].is_object() => Ok(answer[key].clone()),
        Ok(_) => {
            unexpected(ctx, &call, key);
            Err(Missing::Unread)
        }
        Err(error) => {
            ctx.note_unread(&call, &error);
            // IAM's code, and KMS's.
            let gone = matches!(error.code.as_str(), "NoSuchEntity" | "NotFoundException");
            Err(if gone { Missing::Gone(arn.to_string()) } else { Missing::Unread })
        }
    }
}

/// What was read. The ARNs of what does not exist go into `gone`.
fn existing<T>(found: Vec<Result<T, Missing>>, gone: &mut BTreeSet<String>) -> Vec<T> {
    let mut read = Vec::new();
    for one in found {
        match one {
            Ok(thing) => read.push(thing),
            Err(Missing::Gone(arn)) => {
                gone.insert(arn);
            }
            Err(Missing::Unread) => {}
        }
    }
    read
}

/// Reads every listed child of a cluster, side by side, into `into`. False
/// when the list or one of the children could not be read (noted as unread).
fn children<T: Send>(
    ctx: &Ctx,
    listed: Option<Vec<String>>,
    into: &mut Vec<T>,
    read: impl Fn(&Ctx, String) -> Option<T> + Sync,
) -> bool {
    let Some(listed) = listed else {
        return false;
    };
    let read = ctx.for_each_parallel(listed, read);
    let all_read = read.iter().all(Option::is_some);
    into.extend(read.into_iter().flatten());
    all_read
}

/// `enabled` of a block of the answer; `None` when the block is not there.
fn enabled(block: &Value) -> Option<bool> {
    block.is_object().then(|| block["enabled"] == true)
}

fn cluster(ctx: &Ctx, account: &str, region: &str, name: &str) -> Option<Cluster> {
    let eks = |operation: &str| call("eks", operation, account, Some(region));
    let of_cluster = |operation: &str| eks(operation).arg("--cluster-name", name);
    let live = object(ctx, eks("describe-cluster").arg("--name", name), "cluster")?;
    let vpc = &live["resourcesVpcConfig"];
    let network = &live["kubernetesNetworkConfig"];
    let compute = &live["computeConfig"];
    let arn = some_text(&live, "arn").unwrap_or_else(|| format!("arn:aws:eks:{region}:{account}:cluster/{name}"));

    let mut cluster = Cluster {
        account: account.to_string(),
        region: region.to_string(),
        name: name.to_string(),
        status: text(&live, "status"),
        version: text(&live, "version"),
        role_arn: text(&live, "roleArn"),
        endpoint: text(&live, "endpoint"),
        subnet_ids: texts(&vpc["subnetIds"]),
        cluster_security_group_id: text(vpc, "clusterSecurityGroupId"),
        endpoint_public_access: vpc["endpointPublicAccess"].as_bool(),
        endpoint_private_access: vpc["endpointPrivateAccess"].as_bool(),
        public_access_cidrs: texts(&vpc["publicAccessCidrs"]),
        security_group_ids: texts(&vpc["securityGroupIds"]),
        ip_family: text(network, "ipFamily"),
        enabled_log_types: live["logging"]["clusterLogging"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|group| group["enabled"] == true)
            .flat_map(|group| texts(&group["types"]))
            .collect(),
        encryption: live["encryptionConfig"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|config| Encryption {
                resources: texts(&config["resources"]),
                key_arn: text(&config["provider"], "keyArn"),
            })
            .collect(),
        authentication_mode: text(&live["accessConfig"], "authenticationMode"),
        // `accessConfig.bootstrapClusterCreatorAdminPermissions` is in the
        // API's shape and in no answer: EKS does not return it.
        // Shape to verify: `computeConfig`, `storageConfig.blockStorage` and
        // `kubernetesNetworkConfig.elasticLoadBalancing` as in the CLI
        // reference. Whether a cluster that never had Auto Mode omits them or
        // answers `enabled: false` is not certain; both read as off, and
        // which of the two it was is kept. A block without `enabled` is off,
        // as the provider reads it (`aws.ToBool`).
        auto_mode: AutoMode {
            compute: enabled(compute),
            node_pools: texts(&compute["nodePools"]),
            node_role_arn: text(compute, "nodeRoleArn"),
            block_storage: enabled(&live["storageConfig"]["blockStorage"]),
            load_balancing: enabled(&network["elasticLoadBalancing"]),
        },
        upgrade_support_type: text(&live["upgradePolicy"], "supportType"),
        outpost_config: block(
            &live["outpostConfig"],
            &["controlPlaneInstanceType", "controlPlanePlacement", "etcdInstanceType", "etcdPlacement", "outpostArns"],
        ),
        remote_network_config: remote_networks(&live["remoteNetworkConfig"]),
        zonal_shift_config: block(&live["zonalShiftConfig"], &["enabled"]),
        oidc_issuer: text(&live["identity"]["oidc"], "issuer"),
        tags: string_map(&live["tags"]),
        ..Cluster::default()
    };

    let mut unread: BTreeSet<&str> = BTreeSet::new();

    let listed = names(ctx, of_cluster("list-nodegroups"), "nodegroups");
    if !children(ctx, listed, &mut cluster.nodegroups, |ctx, nodegroup| {
        let describe = of_cluster("describe-nodegroup").arg("--nodegroup-name", &nodegroup);
        let live = object(ctx, describe, "nodegroup")?;
        Some(node_group(&live, &arn, &nodegroup))
    }) {
        unread.insert("node groups");
    }

    let listed = names(ctx, of_cluster("list-addons"), "addons");
    if !children(ctx, listed, &mut cluster.addons, |ctx, addon| {
        let live = object(ctx, of_cluster("describe-addon").arg("--addon-name", &addon), "addon")?;
        Some(Addon {
            arn: some_text(&live, "addonArn").unwrap_or_else(|| format!("{arn}/addon/{addon}")),
            name: addon,
            status: text(&live, "status"),
            version: text(&live, "addonVersion"),
            configuration_values: some_text(&live, "configurationValues"),
            service_account_role_arn: some_text(&live, "serviceAccountRoleArn"),
            pod_identity_associations: texts(&live["podIdentityAssociations"]),
            tags: string_map(&live["tags"]),
        })
    }) {
        unread.insert("add-ons");
    }

    // EKS refuses to list access entries of a cluster that only uses the
    // aws-auth ConfigMap; that cluster has none.
    if cluster.authentication_mode != "CONFIG_MAP" {
        let listed = names(ctx, of_cluster("list-access-entries"), "accessEntries");
        if !children(ctx, listed, &mut cluster.access_entries, |ctx, principal| {
            let of_principal = |operation: &str| of_cluster(operation).arg("--principal-arn", &principal);
            let live = object(ctx, of_principal("describe-access-entry"), "accessEntry")?;
            // Shape to verify: `associatedAccessPolicies[]` with
            // `policyArn` and `accessScope{type, namespaces}`.
            let policies = list(
                ctx,
                of_principal("list-associated-access-policies"),
                "associatedAccessPolicies",
            )
            .map(|policies| {
                policies
                    .iter()
                    .map(|policy| AccessPolicy {
                        policy_arn: text(policy, "policyArn"),
                        scope: text(&policy["accessScope"], "type"),
                        namespaces: texts(&policy["accessScope"]["namespaces"]),
                    })
                    .collect()
            });
            Some(AccessEntry {
                arn: some_text(&live, "accessEntryArn").unwrap_or_else(|| format!("{arn}/access-entry/{principal}")),
                principal_arn: principal,
                // Values to verify: STANDARD, EC2, EC2_LINUX,
                // EC2_WINDOWS, FARGATE_LINUX, HYBRID_LINUX.
                entry_type: text(&live, "type"),
                kubernetes_groups: texts(&live["kubernetesGroups"]),
                username: text(&live, "username"),
                tags: string_map(&live["tags"]),
                policies,
            })
        }) {
            unread.insert("access entries");
        }
    }

    // Shape to verify: the list holds summaries (`associationId`, `namespace`,
    // `serviceAccount`, `ownerArn`); the rest is only in the description.
    let listed = list(ctx, of_cluster("list-pod-identity-associations"), "associations").map(|listed| {
        let ids: BTreeSet<String> = listed.iter().filter_map(|item| some_text(item, "associationId")).collect();
        ids.into_iter().collect()
    });
    if !children(ctx, listed, &mut cluster.pod_identities, |ctx, id| {
        let describe = of_cluster("describe-pod-identity-association").arg("--association-id", &id);
        let live = object(ctx, describe, "association")?;
        Some(PodIdentityAssociation {
            arn: some_text(&live, "associationArn").unwrap_or_else(|| format!("{arn}/pod-identity-association/{id}")),
            id,
            namespace: text(&live, "namespace"),
            service_account: text(&live, "serviceAccount"),
            role_arn: text(&live, "roleArn"),
            owner_arn: some_text(&live, "ownerArn"),
            disable_session_tags: live["disableSessionTags"] == true,
            policy: some_text(&live, "policy"),
            target_role_arn: some_text(&live, "targetRoleArn"),
            tags: string_map(&live["tags"]),
        })
    }) {
        unread.insert("pod identity associations");
    }

    cluster.arn = arn;
    cluster.unread = unread.into_iter().map(str::to_string).collect();
    Some(cluster)
}

fn node_group(live: &Value, cluster_arn: &str, name: &str) -> NodeGroup {
    let scaling = &live["scalingConfig"];
    NodeGroup {
        name: name.to_string(),
        arn: some_text(live, "nodegroupArn").unwrap_or_else(|| format!("{cluster_arn}/nodegroup/{name}")),
        status: text(live, "status"),
        capacity_type: text(live, "capacityType"),
        node_role_arn: text(live, "nodeRole"),
        subnet_ids: texts(&live["subnets"]),
        scaling: match (
            scaling["minSize"].as_i64(),
            scaling["desiredSize"].as_i64(),
            scaling["maxSize"].as_i64(),
        ) {
            (Some(min), Some(desired), Some(max)) => Some(Scaling { min, desired, max }),
            _ => None,
        },
        instance_types: texts(&live["instanceTypes"]),
        ami_type: text(live, "amiType"),
        release_version: text(live, "releaseVersion"),
        version: text(live, "version"),
        disk_size: live["diskSize"].as_i64(),
        labels: string_map(&live["labels"]),
        taints: live["taints"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|taint| Taint {
                key: text(taint, "key"),
                value: some_text(taint, "value"),
                effect: text(taint, "effect"),
            })
            .collect(),
        update_config: block(
            &live["updateConfig"],
            &["maxUnavailable", "maxUnavailablePercentage", "updateStrategy"],
        ),
        // Without `enabled`, which the provider's block has no field for: it
        // reads a warm pool that is switched off as a block too
        // (`flattenWarmPoolConfig`, `internal/service/eks/node_group.go:1342`).
        warm_pool_config: block(
            &live["warmPoolConfig"],
            &["maxGroupPreparedCapacity", "minSize", "poolState", "reuseOnScaleIn"],
        ),
        launch_template: live["launchTemplate"].is_object().then(|| LaunchTemplate {
            id: text(&live["launchTemplate"], "id"),
            name: text(&live["launchTemplate"], "name"),
            version: text(&live["launchTemplate"], "version"),
        }),
        // `sourceSecurityGroups` here; the provider's field, and so the
        // package's, is `sourceSecurityGroupIds` (name to verify).
        remote_access: live["remoteAccess"].is_object().then(|| RemoteAccess {
            ec2_ssh_key: some_text(&live["remoteAccess"], "ec2SshKey"),
            source_security_groups: texts(&live["remoteAccess"]["sourceSecurityGroups"]),
        }),
        tags: string_map(&live["tags"]),
    }
}

/// The roles `clusters` refer to that live in `account`, each read once.
fn roles(ctx: &Ctx, account: &str, clusters: &[Cluster]) -> Vec<Result<Role, Missing>> {
    // Name -> ARN. AWS's own roles are not a manifest's to import.
    let wanted: BTreeMap<&str, &str> = clusters
        .iter()
        .flat_map(Cluster::references)
        .filter(|reference| reference.kind == "iam:role" && aws_made(reference.id).is_none())
        .filter_map(|reference| Some((role_name(reference.id, account)?, reference.id)))
        .collect();

    let iam = |operation: &str, name: &str| call("iam", operation, account, None).arg("--role-name", name);
    ctx.for_each_parallel(wanted.into_iter().collect(), |ctx, (name, arn)| {
        let live = find(ctx, iam("get-role", name), "Role", arn)?;
        let attached_policies = list(ctx, iam("list-attached-role-policies", name), "AttachedPolicies")
            .map(|policies| policies.iter().map(|policy| text(policy, "PolicyArn")).collect());
        let arn = some_text(&live, "Arn").unwrap_or_else(|| format!("arn:aws:iam::{account}:role/{name}"));
        Ok(Role {
            account: account.to_string(),
            name: name.to_string(),
            path: some_text(&live, "Path").unwrap_or_else(|| role_path(&arn).to_string()),
            arn,
            trust_policy: live["AssumeRolePolicyDocument"].clone(),
            description: some_text(&live, "Description"),
            max_session_duration: live["MaxSessionDuration"].as_i64(),
            permissions_boundary: some_text(&live["PermissionsBoundary"], "PermissionsBoundaryArn"),
            tags: tag_list(&live["Tags"]),
            attached_policies,
            inline_policies: inline_policies(ctx, account, name),
        })
    })
}

/// The customer managed policies attached to `roles`: the account's own, not
/// the ones AWS manages. A policy that cannot be read is noted and left out.
fn policies(ctx: &Ctx, account: &str, roles: &[Role]) -> Vec<Policy> {
    let own = format!(":iam::{account}:policy/");
    let wanted: BTreeSet<&str> = roles
        .iter()
        .flat_map(|role| role.attached_policies.iter().flatten())
        .map(String::as_str)
        .filter(|arn| arn.starts_with("arn:") && arn.contains(&own))
        .collect();
    let policies = ctx.for_each_parallel(wanted.into_iter().collect(), |ctx, arn| {
        let iam = |operation: &str| call("iam", operation, account, None).arg("--policy-arn", arn);
        let live = object(ctx, iam("get-policy"), "Policy")?;
        // A failed read of the version is noted; the policy is still there.
        let document = some_text(&live, "DefaultVersionId")
            .and_then(|version| object(ctx, iam("get-policy-version").arg("--version-id", &version), "PolicyVersion"))
            .map(|version| version["Document"].clone())
            .filter(Value::is_object);
        Some(Policy {
            account: account.to_string(),
            name: some_text(&live, "PolicyName")
                .unwrap_or_else(|| arn.rsplit('/').next().unwrap_or_default().to_string()),
            arn: arn.to_string(),
            path: some_text(&live, "Path").unwrap_or_else(|| "/".to_string()),
            description: some_text(&live, "Description"),
            document,
            tags: tag_list(&live["Tags"]),
        })
    });
    policies.into_iter().flatten().collect()
}

/// All inline policies of a role, or `None` when any of them is unreadable.
fn inline_policies(ctx: &Ctx, account: &str, role: &str) -> Option<Vec<InlinePolicy>> {
    let iam = |operation: &str| call("iam", operation, account, None).arg("--role-name", role);
    let mut policies = Vec::new();
    for name in names(ctx, iam("list-role-policies"), "PolicyNames")? {
        let get = iam("get-role-policy").arg("--policy-name", &name);
        let document = object(ctx, get, "PolicyDocument")?;
        policies.push(InlinePolicy { name, document });
    }
    Some(policies)
}

/// `(region, account, key id)` of a KMS key ARN.
pub(super) fn key_arn_parts(arn: &str) -> Option<(&str, &str, &str)> {
    let mut parts = arn.splitn(6, ':');
    let (Some("arn"), Some(_), Some("kms"), Some(region), Some(account), Some(resource)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return None;
    };
    Some((region, account, resource.strip_prefix("key/")?))
}

/// Keys that encrypt secrets of `clusters`, when they are in the cluster's
/// own account and region. Any other key is not one a cluster XR can import.
fn keys(ctx: &Ctx, account: &str, clusters: &[Cluster]) -> Vec<Result<Key, Missing>> {
    let mut wanted: BTreeSet<(&str, &str, &str)> = BTreeSet::new();
    for cluster in clusters {
        for encryption in &cluster.encryption {
            if let Some((region, owner, id)) = key_arn_parts(&encryption.key_arn) {
                if owner == account && region == cluster.region {
                    wanted.insert((region, &encryption.key_arn, id));
                }
            }
        }
    }
    ctx.for_each_parallel(wanted.into_iter().collect(), |ctx, (region, arn, id)| {
        let kms = |operation: &str| call("kms", operation, account, Some(region)).arg("--key-id", arn);
        let live = find(ctx, kms("describe-key"), "KeyMetadata", arn)?;
        Ok(Key {
            account: account.to_string(),
            region: region.to_string(),
            id: id.to_string(),
            arn: arn.to_string(),
            description: text(&live, "Description"),
            spec: text(&live, "KeySpec"),
            usage: text(&live, "KeyUsage"),
            enabled: live["Enabled"].as_bool(),
            // Asked only of a key whose material KMS made, as the provider
            // does (`findKeyInfo`, `internal/service/kms/key.go:350`); no
            // other key has automatic rotation.
            rotation: match live["Origin"].as_str() {
                Some(origin) if origin != "AWS_KMS" => Some(false),
                _ => rotation(ctx, kms("get-key-rotation-status")),
            },
            custom_key_store_id: some_text(&live, "CustomKeyStoreId"),
            xks_key_id: some_text(&live["XksKeyConfiguration"], "Id"),
            aliases: list(ctx, kms("list-aliases"), "Aliases")
                .map(|aliases| aliases.iter().map(|alias| text(alias, "AliasName")).collect()),
            // KMS names the pair TagKey/TagValue, unlike IAM (shape to verify).
            tags: list(ctx, kms("list-resource-tags"), "Tags").map(|tags| {
                tags.iter()
                    .filter_map(|tag| Some((tag["TagKey"].as_str()?.to_string(), text(tag, "TagValue"))))
                    .collect()
            }),
        })
    })
}

/// `KeyRotationEnabled`, or `None` after noting why it is not known.
fn rotation(ctx: &Ctx, call: AwsCall) -> Option<bool> {
    let enabled = ctx.read(call.clone())?["KeyRotationEnabled"].as_bool();
    if enabled.is_none() {
        unexpected(ctx, &call, "KeyRotationEnabled");
    }
    enabled
}

/// IAM OIDC providers of the account whose URL is an EKS issuer. Providers
/// for anything else (GitHub Actions, ...) are not this domain's.
fn oidc_providers(ctx: &Ctx, account: &str) -> Vec<OidcProvider> {
    let listed = list(
        ctx,
        call("iam", "list-open-id-connect-providers", account, None),
        "OpenIDConnectProviderList",
    );
    let arns: BTreeSet<String> = listed
        .iter()
        .flatten()
        .filter_map(|provider| some_text(provider, "Arn"))
        .filter(|arn| arn.contains(":oidc-provider/oidc.eks."))
        .collect();
    let mut providers = Vec::new();
    for arn in arns {
        let get = call("iam", "get-open-id-connect-provider", account, None).arg("--open-id-connect-provider-arn", &arn);
        let Some(live) = ctx.read(get.clone()) else {
            continue;
        };
        let Some(url) = some_text(&live, "Url") else {
            unexpected(ctx, &get, "Url");
            continue;
        };
        providers.push(OidcProvider {
            account: account.to_string(),
            arn,
            url,
            client_ids: texts(&live["ClientIDList"]),
            thumbprints: texts(&live["ThumbprintList"]),
            tags: tag_list(&live["Tags"]),
        });
    }
    providers
}
