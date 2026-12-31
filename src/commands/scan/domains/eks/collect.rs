//! Reads EKS and the IAM, KMS, SQS and EventBridge resources clusters refer to.
//!
//! Every failed read is noted (`Ctx::read`) and leaves a hole the inventory
//! can show: a cluster that could not be described is absent, a child list
//! that could not be read is named in `Cluster::unread`, a role whose
//! policies could not be listed has `None` there. Mapping reads those holes
//! as "unknown", never as "nothing there". What a cluster names and AWS says
//! does not exist is in `Inventory::gone`.

use super::{
    aws_made, role_name, role_path, AccessEntry, AccessPolicy, Addon, AutoMode, Cluster,
    Encryption, FargateProfile, FargateSelector, IngressRule, InlinePolicy, Inventory, Karpenter,
    Key, LaunchTemplate, NodeGroup, OidcProvider, PodIdentityAssociation, Policy, Queue,
    RemoteAccess, Role, Rule, Scaling, Tags, Taint, Target, SPOT_ROLE,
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
        &AwsError::new(
            "UnexpectedAnswer",
            format!("the answer has no `{key}` of the expected type"),
        ),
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
    value[key]
        .as_str()
        .filter(|text| !text.is_empty())
        .map(str::to_string)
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
    let known = answered
        .iter()
        .filter(|(key, value)| fields.contains(&key.as_str()) && !value.is_null());
    Some(Value::Object(
        known
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
    ))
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
            let listed = names(
                ctx,
                call("eks", "list-clusters", &account, Some(&region)),
                "clusters",
            );
            ctx.for_each_parallel(listed.unwrap_or_default(), |ctx, name| {
                cluster(ctx, &account, &region, &name)
            })
        });
        let mut clusters: Vec<Cluster> = regions.into_iter().flatten().flatten().collect();
        // Everything else is read only for what clusters refer to, so an
        // account without clusters costs one call per region.
        let mut read = Inventory::default();
        if !clusters.is_empty() {
            service_account_roles(ctx, &account, &mut clusters);
            let mut asked = BTreeSet::new();
            read.roles = existing(roles(ctx, &account, &clusters, &mut asked), &mut read.gone);
            read.policies = policies(ctx, &account, &read.roles, &mut asked);
            for cluster in &mut clusters {
                let allowed = |service, action| {
                    allowed_on(
                        &cluster.karpenter,
                        &read.roles,
                        &read.policies,
                        service,
                        action,
                    )
                };
                let (queues, nodes) =
                    (allowed("sqs", "receivemessage"), allowed("iam", "passrole"));
                cluster.karpenter.queue_arns = queues;
                cluster.karpenter.node_role_arns = nodes;
            }
            // The roles that only Karpenter's policy names.
            let of_nodes = existing(roles(ctx, &account, &clusters, &mut asked), &mut read.gone);
            read.policies
                .extend(policies(ctx, &account, &of_nodes, &mut asked));
            read.roles.extend(of_nodes);
            read.rules = rules(ctx, &account, &clusters);
            read.queues = existing(queues(ctx, &account, &clusters), &mut read.gone);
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
        inventory.queues.extend(account.queues);
        inventory.rules.extend(account.rules);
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
        Err(error) => Err(missing(ctx, &call, &error, arn)),
    }
}

/// Notes the failed read of the thing at `arn`, and says whether it is gone.
fn missing(ctx: &Ctx, call: &AwsCall, error: &AwsError, arn: &str) -> Missing {
    ctx.note_unread(call, error);
    match error.code.as_str() {
        // IAM's code, KMS's, and the two SQS has.
        "NoSuchEntity"
        | "NotFoundException"
        | "AWS.SimpleQueueService.NonExistentQueue"
        | "QueueDoesNotExist" => Missing::Gone(arn.to_string()),
        _ => Missing::Unread,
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

/// As the provider reads it (`Read` and `flattenReferencedSecurityGroup`,
/// `internal/service/ec2/vpc_security_group_ingress_rule.go:247-269` and
/// `:420` of upbound/terraform-provider-aws at 582d6d5ef287).
fn ingress_rule(live: &Value, account: &str) -> IngressRule {
    let mut settings = Map::new();
    for (field, key) in [
        ("cidrIpv4", "CidrIpv4"),
        ("cidrIpv6", "CidrIpv6"),
        ("description", "Description"),
        ("ipProtocol", "IpProtocol"),
        ("prefixListId", "PrefixListId"),
    ] {
        settings.extend(some_text(live, key).map(|text| (field.to_string(), json!(text))));
    }
    for (field, key) in [("fromPort", "FromPort"), ("toPort", "ToPort")] {
        settings.extend(
            live[key]
                .as_i64()
                .filter(|port| *port != -1)
                .map(|port| (field.to_string(), json!(port))),
        );
    }
    let source = &live["ReferencedGroupInfo"];
    settings.extend(some_text(source, "GroupId").map(|group| {
        let group = match some_text(source, "UserId").filter(|owner| owner != account) {
            Some(owner) => format!("{owner}/{group}"),
            None => group,
        };
        ("referencedSecurityGroupId".to_string(), json!(group))
    }));
    IngressRule {
        id: text(live, "SecurityGroupRuleId"),
        settings: Value::Object(settings),
        tags: tag_list(&live["Tags"]),
    }
}

fn cluster(ctx: &Ctx, account: &str, region: &str, name: &str) -> Option<Cluster> {
    let eks = |operation: &str| call("eks", operation, account, Some(region));
    let of_cluster = |operation: &str| eks(operation).arg("--cluster-name", name);
    let live = object(ctx, eks("describe-cluster").arg("--name", name), "cluster")?;
    let vpc = &live["resourcesVpcConfig"];
    let network = &live["kubernetesNetworkConfig"];
    let compute = &live["computeConfig"];
    let arn = some_text(&live, "arn")
        .unwrap_or_else(|| format!("arn:aws:eks:{region}:{account}:cluster/{name}"));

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
            &[
                "controlPlaneInstanceType",
                "controlPlanePlacement",
                "etcdInstanceType",
                "etcdPlacement",
                "outpostArns",
            ],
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
        let live = object(
            ctx,
            of_cluster("describe-addon").arg("--addon-name", &addon),
            "addon",
        )?;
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
        if !children(
            ctx,
            listed,
            &mut cluster.access_entries,
            |ctx, principal| {
                let of_principal =
                    |operation: &str| of_cluster(operation).arg("--principal-arn", &principal);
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
                    arn: some_text(&live, "accessEntryArn")
                        .unwrap_or_else(|| format!("{arn}/access-entry/{principal}")),
                    principal_arn: principal,
                    // Values to verify: STANDARD, EC2, EC2_LINUX,
                    // EC2_WINDOWS, FARGATE_LINUX, HYBRID_LINUX.
                    entry_type: text(&live, "type"),
                    kubernetes_groups: texts(&live["kubernetesGroups"]),
                    username: text(&live, "username"),
                    tags: string_map(&live["tags"]),
                    policies,
                })
            },
        ) {
            unread.insert("access entries");
        }
    }

    // Shape to verify: the list holds summaries (`associationId`, `namespace`,
    // `serviceAccount`, `ownerArn`); the rest is only in the description.
    let listed = list(
        ctx,
        of_cluster("list-pod-identity-associations"),
        "associations",
    )
    .map(|listed| {
        let ids: BTreeSet<String> = listed
            .iter()
            .filter_map(|item| some_text(item, "associationId"))
            .collect();
        ids.into_iter().collect()
    });
    if !children(ctx, listed, &mut cluster.pod_identities, |ctx, id| {
        let describe = of_cluster("describe-pod-identity-association").arg("--association-id", &id);
        let live = object(ctx, describe, "association")?;
        Some(PodIdentityAssociation {
            arn: some_text(&live, "associationArn")
                .unwrap_or_else(|| format!("{arn}/pod-identity-association/{id}")),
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

    let listed = names(
        ctx,
        of_cluster("list-fargate-profiles"),
        "fargateProfileNames",
    );
    if !children(
        ctx,
        listed,
        &mut cluster.fargate_profiles,
        |ctx, profile| {
            let describe =
                of_cluster("describe-fargate-profile").arg("--fargate-profile-name", &profile);
            let live = object(ctx, describe, "fargateProfile")?;
            Some(FargateProfile {
                arn: some_text(&live, "fargateProfileArn")
                    .unwrap_or_else(|| format!("{arn}/fargateprofile/{profile}")),
                name: profile,
                status: text(&live, "status"),
                role_arn: text(&live, "podExecutionRoleArn"),
                subnet_ids: texts(&live["subnets"]),
                selectors: live["selectors"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|selector| FargateSelector {
                        namespace: text(selector, "namespace"),
                        labels: string_map(&selector["labels"]),
                    })
                    .collect(),
                tags: string_map(&live["tags"]),
            })
        },
    ) {
        unread.insert("Fargate profiles");
    }

    let group = &cluster.cluster_security_group_id;
    if !group.is_empty() {
        let rules = call(
            "ec2",
            "describe-security-group-rules",
            account,
            Some(region),
        )
        .arg("--filters", &format!("Name=group-id,Values={group}"));
        match list(ctx, rules, "SecurityGroupRules") {
            Some(rules) => {
                cluster.ingress_rules = rules
                    .iter()
                    .filter(|rule| rule["IsEgress"] == false)
                    .map(|rule| ingress_rule(rule, account))
                    .collect();
                cluster.ingress_rules.sort_by(|a, b| a.id.cmp(&b.id));
            }
            None => {
                unread.insert("ingress rules");
            }
        }
    }

    cluster.arn = arn;
    cluster.unread = unread.into_iter().map(str::to_string).collect();
    Some(cluster)
}

fn node_group(live: &Value, cluster_arn: &str, name: &str) -> NodeGroup {
    let scaling = &live["scalingConfig"];
    NodeGroup {
        name: name.to_string(),
        arn: some_text(live, "nodegroupArn")
            .unwrap_or_else(|| format!("{cluster_arn}/nodegroup/{name}")),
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
            &[
                "maxUnavailable",
                "maxUnavailablePercentage",
                "updateStrategy",
            ],
        ),
        // Without `enabled`, which the provider's block has no field for: it
        // reads a warm pool that is switched off as a block too
        // (`flattenWarmPoolConfig`, `internal/service/eks/node_group.go:1342`).
        warm_pool_config: block(
            &live["warmPoolConfig"],
            &[
                "maxGroupPreparedCapacity",
                "minSize",
                "poolState",
                "reuseOnScaleIn",
            ],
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

/// The roles `clusters` refer to that live in `account`, each read once:
/// `asked` holds the names of the ones that were asked for before.
fn roles(
    ctx: &Ctx,
    account: &str,
    clusters: &[Cluster],
    asked: &mut BTreeSet<String>,
) -> Vec<Result<Role, Missing>> {
    // Name -> ARN. AWS's own roles are not a manifest's to import, but for
    // the one EC2 Spot uses.
    let mut wanted: BTreeMap<&str, &str> = clusters
        .iter()
        .flat_map(Cluster::references)
        .filter(|reference| reference.kind == "iam:role")
        .filter(|reference| aws_made(reference.id).is_none() || reference.id.ends_with(SPOT_ROLE))
        .filter_map(|reference| Some((role_name(reference.id, account)?, reference.id)))
        .collect();
    wanted.retain(|name, _| asked.insert(name.to_string()));

    let iam = |operation: &str, name: &str| {
        call("iam", operation, account, None).arg("--role-name", name)
    };
    ctx.for_each_parallel(wanted.into_iter().collect(), |ctx, (name, arn)| {
        let live = find(ctx, iam("get-role", name), "Role", arn)?;
        let attached_policies = list(
            ctx,
            iam("list-attached-role-policies", name),
            "AttachedPolicies",
        )
        .map(|policies| {
            policies
                .iter()
                .map(|policy| text(policy, "PolicyArn"))
                .collect()
        });
        let arn = some_text(&live, "Arn")
            .unwrap_or_else(|| format!("arn:aws:iam::{account}:role/{name}"));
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
/// the ones AWS manages, and none that is `asked` for already. A policy that
/// cannot be read is noted and left out.
fn policies(ctx: &Ctx, account: &str, roles: &[Role], asked: &mut BTreeSet<String>) -> Vec<Policy> {
    let own = format!(":iam::{account}:policy/");
    let mut wanted: BTreeSet<&str> = roles
        .iter()
        .flat_map(|role| role.attached_policies.iter().flatten())
        .map(String::as_str)
        .filter(|arn| arn.starts_with("arn:") && arn.contains(&own))
        .collect();
    wanted.retain(|arn| asked.insert(arn.to_string()));
    let policies = ctx.for_each_parallel(wanted.into_iter().collect(), |ctx, arn| {
        let iam = |operation: &str| call("iam", operation, account, None).arg("--policy-arn", arn);
        let live = object(ctx, iam("get-policy"), "Policy")?;
        // A failed read of the version is noted; the policy is still there.
        let document = some_text(&live, "DefaultVersionId")
            .and_then(|version| {
                object(
                    ctx,
                    iam("get-policy-version").arg("--version-id", &version),
                    "PolicyVersion",
                )
            })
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
        let kms =
            |operation: &str| call("kms", operation, account, Some(region)).arg("--key-id", arn);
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
            aliases: list(ctx, kms("list-aliases"), "Aliases").map(|aliases| {
                aliases
                    .iter()
                    .map(|alias| text(alias, "AliasName"))
                    .collect()
            }),
            // KMS names the pair TagKey/TagValue, unlike IAM (shape to verify).
            tags: list(ctx, kms("list-resource-tags"), "Tags").map(|tags| {
                tags.iter()
                    .filter_map(|tag| {
                        Some((tag["TagKey"].as_str()?.to_string(), text(tag, "TagValue")))
                    })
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
        let get = call("iam", "get-open-id-connect-provider", account, None)
            .arg("--open-id-connect-provider-arn", &arn);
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

/// The statements of `trust` that let somebody in through the OIDC provider
/// with this ARN: a cluster's service accounts, whichever they are.
fn trusting<'t>(trust: &'t Value, provider: &'t str) -> impl Iterator<Item = &'t Value> {
    any_of(&trust["Statement"]).filter(move |statement| {
        statement["Effect"] == "Allow"
            && any_of(&statement["Principal"]["Federated"]).any(|principal| principal == provider)
    })
}

/// Whether `trust` lets the service account `karpenter`, in any one
/// namespace, in through the OIDC provider with this ARN.
fn trusts_karpenter(trust: &Value, provider: &str, issuer: &str) -> bool {
    let subject = format!("{issuer}:sub");
    trusting(trust, provider).any(|statement| {
        let tests =
            ["StringEquals", "StringLike"].map(|test| &statement["Condition"][test][&subject]);
        let accounts = tests.into_iter().flat_map(any_of).filter_map(Value::as_str);
        let karpenter = |account: &str| {
            account.starts_with("system:serviceaccount:") && account.ends_with(":karpenter")
        };
        accounts.into_iter().any(karpenter)
    })
}

/// What a field of a policy document holds: IAM answers a list of one as
/// either the list or its item.
fn any_of(value: &Value) -> impl Iterator<Item = &Value> {
    match value {
        Value::Null => &[],
        Value::Array(items) => items.as_slice(),
        other => std::slice::from_ref(other),
    }
    .iter()
}

/// Finds the roles that the service accounts of each cluster get through its
/// OIDC provider; which of them are Karpenter's, that is of the service
/// account `karpenter`, as are the ones a pod identity association gives it;
/// and the role of EC2 Spot for the clusters that have one of those.
fn service_account_roles(ctx: &Ctx, account: &str, clusters: &mut [Cluster]) {
    // With their trust policies. A failed read is noted.
    let roles = list(ctx, call("iam", "list-roles", account, None), "Roles").unwrap_or_default();
    let spot = roles
        .iter()
        .filter_map(|role| some_text(role, "Arn"))
        .find(|arn| arn.ends_with(SPOT_ROLE));
    for cluster in clusters {
        let issuer = cluster.oidc_issuer.trim_start_matches("https://");
        let provider = format!("arn:aws:iam::{account}:oidc-provider/{issuer}");
        let trust = |role: &Value| role["AssumeRolePolicyDocument"].clone();
        let trusted: Vec<&Value> = roles
            .iter()
            .filter(|role| !issuer.is_empty() && trusting(&trust(role), &provider).next().is_some())
            .collect();
        cluster.service_account_role_arns = trusted
            .iter()
            .filter_map(|role| some_text(role, "Arn"))
            .collect();
        cluster.service_account_role_arns.sort();
        let of_karpenter = trusted
            .into_iter()
            .filter(|role| trusts_karpenter(&trust(role), &provider, issuer));
        let of_karpenter = of_karpenter.filter_map(|role| some_text(role, "Arn"));
        let associated = cluster
            .pod_identities
            .iter()
            .filter(|association| {
                association.service_account == "karpenter" && !association.role_arn.is_empty()
            })
            .map(|association| association.role_arn.clone());
        let arns: BTreeSet<String> = of_karpenter.chain(associated).collect();
        cluster.karpenter = Karpenter {
            spot_role_arn: spot.clone().filter(|_| !arns.is_empty()),
            role_arns: arns.into_iter().collect(),
            ..Karpenter::default()
        };
    }
}

/// ARNs of the queues (`sqs`) or roles (`iam`) on which a policy of
/// Karpenter's roles, inline or of the account's own, allows `action`. Only a
/// whole ARN counts: a pattern says nothing about which one is Karpenter's.
fn allowed_on(
    karpenter: &Karpenter,
    roles: &[Role],
    policies: &[Policy],
    service: &str,
    action: &str,
) -> Vec<String> {
    let kind = if service == "iam" { "role/" } else { "" };
    let allows = |allowed: &Value| {
        let allowed = allowed.as_str().unwrap_or_default().to_ascii_lowercase();
        allowed == "*"
            || allowed
                .strip_prefix(service)
                .is_some_and(|rest| rest == ":*" || rest.strip_prefix(':') == Some(action))
    };
    let named = |arn: &str| {
        let parts: Vec<&str> = arn.splitn(6, ':').collect();
        matches!(parts[..], ["arn", _, of, _, _, resource] if of == service && resource.starts_with(kind))
            && !arn.contains(['*', '?'])
    };
    let roles = roles
        .iter()
        .filter(|role| karpenter.role_arns.contains(&role.arn));
    let documents = roles.flat_map(|role| {
        let inline = role
            .inline_policies
            .iter()
            .flatten()
            .map(|policy| &policy.document);
        let attached = policies.iter().filter(|policy| {
            role.attached_policies
                .iter()
                .flatten()
                .any(|arn| *arn == policy.arn)
        });
        inline.chain(attached.filter_map(|policy| policy.document.as_ref()))
    });
    let arns: BTreeSet<&str> = documents
        .flat_map(|document| any_of(&document["Statement"]))
        .filter(|statement| {
            statement["Effect"] == "Allow" && any_of(&statement["Action"]).any(allows)
        })
        .flat_map(|statement| any_of(&statement["Resource"]))
        .filter_map(Value::as_str)
        .filter(|arn| named(arn))
        .collect();
    arns.into_iter().map(str::to_string).collect()
}

/// `(region, queue ARN, queue name)` of each queue of Karpenter that is in the
/// account and region of its cluster. Karpenter reads no other.
fn own_queues<'c>(account: &str, clusters: &'c [Cluster]) -> BTreeSet<(&'c str, &'c str, &'c str)> {
    let of_cluster = |cluster: &'c Cluster| {
        let prefix = format!(":sqs:{}:{account}:", cluster.region);
        let arns = cluster.karpenter.queue_arns.iter();
        arns.filter_map(move |arn| {
            Some((
                cluster.region.as_str(),
                arn.as_str(),
                arn.split_once(&prefix)?.1,
            ))
        })
    };
    clusters.iter().flat_map(of_cluster).collect()
}

/// The attributes of a queue the provider has a parameter for, and its name
/// for each (`queueAttributeMap`, `internal/service/sqs/queue.go:178` of
/// upbound/terraform-provider-aws at 582d6d5ef287). SQS answers numbers and
/// booleans as text too.
const QUEUE_ATTRIBUTES: [(&str, &str); 15] = [
    ("ContentBasedDeduplication", "contentBasedDeduplication"),
    ("DeduplicationScope", "deduplicationScope"),
    ("DelaySeconds", "delaySeconds"),
    ("FifoQueue", "fifoQueue"),
    ("FifoThroughputLimit", "fifoThroughputLimit"),
    (
        "KmsDataKeyReusePeriodSeconds",
        "kmsDataKeyReusePeriodSeconds",
    ),
    ("KmsMasterKeyId", "kmsMasterKeyId"),
    ("MaximumMessageSize", "maxMessageSize"),
    ("MessageRetentionPeriod", "messageRetentionSeconds"),
    ("Policy", "policy"),
    ("ReceiveMessageWaitTimeSeconds", "receiveWaitTimeSeconds"),
    ("RedriveAllowPolicy", "redriveAllowPolicy"),
    ("RedrivePolicy", "redrivePolicy"),
    ("SqsManagedSseEnabled", "sqsManagedSseEnabled"),
    ("VisibilityTimeout", "visibilityTimeoutSeconds"),
];

/// Karpenter's queues: their settings and tags. Never a message.
fn queues(ctx: &Ctx, account: &str, clusters: &[Cluster]) -> Vec<Result<Queue, Missing>> {
    ctx.for_each_parallel(
        own_queues(account, clusters).into_iter().collect(),
        |ctx, (region, arn, name)| {
            let sqs = |operation: &str| call("sqs", operation, account, Some(region));
            // The provider knows a queue by its URL.
            let get = sqs("get-queue-url").arg("--queue-name", name);
            let url = match ctx.try_read(&get) {
                Ok(answer) => some_text(&answer, "QueueUrl"),
                Err(error) => return Err(missing(ctx, &get, &error, arn)),
            };
            let Some(url) = url else {
                unexpected(ctx, &get, "QueueUrl");
                return Err(Missing::Unread);
            };
            let of_queue = |operation: &str| sqs(operation).arg("--queue-url", &url);
            let answered = object(
                ctx,
                of_queue("get-queue-attributes").arg("--attribute-names", "All"),
                "Attributes",
            );
            let json = |attribute: &str| -> Option<Value> {
                serde_json::from_str(answered.as_ref()?[attribute].as_str()?).ok()
            };
            // `alias/aws/sqs` is the key AWS manages. An alias of the account's
            // own is left as it is: the queue states it, and which key it is for
            // is not read.
            let key = answered
                .as_ref()
                .and_then(|attributes| some_text(attributes, "KmsMasterKeyId"));
            let key_arn = key.filter(|key| !key.contains("alias/")).map(|key| {
                if key.starts_with("arn:") {
                    key
                } else {
                    format!("arn:aws:kms:{region}:{account}:key/{key}")
                }
            });
            Ok(Queue {
                account: account.to_string(),
                region: region.to_string(),
                name: name.to_string(),
                arn: arn.to_string(),
                policy: json("Policy").filter(Value::is_object),
                key_arn,
                dead_letter_arn: json("RedrivePolicy")
                    .and_then(|redrive| some_text(&redrive, "deadLetterTargetArn")),
                settings: answered.as_ref().map(|attributes| {
                    let known = QUEUE_ATTRIBUTES
                        .into_iter()
                        .filter_map(|(attribute, field)| {
                            let text = attributes[attribute].as_str()?;
                            let value = serde_json::from_str(text)
                                .ok()
                                .filter(|value: &Value| value.is_boolean() || value.is_i64());
                            Some((field.to_string(), value.unwrap_or_else(|| json!(text))))
                        });
                    Value::Object(known.collect())
                }),
                // A queue without tags is answered without the key.
                tags: ctx
                    .read(of_queue("list-queue-tags"))
                    .map(|answer| string_map(&answer["Tags"])),
                url,
            })
        },
    )
}

/// The EventBridge rules that send to Karpenter's queues, each once.
fn rules(ctx: &Ctx, account: &str, clusters: &[Cluster]) -> Vec<Rule> {
    let events = |operation: &str, region: &str| call("events", operation, account, Some(region));
    let listed = ctx.for_each_parallel(
        own_queues(account, clusters).into_iter().collect(),
        |ctx, (region, queue, _)| {
            let list = events("list-rule-names-by-target", region).arg("--target-arn", queue);
            let names = names(ctx, list, "RuleNames").unwrap_or_default();
            names
                .into_iter()
                .map(|name| (region, name, queue.to_string()))
                .collect::<Vec<_>>()
        },
    );
    let mut senders: BTreeMap<(&str, String), Vec<String>> = BTreeMap::new();
    for (region, name, queue) in listed.into_iter().flatten() {
        senders.entry((region, name)).or_default().push(queue);
    }
    ctx.for_each_parallel(
        senders.into_iter().collect(),
        |ctx, ((region, name), queue_arns)| {
            let live = ctx
                .read(events("describe-rule", region).arg("--name", &name))
                .unwrap_or_default();
            let arn = some_text(&live, "Arn")
                .unwrap_or_else(|| format!("arn:aws:events:{region}:{account}:rule/{name}"));
            let targets = list(
                ctx,
                events("list-targets-by-rule", region).arg("--rule", &name),
                "Targets",
            );
            let tags = list(
                ctx,
                events("list-tags-for-resource", region).arg("--resource-arn", &arn),
                "Tags",
            );
            Rule {
                account: account.to_string(),
                region: region.to_string(),
                description: some_text(&live, "Description"),
                event_pattern: some_text(&live, "EventPattern"),
                schedule_expression: some_text(&live, "ScheduleExpression"),
                role_arn: some_text(&live, "RoleArn"),
                state: text(&live, "State"),
                targets: targets.map(|targets| targets.iter().map(target).collect()),
                tags: tags.map(|tags| tag_list(&Value::Array(tags))),
                name,
                arn,
                queue_arns,
            }
        },
    )
}

/// A target as the provider holds it (`internal/service/events/target.go` of
/// upbound/terraform-provider-aws at 582d6d5ef287, `resourceTargetFlatten`).
/// The settings only a target of another service can have are left out: the
/// ones here are of a rule that sends to a queue, and a target of the same
/// rule that is something else is named and not imported.
fn target(live: &Value) -> Target {
    let mut settings = Map::new();
    let mut set = |field: &str, value: Option<Value>| {
        if let Some(value) = value.filter(|value| !value.is_null()) {
            settings.insert(field.to_string(), value);
        }
    };
    for (answered, field) in [
        ("Input", "input"),
        ("InputPath", "inputPath"),
        ("RoleArn", "roleArn"),
    ] {
        set(field, some_text(live, answered).map(Value::from));
    }
    for (answered, field, names) in [
        (
            "DeadLetterConfig",
            "deadLetterConfig",
            &[("Arn", "arn")][..],
        ),
        (
            "InputTransformer",
            "inputTransformer",
            &[
                ("InputPathsMap", "inputPaths"),
                ("InputTemplate", "inputTemplate"),
            ],
        ),
        (
            "RetryPolicy",
            "retryPolicy",
            &[
                ("MaximumEventAgeInSeconds", "maximumEventAgeInSeconds"),
                ("MaximumRetryAttempts", "maximumRetryAttempts"),
            ],
        ),
        (
            "SqsParameters",
            "sqsTarget",
            &[("MessageGroupId", "messageGroupId")],
        ),
    ] {
        let block = &live[answered];
        let known = names.iter().filter(|(from, _)| !block[*from].is_null());
        set(
            field,
            block.is_object().then(|| {
                known
                    .map(|(from, to)| (to.to_string(), block[*from].clone()))
                    .collect()
            }),
        );
    }
    Target {
        id: text(live, "Id"),
        arn: text(live, "Arn"),
        settings: Value::Object(settings),
    }
}
