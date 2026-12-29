//! Made-up EKS answers for the demo organization, in the shapes the AWS CLI
//! documents. Nothing here is copied from a real account.
//!
//! The policy documents are written the way AWS returns them, not the way the
//! packages write them (a single action as a string, a single service in a
//! list), so that the comparison in `map.rs` is exercised.

use super::collect::call;
use crate::commands::scan::aws::MemoryAws;
use crate::commands::scan::synth::DEMO_REGIONS;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// The accounts of `synth::acme()` a scan looks inside (the suspended
/// 141414141414 is not one of them).
const DEMO_ACCOUNTS: [&str; 11] = [
    "111111111111",
    "222222222222",
    "333333333333",
    "444444444444",
    "555555555555",
    "666666666666",
    "777777777777",
    "888888888888",
    "999999999999",
    "121212121212",
    "131313131313",
];

/// The children of one cluster, as their `describe-*` answers.
#[derive(Default)]
pub(super) struct Parts {
    pub nodegroups: Vec<Value>,
    pub addons: Vec<Value>,
    /// Each access entry with its associated access policies.
    pub entries: Vec<(Value, Vec<Value>)>,
    pub associations: Vec<Value>,
}

/// Writes answers into a `MemoryAws` with the calls `collect` makes.
pub(super) struct Fake<'a> {
    aws: &'a mut MemoryAws,
    clusters: BTreeMap<(String, String), Vec<String>>,
    providers: BTreeMap<String, Vec<Value>>,
}

impl<'a> Fake<'a> {
    pub(super) fn new(aws: &'a mut MemoryAws) -> Self {
        Self {
            aws,
            clusters: BTreeMap::new(),
            providers: BTreeMap::new(),
        }
    }

    /// `cluster` is the object `describe-cluster` returns under `cluster`.
    pub(super) fn cluster(&mut self, account: &str, region: &str, cluster: Value, parts: Parts) {
        let name = cluster["name"].as_str().unwrap_or_default().to_string();
        let arn = format!("arn:aws:eks:{region}:{account}:cluster/{name}");
        let eks = |operation: &str| call("eks", operation, account, Some(region));
        let of_cluster = |operation: &str| eks(operation).arg("--cluster-name", &name);
        let names = |items: &[Value], key: &str| -> Vec<Value> { items.iter().map(|item| item[key].clone()).collect() };
        self.clusters
            .entry((account.to_string(), region.to_string()))
            .or_default()
            .push(name.clone());

        let config_map_only = cluster["accessConfig"]["authenticationMode"] == "CONFIG_MAP";
        let mut cluster = cluster;
        cluster["arn"] = json!(arn);
        self.aws
            .answer(eks("describe-cluster").arg("--name", &name), json!({ "cluster": cluster }));

        self.aws.answer(
            of_cluster("list-nodegroups"),
            json!({ "nodegroups": names(&parts.nodegroups, "nodegroupName") }),
        );
        for mut nodegroup in parts.nodegroups {
            let group = nodegroup["nodegroupName"].as_str().unwrap_or_default().to_string();
            nodegroup["clusterName"] = json!(name);
            nodegroup["nodegroupArn"] =
                json!(format!("arn:aws:eks:{region}:{account}:nodegroup/{name}/{group}/0ec7a1b2-demo"));
            self.aws.answer(
                of_cluster("describe-nodegroup").arg("--nodegroup-name", &group),
                json!({ "nodegroup": nodegroup }),
            );
        }

        self.aws.answer(
            of_cluster("list-addons"),
            json!({ "addons": names(&parts.addons, "addonName") }),
        );
        for mut addon in parts.addons {
            let addon_name = addon["addonName"].as_str().unwrap_or_default().to_string();
            addon["clusterName"] = json!(name);
            addon["addonArn"] =
                json!(format!("arn:aws:eks:{region}:{account}:addon/{name}/{addon_name}/5ac8b1c2-demo"));
            self.aws.answer(
                of_cluster("describe-addon").arg("--addon-name", &addon_name),
                json!({ "addon": addon }),
            );
        }

        if config_map_only {
            self.aws.fail(
                of_cluster("list-access-entries"),
                "InvalidRequestException",
                "The cluster's authentication mode must be set to one of [API, API_AND_CONFIG_MAP] to perform this operation.",
            );
        } else {
            let principals: Vec<Value> = parts.entries.iter().map(|(entry, _)| entry["principalArn"].clone()).collect();
            self.aws
                .answer(of_cluster("list-access-entries"), json!({ "accessEntries": principals }));
        }
        for (mut entry, policies) in parts.entries {
            let principal = entry["principalArn"].as_str().unwrap_or_default().to_string();
            let of_principal = |operation: &str| of_cluster(operation).arg("--principal-arn", &principal);
            let principal_name = principal.rsplit('/').next().unwrap_or_default();
            entry["clusterName"] = json!(name);
            entry["accessEntryArn"] = json!(format!(
                "arn:aws:eks:{region}:{account}:access-entry/{name}/role/{account}/{principal_name}/9cc7b1a2-demo"
            ));
            self.aws
                .answer(of_principal("describe-access-entry"), json!({ "accessEntry": entry }));
            self.aws.answer(
                of_principal("list-associated-access-policies"),
                json!({ "clusterName": name, "principalArn": principal, "associatedAccessPolicies": policies }),
            );
        }

        let mut summaries = Vec::new();
        for mut association in parts.associations {
            let id = association["associationId"].as_str().unwrap_or_default().to_string();
            association["clusterName"] = json!(name);
            association["associationArn"] =
                json!(format!("arn:aws:eks:{region}:{account}:podidentityassociation/{name}/{id}"));
            let mut summary = association.clone();
            if let Some(summary) = summary.as_object_mut() {
                summary.retain(|key, _| key != "roleArn" && key != "tags");
            }
            summaries.push(summary);
            self.aws.answer(
                of_cluster("describe-pod-identity-association").arg("--association-id", &id),
                json!({ "association": association }),
            );
        }
        self.aws.answer(
            of_cluster("list-pod-identity-associations"),
            json!({ "associations": summaries }),
        );
    }

    /// A role with `trust` as its trust policy. `extra` is merged into the
    /// `Role` object (`Tags`, `PermissionsBoundary`).
    pub(super) fn role(&mut self, account: &str, name: &str, trust: Value, attached: &[String], extra: Value) {
        let iam = |operation: &str| call("iam", operation, account, None).arg("--role-name", name);
        let mut role = json!({
            "Path": "/",
            "RoleName": name,
            "RoleId": "AROADEMOROLE0000EXAMPLE",
            "Arn": format!("arn:aws:iam::{account}:role/{name}"),
            "CreateDate": "2024-03-04T10:15:00+00:00",
            "AssumeRolePolicyDocument": trust,
            "MaxSessionDuration": 3600,
        });
        if let (Some(role), Some(extra)) = (role.as_object_mut(), extra.as_object()) {
            role.extend(extra.clone());
        }
        self.aws.answer(iam("get-role"), json!({ "Role": role }));
        let attached: Vec<Value> = attached
            .iter()
            .map(|arn| json!({ "PolicyName": arn.rsplit('/').next(), "PolicyArn": arn }))
            .collect();
        self.aws.answer(
            iam("list-attached-role-policies"),
            json!({ "AttachedPolicies": attached }),
        );
        self.aws.answer(iam("list-role-policies"), json!({ "PolicyNames": [] }));
        // The account's own policies among them exist, with some document,
        // until `policy` says what they are.
        let own = format!("arn:aws:iam::{account}:policy/");
        let own_policies: Vec<String> = attached
            .iter()
            .filter_map(|policy| policy["PolicyArn"].as_str()?.strip_prefix(&own).map(str::to_string))
            .collect();
        for policy in own_policies {
            let document = json!({
                "Version": "2012-10-17",
                "Statement": [{ "Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*" }],
            });
            self.policy(account, &policy, document, &[]);
        }
    }

    /// A customer managed policy with one version, `document`.
    pub(super) fn policy(&mut self, account: &str, name: &str, document: Value, tags: &[(String, String)]) {
        let arn = format!("arn:aws:iam::{account}:policy/{name}");
        let iam = |operation: &str| call("iam", operation, account, None).arg("--policy-arn", &arn);
        self.aws.answer(
            iam("get-policy"),
            json!({ "Policy": {
                "PolicyName": name,
                "PolicyId": "ANPADEMOPOLICY000EXAMPLE",
                "Arn": arn,
                "Path": "/",
                "DefaultVersionId": "v1",
                "AttachmentCount": 1,
                "IsAttachable": true,
                "CreateDate": "2024-03-04T10:14:00+00:00",
                "UpdateDate": "2024-03-04T10:14:00+00:00",
                "Tags": tag_list(tags),
            }}),
        );
        self.aws.answer(
            iam("get-policy-version").arg("--version-id", "v1"),
            json!({ "PolicyVersion": {
                "Document": document,
                "VersionId": "v1",
                "IsDefaultVersion": true,
                "CreateDate": "2024-03-04T10:14:00+00:00",
            }}),
        );
    }

    pub(super) fn inline_policy(&mut self, account: &str, role: &str, policy: &str, document: Value) {
        let iam = |operation: &str| call("iam", operation, account, None).arg("--role-name", role);
        self.aws
            .answer(iam("list-role-policies"), json!({ "PolicyNames": [policy] }));
        self.aws.answer(
            iam("get-role-policy").arg("--policy-name", policy),
            json!({ "RoleName": role, "PolicyName": policy, "PolicyDocument": document }),
        );
    }

    /// A customer-managed key. Returns its ARN.
    pub(super) fn key(
        &mut self,
        (account, region, id): (&str, &str, &str),
        description: &str,
        aliases: &[&str],
        tags: &[(String, String)],
    ) -> String {
        let arn = format!("arn:aws:kms:{region}:{account}:key/{id}");
        let kms = |operation: &str| call("kms", operation, account, Some(region)).arg("--key-id", &arn);
        self.aws.answer(
            kms("describe-key"),
            json!({ "KeyMetadata": {
                "AWSAccountId": account,
                "KeyId": id,
                "Arn": arn,
                "CreationDate": "2024-03-04T10:12:00+00:00",
                "Enabled": true,
                "Description": description,
                "KeyUsage": "ENCRYPT_DECRYPT",
                "KeyState": "Enabled",
                "Origin": "AWS_KMS",
                "KeyManager": "CUSTOMER",
                "KeySpec": "SYMMETRIC_DEFAULT",
                "MultiRegion": false,
            }}),
        );
        let aliases: Vec<Value> = aliases
            .iter()
            .map(|alias| {
                json!({
                    "AliasName": alias,
                    "AliasArn": format!("arn:aws:kms:{region}:{account}:{alias}"),
                    "TargetKeyId": id,
                })
            })
            .collect();
        self.aws.answer(kms("list-aliases"), json!({ "Aliases": aliases }));
        let tags: Vec<Value> = tags
            .iter()
            .map(|(key, value)| json!({ "TagKey": key, "TagValue": value }))
            .collect();
        self.aws
            .answer(kms("list-resource-tags"), json!({ "Tags": tags, "Truncated": false }));
        arn
    }

    /// An IAM OIDC provider for `issuer` (`https://oidc.eks...`). Returns its ARN.
    pub(super) fn oidc_provider(
        &mut self,
        account: &str,
        issuer: &str,
        (clients, thumbprints): (&[&str], &[&str]),
        tags: &[(String, String)],
    ) -> String {
        let url = issuer.trim_start_matches("https://");
        let arn = format!("arn:aws:iam::{account}:oidc-provider/{url}");
        self.providers
            .entry(account.to_string())
            .or_default()
            .push(json!({ "Arn": arn }));
        self.aws.answer(
            call("iam", "get-open-id-connect-provider", account, None).arg("--open-id-connect-provider-arn", &arn),
            json!({
                "Url": url,
                "ClientIDList": clients,
                "ThumbprintList": thumbprints,
                "CreateDate": "2024-03-04T10:30:00+00:00",
                "Tags": tag_list(tags),
            }),
        );
        arn
    }

    /// Writes the list answers: every account and region gets one, so that
    /// "no clusters here" is an answer and not a failed read.
    pub(super) fn finish(mut self, accounts: &[&str], regions: &[&str]) {
        for account in accounts {
            for region in regions {
                let names = self
                    .clusters
                    .remove(&(account.to_string(), region.to_string()))
                    .unwrap_or_default();
                self.aws.answer(
                    call("eks", "list-clusters", account, Some(region)),
                    json!({ "clusters": names }),
                );
            }
            let providers = self.providers.remove(*account).unwrap_or_default();
            self.aws.answer(
                call("iam", "list-open-id-connect-providers", account, None),
                json!({ "OpenIDConnectProviderList": providers }),
            );
        }
    }
}

/// The tags a Hops XR of `kind` named `xr` writes on a resource: `Name`, its
/// two own tags and `custom`.
pub(super) fn hops_tags(name: &str, kind: &str, xr: &str, custom: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut tags = vec![
        ("Name".to_string(), name.to_string()),
        ("hops.ops.com.ai/managed".to_string(), "true".to_string()),
        (format!("hops.ops.com.ai/{}", kind.to_lowercase()), xr.to_string()),
    ];
    tags.extend(custom.iter().map(|(key, value)| (key.to_string(), value.to_string())));
    tags
}

/// Tags as EKS returns them: an object.
pub(super) fn tag_map(tags: &[(String, String)]) -> Value {
    Value::Object(tags.iter().map(|(key, value)| (key.clone(), json!(value))).collect())
}

/// Tags as IAM returns them: a list of `Key` and `Value`.
pub(super) fn tag_list(tags: &[(String, String)]) -> Value {
    tags.iter().map(|(key, value)| json!({ "Key": key, "Value": value })).collect()
}

/// A role's `Tags`, to merge into what `get-role` returns.
pub(super) fn role_tags(tags: &[(String, String)]) -> Value {
    json!({ "Tags": tag_list(tags) })
}

pub(super) fn aws_policy(name: &str) -> String {
    format!("arn:aws:iam::aws:policy/{name}")
}

pub(super) fn role_arn(account: &str, name: &str) -> String {
    format!("arn:aws:iam::{account}:role/{name}")
}

/// Trust policy of a role one AWS service assumes, as IAM returns it.
pub(super) fn trust(service: &str, action: Value) -> Value {
    json!({
        "Version": "2012-10-17",
        "Statement": [{ "Effect": "Allow", "Principal": { "Service": service }, "Action": action }],
    })
}

pub(super) fn cluster_trust() -> Value {
    trust("eks.amazonaws.com", json!(["sts:AssumeRole", "sts:TagSession"]))
}

pub(super) fn node_trust() -> Value {
    trust("ec2.amazonaws.com", json!("sts:AssumeRole"))
}

pub(super) fn pod_identity_trust() -> Value {
    json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "AllowEksAuthToAssumeRoleForPodIdentity",
            "Effect": "Allow",
            "Principal": { "Service": "pods.eks.amazonaws.com" },
            "Action": ["sts:TagSession", "sts:AssumeRole"],
        }],
    })
}

/// Trust policy of an IRSA role for one service account.
pub(super) fn irsa_trust(account: &str, issuer: &str, namespace: &str, service_account: &str) -> Value {
    let issuer = issuer.trim_start_matches("https://");
    json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": { "Federated": format!("arn:aws:iam::{account}:oidc-provider/{issuer}") },
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": { "StringEquals": {
                format!("{issuer}:sub"): format!("system:serviceaccount:{namespace}:{service_account}"),
            }},
        }],
    })
}

/// A cluster as `describe-cluster` returns it: API authentication, both
/// endpoints on, no encryption, no Auto Mode. Callers change what differs.
pub(super) fn cluster(account: &str, region: &str, name: &str, role: &str) -> Value {
    let id = made_up_id(name, 0);
    let hex = |salt: u8| made_up_id(name, salt)[..17].to_lowercase();
    json!({
        "name": name,
        "version": "1.33",
        "endpoint": format!("https://{id}.gr7.{region}.eks.amazonaws.com"),
        "roleArn": role_arn(account, role),
        "resourcesVpcConfig": {
            "subnetIds": [format!("subnet-{}", hex(1)), format!("subnet-{}", hex(2)), format!("subnet-{}", hex(3))],
            "securityGroupIds": [],
            "clusterSecurityGroupId": format!("sg-{}", hex(4)),
            "vpcId": format!("vpc-{}", hex(5)),
            "endpointPublicAccess": true,
            "endpointPrivateAccess": true,
            "publicAccessCidrs": ["0.0.0.0/0"],
        },
        "kubernetesNetworkConfig": {
            "serviceIpv4Cidr": "172.20.0.0/16",
            "ipFamily": "ipv4",
            "elasticLoadBalancing": { "enabled": false },
        },
        "logging": { "clusterLogging": [
            { "types": ["api", "audit"], "enabled": true },
            { "types": ["authenticator", "controllerManager", "scheduler"], "enabled": false },
        ]},
        "identity": { "oidc": { "issuer": issuer(region, name) } },
        "status": "ACTIVE",
        "certificateAuthority": { "data": "LS0tLS1CRUdJTiBERU1PIC0tLS0t" },
        "platformVersion": "eks.9",
        "tags": {},
        "health": { "issues": [] },
        // EKS reports the authentication mode alone: whether the cluster's
        // creator was made its admin is asked at creation and never returned.
        "accessConfig": { "authenticationMode": "API" },
        "upgradePolicy": { "supportType": "STANDARD" },
    })
}

/// 32 hex digits that depend only on `name` and `salt`.
fn made_up_id(name: &str, salt: u8) -> String {
    let hash = name
        .bytes()
        .chain([salt])
        .fold(0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C835_u128, |hash, byte| {
            (hash ^ u128::from(byte)).wrapping_mul(0x0000_0000_0100_0000_0000_0000_0000_013B)
        });
    format!("{hash:032X}")
}

/// The OIDC issuer the made-up cluster `name` has.
pub(super) fn issuer(region: &str, name: &str) -> String {
    format!("https://oidc.eks.{region}.amazonaws.com/id/{}", made_up_id(name, 0))
}

/// Turns `cluster` into an Auto Mode cluster with the node role `node_role`.
pub(super) fn auto_mode(cluster: &mut Value, node_role_arn: &str, node_pools: &[&str]) {
    cluster["computeConfig"] = json!({ "enabled": true, "nodePools": node_pools, "nodeRoleArn": node_role_arn });
    cluster["storageConfig"] = json!({ "blockStorage": { "enabled": true } });
    cluster["kubernetesNetworkConfig"]["elasticLoadBalancing"] = json!({ "enabled": true });
}

pub(super) fn encrypt(cluster: &mut Value, key_arn: &str) {
    cluster["encryptionConfig"] = json!([{ "resources": ["secrets"], "provider": { "keyArn": key_arn } }]);
}

/// A managed node group as `describe-nodegroup` returns it, without a launch
/// template.
pub(super) fn nodegroup(name: &str, node_role_arn: &str, capacity_type: &str) -> Value {
    json!({
        "nodegroupName": name,
        "version": "1.33",
        "releaseVersion": "1.33.0-20250519",
        "createdAt": "2025-05-21T09:12:44.211000+00:00",
        "status": "ACTIVE",
        "capacityType": capacity_type,
        "scalingConfig": { "minSize": 2, "maxSize": 6, "desiredSize": 3 },
        "instanceTypes": ["m7g.large"],
        "subnets": [format!("subnet-{}", &made_up_id(name, 1)[..17].to_lowercase()), format!("subnet-{}", &made_up_id(name, 2)[..17].to_lowercase())],
        "amiType": "AL2023_ARM_64_STANDARD",
        "nodeRole": node_role_arn,
        "labels": {},
        "diskSize": 20,
        "health": { "issues": [] },
        "updateConfig": { "maxUnavailable": 1 },
        "tags": {},
    })
}

pub(super) fn addon(name: &str, version: &str) -> Value {
    json!({
        "addonName": name,
        "status": "ACTIVE",
        "addonVersion": version,
        "health": { "issues": [] },
        "createdAt": "2025-05-21T09:20:10.102000+00:00",
        "tags": {},
    })
}

/// An access entry and its policies: `(policy name, scope type, namespaces)`.
pub(super) fn entry(principal: &str, entry_type: &str, groups: &[&str], policies: &[(&str, &str, &[&str])]) -> (Value, Vec<Value>) {
    let user = principal.rsplit('/').next().unwrap_or_default();
    let entry = json!({
        "principalArn": principal,
        "kubernetesGroups": groups,
        "createdAt": "2025-05-21T09:14:02.530000+00:00",
        "tags": {},
        "username": if entry_type == "STANDARD" {
            format!("{}/{{{{SessionName}}}}", principal.replace(":iam:", ":sts:").replace(":role/", ":assumed-role/"))
        } else {
            format!("system:node:{{{{EC2PrivateDNSName}}}}/{user}")
        },
        "type": entry_type,
    });
    let policies = policies
        .iter()
        .map(|(policy, scope, namespaces)| {
            json!({
                "policyArn": format!("arn:aws:eks::aws:cluster-access-policy/{policy}"),
                "accessScope": { "type": scope, "namespaces": namespaces },
                "associatedAt": "2025-05-21T09:14:03.112000+00:00",
            })
        })
        .collect();
    (entry, policies)
}

pub(super) fn association(id: &str, namespace: &str, service_account: &str, role_arn: &str) -> Value {
    json!({
        "namespace": namespace,
        "serviceAccount": service_account,
        "roleArn": role_arn,
        "associationId": id,
        "tags": {},
    })
}

/// The Auto Mode policies AutoEKSCluster attaches to the cluster role.
pub(super) fn auto_cluster_policies() -> Vec<String> {
    [
        "AmazonEKSBlockStoragePolicy",
        "AmazonEKSClusterPolicy",
        "AmazonEKSComputePolicy",
        "AmazonEKSLoadBalancingPolicy",
        "AmazonEKSNetworkingPolicy",
    ]
    .map(aws_policy)
    .to_vec()
}

/// The policy AutoEKSCluster writes for tagging what Auto Mode creates, as
/// IAM returns it.
fn resource_tagging(cluster: &str) -> Value {
    let of_cluster = || json!({ "aws:RequestTag/eks:eks-cluster-name": cluster });
    let statement = |sid: &str, action: Value, resource: Value, like: Option<Value>| {
        let mut condition = json!({ "StringEquals": of_cluster() });
        if let Some(like) = like {
            condition["StringLike"] = like;
        }
        json!({ "Sid": sid, "Effect": "Allow", "Action": action, "Resource": resource, "Condition": condition })
    };
    json!({
        "Version": "2012-10-17",
        "Statement": [
            statement(
                "Compute",
                json!(["ec2:CreateFleet", "ec2:RunInstances", "ec2:CreateLaunchTemplate"]),
                json!("*"),
                Some(json!({
                    "aws:RequestTag/eks:kubernetes-node-class-name": "*",
                    "aws:RequestTag/eks:kubernetes-node-pool-name": "*",
                })),
            ),
            statement(
                "Storage",
                json!(["ec2:CreateVolume", "ec2:CreateSnapshot"]),
                json!(["arn:aws:ec2:*:*:volume/*", "arn:aws:ec2:*:*:snapshot/*"]),
                None,
            ),
            statement(
                "Networking",
                json!("ec2:CreateNetworkInterface"),
                json!("*"),
                Some(json!({ "aws:RequestTag/eks:kubernetes-cni-node-name": "*" })),
            ),
            statement(
                "LoadBalancer",
                json!([
                    "elasticloadbalancing:CreateLoadBalancer",
                    "elasticloadbalancing:CreateTargetGroup",
                    "elasticloadbalancing:CreateListener",
                    "elasticloadbalancing:CreateRule",
                    "ec2:CreateSecurityGroup",
                ]),
                json!("*"),
                None,
            ),
            statement("ShieldProtection", json!("shield:CreateProtection"), json!("*"), None),
            statement("ShieldTagResource", json!("shield:TagResource"), json!("arn:aws:shield::*:protection/*"), None),
        ],
    })
}

/// The policy EKSCluster gives the EBS CSI driver's role, as IAM returns it.
fn ebs_csi() -> Value {
    json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "ec2:AttachVolume",
                "ec2:CreateSnapshot",
                "ec2:CreateTags",
                "ec2:CreateVolume",
                "ec2:DeleteSnapshot",
                "ec2:DeleteTags",
                "ec2:DeleteVolume",
                "ec2:DescribeAvailabilityZones",
                "ec2:DescribeInstances",
                "ec2:DescribeSnapshots",
                "ec2:DescribeTags",
                "ec2:DescribeVolumes",
                "ec2:DescribeVolumesModifications",
                "ec2:DetachVolume",
                "ec2:ModifyVolume",
            ],
            "Resource": "*",
        }],
    })
}

pub fn demo(aws: &mut MemoryAws) {
    let mut fake = Fake::new(aws);
    storefront(&mut fake);
    data(&mut fake);
    shop(&mut fake);
    dev(&mut fake);
    legacy(&mut fake);
    fake.finish(&DEMO_ACCOUNTS, DEMO_REGIONS);
}

/// Storefront Prod, us-east-1: an Auto Mode cluster Hops created, so that
/// everything carries the tags AutoEKSCluster writes. Fits.
fn storefront(fake: &mut Fake) {
    let (account, region, name) = ("666666666666", "us-east-1", "storefront");
    let tags = |resource: &str| hops_tags(resource, "AutoEKSCluster", name, &[("team", "storefront")]);
    let node_role = role_arn(account, "storefront-node");
    let key = fake.key(
        (account, region, "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"),
        "Encryption key for EKS secrets in cluster storefront",
        &["alias/storefront-secrets"],
        &tags("storefront-secrets"),
    );

    let mut cluster = cluster(account, region, name, "storefront-controlplane");
    auto_mode(&mut cluster, &node_role, &["general-purpose"]);
    encrypt(&mut cluster, &key);
    cluster["tags"] = tag_map(&tags(name));

    let mut cluster_policies = auto_cluster_policies();
    cluster_policies.push(format!("arn:aws:iam::{account}:policy/storefront-resource-tagging"));
    fake.role(
        account,
        "storefront-controlplane",
        cluster_trust(),
        &cluster_policies,
        role_tags(&tags("storefront-controlplane")),
    );
    fake.policy(account, "storefront-resource-tagging", resource_tagging(name), &tags("storefront-resource-tagging"));
    fake.role(
        account,
        "storefront-node",
        node_trust(),
        &[
            aws_policy("AmazonEC2ContainerRegistryPullOnly"),
            aws_policy("AmazonEKSWorkerNodeMinimalPolicy"),
        ],
        role_tags(&tags("storefront-node")),
    );
    // A workload role Hops created through a PodIdentity named "checkout".
    fake.role(
        account,
        "storefront-checkout",
        pod_identity_trust(),
        &[aws_policy("AmazonSQSFullAccess")],
        role_tags(&hops_tags("storefront-checkout", "PodIdentity", "checkout", &[("team", "storefront")])),
    );
    fake.inline_policy(
        account,
        "storefront-checkout",
        "orders-table",
        json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query"],
                "Resource": "arn:aws:dynamodb:us-east-1:666666666666:table/orders",
            }],
        }),
    );

    let sso = |name: &str| role_arn(account, &format!("aws-reserved/sso.amazonaws.com/{name}"));
    fake.cluster(
        account,
        region,
        cluster,
        Parts {
            entries: vec![
                entry(&node_role, "EC2", &[], &[("AmazonEKSAutoNodePolicy", "cluster", &[])]),
                entry(
                    &sso("AWSReservedSSO_AdministratorAccess_1f2e3d4c5b6a7980"),
                    "STANDARD",
                    &[],
                    &[("AmazonEKSClusterAdminPolicy", "cluster", &[])],
                ),
                entry(
                    &sso("AWSReservedSSO_Developer_0a9b8c7d6e5f4a3b"),
                    "STANDARD",
                    &["storefront-developers"],
                    &[("AmazonEKSEditPolicy", "namespace", &["storefront", "checkout"])],
                ),
            ],
            associations: vec![association(
                "a-0storefront1checkout",
                "storefront",
                "checkout",
                &role_arn(account, "storefront-checkout"),
            )],
            ..Parts::default()
        },
    );
}

/// Data Prod, eu-west-1: a standard private cluster Hops created, with two
/// managed node groups and six add-ons. Fits, apart from two of the add-ons
/// and the node group someone added in the console.
fn data(fake: &mut Fake) {
    let (account, region, name) = ("777777777777", "eu-west-1", "data");
    let custom = [("cost-center", "data-platform"), ("environment", "prod")];
    let tags = |resource: &str| hops_tags(resource, "EKSCluster", name, &custom);
    let issuer = issuer(region, name);
    let key = fake.key(
        (account, region, "9f8e7d6c-5b4a-4c3d-9e2f-1a0b9c8d7e6f"),
        "Encryption key for EKS secrets in cluster data",
        &["alias/data-secrets", "alias/data-platform"],
        &tags("data-secrets"),
    );
    fake.oidc_provider(
        account,
        &issuer,
        (&["sts.amazonaws.com"], &["9e99a48a9960b14926bb7f3b02e22da2b0ab7280"]),
        &tags(name),
    );

    let mut cluster = cluster(account, region, name, "data-controlplane");
    encrypt(&mut cluster, &key);
    cluster["version"] = json!("1.32");
    cluster["resourcesVpcConfig"]["endpointPublicAccess"] = json!(false);
    cluster["resourcesVpcConfig"]["publicAccessCidrs"] = json!([]);
    // The provider adds its own tags next to the package's.
    let mut cluster_tags = tags(name);
    cluster_tags.push(("crossplane-kind".to_string(), "cluster.eks.aws.m.upbound.io".to_string()));
    cluster_tags.push(("crossplane-name".to_string(), "data".to_string()));
    cluster_tags.push(("crossplane-providerconfig".to_string(), "data-prod".to_string()));
    cluster["tags"] = tag_map(&cluster_tags);

    fake.role(
        account,
        "data-controlplane",
        cluster_trust(),
        &[aws_policy("AmazonEKSClusterPolicy")],
        role_tags(&tags("data-controlplane")),
    );
    let node_policies = [
        aws_policy("AmazonEKSWorkerNodePolicy"),
        aws_policy("AmazonEC2ContainerRegistryPullOnly"),
        aws_policy("AmazonEKS_CNI_Policy"),
    ];
    let mut with_ssm = node_policies.to_vec();
    with_ssm.push(aws_policy("AmazonSSMManagedInstanceCore"));
    fake.role(account, "data-node", node_trust(), &with_ssm, role_tags(&tags("data-node")));
    // Made by hand for the node group that was added in the console.
    fake.role(account, "data-batch-node", node_trust(), &node_policies, json!({}));
    // The IRSA the cluster XR renders adds its own tag to the cluster's.
    let mut ebs_tags = tags("data-ebs-csi");
    ebs_tags.push(("hops.ops.com.ai/irsa".to_string(), "data-ebs-csi".to_string()));
    fake.role(
        account,
        "data-ebs-csi",
        irsa_trust(account, &issuer, "kube-system", "ebs-csi-controller-sa"),
        &[format!("arn:aws:iam::{account}:policy/data-ebs-csi")],
        role_tags(&ebs_tags),
    );

    fake.policy(account, "data-ebs-csi", ebs_csi(), &ebs_tags);

    // Made through an EKSNodeGroup named "data-workers".
    let mut workers = nodegroup("workers", &role_arn(account, "data-node"), "ON_DEMAND");
    workers["version"] = json!("1.32");
    workers["releaseVersion"] = json!("1.32.3-20250519");
    workers["labels"] = json!({ "workload": "general" });
    workers["tags"] = tag_map(&hops_tags("workers", "EKSNodeGroup", "data-workers", &[("cost-center", "data-platform")]));
    // Added in the console, with a name EKS allows and Kubernetes does not.
    let mut batch = nodegroup("Spot_Batch", &role_arn(account, "data-batch-node"), "SPOT");
    batch["version"] = json!("1.32");
    batch["releaseVersion"] = json!("1.32.3-20250519");
    batch["instanceTypes"] = json!(["m7g.xlarge", "m6g.xlarge", "r7g.xlarge"]);
    batch["scalingConfig"] = json!({ "minSize": 0, "maxSize": 20, "desiredSize": 4 });
    batch["updateConfig"] = json!({ "maxUnavailablePercentage": 33 });
    batch["labels"] = json!({ "workload": "batch" });
    batch["taints"] = json!([{ "key": "dedicated", "value": "batch", "effect": "NO_SCHEDULE" }]);

    let tagged = |addon_name: &str, version: &str, resource: &str| {
        let mut addon = addon(addon_name, version);
        addon["tags"] = tag_map(&tags(&format!("data-{resource}")));
        addon
    };
    let mut vpc_cni = tagged("vpc-cni", "v1.19.5-eksbuild.1", "vpc-cni");
    vpc_cni["configurationValues"] = json!("{\"env\":{\"ENABLE_PREFIX_DELEGATION\":\"true\"}}");
    let mut ebs_csi = tagged("aws-ebs-csi-driver", "v1.44.0-eksbuild.1", "ebs-csi");
    ebs_csi["serviceAccountRoleArn"] = json!(role_arn(account, "data-ebs-csi"));
    // An association the CloudWatch add-on created for itself.
    let mut observability = association(
        "a-0data2cloudwatch",
        "amazon-cloudwatch",
        "cloudwatch-agent",
        &role_arn(account, "data-cloudwatch-agent"),
    );
    observability["ownerArn"] = json!(format!(
        "arn:aws:eks:{region}:{account}:addon/{name}/amazon-cloudwatch-observability/5ac8b1c2-demo"
    ));
    fake.role(
        account,
        "data-cloudwatch-agent",
        pod_identity_trust(),
        &[aws_policy("CloudWatchAgentServerPolicy")],
        json!({}),
    );

    fake.cluster(
        account,
        region,
        cluster,
        Parts {
            nodegroups: vec![workers, batch],
            addons: vec![
                vpc_cni,
                tagged("kube-proxy", "v1.32.3-eksbuild.7", "kube-proxy"),
                tagged("eks-pod-identity-agent", "v1.3.7-eksbuild.2", "pod-identity-agent"),
                // Someone cleared its configuration values; EKSCluster
                // would put the Fargate ones back.
                tagged("coredns", "v1.11.4-eksbuild.10", "coredns"),
                ebs_csi,
                // Not one of the five add-ons EKSCluster models.
                addon("amazon-cloudwatch-observability", "v4.1.0-eksbuild.1"),
            ],
            entries: vec![
                entry(&role_arn(account, "data-node"), "EC2_LINUX", &[], &[]),
                entry(&role_arn(account, "data-batch-node"), "EC2_LINUX", &[], &[]),
                entry(
                    &role_arn(account, "platform-admin"),
                    "STANDARD",
                    &[],
                    &[("AmazonEKSClusterAdminPolicy", "cluster", &[])],
                ),
            ],
            associations: vec![observability],
        },
    );
}

/// Storefront Staging, us-east-1: an Auto Mode cluster made in the console.
/// Its node pools and role names are not the ones AutoEKSCluster writes.
fn shop(fake: &mut Fake) {
    let (account, region, name) = ("888888888888", "us-east-1", "shop");
    let node_role = role_arn(account, "AmazonEKSAutoNodeRole");
    let mut cluster = cluster(account, region, name, "AmazonEKSAutoClusterRole");
    auto_mode(&mut cluster, &node_role, &["general-purpose", "system"]);

    fake.role(account, "AmazonEKSAutoClusterRole", cluster_trust(), &auto_cluster_policies(), json!({}));
    fake.role(
        account,
        "AmazonEKSAutoNodeRole",
        node_trust(),
        &[
            aws_policy("AmazonEC2ContainerRegistryPullOnly"),
            aws_policy("AmazonEKSWorkerNodeMinimalPolicy"),
        ],
        json!({}),
    );
    fake.cluster(
        account,
        region,
        cluster,
        Parts {
            entries: vec![
                entry(&node_role, "EC2", &[], &[("AmazonEKSAutoNodePolicy", "cluster", &[])]),
                entry(
                    &role_arn(account, "staging-admin"),
                    "STANDARD",
                    &[],
                    &[("AmazonEKSClusterAdminPolicy", "cluster", &[])],
                ),
            ],
            ..Parts::default()
        },
    );
}

/// Dev, eu-west-1: a standard cluster made with eksctl that still uses the
/// aws-auth ConfigMap next to access entries. The cluster does not fit. One
/// of its node groups was added later through an EKSNodeGroup and fits, as
/// a node group of a cluster Hops does not manage.
fn dev(fake: &mut Fake) {
    let (account, region, name) = ("999999999999", "eu-west-1", "dev");
    let old_role = role_arn(account, "dev-eks-nodes");
    let hops_role = role_arn(account, "dev-general-node");
    let mut cluster = cluster(account, region, name, "dev-eks-cluster");
    cluster["version"] = json!("1.31");
    cluster["accessConfig"]["authenticationMode"] = json!("API_AND_CONFIG_MAP");
    cluster["upgradePolicy"] = json!({ "supportType": "EXTENDED" });
    cluster["tags"] = json!({ "alpha.eksctl.io/cluster-name": "dev" });

    fake.role(account, "dev-eks-cluster", cluster_trust(), &[aws_policy("AmazonEKSClusterPolicy")], json!({}));
    let node_policies = [
        aws_policy("AmazonEKSWorkerNodePolicy"),
        aws_policy("AmazonEC2ContainerRegistryReadOnly"),
        aws_policy("AmazonEKS_CNI_Policy"),
    ];
    fake.role(account, "dev-eks-nodes", node_trust(), &node_policies, json!({}));
    fake.role(
        account,
        "dev-general-node",
        node_trust(),
        &node_policies,
        role_tags(&hops_tags("dev-general-node", "EKSNodeGroup", "dev-general", &[])),
    );

    let mut general = nodegroup("general", &hops_role, "ON_DEMAND");
    general["version"] = json!("1.31");
    general["releaseVersion"] = json!("1.31.7-20250519");
    general["instanceTypes"] = json!(["t3.large"]);
    general["amiType"] = json!("AL2023_x86_64_STANDARD");
    general["tags"] = tag_map(&hops_tags("general", "EKSNodeGroup", "dev-general", &[]));
    let mut custom = nodegroup("gpu", &old_role, "ON_DEMAND");
    custom["version"] = json!("1.31");
    custom["launchTemplate"] = json!({ "name": "dev-gpu", "version": "4", "id": "lt-0d3v9pu0000000001" });
    for key in ["instanceTypes", "diskSize", "amiType"] {
        if let Some(group) = custom.as_object_mut() {
            group.remove(key);
        }
    }

    fake.cluster(
        account,
        region,
        cluster,
        Parts {
            nodegroups: vec![general, custom],
            addons: vec![addon("vpc-cni", "v1.18.3-eksbuild.2"), addon("coredns", "v1.11.3-eksbuild.1")],
            entries: vec![
                entry(&old_role, "EC2_LINUX", &[], &[]),
                entry(&hops_role, "EC2_LINUX", &[], &[]),
            ],
            ..Parts::default()
        },
    );
}

/// Legacy App, us-east-1: an account that sits directly under the root, so it
/// is not in the Foundation and nothing generated can reach its cluster.
fn legacy(fake: &mut Fake) {
    let (account, region, name) = ("131313131313", "us-east-1", "legacy");
    let node_role = role_arn(account, "legacy-nodes");
    let mut cluster = cluster(account, region, name, "eksClusterRole");
    cluster["version"] = json!("1.29");
    cluster["accessConfig"] = json!({ "authenticationMode": "CONFIG_MAP" });

    fake.role(
        account,
        "eksClusterRole",
        trust("eks.amazonaws.com", json!("sts:AssumeRole")),
        &[aws_policy("AmazonEKSClusterPolicy")],
        json!({}),
    );
    fake.role(account, "legacy-nodes", node_trust(), &[aws_policy("AmazonEKSWorkerNodePolicy")], json!({}));

    let mut nodes = nodegroup("nodes", &node_role, "ON_DEMAND");
    nodes["version"] = json!("1.29");
    fake.cluster(
        account,
        region,
        cluster,
        Parts {
            nodegroups: vec![nodes],
            addons: vec![addon("vpc-cni", "v1.16.0-eksbuild.1")],
            ..Parts::default()
        },
    );
}
