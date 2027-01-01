//! Made-up EKS answers for the demo organization, in the shapes the AWS CLI
//! documents. Nothing here is copied from a real account.
//!
//! The policy documents are written the way AWS returns them, not the way the
//! packages write them (a single action as a string, a single service in a
//! list): an import states what AWS holds, and the plan check reads both as
//! documents.

use super::collect::call;
use crate::commands::scan::aws::MemoryAws;
use crate::commands::scan::synth::DEMO_REGIONS;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// The accounts of `synth::acme()` a scan looks inside (the suspended
/// 141414141414 is not one of them).
const DEMO_ACCOUNTS: [&str; 12] = [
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
    "151515151515",
];

/// The children of one cluster, as their `describe-*` answers.
#[derive(Default)]
pub(super) struct Parts {
    pub nodegroups: Vec<Value>,
    pub addons: Vec<Value>,
    /// Each access entry with its associated access policies.
    pub entries: Vec<(Value, Vec<Value>)>,
    pub associations: Vec<Value>,
    pub profiles: Vec<Value>,
    /// What its security group lets in, next to the cluster itself: see
    /// [`ingress`].
    pub ingress: Vec<Value>,
}

/// Writes answers into a `MemoryAws` with the calls `collect` makes.
pub(super) struct Fake<'a> {
    aws: &'a mut MemoryAws,
    clusters: BTreeMap<(String, String), Vec<String>>,
    providers: BTreeMap<String, Vec<Value>>,
    /// Account -> role name -> role, as `list-roles` returns it.
    roles: BTreeMap<String, BTreeMap<String, Value>>,
    /// `(account, region, queue ARN)` -> the rules that send to it.
    senders: BTreeMap<(String, String, String), Vec<String>>,
}

impl<'a> Fake<'a> {
    pub(super) fn new(aws: &'a mut MemoryAws) -> Self {
        Self {
            aws,
            clusters: BTreeMap::new(),
            providers: BTreeMap::new(),
            roles: BTreeMap::new(),
            senders: BTreeMap::new(),
        }
    }

    /// `cluster` is the object `describe-cluster` returns under `cluster`.
    pub(super) fn cluster(&mut self, account: &str, region: &str, cluster: Value, parts: Parts) {
        let name = cluster["name"].as_str().unwrap_or_default().to_string();
        let arn = format!("arn:aws:eks:{region}:{account}:cluster/{name}");
        let eks = |operation: &str| call("eks", operation, account, Some(region));
        let of_cluster = |operation: &str| eks(operation).arg("--cluster-name", &name);
        let names = |items: &[Value], key: &str| -> Vec<Value> {
            items.iter().map(|item| item[key].clone()).collect()
        };
        self.clusters
            .entry((account.to_string(), region.to_string()))
            .or_default()
            .push(name.clone());

        let config_map_only = cluster["accessConfig"]["authenticationMode"] == "CONFIG_MAP";
        let mut cluster = cluster;
        cluster["arn"] = json!(arn);
        self.aws.answer(
            eks("describe-cluster").arg("--name", &name),
            json!({ "cluster": cluster }),
        );

        let group = &cluster["resourcesVpcConfig"]["clusterSecurityGroupId"];
        let mut rules = vec![
            json!({ "IpProtocol": "-1", "FromPort": -1, "ToPort": -1, "ReferencedGroupInfo": { "GroupId": group, "UserId": account } }),
            json!({ "IsEgress": true, "IpProtocol": "-1", "FromPort": -1, "ToPort": -1, "CidrIpv4": "0.0.0.0/0" }),
        ];
        rules.extend(parts.ingress);
        for (number, rule) in rules.iter_mut().enumerate() {
            for (key, value) in [
                (
                    "SecurityGroupRuleId",
                    json!(rule_of(&format!("{account}/{region}/{name}"), number)),
                ),
                ("GroupId", group.clone()),
                ("GroupOwnerId", json!(account)),
                ("IsEgress", json!(false)),
                ("Tags", json!([])),
            ] {
                if rule[key].is_null() {
                    rule[key] = value;
                }
            }
        }
        self.aws.answer(
            call(
                "ec2",
                "describe-security-group-rules",
                account,
                Some(region),
            )
            .arg(
                "--filters",
                &format!(
                    "Name=group-id,Values={}",
                    group.as_str().unwrap_or_default()
                ),
            ),
            json!({ "SecurityGroupRules": rules }),
        );

        self.aws.answer(
            of_cluster("list-nodegroups"),
            json!({ "nodegroups": names(&parts.nodegroups, "nodegroupName") }),
        );
        for mut nodegroup in parts.nodegroups {
            let group = nodegroup["nodegroupName"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            nodegroup["clusterName"] = json!(name);
            nodegroup["nodegroupArn"] = json!(format!(
                "arn:aws:eks:{region}:{account}:nodegroup/{name}/{group}/0ec7a1b2-demo"
            ));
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
            addon["addonArn"] = json!(format!(
                "arn:aws:eks:{region}:{account}:addon/{name}/{addon_name}/5ac8b1c2-demo"
            ));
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
            let principals: Vec<Value> = parts
                .entries
                .iter()
                .map(|(entry, _)| entry["principalArn"].clone())
                .collect();
            self.aws.answer(
                of_cluster("list-access-entries"),
                json!({ "accessEntries": principals }),
            );
        }
        for (mut entry, policies) in parts.entries {
            let principal = entry["principalArn"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let of_principal =
                |operation: &str| of_cluster(operation).arg("--principal-arn", &principal);
            let principal_name = principal.rsplit('/').next().unwrap_or_default();
            entry["clusterName"] = json!(name);
            entry["accessEntryArn"] = json!(format!(
                "arn:aws:eks:{region}:{account}:access-entry/{name}/role/{account}/{principal_name}/9cc7b1a2-demo"
            ));
            self.aws.answer(
                of_principal("describe-access-entry"),
                json!({ "accessEntry": entry }),
            );
            self.aws.answer(
                of_principal("list-associated-access-policies"),
                json!({ "clusterName": name, "principalArn": principal, "associatedAccessPolicies": policies }),
            );
        }

        let mut summaries = Vec::new();
        for mut association in parts.associations {
            let id = association["associationId"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            association["clusterName"] = json!(name);
            association["associationArn"] = json!(format!(
                "arn:aws:eks:{region}:{account}:podidentityassociation/{name}/{id}"
            ));
            let mut summary = association.clone();
            if let Some(summary) = summary.as_object_mut() {
                let summarized = [
                    "associationArn",
                    "associationId",
                    "clusterName",
                    "namespace",
                    "ownerArn",
                    "serviceAccount",
                ];
                summary.retain(|key, _| summarized.contains(&key.as_str()));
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

        self.aws.answer(
            of_cluster("list-fargate-profiles"),
            json!({ "fargateProfileNames": names(&parts.profiles, "fargateProfileName") }),
        );
        for mut profile in parts.profiles {
            let profile_name = profile["fargateProfileName"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            profile["clusterName"] = json!(name);
            profile["fargateProfileArn"] = json!(format!(
                "arn:aws:eks:{region}:{account}:fargateprofile/{name}/{profile_name}/7ec9d2f4-demo"
            ));
            self.aws.answer(
                of_cluster("describe-fargate-profile").arg("--fargate-profile-name", &profile_name),
                json!({ "fargateProfile": profile }),
            );
        }
    }

    /// An SQS queue. `attributes` are merged into those of a queue with SQS's
    /// defaults, and `tags` is an object. Returns its ARN.
    pub(super) fn queue(
        &mut self,
        (account, region, name): (&str, &str, &str),
        attributes: Value,
        tags: Value,
    ) -> String {
        let url = format!("https://sqs.{region}.amazonaws.com/{account}/{name}");
        let arn = format!("arn:aws:sqs:{region}:{account}:{name}");
        let sqs = |operation: &str| call("sqs", operation, account, Some(region));
        let mut answered = json!({
            "QueueArn": arn,
            "ApproximateNumberOfMessages": "0",
            "ApproximateNumberOfMessagesNotVisible": "0",
            "ApproximateNumberOfMessagesDelayed": "0",
            "CreatedTimestamp": "1747818744",
            "LastModifiedTimestamp": "1747818811",
            "VisibilityTimeout": "30",
            "MaximumMessageSize": "262144",
            "MessageRetentionPeriod": "345600",
            "DelaySeconds": "0",
            "ReceiveMessageWaitTimeSeconds": "0",
            "SqsManagedSseEnabled": "true",
        });
        if let (Some(answered), Some(attributes)) =
            (answered.as_object_mut(), attributes.as_object())
        {
            answered.extend(attributes.clone());
        }
        self.aws.answer(
            sqs("get-queue-url").arg("--queue-name", name),
            json!({ "QueueUrl": url }),
        );
        self.aws.answer(
            sqs("get-queue-attributes")
                .arg("--queue-url", &url)
                .arg("--attribute-names", "All"),
            json!({ "Attributes": answered }),
        );
        // The CLI prints nothing for a queue without tags.
        let tags = if tags == json!({}) {
            json!({})
        } else {
            json!({ "Tags": tags })
        };
        self.aws
            .answer(sqs("list-queue-tags").arg("--queue-url", &url), tags);
        self.senders
            .entry((account.to_string(), region.to_string(), arn.clone()))
            .or_default();
        arn
    }

    /// A rule on the default event bus. `extra` is merged into what
    /// `describe-rule` returns; each target is as `list-targets-by-rule` does.
    pub(super) fn rule(
        &mut self,
        (account, region, name): (&str, &str, &str),
        extra: Value,
        targets: Vec<Value>,
        tags: &[(String, String)],
    ) -> String {
        let arn = format!("arn:aws:events:{region}:{account}:rule/{name}");
        let events = |operation: &str| call("events", operation, account, Some(region));
        let mut rule = json!({ "Name": name, "Arn": arn, "State": "ENABLED", "EventBusName": "default", "CreatedBy": account });
        if let (Some(rule), Some(extra)) = (rule.as_object_mut(), extra.as_object()) {
            rule.extend(extra.clone());
        }
        self.aws
            .answer(events("describe-rule").arg("--name", name), rule);
        for target in &targets {
            let to = target["Arn"].as_str().unwrap_or_default().to_string();
            let senders = self
                .senders
                .entry((account.to_string(), region.to_string(), to))
                .or_default();
            if !senders.iter().any(|sender| sender == name) {
                senders.push(name.to_string());
            }
        }
        self.aws.answer(
            events("list-targets-by-rule").arg("--rule", name),
            json!({ "Targets": targets }),
        );
        self.aws.answer(
            events("list-tags-for-resource").arg("--resource-arn", &arn),
            json!({ "Tags": tag_list(tags) }),
        );
        arn
    }

    /// A role with `trust` as its trust policy. `extra` is merged into the
    /// `Role` object (`Tags`, `PermissionsBoundary`, `Description`,
    /// `MaxSessionDuration`).
    pub(super) fn role(
        &mut self,
        account: &str,
        name: &str,
        trust: Value,
        attached: &[String],
        extra: Value,
    ) {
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
        // `list-roles` leaves these out.
        if let Some(role) = role.as_object_mut() {
            role.retain(|key, _| key != "Tags" && key != "PermissionsBoundary");
        }
        self.roles
            .entry(account.to_string())
            .or_default()
            .insert(name.to_string(), role);
        let attached: Vec<Value> = attached
            .iter()
            .map(|arn| json!({ "PolicyName": arn.rsplit('/').next(), "PolicyArn": arn }))
            .collect();
        self.aws.answer(
            iam("list-attached-role-policies"),
            json!({ "AttachedPolicies": attached }),
        );
        self.aws
            .answer(iam("list-role-policies"), json!({ "PolicyNames": [] }));
        // The account's own policies among them exist, with some document,
        // until `policy` says what they are.
        let own = format!("arn:aws:iam::{account}:policy/");
        let own_policies: Vec<String> = attached
            .iter()
            .filter_map(|policy| {
                policy["PolicyArn"]
                    .as_str()?
                    .strip_prefix(&own)
                    .map(str::to_string)
            })
            .collect();
        for policy in own_policies {
            let document = json!({
                "Version": "2012-10-17",
                "Statement": [{ "Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*" }],
            });
            self.policy(account, &policy, document, &[]);
        }
    }

    /// A customer managed policy with one version, `document`, and no
    /// description. `name` may start with the policy's path (`platform/name`).
    pub(super) fn policy(
        &mut self,
        account: &str,
        name: &str,
        document: Value,
        tags: &[(String, String)],
    ) {
        self.described_policy(account, name, None, document, tags);
    }

    pub(super) fn described_policy(
        &mut self,
        account: &str,
        name: &str,
        description: Option<&str>,
        document: Value,
        tags: &[(String, String)],
    ) {
        let arn = format!("arn:aws:iam::{account}:policy/{name}");
        let (path, name) = name.rsplit_once('/').unwrap_or(("", name));
        let iam = |operation: &str| call("iam", operation, account, None).arg("--policy-arn", &arn);
        let mut policy = json!({
            "PolicyName": name,
            "PolicyId": "ANPADEMOPOLICY000EXAMPLE",
            "Arn": arn,
            "Path": if path.is_empty() { "/".to_string() } else { format!("/{path}/") },
            "DefaultVersionId": "v1",
            "AttachmentCount": 1,
            "IsAttachable": true,
            "CreateDate": "2024-03-04T10:14:00+00:00",
            "UpdateDate": "2024-03-04T10:14:00+00:00",
            "Tags": tag_list(tags),
        });
        if let Some(description) = description {
            policy["Description"] = json!(description);
        }
        self.aws
            .answer(iam("get-policy"), json!({ "Policy": policy }));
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

    pub(super) fn inline_policy(
        &mut self,
        account: &str,
        role: &str,
        policy: &str,
        document: Value,
    ) {
        let iam = |operation: &str| call("iam", operation, account, None).arg("--role-name", role);
        self.aws.answer(
            iam("list-role-policies"),
            json!({ "PolicyNames": [policy] }),
        );
        self.aws.answer(
            iam("get-role-policy").arg("--policy-name", policy),
            json!({ "RoleName": role, "PolicyName": policy, "PolicyDocument": document }),
        );
    }

    /// A customer-managed key as KMS makes it when asked for nothing special,
    /// rotation off. Returns its ARN.
    pub(super) fn key(
        &mut self,
        (account, region, id): (&str, &str, &str),
        description: &str,
        aliases: &[&str],
        tags: &[(String, String)],
    ) -> String {
        self.key_with(
            (account, region, id),
            description,
            aliases,
            tags,
            json!({}),
            false,
        )
    }

    /// The same with `extra` merged into its `KeyMetadata`, and `rotated`.
    /// A key whose material is not KMS's own has no rotation to ask for.
    pub(super) fn key_with(
        &mut self,
        (account, region, id): (&str, &str, &str),
        description: &str,
        aliases: &[&str],
        tags: &[(String, String)],
        extra: Value,
        rotated: bool,
    ) -> String {
        let arn = format!("arn:aws:kms:{region}:{account}:key/{id}");
        let kms =
            |operation: &str| call("kms", operation, account, Some(region)).arg("--key-id", &arn);
        let mut metadata = json!({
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
            "CustomerMasterKeySpec": "SYMMETRIC_DEFAULT",
            "KeySpec": "SYMMETRIC_DEFAULT",
            "MultiRegion": false,
        });
        if let (Some(metadata), Some(extra)) = (metadata.as_object_mut(), extra.as_object()) {
            metadata.extend(extra.clone());
        }
        if metadata["Origin"] == "AWS_KMS" {
            let mut status = json!({ "KeyId": arn, "KeyRotationEnabled": rotated });
            if rotated {
                status["RotationPeriodInDays"] = json!(365);
                status["NextRotationDate"] = json!("2027-03-04T10:12:00+00:00");
            }
            self.aws.answer(kms("get-key-rotation-status"), status);
        }
        self.aws
            .answer(kms("describe-key"), json!({ "KeyMetadata": metadata }));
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
        self.aws
            .answer(kms("list-aliases"), json!({ "Aliases": aliases }));
        let tags: Vec<Value> = tags
            .iter()
            .map(|(key, value)| json!({ "TagKey": key, "TagValue": value }))
            .collect();
        self.aws.answer(
            kms("list-resource-tags"),
            json!({ "Tags": tags, "Truncated": false }),
        );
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
            call("iam", "get-open-id-connect-provider", account, None)
                .arg("--open-id-connect-provider-arn", &arn),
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
            // The roles are listed only where there is a cluster.
            if self
                .clusters
                .keys()
                .any(|(of_cluster, _)| of_cluster == account)
            {
                let roles: Vec<Value> = self
                    .roles
                    .remove(*account)
                    .unwrap_or_default()
                    .into_values()
                    .collect();
                self.aws.answer(
                    call("iam", "list-roles", account, None),
                    json!({ "Roles": roles }),
                );
            }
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
        for ((account, region, arn), rules) in self.senders {
            self.aws.answer(
                call(
                    "events",
                    "list-rule-names-by-target",
                    &account,
                    Some(&region),
                )
                .arg("--target-arn", &arn),
                json!({ "RuleNames": rules }),
            );
        }
    }
}

/// The tags a Hops XR of `kind` named `xr` writes on a resource: `Name`, its
/// two own tags and `custom`.
pub(super) fn hops_tags(
    name: &str,
    kind: &str,
    xr: &str,
    custom: &[(&str, &str)],
) -> Vec<(String, String)> {
    let mut tags = vec![
        ("Name".to_string(), name.to_string()),
        ("hops.ops.com.ai/managed".to_string(), "true".to_string()),
        (
            format!("hops.ops.com.ai/{}", kind.to_lowercase()),
            xr.to_string(),
        ),
    ];
    tags.extend(
        custom
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string())),
    );
    tags
}

/// Tags as EKS returns them: an object.
pub(super) fn tag_map(tags: &[(String, String)]) -> Value {
    Value::Object(
        tags.iter()
            .map(|(key, value)| (key.clone(), json!(value)))
            .collect(),
    )
}

/// Tags as IAM returns them: a list of `Key` and `Value`.
pub(super) fn tag_list(tags: &[(String, String)]) -> Value {
    tags.iter()
        .map(|(key, value)| json!({ "Key": key, "Value": value }))
        .collect()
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
    trust(
        "eks.amazonaws.com",
        json!(["sts:AssumeRole", "sts:TagSession"]),
    )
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
pub(super) fn irsa_trust(
    account: &str,
    issuer: &str,
    namespace: &str,
    service_account: &str,
) -> Value {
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
/// endpoints on, two log types on, no encryption, no Auto Mode, no security
/// group of its own. Callers change what differs.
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

/// An ingress rule as `describe-security-group-rules` returns it, but for the
/// ids: TCP to `port` from `source`, a key of the answer and its value.
pub(super) fn ingress(port: i64, source: (&str, Value), description: Option<&str>) -> Value {
    let mut rule = json!({ "IpProtocol": "tcp", "FromPort": port, "ToPort": port });
    rule[source.0] = source.1;
    if let Some(description) = description {
        rule["Description"] = json!(description);
    }
    rule
}

/// The id of a rule of the security group of `cluster`, given with its
/// account and region. 0 and 1 are the ones EKS makes.
pub(super) fn rule_of(cluster: &str, number: usize) -> String {
    format!(
        "sgr-{number:02}{}",
        made_up_id(cluster, 6)[..15].to_lowercase()
    )
}

/// One the AWS Load Balancer Controller keeps for a load balancer.
pub(super) fn balancer_ingress(account: &str) -> Value {
    let group = json!({ "GroupId": "sg-0ba1a4ce0ba1a4ce0", "UserId": account });
    let mut rule = ingress(
        8080,
        ("ReferencedGroupInfo", group),
        Some("elbv2.k8s.aws/targetGroupBinding=shared"),
    );
    rule["ToPort"] = json!(8443);
    rule
}

/// 32 hex digits that depend only on `name` and `salt`.
fn made_up_id(name: &str, salt: u8) -> String {
    let hash = name.bytes().chain([salt]).fold(
        0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C835_u128,
        |hash, byte| {
            (hash ^ u128::from(byte)).wrapping_mul(0x0000_0000_0100_0000_0000_0000_0000_013B)
        },
    );
    format!("{hash:032X}")
}

/// The OIDC issuer the made-up cluster `name` has.
pub(super) fn issuer(region: &str, name: &str) -> String {
    format!(
        "https://oidc.eks.{region}.amazonaws.com/id/{}",
        made_up_id(name, 0)
    )
}

/// Turns `cluster` into an Auto Mode cluster with the node role `node_role`.
pub(super) fn auto_mode(cluster: &mut Value, node_role_arn: &str, node_pools: &[&str]) {
    cluster["computeConfig"] =
        json!({ "enabled": true, "nodePools": node_pools, "nodeRoleArn": node_role_arn });
    cluster["storageConfig"] = json!({ "blockStorage": { "enabled": true } });
    cluster["kubernetesNetworkConfig"]["elasticLoadBalancing"] = json!({ "enabled": true });
}

pub(super) fn encrypt(cluster: &mut Value, key_arn: &str) {
    cluster["encryptionConfig"] =
        json!([{ "resources": ["secrets"], "provider": { "keyArn": key_arn } }]);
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
        "updateConfig": { "maxUnavailable": 1, "updateStrategy": "DEFAULT" },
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
pub(super) fn entry(
    principal: &str,
    entry_type: &str,
    groups: &[&str],
    policies: &[(&str, &str, &[&str])],
) -> (Value, Vec<Value>) {
    let user = principal.rsplit('/').next().unwrap_or_default();
    let entry = json!({
        "principalArn": principal,
        "kubernetesGroups": groups,
        "createdAt": "2025-05-21T09:14:02.530000+00:00",
        "tags": {},
        "username": if entry_type == "STANDARD" {
            format!("{}/{{{{SessionName}}}}", principal.replace(":iam:", ":sts:").replace(":role/", ":assumed-role/"))
        } else if entry_type == "FARGATE_LINUX" {
            "system:node:{{SessionName}}".to_string()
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

/// A Fargate profile as `describe-fargate-profile` returns it, for the pods
/// of each `(namespace, labels)`.
pub(super) fn profile(
    name: &str,
    role_arn: &str,
    subnets: &[&str],
    selectors: &[(&str, Value)],
) -> Value {
    let selectors: Vec<Value> = selectors
        .iter()
        .map(|(namespace, labels)| match labels {
            Value::Null => json!({ "namespace": namespace }),
            labels => json!({ "namespace": namespace, "labels": labels }),
        })
        .collect();
    json!({
        "fargateProfileName": name,
        "createdAt": "2025-05-21T09:31:40.870000+00:00",
        "podExecutionRoleArn": role_arn,
        "subnets": subnets,
        "selectors": selectors,
        "status": "ACTIVE",
        "tags": {},
        "health": { "issues": [] },
    })
}

/// Trust policy of a role the pods of a Fargate profile run as.
pub(super) fn fargate_trust(account: &str, region: &str, cluster: &str) -> Value {
    let mut document = trust("eks-fargate-pods.amazonaws.com", json!("sts:AssumeRole"));
    document["Statement"][0]["Condition"] = json!({ "ArnLike": { "aws:SourceArn": format!("arn:aws:eks:{region}:{account}:fargateprofile/{cluster}/*") } });
    document
}

/// The event pattern of a rule for one type of event, as EventBridge returns
/// it: the text it was given.
pub(super) fn pattern(source: &str, event: &str) -> Value {
    json!({ "EventPattern": format!("{{\"source\":[\"{source}\"],\"detail-type\":[\"{event}\"]}}") })
}

/// The target `id` of a rule that sends its events to `arn` as they are.
pub(super) fn to(id: &str, arn: &str) -> Value {
    json!({ "Id": id, "Arn": arn })
}

/// The policy of an interruption queue, as SQS returns it: as text.
pub(super) fn queue_policy(arn: &str) -> Value {
    let policy = json!({
        "Version": "2008-10-17",
        "Id": "EC2InterruptionPolicy",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": { "Service": ["events.amazonaws.com", "sqs.amazonaws.com"] },
                "Action": "sqs:SendMessage",
                "Resource": arn,
            },
            {
                "Sid": "DenyHTTP",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "sqs:*",
                "Resource": arn,
                "Condition": { "Bool": { "aws:SecureTransport": "false" } },
            },
        ],
    });
    json!(policy.to_string())
}

/// What Karpenter's controller may do: the part that says which cluster,
/// which queue and which role for its nodes are its own.
pub(super) fn karpenter_policy(
    (account, region, cluster): (&str, &str, &str),
    queue_arn: &str,
    node_role: &str,
) -> Value {
    json!({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowRegionalReadActions",
                "Effect": "Allow",
                "Action": ["ec2:DescribeInstances", "ec2:DescribeInstanceTypes", "ec2:DescribeSubnets", "ec2:DescribeSpotPriceHistory"],
                "Resource": "*",
            },
            {
                "Sid": "AllowScopedInstanceTermination",
                "Effect": "Allow",
                "Action": ["ec2:TerminateInstances", "ec2:DeleteLaunchTemplate"],
                "Resource": [format!("arn:aws:ec2:{region}:*:instance/*"), format!("arn:aws:ec2:{region}:*:launch-template/*")],
                "Condition": { "StringEquals": { format!("aws:ResourceTag/kubernetes.io/cluster/{cluster}"): "owned" } },
            },
            {
                "Sid": "AllowInterruptionQueueActions",
                "Effect": "Allow",
                "Action": ["sqs:DeleteMessage", "sqs:GetQueueUrl", "sqs:ReceiveMessage"],
                "Resource": queue_arn,
            },
            {
                "Sid": "AllowAPIServerEndpointDiscovery",
                "Effect": "Allow",
                "Action": "eks:DescribeCluster",
                "Resource": format!("arn:aws:eks:{region}:{account}:cluster/{cluster}"),
            },
            {
                "Sid": "AllowPassingInstanceRole",
                "Effect": "Allow",
                "Action": "iam:PassRole",
                "Resource": node_role,
                "Condition": { "StringEquals": { "iam:PassedToService": "ec2.amazonaws.com" } },
            },
        ],
    })
}

/// The role AWS makes in an account that asks for EC2 Spot instances.
pub(super) fn spot_role(fake: &mut Fake, account: &str) {
    let mut role = role_at(
        account,
        "/aws-service-role/spot.amazonaws.com/",
        "AWSServiceRoleForEC2Spot",
    );
    role["Description"] = json!("Default EC2 Spot Service Linked Role");
    let policy = aws_policy("aws-service-role/AWSEC2SpotServiceRolePolicy");
    let trust = trust("spot.amazonaws.com", json!("sts:AssumeRole"));
    fake.role(account, "AWSServiceRoleForEC2Spot", trust, &[policy], role);
}

pub(super) fn association(
    id: &str,
    namespace: &str,
    service_account: &str,
    role_arn: &str,
) -> Value {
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
pub(super) fn resource_tagging(cluster: &str) -> Value {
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
pub(super) fn ebs_csi() -> Value {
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
    clusters(&mut fake);
    fake.finish(&DEMO_ACCOUNTS, DEMO_REGIONS);
}

fn clusters(fake: &mut Fake) {
    storefront(fake);
    data(fake);
    shop(fake);
    preview(fake);
    dev(fake);
    legacy(fake);
    tools(fake);
    lab(fake);
}

/// The demo, and next to it five clusters that have what the demo's do not:
/// each value an import states because a package would fix or derive it
/// otherwise, and each way to have no access entry for a node role, no key of
/// the cluster's own and no IRSA for the EBS CSI driver. Only the plan check's own test scans them
/// (`verify/live/eks.rs`), so that `--demo` stays a small organization.
#[cfg(test)]
pub(crate) fn demo_with_edge_cases(aws: &mut MemoryAws) {
    let mut fake = Fake::new(aws);
    clusters(&mut fake);
    edge_auto(&mut fake);
    edge_standard(&mut fake);
    edge_config_map(&mut fake);
    edge_unlisted_nodes(&mut fake);
    edge_auto_config_map(&mut fake);
    fake.finish(&DEMO_ACCOUNTS, DEMO_REGIONS);
}

#[cfg(test)]
fn boundary(account: &str) -> Value {
    json!({
        "PermissionsBoundaryType": "Policy",
        "PermissionsBoundaryArn": format!("arn:aws:iam::{account}:policy/boundaries/workloads"),
    })
}

/// Storefront Prod, eu-west-1: an Auto Mode cluster nobody made with Hops.
/// Its private endpoint is off and it has two node pools, which the template
/// fixes; its key has an alias of its own; its roles and tagging policy sit
/// under IAM paths with a permissions boundary; its nodes' access entry has a
/// second policy; one pod identity role has an inline policy whose name YAML
/// reads as a number.
#[cfg(test)]
fn edge_auto(fake: &mut Fake) {
    let (account, region, name) = ("666666666666", "eu-west-1", "checkout");
    let owner = [("owner".to_string(), "payments".to_string())];
    let node_role = role_arn(account, "checkout-auto-nodes");
    let key = fake.key_with(
        (account, region, "5e6f1a2b-3c4d-4e5f-8a9b-0c1d2e3f4a5b"),
        "checkout secrets",
        &["alias/payments/checkout"],
        &owner,
        json!({ "Enabled": false, "KeyState": "Disabled" }),
        true,
    );

    let mut cluster = cluster(account, region, name, "eks/checkout-cluster");
    auto_mode(&mut cluster, &node_role, &["general-purpose", "system"]);
    encrypt(&mut cluster, &key);
    cluster["resourcesVpcConfig"]["endpointPrivateAccess"] = json!(false);
    cluster["resourcesVpcConfig"]["securityGroupIds"] = json!(["sg-0c4ec00000000d00d"]);
    cluster["accessConfig"]["authenticationMode"] = json!("API_AND_CONFIG_MAP");
    cluster["tags"] = json!({ "owner": "payments", "aws:cloudformation:stack-name": "checkout" });

    let mut cluster_policies = auto_cluster_policies();
    cluster_policies.push(format!(
        "arn:aws:iam::{account}:policy/eks/checkout-tagging"
    ));
    let mut cluster_role = role_at(account, "/eks/", "checkout-cluster");
    cluster_role["Tags"] = tag_list(&owner);
    cluster_role["PermissionsBoundary"] = boundary(account);
    fake.role(
        account,
        "checkout-cluster",
        cluster_trust(),
        &cluster_policies,
        cluster_role,
    );
    fake.policy(
        account,
        "eks/checkout-tagging",
        resource_tagging(name),
        &owner,
    );
    fake.role(
        account,
        "checkout-auto-nodes",
        node_trust(),
        &[
            aws_policy("AmazonEC2ContainerRegistryPullOnly"),
            aws_policy("AmazonEKSWorkerNodeMinimalPolicy"),
        ],
        json!({}),
    );
    let mut pod_role = role_at(account, "/apps/", "ledger-pods");
    pod_role["PermissionsBoundary"] = boundary(account);
    fake.role(
        account,
        "ledger-pods",
        pod_identity_trust(),
        &[aws_policy("AmazonSQSReadOnlyAccess")],
        pod_role,
    );
    fake.inline_policy(
        account,
        "ledger-pods",
        "2024",
        json!({
            "Version": "2012-10-17",
            "Statement": [{ "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::ledger/*" }],
        }),
    );

    // What the template of a rule cannot write by itself: a port 0, a
    // protocol that is a number, a prefix list, a description with a colon.
    let mut ping = ingress(8, ("CidrIpv4", json!("10.0.0.0/8")), Some("Ping"));
    (ping["IpProtocol"], ping["ToPort"]) = (json!("icmp"), json!(-1));
    let mut every_port = ingress(
        0,
        ("CidrIpv6", json!("2600:1f14:abc:de00::/56")),
        Some("Replies: every port #1"),
    );
    (every_port["IpProtocol"], every_port["ToPort"]) = (json!("udp"), json!(65535));
    let mut everything = ingress(-1, ("CidrIpv6", json!("::/0")), Some("true"));
    everything["IpProtocol"] = json!("-1");
    let mut offices = ingress(
        443,
        ("PrefixListId", json!("pl-0f0f0f0f0f0f0f0f0")),
        Some("Offices"),
    );
    offices["Tags"] = tag_list(&owner);
    fake.cluster(
        account,
        region,
        cluster,
        Parts {
            entries: vec![entry(
                &node_role,
                "EC2",
                &[],
                &[
                    ("AmazonEKSAutoNodePolicy", "cluster", &[]),
                    ("AmazonEKSViewPolicy", "namespace", &["payments"]),
                ],
            )],
            associations: vec![association(
                "a-0checkout1ledger",
                "payments",
                "ledger",
                &format!("arn:aws:iam::{account}:role/apps/ledger-pods"),
            )],
            ingress: vec![ping, every_port, everything, offices],
            ..Parts::default()
        },
    );
}

/// Data Prod, us-east-1: an IPv6 cluster nobody made with Hops, whose node
/// role has a CNI policy of the account's own; a node group whose capacity
/// type, taint and release version the `EKSNodeGroup` spec cannot carry, and
/// one with remote access on a role of its own. A Fargate profile named
/// `bootstrap`, as Hops names one, and one whose role is its own and has a
/// permissions boundary.
#[cfg(test)]
fn edge_standard(fake: &mut Fake) {
    let (account, region, name) = ("777777777777", "us-east-1", "edge");
    let node_role = role_arn(account, "edge-nodes");
    let remote_role = format!("arn:aws:iam::{account}:role/nodes/edge-remote-nodes");
    let mut cluster = cluster(account, region, name, "edge-cluster");
    cluster["kubernetesNetworkConfig"] = json!({
        "serviceIpv6Cidr": "fd3c:7a1b:22c4::/108",
        "ipFamily": "ipv6",
        "elasticLoadBalancing": { "enabled": false },
    });

    fake.role(
        account,
        "edge-cluster",
        cluster_trust(),
        &[aws_policy("AmazonEKSClusterPolicy")],
        json!({}),
    );
    let mut edge_nodes = json!({ "PermissionsBoundary": boundary(account) });
    edge_nodes["Tags"] = tag_list(&[("owner".to_string(), "edge".to_string())]);
    fake.role(
        account,
        "edge-nodes",
        node_trust(),
        &[
            aws_policy("AmazonEKSWorkerNodePolicy"),
            aws_policy("AmazonEC2ContainerRegistryPullOnly"),
            format!("arn:aws:iam::{account}:policy/edge-cni-v6"),
        ],
        edge_nodes,
    );
    fake.policy(
        account,
        "edge-cni-v6",
        json!({
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["ec2:AssignIpv6Addresses", "ec2:DescribeInstances", "ec2:DescribeNetworkInterfaces"],
                    "Resource": "*",
                },
                { "Effect": "Allow", "Action": "ec2:CreateTags", "Resource": "arn:aws:ec2:*:*:network-interface/*" },
            ],
        }),
        &[],
    );
    let mut remote_nodes = role_at(account, "/nodes/", "edge-remote-nodes");
    remote_nodes["PermissionsBoundary"] = boundary(account);
    fake.role(
        account,
        "edge-remote-nodes",
        node_trust(),
        &[aws_policy("AmazonEKSWorkerNodePolicy")],
        remote_nodes,
    );

    let audit_role = format!("arn:aws:iam::{account}:role/pods/edge-audit-pods");
    let pod_policy = [
        aws_policy("AmazonEKSFargatePodExecutionRolePolicy"),
        aws_policy("CloudWatchLogsFullAccess"),
    ];
    let mut audit_pods = role_at(account, "/pods/", "edge-audit-pods");
    audit_pods["PermissionsBoundary"] = boundary(account);
    audit_pods["MaxSessionDuration"] = json!(7200);
    fake.role(
        account,
        "edge-audit-pods",
        fargate_trust(account, region, name),
        &pod_policy,
        audit_pods,
    );
    fake.role(
        account,
        "edge-fargate",
        fargate_trust(account, region, name),
        &pod_policy[..1],
        json!({}),
    );

    let mut gpu = nodegroup("GPU_Block", &node_role, "CAPACITY_BLOCK");
    gpu["instanceTypes"] = json!(["p5.48xlarge"]);
    gpu["amiType"] = json!("AL2023_x86_64_NVIDIA");
    gpu["releaseVersion"] = json!("20250519");
    gpu["scalingConfig"] = json!({ "minSize": 0, "maxSize": 2, "desiredSize": 0 });
    gpu["taints"] = json!([{ "key": "nvidia.com/gpu", "value": "true", "effect": "NO_SCHEDULE" }]);
    gpu["tags"] = json!({ "owner": "edge" });
    let mut remote = nodegroup("remote", &remote_role, "SPOT");
    remote["remoteAccess"] =
        json!({ "ec2SshKey": "ops", "sourceSecurityGroups": ["sg-0123456789abcdef0"] });
    remote["taints"] = json!([{ "key": "spot", "effect": "PREFER_NO_SCHEDULE" }]);
    remote["warmPoolConfig"] = json!({ "enabled": false });

    fake.cluster(
        account,
        region,
        cluster,
        Parts {
            nodegroups: vec![gpu, remote],
            addons: vec![addon("kube-proxy", "v1.33.0-eksbuild.2")],
            profiles: vec![
                profile(
                    "bootstrap",
                    &role_arn(account, "edge-fargate"),
                    &["subnet-0edge0000000fa7ea"],
                    &[("kube-system", Value::Null)],
                ),
                profile(
                    "Audit",
                    &audit_role,
                    &["subnet-0edge0000000fa7ea"],
                    &[("audit", json!({ "seal": "true" })), ("trail", Value::Null)],
                ),
            ],
            entries: vec![
                entry(&node_role, "EC2_LINUX", &[], &[]),
                entry(&remote_role, "EC2_LINUX", &[], &[]),
            ],
            ..Parts::default()
        },
    );
}

/// Legacy App, eu-west-1: a cluster that only uses the aws-auth ConfigMap,
/// like the demo's `legacy`, but whose node group's role has every policy
/// `EKSCluster` attaches. It is the cluster's node role, without an access
/// entry. A second node group has a role that lacks one. Its EBS CSI driver
/// gets its role by pod identity, without an OIDC provider; and it encrypts
/// with the key `archive` uses too. So does Karpenter, whose queue has every
/// setting other than Hops makes it, no policy, and one rule: switched off,
/// on a schedule too, and with a target that rewrites what it sends.
#[cfg(test)]
fn edge_config_map(fake: &mut Fake) {
    let (account, region, name) = ("131313131313", "eu-west-1", "billing");
    let mut cluster = cluster(account, region, name, "billing-cluster");
    encrypt(&mut cluster, &shared_key(fake));
    let mut ebs_csi = addon("aws-ebs-csi-driver", "v1.44.0-eksbuild.1");
    ebs_csi["podIdentityAssociations"] = json!([format!(
        "arn:aws:eks:{region}:{account}:podidentityassociation/{name}/a-0billing1ebscsi"
    )]);
    let mut driver = association(
        "a-0billing1ebscsi",
        "kube-system",
        "ebs-csi-controller-sa",
        &role_arn(account, "billing-ebs-csi"),
    );
    driver["ownerArn"] = json!(format!(
        "arn:aws:eks:{region}:{account}:addon/{name}/aws-ebs-csi-driver/5ac8b1c2-demo"
    ));
    fake.role(
        account,
        "billing-ebs-csi",
        pod_identity_trust(),
        &[aws_policy("service-role/AmazonEBSCSIDriverPolicy")],
        json!({}),
    );
    cluster["accessConfig"] = json!({ "authenticationMode": "CONFIG_MAP" });
    let policies = [
        "AmazonEKSWorkerNodePolicy",
        "AmazonEC2ContainerRegistryPullOnly",
        "AmazonEKS_CNI_Policy",
    ]
    .map(aws_policy);
    fake.role(
        account,
        "billing-cluster",
        cluster_trust(),
        &[aws_policy("AmazonEKSClusterPolicy")],
        json!({}),
    );
    fake.role(
        account,
        "billing-nodes",
        node_trust(),
        &policies,
        role_at(account, "/nodes/", "billing-nodes"),
    );
    fake.role(
        account,
        "billing-batch",
        node_trust(),
        &policies[..2],
        json!({}),
    );

    let failed = format!("arn:aws:sqs:{region}:{account}:billing-failed");
    let key = shared_key(fake);
    let queue_arn = fake.queue(
        (account, region, "billing-interruptions.fifo"),
        json!({
            "FifoQueue": "true",
            "ContentBasedDeduplication": "true",
            "DeduplicationScope": "queue",
            "FifoThroughputLimit": "perQueue",
            "DelaySeconds": "5",
            "ReceiveMessageWaitTimeSeconds": "20",
            "VisibilityTimeout": "60",
            "MaximumMessageSize": "65536",
            "MessageRetentionPeriod": "3600",
            "SqsManagedSseEnabled": "false",
            "KmsMasterKeyId": key,
            "KmsDataKeyReusePeriodSeconds": "600",
            "RedrivePolicy": json!({ "deadLetterTargetArn": failed, "maxReceiveCount": 4 }).to_string(),
        }),
        json!({}),
    );
    let mut nightly = pattern("aws.ec2", "EC2 Spot Instance Interruption Warning");
    nightly["Description"] = json!("Off: see BILL-204");
    nightly["ScheduleExpression"] = json!("rate(1 day)");
    nightly["RoleArn"] = json!(role_arn(account, "billing-events"));
    nightly["State"] = json!("DISABLED");
    let mut target = to("queue", &queue_arn);
    target["InputTransformer"] = json!({ "InputPathsMap": { "id": "$.detail.instance-id" }, "InputTemplate": "{\"instance\": <id>}" });
    target["RetryPolicy"] = json!({ "MaximumRetryAttempts": 2, "MaximumEventAgeInSeconds": 3600 });
    target["DeadLetterConfig"] = json!({ "Arn": failed });
    target["SqsParameters"] = json!({ "MessageGroupId": "interruptions" });
    let log = to(
        "log",
        &format!("arn:aws:logs:{region}:{account}:log-group:/aws/events/billing"),
    );
    fake.rule(
        (account, region, "2024"),
        nightly,
        vec![log, target],
        &[("owner".to_string(), "billing".to_string())],
    );
    fake.role(
        account,
        "billing-karpenter",
        pod_identity_trust(),
        &[],
        json!({}),
    );
    // It starts its nodes with the role of the node group `main`.
    let controller = karpenter_policy(
        (account, region, name),
        &queue_arn,
        &format!("arn:aws:iam::{account}:role/nodes/billing-nodes"),
    );
    fake.inline_policy(account, "billing-karpenter", "controller", controller);
    fake.role(
        account,
        "billing-events",
        trust("events.amazonaws.com", json!("sts:AssumeRole")),
        &[],
        json!({}),
    );
    let karpenter = association(
        "a-0billing1karpent",
        "karpenter",
        "karpenter",
        &role_arn(account, "billing-karpenter"),
    );
    fake.cluster(
        account,
        region,
        cluster,
        Parts {
            nodegroups: vec![
                nodegroup("batch", &role_arn(account, "billing-batch"), "SPOT"),
                nodegroup(
                    "main",
                    &format!("arn:aws:iam::{account}:role/nodes/billing-nodes"),
                    "ON_DEMAND",
                ),
            ],
            addons: vec![addon("kube-proxy", "v1.33.0-eksbuild.2"), ebs_csi],
            associations: vec![driver, karpenter],
            ..Parts::default()
        },
    );
}

/// Legacy App, eu-west-1: a cluster in `API_AND_CONFIG_MAP` with an access
/// entry for people and none for its nodes, which it does not have through a
/// node group either. Its add-ons are ones `EKSCluster` has no field for: one
/// with a role for its service account, one with a marketplace name; and an
/// EBS CSI driver that has only the permissions of its nodes.
#[cfg(test)]
fn edge_unlisted_nodes(fake: &mut Fake) {
    let (account, region, name) = ("131313131313", "eu-west-1", "archive");
    let mut cluster = cluster(account, region, name, "archive-cluster");
    encrypt(&mut cluster, &shared_key(fake));
    cluster["accessConfig"]["authenticationMode"] = json!("API_AND_CONFIG_MAP");
    fake.role(
        account,
        "archive-cluster",
        cluster_trust(),
        &[aws_policy("AmazonEKSClusterPolicy")],
        json!({}),
    );
    let mut s3 = addon("aws-mountpoint-s3-csi-driver", "v2.0.0-eksbuild.1");
    s3["serviceAccountRoleArn"] = json!(role_arn(account, "archive-s3-csi"));
    // Made by hand: its trust policy tests with a pattern that has none, and
    // most of what it may do is in an inline policy.
    let issuer = issuer(region, name);
    let mut s3_trust = irsa_trust(account, &issuer, "kube-system", "s3-csi-driver-sa");
    s3_trust["Statement"][0]["Condition"] = json!({
        "StringLike": {
            format!("{}:sub", issuer.trim_start_matches("https://")): ["system:serviceaccount:kube-system:s3-csi-driver-sa"],
        },
    });
    let mut s3_role = json!({ "Description": "S3 mounts: archive", "MaxSessionDuration": 7200 });
    s3_role["PermissionsBoundary"] = boundary(account);
    fake.role(
        account,
        "archive-s3-csi",
        s3_trust,
        &[format!("arn:aws:iam::{account}:policy/archive-buckets")],
        s3_role,
    );
    fake.inline_policy(
        account,
        "archive-s3-csi",
        "2024",
        json!({
            "Version": "2012-10-17",
            "Statement": [{ "Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::archive/*" }],
        }),
    );
    people(fake, account, "archive-admin");
    s3["tags"] = json!({ "owner": "archive" });
    let mut kubecost = addon("kubecost_kubecost", "v2.8.0-eksbuild.1");
    kubecost["configurationValues"] = json!("{\"prometheus\":{\"enabled\":false}}");
    fake.cluster(
        account,
        region,
        cluster,
        Parts {
            addons: vec![
                s3,
                kubecost,
                addon("aws-ebs-csi-driver", "v1.44.0-eksbuild.1"),
            ],
            entries: vec![entry(
                &role_arn(account, "archive-admin"),
                "STANDARD",
                &[],
                &[("AmazonEKSClusterAdminPolicy", "cluster", &[])],
            )],
            ..Parts::default()
        },
    );
}

/// The key two clusters of Legacy App encrypt with, made for neither.
#[cfg(test)]
fn shared_key(fake: &mut Fake) -> String {
    let id = (
        "131313131313",
        "eu-west-1",
        "c3d4e5f6-7a8b-4c9d-8e0f-1a2b3c4d5e6f",
    );
    fake.key(id, "Secrets of every cluster", &["alias/legacy/eks"], &[])
}

/// Dev, us-east-1: a cluster that was moved to Auto Mode and still only maps
/// its nodes in the aws-auth ConfigMap: its node role has no access entry.
/// Two of its add-ons are ones `EKSCluster` has fields for, one of them with
/// a role.
#[cfg(test)]
fn edge_auto_config_map(fake: &mut Fake) {
    let (account, region, name) = ("999999999999", "us-east-1", "moved");
    let node_role = role_arn(account, "moved-nodes");
    let mut cluster = cluster(account, region, name, "moved-cluster");
    auto_mode(&mut cluster, &node_role, &["system"]);
    cluster["accessConfig"]["authenticationMode"] = json!("API_AND_CONFIG_MAP");
    fake.role(
        account,
        "moved-cluster",
        cluster_trust(),
        &auto_cluster_policies(),
        json!({}),
    );
    let node_policies = [
        "AmazonEC2ContainerRegistryPullOnly",
        "AmazonEKSWorkerNodeMinimalPolicy",
    ]
    .map(aws_policy);
    fake.role(
        account,
        "moved-nodes",
        node_trust(),
        &node_policies,
        json!({}),
    );
    let mut vpc_cni = addon("vpc-cni", "v1.19.5-eksbuild.1");
    vpc_cni["serviceAccountRoleArn"] = json!(role_arn(account, "moved-vpc-cni"));
    let cni_trust = irsa_trust(account, &issuer(region, name), "kube-system", "aws-node");
    fake.role(
        account,
        "moved-vpc-cni",
        cni_trust,
        &[aws_policy("AmazonEKS_CNI_Policy")],
        json!({}),
    );
    fake.cluster(
        account,
        region,
        cluster,
        Parts {
            addons: vec![vpc_cni, addon("coredns", "v1.11.4-eksbuild.10")],
            ..Parts::default()
        },
    );
}

/// Storefront Prod, us-east-1: an Auto Mode cluster Hops created, so that
/// everything carries the tags AutoEKSCluster writes. Fits.
fn storefront(fake: &mut Fake) {
    let (account, region, name) = ("666666666666", "us-east-1", "storefront");
    let tags =
        |resource: &str| hops_tags(resource, "AutoEKSCluster", name, &[("team", "storefront")]);
    let node_role = role_arn(account, "storefront-node");
    // Rotation was switched on by hand; AutoEKSCluster has no word for it.
    let key = fake.key_with(
        (account, region, "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"),
        "Encryption key for EKS secrets in cluster storefront",
        &["alias/storefront-secrets"],
        &tags("storefront-secrets"),
        json!({}),
        true,
    );

    let mut cluster = cluster(account, region, name, "storefront-controlplane");
    auto_mode(&mut cluster, &node_role, &["general-purpose"]);
    encrypt(&mut cluster, &key);
    cluster["tags"] = tag_map(&tags(name));
    cluster["zonalShiftConfig"] = json!({ "enabled": true });

    let mut cluster_policies = auto_cluster_policies();
    cluster_policies.push(format!(
        "arn:aws:iam::{account}:policy/storefront-resource-tagging"
    ));
    fake.role(
        account,
        "storefront-controlplane",
        cluster_trust(),
        &cluster_policies,
        role_tags(&tags("storefront-controlplane")),
    );
    fake.policy(
        account,
        "storefront-resource-tagging",
        resource_tagging(name),
        &tags("storefront-resource-tagging"),
    );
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
        role_tags(&hops_tags(
            "storefront-checkout",
            "PodIdentity",
            "checkout",
            &[("team", "storefront")],
        )),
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
    let mut administrators = entry(
        &sso("AWSReservedSSO_AdministratorAccess_1f2e3d4c5b6a7980"),
        "STANDARD",
        &[],
        &[("AmazonEKSClusterAdminPolicy", "cluster", &[])],
    );
    administrators.0["tags"] =
        json!({ "granted-by": "platform: SRE", "aws:cloudformation:stack-name": "access" });
    // It reads the orders of the data account, through a role there, and
    // under a session policy, which EKS takes only without session tags.
    let mut checkout = association(
        "a-0storefront1checkout",
        "storefront",
        "checkout",
        &role_arn(account, "storefront-checkout"),
    );
    checkout["disableSessionTags"] = json!(true);
    checkout["policy"] = json!("{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"dynamodb:*\",\"sts:AssumeRole\"],\"Resource\":\"*\"}]}");
    checkout["targetRoleArn"] = json!(role_arn("777777777777", "orders-reader"));
    checkout["externalId"] = json!("us-east-1/666666666666/storefront/a-0storefront1checkout");
    checkout["tags"] = json!({ "team": "storefront" });
    // The first Hops made, the second the load balancers of Auto Mode.
    let mut vpn = ingress(
        443,
        ("CidrIpv4", json!("10.250.0.0/16")),
        Some("API server from the VPN"),
    );
    vpn["Tags"] = tag_list(&tags("storefront-sg-rule-0"));
    fake.cluster(
        account,
        region,
        cluster,
        Parts {
            entries: vec![
                entry(
                    &node_role,
                    "EC2",
                    &[],
                    &[("AmazonEKSAutoNodePolicy", "cluster", &[])],
                ),
                administrators,
                entry(
                    &sso("AWSReservedSSO_Developer_0a9b8c7d6e5f4a3b"),
                    "STANDARD",
                    &["storefront-developers"],
                    &[(
                        "AmazonEKSEditPolicy",
                        "namespace",
                        &["storefront", "checkout"],
                    )],
                ),
            ],
            associations: vec![checkout],
            ingress: vec![vpn, balancer_ingress(account)],
            ..Parts::default()
        },
    );
}

/// Data Prod, eu-west-1: a standard private cluster Hops created, with two
/// managed node groups and six add-ons, one of which EKSCluster has no field
/// for and takes by name. One workload has a role for its service account,
/// and three service accounts of another share one through pod identity.
/// Fits, but for a role that is for many of them.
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
        (
            &["sts.amazonaws.com"],
            &["9e99a48a9960b14926bb7f3b02e22da2b0ab7280"],
        ),
        &tags(name),
    );

    let mut cluster = cluster(account, region, name, "data-controlplane");
    encrypt(&mut cluster, &key);
    cluster["version"] = json!("1.32");
    cluster["resourcesVpcConfig"]["endpointPublicAccess"] = json!(false);
    cluster["resourcesVpcConfig"]["publicAccessCidrs"] = json!([]);
    // Given in the console: a security group next to the one EKS made, more
    // logs than anyone asked for, and the networks of its hybrid nodes.
    cluster["resourcesVpcConfig"]["securityGroupIds"] =
        json!(["sg-0da7a00000000c0de", "sg-0da7a0000000bee00"]);
    cluster["logging"] = json!({ "clusterLogging": [
        { "types": ["api", "audit", "authenticator", "controllerManager", "scheduler"], "enabled": true },
    ]});
    cluster["remoteNetworkConfig"] = json!({
        "remoteNodeNetworks": [{ "cidrs": ["192.168.40.0/24", "192.168.41.0/24"] }],
        "remotePodNetworks": [{ "cidrs": ["192.168.64.0/18"] }],
    });
    cluster["zonalShiftConfig"] = json!({ "enabled": false });
    // The provider adds its own tags next to the package's.
    let mut cluster_tags = tags(name);
    cluster_tags.push((
        "crossplane-kind".to_string(),
        "cluster.eks.aws.m.upbound.io".to_string(),
    ));
    cluster_tags.push(("crossplane-name".to_string(), "data".to_string()));
    cluster_tags.push((
        "crossplane-providerconfig".to_string(),
        "data-prod".to_string(),
    ));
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
    fake.role(
        account,
        "data-node",
        node_trust(),
        &with_ssm,
        role_tags(&tags("data-node")),
    );
    // Made by hand for the node group that was added in the console.
    fake.role(
        account,
        "data-batch-node",
        node_trust(),
        &node_policies,
        json!({}),
    );
    // The IRSA the cluster XR renders adds its own tag to the cluster's.
    let mut ebs_tags = tags("data-ebs-csi");
    ebs_tags.push((
        "hops.ops.com.ai/irsa".to_string(),
        "data-ebs-csi".to_string(),
    ));
    fake.role(
        account,
        "data-ebs-csi",
        irsa_trust(account, &issuer, "kube-system", "ebs-csi-controller-sa"),
        &[format!("arn:aws:iam::{account}:policy/data-ebs-csi")],
        role_tags(&ebs_tags),
    );

    fake.policy(account, "data-ebs-csi", ebs_csi(), &ebs_tags);
    // A workload's role, made with an IRSA named "reports", and one somebody
    // made for whatever runs in the namespaces of the teams.
    let exporter_tags = hops_tags("data-reports", "IRSA", "reports", &[("team", "analytics")]);
    fake.role(
        account,
        "data-reports",
        irsa_trust(account, &issuer, "reports", "exporter"),
        &[
            aws_policy("AmazonAthenaFullAccess"),
            format!("arn:aws:iam::{account}:policy/data-reports"),
        ],
        role_tags(&exporter_tags),
    );
    let exports = json!({
        "Version": "2012-10-17",
        "Statement": [{ "Effect": "Allow", "Action": "s3:PutObject", "Resource": "arn:aws:s3:::acme-reports/*" }],
    });
    fake.policy(account, "data-reports", exports, &exporter_tags);
    let mut teams = irsa_trust(account, &issuer, "team-*", "*");
    let subjects = teams["Statement"][0]["Condition"]["StringEquals"].take();
    teams["Statement"][0]["Condition"] = json!({ "StringLike": subjects });
    fake.role(
        account,
        "data-team-readers",
        teams,
        &[aws_policy("AmazonS3ReadOnlyAccess")],
        json!({}),
    );

    // Made through an EKSNodeGroup named "data-workers".
    let mut workers = nodegroup("workers", &role_arn(account, "data-node"), "ON_DEMAND");
    workers["version"] = json!("1.32");
    workers["releaseVersion"] = json!("1.32.3-20250519");
    workers["labels"] = json!({ "workload": "general" });
    workers["tags"] = tag_map(&hops_tags(
        "workers",
        "EKSNodeGroup",
        "data-workers",
        &[("cost-center", "data-platform")],
    ));
    // Added in the console, with a name EKS allows and Kubernetes does not.
    let mut batch = nodegroup("Spot_Batch", &role_arn(account, "data-batch-node"), "SPOT");
    batch["version"] = json!("1.32");
    batch["releaseVersion"] = json!("1.32.3-20250519");
    batch["instanceTypes"] = json!(["m7g.xlarge", "m6g.xlarge", "r7g.xlarge"]);
    batch["scalingConfig"] = json!({ "minSize": 0, "maxSize": 20, "desiredSize": 4 });
    batch["updateConfig"] = json!({ "maxUnavailablePercentage": 33, "updateStrategy": "MINIMAL" });
    batch["labels"] = json!({ "workload": "batch" });
    batch["taints"] = json!([{ "key": "dedicated", "value": "batch", "effect": "NO_SCHEDULE" }]);

    let tagged = |addon_name: &str, version: &str, resource: &str| {
        let mut addon = addon(addon_name, version);
        addon["tags"] = tag_map(&tags(&format!("data-{resource}")));
        addon
    };
    let mut vpc_cni = tagged("vpc-cni", "v1.19.5-eksbuild.1", "vpc-cni");
    vpc_cni["configurationValues"] = json!("{\"env\":{\"ENABLE_PREFIX_DELEGATION\":\"true\"}}");
    // Its role comes through an association the add-on made for itself.
    let of_addon =
        |addon: &str| format!("arn:aws:eks:{region}:{account}:addon/{name}/{addon}/5ac8b1c2-demo");
    let mut cni_pods = association(
        "a-0data3vpccni",
        "kube-system",
        "aws-node",
        &role_arn(account, "data-vpc-cni"),
    );
    cni_pods["ownerArn"] = json!(of_addon("vpc-cni"));
    vpc_cni["podIdentityAssociations"] = json!([format!(
        "arn:aws:eks:{region}:{account}:podidentityassociation/{name}/a-0data3vpccni"
    )]);
    fake.role(
        account,
        "data-vpc-cni",
        pod_identity_trust(),
        &[aws_policy("AmazonEKS_CNI_Policy")],
        json!({}),
    );
    let mut ebs_csi = tagged("aws-ebs-csi-driver", "v1.44.0-eksbuild.1", "ebs-csi");
    ebs_csi["serviceAccountRoleArn"] = json!(role_arn(account, "data-ebs-csi"));
    // An association the CloudWatch add-on created for itself.
    let mut observability = association(
        "a-0data2cloudwatch",
        "amazon-cloudwatch",
        "cloudwatch-agent",
        &role_arn(account, "data-cloudwatch-agent"),
    );
    observability["ownerArn"] = json!(of_addon("amazon-cloudwatch-observability"));
    let mut cloudwatch = addon("amazon-cloudwatch-observability", "v4.1.0-eksbuild.1");
    cloudwatch["podIdentityAssociations"] = json!([format!(
        "arn:aws:eks:{region}:{account}:podidentityassociation/{name}/a-0data2cloudwatch"
    )]);
    fake.role(
        account,
        "data-cloudwatch-agent",
        pod_identity_trust(),
        &[aws_policy("CloudWatchAgentServerPolicy")],
        json!({}),
    );
    people(fake, account, "platform-admin");
    // One role for the three service accounts of the exports, each with an
    // association that somebody made in its own way.
    let exports = |id: &str, service_account: &str| {
        association(
            id,
            "exports",
            service_account,
            &role_arn(account, "data-exports"),
        )
    };
    let mut scheduler = exports("a-0data4scheduler", "scheduler");
    scheduler["disableSessionTags"] = json!(true);
    scheduler["policy"] = json!("{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:ListBucket\",\"Resource\":\"*\"}]}");
    let mut importer = exports("a-0data5importer", "importer");
    importer["disableSessionTags"] = json!(true);
    importer["tags"] = json!({ "team": "data", "aws:cloudformation:stack-name": "exports" });
    let exporter = exports("a-0data6exporter", "exporter");
    fake.role(
        account,
        "data-exports",
        pod_identity_trust(),
        &[aws_policy("AmazonS3ReadOnlyAccess")],
        role_tags(&[("team".to_string(), "data".to_string())]),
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
                tagged(
                    "eks-pod-identity-agent",
                    "v1.3.7-eksbuild.2",
                    "pod-identity-agent",
                ),
                // Someone cleared its configuration values; EKSCluster
                // writes the Fargate ones unless the import states none.
                tagged("coredns", "v1.11.4-eksbuild.10", "coredns"),
                ebs_csi,
                // Not one of the five add-ons EKSCluster has a field for.
                cloudwatch,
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
            associations: vec![observability, cni_pods, scheduler, importer, exporter],
            ingress: vec![ingress(
                443,
                ("CidrIpv4", json!("10.20.0.0/14")),
                Some("Private API from the other accounts"),
            )],
            ..Parts::default()
        },
    );
}

/// Storefront Staging, us-east-1: an Auto Mode cluster made in the console.
/// It has no KMS key of its own and no customer managed policy on its
/// cluster role; the import switches both off. Fits, but for the role that
/// `preview` uses too.
fn shop(fake: &mut Fake) {
    let (account, region, name) = ("888888888888", "us-east-1", "shop");
    let node_role = role_arn(account, "AmazonEKSAutoNodeRole");
    let mut cluster = cluster(account, region, name, "AmazonEKSAutoClusterRole");
    auto_mode(&mut cluster, &node_role, &["general-purpose", "system"]);

    fake.role(
        account,
        "AmazonEKSAutoClusterRole",
        cluster_trust(),
        &auto_cluster_policies(),
        json!({}),
    );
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
    people(fake, account, "staging-admin");
    // For the External Secrets of every cluster of the account.
    fake.role(
        account,
        "staging-external-secrets",
        pod_identity_trust(),
        &[aws_policy("AmazonSSMReadOnlyAccess")],
        json!({}),
    );
    let runners = json!({ "GroupId": "sg-0c1c1c1c1c1c1c1c1", "UserId": "555555555555", "VpcPeeringConnectionId": "pcx-0a1b2c3d4e5f60718" });
    fake.cluster(
        account,
        region,
        cluster,
        Parts {
            ingress: vec![
                ingress(443, ("ReferencedGroupInfo", runners), None),
                ingress(
                    443,
                    ("CidrIpv6", json!("2600:1f14:abc:de00::/56")),
                    Some("Office, IPv6"),
                ),
                ingress(
                    443,
                    ("PrefixListId", json!("pl-0f0f0f0f0f0f0f0f0")),
                    Some("Offices"),
                ),
            ],
            entries: vec![
                entry(
                    &node_role,
                    "EC2",
                    &[],
                    &[("AmazonEKSAutoNodePolicy", "cluster", &[])],
                ),
                entry(
                    &role_arn(account, "staging-admin"),
                    "STANDARD",
                    &[],
                    &[("AmazonEKSClusterAdminPolicy", "cluster", &[])],
                ),
            ],
            associations: vec![association(
                "a-0shop1secrets",
                "external-secrets",
                "external-secrets",
                &role_arn(account, "staging-external-secrets"),
            )],
            ..Parts::default()
        },
    );
}

/// Storefront Staging, eu-west-1: a second Auto Mode cluster made in the
/// console. Its External Secrets have the role `shop`'s have. Fits, but for
/// that role.
fn preview(fake: &mut Fake) {
    let (account, region, name) = ("888888888888", "eu-west-1", "preview");
    let node_role = role_arn(account, "preview-nodes");
    let mut cluster = cluster(account, region, name, "preview-cluster");
    auto_mode(&mut cluster, &node_role, &["general-purpose", "system"]);
    fake.role(
        account,
        "preview-cluster",
        cluster_trust(),
        &auto_cluster_policies(),
        json!({}),
    );
    fake.role(
        account,
        "preview-nodes",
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
            entries: vec![entry(
                &node_role,
                "EC2",
                &[],
                &[("AmazonEKSAutoNodePolicy", "cluster", &[])],
            )],
            associations: vec![association(
                "a-0preview1secrets",
                "external-secrets",
                "external-secrets",
                &role_arn(account, "staging-external-secrets"),
            )],
            ..Parts::default()
        },
    );
}

/// A role people of the account sign in with, which an access entry lets
/// into a cluster.
fn people(fake: &mut Fake, account: &str, name: &str) {
    let trust = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": { "AWS": format!("arn:aws:iam::{account}:root") },
            "Action": "sts:AssumeRole",
        }],
    });
    fake.role(
        account,
        name,
        trust,
        &[aws_policy("AdministratorAccess")],
        json!({}),
    );
}

/// A role under `path` (`/platform/`), to merge into what `get-role` returns.
pub(super) fn role_at(account: &str, path: &str, name: &str) -> Value {
    json!({ "Path": path, "Arn": format!("arn:aws:iam::{account}:role{path}{name}") })
}

/// Dev, eu-west-1: a standard cluster made with eksctl that still uses the
/// aws-auth ConfigMap next to access entries. Nothing in it carries a Hops
/// tag or a name Hops would give; CloudFormation left its `aws:` tags on the
/// cluster and the node role, and the platform team made the cluster role
/// and the EBS CSI driver's role and policy under the IAM path `/platform/`.
/// It fits: every resource EKSCluster renders exists. One of its node groups
/// was added later through an EKSNodeGroup; the other uses a launch template,
/// which its import refers to by id. Two Fargate profiles share a role: one
/// for whole namespaces, one for pods with a label, each in subnets of its
/// own.
fn dev(fake: &mut Fake) {
    let (account, region, name) = ("999999999999", "eu-west-1", "dev");
    let stack = |stack: &str| {
        (
            "aws:cloudformation:stack-name".to_string(),
            stack.to_string(),
        )
    };
    let old_role = role_arn(account, "dev-eks-nodes");
    let hops_role = role_arn(account, "dev-general-node");
    let csi_role = format!("arn:aws:iam::{account}:role/platform/dev-ebs-csi-driver");
    let issuer = issuer(region, name);
    let mut cluster = cluster(account, region, name, "platform/dev-eks-cluster");
    cluster["version"] = json!("1.31");
    cluster["accessConfig"]["authenticationMode"] = json!("API_AND_CONFIG_MAP");
    cluster["upgradePolicy"] = json!({ "supportType": "EXTENDED" });
    cluster["logging"] = json!({ "clusterLogging": [
        { "types": ["api", "audit", "authenticator", "controllerManager", "scheduler"], "enabled": false },
    ]});
    cluster["tags"] = tag_map(&[
        ("alpha.eksctl.io/cluster-name".to_string(), name.to_string()),
        stack("eksctl-dev-cluster"),
    ]);

    let mut cluster_role = role_at(account, "/platform/", "dev-eks-cluster");
    cluster_role["Description"] = json!("Control plane of dev: made by hand, ask #platform");
    fake.role(
        account,
        "dev-eks-cluster",
        cluster_trust(),
        &[aws_policy("AmazonEKSClusterPolicy")],
        cluster_role,
    );
    let node_policies = [
        aws_policy("AmazonEKSWorkerNodePolicy"),
        aws_policy("AmazonEC2ContainerRegistryPullOnly"),
        aws_policy("AmazonEKS_CNI_Policy"),
    ];
    let mut eksctl_policies = node_policies.to_vec();
    eksctl_policies.push(aws_policy("AmazonSSMManagedInstanceCore"));
    fake.role(
        account,
        "dev-eks-nodes",
        node_trust(),
        &eksctl_policies,
        role_tags(&[stack("eksctl-dev-nodegroup-gpu")]),
    );
    fake.role(
        account,
        "dev-general-node",
        node_trust(),
        &node_policies,
        role_tags(&hops_tags(
            "dev-general-node",
            "EKSNodeGroup",
            "dev-general",
            &[],
        )),
    );
    // The driver's role, with a policy of the account's own next to AWS's.
    let mut csi = role_at(account, "/platform/", "dev-ebs-csi-driver");
    csi["Tags"] = tag_list(&[("team".to_string(), "platform".to_string())]);
    csi["Description"] = json!("EBS CSI driver of dev");
    csi["MaxSessionDuration"] = json!(14400);
    fake.role(
        account,
        "dev-ebs-csi-driver",
        irsa_trust(account, &issuer, "kube-system", "ebs-csi-controller-sa"),
        &[
            aws_policy("service-role/AmazonEBSCSIDriverPolicy"),
            format!("arn:aws:iam::{account}:policy/platform/dev-ebs-kms"),
        ],
        csi,
    );
    fake.described_policy(
        account,
        "platform/dev-ebs-kms",
        Some("Volumes of dev: grants on the account's keys"),
        json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["kms:CreateGrant", "kms:Decrypt", "kms:GenerateDataKeyWithoutPlaintext"],
                "Resource": "arn:aws:kms:eu-west-1:999999999999:key/*",
            }],
        }),
        &[("team".to_string(), "platform".to_string())],
    );
    // eksctl's `utils associate-iam-oidc-provider` tags nothing.
    fake.oidc_provider(
        account,
        &issuer,
        (
            &["sts.amazonaws.com"],
            &["9e99a48a9960b14926bb7f3b02e22da2b0ab7280"],
        ),
        &[("alpha.eksctl.io/cluster-name".to_string(), name.to_string())],
    );

    let mut general = nodegroup("general", &hops_role, "ON_DEMAND");
    general["version"] = json!("1.31");
    general["releaseVersion"] = json!("1.31.7-20250519");
    general["instanceTypes"] = json!(["t3.large"]);
    general["amiType"] = json!("AL2023_x86_64_STANDARD");
    general["tags"] = tag_map(&hops_tags("general", "EKSNodeGroup", "dev-general", &[]));
    general["warmPoolConfig"] = json!({
        "enabled": true,
        "maxGroupPreparedCapacity": 5,
        "minSize": 1,
        "poolState": "STOPPED",
        "reuseOnScaleIn": false,
    });
    let mut custom = nodegroup("gpu", &old_role, "ON_DEMAND");
    custom["version"] = json!("1.31");
    custom["launchTemplate"] =
        json!({ "name": "dev-gpu", "version": "4", "id": "lt-0d3v9pu0000000001" });
    for key in ["instanceTypes", "diskSize", "amiType"] {
        if let Some(group) = custom.as_object_mut() {
            group.remove(key);
        }
    }
    let mut ebs_csi = addon("aws-ebs-csi-driver", "v1.41.0-eksbuild.1");
    ebs_csi["serviceAccountRoleArn"] = json!(csi_role);

    let pods_role = role_arn(
        account,
        "eksctl-dev-fargate-FargatePodExecutionRole-9TK4H2QX",
    );
    let mut pods = role_tags(&[stack("eksctl-dev-fargate")]);
    pods["Description"] = json!("Fargate pods of dev");
    fake.role(
        account,
        "eksctl-dev-fargate-FargatePodExecutionRole-9TK4H2QX",
        fargate_trust(account, region, name),
        &[aws_policy("AmazonEKSFargatePodExecutionRolePolicy")],
        pods,
    );
    // Its pods may write their logs.
    fake.inline_policy(
        account,
        "eksctl-dev-fargate-FargatePodExecutionRole-9TK4H2QX",
        "logs",
        json!({
            "Version": "2012-10-17",
            "Statement": [{ "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"], "Resource": "*" }],
        }),
    );
    let private = ["subnet-0dev00000000fa7ea", "subnet-0dev00000000fa7eb"];
    let mut default = profile(
        "fp-default",
        &pods_role,
        &private,
        &[("default", Value::Null), ("preview-*", Value::Null)],
    );
    default["tags"] = tag_map(&[("alpha.eksctl.io/cluster-name".to_string(), name.to_string())]);
    let batch = profile(
        "fp_batch",
        &pods_role,
        &private[..1],
        &[("jobs", json!({ "compute": "fargate", "tier": "batch" }))],
    );

    fake.cluster(
        account,
        region,
        cluster,
        Parts {
            nodegroups: vec![general, custom],
            addons: vec![
                addon("vpc-cni", "v1.18.3-eksbuild.2"),
                // No configuration values: the import states that there are none.
                addon("coredns", "v1.11.3-eksbuild.1"),
                ebs_csi,
            ],
            entries: vec![
                entry(&old_role, "EC2_LINUX", &[], &[]),
                entry(&hops_role, "EC2_LINUX", &[], &[]),
                // EKS made it with the first profile.
                entry(&pods_role, "FARGATE_LINUX", &[], &[]),
            ],
            profiles: vec![default, batch],
            ..Parts::default()
        },
    );
}

/// Legacy App, us-east-1: a cluster from before access entries. The role of
/// its node group lacks policies EKSCluster would attach, so the cluster is
/// imported without a node role and the node group imports it. Fits.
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
    fake.role(
        account,
        "legacy-nodes",
        node_trust(),
        &[aws_policy("AmazonEKSWorkerNodePolicy")],
        json!({}),
    );

    let mut nodes = nodegroup("nodes", &node_role, "ON_DEMAND");
    nodes["version"] = json!("1.29");
    // From before update strategies.
    nodes["updateConfig"] = json!({ "maxUnavailable": 1 });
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

/// Shared Services, us-east-1: a standard cluster as eksctl makes it today.
/// Its node roles pull images with `AmazonEC2ContainerRegistryReadOnly`,
/// which is not the policy EKSCluster attaches, so none is the cluster's:
/// the node group imports the one it uses, and nothing can import that of the
/// self-managed runners or that of Karpenter's nodes. The CNI plugin and the EBS CSI driver have roles of
/// their own: the plugin's has a policy of the account's next to AWS's, and
/// an `IRSA` imports it; the driver's has AWS's only. The KMS key has no
/// alias. Karpenter was installed as its guide says: a queue with the
/// cluster's name, and next to the rules EKSCluster has one for the end of
/// capacity reservations. Fits, but for the runners' role, the role of
/// Karpenter's nodes, the driver's role and the key.
fn tools(fake: &mut Fake) {
    let (account, region, name) = ("555555555555", "us-east-1", "tools");
    let stack = |stack: &str| {
        (
            "aws:cloudformation:stack-name".to_string(),
            format!("eksctl-tools-{stack}"),
        )
    };
    let tagged = |part: &str| {
        role_tags(&[
            stack(part),
            ("alpha.eksctl.io/cluster-name".to_string(), name.to_string()),
        ])
    };
    let role = |part: &str| format!("eksctl-tools-{part}");
    let cluster_role = role("cluster-ServiceRole-8KQ2V5XW1N3D");
    let node_role = role("nodegroup-main-NodeInstanceRole-4PZ7T9RB6C1M");
    let runner_role = role("nodegroup-runners-NodeInstanceRole-2HG5L8YF3J0S");
    let cni_role = role("addon-vpc-cni-Role1-6WD1K4NE9U7A");
    let csi_role = role("addon-aws-ebs-csi-driver-Role1-3XM8B2QV5T0R");
    let issuer = issuer(region, name);

    let key = fake.key(
        (account, region, "7d1c2b3a-4f5e-4a6b-9c8d-2e3f4a5b6c7d"),
        "eksctl secrets of tools",
        &[],
        &[("team".to_string(), "platform".to_string())],
    );
    let mut cluster = cluster(account, region, name, &cluster_role);
    cluster["accessConfig"]["authenticationMode"] = json!("API_AND_CONFIG_MAP");
    encrypt(&mut cluster, &key);
    cluster["tags"] = tag_map(&[
        stack("cluster"),
        ("alpha.eksctl.io/cluster-name".to_string(), name.to_string()),
    ]);

    fake.role(
        account,
        &cluster_role,
        cluster_trust(),
        &["AmazonEKSClusterPolicy", "AmazonEKSVPCResourceController"].map(aws_policy),
        tagged("cluster"),
    );
    let node_policies = [
        "AmazonEKSWorkerNodePolicy",
        "AmazonEC2ContainerRegistryReadOnly",
        "AmazonSSMManagedInstanceCore",
    ]
    .map(aws_policy);
    fake.role(
        account,
        &node_role,
        node_trust(),
        &node_policies,
        tagged("nodegroup-main"),
    );
    fake.role(
        account,
        &runner_role,
        node_trust(),
        &node_policies,
        tagged("nodegroup-runners"),
    );
    fake.role(
        account,
        &csi_role,
        irsa_trust(account, &issuer, "kube-system", "ebs-csi-controller-sa"),
        &[aws_policy("service-role/AmazonEBSCSIDriverPolicy")],
        tagged("addon-aws-ebs-csi-driver"),
    );
    fake.role(
        account,
        &cni_role,
        irsa_trust(account, &issuer, "kube-system", "aws-node"),
        &[
            aws_policy("AmazonEKS_CNI_Policy"),
            format!("arn:aws:iam::{account}:policy/platform/tools-cni-metrics"),
        ],
        tagged("addon-vpc-cni"),
    );
    fake.described_policy(
        account,
        "platform/tools-cni-metrics",
        Some("The CNI plugin's metrics: written to CloudWatch"),
        json!({
            "Version": "2012-10-17",
            "Statement": [{ "Sid": "Metrics", "Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*" }],
        }),
        &[("team".to_string(), "platform".to_string())],
    );
    people(fake, account, "platform-admin");

    let karpenter = |part: &str| {
        vec![(
            "aws:cloudformation:stack-name".to_string(),
            format!("Karpenter-tools{part}"),
        )]
    };
    let queue_name = (account, region, name);
    let queue_arn = format!("arn:aws:sqs:{region}:{account}:{name}");
    fake.queue(
        queue_name,
        json!({ "MessageRetentionPeriod": "300", "Policy": queue_policy(&queue_arn) }),
        tag_map(&karpenter("")),
    );
    for (rule, source, event) in [
        ("ScheduledChangeRule-Q1W8", "aws.health", "AWS Health Event"),
        (
            "SpotInterruptionRule-7RTY",
            "aws.ec2",
            "EC2 Spot Instance Interruption Warning",
        ),
        (
            "RebalanceRule-3UIO",
            "aws.ec2",
            "EC2 Instance Rebalance Recommendation",
        ),
        (
            "InstanceStateChangeRule-P5AS",
            "aws.ec2",
            "EC2 Instance State-change Notification",
        ),
        (
            "CapacityReservationRule-D6FG",
            "aws.ec2",
            "EC2 Capacity Reservation Instance Interruption Warning",
        ),
    ] {
        let rule = format!("Karpenter-tools-{rule}");
        let mut targets = vec![to("KarpenterInterruptionQueueTarget", &queue_arn)];
        // Somebody also wants to read these.
        if event == "AWS Health Event" {
            targets.push(to(
                "audit",
                &format!("arn:aws:logs:{region}:{account}:log-group:/aws/events/health"),
            ));
        }
        fake.rule(
            (account, region, &rule),
            pattern(source, event),
            targets,
            &karpenter(""),
        );
    }
    fake.role(
        account,
        "tools-karpenter",
        irsa_trust(account, &issuer, "kube-system", "karpenter"),
        &[format!(
            "arn:aws:iam::{account}:policy/KarpenterControllerPolicy-tools"
        )],
        tagged("iamserviceaccount-kube-system-karpenter"),
    );
    fake.policy(
        account,
        "KarpenterControllerPolicy-tools",
        karpenter_policy(
            queue_name,
            &queue_arn,
            &role_arn(account, "KarpenterNodeRole-tools"),
        ),
        &karpenter(""),
    );
    fake.role(
        account,
        "KarpenterNodeRole-tools",
        node_trust(),
        &node_policies,
        role_tags(&karpenter("")),
    );
    spot_role(fake, account);
    fake.oidc_provider(
        account,
        &issuer,
        (
            &["sts.amazonaws.com"],
            &["9e99a48a9960b14926bb7f3b02e22da2b0ab7280"],
        ),
        &[],
    );
    let mut vpc_cni = addon("vpc-cni", "v1.19.5-eksbuild.1");
    vpc_cni["serviceAccountRoleArn"] = json!(role_arn(account, &cni_role));
    let mut ebs_csi = addon("aws-ebs-csi-driver", "v1.44.0-eksbuild.1");
    ebs_csi["serviceAccountRoleArn"] = json!(role_arn(account, &csi_role));
    fake.cluster(
        account,
        region,
        cluster,
        Parts {
            nodegroups: vec![nodegroup(
                "main",
                &role_arn(account, &node_role),
                "ON_DEMAND",
            )],
            addons: vec![
                vpc_cni,
                addon("coredns", "v1.12.1-eksbuild.2"),
                addon("kube-proxy", "v1.33.0-eksbuild.2"),
                ebs_csi,
            ],
            entries: vec![
                entry(&role_arn(account, &node_role), "EC2_LINUX", &[], &[]),
                entry(&role_arn(account, &runner_role), "EC2_LINUX", &[], &[]),
                entry(
                    &role_arn(account, "KarpenterNodeRole-tools"),
                    "EC2_LINUX",
                    &[],
                    &[],
                ),
                entry(
                    &role_arn(account, "platform-admin"),
                    "STANDARD",
                    &[],
                    &[("AmazonEKSClusterAdminPolicy", "cluster", &[])],
                ),
            ],
            ..Parts::default()
        },
    );
}

/// Sandbox, eu-west-1: an Auto Mode cluster with EKS add-ons, one of them
/// with a role, which has only policies AWS manages and which an `IRSA` can
/// then not import. Its node role has an access entry without
/// `AmazonEKSAutoNodePolicy`, and its secrets are encrypted with a key of
/// Shared Services. Somebody gave it a Fargate profile too, which
/// AutoEKSCluster has no template for. Fits, but for the profile and its role.
fn lab(fake: &mut Fake) {
    let (account, region, name) = ("121212121212", "eu-west-1", "lab");
    let node_role = role_arn(account, "lab-auto-nodes");
    let mut cluster = cluster(account, region, name, "lab-auto-cluster");
    auto_mode(&mut cluster, &node_role, &["general-purpose"]);
    encrypt(
        &mut cluster,
        "arn:aws:kms:eu-west-1:555555555555:key/0b9a8c7d-6e5f-4d3c-8b2a-1f0e9d8c7b6a",
    );

    fake.role(
        account,
        "lab-auto-cluster",
        cluster_trust(),
        &auto_cluster_policies(),
        json!({}),
    );
    let node_policies = [
        "AmazonEC2ContainerRegistryPullOnly",
        "AmazonEKSWorkerNodeMinimalPolicy",
    ]
    .map(aws_policy);
    fake.role(
        account,
        "lab-auto-nodes",
        node_trust(),
        &node_policies,
        json!({}),
    );
    let mut cloudwatch = addon("amazon-cloudwatch-observability", "v4.1.0-eksbuild.1");
    cloudwatch["serviceAccountRoleArn"] = json!(role_arn(account, "lab-cloudwatch"));
    fake.role(
        account,
        "lab-cloudwatch",
        irsa_trust(
            account,
            &issuer(region, name),
            "amazon-cloudwatch",
            "cloudwatch-agent",
        ),
        &["CloudWatchAgentServerPolicy", "AWSXrayWriteOnlyAccess"].map(aws_policy),
        json!({}),
    );
    people(fake, account, "lab-admin");
    cloudwatch["configurationValues"] = json!("{\"containerLogs\":{\"enabled\":false}}");
    let mut metrics = addon("metrics-server", "v0.7.2-eksbuild.3");
    metrics["tags"] = json!({ "team": "lab" });
    let pods_role = role_arn(account, "lab-fargate-pods");
    let pod_policy = aws_policy("AmazonEKSFargatePodExecutionRolePolicy");
    fake.role(
        account,
        "lab-fargate-pods",
        fargate_trust(account, region, name),
        &[pod_policy],
        json!({}),
    );
    let experiments = profile(
        "experiments",
        &pods_role,
        &["subnet-01ab000000000fa7e"],
        &[("experiments", Value::Null)],
    );
    fake.cluster(
        account,
        region,
        cluster,
        Parts {
            addons: vec![cloudwatch, metrics],
            profiles: vec![experiments],
            entries: vec![
                entry(&node_role, "EC2", &[], &[]),
                entry(
                    &role_arn(account, "lab-admin"),
                    "STANDARD",
                    &[],
                    &[("AmazonEKSClusterAdminPolicy", "cluster", &[])],
                ),
            ],
            ..Parts::default()
        },
    );
}
