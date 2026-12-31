//! Made-up organizations, built as in-memory AWS answers.
//!
//! Used by `hops scan --demo` and by tests. Answers have the shape the `aws`
//! CLI prints, so the same data can be dumped as a `--replay` directory.

use super::aws::{AwsCall, MemoryAws};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Regions the made-up organizations have resources in.
pub const DEMO_REGIONS: &[&str] = &["us-east-1", "eu-west-1"];

pub struct OrgBuilder {
    org_id: String,
    management_account: String,
    root_id: String,
    policy_types: Vec<&'static str>,
    units: BTreeMap<String, Vec<Value>>,
    accounts: BTreeMap<String, Vec<Value>>,
    parents: Vec<String>,
    principals: Vec<String>,
    delegations: BTreeMap<String, Vec<String>>,
    /// Unit or account id -> its tags.
    tags: BTreeMap<String, Vec<(String, String)>>,
    /// Accounts that do not have the role `OrganizationAccountAccessRole`.
    without_access_role: Vec<String>,
    /// The policies the organization's owner wrote, in the order made.
    policies: Vec<DemoPolicy>,
}

/// A policy that is not one of AWS's own.
struct DemoPolicy {
    id: String,
    name: String,
    kind: &'static str,
    description: String,
    content: String,
    /// Ids of what it is attached to: the root, units and accounts.
    targets: Vec<String>,
}

impl OrgBuilder {
    pub fn new(org_id: &str, management_account: &str) -> Self {
        let root_id = "r-demo".to_string();
        let mut builder = Self {
            org_id: org_id.to_string(),
            management_account: management_account.to_string(),
            root_id: root_id.clone(),
            policy_types: vec!["SERVICE_CONTROL_POLICY"],
            units: BTreeMap::new(),
            accounts: BTreeMap::new(),
            parents: vec![root_id],
            principals: Vec::new(),
            delegations: BTreeMap::new(),
            tags: BTreeMap::new(),
            without_access_role: Vec::new(),
            policies: Vec::new(),
        };
        let root = builder.root_id.clone();
        builder.account(
            &root,
            management_account,
            "Management",
            "aws@acme.example",
            "ACTIVE",
        );
        builder
    }

    pub fn root(&self) -> String {
        self.root_id.clone()
    }

    pub fn unit(&mut self, parent: &str, id: &str, name: &str) -> String {
        self.units.entry(parent.to_string()).or_default().push(json!({
            "Id": id,
            "Arn": format!("arn:aws:organizations::{}:ou/{}/{id}", self.management_account, self.org_id),
            "Name": name,
        }));
        self.parents.push(id.to_string());
        id.to_string()
    }

    pub fn account(&mut self, parent: &str, id: &str, name: &str, email: &str, status: &str) {
        self.accounts.entry(parent.to_string()).or_default().push(json!({
            "Id": id,
            "Arn": format!("arn:aws:organizations::{}:account/{}/{id}", self.management_account, self.org_id),
            "Email": email,
            "Name": name,
            "Status": status,
            "JoinedMethod": "CREATED",
            "JoinedTimestamp": "2023-04-01T12:00:00+00:00",
        }));
    }

    pub fn service(&mut self, principal: &str) {
        self.principals.push(principal.to_string());
    }

    pub fn delegate(&mut self, account: &str, principal: &str) {
        self.delegations
            .entry(account.to_string())
            .or_default()
            .push(principal.to_string());
    }

    /// A unit that cannot be written under its parent's path: five units
    /// down (as deep as AWS lets units nest), under names so long that the
    /// Organization package would have to give a Kubernetes object a name of
    /// more than 253 characters, even with the unit's id for a key. The four
    /// units above it fit. Returns its id.
    pub fn unit_too_deep_to_name(&mut self) -> String {
        let mut parent = self.root();
        for (id, name) in [
            ("ou-demo-mergers", "Mergers-and-Acquisitions"),
            ("ou-demo-northwind", "Northwind-Traders-International"),
            ("ou-demo-emea", "Europe-Middle-East-and-Africa"),
            ("ou-demo-lob", "Legacy-Line-of-Business-Applications"),
            ("ou-demo-awaiting", "Awaiting-Migration"),
        ] {
            parent = self.unit(&parent, id, name);
        }
        parent
    }

    /// Tags a unit or an account. One that is never tagged has no tags.
    pub fn tag(&mut self, resource: &str, key: &str, value: &str) {
        self.tags
            .entry(resource.to_string())
            .or_default()
            .push((key.to_string(), value.to_string()));
    }

    /// The policy types enabled on the root. Service control policies only,
    /// unless this says otherwise. A policy of another type is there all the
    /// same, and attached to nothing.
    pub fn policy_types(&mut self, types: &[&'static str]) {
        self.policy_types = types.to_vec();
    }

    /// A policy the owner wrote, attached to nothing yet. `content` is the
    /// document as AWS holds it, which is as it was written. Tag it with
    /// [`OrgBuilder::tag`]. Returns its id.
    pub fn policy(
        &mut self,
        id: &str,
        name: &str,
        kind: &'static str,
        description: &str,
        content: &str,
    ) -> String {
        self.policies.push(DemoPolicy {
            id: id.to_string(),
            name: name.to_string(),
            kind,
            description: description.to_string(),
            content: content.to_string(),
            targets: Vec::new(),
        });
        id.to_string()
    }

    /// Attaches a policy to the root, a unit or an account, by its id.
    pub fn attach(&mut self, policy: &str, target: &str) {
        if let Some(policy) = self.policies.iter_mut().find(|known| known.id == policy) {
            policy.targets.push(target.to_string());
        }
    }

    /// A target as `list-targets-for-policy` lists it.
    fn target(&self, id: &str) -> Value {
        let named = |listed: &BTreeMap<String, Vec<Value>>| {
            listed
                .values()
                .flatten()
                .find(|one| one["Id"] == id)
                .map(|one| one["Name"].clone())
        };
        let (kind, path, name) = if id == self.root_id {
            ("ROOT", "root", Some(json!("Root")))
        } else if id.starts_with("ou-") {
            ("ORGANIZATIONAL_UNIT", "ou", named(&self.units))
        } else {
            ("ACCOUNT", "account", named(&self.accounts))
        };
        json!({
            "TargetId": id,
            "Arn": format!("arn:aws:organizations::{}:{path}/{}/{id}", self.management_account, self.org_id),
            "Name": name.unwrap_or_default(),
            "Type": kind,
        })
    }

    /// An account that joined by invitation: AWS made no
    /// `OrganizationAccountAccessRole` in it.
    pub fn without_access_role(&mut self, account: &str) {
        self.without_access_role.push(account.to_string());
    }

    pub fn build(self) -> MemoryAws {
        let mut aws = MemoryAws::default();
        aws.quiet = true;
        aws.answer(
            AwsCall::new("sts", "get-caller-identity"),
            json!({
                "UserId": "AROADEMO:scan",
                "Account": self.management_account,
                "Arn": format!("arn:aws:sts::{}:assumed-role/ReadOnly/scan", self.management_account),
            }),
        );
        aws.answer(
            AwsCall::new("organizations", "describe-organization"),
            json!({ "Organization": {
                "Id": self.org_id,
                "Arn": format!("arn:aws:organizations::{}:organization/{}", self.management_account, self.org_id),
                "FeatureSet": "ALL",
                "MasterAccountId": self.management_account,
                "MasterAccountEmail": "aws@acme.example",
            }}),
        );
        aws.answer(
            AwsCall::new("organizations", "list-roots"),
            json!({ "Roots": [{
                "Id": self.root_id,
                "Arn": format!("arn:aws:organizations::{}:root/{}/{}", self.management_account, self.org_id, self.root_id),
                "Name": "Root",
                "PolicyTypes": self.policy_types.iter().map(|t| json!({ "Type": t, "Status": "ENABLED" })).collect::<Vec<_>>(),
            }]}),
        );
        for parent in &self.parents {
            aws.answer(
                AwsCall::new("organizations", "list-accounts-for-parent")
                    .arg("--parent-id", parent),
                json!({ "Accounts": self.accounts.get(parent).cloned().unwrap_or_default() }),
            );
            aws.answer(
                AwsCall::new("organizations", "list-organizational-units-for-parent")
                    .arg("--parent-id", parent),
                json!({ "OrganizationalUnits": self.units.get(parent).cloned().unwrap_or_default() }),
            );
        }
        aws.answer(
            AwsCall::new("organizations", "list-aws-service-access-for-organization"),
            json!({ "EnabledServicePrincipals": self.principals.iter().map(|p| json!({
                "ServicePrincipal": p, "DateEnabled": "2023-04-01T12:00:00+00:00",
            })).collect::<Vec<_>>() }),
        );
        aws.answer(
            AwsCall::new("organizations", "list-delegated-administrators"),
            json!({ "DelegatedAdministrators": self.delegations.keys().map(|id| json!({
                "Id": id, "Status": "ACTIVE",
            })).collect::<Vec<_>>() }),
        );
        let tags_of = |id: &str| {
            let tags = self.tags.get(id).map(Vec::as_slice).unwrap_or_default();
            let tags: Vec<Value> = tags
                .iter()
                .map(|(key, value)| json!({ "Key": key, "Value": value }))
                .collect();
            json!({ "Tags": tags })
        };
        // Each policy type has the policy AWS makes with it, where it makes
        // one, and then the owner's.
        for kind in &super::domains::organization::POLICY_TYPES {
            let full_access = json!({
                "Id": "p-FullAWSAccess",
                "Arn": "arn:aws:organizations::aws:policy/service_control_policy/p-FullAWSAccess",
                "Name": "FullAWSAccess",
                "Description": "Allows access to every operation",
                "Type": "SERVICE_CONTROL_POLICY",
                "AwsManaged": true,
            });
            let mut policies =
                if self.policy_types.contains(kind) && *kind == "SERVICE_CONTROL_POLICY" {
                    vec![full_access]
                } else {
                    Vec::new()
                };
            for policy in self.policies.iter().filter(|policy| policy.kind == *kind) {
                let summary = json!({
                    "Id": policy.id,
                    "Arn": format!(
                        "arn:aws:organizations::{}:policy/{}/{}/{}",
                        self.management_account, self.org_id, kind.to_lowercase(), policy.id
                    ),
                    "Name": policy.name,
                    "Description": policy.description,
                    "Type": kind,
                    "AwsManaged": false,
                });
                aws.answer(
                    AwsCall::new("organizations", "describe-policy").arg("--policy-id", &policy.id),
                    json!({ "Policy": { "PolicySummary": summary, "Content": policy.content } }),
                );
                aws.answer(
                    AwsCall::new("organizations", "list-targets-for-policy").arg("--policy-id", &policy.id),
                    json!({ "Targets": policy.targets.iter().map(|target| self.target(target)).collect::<Vec<_>>() }),
                );
                aws.answer(
                    AwsCall::new("organizations", "list-tags-for-resource")
                        .arg("--resource-id", &policy.id),
                    tags_of(&policy.id),
                );
                policies.push(summary);
            }
            aws.answer(
                AwsCall::new("organizations", "list-policies").arg("--filter", kind),
                json!({ "Policies": policies }),
            );
        }
        // Every unit answers what tags it has (so does the root, which is not asked).
        for unit in &self.parents {
            aws.answer(
                AwsCall::new("organizations", "list-tags-for-resource").arg("--resource-id", unit),
                tags_of(unit),
            );
        }
        // Every account answers which regions it has enabled, what tags it
        // has, and whether it has the role AWS makes in an account it creates.
        for accounts in self.accounts.values() {
            for account in accounts {
                let id = account["Id"].as_str().unwrap_or_default();
                aws.answer(
                    AwsCall::new("organizations", "list-tags-for-resource")
                        .arg("--resource-id", id),
                    tags_of(id),
                );
                let role = AwsCall::new("iam", "get-role")
                    .account(id)
                    .arg("--role-name", "OrganizationAccountAccessRole");
                if self.without_access_role.iter().any(|without| without == id) {
                    let message =
                        "The role with name OrganizationAccountAccessRole cannot be found.";
                    aws.fail(role, "NoSuchEntity", message);
                } else {
                    aws.answer(
                        role,
                        json!({ "Role": {
                            "Path": "/",
                            "RoleName": "OrganizationAccountAccessRole",
                            "RoleId": "AROADEMOORGACCESS",
                            "Arn": format!("arn:aws:iam::{id}:role/OrganizationAccountAccessRole"),
                            "CreateDate": "2023-04-01T12:00:00+00:00",
                            "AssumeRolePolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [{
                                    "Effect": "Allow",
                                    "Principal": { "AWS": format!("arn:aws:iam::{}:root", self.management_account) },
                                    "Action": "sts:AssumeRole",
                                }],
                            },
                            "MaxSessionDuration": 3600,
                        }}),
                    );
                }
                aws.answer(
                    AwsCall::new("ec2", "describe-regions")
                        .account(id)
                        .region("us-east-1"),
                    json!({ "Regions": DEMO_REGIONS.iter().map(|region| json!({
                        "RegionName": region,
                        "Endpoint": format!("ec2.{region}.amazonaws.com"),
                        "OptInStatus": "opt-in-not-required",
                    })).collect::<Vec<_>>() }),
                );
            }
        }
        for (account, principals) in &self.delegations {
            aws.answer(
                AwsCall::new("organizations", "list-delegated-services-for-account")
                    .arg("--account-id", account),
                json!({ "DelegatedServices": principals.iter().map(|p| json!({
                    "ServicePrincipal": p, "DelegationEnabledDate": "2023-04-02T12:00:00+00:00",
                })).collect::<Vec<_>>() }),
            );
        }
        aws
    }
}

/// The `--demo` organization: mostly tidy, with the untidy corners real
/// organizations have (an account under the root, an OU name with a space,
/// a unit nested too deep to be written under its path, a closed account, an
/// account AWS lists without an e-mail address, tags on some units and
/// accounts and none on others, an account that joined by invitation, a
/// service still delegated to the closed account, which is not in the
/// Foundation, and policies named and attached every way there is).
pub fn acme() -> MemoryAws {
    let mut org = OrgBuilder::new("o-acme0demo1", "111111111111");
    let root = org.root();

    let security = org.unit(&root, "ou-demo-security", "Security");
    org.account(
        &security,
        "222222222222",
        "Log Archive",
        "aws+logs@acme.example",
        "ACTIVE",
    );
    org.account(
        &security,
        "333333333333",
        "Audit",
        "aws+audit@acme.example",
        "ACTIVE",
    );

    let infrastructure = org.unit(&root, "ou-demo-infra", "Infrastructure");
    org.account(
        &infrastructure,
        "444444444444",
        "Network",
        "aws+network@acme.example",
        "ACTIVE",
    );
    org.account(
        &infrastructure,
        "555555555555",
        "Shared Services",
        "aws+shared@acme.example",
        "ACTIVE",
    );

    let workloads = org.unit(&root, "ou-demo-workloads", "Workloads");
    let prod = org.unit(&workloads, "ou-demo-prod", "Prod");
    org.account(
        &prod,
        "666666666666",
        "Storefront Prod",
        "aws+store-prod@acme.example",
        "ACTIVE",
    );
    org.account(
        &prod,
        "777777777777",
        "Data Prod",
        "aws+data-prod@acme.example",
        "ACTIVE",
    );
    let nonprod = org.unit(&workloads, "ou-demo-nonprod", "NonProd");
    org.account(
        &nonprod,
        "888888888888",
        "Storefront Staging",
        "aws+store-staging@acme.example",
        "ACTIVE",
    );
    org.account(
        &nonprod,
        "999999999999",
        "Dev",
        "aws+dev@acme.example",
        "ACTIVE",
    );

    // Untidy corners. A unit whose name cannot be a path key: it is written
    // under a key of its own, with its name stated.
    let sandbox = org.unit(&root, "ou-demo-sandbox", "Sandbox Area");
    org.account(
        &sandbox,
        "121212121212",
        "Sandbox",
        "aws+sandbox@acme.example",
        "ACTIVE",
    );
    // Legacy App came with a company that was bought, at the bottom of a tree
    // of units, the last of them too deep to be written under its path.
    let awaiting = org.unit_too_deep_to_name();
    org.account(
        &awaiting,
        "131313131313",
        "Legacy App",
        "aws+legacy@acme.example",
        "ACTIVE",
    );
    org.account(
        &nonprod,
        "141414141414",
        "Old Experiment",
        "aws+old@acme.example",
        "SUSPENDED",
    );
    // It was invited into the organization, so AWS made no access role in it.
    org.without_access_role("131313131313");
    // Partner Lab stays outside the Foundation, which cannot hold an account
    // without its e-mail address, and AWS gave none. It is what the domains
    // have for "an active account nothing generated can reach": neither a
    // closed account nor one the scan was denied in would do, because the
    // scan reads no resource in those.
    org.account(&nonprod, "151515151515", "Partner Lab", "", "ACTIVE");

    // Tags as people write them. Most units and accounts have none.
    org.tag(&workloads, "Owner", "Team: Platform");
    org.tag(&prod, "Environment", "prod");
    org.tag("333333333333", "Compliance", "SOC 2");
    org.tag("666666666666", "CostCenter", "1234");
    org.tag("666666666666", "Owner", "Team: Payments");
    org.tag("999999999999", "Environment", "dev");

    for principal in [
        "sso.amazonaws.com",
        "ipam.amazonaws.com",
        "cloudtrail.amazonaws.com",
        "ram.amazonaws.com",
    ] {
        org.service(principal);
    }
    org.delegate("444444444444", "ipam.amazonaws.com");
    org.delegate("121212121212", "sso.amazonaws.com");
    // Closed while it was still registered: the delegation is still there.
    org.delegate("141414141414", "cloudtrail.amazonaws.com");

    // Policies, as an organization a few years old has them.
    org.policy_types(&["SERVICE_CONTROL_POLICY", "TAG_POLICY"]);
    let statement = |sid: &str, action: Value, more: Value| {
        let mut statement =
            json!({ "Sid": sid, "Effect": "Deny", "Action": action, "Resource": "*" });
        if let (Some(statement), Value::Object(more)) = (statement.as_object_mut(), more) {
            statement.extend(more);
        }
        json!({ "Version": "2012-10-17", "Statement": [statement] }).to_string()
    };
    // On the root alone, written on one line.
    let leaving = org.policy(
        "p-demo0001",
        "deny-leaving-the-organization",
        "SERVICE_CONTROL_POLICY",
        "",
        &statement(
            "DenyLeaving",
            json!("organizations:LeaveOrganization"),
            json!({}),
        ),
    );
    org.attach(&leaving, &root);
    // Written and never attached.
    org.policy(
        "p-demo0002",
        "region-guardrail-draft",
        "SERVICE_CONTROL_POLICY",
        "Draft: not attached anywhere yet",
        &statement(
            "DenyOtherRegions",
            json!("*"),
            json!({ "Condition": { "StringNotEquals": { "aws:RequestedRegion": ["us-east-1"] } } }),
        ),
    );
    // A name that is no key, a description, tags, and one of each kind of
    // target: the root, a unit and an account.
    let root_user = org.policy(
        "p-demo0003",
        "Deny Root User",
        "SERVICE_CONTROL_POLICY",
        "Nobody signs in as root in a member account",
        &statement(
            "DenyRoot",
            json!("*"),
            json!({ "Condition": { "StringLike": { "aws:PrincipalArn": "arn:aws:iam::*:root" } } }),
        ),
    );
    org.tag(&root_user, "Owner", "Team: Security");
    for target in [root.as_str(), prod.as_str(), "999999999999"] {
        org.attach(&root_user, target);
    }
    // Two names that make the same key. The first is on the unit nested too
    // deep and the account in it, and on what the Foundation does not hold:
    // Partner Lab, the closed account and the management account.
    let guardrail = org.policy(
        "p-demo0004",
        "Region Guardrail",
        "SERVICE_CONTROL_POLICY",
        "",
        &statement("DenyOtherRegions", json!("*"), json!({ "Condition": { "StringNotEquals": { "aws:RequestedRegion": ["us-east-1", "eu-west-1"] } } })),
    );
    for target in [
        awaiting.as_str(),
        "131313131313",
        "141414141414",
        "151515151515",
        "111111111111",
    ] {
        org.attach(&guardrail, target);
    }
    // The second as an editor left it: indented with tabs, keys in no
    // order, a line break at the end.
    let by_hand = "{\n\t\"Statement\": [\n\t\t{\n\t\t\t\"Resource\": \"*\",\n\t\t\t\"Action\": [\n\t\t\t\t\"ec2:RunInstances\"\n\t\t\t],\n\t\t\t\"Effect\": \"Deny\",\n\t\t\t\"Sid\": \"DenyLargeInstances\",\n\t\t\t\"Condition\": {\n\t\t\t\t\"StringLike\": {\n\t\t\t\t\t\"ec2:InstanceType\": \"*.metal\"\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t],\n\t\"Version\": \"2012-10-17\"\n}\n";
    let by_hand = org.policy(
        "p-demo0005",
        "region_guardrail",
        "SERVICE_CONTROL_POLICY",
        "",
        by_hand,
    );
    org.attach(&by_hand, &sandbox);
    // Another type of policy than a service control policy.
    let cost_center = org.policy(
        "p-demo0006",
        "require-cost-center",
        "TAG_POLICY",
        "The CostCenter tag is spelled one way",
        &json!({ "tags": { "CostCenter": { "tag_key": { "@@assign": "CostCenter" } } } })
            .to_string(),
    );
    org.attach(&cost_center, &root);
    // One of a type that is not enabled any more.
    org.policy(
        "p-demo0007",
        "daily-backups",
        "BACKUP_POLICY",
        "",
        &json!({ "plans": { "daily": { "regions": { "@@assign": ["us-east-1"] } } } }).to_string(),
    );

    let mut aws = org.build();
    // Legacy App is read through a profile of its own, which is a session of
    // a role somebody made there by hand.
    aws.answer(
        AwsCall::new("sts", "get-caller-identity").account("131313131313"),
        json!({
            "UserId": "AROADEMOLEGACY:hops-scan",
            "Account": "131313131313",
            "Arn": "arn:aws:sts::131313131313:assumed-role/LegacyReadOnly/hops-scan",
        }),
    );
    aws.answer(
        AwsCall::new("iam", "get-role")
            .account("131313131313")
            .arg("--role-name", "LegacyReadOnly"),
        json!({ "Role": {
            "Path": "/",
            "RoleName": "LegacyReadOnly",
            "RoleId": "AROADEMOLEGACY",
            "Arn": "arn:aws:iam::131313131313:role/LegacyReadOnly",
            "CreateDate": "2023-09-12T09:00:00+00:00",
        }}),
    );
    // Each scanned domain adds its own made-up resources.
    super::domains::ecr::demo(&mut aws);
    super::domains::ipam::demo(&mut aws);
    super::domains::identity_center::demo(&mut aws);
    super::domains::network::demo(&mut aws);
    super::domains::eks::demo(&mut aws);
    super::domains::security::demo(&mut aws);
    aws
}
