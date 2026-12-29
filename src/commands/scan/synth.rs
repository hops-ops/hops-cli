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
        };
        let root = builder.root_id.clone();
        builder.account(&root, management_account, "Management", "aws@acme.example", "ACTIVE");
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
                AwsCall::new("organizations", "list-accounts-for-parent").arg("--parent-id", parent),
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
        // Every account answers which regions it has enabled.
        for accounts in self.accounts.values() {
            for account in accounts {
                let id = account["Id"].as_str().unwrap_or_default();
                aws.answer(
                    AwsCall::new("ec2", "describe-regions").account(id).region("us-east-1"),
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
/// a closed account).
pub fn acme() -> MemoryAws {
    let mut org = OrgBuilder::new("o-acme0demo1", "111111111111");
    let root = org.root();

    let security = org.unit(&root, "ou-demo-security", "Security");
    org.account(&security, "222222222222", "Log Archive", "aws+logs@acme.example", "ACTIVE");
    org.account(&security, "333333333333", "Audit", "aws+audit@acme.example", "ACTIVE");

    let infrastructure = org.unit(&root, "ou-demo-infra", "Infrastructure");
    org.account(&infrastructure, "444444444444", "Network", "aws+network@acme.example", "ACTIVE");
    org.account(&infrastructure, "555555555555", "Shared Services", "aws+shared@acme.example", "ACTIVE");

    let workloads = org.unit(&root, "ou-demo-workloads", "Workloads");
    let prod = org.unit(&workloads, "ou-demo-prod", "Prod");
    org.account(&prod, "666666666666", "Storefront Prod", "aws+store-prod@acme.example", "ACTIVE");
    org.account(&prod, "777777777777", "Data Prod", "aws+data-prod@acme.example", "ACTIVE");
    let nonprod = org.unit(&workloads, "ou-demo-nonprod", "NonProd");
    org.account(&nonprod, "888888888888", "Storefront Staging", "aws+store-staging@acme.example", "ACTIVE");
    org.account(&nonprod, "999999999999", "Dev", "aws+dev@acme.example", "ACTIVE");

    // Untidy corners.
    let sandbox = org.unit(&root, "ou-demo-sandbox", "Sandbox Area");
    org.account(&sandbox, "121212121212", "Sandbox", "aws+sandbox@acme.example", "ACTIVE");
    // Legacy App stays outside the Foundation (its unit's name does not fit),
    // so every domain has a case of "an account nothing generated can reach".
    org.account(&sandbox, "131313131313", "Legacy App", "aws+legacy@acme.example", "ACTIVE");
    org.account(&nonprod, "141414141414", "Old Experiment", "aws+old@acme.example", "SUSPENDED");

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

    let mut aws = org.build();
    // Each scanned domain adds its own made-up resources.
    super::domains::ecr::demo(&mut aws);
    super::domains::ipam::demo(&mut aws);
    super::domains::identity_center::demo(&mut aws);
    super::domains::network::demo(&mut aws);
    super::domains::eks::demo(&mut aws);
    super::domains::security::demo(&mut aws);
    aws
}
