//! Made-up Identity Center answers, in the shape the `aws` CLI prints: a small
//! builder (tests use it too) and the `--demo` organization's instance.
//!
//! The builder makes its calls with the same constructors `collect` uses, so
//! an answer can never sit under a different call than the one that is made.

use super::{list_instances, Instance};
use crate::commands::scan::aws::{AwsCall, MemoryAws};
use crate::commands::scan::synth::DEMO_REGIONS;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const SCIM_ISSUER: &str = "https://scim.us-east-1.amazonaws.com/Kq8demoTenant/scim/v2";

/// One Identity Center instance and what is in it.
pub struct Store {
    pub instance: Instance,
    groups: Vec<Value>,
    users: Vec<Value>,
    members: BTreeMap<String, Vec<Value>>,
    sets: Vec<Set>,
}

pub struct Set {
    pub arn: String,
    details: Value,
    managed: Vec<Value>,
    customer: Vec<Value>,
    inline: String,
    boundary: Option<Value>,
    tags: Vec<Value>,
    /// (account id, USER or GROUP, principal id)
    assignments: Vec<(String, String, String)>,
}

impl Set {
    pub fn session(&mut self, duration: &str) -> &mut Self {
        self.details["SessionDuration"] = json!(duration);
        self
    }

    pub fn relay(&mut self, url: &str) -> &mut Self {
        self.details["RelayState"] = json!(url);
        self
    }

    pub fn managed(&mut self, arn: &str) -> &mut Self {
        let name = arn.rsplit('/').next().unwrap_or(arn);
        self.managed.push(json!({ "Name": name, "Arn": arn }));
        self
    }

    pub fn customer(&mut self, name: &str, path: &str) -> &mut Self {
        self.customer.push(json!({ "Name": name, "Path": path }));
        self
    }

    pub fn inline(&mut self, policy: &str) -> &mut Self {
        self.inline = policy.to_string();
        self
    }

    pub fn boundary(&mut self, managed_policy_arn: &str) -> &mut Self {
        self.boundary = Some(json!({ "ManagedPolicyArn": managed_policy_arn }));
        self
    }

    pub fn customer_boundary(&mut self, name: &str, path: &str) -> &mut Self {
        self.boundary = Some(json!({
            "CustomerManagedPolicyReference": { "Name": name, "Path": path },
        }));
        self
    }

    pub fn tag(&mut self, key: &str, value: &str) -> &mut Self {
        self.tags.push(json!({ "Key": key, "Value": value }));
        self
    }

    pub fn assign(&mut self, account: &str, kind: &str, principal: &str) -> &mut Self {
        self.assignments
            .push((account.to_string(), kind.to_string(), principal.to_string()));
        self
    }
}

impl Store {
    /// An organization instance owned by, and read through, `account`.
    pub fn new(account: &str, region: &str) -> Self {
        Self {
            instance: Instance {
                arn: "arn:aws:sso:::instance/ssoins-7223a1b2c3d4e5f6".to_string(),
                identity_store_id: "d-9067a1b2c3".to_string(),
                owner_account_id: account.to_string(),
                name: String::new(),
                status: "ACTIVE".to_string(),
                region: region.to_string(),
                read_via: account.to_string(),
            },
            groups: Vec::new(),
            users: Vec::new(),
            members: BTreeMap::new(),
            sets: Vec::new(),
        }
    }

    fn external_ids(&self, id: &str) -> Value {
        json!([{ "Issuer": SCIM_ISSUER, "Id": format!("idp-{id}") }])
    }

    pub fn group(&mut self, id: &str, name: &str, description: &str, external: bool) {
        let mut group = json!({
            "GroupId": id,
            "DisplayName": name,
            "IdentityStoreId": self.instance.identity_store_id,
        });
        if !description.is_empty() {
            group["Description"] = json!(description);
        }
        if external {
            group["ExternalIds"] = self.external_ids(id);
        }
        self.groups.push(group);
    }

    /// A user as the console creates one: display name, both names and a
    /// primary work email address.
    pub fn user(&mut self, id: &str, user_name: &str, given: &str, family: &str, external: bool) {
        let email = if user_name.contains('@') {
            user_name.to_string()
        } else {
            format!("{user_name}@acme.example")
        };
        let mut user = json!({
            "UserId": id,
            "UserName": user_name,
            "DisplayName": format!("{given} {family}"),
            "Name": { "GivenName": given, "FamilyName": family },
            "Emails": [{ "Value": email, "Type": "work", "Primary": true }],
            "IdentityStoreId": self.instance.identity_store_id,
        });
        if external {
            user["ExternalIds"] = self.external_ids(id);
        }
        self.users.push(user);
    }

    /// A user in any shape, for the ones the console would not make.
    pub fn raw_user(&mut self, user: Value) {
        self.users.push(user);
    }

    /// Sets fields of the user added last, in place of what it has there.
    pub fn details(&mut self, fields: Value) {
        if let (Some(user), Value::Object(fields)) = (self.users.last_mut(), fields) {
            for (key, value) in fields {
                user[key.as_str()] = value;
            }
        }
    }

    pub fn member(&mut self, id: &str, group: &str, user: &str) {
        self.members
            .entry(group.to_string())
            .or_default()
            .push(json!({
                "IdentityStoreId": self.instance.identity_store_id,
                "MembershipId": id,
                "GroupId": group,
                "MemberId": { "UserId": user },
            }));
    }

    /// A permission set with the default one-hour session. An empty
    /// description is left out, as AWS does.
    pub fn set(&mut self, name: &str, description: &str) -> &mut Set {
        let instance_id = self.instance.arn.rsplit('/').next().unwrap_or_default();
        let arn = format!(
            "arn:aws:sso:::permissionSet/{instance_id}/ps-{:016x}",
            self.sets.len() + 1
        );
        let mut details = json!({
            "Name": name,
            "PermissionSetArn": arn,
            "CreatedDate": "2023-05-02T09:30:00+00:00",
            "SessionDuration": "PT1H",
        });
        if !description.is_empty() {
            details["Description"] = json!(description);
        }
        self.sets.push(Set {
            arn,
            details,
            managed: Vec::new(),
            customer: Vec::new(),
            inline: String::new(),
            boundary: None,
            tags: Vec::new(),
            assignments: Vec::new(),
        });
        self.sets.last_mut().expect("just pushed")
    }

    /// Adds every answer a scan of this instance asks for in its own region.
    /// Other regions are the caller's to answer.
    pub fn install(&self, aws: &mut MemoryAws) {
        let instance = &self.instance;
        aws.answer(
            list_instances(&instance.read_via, &instance.region),
            json!({ "Instances": [{
                "InstanceArn": instance.arn,
                "IdentityStoreId": instance.identity_store_id,
                "OwnerAccountId": instance.owner_account_id,
                "CreatedDate": "2023-04-03T08:15:00+00:00",
                "Status": instance.status,
            }]}),
        );
        aws.answer(
            instance.store("list-groups"),
            json!({ "Groups": self.groups }),
        );
        aws.answer(instance.store("list-users"), json!({ "Users": self.users }));
        for group in &self.groups {
            let id = group["GroupId"].as_str().unwrap_or_default();
            aws.answer(
                instance
                    .store("list-group-memberships")
                    .arg("--group-id", id),
                json!({ "GroupMemberships": self.members.get(id).cloned().unwrap_or_default() }),
            );
        }

        let arns: Vec<&str> = self.sets.iter().map(|set| set.arn.as_str()).collect();
        aws.answer(
            instance
                .call("sso-admin", "list-permission-sets")
                .arg("--instance-arn", &instance.arn),
            json!({ "PermissionSets": arns }),
        );
        for set in &self.sets {
            let call = |operation: &str| -> AwsCall { instance.set(operation, &set.arn) };
            aws.answer(
                call("describe-permission-set"),
                json!({ "PermissionSet": set.details }),
            );
            aws.answer(
                call("list-managed-policies-in-permission-set"),
                json!({ "AttachedManagedPolicies": set.managed }),
            );
            aws.answer(
                call("list-customer-managed-policy-references-in-permission-set"),
                json!({ "CustomerManagedPolicyReferences": set.customer }),
            );
            aws.answer(
                call("get-inline-policy-for-permission-set"),
                json!({ "InlinePolicy": set.inline }),
            );
            match &set.boundary {
                Some(boundary) => aws.answer(
                    call("get-permissions-boundary-for-permission-set"),
                    json!({ "PermissionsBoundary": boundary }),
                ),
                None => aws.fail(
                    call("get-permissions-boundary-for-permission-set"),
                    "ResourceNotFoundException",
                    "PermissionsBoundary not found",
                ),
            }
            aws.answer(instance.tags(&set.arn), json!({ "Tags": set.tags }));
            let accounts: BTreeSet<&str> = set
                .assignments
                .iter()
                .map(|(account, _, _)| account.as_str())
                .collect();
            aws.answer(
                call("list-accounts-for-provisioned-permission-set"),
                json!({ "AccountIds": accounts }),
            );
            for account in accounts {
                let assignments: Vec<Value> = set
                    .assignments
                    .iter()
                    .filter(|(theirs, _, _)| theirs == account)
                    .map(|(_, kind, principal)| {
                        json!({
                            "AccountId": account,
                            "PermissionSetArn": set.arn,
                            "PrincipalType": kind,
                            "PrincipalId": principal,
                        })
                    })
                    .collect();
                aws.answer(
                    call("list-account-assignments").arg("--account-id", account),
                    json!({ "AccountAssignments": assignments }),
                );
            }
        }
    }
}

/// The `--demo` organization's Identity Center: local groups and users next
/// to ones an identity provider provisions, permission sets in the shapes
/// real ones have, and the corner that still does not fit the Foundation.
pub fn demo(aws: &mut MemoryAws) {
    const MANAGEMENT: &str = "111111111111";
    const ADMINS: &str = "94a8f4c8-1001-7041-a3b2-6f0d1c2e3a01";
    const DEVELOPERS: &str = "94a8f4c8-1002-7041-a3b2-6f0d1c2e3a02";
    const AUDITORS: &str = "94a8f4c8-1003-7041-a3b2-6f0d1c2e3a03";
    const MARKETING: &str = "94a8f4c8-1004-7041-a3b2-6f0d1c2e3a04";
    const ON_CALL: &str = "94a8f4c8-1005-7041-a3b2-6f0d1c2e3a05";
    const DELETED_GROUP: &str = "94a8f4c8-1099-7041-a3b2-6f0d1c2e3a99";
    const ALICE: &str = "c4d8a4e8-2001-70b3-8c1d-5e7f9a0b1c01";
    const BOB: &str = "c4d8a4e8-2002-70b3-8c1d-5e7f9a0b1c02";
    const CAROL: &str = "c4d8a4e8-2003-70b3-8c1d-5e7f9a0b1c03";
    const DAVE: &str = "c4d8a4e8-2004-70b3-8c1d-5e7f9a0b1c04";
    const ERIN: &str = "c4d8a4e8-2005-70b3-8c1d-5e7f9a0b1c05";
    const FRANK: &str = "c4d8a4e8-2006-70b3-8c1d-5e7f9a0b1c06";
    const DEPLOYER: &str = "c4d8a4e8-2007-70b3-8c1d-5e7f9a0b1c07";
    const BREAK_GLASS: &str = "c4d8a4e8-2008-70b3-8c1d-5e7f9a0b1c08";

    // The instance is in the first region; the second has none.
    for region in &DEMO_REGIONS[1..] {
        aws.answer(
            list_instances(MANAGEMENT, region),
            json!({ "Instances": [] }),
        );
    }

    let mut store = Store::new(MANAGEMENT, DEMO_REGIONS[0]);
    store.group(
        ADMINS,
        "Platform Admins",
        "Platform team and break-glass access",
        false,
    );
    store.group(DEVELOPERS, "Developers", "", false);
    // Provisioned by the identity provider: out of scope, whether access is
    // assigned to them (Auditors) or not (Marketing).
    store.group(AUDITORS, "Auditors", "Internal audit", true);
    store.group(MARKETING, "Marketing", "", true);
    // A name that is not plain text to YAML.
    store.group(ON_CALL, "Ops: On-Call", "", false);

    store.user(ALICE, "alice@acme.example", "Alice", "Nguyen", false);
    // Everything the provider's User holds, some of it no plain text to YAML.
    store.user(BOB, "bob@acme.example", "Bob", "Okafor", false);
    store.details(json!({
        "Name": {
            "GivenName": "Bob",
            "FamilyName": "Okafor",
            "MiddleName": "Chidi",
            "Formatted": "Dr. Bob Chidi Okafor Jr.",
            "HonorificPrefix": "Dr.",
            "HonorificSuffix": "Jr.",
        },
        "NickName": "Bobby",
        "Title": "Staff Engineer: Platform",
        "UserType": "Employee",
        "ProfileUrl": "https://people.acme.example/bob",
        "Locale": "en_GB",
        "PreferredLanguage": "en-GB",
        "Timezone": "Europe/London",
        "PhoneNumbers": [{ "Value": "+44 20 7946 0123", "Type": "work", "Primary": true }],
        "Addresses": [{
            "StreetAddress": "1 Example Street",
            "Locality": "London",
            "Region": "Greater London",
            "PostalCode": "SW1A 0ZZ",
            "Country": "GB",
            "Formatted": "1 Example Street\nLondon\nSW1A 0ZZ",
            "Type": "work",
            "Primary": true,
        }],
    }));
    store.user(CAROL, "carol@acme.example", "Carol", "Reyes", true);
    // Created through the API with an email address that has no type.
    store.raw_user(json!({
        "UserId": DAVE,
        "UserName": "dave@acme.example",
        "DisplayName": "Dave Lindqvist",
        "Name": { "GivenName": "Dave", "FamilyName": "Lindqvist" },
        "Emails": [{ "Value": "dave@acme.example" }],
        "IdentityStoreId": store.instance.identity_store_id,
    }));
    // Provisioned by the identity provider, but put into a local group in AWS.
    // What it sent of this one is little, and unquoted YAML would read it as a
    // boolean, a number and a number without its zero.
    store.user(ERIN, "erin@acme.example", "Erin", "Castillo", true);
    store.details(json!({
        "Locale": "no",
        "PhoneNumbers": [{ "Value": "5550142" }],
        "Addresses": [{ "PostalCode": "02139", "Primary": false }],
    }));
    // Two email addresses: the one shape the provider's User cannot hold.
    store.raw_user(json!({
        "UserId": FRANK,
        "UserName": "frank@acme.example",
        "DisplayName": "Frank Moreau",
        "Name": { "GivenName": "Frank", "FamilyName": "Moreau" },
        "Emails": [
            { "Value": "frank@acme.example", "Type": "work", "Primary": true },
            { "Value": "frank@moreau.example", "Type": "home", "Primary": false },
        ],
        "IdentityStoreId": store.instance.identity_store_id,
    }));
    // Created through the API with a user name and nothing else.
    store.raw_user(json!({
        "UserId": DEPLOYER,
        "UserName": "svc-deploy",
        "IdentityStoreId": store.instance.identity_store_id,
    }));
    // A user name that is no Kubernetes name: listed under a key of the
    // scan's choosing, with the name itself in `forProvider.userName`.
    store.raw_user(json!({
        "UserId": BREAK_GLASS,
        "UserName": "_breakglass",
        "DisplayName": "Break Glass",
        "Name": { "GivenName": "Break", "FamilyName": "Glass" },
        "IdentityStoreId": store.instance.identity_store_id,
    }));

    store.member("e4f8b4a8-3001-70c4-9d2e-7a9b1c3d5e01", ADMINS, ALICE);
    store.member("e4f8b4a8-3002-70c4-9d2e-7a9b1c3d5e02", DEVELOPERS, ALICE);
    store.member("e4f8b4a8-3003-70c4-9d2e-7a9b1c3d5e03", DEVELOPERS, BOB);
    store.member("e4f8b4a8-3004-70c4-9d2e-7a9b1c3d5e04", AUDITORS, CAROL);
    store.member("e4f8b4a8-3005-70c4-9d2e-7a9b1c3d5e05", DEVELOPERS, DAVE);
    store.member("e4f8b4a8-3006-70c4-9d2e-7a9b1c3d5e06", DEVELOPERS, ERIN);
    store.member("e4f8b4a8-3007-70c4-9d2e-7a9b1c3d5e07", ON_CALL, ALICE);
    store.member("e4f8b4a8-3008-70c4-9d2e-7a9b1c3d5e08", DEVELOPERS, FRANK);

    // One group in four accounts, one of them outside the Foundation (the
    // management account), tags, and an assignment left behind by a deleted
    // group.
    store
        .set("AdministratorAccess", "Full administrator access")
        .session("PT4H")
        .managed("arn:aws:iam::aws:policy/AdministratorAccess")
        .tag("Team", "Platform: SRE")
        .tag("CostCenter", "1234")
        .assign(MANAGEMENT, "GROUP", ADMINS)
        .assign("222222222222", "GROUP", ADMINS)
        .assign("444444444444", "GROUP", ADMINS)
        .assign("131313131313", "GROUP", ADMINS)
        .assign("555555555555", "GROUP", DELETED_GROUP);

    // An identity provider's group in four accounts, plus one user in a fifth:
    // not every principal in every account.
    store
        .set("ReadOnlyAccess", "Read-only access for audits")
        .session("PT8H")
        .managed("arn:aws:iam::aws:policy/ReadOnlyAccess")
        .inline(
            r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "NoSecrets",
      "Effect": "Deny",
      "Action": ["secretsmanager:GetSecretValue", "ssm:GetParameter*"],
      "Resource": "*"
    }
  ]
}"#,
        )
        .assign("222222222222", "GROUP", AUDITORS)
        .assign("333333333333", "GROUP", AUDITORS)
        .assign("666666666666", "GROUP", AUDITORS)
        .assign("777777777777", "GROUP", AUDITORS)
        .assign("999999999999", "USER", BOB);

    // A group and a user, both in the same two accounts, under a boundary
    // that is a customer managed policy.
    store
        .set("DeveloperAccess", "Day-to-day developer access")
        .managed("arn:aws:iam::aws:policy/PowerUserAccess")
        .customer("DeveloperGuardrails", "/acme/")
        .customer_boundary("DeveloperBoundary", "/acme/")
        .assign("888888888888", "GROUP", DEVELOPERS)
        .assign("999999999999", "GROUP", DEVELOPERS)
        .assign("888888888888", "USER", BOB)
        .assign("999999999999", "USER", BOB);

    // No description, a boundary that is an AWS managed policy, a relay state.
    store
        .set("Billing", "")
        .managed("arn:aws:iam::aws:policy/job-function/Billing")
        .assign(MANAGEMENT, "GROUP", ADMINS);
    store
        .set("SandboxAdmin", "Administrator inside the sandbox boundary")
        .managed("arn:aws:iam::aws:policy/AdministratorAccess")
        .boundary("arn:aws:iam::aws:policy/PowerUserAccess")
        .assign("121212121212", "GROUP", DEVELOPERS);
    store
        .set("CostExplorer", "Lands on the cost dashboard")
        .managed("arn:aws:iam::aws:policy/AWSBillingReadOnlyAccess")
        .relay("https://us-east-1.console.aws.amazon.com/costmanagement/home");
    // A name that is no Kubernetes name, like the user above: the name
    // itself goes in `forProvider.name`.
    store
        .set("_Deprecated", "Kept for one old integration")
        .managed("arn:aws:iam::aws:policy/job-function/ViewOnlyAccess");

    store.install(aws);
}
