use super::demo::Store;
use super::*;
use crate::commands::scan::aws::MemoryAws;
use crate::commands::scan::core::{Disposition, Unread};
use crate::commands::scan::synth::{self, OrgBuilder};
use crate::commands::scan::{scan, ScanOptions, ScanResult};

const MANAGEMENT: &str = "100000000001";
const MEMBER: &str = "100000000002";
const REGION: &str = "eu-central-1";

fn options(regions: &[&str]) -> ScanOptions<'static> {
    ScanOptions {
        only: vec!["identity_center".to_string()],
        name: "acme",
        namespace: "default",
        provider_config: "default",
        regions: regions.iter().map(|region| region.to_string()).collect(),
    }
}

/// The `--demo` organization with this domain's answers added.
fn acme(regions: &[&str]) -> ScanResult {
    let mut aws = synth::acme();
    demo(&mut aws);
    scan(&aws, &options(regions)).unwrap()
}

/// A small organization that uses Identity Center: one account, `app`, in
/// the Foundation.
fn org() -> OrgBuilder {
    let mut org = OrgBuilder::new("o-test", MANAGEMENT);
    let root = org.root();
    let unit = org.unit(&root, "ou-apps", "Apps");
    org.account(&unit, MEMBER, "App", "app@example.com", "ACTIVE");
    org.service(SSO);
    org
}

fn scan_store(store: &Store) -> ScanResult {
    let mut aws = org().build();
    store.install(&mut aws);
    scan(&aws, &options(&[REGION])).unwrap()
}

fn identity_center(result: &ScanResult) -> &Value {
    &result
        .manifests
        .iter()
        .find(|manifest| manifest.document["kind"] == "Foundation")
        .expect("a Foundation manifest")
        .document["spec"]["identityCenter"]
}

/// The entry of `list` whose `key` is `value`.
fn entry<'v>(list: &'v Value, key: &str, value: &str) -> &'v Value {
    list.as_array()
        .into_iter()
        .flatten()
        .find(|entry| entry[key] == value)
        .unwrap_or_else(|| panic!("no entry with {key} {value} in {list}"))
}

fn ours(result: &ScanResult) -> Vec<&crate::commands::scan::core::Entry> {
    result
        .ledger
        .entries
        .iter()
        .filter(|entry| {
            entry.resource.kind.starts_with("sso:")
                || entry.resource.kind.starts_with("identitystore:")
        })
        .collect()
}

/// Reads this domain made that failed. Other domains read during the same
/// scan, so the whole `unread` list says nothing about this one.
fn our_unread(result: &ScanResult) -> Vec<&Unread> {
    result
        .unread
        .iter()
        .filter(|unread| {
            unread.call.starts_with("sso-admin ") || unread.call.starts_with("identitystore ")
        })
        .collect()
}

/// Ledger errors about this domain's resources ("<kind> <id> was accounted
/// for twice").
fn our_errors(result: &ScanResult) -> Vec<&String> {
    result
        .ledger
        .errors
        .iter()
        .filter(|error| error.starts_with("sso:") || error.starts_with("identitystore:"))
        .collect()
}

/// (adopted, misfit, out of scope) of one kind.
fn counts(result: &ScanResult, kind: &str) -> (usize, usize, usize) {
    let mut counts = (0, 0, 0);
    for entry in ours(result)
        .iter()
        .filter(|entry| entry.resource.kind == kind)
    {
        match entry.disposition {
            Disposition::Adopted { .. } => counts.0 += 1,
            Disposition::Misfit { .. } => counts.1 += 1,
            Disposition::OutOfScope { .. } => counts.2 += 1,
        }
    }
    counts
}

/// Disposition of the one resource of `kind` whose name contains `name`.
fn disposition<'r>(result: &'r ScanResult, kind: &str, name: &str) -> &'r Disposition {
    let found: Vec<_> = ours(result)
        .into_iter()
        .filter(|entry| {
            entry.resource.kind == kind
                && entry
                    .resource
                    .name
                    .as_deref()
                    .is_some_and(|theirs| theirs.contains(name))
        })
        .collect();
    assert_eq!(found.len(), 1, "{kind} named {name}: {found:?}");
    &found[0].disposition
}

fn assert_misfit(result: &ScanResult, kind: &str, name: &str, fragment: &str) {
    match disposition(result, kind, name) {
        Disposition::Misfit { reason } => assert!(reason.contains(fragment), "{name}: {reason}"),
        other => panic!("{kind} {name} should be a misfit, got {other:?}"),
    }
}

fn assert_out_of_scope(result: &ScanResult, kind: &str, name: &str, fragment: &str) {
    match disposition(result, kind, name) {
        Disposition::OutOfScope { reason } => {
            assert!(reason.contains(fragment), "{name}: {reason}")
        }
        other => panic!("{kind} {name} should be out of scope, got {other:?}"),
    }
}

fn assert_adopted(result: &ScanResult, kind: &str, name: &str) {
    let found = disposition(result, kind, name);
    assert!(
        matches!(found, Disposition::Adopted { .. }),
        "{kind} {name}: {found:?}"
    );
}

#[test]
fn demo_instance_maps_to_observe_only_imports() {
    let result = acme(synth::DEMO_REGIONS);
    assert!(our_unread(&result).is_empty(), "{:?}", result.unread);
    assert!(our_errors(&result).is_empty(), "{:?}", result.ledger.errors);

    let spec = identity_center(&result);
    assert_eq!(spec["region"], "us-east-1");
    assert_eq!(spec["identityStoreId"], "d-9067a1b2c3");
    assert_eq!(
        spec["instanceArn"],
        "arn:aws:sso:::instance/ssoins-7223a1b2c3d4e5f6"
    );

    // Local groups only: the identity provider's are not listed, assigned
    // access (Auditors) or not (Marketing).
    assert_eq!(
        spec["groups"],
        json!([
            {
                "name": "developers",
                "displayName": "Developers",
                "externalName": "94a8f4c8-1002-7041-a3b2-6f0d1c2e3a02",
                "managementPolicies": ["Observe"],
            },
            {
                "name": "ops-on-call",
                "displayName": "Ops: On-Call",
                "externalName": "94a8f4c8-1005-7041-a3b2-6f0d1c2e3a05",
                "managementPolicies": ["Observe"],
            },
            {
                "name": "platform-admins",
                "displayName": "Platform Admins",
                "description": "Platform team and break-glass access",
                "externalName": "94a8f4c8-1001-7041-a3b2-6f0d1c2e3a01",
                "managementPolicies": ["Observe"],
            },
        ])
    );

    let usernames: Vec<&str> = spec["users"]
        .as_array()
        .unwrap()
        .iter()
        .map(|user| user["username"].as_str().unwrap())
        .collect();
    assert_eq!(
        usernames,
        [
            "breakglass",
            "alice@acme.example",
            "bob@acme.example",
            "dave@acme.example",
            "erin@acme.example",
            "svc-deploy",
        ]
    );
    // A user name that is no Kubernetes name is stated beside its key.
    assert_eq!(
        entry(&spec["users"], "username", "breakglass"),
        &json!({
            "username": "breakglass",
            "displayName": "Break Glass",
            "firstName": "Break",
            "lastName": "Glass",
            "externalName": "c4d8a4e8-2008-70b3-8c1d-5e7f9a0b1c08",
            "managementPolicies": ["Observe"],
            "forProvider": { "userName": "_breakglass" },
        })
    );
    assert_eq!(
        entry(&spec["users"], "username", "alice@acme.example"),
        &json!({
            "username": "alice@acme.example",
            "email": "alice@acme.example",
            "displayName": "Alice Nguyen",
            "firstName": "Alice",
            "lastName": "Nguyen",
            "externalName": "c4d8a4e8-2001-70b3-8c1d-5e7f9a0b1c01",
            "managementPolicies": ["Observe"],
            "groups": ["developers", "ops-on-call", "platform-admins"],
            "groupMembershipExternalNames": {
                "platform-admins": "e4f8b4a8-3001-70c4-9d2e-7a9b1c3d5e01",
                "developers": "e4f8b4a8-3002-70c4-9d2e-7a9b1c3d5e02",
                "ops-on-call": "e4f8b4a8-3007-70c4-9d2e-7a9b1c3d5e07",
            },
        })
    );
    // An email address without a type is not what `email` writes.
    let dave = entry(&spec["users"], "username", "dave@acme.example");
    assert!(dave.get("email").is_none());
    assert_eq!(
        dave["forProvider"],
        json!({ "emails": { "value": "dave@acme.example" } })
    );
    // Sent by an identity provider: only what it sent is stated.
    assert_eq!(
        entry(&spec["users"], "username", "erin@acme.example")["forProvider"],
        json!({
            "locale": "no",
            "phoneNumbers": { "value": "5550142" },
            "addresses": { "postalCode": "02139" },
        })
    );
    // A user name and nothing else.
    assert_eq!(
        entry(&spec["users"], "username", "svc-deploy"),
        &json!({
            "username": "svc-deploy",
            "displayName": "",
            "firstName": "",
            "externalName": "c4d8a4e8-2007-70b3-8c1d-5e7f9a0b1c07",
            "managementPolicies": ["Observe"],
        })
    );

    let names: Vec<&str> = spec["permissionSets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|set| set["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "AdministratorAccess",
            "Billing",
            "CostExplorer",
            "DeveloperAccess",
            "ReadOnlyAccess",
            "SandboxAdmin",
            "deprecated",
        ]
    );
    // A name that is no Kubernetes name is stated beside its key.
    assert_eq!(
        entry(&spec["permissionSets"], "name", "deprecated"),
        &json!({
            "name": "deprecated",
            "description": "Kept for one old integration",
            "externalName": "arn:aws:sso:::permissionSet/ssoins-7223a1b2c3d4e5f6/ps-0000000000000007,arn:aws:sso:::instance/ssoins-7223a1b2c3d4e5f6",
            "managementPolicies": ["Observe"],
            "assignmentManagementPolicies": ["Observe"],
            "forProvider": { "tags": {}, "name": "_Deprecated" },
            "sessionDuration": "PT1H",
            "managedPolicies": ["arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"],
        })
    );
    // Every assignment by account id and principal id: accounts in the
    // Foundation, the management account, the account outside it, and the
    // group that no longer exists alike.
    let admins = json!({ "type": "GROUP", "id": "94a8f4c8-1001-7041-a3b2-6f0d1c2e3a01" });
    assert_eq!(
        entry(&spec["permissionSets"], "name", "AdministratorAccess"),
        &json!({
            "name": "AdministratorAccess",
            "description": "Full administrator access",
            "sessionDuration": "PT4H",
            "externalName": "arn:aws:sso:::permissionSet/ssoins-7223a1b2c3d4e5f6/ps-0000000000000001,arn:aws:sso:::instance/ssoins-7223a1b2c3d4e5f6",
            "managementPolicies": ["Observe"],
            "assignmentManagementPolicies": ["Observe"],
            "forProvider": { "tags": { "Team": "Platform: SRE", "CostCenter": "1234" } },
            "managedPolicies": ["arn:aws:iam::aws:policy/AdministratorAccess"],
            "assignments": [
                { "accountId": "111111111111", "principal": admins },
                { "accountId": "131313131313", "principal": admins },
                { "accountId": "222222222222", "principal": admins },
                { "accountId": "444444444444", "principal": admins },
                {
                    "accountId": "555555555555",
                    "principal": { "type": "GROUP", "id": "94a8f4c8-1099-7041-a3b2-6f0d1c2e3a99" },
                },
            ],
        })
    );

    let billing = entry(&spec["permissionSets"], "name", "Billing");
    assert_eq!(billing["description"], "");
    assert_eq!(billing["forProvider"], json!({ "tags": {} }));

    let cost = entry(&spec["permissionSets"], "name", "CostExplorer");
    assert_eq!(
        cost["relayState"],
        "https://us-east-1.console.aws.amazon.com/costmanagement/home"
    );
    assert!(cost.get("assignments").is_none());

    let developer = entry(&spec["permissionSets"], "name", "DeveloperAccess");
    assert_eq!(developer["sessionDuration"], "PT1H");
    assert_eq!(
        developer["customerManagedPolicies"],
        json!([{ "name": "DeveloperGuardrails", "path": "/acme/" }])
    );
    assert_eq!(
        developer["permissionsBoundary"],
        json!({ "customerManagedPolicyReference": { "name": "DeveloperBoundary", "path": "/acme/" } })
    );
    assert_eq!(developer["assignments"].as_array().unwrap().len(), 4);

    assert_eq!(
        entry(&spec["permissionSets"], "name", "SandboxAdmin")["permissionsBoundary"],
        json!({ "managedPolicyArn": "arn:aws:iam::aws:policy/PowerUserAccess" })
    );

    // The identity provider's group and a local user, by id, in one list.
    let read_only = entry(&spec["permissionSets"], "name", "ReadOnlyAccess");
    let assigned: Vec<(&str, &str)> = read_only["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|assignment| {
            (
                assignment["accountId"].as_str().unwrap(),
                assignment["principal"]["type"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        assigned,
        [
            ("222222222222", "GROUP"),
            ("333333333333", "GROUP"),
            ("666666666666", "GROUP"),
            ("777777777777", "GROUP"),
            ("999999999999", "USER"),
        ]
    );
    let policy: Value = serde_json::from_str(read_only["inlinePolicy"].as_str().unwrap()).unwrap();
    assert_eq!(policy["Statement"][0]["Sid"], "NoSecrets");

    // The grid form is never used.
    for set in spec["permissionSets"].as_array().unwrap() {
        for key in ["assignToAccounts", "assignToGroups", "assignToUsers"] {
            assert!(set.get(key).is_none(), "{set}");
        }
    }
}

#[test]
fn demo_instance_accounts_for_every_resource_once() {
    let result = acme(synth::DEMO_REGIONS);
    assert!(our_errors(&result).is_empty(), "{:?}", result.ledger.errors);
    assert_eq!(ours(&result).len(), 56);
    assert_eq!(counts(&result, "identitystore:group"), (3, 0, 2));
    assert_eq!(counts(&result, "identitystore:user"), (6, 1, 1));
    assert_eq!(counts(&result, "identitystore:group-membership"), (6, 1, 1));
    assert_eq!(counts(&result, "sso:permission-set"), (7, 0, 0));
    assert_eq!(counts(&result, "sso:account-assignment"), (16, 0, 0));

    // The instance is named by the Foundation, not imported: nothing a
    // package renders stands for it.
    assert_eq!(counts(&result, "sso:instance"), (0, 0, 1));
    assert_out_of_scope(
        &result,
        "sso:instance",
        "",
        "no package has a resource for it",
    );

    // What hangs off a permission set is a resource of its own, because the
    // package renders one for each.
    assert_eq!(counts(&result, "sso:managed-policy-attachment"), (7, 0, 0));
    assert_eq!(
        counts(&result, "sso:customer-managed-policy-attachment"),
        (1, 0, 0)
    );
    assert_eq!(
        counts(&result, "sso:permission-set-inline-policy"),
        (1, 0, 0)
    );
    assert_eq!(
        counts(&result, "sso:permissions-boundary-attachment"),
        (2, 0, 0)
    );
    assert_adopted(
        &result,
        "sso:managed-policy-attachment",
        "AdministratorAccess on AdministratorAccess",
    );
    assert_adopted(
        &result,
        "sso:customer-managed-policy-attachment",
        "DeveloperGuardrails on DeveloperAccess",
    );
    assert_adopted(
        &result,
        "sso:permission-set-inline-policy",
        "inline policy of ReadOnlyAccess",
    );
    assert_adopted(
        &result,
        "sso:permissions-boundary-attachment",
        "permissions boundary of SandboxAdmin",
    );

    for group in ["Auditors", "Marketing"] {
        assert_out_of_scope(
            &result,
            "identitystore:group",
            group,
            "external identity provider",
        );
    }
    assert_adopted(&result, "identitystore:group", "Ops: On-Call");
    assert_out_of_scope(
        &result,
        "identitystore:user",
        "carol",
        "external identity provider",
    );
    assert_adopted(&result, "identitystore:user", "dave");
    assert_adopted(&result, "identitystore:user", "erin");
    assert_adopted(&result, "identitystore:user", "svc-deploy");
    // What is left: the provider's User holds one email address.
    assert_misfit(&result, "identitystore:user", "frank", "2 email addresses");

    assert_out_of_scope(
        &result,
        "identitystore:group-membership",
        "carol",
        "owns the group's members",
    );
    assert_misfit(
        &result,
        "identitystore:group-membership",
        "frank",
        "not a user in the Foundation",
    );
    assert_adopted(&result, "identitystore:group-membership", "dave");
    assert_adopted(&result, "identitystore:group-membership", "erin");
    assert_adopted(&result, "identitystore:group-membership", "Ops: On-Call");

    // An assignment whose group was deleted, and one outside any grid.
    assert_adopted(&result, "sso:account-assignment", "6f0d1c2e3a99");
    assert_adopted(&result, "sso:account-assignment", "ReadOnlyAccess for bob");
    assert_adopted(&result, "sso:account-assignment", "Billing for");
    assert_adopted(&result, "sso:account-assignment", "SandboxAdmin for");
}

/// The existing `demo_organization_maps_to_an_observe_only_foundation` scans
/// without a region list; with this domain's answers wired in it must still
/// read everything.
#[test]
fn demo_instance_is_found_without_a_region_list() {
    let result = acme(&[]);
    assert!(our_unread(&result).is_empty(), "{:?}", result.unread);
    assert_eq!(ours(&result).len(), 56);
    assert_eq!(
        identity_center(&result),
        identity_center(&acme(synth::DEMO_REGIONS))
    );
}

#[test]
fn an_organization_that_does_not_use_identity_center_is_not_read() {
    // No trusted access and no delegated administrator. An instance is there
    // to be found all the same: had the scan asked, it would have read and
    // mapped it. A reader that answers "nothing there" to an unknown call
    // could not show the difference; a planted instance does.
    let mut org = OrgBuilder::new("o-test", MANAGEMENT);
    let root = org.root();
    let unit = org.unit(&root, "ou-apps", "Apps");
    org.account(&unit, MEMBER, "App", "app@example.com", "ACTIVE");
    let mut aws = org.build();
    let mut store = Store::new(MANAGEMENT, REGION);
    store.group("g-1", "Admins", "", false);
    store.install(&mut aws);

    let result = scan(&aws, &options(&[REGION])).unwrap();
    assert!(our_unread(&result).is_empty(), "{:?}", result.unread);
    assert!(result.inventory.identity_center.instance.is_none());
    assert!(result.inventory.identity_center.groups.is_empty());
    assert!(ours(&result).is_empty());
    assert!(identity_center(&result).is_null());
}

#[test]
fn an_organization_without_an_instance_maps_nothing() {
    let mut aws = org().build();
    for region in [REGION, "us-east-1"] {
        aws.answer(
            list_instances(MANAGEMENT, region),
            json!({ "Instances": [] }),
        );
    }
    let result = scan(&aws, &options(&[REGION, "us-east-1"])).unwrap();
    assert!(our_unread(&result).is_empty(), "{:?}", result.unread);
    assert!(ours(&result).is_empty());
    assert!(identity_center(&result).is_null());
    assert!(result.inventory.identity_center.instance.is_none());
}

/// A reader may answer `{}` for "nothing there". Every list then reads as
/// empty, and nothing is invented from it.
#[test]
fn empty_answers_read_as_nothing_there() {
    // No instance list at all.
    let mut aws = org().build();
    aws.answer(list_instances(MANAGEMENT, REGION), json!({}));
    let result = scan(&aws, &options(&[REGION])).unwrap();
    assert!(our_unread(&result).is_empty(), "{:?}", result.unread);
    assert!(result.inventory.identity_center.instance.is_none());
    assert!(ours(&result).is_empty());
    assert!(identity_center(&result).is_null());

    // An instance whose every list is `{}`.
    let store = Store::new(MANAGEMENT, REGION);
    let mut aws = org().build();
    store.install(&mut aws);
    aws.answer(store.instance.store("list-groups"), json!({}));
    aws.answer(store.instance.store("list-users"), json!({}));
    aws.answer(
        store
            .instance
            .call("sso-admin", "list-permission-sets")
            .arg("--instance-arn", &store.instance.arn),
        json!({}),
    );
    let result = scan(&aws, &options(&[REGION])).unwrap();
    assert!(our_unread(&result).is_empty(), "{:?}", result.unread);
    assert_eq!(ours(&result).len(), 1);
    assert_eq!(
        identity_center(&result),
        &json!({
            "region": REGION,
            "identityStoreId": "d-9067a1b2c3",
            "instanceArn": "arn:aws:sso:::instance/ssoins-7223a1b2c3d4e5f6",
        })
    );

    // A listed permission set about which every question answers `{}` was
    // not read: it is reported, not written as an empty one.
    let mut store = Store::new(MANAGEMENT, REGION);
    let arn = store.set("Blank", "Answers nothing").arn.clone();
    let mut aws = org().build();
    store.install(&mut aws);
    for operation in [
        "describe-permission-set",
        "list-managed-policies-in-permission-set",
        "list-customer-managed-policy-references-in-permission-set",
        "get-inline-policy-for-permission-set",
        "get-permissions-boundary-for-permission-set",
        "list-accounts-for-provisioned-permission-set",
    ] {
        aws.answer(store.instance.set(operation, &arn), json!({}));
    }
    aws.answer(store.instance.tags(&arn), json!({}));
    let result = scan(&aws, &options(&[REGION])).unwrap();
    assert!(our_unread(&result).is_empty(), "{:?}", result.unread);
    assert_eq!(counts(&result, "sso:permission-set"), (0, 1, 0));
    assert_eq!(counts(&result, "sso:account-assignment"), (0, 0, 0));
    assert!(identity_center(&result).get("permissionSets").is_none());
}

#[test]
fn an_empty_instance_maps_to_its_ids_alone() {
    let result = scan_store(&Store::new(MANAGEMENT, REGION));
    assert!(our_unread(&result).is_empty(), "{:?}", result.unread);
    assert_eq!(
        identity_center(&result),
        &json!({
            "region": REGION,
            "identityStoreId": "d-9067a1b2c3",
            "instanceArn": "arn:aws:sso:::instance/ssoins-7223a1b2c3d4e5f6",
        })
    );
    assert_eq!(ours(&result).len(), 1);
}

#[test]
fn the_delegated_administrator_is_asked_when_the_management_account_cannot_be_read() {
    let mut org = org();
    org.delegate(MEMBER, SSO);
    let mut aws = org.build();
    aws.fail(
        list_instances(MANAGEMENT, REGION),
        "AccessDeniedException",
        "User is not authorized to perform: sso:ListInstances",
    );
    // The same instance, owned by the management account, read through the
    // delegated administrator.
    let mut store = Store::new(MANAGEMENT, REGION);
    store.instance.read_via = MEMBER.to_string();
    store.group("g-1", "Admins", "", false);
    store.install(&mut aws);

    let result = scan(&aws, &options(&[REGION])).unwrap();
    let unread = our_unread(&result);
    assert_eq!(unread.len(), 1, "{:?}", result.unread);
    assert!(unread[0].call.starts_with("sso-admin list-instances"));
    assert!(unread[0].call.contains(MANAGEMENT));
    assert_eq!(unread[0].code, "AccessDeniedException");
    let instance = result.inventory.identity_center.instance.as_ref().unwrap();
    assert_eq!(instance.read_via, MEMBER);
    assert_adopted(&result, "identitystore:group", "Admins");
}

#[test]
fn the_delegated_administrator_is_not_asked_when_the_management_account_has_no_instance() {
    let mut org = org();
    org.delegate(MEMBER, SSO);
    let mut aws = org.build();
    // An instance that only the delegated administrator's answers show. The
    // management account answered in full and has none, so the delegated
    // administrator is not asked and this instance is never seen. (Not a
    // shape AWS produces; it is here to tell "asked" from "not asked".)
    let mut store = Store::new(MANAGEMENT, REGION);
    store.instance.read_via = MEMBER.to_string();
    store.group("g-1", "Admins", "", false);
    store.install(&mut aws);
    aws.answer(
        list_instances(MANAGEMENT, REGION),
        json!({ "Instances": [] }),
    );

    let result = scan(&aws, &options(&[REGION])).unwrap();
    assert!(our_unread(&result).is_empty(), "{:?}", result.unread);
    assert!(result.inventory.identity_center.instance.is_none());
    assert!(ours(&result).is_empty());
    assert!(identity_center(&result).is_null());
}

#[test]
fn only_the_organizations_active_instance_is_read() {
    // An account instance next to the organization's.
    let mut aws = org().build();
    let store = Store::new(MANAGEMENT, REGION);
    store.install(&mut aws);
    aws.answer(
        list_instances(MANAGEMENT, REGION),
        json!({ "Instances": [
            {
                "InstanceArn": "arn:aws:sso:::instance/ssoins-0000account00001",
                "IdentityStoreId": "d-0000000001",
                "OwnerAccountId": MEMBER,
                "Name": "team-tools",
                "Status": "ACTIVE",
            },
            {
                "InstanceArn": store.instance.arn,
                "IdentityStoreId": store.instance.identity_store_id,
                "OwnerAccountId": MANAGEMENT,
                "Status": "ACTIVE",
            },
        ]}),
    );
    let result = scan(&aws, &options(&[REGION])).unwrap();
    assert!(our_unread(&result).is_empty(), "{:?}", result.unread);
    assert_eq!(counts(&result, "sso:instance"), (0, 1, 1));
    assert_misfit(
        &result,
        "sso:instance",
        "team-tools",
        "not the organization's instance",
    );
    assert_eq!(identity_center(&result)["identityStoreId"], "d-9067a1b2c3");

    // An instance that is being deleted: seen, nothing in it read or mapped.
    let mut aws = org().build();
    aws.answer(
        list_instances(MANAGEMENT, REGION),
        json!({ "Instances": [{
            "InstanceArn": store.instance.arn,
            "IdentityStoreId": store.instance.identity_store_id,
            "OwnerAccountId": MANAGEMENT,
            "Name": "going",
            "Status": "DELETE_IN_PROGRESS",
        }]}),
    );
    let result = scan(&aws, &options(&[REGION])).unwrap();
    assert!(our_unread(&result).is_empty(), "{:?}", result.unread);
    assert_misfit(&result, "sso:instance", "going", "DELETE_IN_PROGRESS");
    assert!(identity_center(&result).is_null());
}

#[test]
fn a_replicated_instance_is_read_once_in_its_primary_region() {
    let mut aws = org().build();
    let store = Store::new(MANAGEMENT, REGION);
    store.install(&mut aws);
    // The replica region sorts first and names the primary.
    aws.answer(
        list_instances(MANAGEMENT, "ap-southeast-2"),
        json!({ "Instances": [{
            "InstanceArn": store.instance.arn,
            "IdentityStoreId": store.instance.identity_store_id,
            "OwnerAccountId": MANAGEMENT,
            "Status": "ACTIVE",
            "PrimaryRegion": REGION,
        }]}),
    );
    let result = scan(&aws, &options(&["ap-southeast-2", REGION])).unwrap();
    assert!(our_unread(&result).is_empty(), "{:?}", result.unread);
    assert_eq!(counts(&result, "sso:instance"), (0, 0, 1));
    assert_eq!(identity_center(&result)["region"], REGION);
}

#[test]
fn an_identity_providers_principals_stay_out_unless_a_local_group_has_them() {
    let mut store = Store::new(MANAGEMENT, REGION);
    store.group("g-local", "Local", "", false);
    store.group("g-assigned", "Assigned", "", true);
    store.group("g-idle", "Idle", "", true);
    store.user("u-assigned", "assigned", "A", "Signed", true);
    store.user("u-member", "member", "M", "Ember", true);
    store.user("u-idle", "idle", "I", "Dle", true);
    store.member("m-1", "g-local", "u-member");
    store.member("m-2", "g-assigned", "u-idle");
    store
        .set("Access", "Some access")
        .assign(MEMBER, "GROUP", "g-assigned")
        .assign(MEMBER, "USER", "u-assigned");
    let result = scan_store(&store);
    assert!(our_unread(&result).is_empty(), "{:?}", result.unread);

    // Access assigned to them does not bring them in: it refers to them by id.
    for group in ["Assigned", "Idle"] {
        assert_out_of_scope(
            &result,
            "identitystore:group",
            group,
            "external identity provider",
        );
    }
    for user in ["assigned", "idle"] {
        assert_out_of_scope(
            &result,
            "identitystore:user",
            user,
            "external identity provider",
        );
    }
    // A membership of a local group is AWS's own, and is written as a
    // reference to its user; one of the provider's group is not AWS's.
    assert_adopted(&result, "identitystore:user", "member");
    assert_adopted(&result, "identitystore:group-membership", "member in Local");
    assert_out_of_scope(
        &result,
        "identitystore:group-membership",
        "idle in Assigned",
        "owns the group's members",
    );
    assert_eq!(counts(&result, "sso:account-assignment"), (2, 0, 0));

    let spec = identity_center(&result);
    assert_eq!(
        entry(&spec["permissionSets"], "name", "Access")["assignments"],
        json!([
            { "accountId": MEMBER, "principal": { "type": "GROUP", "id": "g-assigned" } },
            { "accountId": MEMBER, "principal": { "type": "USER", "id": "u-assigned" } },
        ])
    );
    assert_eq!(spec["groups"].as_array().unwrap().len(), 1);
    // Listed like every import: by id, observe-only.
    let member = entry(&spec["users"], "username", "member");
    assert_eq!(member["externalName"], "u-member");
    assert_eq!(member["managementPolicies"], json!(["Observe"]));
    assert_eq!(member["groups"], json!(["local"]));
}

#[test]
fn every_assignment_is_written_on_its_own_by_id() {
    let mut store = Store::new(MANAGEMENT, REGION);
    store.group("g-wide", "Wide", "", false);
    store.group("g-narrow", "Narrow", "", false);
    store.user("u-1", "solo", "So", "Lo", false);
    store
        .set("Access", "Some access")
        // Not every principal in every account.
        .assign("200000000001", "GROUP", "g-wide")
        .assign("200000000002", "GROUP", "g-wide")
        .assign("200000000001", "GROUP", "g-narrow")
        .assign(MEMBER, "USER", "u-1")
        // A principal the identity store no longer has.
        .assign("200000000009", "GROUP", "g-gone")
        // AWS repeating itself must not write an assignment twice.
        .assign("200000000001", "GROUP", "g-wide")
        // Not something AWS returns; it must not be written as if it were.
        .assign("200000000001", "ROLE", "r-1")
        .assign("200000000001", "GROUP", "___");
    let result = scan_store(&store);
    assert!(our_errors(&result).is_empty(), "{:?}", result.ledger.errors);

    let set = entry(
        &identity_center(&result)["permissionSets"],
        "name",
        "Access",
    );
    // The account in the Foundation is written by its id like the others:
    // nothing has to be observed before the assignment renders whole.
    assert_eq!(
        set["assignments"],
        json!([
            { "accountId": MEMBER, "principal": { "type": "USER", "id": "u-1" } },
            { "accountId": "200000000001", "principal": { "type": "GROUP", "id": "g-narrow" } },
            { "accountId": "200000000001", "principal": { "type": "GROUP", "id": "g-wide" } },
            { "accountId": "200000000002", "principal": { "type": "GROUP", "id": "g-wide" } },
            { "accountId": "200000000009", "principal": { "type": "GROUP", "id": "g-gone" } },
        ])
    );
    for key in ["assignToAccounts", "assignToGroups", "assignToUsers"] {
        assert!(set.get(key).is_none(), "{set}");
    }
    assert_eq!(counts(&result, "sso:account-assignment"), (5, 2, 0));
    assert_adopted(&result, "sso:account-assignment", "Access for g-gone");
    assert_misfit(
        &result,
        "sso:account-assignment",
        "Access for r-1",
        "not a user or group id",
    );
    assert_misfit(
        &result,
        "sso:account-assignment",
        "Access for ___",
        "not a user or group id",
    );
}

#[test]
fn slugs_follow_the_package_templates() {
    assert_eq!(slug("Admin_Access", "-"), "admin-access");
    assert_eq!(slug("a.b@x.com", ""), "abxcom");
    assert_eq!(slug("D\u{e9}v", "-"), "d-v");
    assert!(ends_clean("abc-1"));
    assert!(!ends_clean("abc-"));
    assert!(!ends_clean(""));

    // A live name is its own key when its slug is a Kubernetes name nobody
    // has; the scan makes one up otherwise.
    let mut names = Names::default();
    assert_eq!(
        key(&mut names, "id-1", "Admin.Access", "set"),
        "Admin.Access"
    );
    assert_eq!(
        key(&mut names, "id-2", "Admin_Access", "set"),
        "admin-access-id-2"
    );
    assert_eq!(key(&mut names, "id-3", "_hidden", "set"), "hidden");
    assert_eq!(key(&mut names, "id-4", "a..b", "set"), "a-b");
    assert_eq!(
        key(&mut names, "id-5", &"x".repeat(64), "set"),
        "x".repeat(63)
    );
    assert_eq!(key(&mut names, "id-6", "!!!", "set"), "set-id-6");
}

#[test]
fn names_that_become_the_same_kubernetes_name_get_a_key_of_their_own() {
    let mut store = Store::new(MANAGEMENT, REGION);
    // Different user names, the same once other characters become dashes.
    store.user("u-1", "a.b@x.example", "A", "B", false);
    store.user("u-2", "a_b@x.example", "A", "B", false);
    // Not a Kubernetes name as it is.
    store.user("u-3", "_svc", "S", "Vc", false);
    // Two groups with one display name, and names YAML would not read as text.
    store.group("g-1aaaaa", "Admins", "", false);
    store.group("g-2bbbbb", "admins", "", false);
    store.group("g-3ccccc", "On!", "", false);
    store.group("g-4ddddd", "(2024)", "", false);
    store.group("g-5eeeee", "On", "", false);
    store.member("m-1", "g-1aaaaa", "u-2");
    store.set("Admin-Access", "First");
    store.set("Admin_Access", "Second");
    store.set("_hidden", "Starts with an underscore");
    let result = scan_store(&store);
    assert!(our_errors(&result).is_empty(), "{:?}", result.ledger.errors);
    let spec = identity_center(&result);

    assert_eq!(counts(&result, "identitystore:user"), (3, 0, 0));
    let users: Vec<(&str, &Value)> = spec["users"]
        .as_array()
        .unwrap()
        .iter()
        .map(|user| (user["username"].as_str().unwrap(), &user["forProvider"]))
        .collect();
    assert_eq!(
        users,
        [
            ("svc", &json!({ "userName": "_svc" })),
            ("a.b@x.example", &Value::Null),
            ("a-b-x-example-u-2", &json!({ "userName": "a_b@x.example" })),
        ]
    );
    // A membership is written under the user's key.
    let rekeyed = entry(&spec["users"], "username", "a-b-x-example-u-2");
    assert_eq!(rekeyed["groups"], json!(["admins"]));
    assert_eq!(rekeyed["email"], "a_b@x.example");

    let groups: Vec<(&str, &str)> = spec["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|group| {
            (
                group["name"].as_str().unwrap(),
                group["displayName"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        groups,
        [
            ("2024", "(2024)"),
            ("admins", "Admins"),
            ("on", "On"),
            ("on-3ccccc", "On!"),
            ("admins-2bbbbb", "admins"),
        ]
    );
    assert_eq!(counts(&result, "identitystore:group"), (5, 0, 0));

    assert_eq!(counts(&result, "sso:permission-set"), (3, 0, 0));
    let sets: Vec<(&str, &Value)> = spec["permissionSets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|set| (set["name"].as_str().unwrap(), &set["forProvider"]))
        .collect();
    assert_eq!(
        sets,
        [
            ("Admin-Access", &json!({ "tags": {} })),
            (
                "admin-access-000002",
                &json!({ "tags": {}, "name": "Admin_Access" })
            ),
            ("hidden", &json!({ "tags": {}, "name": "_hidden" })),
        ]
    );
}

#[test]
fn memberships_that_get_the_same_name_do_not_fit_twice() {
    let mut store = Store::new(MANAGEMENT, REGION);
    store.user("u-1", "a", "A", "A", false);
    store.user("u-2", "a-b", "A", "B", false);
    store.group("g-1", "b-c", "", false);
    store.group("g-2", "c", "", false);
    // "a" in "b-c" and "a-b" in "c" are both "a-b-c" to the package.
    store.member("m-1", "g-1", "u-1");
    store.member("m-2", "g-2", "u-2");
    // Neither a user nor a group the Foundation holds.
    store.member("m-3", "g-2", "u-gone");
    let result = scan_store(&store);

    assert_eq!(counts(&result, "identitystore:group-membership"), (1, 2, 0));
    assert_adopted(&result, "identitystore:group-membership", "a in b-c");
    assert_misfit(
        &result,
        "identitystore:group-membership",
        "a-b in c",
        "same Kubernetes name as another membership",
    );
    assert_misfit(
        &result,
        "identitystore:group-membership",
        "u-gone in c",
        "not a user in the Foundation",
    );
    let users = &identity_center(&result)["users"];
    assert_eq!(entry(users, "username", "a")["groups"], json!(["b-c"]));
    assert!(entry(users, "username", "a-b").get("groups").is_none());
}

#[test]
fn users_are_stated_as_aws_holds_them() {
    let mut store = Store::new(MANAGEMENT, REGION);
    let id = store.instance.identity_store_id.clone();
    let user = |user_id: &str, name: &str, rest: Value| {
        let mut user = json!({ "UserId": user_id, "UserName": name, "IdentityStoreId": id });
        for (key, value) in rest.as_object().unwrap() {
            user[key] = value.clone();
        }
        user
    };
    let work = json!([{ "Value": "x@example.com", "Type": "work", "Primary": true }]);
    store.raw_user(user(
        "u-1",
        "mononym",
        json!({ "DisplayName": "Cher", "Name": { "GivenName": "Cher" }, "Emails": work }),
    ));
    store.raw_user(user(
        "u-2",
        "no-display",
        json!({ "Name": { "GivenName": "Nia", "FamilyName": "Diaz" }, "Emails": work }),
    ));
    store.raw_user(user(
        "u-3",
        "no-given-name",
        json!({ "DisplayName": "Dr: Colon", "Name": { "FamilyName": "On" } }),
    ));
    store.raw_user(user(
        "u-4",
        "home-email",
        json!({
            "DisplayName": "Home Email", "Name": { "GivenName": "H" },
            "Emails": [{ "Value": "x@example.com", "Type": "home", "Primary": true }],
        }),
    ));
    store.raw_user(user(
        "u-5",
        "second-email",
        json!({
            "DisplayName": "Second Email", "Name": { "GivenName": "S" },
            "Emails": [{ "Value": "x@example.com", "Type": "work", "Primary": false }],
        }),
    ));
    store.raw_user(user(
        "u-6",
        "two-emails",
        json!({
            "DisplayName": "Two Emails", "Name": { "GivenName": "T" },
            "Emails": [
                { "Value": "x@example.com", "Type": "work", "Primary": true },
                { "Value": "y@example.com", "Type": "home" },
            ],
        }),
    ));
    let result = scan_store(&store);

    assert_eq!(counts(&result, "identitystore:user"), (5, 1, 0));
    let observe = json!(["Observe"]);
    assert_eq!(
        identity_center(&result)["users"],
        json!([
            {
                "username": "home-email",
                "displayName": "Home Email",
                "firstName": "H",
                "forProvider": { "emails": { "value": "x@example.com", "type": "home", "primary": true } },
                "externalName": "u-4",
                "managementPolicies": observe,
            },
            {
                "username": "mononym",
                "email": "x@example.com",
                "displayName": "Cher",
                "firstName": "Cher",
                "externalName": "u-1",
                "managementPolicies": observe,
            },
            {
                "username": "no-display",
                "email": "x@example.com",
                "displayName": "",
                "firstName": "Nia",
                "lastName": "Diaz",
                "externalName": "u-2",
                "managementPolicies": observe,
            },
            {
                "username": "no-given-name",
                "displayName": "Dr: Colon",
                "firstName": "",
                "lastName": "On",
                "externalName": "u-3",
                "managementPolicies": observe,
            },
            {
                "username": "second-email",
                "displayName": "Second Email",
                "firstName": "S",
                "forProvider": { "emails": { "value": "x@example.com", "type": "work" } },
                "externalName": "u-5",
                "managementPolicies": observe,
            },
        ])
    );
    assert_misfit(
        &result,
        "identitystore:user",
        "two-emails",
        "2 email addresses",
    );
}

/// The entry of the one user of a store, whose answer has these fields on
/// top of a user name, a given and a family name.
fn user_entry_with(fields: Value) -> Value {
    let mut store = Store::new(MANAGEMENT, REGION);
    store.user("u-1", "solo", "So", "Lo", false);
    store.details(fields);
    let result = scan_store(&store);
    assert_adopted(&result, "identitystore:user", "solo");
    identity_center(&result)["users"][0].clone()
}

#[test]
fn every_field_of_a_user_is_stated_under_the_providers_name_for_it() {
    let plain = user_entry_with(json!({}));
    assert_eq!(
        plain,
        json!({
            "username": "solo",
            "email": "solo@acme.example",
            "displayName": "So Lo",
            "firstName": "So",
            "lastName": "Lo",
            "externalName": "u-1",
            "managementPolicies": ["Observe"],
        })
    );
    let name =
        |key: &str| json!({ "name": { "givenName": "So", "familyName": "Lo", key: "x: 1" } });
    let named =
        |key: &str| json!({ "Name": { "GivenName": "So", "FamilyName": "Lo", key: "x: 1" } });
    for (answer, stated) in [
        (json!({ "NickName": "no" }), json!({ "nickname": "no" })),
        (json!({ "Title": "x: 1" }), json!({ "title": "x: 1" })),
        (json!({ "UserType": "1" }), json!({ "userType": "1" })),
        (
            json!({ "ProfileUrl": "https://x.example/#1" }),
            json!({ "profileUrl": "https://x.example/#1" }),
        ),
        (json!({ "Locale": "no" }), json!({ "locale": "no" })),
        (
            json!({ "PreferredLanguage": "nb" }),
            json!({ "preferredLanguage": "nb" }),
        ),
        (
            json!({ "Timezone": "Europe/Oslo" }),
            json!({ "timezone": "Europe/Oslo" }),
        ),
        // One part more than the package writes: the name is stated whole.
        (named("Formatted"), name("formatted")),
        (named("MiddleName"), name("middleName")),
        (named("HonorificPrefix"), name("honorificPrefix")),
        (named("HonorificSuffix"), name("honorificSuffix")),
        (
            json!({ "PhoneNumbers": [{ "Value": "5550142", "Type": "work", "Primary": true }] }),
            json!({ "phoneNumbers": { "value": "5550142", "type": "work", "primary": true } }),
        ),
        // `false` is what a flag left out means.
        (
            json!({ "PhoneNumbers": [{ "Value": "5550142", "Primary": false }] }),
            json!({ "phoneNumbers": { "value": "5550142" } }),
        ),
        (
            json!({ "Addresses": [{
                "StreetAddress": "1 Example Street", "Locality": "London", "Region": "Greater London",
                "PostalCode": "SW1A 0ZZ", "Country": "GB", "Formatted": "London", "Type": "home", "Primary": true,
            }] }),
            json!({ "addresses": {
                "streetAddress": "1 Example Street", "locality": "London", "region": "Greater London",
                "postalCode": "SW1A 0ZZ", "country": "GB", "formatted": "London", "type": "home", "primary": true,
            } }),
        ),
        (
            json!({ "Addresses": [{ "PostalCode": "02139", "Primary": false }] }),
            json!({ "addresses": { "postalCode": "02139" } }),
        ),
    ] {
        let mut expected = plain.clone();
        expected["forProvider"] = stated;
        assert_eq!(user_entry_with(answer.clone()), expected, "{answer}");
    }

    // Nothing where AWS says there is nothing, and none of what the
    // provider's User has no field for.
    for nothing in [
        json!({ "Title": "", "NickName": null, "PhoneNumbers": [], "Addresses": [] }),
        json!({ "Name": { "GivenName": "So", "FamilyName": "Lo", "MiddleName": "" } }),
        json!({
            "Birthdate": "1990-01-01", "Website": "https://x.example", "UserStatus": "ENABLED",
            "Photos": [{ "Value": "https://x.example/1.png" }], "Roles": [{ "Value": "lead" }],
        }),
    ] {
        assert_eq!(user_entry_with(nothing.clone()), plain, "{nothing}");
    }
}

#[test]
fn a_user_with_two_of_what_the_provider_holds_one_of_does_not_fit() {
    for (fields, reason) in [
        (
            json!({ "PhoneNumbers": [{ "Value": "1" }, { "Value": "2" }] }),
            "2 phone numbers",
        ),
        (
            json!({ "Addresses": [{ "Country": "GB" }, { "Country": "NO" }] }),
            "2 postal addresses",
        ),
    ] {
        let mut store = Store::new(MANAGEMENT, REGION);
        store.user("u-1", "solo", "So", "Lo", false);
        store.details(fields);
        let result = scan_store(&store);
        assert_misfit(&result, "identitystore:user", "solo", reason);
        assert!(identity_center(&result).get("users").is_none());
    }
}

#[test]
fn a_group_without_a_display_name_does_not_fit() {
    let mut store = Store::new(MANAGEMENT, REGION);
    store.group("g-1", "", "Nameless", false);
    store.group("g-2", "Named", "Yes: it has one", false);
    let result = scan_store(&store);

    assert_eq!(counts(&result, "identitystore:group"), (1, 1, 0));
    let nameless = ours(&result)
        .into_iter()
        .find(|entry| entry.resource.id == "g-1")
        .unwrap();
    assert!(
        matches!(&nameless.disposition, Disposition::Misfit { reason } if reason.contains("no display name")),
        "{nameless:?}"
    );
    assert_eq!(
        identity_center(&result)["groups"],
        json!([{
            "name": "named",
            "displayName": "Named",
            "description": "Yes: it has one",
            "externalName": "g-2",
            "managementPolicies": ["Observe"],
        }])
    );
}

#[test]
fn permission_sets_are_stated_as_aws_holds_them() {
    let mut store = Store::new(MANAGEMENT, REGION);
    // Nothing but a name: no description, no tags.
    store.set("Bare", "");
    let padded = "  \n  {\"Version\": \"2012-10-17\", \"Statement\": []}\n\n";
    store
        .set("Full", "Admin: everything")
        .session("PT12H")
        .relay("https://example.com/?a=b#c")
        .managed("arn:aws:iam::aws:policy/job-function/ViewOnlyAccess")
        .managed("arn:aws:iam::aws:policy/ReadOnlyAccess")
        .customer("Guardrails", "/")
        .inline(padded)
        .boundary("arn:aws:iam::aws:policy/PowerUserAccess")
        .tag("on", "yes")
        .tag("Empty", "");
    store
        .set("Bounded", "Customer managed boundary")
        .customer_boundary("TeamBoundary", "/teams/");
    let result = scan_store(&store);
    assert!(our_unread(&result).is_empty(), "{:?}", result.unread);
    assert_eq!(counts(&result, "sso:permission-set"), (3, 0, 0));

    let instance = "arn:aws:sso:::instance/ssoins-7223a1b2c3d4e5f6";
    let set = |number: u8| {
        format!("arn:aws:sso:::permissionSet/ssoins-7223a1b2c3d4e5f6/ps-{number:016x},{instance}")
    };
    let observe = json!(["Observe"]);
    assert_eq!(
        identity_center(&result)["permissionSets"],
        json!([
            {
                "name": "Bare",
                "description": "",
                "sessionDuration": "PT1H",
                "externalName": set(1),
                "managementPolicies": observe,
                "assignmentManagementPolicies": observe,
                "forProvider": { "tags": {} },
            },
            {
                "name": "Bounded",
                "description": "Customer managed boundary",
                "sessionDuration": "PT1H",
                "externalName": set(3),
                "managementPolicies": observe,
                "assignmentManagementPolicies": observe,
                "forProvider": { "tags": {} },
                "permissionsBoundary": {
                    "customerManagedPolicyReference": { "name": "TeamBoundary", "path": "/teams/" },
                },
            },
            {
                "name": "Full",
                "description": "Admin: everything",
                "sessionDuration": "PT12H",
                "relayState": "https://example.com/?a=b#c",
                "externalName": set(2),
                "managementPolicies": observe,
                "assignmentManagementPolicies": observe,
                "forProvider": { "tags": { "on": "yes", "Empty": "" } },
                "managedPolicies": [
                    "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess",
                    "arn:aws:iam::aws:policy/ReadOnlyAccess",
                ],
                "customerManagedPolicies": [{ "name": "Guardrails", "path": "/" }],
                // As AWS holds it, padding and all.
                "inlinePolicy": padded,
                "permissionsBoundary": { "managedPolicyArn": "arn:aws:iam::aws:policy/PowerUserAccess" },
            },
        ])
    );
}

#[test]
fn policies_the_package_would_give_one_name_do_not_fit() {
    let mut store = Store::new(MANAGEMENT, REGION);
    store
        .set("TwoPaths", "Same policy name under two paths")
        .customer("Guardrails", "/a/")
        .customer("Guardrails", "/b/");
    store
        .set(
            "TwoSpellings",
            "Policy names that differ only in punctuation",
        )
        .customer("Guard_Rails", "/")
        .customer("GuardRails", "/");
    store
        .set("TwoFolders", "AWS managed policies with one last name")
        .managed("arn:aws:iam::aws:policy/job-function/Billing")
        .managed("arn:aws:iam::aws:policy/Billing")
        .assign(MEMBER, "GROUP", "g-1");
    // The same letters under different kinds of policy are two names.
    store
        .set("Fine", "One name, a managed and a customer managed policy")
        .managed("arn:aws:iam::aws:policy/ReadOnlyAccess")
        .customer("ReadOnlyAccess", "/");
    let result = scan_store(&store);

    assert_eq!(counts(&result, "sso:permission-set"), (1, 3, 0));
    for name in ["TwoPaths", "TwoSpellings", "TwoFolders"] {
        assert_misfit(&result, "sso:permission-set", name, "no name of its own");
    }
    assert_adopted(&result, "sso:permission-set", "Fine");
    // Its assignments and its policies go with a permission set that does
    // not fit: each is a live resource nothing imports.
    assert_misfit(
        &result,
        "sso:account-assignment",
        "TwoFolders for",
        "permission set does not fit",
    );
    assert_eq!(counts(&result, "sso:managed-policy-attachment"), (1, 2, 0));
    assert_eq!(
        counts(&result, "sso:customer-managed-policy-attachment"),
        (1, 4, 0)
    );
    assert_misfit(
        &result,
        "sso:customer-managed-policy-attachment",
        "Guard_Rails on TwoSpellings",
        "permission set does not fit",
    );
}

#[test]
fn what_hangs_off_a_permission_set_is_known_by_the_providers_id() {
    let mut store = Store::new(MANAGEMENT, REGION);
    store.group("g-1", "Admins", "", false);
    let set = store
        .set("Access", "Everything a set can hold")
        .managed("arn:aws:iam::aws:policy/job-function/Billing")
        .customer("Guardrails", "/team/")
        .inline("{}")
        .boundary("arn:aws:iam::aws:policy/PowerUserAccess")
        .assign(MEMBER, "GROUP", "g-1")
        .arn
        .clone();
    let instance = store.instance.arn.clone();
    let result = scan_store(&store);

    let id = |kind: &str| -> &str {
        let found: Vec<_> = ours(&result)
            .into_iter()
            .filter(|entry| entry.resource.kind == kind)
            .collect();
        assert_eq!(found.len(), 1, "{kind}: {found:?}");
        assert!(
            matches!(found[0].disposition, Disposition::Adopted { .. }),
            "{kind}"
        );
        &found[0].resource.id
    };
    assert_eq!(id("sso:permission-set"), set);
    assert_eq!(
        id("sso:managed-policy-attachment"),
        format!("arn:aws:iam::aws:policy/job-function/Billing,{set},{instance}")
    );
    assert_eq!(
        id("sso:customer-managed-policy-attachment"),
        format!("Guardrails,/team/,{set},{instance}")
    );
    assert_eq!(
        id("sso:permission-set-inline-policy"),
        format!("{set},{instance}")
    );
    assert_eq!(
        id("sso:permissions-boundary-attachment"),
        format!("{set},{instance}")
    );
    assert_eq!(
        id("sso:account-assignment"),
        format!("g-1,GROUP,{MEMBER},AWS_ACCOUNT,{set},{instance}")
    );
}

#[test]
fn a_customer_managed_policy_with_a_comma_cannot_be_imported() {
    // IAM allows a comma in a policy's name and path. The provider reads an
    // attachment back by splitting its id at commas.
    let mut store = Store::new(MANAGEMENT, REGION);
    store
        .set("ByName", "A comma in the policy's name")
        .customer("Read,Write", "/");
    store
        .set("ByPath", "A comma in the policy's path")
        .customer("ReadWrite", "/a,b/");
    store.set("Fine", "No comma").customer("ReadWrite", "/");
    let result = scan_store(&store);

    assert_eq!(counts(&result, "sso:permission-set"), (1, 2, 0));
    assert_misfit(&result, "sso:permission-set", "ByName", "comma");
    assert_misfit(&result, "sso:permission-set", "ByPath", "comma");
    assert_eq!(
        counts(&result, "sso:customer-managed-policy-attachment"),
        (1, 2, 0)
    );
    assert!(our_errors(&result).is_empty(), "{:?}", result.ledger.errors);
}

#[test]
fn a_permission_set_that_could_not_be_read_is_reported_and_does_not_fit() {
    let mut store = Store::new(MANAGEMENT, REGION);
    store.group("g-1", "Admins", "", false);
    let arn = store
        .set("Hidden", "Its policies cannot be listed")
        .assign(MEMBER, "GROUP", "g-1")
        .arn
        .clone();
    store.set("Seen", "Readable").assign(MEMBER, "GROUP", "g-1");
    let untagged = store
        .set("Untagged", "Its tags cannot be listed")
        .arn
        .clone();
    let mut aws = org().build();
    store.install(&mut aws);
    aws.fail(
        store
            .instance
            .set("list-managed-policies-in-permission-set", &arn),
        "AccessDeniedException",
        "User is not authorized to perform: sso:ListManagedPoliciesInPermissionSet",
    );
    // Anything but "not found" from the boundary read is a failed read too.
    aws.fail(
        store
            .instance
            .set("get-permissions-boundary-for-permission-set", &arn),
        "ThrottlingException",
        "Rate exceeded",
    );
    // Without its tags a permission set cannot be stated exactly either.
    aws.fail(
        store.instance.tags(&untagged),
        "AccessDeniedException",
        "User is not authorized to perform: sso:ListTagsForResource",
    );
    let result = scan(&aws, &options(&[REGION])).unwrap();

    let failed: Vec<(&str, &str)> = our_unread(&result)
        .iter()
        .map(|unread| {
            (
                unread.call.split(' ').nth(1).unwrap_or_default(),
                unread.code.as_str(),
            )
        })
        .collect();
    assert_eq!(
        failed,
        [
            (
                "list-managed-policies-in-permission-set",
                "AccessDeniedException"
            ),
            (
                "get-permissions-boundary-for-permission-set",
                "ThrottlingException"
            ),
            ("list-tags-for-resource", "AccessDeniedException"),
        ]
    );
    assert_misfit(
        &result,
        "sso:permission-set",
        "Untagged",
        "could not be read",
    );
    assert_misfit(&result, "sso:permission-set", "Hidden", "could not be read");
    assert_misfit(
        &result,
        "sso:account-assignment",
        "Hidden for",
        "permission set does not fit",
    );
    assert_adopted(&result, "sso:permission-set", "Seen");
    assert_adopted(&result, "sso:account-assignment", "Seen for");
    // Nothing of an unread permission set is taken for an import.
    for kind in [
        "sso:managed-policy-attachment",
        "sso:customer-managed-policy-attachment",
        "sso:permission-set-inline-policy",
        "sso:permissions-boundary-attachment",
    ] {
        assert_eq!(counts(&result, kind).0, 0, "{kind}");
    }
}

#[test]
fn assignments_do_not_depend_on_the_groups_being_readable() {
    let mut store = Store::new(MANAGEMENT, REGION);
    store.group("g-1", "Admins", "", false);
    store
        .set("Access", "Some access")
        .assign(MEMBER, "GROUP", "g-1");
    let mut aws = org().build();
    store.install(&mut aws);
    aws.fail(
        store.instance.store("list-groups"),
        "AccessDeniedException",
        "User is not authorized to perform: identitystore:ListGroups",
    );
    let result = scan(&aws, &options(&[REGION])).unwrap();

    let unread = our_unread(&result);
    assert_eq!(unread.len(), 1, "{:?}", result.unread);
    assert!(unread[0].call.starts_with("identitystore list-groups"));
    assert_eq!(counts(&result, "identitystore:group"), (0, 0, 0));
    assert_adopted(&result, "sso:permission-set", "Access");
    // Named by the id alone, since the group's name could not be read.
    assert_adopted(&result, "sso:account-assignment", "Access for g-1");
    assert_eq!(
        entry(
            &identity_center(&result)["permissionSets"],
            "name",
            "Access",
        )["assignments"],
        json!([{ "accountId": MEMBER, "principal": { "type": "GROUP", "id": "g-1" } }])
    );
}

#[test]
fn a_recorded_scan_replays_to_the_same_manifest() {
    use crate::commands::scan::aws::ReplayAws;
    let dir = std::env::temp_dir().join(format!("hops-scan-idc-{}", uuid::Uuid::new_v4()));
    let mut aws: MemoryAws = synth::acme();
    demo(&mut aws);
    aws.dump(&dir).unwrap();
    let replayed = scan(&ReplayAws::new(dir.clone()), &options(synth::DEMO_REGIONS)).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    assert!(our_unread(&replayed).is_empty(), "{:?}", replayed.unread);
    assert_eq!(
        identity_center(&replayed),
        identity_center(&acme(synth::DEMO_REGIONS))
    );
}
