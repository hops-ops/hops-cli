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

    // The identity provider's Auditors group is listed because access is
    // assigned to it; Marketing and the unquotable name are not.
    assert_eq!(
        spec["groups"],
        json!([
            {
                "name": "auditors",
                "displayName": "Auditors",
                "description": "Internal audit",
                "externalName": "94a8f4c8-1003-7041-a3b2-6f0d1c2e3a03",
                "managementPolicies": ["Observe"],
            },
            {
                "name": "developers",
                "displayName": "Developers",
                "externalName": "94a8f4c8-1002-7041-a3b2-6f0d1c2e3a02",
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
            "alice@acme.example",
            "bob@acme.example",
            "erin@acme.example"
        ]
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
            "groups": ["developers", "platform-admins"],
            "groupMembershipExternalNames": {
                "platform-admins": "e4f8b4a8-3001-70c4-9d2e-7a9b1c3d5e01",
                "developers": "e4f8b4a8-3002-70c4-9d2e-7a9b1c3d5e02",
            },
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
        ["AdministratorAccess", "DeveloperAccess", "ReadOnlyAccess"]
    );
    // Foundation accounts by name; the management account and the account
    // under the root, which the Foundation does not hold, by id.
    assert_eq!(
        entry(&spec["permissionSets"], "name", "AdministratorAccess"),
        &json!({
            "name": "AdministratorAccess",
            "description": "Full administrator access",
            "sessionDuration": "PT4H",
            "externalName": "arn:aws:sso:::permissionSet/ssoins-7223a1b2c3d4e5f6/ps-0000000000000001,arn:aws:sso:::instance/ssoins-7223a1b2c3d4e5f6",
            "managementPolicies": ["Observe"],
            "assignmentManagementPolicies": ["Observe"],
            "managedPolicies": ["arn:aws:iam::aws:policy/AdministratorAccess"],
            "assignToAccounts": ["111111111111", "131313131313", "log-archive", "network"],
            "assignToGroups": ["platform-admins"],
        })
    );
    let developer = entry(&spec["permissionSets"], "name", "DeveloperAccess");
    assert_eq!(developer["sessionDuration"], "PT1H");
    assert_eq!(
        developer["customerManagedPolicies"],
        json!([{ "name": "DeveloperGuardrails", "path": "/acme/" }])
    );
    assert_eq!(
        developer["assignToAccounts"],
        json!(["storefront-staging", "dev"])
    );
    assert_eq!(developer["assignToGroups"], json!(["developers"]));
    assert_eq!(developer["assignToUsers"], json!(["bob@acme.example"]));

    let read_only = entry(&spec["permissionSets"], "name", "ReadOnlyAccess");
    assert_eq!(
        read_only["assignToAccounts"],
        json!(["log-archive", "audit", "storefront-prod", "data-prod"])
    );
    assert_eq!(read_only["assignToGroups"], json!(["auditors"]));
    assert!(read_only.get("assignToUsers").is_none());
    let policy: Value = serde_json::from_str(read_only["inlinePolicy"].as_str().unwrap()).unwrap();
    assert_eq!(policy["Statement"][0]["Sid"], "NoSecrets");
}

#[test]
fn demo_instance_accounts_for_every_resource_once() {
    let result = acme(synth::DEMO_REGIONS);
    assert!(our_errors(&result).is_empty(), "{:?}", result.ledger.errors);
    assert_eq!(ours(&result).len(), 40);
    assert_eq!(counts(&result, "sso:instance"), (1, 0, 0));
    assert_eq!(counts(&result, "identitystore:group"), (3, 1, 1));
    assert_eq!(counts(&result, "identitystore:user"), (3, 1, 1));
    assert_eq!(counts(&result, "identitystore:group-membership"), (4, 2, 1));
    assert_eq!(counts(&result, "sso:permission-set"), (3, 3, 0));
    assert_eq!(counts(&result, "sso:account-assignment"), (12, 4, 0));

    assert_out_of_scope(
        &result,
        "identitystore:group",
        "Marketing",
        "external identity provider",
    );
    assert_misfit(
        &result,
        "identitystore:group",
        "Ops: On-Call",
        "without quotes",
    );
    assert_out_of_scope(
        &result,
        "identitystore:user",
        "carol",
        "external identity provider",
    );
    assert_misfit(
        &result,
        "identitystore:user",
        "dave",
        "primary work address",
    );
    assert_adopted(&result, "identitystore:user", "erin");

    assert_out_of_scope(
        &result,
        "identitystore:group-membership",
        "carol",
        "owns the group's members",
    );
    assert_misfit(
        &result,
        "identitystore:group-membership",
        "dave",
        "not a user in the Foundation",
    );
    assert_misfit(
        &result,
        "identitystore:group-membership",
        "Ops: On-Call",
        "group is not in the Foundation",
    );
    assert_adopted(&result, "identitystore:group-membership", "erin");

    assert_misfit(&result, "sso:permission-set", "Billing", "no description");
    assert_misfit(
        &result,
        "sso:permission-set",
        "SandboxAdmin",
        "permissions boundary",
    );
    assert_misfit(&result, "sso:permission-set", "CostExplorer", "relay state");
    assert_misfit(
        &result,
        "sso:account-assignment",
        "Billing for",
        "permission set does not fit",
    );
    assert_misfit(
        &result,
        "sso:account-assignment",
        "SandboxAdmin for",
        "permission set does not fit",
    );
    assert_misfit(
        &result,
        "sso:account-assignment",
        "6f0d1c2e3a99",
        "not found in the identity store",
    );
    assert_misfit(
        &result,
        "sso:account-assignment",
        "ReadOnlyAccess for bob",
        "outside the largest such grid",
    );
}

/// The existing `demo_organization_maps_to_an_observe_only_foundation` scans
/// without a region list; with this domain's answers wired in it must still
/// read everything.
#[test]
fn demo_instance_is_found_without_a_region_list() {
    let result = acme(&[]);
    assert!(our_unread(&result).is_empty(), "{:?}", result.unread);
    assert_eq!(ours(&result).len(), 40);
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
    assert_eq!(counts(&result, "sso:instance"), (1, 1, 0));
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
    assert_eq!(counts(&result, "sso:instance"), (1, 0, 0));
    assert_eq!(identity_center(&result)["region"], REGION);
}

#[test]
fn an_identity_providers_principals_stay_out_unless_access_refers_to_them() {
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

    assert_adopted(&result, "identitystore:group", "Assigned");
    assert_out_of_scope(
        &result,
        "identitystore:group",
        "Idle",
        "external identity provider",
    );
    assert_adopted(&result, "identitystore:user", "assigned");
    assert_adopted(&result, "identitystore:user", "member");
    assert_out_of_scope(
        &result,
        "identitystore:user",
        "idle",
        "external identity provider",
    );
    // A membership of a local group is AWS's own; one of the provider's group is not.
    assert_adopted(&result, "identitystore:group-membership", "member in Local");
    assert_out_of_scope(
        &result,
        "identitystore:group-membership",
        "idle in Assigned",
        "owns the group's members",
    );
    assert_eq!(counts(&result, "sso:account-assignment"), (2, 0, 0));

    let spec = identity_center(&result);
    let set = entry(&spec["permissionSets"], "name", "Access");
    assert_eq!(set["assignToAccounts"], json!(["app"]));
    assert_eq!(set["assignToGroups"], json!(["assigned"]));
    assert_eq!(set["assignToUsers"], json!(["assigned"]));
    // Listed like every import: by id, observe-only.
    let group = entry(&spec["groups"], "name", "assigned");
    assert_eq!(group["externalName"], "g-assigned");
    assert_eq!(group["managementPolicies"], json!(["Observe"]));
}

#[test]
fn assignments_outside_the_largest_grid_do_not_fit() {
    let mut store = Store::new(MANAGEMENT, REGION);
    store.group("g-wide", "Wide", "", false);
    store.group("g-narrow", "Narrow", "", false);
    store.group("g-other", "Other", "", false);
    store
        .set("Access", "Some access")
        // Wide is everywhere; Narrow shares two of its three accounts.
        .assign("200000000001", "GROUP", "g-wide")
        .assign("200000000002", "GROUP", "g-wide")
        .assign("200000000003", "GROUP", "g-wide")
        .assign("200000000001", "GROUP", "g-narrow")
        .assign("200000000002", "GROUP", "g-narrow")
        .assign("200000000009", "GROUP", "g-other")
        // AWS repeating itself must not count an assignment twice.
        .assign("200000000001", "GROUP", "g-wide");
    let result = scan_store(&store);
    assert!(our_errors(&result).is_empty(), "{:?}", result.ledger.errors);

    let set = entry(
        &identity_center(&result)["permissionSets"],
        "name",
        "Access",
    );
    assert_eq!(
        set["assignToAccounts"],
        json!(["200000000001", "200000000002"])
    );
    assert_eq!(set["assignToGroups"], json!(["narrow", "wide"]));
    assert_eq!(counts(&result, "sso:account-assignment"), (4, 2, 0));
    let outside: Vec<&str> = ours(&result)
        .into_iter()
        .filter(|entry| matches!(entry.disposition, Disposition::Misfit { .. }))
        .map(|entry| entry.resource.id.as_str())
        .collect();
    assert_eq!(outside.len(), 2);
    assert!(
        outside[0].ends_with("/200000000003/GROUP/g-wide"),
        "{outside:?}"
    );
    assert!(
        outside[1].ends_with("/200000000009/GROUP/g-other"),
        "{outside:?}"
    );
}

#[test]
fn the_largest_grid_is_exact_for_a_grid_and_never_invents_an_assignment() {
    let accounts = |ids: &[&'static str]| ids.iter().copied().collect::<BTreeSet<_>>();
    assert_eq!(
        largest_grid::<&str>(&BTreeMap::new()),
        (BTreeSet::new(), BTreeSet::new())
    );

    let grid = BTreeMap::from([("a", accounts(&["1", "2"])), ("b", accounts(&["1", "2"]))]);
    assert_eq!(
        largest_grid(&grid),
        (accounts(&["1", "2"]), BTreeSet::from(["a", "b"]))
    );

    // One wide principal beats two narrow ones that share one account.
    let ragged = BTreeMap::from([
        ("a", accounts(&["1", "2", "3"])),
        ("b", accounts(&["1"])),
        ("c", accounts(&["1", "4"])),
    ]);
    let (kept_accounts, kept_principals) = largest_grid(&ragged);
    assert_eq!(kept_accounts.len() * kept_principals.len(), 3);
    for principal in &kept_principals {
        assert!(ragged[principal].is_superset(&kept_accounts));
    }
}

#[test]
fn values_the_templates_would_not_write_back_are_caught() {
    for fine in [
        "Platform Admins",
        "alice@acme.example",
        "arn:aws:sso:::instance/ssoins-7223a1b2c3d4e5f6",
        "PT1H",
        "/",
        "/acme/",
        "Développeurs",
        "2fa-admins",
        "Read-only access, for audits (no secrets)",
        "d-9067a1b2c3",
    ] {
        assert!(renders_unquoted(fine), "{fine}");
    }
    for mangled in [
        "",
        "Ops: On-Call",
        "ends with colon:",
        "has # a comment",
        "#hashtag",
        " leading space",
        "trailing space ",
        "two\nlines",
        "- dash item",
        "[bracket]",
        "{brace}",
        "*alias",
        "&anchor",
        "!tag",
        "'quoted'",
        "\"quoted\"",
        "@handle",
        "| pipe",
        "> fold",
        "true",
        "null",
        "~",
        "Yes",
        "off",
        "123",
        "1.5",
        "1_000",
        "12:30",
        "2024-01-01",
        "0x1F",
    ] {
        assert!(!renders_unquoted(mangled), "{mangled:?}");
    }

    assert_eq!(slug("Admin_Access", "-"), "admin-access");
    assert_eq!(slug("a.b@x.com", ""), "abxcom");
    assert!(label("alice-acme-example"));
    assert!(!label("-svc"));
    assert!(!label("svc-"));
    assert!(!label(""));
    assert!(!label(&"a".repeat(64)));
}

#[test]
fn names_that_become_the_same_kubernetes_name_do_not_fit_twice() {
    let mut store = Store::new(MANAGEMENT, REGION);
    // Different user names, the same once other characters become dashes.
    store.user("u-1", "a.b@x.example", "A", "B", false);
    store.user("u-2", "a_b@x.example", "A", "B", false);
    // The same once other characters are dropped (the assignment's name).
    store.user("u-3", "ab@x.example", "A", "B", false);
    store.user("u-4", "_svc", "S", "Vc", false);
    // Two groups with one display name still get two names, and a name that
    // would shorten to something YAML reads as a boolean or a number is kept
    // text. (A display name that is itself `On` cannot be written at all.)
    store.group("g-1aaaaa", "Admins", "", false);
    store.group("g-2bbbbb", "admins", "", false);
    store.group("g-3ccccc", "On!", "", false);
    store.group("g-4ddddd", "(2024)", "", false);
    store.group("g-5eeeee", "On", "", false);
    store.set("Admin-Access", "First");
    store.set("Admin_Access", "Second");
    store.set("_hidden", "Starts with an underscore");
    let result = scan_store(&store);

    assert_eq!(counts(&result, "identitystore:user"), (1, 3, 0));
    assert_adopted(&result, "identitystore:user", "a.b@x.example");
    assert_misfit(
        &result,
        "identitystore:user",
        "a_b@x.example",
        "same Kubernetes name",
    );
    assert_misfit(
        &result,
        "identitystore:user",
        "ab@x.example",
        "same Kubernetes name",
    );
    assert_misfit(
        &result,
        "identitystore:user",
        "_svc",
        "does not make a Kubernetes name",
    );

    let groups: Vec<&str> = identity_center(&result)["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|group| group["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        groups,
        ["group-2024", "admins", "group-on", "admins-2bbbbb"]
    );
    assert_eq!(counts(&result, "identitystore:group"), (4, 1, 0));

    assert_eq!(counts(&result, "sso:permission-set"), (1, 2, 0));
    assert_adopted(&result, "sso:permission-set", "Admin-Access");
    assert_misfit(
        &result,
        "sso:permission-set",
        "Admin_Access",
        "same Kubernetes name",
    );
    assert_misfit(
        &result,
        "sso:permission-set",
        "_hidden",
        "does not make a Kubernetes name",
    );
}

#[test]
fn users_the_package_would_write_differently_do_not_fit() {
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
    // No family name is fine: the package leaves it out too.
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
        "no-name",
        json!({ "DisplayName": "No Name", "Emails": work }),
    ));
    store.raw_user(user(
        "u-4",
        "no-email",
        json!({ "DisplayName": "No Email", "Name": { "GivenName": "Nia" } }),
    ));
    store.raw_user(user(
        "u-5",
        "home-email",
        json!({
            "DisplayName": "Home Email", "Name": { "GivenName": "H" },
            "Emails": [{ "Value": "x@example.com", "Type": "home", "Primary": true }],
        }),
    ));
    store.raw_user(user(
        "u-6",
        "colon",
        json!({ "DisplayName": "Dr: Colon", "Name": { "GivenName": "D" }, "Emails": work }),
    ));
    let result = scan_store(&store);

    assert_eq!(counts(&result, "identitystore:user"), (1, 5, 0));
    assert_eq!(
        identity_center(&result)["users"],
        json!([{
            "username": "mononym",
            "email": "x@example.com",
            "displayName": "Cher",
            "firstName": "Cher",
            "externalName": "u-1",
            "managementPolicies": ["Observe"],
        }])
    );
    assert_misfit(
        &result,
        "identitystore:user",
        "no-display",
        "no display name",
    );
    assert_misfit(&result, "identitystore:user", "no-name", "no given name");
    assert_misfit(
        &result,
        "identitystore:user",
        "no-email",
        "no email address",
    );
    assert_misfit(&result, "identitystore:user", "home-email", "type \"home\"");
    assert_misfit(&result, "identitystore:user", "colon", "without quotes");
}

#[test]
fn permission_set_shapes_the_package_cannot_write_do_not_fit() {
    let mut store = Store::new(MANAGEMENT, REGION);
    store.set("Colon", "Admin: everything");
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
        .set(
            "Fine",
            "Two policies, a customer managed one and a padded inline policy",
        )
        .managed("arn:aws:iam::aws:policy/job-function/ViewOnlyAccess")
        .managed("arn:aws:iam::aws:policy/ReadOnlyAccess")
        .customer("Guardrails", "/")
        .inline("  \n  {\"Version\": \"2012-10-17\", \"Statement\": []}\n\n");
    let result = scan_store(&store);

    assert_eq!(counts(&result, "sso:permission-set"), (1, 3, 0));
    assert_misfit(&result, "sso:permission-set", "Colon", "without quotes");
    assert_misfit(
        &result,
        "sso:permission-set",
        "TwoPaths",
        "no name of its own",
    );
    assert_misfit(
        &result,
        "sso:permission-set",
        "TwoSpellings",
        "no name of its own",
    );
    let fine = entry(&identity_center(&result)["permissionSets"], "name", "Fine");
    assert_eq!(
        fine["managedPolicies"],
        json!([
            "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess",
            "arn:aws:iam::aws:policy/ReadOnlyAccess",
        ])
    );
    assert_eq!(
        fine["inlinePolicy"],
        "{\"Version\": \"2012-10-17\", \"Statement\": []}"
    );
    assert!(fine.get("assignToAccounts").is_none());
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
    let result = scan(&aws, &options(&[REGION])).unwrap();

    let codes: Vec<&str> = our_unread(&result)
        .iter()
        .map(|unread| unread.code.as_str())
        .collect();
    assert_eq!(codes, ["AccessDeniedException", "ThrottlingException"]);
    assert_misfit(&result, "sso:permission-set", "Hidden", "could not be read");
    assert_misfit(
        &result,
        "sso:account-assignment",
        "Hidden for",
        "permission set does not fit",
    );
    assert_adopted(&result, "sso:permission-set", "Seen");
    assert_adopted(&result, "sso:account-assignment", "Seen for");
}

#[test]
fn unreadable_groups_leave_their_assignments_unplaced_not_lost() {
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
    assert_misfit(
        &result,
        "sso:account-assignment",
        "Access for g-1",
        "not found in the identity store",
    );
    let set = entry(
        &identity_center(&result)["permissionSets"],
        "name",
        "Access",
    );
    assert!(set.get("assignToAccounts").is_none());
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
