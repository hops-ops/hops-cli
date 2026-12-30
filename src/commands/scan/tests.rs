use super::aws::{ensure_read_only, parse_cli_error, AwsCall, AwsError, AwsReader, MemoryAws, ReplayAws};
use super::core::{dns_label, Ctx, Disposition, Names};
use super::synth::{self, OrgBuilder};
use super::{domains, report, scan, scan_with, write_output, ScanOptions, ScanResult};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

fn options() -> ScanOptions<'static> {
    ScanOptions {
        only: Vec::new(),
        name: "acme",
        namespace: "default",
        provider_config: "default",
        // Same regions, in the same order, as `hops scan --demo` uses.
        regions: synth::DEMO_REGIONS.iter().map(|region| region.to_string()).collect(),
    }
}

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hops-scan-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn foundation(result: &ScanResult) -> &Value {
    &result
        .manifests
        .iter()
        .find(|manifest| manifest.document["kind"] == "Foundation")
        .expect("a Foundation manifest")
        .document
}

fn disposition<'r>(result: &'r ScanResult, id: &str) -> &'r Disposition {
    &result
        .ledger
        .entries
        .iter()
        .find(|entry| entry.resource.id == id)
        .unwrap_or_else(|| panic!("no ledger entry for {id}"))
        .disposition
}

#[test]
fn every_registered_operation_is_read_only() {
    for (service, operation) in domains::operations() {
        ensure_read_only(service, operation)
            .unwrap_or_else(|error| panic!("{service} {operation}: {error}"));
    }
}

#[test]
fn writes_and_secret_reads_are_refused() {
    for (service, operation) in [
        ("ec2", "delete-vpc"),
        ("organizations", "create-account"),
        ("organizations", "move-account"),
        ("iam", "put-role-policy"),
        ("sts", "assume-role"),
        ("secretsmanager", "get-secret-value"),
        ("ssm", "get-parameter"),
        ("s3api", "get-object"),
        // Read-only by name, but no domain registered it.
        ("ec2", "describe-instances-nobody-registered"),
    ] {
        let error = ensure_read_only(service, operation).expect_err(operation);
        assert_eq!(error.code, "NotReadOnly", "{service} {operation}");
    }
}

#[test]
fn a_reader_refuses_before_looking_up_an_answer() {
    let mut aws = MemoryAws::default();
    aws.answer(AwsCall::new("ec2", "delete-vpc"), json!({}));
    let error = aws.call(&AwsCall::new("ec2", "delete-vpc")).unwrap_err();
    assert_eq!(error.code, "NotReadOnly");
}

#[test]
fn demo_organization_maps_to_an_observe_only_foundation() {
    let result = scan(&synth::acme(), &options()).unwrap();
    // The demo has one account (Legacy App) whose role may not read the
    // security services; nothing else goes unread.
    assert!(
        result.unread.iter().all(|unread| unread.call.contains("[account 131313131313]")),
        "{:?}",
        result.unread
    );
    assert!(result.ledger.errors.is_empty(), "{:?}", result.ledger.errors);

    let spec = &foundation(&result)["spec"];
    assert_eq!(spec["managementPolicies"], json!(["Observe"]));
    assert_eq!(spec["organization"]["externalName"], "o-acme0demo1");
    assert_eq!(
        spec["organization"],
        json!({
            "externalName": "o-acme0demo1",
            "managementPolicies": ["Observe"],
            "featureSet": "ALL",
            "enabledPolicyTypes": ["SERVICE_CONTROL_POLICY"],
            "awsServiceAccessPrincipals":
                ["cloudtrail.amazonaws.com", "ipam.amazonaws.com", "ram.amazonaws.com", "sso.amazonaws.com"],
        })
    );

    // Parents come before children. The OU with a space has a key of its
    // own; the one nested too deep to name is left out.
    let paths: Vec<&str> = spec["organizationalUnits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|unit| unit["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        paths,
        [
            "Security",
            "Infrastructure",
            "Workloads",
            "Sandbox-Area",
            "Mergers-and-Acquisitions",
            "Workloads/Prod",
            "Workloads/NonProd",
            "Mergers-and-Acquisitions/Northwind-Traders-International",
            "Mergers-and-Acquisitions/Northwind-Traders-International/Europe-Middle-East-and-Africa",
            "Mergers-and-Acquisitions/Northwind-Traders-International/Europe-Middle-East-and-Africa/Legacy-Line-of-Business-Applications",
        ]
    );
    assert_eq!(
        spec["organizationalUnits"][3],
        json!({
            "path": "Sandbox-Area",
            "externalName": "ou-demo-sandbox",
            "forProvider": { "name": "Sandbox Area", "tags": {} },
        })
    );
    // A unit states its tags, and that it has none.
    assert_eq!(
        spec["organizationalUnits"][0],
        json!({ "path": "Security", "externalName": "ou-demo-security", "forProvider": { "tags": {} } })
    );
    assert_eq!(spec["organizationalUnits"][2]["forProvider"], json!({ "tags": { "Owner": "Team: Platform" } }));

    // An account's name is a key; its name and tags in AWS are stated.
    let accounts = spec["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 9);
    let account = |id: &str| accounts.iter().find(|account| account["externalName"] == id).unwrap();
    assert_eq!(
        account("666666666666"),
        &json!({
            "name": "storefront-prod",
            "email": "aws+store-prod@acme.example",
            "ou": "Workloads/Prod",
            "externalName": "666666666666",
            "forProvider": {
                "name": "Storefront Prod",
                "tags": { "CostCenter": "1234", "Owner": "Team: Payments" },
            },
        })
    );
    assert_eq!(account("222222222222")["forProvider"], json!({ "name": "Log Archive", "tags": {} }));
    assert_eq!(account("121212121212")["ou"], "Sandbox-Area");

    // An account of the Foundation by its key, any other by its id.
    assert_eq!(
        spec["delegatedAdministrators"],
        json!([
            { "servicePrincipal": "cloudtrail.amazonaws.com", "accountId": "141414141414" },
            { "servicePrincipal": "ipam.amazonaws.com", "account": "network" },
            { "servicePrincipal": "sso.amazonaws.com", "account": "sandbox" },
        ])
    );

    // One account joined by invitation and has no access role: the report says so.
    let note = "1 of the member accounts has no role named `OrganizationAccountAccessRole`: 131313131313 (Legacy App). The ProviderConfig the Foundation creates";
    assert_eq!(result.notes.len(), 1);
    assert!(result.notes[0].starts_with(note), "{:?}", result.notes);
    assert!(report::markdown(&result).contains(&format!("\n## Notes\n\nWhat to know before applying the generated manifests that is not the fate of one resource.\n\n- {note}")));
    assert_eq!(report::json(&result)["notes"], json!(result.notes));
}

/// Every `...ProviderConfigRef` in a document: (where, name, kind).
fn provider_config_refs(value: &Value, at: &str, found: &mut Vec<(String, String, String)>) {
    match value {
        Value::Object(fields) => {
            for (key, value) in fields {
                let at = format!("{at}.{key}");
                if key.to_lowercase().ends_with("providerconfigref") {
                    let text = |field: &str| value[field].as_str().unwrap_or("(not stated)").to_string();
                    found.push((at.clone(), text("name"), text("kind")));
                }
                provider_config_refs(value, &at, found);
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                provider_config_refs(item, &format!("{at}[{index}]"), found);
            }
        }
        _ => {}
    }
}

#[test]
fn every_provider_config_a_file_names_is_made_in_its_namespace_or_asked_for() {
    for namespace in ["platform", "default"] {
        let result = scan(&synth::acme(), &ScanOptions { namespace, ..options() }).unwrap();
        let readme = super::readme::markdown(&result);
        let spec = &foundation(&result)["spec"];

        // Stated, whatever the namespace: the package's own choice is `default`.
        assert_eq!(spec["memberAccountsProviderConfigs"], json!({ "enabled": true, "namespace": namespace }));
        assert_eq!(spec["kubernetesProviderConfigRef"], json!({ "name": "default", "kind": "ProviderConfig" }));
        // What the Foundation makes: one provider config per account, named after its key.
        let made: Vec<&str> = spec["accounts"].as_array().unwrap().iter().map(|account| account["name"].as_str().unwrap()).collect();
        assert_eq!(made.len(), 9);
        // What the README asks the reader for, and where.
        let asked_aws = "- An AWS provider config named `default` with credentials for the management account `111111111111`";
        let asked_kubernetes = format!("- A Kubernetes provider config named `default` in the namespace `{namespace}`, allowed to create AWS provider configs in `{namespace}`");
        assert!(readme.contains(asked_aws) && readme.contains(&asked_kubernetes), "{readme}");
        assert!(readme.contains(&format!("looks for it in its own namespace: what is asked for above has to be in `{namespace}`.")), "{readme}");
        assert!(readme.contains(&format!("It makes them in the namespace `{namespace}` (`spec.memberAccountsProviderConfigs.namespace` of `foundation/acme.yaml`)")), "{readme}");
        assert!(!readme.contains("Check before you apply"));

        let (mut by_member, mut by_own) = (0, 0);
        for manifest in &result.manifests {
            // A namespaced resource finds a provider config in its own namespace only.
            assert_eq!(manifest.document["metadata"]["namespace"], namespace, "{}", manifest.path);
            let mut refs = Vec::new();
            provider_config_refs(&manifest.document, "", &mut refs);
            assert!(!refs.is_empty(), "{} names no provider config", manifest.path);
            for (at, name, kind) in refs {
                let place = format!("{}{at}", manifest.path);
                // Namespaced, so the namespace above decides where it is looked for.
                assert_eq!(kind, "ProviderConfig", "{place}");
                if at == ".spec.kubernetesProviderConfigRef" {
                    assert_eq!(name, "default", "{place}");
                } else if made.contains(&name.as_str()) {
                    by_member += 1;
                } else {
                    // Not one the Foundation makes: the one the README asks for.
                    assert_eq!(name, "default", "{place}");
                    by_own += 1;
                }
            }
        }
        // Other files and parts of the Foundation itself (IPAM, RAM shares) are in member accounts.
        assert!(by_member > 10 && by_own >= 1, "{by_member} {by_own}");
    }
}

#[test]
fn a_scan_with_nothing_to_note_has_no_notes_section() {
    let result = organization_of(&one_member().build());
    assert!(result.notes.is_empty());
    assert!(!report::markdown(&result).contains("## Notes"));
    assert_eq!(report::json(&result)["notes"], json!([]));
}

#[test]
fn a_scan_run_with_another_role_than_the_provider_configs_assume_is_noted() {
    use domains::organization::member_role_note;
    let org = organization_of(&one_member().build()).inventory.organization;
    let note = member_role_note(Some("ReadOnlyScan"), &org).unwrap();
    assert!(note.starts_with("The scan read the member accounts through the role `ReadOnlyScan`. The ProviderConfig the Foundation creates for a member account assumes the role `OrganizationAccountAccessRole` and no other"), "{note}");
    // The same role, or no role at all (profiles, a replay, the demo): nothing to say.
    assert_eq!(member_role_note(Some("OrganizationAccountAccessRole"), &org), None);
    assert_eq!(member_role_note(None, &org), None);
    // No member account, no provider config to assume anything.
    let alone = organization_of(&OrgBuilder::new("o-test", "100000000001").build()).inventory.organization;
    assert_eq!(member_role_note(Some("ReadOnlyScan"), &alone), None);
}

#[test]
fn the_report_counts_each_operation_the_scan_can_make_once() {
    let all: Vec<(&str, &str)> = domains::operations().collect();
    let distinct: std::collections::BTreeSet<(&str, &str)> = all.iter().copied().collect();
    // Domains share operations (two read `ec2 describe-vpcs`), so the
    // registrations are more than the operations.
    assert!(distinct.len() < all.len());
    let markdown = report::markdown(&organization_of(&one_member().build()));
    assert!(markdown.contains(&format!("It is able to make {} AWS operations, all of them reads", distinct.len())), "{markdown}");
}

#[test]
fn every_resource_is_accounted_for_once_with_a_reason() {
    let result = scan(&synth::acme(), &options()).unwrap();
    // Organization kinds only; other domains test their own resources.
    // 1 organization + 11 units + 12 accounts + 3 delegations + 3 policies,
    // one of them attached to the root
    let mut counts = (0, 0, 0);
    for entry in &result.ledger.entries {
        if entry.resource.kind.starts_with("organizations:") {
            match entry.disposition {
                Disposition::Adopted { .. } => counts.0 += 1,
                Disposition::Misfit { .. } => counts.1 += 1,
                Disposition::OutOfScope { .. } => counts.2 += 1,
            }
        }
    }
    assert_eq!(counts, (23, 5, 3));

    assert!(matches!(disposition(&result, "111111111111"), Disposition::OutOfScope { .. }));
    assert!(matches!(disposition(&result, "141414141414"), Disposition::OutOfScope { .. }));
    assert!(matches!(disposition(&result, "p-FullAWSAccess"), Disposition::OutOfScope { .. }));
    for id in ["ou-demo-sandbox", "121212121212", "ou-demo-lob", "141414141414/cloudtrail.amazonaws.com"] {
        assert!(matches!(disposition(&result, id), Disposition::Adopted { .. }), "{id}");
    }
    for (id, fragment) in [
        ("ou-demo-awaiting", "nested too deep, under names too long, to be written: even with its id for a key, the Organization package would give a Kubernetes object for it a name of 284 characters, and a name holds 253"),
        ("131313131313", "organizational unit does not fit"),
        ("p-demo0001", "no resource for an organization policy"),
        ("p-demo0002", "no resource for an organization policy"),
        ("r-demo:p-demo0001", "attached to the root or to an organizational unit"),
    ] {
        match disposition(&result, id) {
            Disposition::Misfit { reason } => assert!(reason.contains(fragment), "{id}: {reason}"),
            other => panic!("{id} should be a misfit, got {other:?}"),
        }
    }
}

#[test]
fn an_account_directly_under_the_root_is_adopted_without_an_ou() {
    let mut org = OrgBuilder::new("o-test", "100000000001");
    let root = org.root();
    let unit = org.unit(&root, "ou-apps", "Apps");
    org.account(&unit, "100000000002", "App", "app@example.com", "ACTIVE");
    org.account(&root, "100000000003", "Production", "prod@example.com", "ACTIVE");
    let result = scan(&org.build(), &options()).unwrap();

    assert!(matches!(disposition(&result, "100000000003"), Disposition::Adopted { .. }));
    let accounts = foundation(&result)["spec"]["accounts"].as_array().unwrap().clone();
    let production = accounts.iter().find(|account| account["name"] == "production").unwrap();
    assert_eq!(production["externalName"], "100000000003");
    assert_eq!(production["email"], "prod@example.com");
    assert!(production.get("ou").is_none(), "{production}");
    // The management account also sits under the root and stays out.
    assert!(matches!(disposition(&result, "100000000001"), Disposition::OutOfScope { .. }));
    assert!(!accounts.iter().any(|account| account["externalName"] == "100000000001"));
}

#[test]
fn a_unit_whose_name_cannot_be_a_key_gets_one_and_states_its_name() {
    let mut org = OrgBuilder::new("o-test", "100000000001");
    let root = org.root();
    let odd = org.unit(&root, "ou-odd", "Odd_Name");
    let child = org.unit(&odd, "ou-child", "Fine");
    org.unit(&child, "ou-eu", "Prod: EU");
    org.unit(&root, "ou-ab12-cdef", "???");
    org.account(&child, "100000000002", "App", "app@example.com", "ACTIVE");
    let result = scan(&org.build(), &options()).unwrap();

    let spec = &foundation(&result)["spec"];
    assert_eq!(
        spec["organizationalUnits"],
        json!([
            { "path": "Odd-Name", "externalName": "ou-odd", "forProvider": { "name": "Odd_Name", "tags": {} } },
            // Nothing in the name can be a key: the id is one.
            { "path": "ou-ab12-cdef", "externalName": "ou-ab12-cdef", "forProvider": { "name": "???", "tags": {} } },
            // Its own name is its key, so the package's default name is right.
            { "path": "Odd-Name/Fine", "externalName": "ou-child", "forProvider": { "tags": {} } },
            { "path": "Odd-Name/Fine/Prod-EU", "externalName": "ou-eu", "forProvider": { "name": "Prod: EU", "tags": {} } },
        ])
    );
    assert_eq!(spec["accounts"][0]["ou"], "Odd-Name/Fine");
    assert_eq!(result.ledger.counts().1, 0);
}

/// A scan of the organization alone: no other domain reads.
fn organization_of(aws: &MemoryAws) -> ScanResult {
    let options = ScanOptions {
        only: vec!["organization alone".to_string()],
        ..options()
    };
    scan(aws, &options).unwrap()
}

fn tags_of(id: &str) -> AwsCall {
    AwsCall::new("organizations", "list-tags-for-resource").arg("--resource-id", id)
}

fn reason<'r>(result: &'r ScanResult, id: &str) -> &'r str {
    match disposition(result, id) {
        Disposition::Misfit { reason } | Disposition::OutOfScope { reason } => reason,
        other => panic!("{id} should have a reason, got {other:?}"),
    }
}

/// A management account and one member, App, in the unit Apps.
fn one_member() -> OrgBuilder {
    let mut org = OrgBuilder::new("o-test", "100000000001");
    let root = org.root();
    let unit = org.unit(&root, "ou-apps", "Apps");
    org.account(&unit, "100000000002", "App", "app@example.com", "ACTIVE");
    org
}

#[test]
fn a_made_up_organization_answers_every_read_of_the_organization() {
    // Not quiet: a read without an answer would show up as unread.
    for mut aws in [synth::acme(), one_member().build()] {
        aws.quiet = false;
        let result = organization_of(&aws);
        assert!(result.unread.is_empty(), "{:?}", result.unread);
        assert!(result.ledger.errors.is_empty(), "{:?}", result.ledger.errors);
    }
}

#[test]
fn tags_are_stated_as_they_are_without_the_ones_nobody_can_state() {
    let mut org = one_member();
    for id in ["ou-apps", "100000000002"] {
        org.tag(id, "Owner", "Team: Apps");
        org.tag(id, "empty", "");
        org.tag(id, "aws:cloudformation:stack-name", "StackSet-accounts");
        org.tag(id, "crossplane-kind", "account.organizations.aws.m.upbound.io");
        org.tag(id, "crossplane-name", "app");
        org.tag(id, "crossplane-providerconfig", "default");
    }
    let result = organization_of(&org.build());
    let spec = &foundation(&result)["spec"];
    let stated = json!({ "Owner": "Team: Apps", "empty": "" });
    assert_eq!(spec["organizationalUnits"][0]["forProvider"], json!({ "tags": stated }));
    assert_eq!(spec["accounts"][0]["forProvider"], json!({ "name": "App", "tags": stated }));
    // The inventory keeps what AWS has.
    assert_eq!(result.inventory.organization.units[0].tags.as_ref().unwrap().len(), 6);
    assert_eq!(result.inventory.organization.accounts[1].tags.as_ref().unwrap().len(), 6);
    // No import is written for the management account, so its tags are not read.
    assert!(result.inventory.organization.accounts[0].tags.is_none());
}

#[test]
fn tags_that_could_not_be_read_are_left_out_not_written_as_none() {
    let mut org = one_member();
    let root = org.root();
    let other = org.unit(&root, "ou-other", "Other");
    org.account(&other, "100000000003", "Other", "other@example.com", "ACTIVE");
    let mut aws = org.build();
    aws.fail(tags_of("ou-apps"), "AccessDeniedException", "denied");
    aws.fail(tags_of("100000000002"), "ThrottlingException", "slow down");
    // An answer that is no list of tags is not "no tags" either.
    aws.answer(tags_of("ou-other"), json!({}));
    aws.answer(tags_of("100000000003"), json!({ "Tags": [{ "Key": "Owner" }] }));
    let result = organization_of(&aws);

    let spec = &foundation(&result)["spec"];
    for unit in spec["organizationalUnits"].as_array().unwrap() {
        assert!(unit.get("forProvider").is_none(), "{unit}");
    }
    assert_eq!(spec["accounts"][0]["forProvider"], json!({ "name": "App" }));
    assert_eq!(spec["accounts"][1]["forProvider"], json!({ "name": "Other" }));
    // Still imports, and each read is reported.
    for id in ["ou-apps", "ou-other", "100000000002", "100000000003"] {
        assert!(matches!(disposition(&result, id), Disposition::Adopted { .. }), "{id}");
    }
    let unread: Vec<(&str, &str)> = result.unread.iter().map(|unread| (unread.call.as_str(), unread.code.as_str())).collect();
    assert_eq!(
        unread,
        [
            ("organizations list-tags-for-resource --resource-id ou-apps", "AccessDeniedException"),
            ("organizations list-tags-for-resource --resource-id ou-other", "UnexpectedAnswer"),
            ("organizations list-tags-for-resource --resource-id 100000000002", "ThrottlingException"),
            ("organizations list-tags-for-resource --resource-id 100000000003", "UnexpectedAnswer"),
        ]
    );
}

#[test]
fn an_organization_states_that_no_policy_type_and_no_service_is_enabled() {
    let mut org = one_member();
    org.policy_types(&[]);
    let result = organization_of(&org.build());
    assert_eq!(
        foundation(&result)["spec"]["organization"],
        json!({
            "externalName": "o-test",
            "managementPolicies": ["Observe"],
            "featureSet": "ALL",
            "enabledPolicyTypes": [],
            "awsServiceAccessPrincipals": [],
        })
    );
    assert!(matches!(disposition(&result, "o-test"), Disposition::Adopted { .. }));
    assert!(result.inventory.organization.policies.is_empty());
}

#[test]
fn an_organization_whose_settings_could_not_be_read_is_not_adopted() {
    let mut aws = one_member().build();
    aws.fail(
        AwsCall::new("organizations", "list-aws-service-access-for-organization"),
        "AccessDeniedException",
        "denied",
    );
    let result = organization_of(&aws);
    let organization = &foundation(&result)["spec"]["organization"];
    // Left out: an empty list would say that no service has trusted access.
    assert!(organization.get("awsServiceAccessPrincipals").is_none(), "{organization}");
    assert_eq!(organization["enabledPolicyTypes"], json!(["SERVICE_CONTROL_POLICY"]));
    assert!(reason(&result, "o-test").contains("could not read its services with trusted access"));
    // What it holds is still imported.
    assert!(matches!(disposition(&result, "100000000002"), Disposition::Adopted { .. }));
}

#[test]
fn an_organization_that_holds_nothing_is_not_adopted() {
    // Only the management account: the Foundation would render no Organization.
    let result = organization_of(&OrgBuilder::new("o-test", "100000000001").build());
    assert!(reason(&result, "o-test").contains("renders an Organization only to hold one"));
    assert_eq!(result.ledger.counts(), (0, 1, 2));
    // Its id is still stated, so that nothing would ever create another.
    assert_eq!(foundation(&result)["spec"]["organization"]["externalName"], "o-test");

    // A delegated administrator is enough to hold.
    let mut org = OrgBuilder::new("o-test", "100000000001");
    let root = org.root();
    org.account(&root, "100000000002", "Closed", "closed@example.com", "SUSPENDED");
    org.delegate("100000000002", "guardduty.amazonaws.com");
    let result = organization_of(&org.build());
    assert!(matches!(disposition(&result, "o-test"), Disposition::Adopted { .. }));
    assert_eq!(
        foundation(&result)["spec"]["delegatedAdministrators"],
        json!([{ "servicePrincipal": "guardduty.amazonaws.com", "accountId": "100000000002" }])
    );
}

#[test]
fn account_keys_are_text_in_yaml_and_do_not_depend_on_the_listing_order() {
    let keys = |first: &str, second: &str| {
        let mut org = OrgBuilder::new("o-test", "100000000001");
        let root = org.root();
        for id in [first, second] {
            org.account(&root, id, "Prod", &format!("{id}@example.com"), "ACTIVE");
        }
        org.account(&root, "100000000004", "123456789012", "digits@example.com", "ACTIVE");
        org.account(&root, "100000000005", "No", "no@example.com", "ACTIVE");
        let result = organization_of(&org.build());
        let mut keys: Vec<(String, String, String)> = foundation(&result)["spec"]["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|account| {
                let text = |value: &Value| value.as_str().unwrap().to_string();
                (text(&account["externalName"]), text(&account["name"]), text(&account["forProvider"]["name"]))
            })
            .collect();
        keys.sort();
        keys
    };
    let expected = [
        ("100000000002", "prod", "Prod"),
        ("100000000003", "prod-000003", "Prod"),
        // Unquoted in a template these would be a number and a boolean.
        ("100000000004", "account-123456789012", "123456789012"),
        ("100000000005", "account-no", "No"),
    ]
    .map(|(id, key, name)| (id.to_string(), key.to_string(), name.to_string()));
    assert_eq!(keys("100000000002", "100000000003"), expected);
    assert_eq!(keys("100000000003", "100000000002"), expected);
}

#[test]
fn no_account_key_is_the_name_of_the_foundations_own_provider_config() {
    let keys = |provider_config: &'static str| {
        let mut org = OrgBuilder::new("o-test", "100000000001");
        let root = org.root();
        org.account(&root, "100000000002", "Default", "default@example.com", "ACTIVE");
        org.account(&root, "100000000003", "Shared", "shared@example.com", "ACTIVE");
        let options = ScanOptions {
            provider_config,
            only: vec!["organization alone".to_string()],
            ..options()
        };
        let result = scan(&org.build(), &options).unwrap();
        let accounts = foundation(&result)["spec"]["accounts"].as_array().unwrap().clone();
        let keys: Vec<String> = accounts.iter().map(|account| account["name"].as_str().unwrap().to_string()).collect();
        // The Foundation would name the account's ProviderConfig after its key.
        assert!(!keys.iter().any(|key| key == provider_config), "{keys:?}");
        keys
    };
    assert_eq!(keys("default"), ["default-000002", "shared"]);
    assert_eq!(keys("shared"), ["default", "shared-000003"]);
    assert_eq!(keys("management"), ["default", "shared"]);
    // Not a name an account key could be: nothing to keep free.
    assert_eq!(keys("Shared.Config"), ["default", "shared"]);
}

#[test]
fn units_whose_paths_would_render_one_resource_name_get_keys_that_do_not() {
    let units = |reversed: bool| {
        let mut org = OrgBuilder::new("o-test", "100000000001");
        let root = org.root();
        let mut top = vec![
            ("ou-1", "Workloads"),
            ("ou-2", "Workloads Prod"),
            ("ou-4", "workloads"),
            ("ou-5", "Trailing-"),
            ("ou-6", "Trailing"),
        ];
        if reversed {
            top.reverse();
        }
        for (id, name) in top {
            org.unit(&root, id, name);
        }
        org.unit("ou-1", "ou-3", "Prod");
        org.account("ou-3", "100000000002", "App", "app@example.com", "ACTIVE");
        let result = organization_of(&org.build());
        let spec = &foundation(&result)["spec"];
        assert_eq!(spec["accounts"][0]["ou"], "Workloads/Prod");
        let mut units: Vec<(String, String, String)> = spec["organizationalUnits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|unit| {
                let text = |value: &Value| value.as_str().unwrap_or("(the key)").to_string();
                (text(&unit["externalName"]), text(&unit["path"]), text(&unit["forProvider"]["name"]))
            })
            .collect();
        units.sort();
        units
    };
    let expected = [
        ("ou-1", "Workloads", "(the key)"),
        // A unit with a plain path keeps it: `ou-workloads-prod` is not
        // taken by the unit above it whose name had to change.
        ("ou-2", "Workloads-Prod-ou-2", "Workloads Prod"),
        ("ou-3", "Workloads/Prod", "(the key)"),
        // Of two plain names that differ only by case, the lower id keeps its own.
        ("ou-4", "workloads-ou-4", "workloads"),
        ("ou-5", "Trailing-ou-5", "Trailing-"),
        ("ou-6", "Trailing", "(the key)"),
    ]
    .map(|(id, path, name)| (id.to_string(), path.to_string(), name.to_string()));
    assert_eq!(units(false), expected);
    assert_eq!(units(true), expected);
}

#[test]
fn a_unit_nested_deep_is_keyed_by_its_id_until_no_name_can_hold_it() {
    let mut org = OrgBuilder::new("o-test", "100000000001");
    let mut parent = org.root();
    for depth in 1..=7 {
        parent = org.unit(&parent, &format!("ou-{depth}"), &"x".repeat(50));
    }
    org.account(&parent, "100000000002", "App", "app@example.com", "ACTIVE");
    let result = organization_of(&org.build());

    // The Organization package names the Usage that orders a unit's deletion
    // `delete-ou-<its path>-before-ou-<its parent's path>`: 253 characters
    // hold two levels of these names, and three more by their ids.
    let x = "x".repeat(50);
    let units = foundation(&result)["spec"]["organizationalUnits"].as_array().unwrap().clone();
    let paths: Vec<&str> = units.iter().map(|unit| unit["path"].as_str().unwrap()).collect();
    assert_eq!(
        paths,
        [
            x.clone(),
            format!("{x}/{x}"),
            format!("{x}/{x}/ou-3"),
            format!("{x}/{x}/ou-3/ou-4"),
            format!("{x}/{x}/ou-3/ou-4/ou-5"),
        ]
    );
    assert!(units[1]["forProvider"].get("name").is_none());
    assert_eq!(units[2]["forProvider"]["name"], x);
    assert!(reason(&result, "ou-6").contains("even with its id for a key, the Organization package would give a Kubernetes object for it a name of 258 characters"));
    assert_eq!(reason(&result, "ou-7"), "its parent organizational unit does not fit");
    assert_eq!(reason(&result, "100000000002"), "its organizational unit does not fit");
}

#[test]
fn a_unit_holds_accounts_only_if_their_usages_can_be_named() {
    // `delete-<account key>-before-<unit>` with the longest key there is,
    // 63 characters, leaves the unit's resource name 175.
    let mut org = OrgBuilder::new("o-test", "100000000001");
    let root = org.root();
    org.unit(&root, "ou-1", &"x".repeat(172));
    // One more, and by its name it does not fit; by its id it does.
    org.unit(&root, "ou-2", &"y".repeat(173));
    let result = organization_of(&org.build());
    let units = &foundation(&result)["spec"]["organizationalUnits"];
    assert_eq!(units[0]["path"], "x".repeat(172));
    assert_eq!(units[1]["path"], "ou-2");
}

#[test]
fn policies_and_what_they_are_attached_to_do_not_fit() {
    let mut aws = one_member().build();
    let policy = |id: &str, name: &str, aws_managed: bool| {
        json!({ "Id": id, "Arn": format!("arn:aws:organizations::100000000001:policy/o-test/service_control_policy/{id}"),
            "Name": name, "Description": "", "Type": "SERVICE_CONTROL_POLICY", "AwsManaged": aws_managed })
    };
    let targets = |id: &str| AwsCall::new("organizations", "list-targets-for-policy").arg("--policy-id", id);
    aws.answer(
        AwsCall::new("organizations", "list-policies").arg("--filter", "SERVICE_CONTROL_POLICY"),
        json!({ "Policies": [
            policy("p-unread", "unread", false),
            policy("p-guard", "guardrails", false),
            policy("p-FullAWSAccess", "FullAWSAccess", true),
        ]}),
    );
    aws.answer(
        targets("p-guard"),
        json!({ "Targets": [
            { "TargetId": "ou-apps", "Arn": "arn:aws:organizations::100000000001:ou/o-test/ou-apps", "Name": "Apps", "Type": "ORGANIZATIONAL_UNIT" },
            { "TargetId": "100000000002", "Arn": "arn:aws:organizations::100000000001:account/o-test/100000000002", "Name": "App", "Type": "ACCOUNT" },
        ]}),
    );
    aws.fail(targets("p-unread"), "AccessDeniedException", "denied");
    let result = organization_of(&aws);

    assert!(reason(&result, "p-FullAWSAccess").starts_with("AWS-managed policy"));
    assert!(matches!(disposition(&result, "p-FullAWSAccess"), Disposition::OutOfScope { .. }));
    for id in ["p-guard", "p-unread"] {
        assert!(matches!(disposition(&result, id), Disposition::Misfit { .. }), "{id}");
    }
    assert!(reason(&result, "ou-apps:p-guard").contains("attached to the root or to an organizational unit"));
    assert!(reason(&result, "100000000002:p-guard").contains("nowhere to state a policy attached to an account"));
    // Sorted by id, whatever order AWS listed them in. AWS's own policy is
    // attached everywhere and is not asked about.
    let policies = &result.inventory.organization.policies;
    assert_eq!(policies.iter().map(|policy| policy.id.as_str()).collect::<Vec<_>>(), ["p-FullAWSAccess", "p-guard", "p-unread"]);
    assert!(policies[0].targets.is_none());
    assert_eq!(policies[1].targets.as_ref().unwrap().len(), 2);
    // What a policy is attached to could not be read: said, not guessed.
    assert!(policies[2].targets.is_none());
    assert_eq!(result.unread.len(), 1);
    assert!(result.unread[0].call.contains("list-targets-for-policy --policy-id p-unread"));
    // Nothing of this is in the Foundation.
    assert!(!foundation(&result).to_string().contains("p-guard"));
}

#[test]
fn accounts_without_the_role_the_provider_configs_assume_are_named() {
    let role = |account: &str| {
        AwsCall::new("iam", "get-role").account(account).arg("--role-name", "OrganizationAccountAccessRole")
    };
    let mut org = one_member();
    let root = org.root();
    org.account(&root, "100000000003", "Invited", "invited@example.com", "ACTIVE");
    org.account(&root, "100000000004", "Denied", "denied@example.com", "ACTIVE");
    org.without_access_role("100000000003");
    let mut aws = org.build();
    aws.fail(role("100000000004"), "AccessDenied", "not authorized to perform: iam:GetRole");
    let result = organization_of(&aws);

    let has_role: Vec<Option<bool>> = result.inventory.organization.accounts.iter().map(|account| account.access_role).collect();
    // The management account is not asked; a denied read is not an answer.
    assert_eq!(has_role, [None, Some(false), None, Some(true)]);
    assert_eq!(result.unread.len(), 1);
    assert_eq!(result.unread[0].call, "iam get-role --role-name OrganizationAccountAccessRole [account 100000000004]");
    let note = domains::organization::access_role_note(&result.inventory.organization).unwrap();
    assert!(note.contains("100000000003 (Invited)") && !note.contains("100000000004"), "{note}");
    // The account is imported all the same: that is read through the management account.
    assert!(matches!(disposition(&result, "100000000003"), Disposition::Adopted { .. }));

    let result = organization_of(&one_member().build());
    assert_eq!(domains::organization::access_role_note(&result.inventory.organization), None);
}

#[test]
fn an_account_is_active_by_its_state_when_aws_gives_one() {
    let mut aws = one_member().build();
    // `State` without `Status`, as AWS will answer once `Status` is retired.
    aws.answer(
        AwsCall::new("organizations", "list-accounts-for-parent").arg("--parent-id", "ou-apps"),
        json!({ "Accounts": [
            { "Id": "100000000002", "Name": "App", "Email": "app@example.com", "State": "ACTIVE" },
            { "Id": "100000000003", "Name": "Closing", "Email": "closing@example.com", "State": "PENDING_CLOSURE" },
        ]}),
    );
    let result = organization_of(&aws);
    assert!(matches!(disposition(&result, "100000000002"), Disposition::Adopted { .. }));
    assert_eq!(reason(&result, "100000000003"), "account status is PENDING_CLOSURE");
}

#[test]
fn recorded_scan_replays_to_the_same_report() {
    let dir = temp_dir();
    synth::acme().dump(&dir).unwrap();
    let live = scan(&synth::acme(), &options()).unwrap();
    let replayed = scan(&ReplayAws::new(dir.clone()), &options()).unwrap();
    assert_eq!(report::json(&live), report::json(&replayed));
    assert_eq!(report::markdown(&live), report::markdown(&replayed));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_account_outside_an_organization_yields_no_foundation() {
    let mut aws = MemoryAws::default();
    aws.answer(
        AwsCall::new("sts", "get-caller-identity"),
        json!({ "Account": "100000000001", "Arn": "arn:aws:iam::100000000001:user/solo" }),
    );
    aws.fail(
        AwsCall::new("organizations", "describe-organization"),
        "AWSOrganizationsNotInUseException",
        "Your account is not a member of an organization.",
    );
    aws.answer(
        AwsCall::new("ec2", "describe-regions").account("100000000001").region("us-east-1"),
        json!({ "Regions": [] }),
    );
    let result = scan(&aws, &options()).unwrap();
    assert!(!result.manifests.iter().any(|manifest| manifest.document["kind"] == "Foundation"));
    // "Not in an organization" is an answer, not an unread.
    assert!(!result.unread.iter().any(|unread| unread.call.contains("organizations")));
    assert!(report::markdown(&result).contains("No AWS organization was readable"));
}

#[test]
fn a_denied_read_is_reported_not_swallowed() {
    let mut aws = MemoryAws::default();
    aws.answer(
        AwsCall::new("sts", "get-caller-identity"),
        json!({ "Account": "100000000001", "Arn": "arn:aws:iam::100000000001:user/limited" }),
    );
    aws.answer(
        AwsCall::new("organizations", "describe-organization"),
        json!({ "Organization": { "Id": "o-test", "FeatureSet": "ALL", "MasterAccountId": "100000000001" } }),
    );
    aws.fail(
        AwsCall::new("organizations", "list-roots"),
        "AccessDeniedException",
        "You don't have permissions to access this resource.",
    );
    let result = scan(&aws, &options()).unwrap();
    assert!(result
        .unread
        .iter()
        .any(|unread| unread.call.contains("list-roots") && unread.code == "AccessDeniedException"));
    assert!(report::markdown(&result).contains("## Could not read"));
}

#[test]
fn scan_fails_when_the_caller_cannot_be_identified() {
    assert!(scan(&MemoryAws::default(), &options()).is_err());
}

#[test]
fn output_is_not_written_into_a_used_directory() {
    let dir = temp_dir();
    let result = scan(&synth::acme(), &options()).unwrap();
    write_output(&dir, &result).unwrap();
    assert!(dir.join("foundation/acme.yaml").is_file());
    assert!(dir.join("report/report.md").is_file());
    let yaml = std::fs::read_to_string(dir.join("foundation/acme.yaml")).unwrap();
    let parsed: Value = serde_yaml::from_str(&yaml).unwrap();
    assert_eq!(&parsed, foundation(&result));
    // Account ids must stay strings in YAML.
    assert!(yaml.contains("externalName: '666666666666'"), "{yaml}");

    assert!(write_output(&dir, &result).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn names_are_kubernetes_safe_and_unique() {
    assert_eq!(dns_label("Storefront Prod").as_deref(), Some("storefront-prod"));
    assert_eq!(dns_label("  --Weird__Name!! ").as_deref(), Some("weird-name"));
    assert_eq!(dns_label("日本"), None);

    let mut names = Names::default();
    assert_eq!(names.assign("111111111111", "Prod", "account"), "prod");
    assert_eq!(names.assign("222222222222", "prod", "account"), "prod-222222");
    assert_eq!(names.assign("333333333333", "日本", "account"), "account-333333");
    // Asking again returns the same name.
    assert_eq!(names.assign("222222222222", "anything", "account"), "prod-222222");
    assert_eq!(names.get("444444444444"), None);
}

#[test]
fn cli_errors_keep_their_aws_code() {
    let error = parse_cli_error(
        "\nAn error occurred (AccessDeniedException) when calling the ListRoots operation: You don't have permissions.\n",
    );
    assert_eq!(error.code, "AccessDeniedException");
    assert_eq!(error.message, "You don't have permissions.");
    assert_eq!(parse_cli_error("Unable to locate credentials").code, "CliError");
}

#[test]
fn transcript_paths_depend_only_on_the_call() {
    let plain = AwsCall::new("organizations", "list-roots");
    assert_eq!(
        plain.transcript_path(),
        PathBuf::from("_caller/_global/organizations.list-roots.json")
    );
    let a = AwsCall::new("ec2", "describe-vpcs").account("123").region("us-east-1").arg("--x", "1");
    let b = AwsCall::new("ec2", "describe-vpcs").account("123").region("us-east-1").arg("--x", "2");
    assert!(a.transcript_path().starts_with("123/us-east-1"));
    assert_ne!(a.transcript_path(), b.transcript_path());
}

/// A reader that is like the `aws` CLI in what a scan with several reads in
/// flight could trip over: a call takes time, not every call the same time,
/// and some calls fail.
struct Slow<'a> {
    aws: &'a MemoryAws,
    /// How long a call takes.
    delay: Duration,
    /// With a seed, a call takes between nothing and three times `delay` and
    /// about one call in seven is denied; which ones depends on the call and
    /// the seed, never on timing.
    uneven: Option<u64>,
    calls: Mutex<Vec<String>>,
    in_flight: AtomicUsize,
    most_in_flight: AtomicUsize,
    /// How long all the calls took, added up.
    in_calls: Mutex<Duration>,
}

impl<'a> Slow<'a> {
    fn new(aws: &'a MemoryAws, delay: Duration, uneven: Option<u64>) -> Self {
        Self {
            aws,
            delay,
            uneven,
            calls: Mutex::new(Vec::new()),
            in_flight: AtomicUsize::new(0),
            most_in_flight: AtomicUsize::new(0),
            in_calls: Mutex::new(Duration::ZERO),
        }
    }

    /// Every call made, sorted: the order they were made in is up to timing.
    fn calls(&self) -> Vec<String> {
        let mut calls = self.calls.lock().unwrap().clone();
        calls.sort();
        calls
    }
}

impl AwsReader for Slow<'_> {
    fn call(&self, call: &AwsCall) -> Result<Value, AwsError> {
        let start = Instant::now();
        let in_flight = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.most_in_flight.fetch_max(in_flight, Ordering::SeqCst);
        self.calls.lock().unwrap().push(call.to_string());
        let dice = self.uneven.map(|seed| {
            let mut hasher = DefaultHasher::new();
            (seed, call.to_string()).hash(&mut hasher);
            hasher.finish()
        });
        std::thread::sleep(self.delay * dice.map_or(1, |dice| (dice % 4) as u32));
        // The scan cannot start without its caller, and with no organization
        // there would be little left to read.
        let spared = call.service == "sts" || call.service == "organizations";
        let answer = match dice {
            Some(dice) if !spared && (dice >> 8) % 7 == 0 => {
                Err(AwsError::new("AccessDeniedException", "denied for the test"))
            }
            _ => self.aws.call(call),
        };
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        *self.in_calls.lock().unwrap() += start.elapsed();
        answer
    }
}

/// The made-up organization, able to say which regions its accounts have.
fn acme_with_regions() -> MemoryAws {
    let mut aws = synth::acme();
    let accounts = scan(&aws, &options()).unwrap().inventory.organization.accounts;
    for account in accounts {
        aws.answer(
            AwsCall::new("ec2", "describe-regions").account(&account.id).region("us-east-1"),
            json!({ "Regions": synth::DEMO_REGIONS.iter().map(|region| json!({ "RegionName": region })).collect::<Vec<_>>() }),
        );
    }
    aws
}

/// Every file `hops scan` writes for this result, by path.
fn written(mut result: ScanResult) -> BTreeMap<String, String> {
    fn read(root: &Path, dir: &Path, into: &mut BTreeMap<String, String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                read(root, &path, into);
            } else {
                let name = path.strip_prefix(root).unwrap().to_string_lossy().into_owned();
                into.insert(name, std::fs::read_to_string(&path).unwrap());
            }
        }
    }
    // The one thing in the output that is the time of day.
    result.inventory.security.scanned_at = 0;
    let dir = temp_dir();
    write_output(&dir, &result).unwrap();
    let mut files = BTreeMap::new();
    read(&dir, &dir, &mut files);
    std::fs::remove_dir_all(dir).unwrap();
    files
}

#[test]
fn the_output_does_not_depend_on_how_many_reads_are_in_flight() {
    // With chosen regions, and with regions the scan has to ask for.
    let chosen = options();
    let discovered = ScanOptions {
        regions: Vec::new(),
        ..options()
    };
    let acme = acme_with_regions();
    // With every read answered, then with reads denied here and there.
    for (options, uneven) in [(&chosen, None), (&discovered, None), (&chosen, Some(1)), (&discovered, Some(2))] {
        let aws = Slow::new(&acme, Duration::ZERO, uneven);
        let result = scan_with(&aws, options, 1).unwrap();
        let unread = result.unread.len();
        let (one_at_a_time, calls) = (written(result), aws.calls());
        println!("{} calls, {unread} without an answer, {} files ({uneven:?})", calls.len(), one_at_a_time.len());
        // Enough was read, and enough of it failed, for an order to go wrong.
        assert!(calls.len() > 300 && (uneven.is_none() || unread > 50));

        let several: &[usize] = if uneven.is_some() { &[3, 8, 16] } else { &[8] };
        for &concurrency in several {
            let aws = Slow::new(&acme, Duration::from_micros(100), uneven);
            let files = written(scan_with(&aws, options, concurrency).unwrap());
            // File by file, so that a failure names the file.
            for (path, text) in &one_at_a_time {
                assert!(files.get(path) == Some(text), "{path} differs with {concurrency} reads in flight ({uneven:?})");
            }
            assert_eq!(files.len(), one_at_a_time.len());
            // The same reads were made, each as many times.
            assert_eq!(aws.calls(), calls, "{concurrency} reads in flight ({uneven:?})");
        }
    }
}

#[test]
fn no_more_reads_are_in_flight_than_asked_for() {
    let acme = synth::acme();
    for concurrency in [1, 3, 8] {
        let aws = Slow::new(&acme, Duration::from_micros(200), None);
        scan_with(&aws, &options(), concurrency).unwrap();
        let most = aws.most_in_flight.load(Ordering::SeqCst);
        assert!(most <= concurrency, "{most} reads in flight, {concurrency} asked for");
        // And the scan does not stay below what it may use.
        assert_eq!(most, concurrency);
    }
}

/// What a scan of the made-up organization took with every call taking `delay`.
struct Timed {
    calls: usize,
    /// How long the calls took, added up: what a scan that makes them one at
    /// a time takes, since next to all of a scan's time is spent in calls.
    in_calls: Duration,
    took: Duration,
}

impl Timed {
    /// How many times faster than making the same calls one at a time.
    fn faster(&self) -> f64 {
        self.in_calls.as_secs_f64() / self.took.as_secs_f64()
    }
}

fn timed(delay: Duration, concurrency: usize) -> Timed {
    let acme = synth::acme();
    let aws = Slow::new(&acme, delay, None);
    let start = Instant::now();
    scan_with(&aws, &options(), concurrency).unwrap();
    let took = start.elapsed();
    let in_calls = *aws.in_calls.lock().unwrap();
    Timed {
        calls: aws.calls().len(),
        in_calls,
        took,
    }
}

#[test]
fn eight_reads_in_flight_make_the_scan_several_times_faster() {
    let scan = timed(Duration::from_millis(3), 8);
    // Measured: about 7 times faster. Asserted with room for a busy machine.
    assert!(scan.faster() > 4.0, "{:.1} times faster: {:?} for calls of {:?}", scan.faster(), scan.took, scan.in_calls);
}

/// The numbers behind the test above, for calls that take longer:
/// `cargo test --bin hops-cli scan::tests::measure -- --ignored --nocapture`
#[test]
#[ignore = "takes a minute; prints how the scan speeds up with reads in flight"]
fn measure_the_speed_up() {
    let delay = Duration::from_millis(25);
    println!("concurrency  calls  time in calls  scan took  times faster");
    for concurrency in [1, 2, 4, 8, 16, 32, 64] {
        let scan = timed(delay, concurrency);
        println!(
            "{concurrency:>11}  {:>5}  {:>12.2?}  {:>9.2?}  {:>12.1}",
            scan.calls,
            scan.in_calls,
            scan.took,
            scan.faster()
        );
    }
}

/// A read no reader has an answer for, told apart by `name`.
fn unanswered(name: &str) -> AwsCall {
    AwsCall::new("ec2", "describe-vpcs").arg("--name", name)
}

fn unread_names(ctx: &Ctx) -> Vec<String> {
    ctx.unread().into_iter().map(|unread| unread.call).collect()
}

#[test]
fn items_run_side_by_side_come_back_in_their_order_and_so_do_their_failed_reads() {
    let nothing = MemoryAws::default();
    let aws = Slow::new(&nothing, Duration::from_micros(300), Some(0));
    let ctx = Ctx::new(&aws, Vec::new()).concurrency(8);
    ctx.read(unanswered("before"));
    let squares = ctx.for_each_parallel((0..40).collect(), |ctx, outer: u32| {
        ctx.read(unanswered(&format!("{outer:02}")));
        // Nested, with something read before, between and after.
        let inner = ctx.for_each_parallel(vec!["a", "b", "c"], |ctx, inner| {
            ctx.read(unanswered(&format!("{outer:02}-{inner}")));
            inner
        });
        assert_eq!(inner, ["a", "b", "c"]);
        ctx.read(unanswered(&format!("{outer:02}-end")));
        outer * outer
    });
    ctx.read(unanswered("after"));

    assert_eq!(squares, (0..40).map(|n| n * n).collect::<Vec<_>>());
    let mut expected = vec![unanswered("before").to_string()];
    for outer in 0..40 {
        for part in ["", "-a", "-b", "-c", "-end"] {
            expected.push(unanswered(&format!("{outer:02}{part}")).to_string());
        }
    }
    expected.push(unanswered("after").to_string());
    assert_eq!(unread_names(&ctx), expected);
    assert_eq!(aws.most_in_flight.load(Ordering::SeqCst), 8);
}

#[test]
fn a_fork_is_listed_where_it_was_taken_whenever_it_is_used() {
    let aws = MemoryAws::default();
    let ctx = Ctx::new(&aws, Vec::new());
    ctx.read(unanswered("first"));
    let second = ctx.fork();
    let third = ctx.fork();
    ctx.read(unanswered("fourth"));
    third.read(unanswered("third"));
    second.read(unanswered("second, one"));
    second.fork().read(unanswered("second, two"));
    assert_eq!(
        unread_names(&ctx),
        ["first", "second, one", "second, two", "third", "fourth"].map(|name| unanswered(name).to_string())
    );
}

#[test]
fn regions_that_cannot_be_listed_are_read_once_and_noted_where_first_asked() {
    let regions = |account: &str| AwsCall::new("ec2", "describe-regions").account(account).region("us-east-1");
    let mut answers = MemoryAws::default();
    answers.answer(regions("1"), json!({ "Regions": [{ "RegionName": "us-west-2" }, { "RegionName": "eu-west-1" }] }));
    let aws = Slow::new(&answers, Duration::from_millis(1), None);
    let ctx = Ctx::new(&aws, Vec::new()).concurrency(8);
    // Eight askers of each account at the same moment; account 2 has no answer.
    let asked = ctx.for_each_parallel((0..16).collect(), |ctx, asker: u32| {
        ctx.read(unanswered(&format!("{asker:02}")));
        ctx.regions(if asker % 2 == 0 { "1" } else { "2" })
    });
    for (asker, regions) in asked.iter().enumerate() {
        let expected: &[&str] = if asker % 2 == 0 { &["eu-west-1", "us-west-2"] } else { &[] };
        assert_eq!(regions, expected);
    }
    assert_eq!(aws.calls().iter().filter(|call| call.contains("describe-regions")).count(), 2);

    // Noted once: by the first that asked in the order of the items, which
    // is asker 01, whoever got to it first.
    let mut expected: Vec<String> = (0..16).map(|asker| unanswered(&format!("{asker:02}")).to_string()).collect();
    expected.insert(2, regions("2").to_string());
    assert_eq!(unread_names(&ctx), expected);
}

#[test]
#[should_panic(expected = "a scoped thread panicked")]
fn a_panic_on_a_helping_thread_is_not_swallowed() {
    let nothing = MemoryAws::default();
    let aws = Slow::new(&nothing, Duration::from_millis(1), None);
    let ctx = Ctx::new(&aws, Vec::new()).concurrency(4);
    let caller = std::thread::current().id();
    ctx.for_each_parallel((0..8).collect(), |ctx, _: u32| {
        ctx.read(unanswered("slow"));
        assert!(std::thread::current().id() == caller, "an item fails on a thread that helps");
    });
}
