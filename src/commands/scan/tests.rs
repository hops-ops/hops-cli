use super::aws::{
    ensure_read_only, parse_cli_error, record_flags, AwsCall, AwsError, AwsReader, MemoryAws,
    ReplayAws, ScanFlags,
};
use super::core::{dns_label, Ctx, Disposition, Names};
use super::synth::{self, OrgBuilder};
use super::{
    domains, readme, report, run, scan, scan_with, write_output, yaml, ScanArgs, ScanOptions,
    ScanResult, DOMAIN_NAMES,
};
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
        regions: synth::DEMO_REGIONS
            .iter()
            .map(|region| region.to_string())
            .collect(),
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
        result
            .unread
            .iter()
            .all(|unread| unread.call.contains("[account 131313131313]")),
        "{:?}",
        result.unread
    );
    assert!(
        result.ledger.errors.is_empty(),
        "{:?}",
        result.ledger.errors
    );

    let spec = &foundation(&result)["spec"];
    assert_eq!(spec["managementPolicies"], json!(["Observe"]));
    assert_eq!(spec["organization"]["externalName"], "o-acme0demo1");
    assert_eq!(
        spec["organization"],
        json!({
            "externalName": "o-acme0demo1",
            "managementPolicies": ["Observe"],
            "featureSet": "ALL",
            "enabledPolicyTypes": ["SERVICE_CONTROL_POLICY", "TAG_POLICY"],
            "awsServiceAccessPrincipals":
                ["cloudtrail.amazonaws.com", "ipam.amazonaws.com", "ram.amazonaws.com", "sso.amazonaws.com"],
        })
    );
    assert_eq!(
        spec["memberAccountsProviderConfigs"],
        json!({ "enabled": true, "namespace": "default", "roleName": "OrganizationAccountAccessRole" })
    );

    // Parents come before children. The OU with a space has a key of its
    // own, and the one nested too deep to be written under its path one
    // that stands alone.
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
            "ou-demo-awaiting",
        ]
    );
    assert_eq!(
        spec["organizationalUnits"][10],
        json!({
            "path": "ou-demo-awaiting",
            "externalName": "ou-demo-awaiting",
            "forProvider": { "name": "Awaiting-Migration", "parentId": "ou-demo-lob", "tags": {} },
        })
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
    assert_eq!(
        spec["organizationalUnits"][2]["forProvider"],
        json!({ "tags": { "Owner": "Team: Platform" } })
    );

    // An account's name is a key; its name and tags in AWS are stated.
    let accounts = spec["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 10);
    let account = |id: &str| {
        accounts
            .iter()
            .find(|account| account["externalName"] == id)
            .unwrap()
    };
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
    assert_eq!(
        account("222222222222")["forProvider"],
        json!({ "name": "Log Archive", "tags": {} })
    );
    assert_eq!(account("121212121212")["ou"], "Sandbox-Area");
    // In the unit nested too deep, and read through a role of its own.
    assert_eq!(
        account("131313131313"),
        &json!({
            "name": "legacy-app",
            "email": "aws+legacy@acme.example",
            "ou": "ou-demo-awaiting",
            "externalName": "131313131313",
            "roleName": "LegacyReadOnly",
            "forProvider": { "name": "Legacy App", "tags": {} },
        })
    );
    assert_eq!(
        accounts
            .iter()
            .filter(|account| account.get("roleName").is_some())
            .count(),
        1
    );

    // An account of the Foundation by its key, any other by its id.
    assert_eq!(
        spec["delegatedAdministrators"],
        json!([
            { "servicePrincipal": "cloudtrail.amazonaws.com", "accountId": "141414141414" },
            { "servicePrincipal": "ipam.amazonaws.com", "account": "network" },
            { "servicePrincipal": "sso.amazonaws.com", "account": "sandbox" },
        ])
    );

    // The owner's policies, each with a key, its name, type and document
    // as AWS has them, and what it is attached to. AWS's own is not there.
    let policies = spec["policies"].as_array().unwrap();
    let policy = |id: &str| {
        policies
            .iter()
            .find(|policy| policy["externalName"] == id)
            .unwrap()
    };
    assert_eq!(
        policies
            .iter()
            .map(|policy| policy["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "daily-backups",
            "deny-leaving-the-organization",
            "region-guardrail-draft",
            "deny-root-user",
            "region-guardrail",
            "region-guardrail-mo0005",
            "require-cost-center"
        ]
    );
    // Of a type that is not enabled, so it can be attached to nothing.
    assert_eq!(policy("p-demo0007")["type"], "BACKUP_POLICY");
    assert!(policy("p-demo0007").get("attachments").is_none());
    assert_eq!(
        policy("p-demo0001"),
        &json!({
            "name": "deny-leaving-the-organization",
            "externalName": "p-demo0001",
            "type": "SERVICE_CONTROL_POLICY",
            "content": r#"{"Statement":[{"Action":"organizations:LeaveOrganization","Effect":"Deny","Resource":"*","Sid":"DenyLeaving"}],"Version":"2012-10-17"}"#,
            "forProvider": { "name": "deny-leaving-the-organization", "tags": {} },
            "attachments": { "root": true },
        })
    );
    // Attached to nothing: no attachments, and its description stated.
    assert!(policy("p-demo0002").get("attachments").is_none());
    assert_eq!(
        policy("p-demo0002")["forProvider"]["description"],
        "Draft: not attached anywhere yet"
    );
    // The root, a unit by its path, an account by its key.
    assert_eq!(
        policy("p-demo0003")["forProvider"],
        json!({ "name": "Deny Root User", "description": "Nobody signs in as root in a member account", "tags": { "Owner": "Team: Security" } })
    );
    assert_eq!(
        policy("p-demo0003")["attachments"],
        json!({ "root": true, "organizationalUnits": ["Workloads/Prod"], "accounts": ["dev"] })
    );
    // The unit nested too deep, by the key it is written under. What the
    // Foundation does not hold, by id: the management account, the closed
    // account, the account that does not fit.
    assert_eq!(
        policy("p-demo0004")["attachments"],
        json!({
            "organizationalUnits": ["ou-demo-awaiting"],
            "accounts": ["legacy-app"],
            "targetIds": ["111111111111", "141414141414", "151515151515"],
        })
    );
    // The same key twice over: the second has its id after it. Its document
    // is written as AWS holds it, tabs and line breaks and all.
    assert_eq!(
        policy("p-demo0005")["forProvider"]["name"],
        "region_guardrail"
    );
    assert_eq!(
        policy("p-demo0005")["attachments"],
        json!({ "organizationalUnits": ["Sandbox-Area"] })
    );
    let by_hand = policy("p-demo0005")["content"].as_str().unwrap();
    assert!(
        by_hand.starts_with("{\n\t\"Statement\": [\n")
            && by_hand.ends_with("\"Version\": \"2012-10-17\"\n}\n"),
        "{by_hand}"
    );
    assert_eq!(policy("p-demo0006")["type"], "TAG_POLICY");
    assert_eq!(policy("p-demo0006")["attachments"], json!({ "root": true }));
    // A pair is stated once: nothing goes the Account package's own way.
    assert!(!spec.to_string().contains("policyAttachments"));

    // One account joined by invitation and has no access role: the report
    // says so, and which role is stated for it.
    let note = "The scan read 1 of the member accounts through a role of the account's own, and found no role named `OrganizationAccountAccessRole` there: 131313131313 (Legacy App) through `LegacyReadOnly`. The Foundation names that role in `accounts[].roleName`";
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
                    let text =
                        |field: &str| value[field].as_str().unwrap_or("(not stated)").to_string();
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
        let result = scan(
            &synth::acme(),
            &ScanOptions {
                namespace,
                ..options()
            },
        )
        .unwrap();
        let readme = readme::markdown(&result);
        let spec = &foundation(&result)["spec"];

        // Stated, whatever the namespace: the package's own choice is `default`.
        assert_eq!(
            spec["memberAccountsProviderConfigs"],
            json!({ "enabled": true, "namespace": namespace, "roleName": "OrganizationAccountAccessRole" })
        );
        assert_eq!(
            spec["kubernetesProviderConfigRef"],
            json!({ "name": "default", "kind": "ProviderConfig" })
        );
        // What the Foundation makes: one provider config per account, named after its key.
        let made: Vec<&str> = spec["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|account| account["name"].as_str().unwrap())
            .collect();
        assert_eq!(made.len(), 10);
        // What the README asks the reader for, and where.
        let asked_aws = "- An AWS provider config named `default` with credentials for the management account `111111111111`";
        let asked_kubernetes = format!("- A Kubernetes provider config named `default` in the namespace `{namespace}`, allowed to create AWS provider configs in `{namespace}`");
        assert!(
            readme.contains(asked_aws) && readme.contains(&asked_kubernetes),
            "{readme}"
        );
        assert!(readme.contains(&format!("looks for it in its own namespace: what is asked for above has to be in `{namespace}`.")), "{readme}");
        assert!(readme.contains(&format!("It makes them in the namespace `{namespace}` (`spec.memberAccountsProviderConfigs.namespace`)")), "{readme}");
        assert!(!readme.contains("Check before you apply"));

        let (mut by_member, mut by_own) = (0, 0);
        for manifest in &result.manifests {
            // A namespaced resource finds a provider config in its own namespace only.
            assert_eq!(
                manifest.document["metadata"]["namespace"], namespace,
                "{}",
                manifest.path
            );
            let mut refs = Vec::new();
            provider_config_refs(&manifest.document, "", &mut refs);
            assert!(
                !refs.is_empty(),
                "{} names no provider config",
                manifest.path
            );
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
fn the_provider_configs_assume_the_role_the_scan_read_the_member_accounts_through() {
    let role_of = |result: &ScanResult| {
        foundation(result)["spec"]["memberAccountsProviderConfigs"]["roleName"].clone()
    };
    // No role given (profiles, the demo), or the one AWS makes: that one,
    // stated, and nothing to note.
    for given in [None, Some("OrganizationAccountAccessRole".to_string())] {
        let mut aws = one_member().build();
        aws.member_role = given;
        let result = organization_of(&aws);
        assert_eq!(role_of(&result), "OrganizationAccountAccessRole");
        assert!(result.notes.is_empty(), "{:?}", result.notes);
    }

    // A role given, with its path: stated as given and noted, and each
    // member account is asked whether it has it, by its name.
    let mut org = one_member();
    let root = org.root();
    org.account(
        &root,
        "100000000003",
        "Invited",
        "invited@example.com",
        "ACTIVE",
    );
    let mut aws = org.build();
    aws.member_role = Some("scanners/ReadOnlyScan".to_string());
    let role = |account: &str| {
        AwsCall::new("iam", "get-role")
            .account(account)
            .arg("--role-name", "ReadOnlyScan")
    };
    aws.answer(
        role("100000000002"),
        json!({ "Role": { "Path": "/scanners/", "RoleName": "ReadOnlyScan" } }),
    );
    aws.fail(
        role("100000000003"),
        "NoSuchEntity",
        "The role with name ReadOnlyScan cannot be found.",
    );
    let result = organization_of(&aws);
    assert_eq!(role_of(&result), "scanners/ReadOnlyScan");
    assert_eq!(result.notes.len(), 2, "{:?}", result.notes);
    assert!(result.notes[0].starts_with("The scan read the member accounts through the role `scanners/ReadOnlyScan`, so the Foundation names it in `spec.memberAccountsProviderConfigs.roleName`"), "{:?}", result.notes);
    assert!(result.notes[1].starts_with("1 of the member accounts has no role named `scanners/ReadOnlyScan`: 100000000003 (Invited)."), "{:?}", result.notes);
    assert!(result.unread.is_empty(), "{:?}", result.unread);

    // No member account: no provider config assumes anything, nothing to note.
    let mut alone = OrgBuilder::new("o-test", "100000000001").build();
    alone.member_role = Some("ReadOnlyScan".to_string());
    let result = organization_of(&alone);
    assert_eq!(role_of(&result), "ReadOnlyScan");
    assert!(result.notes.is_empty(), "{:?}", result.notes);
}

#[test]
fn the_report_counts_each_operation_the_scan_can_make_once() {
    let all: Vec<(&str, &str)> = domains::operations().collect();
    let distinct: std::collections::BTreeSet<(&str, &str)> = all.iter().copied().collect();
    // Domains share operations (two read `ec2 describe-vpcs`), so the
    // registrations are more than the operations.
    assert!(distinct.len() < all.len());
    let markdown = report::markdown(&organization_of(&one_member().build()));
    assert!(
        markdown.contains(&format!(
            "It is able to make {} AWS operations, all of them reads",
            distinct.len()
        )),
        "{markdown}"
    );
}

#[test]
fn every_resource_is_accounted_for_once_with_a_reason() {
    let result = scan(&synth::acme(), &options()).unwrap();
    // Organization kinds only; other domains test their own resources.
    // 1 organization + 11 units + 13 accounts + 3 delegations + 8 policies
    // + the 11 things the owner's 7 are attached to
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
    assert_eq!(counts, (43, 1, 3));

    assert!(matches!(
        disposition(&result, "111111111111"),
        Disposition::OutOfScope { .. }
    ));
    assert!(matches!(
        disposition(&result, "141414141414"),
        Disposition::OutOfScope { .. }
    ));
    assert!(matches!(
        disposition(&result, "p-FullAWSAccess"),
        Disposition::OutOfScope { .. }
    ));
    for id in [
        "ou-demo-sandbox",
        "121212121212",
        "ou-demo-lob",
        "141414141414/cloudtrail.amazonaws.com",
        "p-demo0001",
        "p-demo0002",
        "r-demo:p-demo0001",
        // Nested too deep to be written under its path, and the account in it.
        "ou-demo-awaiting",
        "131313131313",
        "131313131313:p-demo0004",
        "ou-demo-awaiting:p-demo0004",
        // On an account that is not in the Foundation.
        "151515151515:p-demo0004",
    ] {
        assert!(
            matches!(disposition(&result, id), Disposition::Adopted { .. }),
            "{id}"
        );
    }
    assert_eq!(
        reason(&result, "151515151515"),
        "AWS listed it without an email address, which a Foundation account must have"
    );
}

#[test]
fn an_account_directly_under_the_root_is_adopted_without_an_ou() {
    let mut org = OrgBuilder::new("o-test", "100000000001");
    let root = org.root();
    let unit = org.unit(&root, "ou-apps", "Apps");
    org.account(&unit, "100000000002", "App", "app@example.com", "ACTIVE");
    org.account(
        &root,
        "100000000003",
        "Production",
        "prod@example.com",
        "ACTIVE",
    );
    let result = scan(&org.build(), &options()).unwrap();

    assert!(matches!(
        disposition(&result, "100000000003"),
        Disposition::Adopted { .. }
    ));
    let accounts = foundation(&result)["spec"]["accounts"]
        .as_array()
        .unwrap()
        .clone();
    let production = accounts
        .iter()
        .find(|account| account["name"] == "production")
        .unwrap();
    assert_eq!(production["externalName"], "100000000003");
    assert_eq!(production["email"], "prod@example.com");
    assert!(production.get("ou").is_none(), "{production}");
    // The management account also sits under the root and stays out.
    assert!(matches!(
        disposition(&result, "100000000001"),
        Disposition::OutOfScope { .. }
    ));
    assert!(!accounts
        .iter()
        .any(|account| account["externalName"] == "100000000001"));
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
        assert!(
            result.ledger.errors.is_empty(),
            "{:?}",
            result.ledger.errors
        );
    }
}

#[test]
fn tags_are_stated_as_they_are_without_the_ones_nobody_can_state() {
    let mut org = one_member();
    for id in ["ou-apps", "100000000002"] {
        org.tag(id, "Owner", "Team: Apps");
        org.tag(id, "empty", "");
        org.tag(id, "aws:cloudformation:stack-name", "StackSet-accounts");
        org.tag(
            id,
            "crossplane-kind",
            "account.organizations.aws.m.upbound.io",
        );
        org.tag(id, "crossplane-name", "app");
        org.tag(id, "crossplane-providerconfig", "default");
    }
    let result = organization_of(&org.build());
    let spec = &foundation(&result)["spec"];
    let stated = json!({ "Owner": "Team: Apps", "empty": "" });
    assert_eq!(
        spec["organizationalUnits"][0]["forProvider"],
        json!({ "tags": stated })
    );
    assert_eq!(
        spec["accounts"][0]["forProvider"],
        json!({ "name": "App", "tags": stated })
    );
    // The inventory keeps what AWS has.
    assert_eq!(
        result.inventory.organization.units[0]
            .tags
            .as_ref()
            .unwrap()
            .len(),
        6
    );
    assert_eq!(
        result.inventory.organization.accounts[1]
            .tags
            .as_ref()
            .unwrap()
            .len(),
        6
    );
    // No import is written for the management account, so its tags are not read.
    assert!(result.inventory.organization.accounts[0].tags.is_none());
}

#[test]
fn tags_that_could_not_be_read_are_left_out_not_written_as_none() {
    let mut org = one_member();
    let root = org.root();
    let other = org.unit(&root, "ou-other", "Other");
    org.account(
        &other,
        "100000000003",
        "Other",
        "other@example.com",
        "ACTIVE",
    );
    let mut aws = org.build();
    aws.fail(tags_of("ou-apps"), "AccessDeniedException", "denied");
    aws.fail(tags_of("100000000002"), "ThrottlingException", "slow down");
    // An answer that is no list of tags is not "no tags" either.
    aws.answer(tags_of("ou-other"), json!({}));
    aws.answer(
        tags_of("100000000003"),
        json!({ "Tags": [{ "Key": "Owner" }] }),
    );
    let result = organization_of(&aws);

    let spec = &foundation(&result)["spec"];
    for unit in spec["organizationalUnits"].as_array().unwrap() {
        assert!(unit.get("forProvider").is_none(), "{unit}");
    }
    assert_eq!(spec["accounts"][0]["forProvider"], json!({ "name": "App" }));
    assert_eq!(
        spec["accounts"][1]["forProvider"],
        json!({ "name": "Other" })
    );
    // Still imports, and each read is reported.
    for id in ["ou-apps", "ou-other", "100000000002", "100000000003"] {
        assert!(
            matches!(disposition(&result, id), Disposition::Adopted { .. }),
            "{id}"
        );
    }
    let unread: Vec<(&str, &str)> = result
        .unread
        .iter()
        .map(|unread| (unread.call.as_str(), unread.code.as_str()))
        .collect();
    assert_eq!(
        unread,
        [
            (
                "organizations list-tags-for-resource --resource-id ou-apps",
                "AccessDeniedException"
            ),
            (
                "organizations list-tags-for-resource --resource-id ou-other",
                "UnexpectedAnswer"
            ),
            (
                "organizations list-tags-for-resource --resource-id 100000000002",
                "ThrottlingException"
            ),
            (
                "organizations list-tags-for-resource --resource-id 100000000003",
                "UnexpectedAnswer"
            ),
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
    assert!(matches!(
        disposition(&result, "o-test"),
        Disposition::Adopted { .. }
    ));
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
    assert!(
        organization.get("awsServiceAccessPrincipals").is_none(),
        "{organization}"
    );
    assert_eq!(
        organization["enabledPolicyTypes"],
        json!(["SERVICE_CONTROL_POLICY"])
    );
    assert!(reason(&result, "o-test").contains("could not read its services with trusted access"));
    // What it holds is still imported.
    assert!(matches!(
        disposition(&result, "100000000002"),
        Disposition::Adopted { .. }
    ));
}

#[test]
fn an_organization_that_holds_nothing_but_its_management_account_is_adopted() {
    // The Foundation renders the Organization its `externalName` states.
    let result = organization_of(&OrgBuilder::new("o-test", "100000000001").build());
    assert!(matches!(
        disposition(&result, "o-test"),
        Disposition::Adopted { .. }
    ));
    // The organization; the management account and AWS's own policy are out of scope.
    assert_eq!(result.ledger.counts(), (1, 0, 2));
    let spec = &foundation(&result)["spec"];
    assert_eq!(spec["organization"]["externalName"], "o-test");
    for nothing in [
        "organizationalUnits",
        "accounts",
        "delegatedAdministrators",
        "policies",
    ] {
        assert!(spec.get(nothing).is_none(), "{nothing}");
    }

    // A delegated administrator that is no account of the Foundation.
    let mut org = OrgBuilder::new("o-test", "100000000001");
    let root = org.root();
    org.account(
        &root,
        "100000000002",
        "Closed",
        "closed@example.com",
        "SUSPENDED",
    );
    org.delegate("100000000002", "guardduty.amazonaws.com");
    let result = organization_of(&org.build());
    assert!(matches!(
        disposition(&result, "o-test"),
        Disposition::Adopted { .. }
    ));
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
        org.account(
            &root,
            "100000000004",
            "123456789012",
            "digits@example.com",
            "ACTIVE",
        );
        org.account(&root, "100000000005", "No", "no@example.com", "ACTIVE");
        let result = organization_of(&org.build());
        let mut keys: Vec<(String, String, String)> = foundation(&result)["spec"]["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|account| {
                let text = |value: &Value| value.as_str().unwrap().to_string();
                (
                    text(&account["externalName"]),
                    text(&account["name"]),
                    text(&account["forProvider"]["name"]),
                )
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
        org.account(
            &root,
            "100000000002",
            "Default",
            "default@example.com",
            "ACTIVE",
        );
        org.account(
            &root,
            "100000000003",
            "Shared",
            "shared@example.com",
            "ACTIVE",
        );
        let options = ScanOptions {
            provider_config,
            only: vec!["organization alone".to_string()],
            ..options()
        };
        let result = scan(&org.build(), &options).unwrap();
        let accounts = foundation(&result)["spec"]["accounts"]
            .as_array()
            .unwrap()
            .clone();
        let keys: Vec<String> = accounts
            .iter()
            .map(|account| account["name"].as_str().unwrap().to_string())
            .collect();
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
                (
                    text(&unit["externalName"]),
                    text(&unit["path"]),
                    text(&unit["forProvider"]["name"]),
                )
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
fn a_unit_nested_deep_is_keyed_by_its_id_and_past_that_stands_alone() {
    let mut org = OrgBuilder::new("o-test", "100000000001");
    let mut parent = org.root();
    for depth in 1..=7 {
        parent = org.unit(&parent, &format!("ou-{depth}"), &"x".repeat(50));
    }
    org.account("ou-6", "100000000002", "App", "app@example.com", "ACTIVE");
    org.account(
        "ou-7",
        "100000000003",
        "Deeper",
        "deeper@example.com",
        "ACTIVE",
    );
    org.policy("p-guard", "guard", "SERVICE_CONTROL_POLICY", "", ALLOW_ALL);
    for target in ["ou-6", "ou-7", "100000000003"] {
        org.attach("p-guard", target);
    }
    let result = organization_of(&org.build());

    // The Organization package names the Usage that orders a unit's deletion
    // `delete-ou-<its path>-before-ou-<its parent's path>`: 253 characters
    // hold two levels of these names, and three more by their ids. The sixth
    // is written as if it sat under the root, and the seventh below it.
    let x = "x".repeat(50);
    let spec = &foundation(&result)["spec"];
    let units = spec["organizationalUnits"].as_array().unwrap().clone();
    let paths: Vec<&str> = units
        .iter()
        .map(|unit| unit["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        paths,
        [
            x.clone(),
            format!("{x}/{x}"),
            format!("{x}/{x}/ou-3"),
            format!("{x}/{x}/ou-3/ou-4"),
            format!("{x}/{x}/ou-3/ou-4/ou-5"),
            "ou-6".to_string(),
            format!("ou-6/{x}"),
        ]
    );
    // What each states of its name and its parent: only what its path does not say.
    assert_eq!(units[1]["forProvider"], json!({ "tags": {} }));
    assert_eq!(units[2]["forProvider"], json!({ "name": x, "tags": {} }));
    assert_eq!(units[4]["forProvider"], json!({ "name": x, "tags": {} }));
    assert_eq!(
        units[5],
        json!({ "path": "ou-6", "externalName": "ou-6", "forProvider": { "name": x, "parentId": "ou-5", "tags": {} } })
    );
    assert_eq!(units[6]["forProvider"], json!({ "tags": {} }));
    // The accounts and the policy name those paths.
    assert_eq!(spec["accounts"][0]["ou"], "ou-6");
    assert_eq!(spec["accounts"][1]["ou"], format!("ou-6/{x}"));
    assert_eq!(
        spec["policies"][0]["attachments"],
        json!({ "accounts": ["deeper"], "organizationalUnits": ["ou-6", format!("ou-6/{x}")] })
    );
    assert_eq!(result.ledger.counts().1, 0);
}

#[test]
fn a_unit_that_stands_alone_keeps_its_key_whatever_is_next_to_it() {
    // The path of the unit four down, with `more` directly under the root.
    let path = |more: &[(&str, &str)], more_first: bool| {
        let mut org = OrgBuilder::new("o-test", "100000000001");
        let root = org.root();
        let mut deep = root.clone();
        if more_first {
            for (id, name) in more {
                org.unit(&root, id, name);
            }
        }
        for depth in 1..=4 {
            deep = org.unit(&deep, &format!("ou-ab12-level{depth}"), &"x".repeat(50));
        }
        if !more_first {
            for (id, name) in more {
                org.unit(&root, id, name);
            }
        }
        let result = organization_of(&org.build());
        assert_eq!(result.ledger.counts().1, 0);
        let units = foundation(&result)["spec"]["organizationalUnits"]
            .as_array()
            .unwrap()
            .clone();
        let unit = units
            .iter()
            .find(|unit| unit["externalName"] == deep.as_str())
            .unwrap()
            .clone();
        assert_eq!(unit["forProvider"]["parentId"], "ou-ab12-level3");
        // No two units share a resource name, which the package makes of the path.
        let names: std::collections::BTreeSet<String> = units
            .iter()
            .map(|unit| {
                unit["path"]
                    .as_str()
                    .unwrap()
                    .replace('/', "-")
                    .to_lowercase()
            })
            .collect();
        assert_eq!(names.len(), units.len());
        unit["path"].as_str().unwrap().to_string()
    };
    for more_first in [true, false] {
        assert_eq!(path(&[], more_first), "ou-ab12-level4");
        assert_eq!(
            path(
                &[("ou-ab12-other", "Other"), ("ou-ab12-long", "x")],
                more_first
            ),
            "ou-ab12-level4"
        );
        // A unit that somebody named like the id of this one, plainly under
        // the root, has the key; this one then has both its name and its id.
        assert_eq!(
            path(&[("ou-ab12-other", "OU-ab12-level4")], more_first),
            format!("{}-ou-ab12-level4", "x".repeat(50))
        );
    }
}

#[test]
fn a_foundation_whose_own_name_leaves_no_room_says_so() {
    let mut org = OrgBuilder::new("o-test", "100000000001");
    let root = org.root();
    org.unit(&root, "ou-ab12-apps", "Apps");
    let name = "f".repeat(235);
    let options = ScanOptions {
        name: &name,
        only: vec!["organization alone".to_string()],
        ..options()
    };
    let result = scan(&org.build(), &options).unwrap();
    // `delete-ou-<path>-before-<the Foundation's name>`.
    assert_eq!(
        reason(&result, "ou-ab12-apps"),
        "the Foundation's name is too long for it: even with its id for a path, the Organization package would give a Kubernetes object for it a name of 257 characters, and a name holds 253"
    );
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

const ALLOW_ALL: &str =
    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#;

fn policy_call(operation: &str, id: &str) -> AwsCall {
    AwsCall::new("organizations", operation).arg("--policy-id", id)
}

#[test]
fn a_policy_is_written_with_everything_it_is_attached_to() {
    let mut org = one_member();
    let root = org.root();
    org.account(
        &root,
        "100000000003",
        "Closed",
        "closed@example.com",
        "SUSPENDED",
    );
    org.policy(
        "p-guard",
        "Guard Rails",
        "SERVICE_CONTROL_POLICY",
        "",
        ALLOW_ALL,
    );
    // Listed by AWS in no order: written sorted by id, each in its place.
    for target in [
        "ou-apps",
        root.as_str(),
        "100000000003",
        "100000000002",
        "100000000001",
    ] {
        org.attach("p-guard", target);
    }
    let result = organization_of(&org.build());

    assert_eq!(
        foundation(&result)["spec"]["policies"],
        json!([{
            "name": "guard-rails",
            "externalName": "p-guard",
            "type": "SERVICE_CONTROL_POLICY",
            "content": ALLOW_ALL,
            "forProvider": { "name": "Guard Rails", "tags": {} },
            "attachments": {
                "root": true,
                "organizationalUnits": ["Apps"],
                "accounts": ["app"],
                // The management account and a closed one: not the Foundation's.
                "targetIds": ["100000000001", "100000000003"],
            },
        }])
    );
    for id in [
        "p-guard",
        "r-demo:p-guard",
        "ou-apps:p-guard",
        "100000000002:p-guard",
        "100000000003:p-guard",
        "100000000001:p-guard",
    ] {
        assert!(
            matches!(disposition(&result, id), Disposition::Adopted { .. }),
            "{id}"
        );
    }
    // AWS's own policy is not written, and where it is attached is not asked.
    assert!(matches!(
        disposition(&result, "p-FullAWSAccess"),
        Disposition::OutOfScope { .. }
    ));
    let reason = reason(&result, "p-FullAWSAccess");
    assert!(
        reason.starts_with("AWS's own policy") && reason.contains("attaches it by default"),
        "{reason}"
    );
    assert!(!foundation(&result).to_string().contains("FullAWSAccess"));
    let policies = &result.inventory.organization.policies;
    assert_eq!(
        policies
            .iter()
            .map(|policy| policy.id.as_str())
            .collect::<Vec<_>>(),
        ["p-FullAWSAccess", "p-guard"]
    );
    assert!(policies[0].targets.is_none() && policies[0].content.is_none());
    assert_eq!(
        policies[1].arn,
        "arn:aws:organizations::100000000001:policy/o-test/service_control_policy/p-guard"
    );
}

#[test]
fn policies_of_every_type_are_read_whether_it_is_enabled_or_not() {
    let mut org = one_member();
    let root = org.root();
    org.policy_types(&["BACKUP_POLICY", "TAG_POLICY"]);
    org.policy("p-tags", "tags", "TAG_POLICY", "", r#"{"tags":{}}"#);
    org.policy("p-backup", "backup", "BACKUP_POLICY", "", r#"{"plans":{}}"#);
    org.attach("p-backup", &root);
    // Its type is not enabled: it is there, and attached to nothing.
    org.policy("p-scp", "scp", "SERVICE_CONTROL_POLICY", "", ALLOW_ALL);
    let mut aws = org.build();
    aws.quiet = false;
    // One type AWS does not have here, which is an answer, and one that could
    // not be read.
    let of_type = |kind: &str| AwsCall::new("organizations", "list-policies").arg("--filter", kind);
    aws.fail(
        of_type("S3_POLICY"),
        "InvalidInputException",
        "You specified an invalid value.",
    );
    let result = organization_of(&aws);
    assert!(result.unread.is_empty(), "{:?}", result.unread);
    assert_eq!(
        foundation(&result)["spec"]["policies"],
        json!([
            { "name": "backup", "externalName": "p-backup", "type": "BACKUP_POLICY", "content": r#"{"plans":{}}"#,
              "forProvider": { "name": "backup", "tags": {} }, "attachments": { "root": true } },
            { "name": "scp", "externalName": "p-scp", "type": "SERVICE_CONTROL_POLICY", "content": ALLOW_ALL,
              "forProvider": { "name": "scp", "tags": {} } },
            { "name": "tags", "externalName": "p-tags", "type": "TAG_POLICY", "content": r#"{"tags":{}}"#,
              "forProvider": { "name": "tags", "tags": {} } },
        ])
    );
    assert_eq!(
        foundation(&result)["spec"]["organization"]["enabledPolicyTypes"],
        json!(["BACKUP_POLICY", "TAG_POLICY"])
    );

    aws.fail(
        of_type("S3_POLICY"),
        "AccessDeniedException",
        "not authorized",
    );
    aws.fail(
        of_type("TAG_POLICY"),
        "InvalidInputException",
        "You specified an invalid value.",
    );
    let unread: Vec<String> = organization_of(&aws)
        .unread
        .iter()
        .map(|unread| unread.code.clone())
        .collect();
    assert_eq!(unread, ["AccessDeniedException", "InvalidInputException"]);
}

#[test]
fn policy_keys_do_not_depend_on_the_listing_order() {
    let scan_of = |ids: [&str; 3]| {
        let mut org = one_member();
        let names = BTreeMap::from([
            ("p-aaaa1111", "Guard Rails"),
            ("p-bbbb2222", "guard_rails"),
            ("p-cccc3333", "!!!"),
        ]);
        for id in ids {
            org.policy(id, names[id], "SERVICE_CONTROL_POLICY", "", ALLOW_ALL);
        }
        let result = organization_of(&org.build());
        let policies = foundation(&result)["spec"]["policies"]
            .as_array()
            .unwrap()
            .clone();
        policies
            .iter()
            .map(|policy| {
                (
                    policy["externalName"].as_str().unwrap().to_string(),
                    policy["name"].as_str().unwrap().to_string(),
                )
            })
            .collect::<Vec<_>>()
    };
    // The lower id keeps the key two names make; a name with no letter or
    // digit gets a key from the id.
    let expected = [
        ("p-aaaa1111", "guard-rails"),
        ("p-bbbb2222", "guard-rails-bb2222"),
        ("p-cccc3333", "policy-cc3333"),
    ];
    let expected: Vec<(String, String)> = expected
        .iter()
        .map(|(id, key)| (id.to_string(), key.to_string()))
        .collect();
    assert_eq!(
        scan_of(["p-aaaa1111", "p-bbbb2222", "p-cccc3333"]),
        expected
    );
    assert_eq!(
        scan_of(["p-cccc3333", "p-bbbb2222", "p-aaaa1111"]),
        expected
    );
}

#[test]
fn what_could_not_be_read_of_a_policy_is_never_written_as_nothing() {
    let mut org = one_member();
    let root = org.root();
    for id in ["p-nocontent", "p-notags", "p-notargets"] {
        org.policy(id, id, "SERVICE_CONTROL_POLICY", "", ALLOW_ALL);
        org.attach(id, &root);
    }
    let mut aws = org.build();
    aws.fail(
        policy_call("describe-policy", "p-nocontent"),
        "AccessDeniedException",
        "denied",
    );
    aws.fail(tags_of("p-notags"), "AccessDeniedException", "denied");
    aws.fail(
        policy_call("list-targets-for-policy", "p-notargets"),
        "AccessDeniedException",
        "denied",
    );
    let result = organization_of(&aws);
    assert_eq!(result.unread.len(), 3, "{:?}", result.unread);

    // Without its document a policy cannot be written, nor what it is attached to.
    assert!(reason(&result, "p-nocontent").contains("could not read its content"));
    assert_eq!(
        reason(&result, "r-demo:p-nocontent"),
        "its policy does not fit"
    );
    let policies = foundation(&result)["spec"]["policies"].as_array().unwrap();
    assert_eq!(policies.len(), 2);
    // Tags left out, not written as none; the package then renders its own.
    assert_eq!(policies[0]["forProvider"], json!({ "name": "p-notags" }));
    assert_eq!(policies[0]["attachments"], json!({ "root": true }));
    // What it is attached to is not known: the policy is written, no attachment is.
    assert_eq!(policies[1]["externalName"], "p-notargets");
    assert!(policies[1].get("attachments").is_none());
    assert!(result
        .ledger
        .entries
        .iter()
        .all(|entry| !entry.resource.id.ends_with(":p-notargets")));

    // An answer without a document is not a document.
    let mut org = one_member();
    org.policy("p-odd", "odd", "SERVICE_CONTROL_POLICY", "", ALLOW_ALL);
    let mut aws = org.build();
    aws.answer(
        policy_call("describe-policy", "p-odd"),
        json!({ "Policy": { "PolicySummary": { "Id": "p-odd" } } }),
    );
    let result = organization_of(&aws);
    assert!(reason(&result, "p-odd").contains("could not read its content"));
    assert_eq!(result.unread.len(), 1);
    assert!(
        result.unread[0]
            .call
            .contains("describe-policy --policy-id p-odd"),
        "{:?}",
        result.unread
    );
}

#[test]
fn an_attachment_the_package_could_not_name_is_left_out_and_the_rest_stays() {
    let mut org = one_member();
    let root = org.root();
    // A unit whose resource name is `ou-to-root`, and a tree of units deep
    // enough that a long policy key no longer fits beside their names.
    let to_root = org.unit(&root, "ou-ab12-cdefgh34", "to-root");
    let mut deep = root.clone();
    for (id, name) in [
        ("ou-ab12-level001", "Mergers-and-Acquisitions"),
        ("ou-ab12-level002", "Northwind-Traders-International"),
        ("ou-ab12-level003", "Europe-Middle-East-and-Africa"),
        ("ou-lob", "Legacy-Line-of-Business-Applications"),
    ] {
        deep = org.unit(&deep, id, name);
    }
    let third = "ou-ab12-level003";
    // `attach-a-to-ou-to-root` twice over: on the root for the policy
    // `a-to-ou`, on the unit `to-root` for the policy `a`.
    org.policy("p-1", "a-to-ou", "SERVICE_CONTROL_POLICY", "", ALLOW_ALL);
    org.attach("p-1", &root);
    org.policy("p-2", "a", "SERVICE_CONTROL_POLICY", "", ALLOW_ALL);
    org.attach("p-2", &to_root);
    // A key as long as a key gets, on units three and four down.
    let long = "x".repeat(63);
    org.policy("p-3", &long, "SERVICE_CONTROL_POLICY", "", ALLOW_ALL);
    for target in [third, deep.as_str(), root.as_str()] {
        org.attach("p-3", target);
    }
    // A target AWS lists that is nothing the scan found, with an id of no known form.
    org.policy("p-4", "stray", "SERVICE_CONTROL_POLICY", "", ALLOW_ALL);
    let mut aws = org.build();
    aws.answer(
        policy_call("list-targets-for-policy", "p-4"),
        json!({ "Targets": [
            { "TargetId": "OU-GONE", "Name": "Gone", "Type": "ORGANIZATIONAL_UNIT" },
            { "TargetId": "r-demo", "Name": "Root", "Type": "ROOT" },
        ]}),
    );
    let result = organization_of(&aws);
    let policies = foundation(&result)["spec"]["policies"].as_array().unwrap();
    let attachments = |index: usize| policies[index]["attachments"].clone();

    assert_eq!(attachments(0), json!({ "root": true }));
    // The name is taken: by its id, which gives another name.
    assert_eq!(attachments(1), json!({ "targetIds": ["ou-ab12-cdefgh34"] }));
    // Three down, the Usage's name would be 2 * 63 + 33 + 89 = 248 characters
    // by path, which a name holds. Four down it would be 285: by id, and this
    // unit's id is not one the package takes for a unit it does not find by path.
    assert_eq!(policies[2]["name"], long);
    assert_eq!(
        attachments(2),
        json!({ "root": true, "organizationalUnits": ["Mergers-and-Acquisitions/Northwind-Traders-International/Europe-Middle-East-and-Africa"] })
    );
    assert!(matches!(
        disposition(&result, "ou-lob"),
        Disposition::Adopted { .. }
    ));
    let reason_of_long = reason(&result, "ou-lob:p-3");
    assert!(
        reason_of_long.contains("a name another attachment has or one of more than 253 characters")
            && reason_of_long.contains("(`ou-lob`)"),
        "{reason_of_long}"
    );
    // Its policy and the policy's other attachments are written all the same.
    assert!(matches!(
        disposition(&result, "p-3"),
        Disposition::Adopted { .. }
    ));
    assert!(matches!(
        disposition(&result, "r-demo:p-3"),
        Disposition::Adopted { .. }
    ));

    assert_eq!(attachments(3), json!({ "root": true }));
    assert!(
        reason(&result, "OU-GONE:p-4").contains("has an id (`OU-GONE`) the package does not take")
    );
    assert!(!foundation(&result).to_string().contains("OU-GONE"));
}

#[test]
fn a_long_key_on_a_deep_unit_is_attached_by_the_units_id() {
    let mut org = one_member();
    let mut deep = org.root();
    for (id, name) in [
        ("ou-ab12-level001", "Mergers-and-Acquisitions"),
        ("ou-ab12-level002", "Northwind-Traders-International"),
        ("ou-ab12-level003", "Europe-Middle-East-and-Africa"),
        ("ou-ab12-level004", "Legacy-Line-of-Business-Applications"),
    ] {
        deep = org.unit(&deep, id, name);
    }
    org.policy(
        "p-long",
        &"x".repeat(63),
        "SERVICE_CONTROL_POLICY",
        "",
        ALLOW_ALL,
    );
    org.attach("p-long", &deep);
    org.policy("p-short", "short", "SERVICE_CONTROL_POLICY", "", ALLOW_ALL);
    org.attach("p-short", &deep);
    let result = organization_of(&org.build());
    let policies = &foundation(&result)["spec"]["policies"];
    // The unit is the Foundation's, and its path names it where the name fits.
    assert_eq!(
        policies[0]["attachments"],
        json!({ "targetIds": ["ou-ab12-level004"] })
    );
    assert_eq!(
        policies[1]["attachments"],
        json!({ "organizationalUnits": ["Mergers-and-Acquisitions/Northwind-Traders-International/Europe-Middle-East-and-Africa/Legacy-Line-of-Business-Applications"] })
    );
    for id in ["ou-ab12-level004:p-long", "ou-ab12-level004:p-short"] {
        assert!(
            matches!(disposition(&result, id), Disposition::Adopted { .. }),
            "{id}"
        );
    }
}

#[test]
fn accounts_without_the_role_the_provider_configs_assume_are_named() {
    let role = |account: &str| {
        AwsCall::new("iam", "get-role")
            .account(account)
            .arg("--role-name", "OrganizationAccountAccessRole")
    };
    let mut org = one_member();
    let root = org.root();
    org.account(
        &root,
        "100000000003",
        "Invited",
        "invited@example.com",
        "ACTIVE",
    );
    org.account(
        &root,
        "100000000004",
        "Denied",
        "denied@example.com",
        "ACTIVE",
    );
    org.without_access_role("100000000003");
    let mut aws = org.build();
    aws.fail(
        role("100000000004"),
        "AccessDenied",
        "not authorized to perform: iam:GetRole",
    );
    let result = organization_of(&aws);

    let has_role: Vec<Option<bool>> = result
        .inventory
        .organization
        .accounts
        .iter()
        .map(|account| account.access_role)
        .collect();
    // The management account is not asked; a denied read is not an answer.
    assert_eq!(has_role, [None, Some(false), None, Some(true)]);
    assert_eq!(result.unread.len(), 1);
    assert_eq!(
        result.unread[0].call,
        "iam get-role --role-name OrganizationAccountAccessRole [account 100000000004]"
    );
    let note = domains::organization::access_role_note(&result.inventory.organization).unwrap();
    assert!(
        note.contains("100000000003 (Invited)") && !note.contains("100000000004"),
        "{note}"
    );
    // The account is imported all the same: that is read through the management account.
    assert!(matches!(
        disposition(&result, "100000000003"),
        Disposition::Adopted { .. }
    ));

    let result = organization_of(&one_member().build());
    assert_eq!(
        domains::organization::access_role_note(&result.inventory.organization),
        None
    );
}

#[test]
fn an_account_states_a_role_of_its_own_only_when_the_scan_knows_one() {
    const ID: &str = "100000000002";
    const STATED: &str = "OrganizationAccountAccessRole";
    let get_role = |name: &str| {
        AwsCall::new("iam", "get-role")
            .account(ID)
            .arg("--role-name", name)
    };
    // One member account, read as `arn`: (what the Foundation says of its
    // role, the scan). `role` is the one `arn` is a session of, by its path.
    let read_as = |arn: Option<&str>, has_stated: bool, role: Option<(&str, &str)>| {
        let mut org = one_member();
        if !has_stated {
            org.without_access_role(ID);
        }
        let mut aws = org.build();
        if let Some(arn) = arn {
            aws.answer(
                AwsCall::new("sts", "get-caller-identity").account(ID),
                json!({ "Account": arn.split(':').nth(4), "Arn": arn }),
            );
        }
        if let Some((path, name)) = role {
            aws.answer(
                get_role(name),
                json!({ "Role": { "Path": path, "RoleName": name } }),
            );
        }
        let result = organization_of(&aws);
        (
            foundation(&result)["spec"]["accounts"][0]
                .get("roleName")
                .cloned(),
            result,
        )
    };
    let session = |role: &str| format!("arn:aws:sts::{ID}:assumed-role/{role}/someone");

    // Not the role stated for all, which is not there: the one it was read
    // through, with the path a session does not show.
    let (role, result) = read_as(
        Some(&session("Auditor")),
        false,
        Some(("/security/", "Auditor")),
    );
    assert_eq!(role, Some(json!("security/Auditor")));
    assert_eq!(
        foundation(&result)["spec"]["memberAccountsProviderConfigs"]["roleName"],
        STATED
    );
    assert!(result.unread.is_empty(), "{:?}", result.unread);
    assert_eq!(result.notes.len(), 1);
    assert!(result.notes[0].contains("found no role named `OrganizationAccountAccessRole` there: 100000000002 (App) through `security/Auditor`."), "{:?}", result.notes);

    // The role stated for all is there too: that one, whatever the scan used.
    let (role, result) = read_as(Some(&session("Auditor")), true, Some(("/", "Auditor")));
    assert_eq!((role, result.notes.len()), (None, 0));

    // Read as nothing a provider config could assume: a user, a role that
    // only IAM Identity Center signs in to, or nobody knows what.
    let sso = "AWSReservedSSO_Admin_0123456789abcdef";
    for (arn, own) in [
        (Some(format!("arn:aws:iam::{ID}:user/someone")), None),
        (
            Some(session(sso)),
            Some(("/aws-reserved/sso.amazonaws.com/", sso)),
        ),
        (None, None),
    ] {
        let (role, result) = read_as(arn.as_deref(), false, own);
        assert_eq!(role, None, "{arn:?}");
        assert!(result.notes[0].starts_with("1 of the member accounts has no role named `OrganizationAccountAccessRole`: 100000000002 (App)."), "{:?}", result.notes);
        let readme = readme::markdown(&result);
        assert!(
            readme.contains(
                "- No role is known for `100000000002` (App): the scan found no such role there"
            ),
            "{readme}"
        );
        // Who it was is nobody's business but the report's.
        assert!(
            !readme.contains("someone") && !readme.contains(sso),
            "{readme}"
        );
    }

    // A session of the role stated for all is proof of it, IAM or not.
    let mut aws = one_member().build();
    aws.answer(
        AwsCall::new("sts", "get-caller-identity").account(ID),
        json!({ "Account": ID, "Arn": session(STATED) }),
    );
    aws.fail(
        get_role(STATED),
        "AccessDenied",
        "not authorized to perform: iam:GetRole",
    );
    let result = organization_of(&aws);
    assert_eq!(
        result.inventory.organization.accounts[1].access_role,
        Some(true)
    );
    assert!(result.unread.is_empty() && result.notes.is_empty());

    // Credentials for another account say nothing about this one, and
    // everything read with them is that other account's.
    let (role, result) = read_as(
        Some("arn:aws:sts::100000000009:assumed-role/Auditor/someone"),
        false,
        Some(("/", "Auditor")),
    );
    assert_eq!(role, None);
    assert_eq!(result.unread.len(), 1);
    assert_eq!(
        result.unread[0].call,
        "sts get-caller-identity [account 100000000002]"
    );
    assert!(
        result.unread[0]
            .message
            .contains("are for account 100000000009"),
        "{:?}",
        result.unread
    );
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
    assert!(matches!(
        disposition(&result, "100000000002"),
        Disposition::Adopted { .. }
    ));
    assert_eq!(
        reason(&result, "100000000003"),
        "account status is PENDING_CLOSURE"
    );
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
fn a_recording_replays_with_the_role_it_was_read_through() {
    let role_of = |dir: &std::path::Path| {
        let result = scan(&ReplayAws::new(dir.to_path_buf()), &options()).unwrap();
        foundation(&result)["spec"]["memberAccountsProviderConfigs"]["roleName"].clone()
    };
    let dir = temp_dir();
    let mut aws = one_member().build();
    aws.member_role = Some("ReadOnlyScan".to_string());
    aws.dump(&dir).unwrap();
    assert_eq!(role_of(&dir), "ReadOnlyScan");
    // Recorded again without a role: the earlier one does not linger.
    one_member().build().dump(&dir).unwrap();
    assert_eq!(role_of(&dir), "OrganizationAccountAccessRole");
    // A recording from before recordings said so.
    std::fs::remove_file(dir.join("member-role.txt")).unwrap();
    assert_eq!(role_of(&dir), "OrganizationAccountAccessRole");
    std::fs::remove_dir_all(dir).unwrap();
}

/// What `hops scan` is run with when these are its flags.
fn args(flags: &[&str]) -> ScanArgs {
    let command = <ScanArgs as clap::Args>::augment_args(clap::Command::new("scan"));
    let matches = command
        .try_get_matches_from([&["scan"], flags].concat())
        .unwrap();
    <ScanArgs as clap::FromArgMatches>::from_arg_matches(&matches).unwrap()
}

/// Every file below `root`, by path, without the one thing `hops scan`
/// writes that is the time of day.
fn files(root: &Path) -> BTreeMap<String, String> {
    fn read(root: &Path, dir: &Path, into: &mut BTreeMap<String, String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                read(root, &path, into);
            } else {
                let text = std::fs::read_to_string(&path).unwrap();
                let text: Vec<&str> = text
                    .lines()
                    .filter(|line| !line.contains("\"scanned_at\""))
                    .collect();
                into.insert(
                    path.strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                    text.join("\n"),
                );
            }
        }
    }
    let mut files = BTreeMap::new();
    read(root, root, &mut files);
    files
}

#[test]
fn a_replay_is_the_scan_that_was_recorded_unless_told_otherwise() {
    let dir = temp_dir();
    let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let recording = path("recording");
    synth::acme().dump(&dir.join("recording")).unwrap();
    // One of the two regions there are answers for, and parts in no order.
    let flags = ScanFlags {
        regions: vec!["eu-west-1".to_string()],
        only: vec!["network".to_string(), "ecr".to_string()],
        name: "beta".to_string(),
        namespace: "platform".to_string(),
        provider_config: "aws".to_string(),
    };
    record_flags(&dir.join("recording"), &flags).unwrap();
    let recorded = ScanOptions {
        name: "beta",
        namespace: "platform",
        provider_config: "aws",
        regions: flags.regions.clone(),
        only: flags.only.clone(),
    };
    write_output(
        &dir.join("recorded"),
        &scan(&synth::acme(), &recorded).unwrap(),
    )
    .unwrap();
    let recorded = files(&dir.join("recorded"));
    assert!(
        recorded.contains_key("foundation/beta.yaml")
            && recorded
                .keys()
                .any(|path| path.starts_with("registry-caches/"))
    );

    // Told nothing, and told the same in another order.
    run(&args(&["--replay", &recording, "--output", &path("bare")])).unwrap();
    assert!(files(&dir.join("bare")) == recorded);
    run(&args(&[
        "--replay",
        &recording,
        "--output",
        &path("same"),
        "--only",
        "ecr",
        "--only",
        "network",
        "--region",
        "eu-west-1",
        "--name",
        "beta",
    ]))
    .unwrap();
    assert!(files(&dir.join("same")) == recorded);

    // Told to read something else: refused by name, with nothing written.
    for (told, says) in [
        (["--region", "us-east-1"], "--region differs: the recording was made with --region eu-west-1, and this replay has --region us-east-1; leave --region out"),
        (["--only", "eks"], "--only differs: the recording was made with --only network --only ecr, and this replay has --only eks; leave --only out"),
    ] {
        let error = run(&args(&[&["--replay", &recording, "--output", &path("other")], &told[..]].concat())).unwrap_err().to_string();
        assert!(error.starts_with(says), "{error}");
        assert!(!dir.join("other").exists());
    }
    // Every region an account has, or every part, is another scan too.
    record_flags(
        &dir.join("recording"),
        &ScanFlags {
            regions: Vec::new(),
            ..flags.clone()
        },
    )
    .unwrap();
    let error = run(&args(&[
        "--replay",
        &recording,
        "--output",
        &path("other"),
        "--region",
        "eu-west-1",
    ]))
    .unwrap_err()
    .to_string();
    assert!(
        error.contains(
            "the recording was made without --region, and this replay has --region eu-west-1"
        ),
        "{error}"
    );

    // What the files are called is not read from AWS: the flag is obeyed.
    record_flags(&dir.join("recording"), &flags).unwrap();
    run(&args(&[
        "--replay",
        &recording,
        "--output",
        &path("renamed"),
        "--name",
        "foundation",
    ]))
    .unwrap();
    let renamed = files(&dir.join("renamed"));
    assert!(
        renamed["foundation/foundation.yaml"].contains("namespace: platform")
            && !renamed.contains_key("foundation/beta.yaml")
    );

    // A recording that names a part there is no more, or says nothing sensible.
    record_flags(
        &dir.join("recording"),
        &ScanFlags {
            only: vec!["vpc".to_string()],
            ..flags
        },
    )
    .unwrap();
    let error = run(&args(&["--replay", &recording, "--output", &path("other")]))
        .unwrap_err()
        .to_string();
    assert!(error.starts_with("--only vpc: choose from "), "{error}");
    std::fs::write(dir.join("recording/scan-flags.json"), "{}").unwrap();
    let error = run(&args(&["--replay", &recording, "--output", &path("other")]))
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("scan-flags.json does not say which flags"),
        "{error}"
    );
    assert!(!dir.join("other").exists());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_recording_that_does_not_say_its_flags_replays_with_the_ones_given() {
    let dir = temp_dir();
    let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
    synth::acme().dump(&dir.join("recording")).unwrap();
    assert!(!dir.join("recording/scan-flags.json").exists());
    let given = ScanOptions {
        regions: vec!["us-east-1".to_string()],
        only: vec!["ecr".to_string()],
        ..options()
    };
    write_output(&dir.join("scanned"), &scan(&synth::acme(), &given).unwrap()).unwrap();
    run(&args(&[
        "--replay",
        &path("recording"),
        "--output",
        &path("replayed"),
        "--region",
        "us-east-1",
        "--only",
        "ecr",
        "--name",
        "acme",
    ]))
    .unwrap();
    assert!(files(&dir.join("replayed")) == files(&dir.join("scanned")));
    // Left out, they are what they are for any scan.
    run(&args(&[
        "--replay",
        &path("recording"),
        "--output",
        &path("bare"),
    ]))
    .unwrap();
    assert!(dir.join("bare/foundation/foundation.yaml").is_file());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_directory_in_use_is_refused_before_anything_is_read() {
    let dir = temp_dir();
    let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
    std::fs::create_dir(dir.join("empty")).unwrap();
    std::fs::create_dir(dir.join("used")).unwrap();
    std::fs::write(dir.join("used/file"), "").unwrap();
    // A profile nobody has: were a check to go missing, `aws` would fail on
    // it before it sent anything. A recording with no answers fails likewise.
    let profile = format!("hops-scan-test-{}", uuid::Uuid::new_v4());
    let error = |flags: &[&str]| run(&args(flags)).unwrap_err().to_string();
    let live = |flags: &[&str]| error(&[&["--profile", profile.as_str()], flags].concat());

    let output_used = format!(
        "{} already exists and is not empty; pass a new --output directory",
        path("used")
    );
    assert_eq!(live(&["--output", &path("used")]), output_used);
    assert_eq!(
        error(&["--replay", &path("empty"), "--output", &path("used")]),
        output_used
    );
    assert_eq!(error(&["--demo", "--output", &path("used")]), output_used);

    assert_eq!(
        live(&["--output", &path("new"), "--record", &path("used")]),
        format!(
            "{} already exists and is not empty; pass a new --record directory",
            path("used")
        )
    );
    // A recording inside the output would have the output refused at the end.
    for record in [path("new"), path("new/recording")] {
        assert_eq!(
            live(&["--output", &path("new"), "--record", &record]),
            format!(
                "--record {record} is inside --output {}; pass a directory outside it",
                path("new")
            )
        );
    }
    // Nothing was made on the way to any of these.
    assert_eq!(files(&dir).into_keys().collect::<Vec<_>>(), ["used/file"]);
    assert!(!dir.join("new").exists());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_scan_of_some_parts_says_which_and_that_its_figures_are_of_those() {
    // Each part by the name `--only` has for it and the one the report has.
    let parts = [
        ("identity_center", "IAM Identity Center"),
        ("ipam", "IPAM"),
        ("network", "Networks (VPCs, subnets, routing, NAT)"),
        ("eks", "EKS clusters"),
        ("ecr", "ECR pull-through caches"),
        ("security", "Security posture (for the score)"),
    ];
    assert_eq!(parts.map(|(name, _)| name), DOMAIN_NAMES);
    let organization = "Organization, organizational units, accounts";
    let of_the_parts = "% of the parts scanned)";
    for (only, _) in parts {
        let result = scan(
            &synth::acme(),
            &ScanOptions {
                only: vec![only.to_string()],
                ..options()
            },
        )
        .unwrap();
        let (markdown, json, readme) = (
            report::markdown(&result),
            report::json(&result),
            readme::markdown(&result),
        );
        assert!(
            markdown.contains(&format!("- {organization}: scanned\n")),
            "{markdown}"
        );
        assert_eq!(
            json["coverage"][0],
            json!({ "what": organization, "scanned": true, "leftOutByOnly": false })
        );
        let mut left_out = Vec::new();
        for (index, (name, what)) in parts.into_iter().enumerate() {
            let scanned = name == only;
            let state = if scanned {
                "scanned"
            } else {
                "left out by `--only`, not scanned"
            };
            assert!(
                markdown.contains(&format!("- {what}: {state}\n")),
                "{markdown}"
            );
            assert_eq!(
                json["coverage"][index + 1],
                json!({ "what": what, "scanned": scanned, "leftOutByOnly": !scanned })
            );
            if !scanned {
                left_out.push(what);
            }
        }
        let note = format!(
            "**This is a scan of some parts only.** `--only` left out: {}. Nothing here",
            left_out.join("; ")
        );
        assert!(
            markdown.contains(&note) && readme.contains(&note),
            "{markdown}\n---\n{readme}"
        );
        assert!(
            markdown.contains(of_the_parts) && readme.contains(of_the_parts),
            "{markdown}\n---\n{readme}"
        );
        assert_eq!(json["summary"]["partial"], true);
        // Nothing was read to score, so there is no score, least of all 100%.
        let scored = only == "security";
        assert_eq!(
            markdown.contains(
                "## Security score\n\nNo score: `--only` left the security posture out.\n"
            ),
            !scored,
            "{markdown}"
        );
        assert_eq!(json["securityScore"].is_null(), !scored);
    }

    // Everything, not asked for by name and asked for by name.
    for only in [
        Vec::new(),
        DOMAIN_NAMES.iter().map(|name| name.to_string()).collect(),
    ] {
        let result = scan(&synth::acme(), &ScanOptions { only, ..options() }).unwrap();
        let (markdown, json, readme) = (
            report::markdown(&result),
            report::json(&result),
            readme::markdown(&result),
        );
        for text in [&markdown, &readme] {
            assert!(
                !text.contains("--only") && !text.contains("parts scanned"),
                "{text}"
            );
        }
        assert_eq!(json["summary"]["partial"], false);
        assert!(json["coverage"]
            .as_array()
            .unwrap()
            .iter()
            .all(|part| part["scanned"] == true && part["leftOutByOnly"] == false));
        assert!(json["securityScore"].is_object());
    }
}

#[test]
fn the_plan_check_of_a_scan_of_some_parts_says_so_wherever_it_gives_a_percentage() {
    let mut result = scan(
        &synth::acme(),
        &ScanOptions {
            only: vec!["eks".to_string()],
            ..options()
        },
    )
    .unwrap();
    let plan = super::verify::plan::report(Vec::new(), &result.ledger);
    assert!(
        plan.headline.sentence().contains("0.0% of the"),
        "{}",
        plan.headline.sentence()
    );
    result.plan = Some(plan);
    let dir = temp_dir();
    write_output(&dir, &result).unwrap();
    let files = files(&dir);
    assert!(
        files["report/plan.md"].starts_with(
            "**This is a scan of some parts only.** `--only` left out: IAM Identity Center;"
        ),
        "{}",
        files["report/plan.md"]
    );
    assert!(files["report/plan.md"].contains("\n\n## Plan check\n"));
    // Twice, in two sections far apart.
    assert_eq!(
        files["README.md"]
            .matches("That is of the parts scanned: `--only` left out others.")
            .count(),
        2
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn from_a_member_account_the_scan_stops_and_says_where_to_run_it() {
    // What AWS answers a member account: which organization, and no more.
    let mut aws = MemoryAws::default();
    aws.answer(
        AwsCall::new("sts", "get-caller-identity"),
        json!({ "Account": "100000000002", "Arn": "arn:aws:iam::100000000002:user/dev" }),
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
    let error = scan(&aws, &options())
        .err()
        .expect("nothing can be scanned")
        .to_string();
    assert_eq!(
        error,
        "account 100000000002 is a member account of organization o-test, and could not list the organization's accounts \
         (organizations list-roots: AccessDeniedException You don't have permissions to access this resource). Nothing was scanned. \
         Run the scan with credentials for the management account, 100000000001, or for a member account that is a delegated administrator of the organization"
    );
}

/// AWS lets a delegated administrator make every read of the organization
/// the scan makes. That such an account is not the management account
/// changes nothing in what is written.
#[test]
fn from_a_delegated_administrator_the_scan_writes_what_it_writes_from_the_management_account() {
    let mut aws = synth::acme();
    let from_management = written(scan(&aws, &options()).unwrap());
    aws.answer(
        AwsCall::new("sts", "get-caller-identity"),
        json!({ "Account": "333333333333", "Arn": "arn:aws:sts::333333333333:assumed-role/ReadOnly/scan" }),
    );
    let from_member = written(scan(&aws, &options()).unwrap());
    assert!(from_management.len() > 20);
    for (path, text) in from_management
        .iter()
        .filter(|(path, _)| !path.starts_with("report/"))
    {
        assert!(from_member.get(path) == Some(text), "{path} differs");
    }
    assert_eq!(from_member.len(), from_management.len());
}

/// `scripts/scan-check.sh run` with a stand-in for `hops` and `kubectl`, and
/// nothing else on PATH that could reach a cluster or AWS: the flags it
/// gives `hops scan check mutations`.
#[cfg(unix)]
fn mutation_flags(flags: &[&str]) -> Vec<String> {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir();
    let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
    for (name, script) in [
        ("hops", format!("#!/bin/bash\n[ \"$3\" = mutations ] && printf '%s\\n' \"${{@:4}}\" > '{}'\nexit 0\n", path("flags"))),
        ("kubectl", "#!/bin/bash\necho kind-hops-scan-check-test\n".to_string()),
    ] {
        std::fs::write(dir.join(name), script).unwrap();
        std::fs::set_permissions(dir.join(name), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::create_dir(dir.join("report")).unwrap();
    for file in ["report/report.json", "kubeconfig", "credentials"] {
        std::fs::write(dir.join(file), "{}").unwrap();
    }
    let output = std::process::Command::new("/bin/bash")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/scripts/scan-check.sh"
        ))
        .args([
            "run",
            "--kubeconfig",
            &path("kubeconfig"),
            "--output",
            &path(""),
            "--credentials",
            &path("credentials"),
        ])
        .args(flags)
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
        .env("HOME", &dir)
        .env("HOPS", path("hops"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let given = std::fs::read_to_string(dir.join("flags")).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    given.lines().map(str::to_string).collect()
}

#[cfg(unix)]
#[test]
fn the_check_script_reads_cloudtrail_through_the_member_role_it_was_given_once() {
    let roles = |flags: &[&str]| -> Vec<String> {
        let given = mutation_flags(flags);
        // They are flags `mutations` takes, as often as it takes them.
        let command = <super::ScanCli as clap::Args>::augment_args(clap::Command::new("scan"));
        command
            .try_get_matches_from(
                [
                    &["scan", "check", "mutations"],
                    &given.iter().map(String::as_str).collect::<Vec<_>>()[..],
                ]
                .concat(),
            )
            .unwrap();
        given
            .windows(2)
            .filter(|pair| ["--member-role", "--principal"].contains(&pair[0].as_str()))
            .map(|pair| pair.join(" "))
            .collect()
    };
    assert_eq!(
        roles(&["--member-role", "Reader"]),
        ["--principal Reader", "--member-role Reader"]
    );
    assert_eq!(
        roles(&["--member-role", "Reader", "--", "--profile", "acme"]),
        ["--principal Reader", "--member-role Reader"]
    );
    // Given for `mutations` too, that one alone, as before.
    assert_eq!(
        roles(&["--member-role", "Reader", "--", "--member-role", "Auditor"]),
        ["--principal Reader", "--member-role Auditor"]
    );
    assert!(
        mutation_flags(&["--member-role", "Reader", "--", "--member-role=Auditor"])
            .iter()
            .all(|flag| flag != "--member-role")
    );
    assert_eq!(
        roles(&["--", "--member-role", "Auditor"]),
        ["--member-role Auditor"]
    );
    assert!(roles(&["--", "--profile", "acme"]).is_empty());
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
        AwsCall::new("ec2", "describe-regions")
            .account("100000000001")
            .region("us-east-1"),
        json!({ "Regions": [] }),
    );
    let result = scan(&aws, &options()).unwrap();
    assert!(!result
        .manifests
        .iter()
        .any(|manifest| manifest.document["kind"] == "Foundation"));
    // "Not in an organization" is an answer, not an unread.
    assert!(!result
        .unread
        .iter()
        .any(|unread| unread.call.contains("organizations")));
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
    assert!(
        result
            .unread
            .iter()
            .any(|unread| unread.call.contains("list-roots")
                && unread.code == "AccessDeniedException")
    );
    assert!(report::markdown(&result).contains("## Could not read"));
}

#[test]
fn scan_fails_when_the_caller_cannot_be_identified() {
    assert!(scan(&MemoryAws::default(), &options()).is_err());
}

/// What sigs.k8s.io/yaml v1.6.0, which kubectl reads a file with, made of
/// each of these as serde_yaml writes it: a boolean or a number.
#[test]
fn text_kubectl_would_read_as_something_else_is_quoted() {
    let misread = [
        "y", "N", "yes", "No", "NO", "on", "OFF", "1_000", "-1_0", "+1_0", "1_", "1__2", "09_1",
        "0_1", "1_0.5", "1e_3", "0b1_0", "0B1_0", "0x1_F", "0X1_F", "0O17", "+0X1F", "-0B1", "+_1",
        "-._01", "0b+1",
    ];
    for text in misread {
        assert_eq!(
            yaml(&json!({ "locale": text })).unwrap(),
            format!("locale: '{text}'\n")
        );
        assert_eq!(
            yaml(&json!([{ text: [text] }])).unwrap(),
            format!("- '{text}':\n  - '{text}'\n")
        );
    }
    // Everything else as serde_yaml has it: a value that is no text, a word
    // inside a longer text, and what it quotes by itself.
    let document = json!({
        "observed": true, "count": 1000, "none": null, "title": "On call: yes", "lines": "no\nyes\n",
        "id": "111111111111", "postalCode": "02139", "language": "nb", "word": "true", "at": "@home",
        "cidr": "10.0.0.0/8_ipam-pool-0a1b", "name": "1_prod",
        "uuid": "9f8e7d6c-5b4a-4c3d-9e2f-1a0b9c8d7e6f", "thumbprint": "9e99a48a9960b14926bb7f3b02e22da2b0ab7280",
        "hex": "0b9c8d7e", "upper": "9E99A48A9960B149",
    });
    assert_eq!(
        yaml(&document).unwrap(),
        serde_yaml::to_string(&document).unwrap()
    );
    // Whatever it writes reads back as the document.
    let document = json!({ "no": { "a": ["yes", "@y", "'no'", "1_0", true, 1.5] } });
    assert_eq!(
        serde_yaml::from_str::<Value>(&yaml(&document).unwrap()).unwrap(),
        document
    );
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
    assert_eq!(
        dns_label("Storefront Prod").as_deref(),
        Some("storefront-prod")
    );
    assert_eq!(
        dns_label("  --Weird__Name!! ").as_deref(),
        Some("weird-name")
    );
    assert_eq!(dns_label("日本"), None);

    let mut names = Names::default();
    assert_eq!(names.assign("111111111111", "Prod", "account"), "prod");
    assert_eq!(
        names.assign("222222222222", "prod", "account"),
        "prod-222222"
    );
    assert_eq!(
        names.assign("333333333333", "日本", "account"),
        "account-333333"
    );
    // Asking again returns the same name.
    assert_eq!(
        names.assign("222222222222", "anything", "account"),
        "prod-222222"
    );
    assert_eq!(names.get("444444444444"), None);
}

#[test]
fn cli_errors_keep_their_aws_code() {
    let error = parse_cli_error(
        "\nAn error occurred (AccessDeniedException) when calling the ListRoots operation: You don't have permissions.\n",
    );
    assert_eq!(error.code, "AccessDeniedException");
    assert_eq!(error.message, "You don't have permissions.");
    assert_eq!(
        parse_cli_error("Unable to locate credentials").code,
        "CliError"
    );
}

#[test]
fn transcript_paths_depend_only_on_the_call() {
    let plain = AwsCall::new("organizations", "list-roots");
    assert_eq!(
        plain.transcript_path(),
        PathBuf::from("_caller/_global/organizations.list-roots.json")
    );
    let a = AwsCall::new("ec2", "describe-vpcs")
        .account("123")
        .region("us-east-1")
        .arg("--x", "1");
    let b = AwsCall::new("ec2", "describe-vpcs")
        .account("123")
        .region("us-east-1")
        .arg("--x", "2");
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
            Some(dice) if !spared && (dice >> 8) % 7 == 0 => Err(AwsError::new(
                "AccessDeniedException",
                "denied for the test",
            )),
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
    let accounts = scan(&aws, &options())
        .unwrap()
        .inventory
        .organization
        .accounts;
    for account in accounts {
        aws.answer(
            AwsCall::new("ec2", "describe-regions").account(&account.id).region("us-east-1"),
            json!({ "Regions": synth::DEMO_REGIONS.iter().map(|region| json!({ "RegionName": region })).collect::<Vec<_>>() }),
        );
    }
    aws
}

/// Every file `hops scan` writes for this result, by path.
fn written(result: ScanResult) -> BTreeMap<String, String> {
    let dir = temp_dir();
    write_output(&dir, &result).unwrap();
    let files = files(&dir);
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
    for (options, uneven) in [
        (&chosen, None),
        (&discovered, None),
        (&chosen, Some(1)),
        (&discovered, Some(2)),
    ] {
        let aws = Slow::new(&acme, Duration::ZERO, uneven);
        let result = scan_with(&aws, options, 1).unwrap();
        let unread = result.unread.len();
        let (one_at_a_time, calls) = (written(result), aws.calls());
        println!(
            "{} calls, {unread} without an answer, {} files ({uneven:?})",
            calls.len(),
            one_at_a_time.len()
        );
        // Enough was read, and enough of it failed, for an order to go wrong.
        assert!(calls.len() > 300 && (uneven.is_none() || unread > 50));

        let several: &[usize] = if uneven.is_some() { &[3, 8, 16] } else { &[8] };
        for &concurrency in several {
            let aws = Slow::new(&acme, Duration::from_micros(100), uneven);
            let files = written(scan_with(&aws, options, concurrency).unwrap());
            // File by file, so that a failure names the file.
            for (path, text) in &one_at_a_time {
                assert!(
                    files.get(path) == Some(text),
                    "{path} differs with {concurrency} reads in flight ({uneven:?})"
                );
            }
            assert_eq!(files.len(), one_at_a_time.len());
            // The same reads were made, each as many times.
            assert_eq!(
                aws.calls(),
                calls,
                "{concurrency} reads in flight ({uneven:?})"
            );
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
        assert!(
            most <= concurrency,
            "{most} reads in flight, {concurrency} asked for"
        );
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
    assert!(
        scan.faster() > 4.0,
        "{:.1} times faster: {:?} for calls of {:?}",
        scan.faster(),
        scan.took,
        scan.in_calls
    );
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
        ["first", "second, one", "second, two", "third", "fourth"]
            .map(|name| unanswered(name).to_string())
    );
}

#[test]
fn regions_that_cannot_be_listed_are_read_once_and_noted_where_first_asked() {
    let regions = |account: &str| {
        AwsCall::new("ec2", "describe-regions")
            .account(account)
            .region("us-east-1")
    };
    let mut answers = MemoryAws::default();
    answers.answer(
        regions("1"),
        json!({ "Regions": [{ "RegionName": "us-west-2" }, { "RegionName": "eu-west-1" }] }),
    );
    let aws = Slow::new(&answers, Duration::from_millis(1), None);
    let ctx = Ctx::new(&aws, Vec::new()).concurrency(8);
    // Eight askers of each account at the same moment; account 2 has no answer.
    let asked = ctx.for_each_parallel((0..16).collect(), |ctx, asker: u32| {
        ctx.read(unanswered(&format!("{asker:02}")));
        ctx.regions(if asker % 2 == 0 { "1" } else { "2" })
    });
    for (asker, regions) in asked.iter().enumerate() {
        let expected: &[&str] = if asker % 2 == 0 {
            &["eu-west-1", "us-west-2"]
        } else {
            &[]
        };
        assert_eq!(regions, expected);
    }
    assert_eq!(
        aws.calls()
            .iter()
            .filter(|call| call.contains("describe-regions"))
            .count(),
        2
    );

    // Noted once: by the first that asked in the order of the items, which
    // is asker 01, whoever got to it first.
    let mut expected: Vec<String> = (0..16)
        .map(|asker| unanswered(&format!("{asker:02}")).to_string())
        .collect();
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
        assert!(
            std::thread::current().id() == caller,
            "an item fails on a thread that helps"
        );
    });
}

/// The two texts a user of `hops scan` reads: the README and the reference
/// the Hops skill ships with.
#[test]
fn the_documentation_has_every_flag_and_the_number_of_operations() {
    let command = <super::ScanArgs as clap::Args>::augment_args(clap::Command::new("scan"));
    let operations = domains::operations()
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    for (name, text) in [
        ("README.md", include_str!("../../../README.md")),
        (
            "skills/claude/references/scan.md",
            include_str!("../../../skills/claude/references/scan.md"),
        ),
    ] {
        for flag in command
            .get_arguments()
            .filter_map(|argument| argument.get_long())
        {
            let row = |line: &str| {
                line.strip_prefix(&format!("| `--{flag}"))
                    .is_some_and(|rest| rest.starts_with(['`', ' ']))
            };
            assert!(
                text.lines().any(row),
                "{name} has no table row for --{flag}"
            );
        }
        let sentence = format!("{operations} operations pass");
        assert!(text.contains(&sentence), "{name} should say \"{sentence}\"");
    }
}
