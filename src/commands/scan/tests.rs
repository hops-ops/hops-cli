use super::aws::{ensure_read_only, parse_cli_error, AwsCall, AwsReader, MemoryAws, ReplayAws};
use super::core::{dns_label, Disposition, Names};
use super::synth::{self, OrgBuilder};
use super::{domains, report, scan, write_output, ScanOptions, ScanResult};
use serde_json::{json, Value};
use std::path::PathBuf;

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
    assert_eq!(spec["organization"]["managementPolicies"], json!(["Observe"]));
    assert_eq!(
        spec["organization"]["awsServiceAccessPrincipals"],
        json!(["cloudtrail.amazonaws.com", "ipam.amazonaws.com", "ram.amazonaws.com", "sso.amazonaws.com"])
    );

    // Parents come before children, and the OU with a space is left out.
    let paths: Vec<&str> = spec["organizationalUnits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|unit| unit["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        paths,
        ["Security", "Infrastructure", "Workloads", "Workloads/Prod", "Workloads/NonProd"]
    );

    let accounts = spec["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 8);
    let storefront = accounts
        .iter()
        .find(|account| account["externalName"] == "666666666666")
        .unwrap();
    assert_eq!(
        storefront,
        &json!({
            "name": "storefront-prod",
            "email": "aws+store-prod@acme.example",
            "ou": "Workloads/Prod",
            "externalName": "666666666666",
        })
    );

    assert_eq!(
        spec["delegatedAdministrators"],
        json!([{ "servicePrincipal": "ipam.amazonaws.com", "account": "network" }])
    );
}

#[test]
fn every_resource_is_accounted_for_once_with_a_reason() {
    let result = scan(&synth::acme(), &options()).unwrap();
    // Organization kinds only; other domains test their own resources.
    // 1 organization + 6 units + 12 accounts + 2 delegations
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
    assert_eq!(counts, (15, 4, 2));

    assert!(matches!(disposition(&result, "111111111111"), Disposition::OutOfScope { .. }));
    assert!(matches!(disposition(&result, "141414141414"), Disposition::OutOfScope { .. }));
    for (id, fragment) in [
        ("ou-demo-sandbox", "Sandbox Area"),
        ("121212121212", "organizational unit does not fit"),
        ("131313131313", "organizational unit does not fit"),
        ("121212121212/sso.amazonaws.com", "not one of the Foundation's accounts"),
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
fn a_unit_below_a_misfit_is_a_misfit_too() {
    let mut org = OrgBuilder::new("o-test", "100000000001");
    let root = org.root();
    let odd = org.unit(&root, "ou-odd", "Odd_Name");
    let child = org.unit(&odd, "ou-child", "Fine");
    org.account(&child, "100000000002", "App", "app@example.com", "ACTIVE");
    let result = scan(&org.build(), &options()).unwrap();

    assert!(matches!(disposition(&result, "ou-child"), Disposition::Misfit { .. }));
    assert!(matches!(disposition(&result, "100000000002"), Disposition::Misfit { .. }));
    let spec = &foundation(&result)["spec"];
    assert!(spec.get("organizationalUnits").is_none());
    assert!(spec.get("accounts").is_none());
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
