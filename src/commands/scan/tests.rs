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
