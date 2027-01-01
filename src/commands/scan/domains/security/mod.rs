//! Security posture: the facts behind the score at the end of every scan.
//!
//! `collect` reads settings into [`Inventory`] as facts, not verdicts.
//! [`score`] is a pure function from the whole inventory to pass / fail /
//! unknown per check and account, so scoring is testable without AWS.
//! Posture facts are not resources to adopt: `map` writes no manifest and no
//! ledger entry.
//!
//! Assumptions, and what happens outside them:
//! - A fact is either what AWS answered or [`Fact::Unknown`] with the error
//!   code. Unknown is never a pass and never a fail. The failed read is also
//!   noted as unread, as in every other domain.
//! - A few error codes are answers ("this is not set up"), not failures. Each
//!   is named in `collect.rs` next to the call it belongs to and has a test.
//!   Every other error code means "could not read".
//! - An answer without a key the AWS CLI always prints is `UnexpectedAnswer`
//!   (unknown), never "empty": a wrong key name here must not become a pass.
//! - Organization calls are made as the caller, like the organization domain
//!   does. A caller outside the management account gets unknown, not fail.
//! - When the scan cannot get into an account at all (no credentials, or the
//!   member role cannot be assumed), the first read says so and the other
//!   reads for that account are skipped: every check on it is unknown.
//! - The IAM credential report is not used, because generating one is a
//!   write. Users are read one by one instead, for at most [`USER_LIMIT`]
//!   users per account. Past the limit a user check can still fail (a
//!   violation was found) but cannot pass.
//! - Access key age is measured against this machine's clock at scan time
//!   (`scanned_at`), also when a recording is replayed.
//! - S3 buckets and other data-plane resources are out of scope.
//!
//! AWS calls (`Inventory::reads` is the count actually made):
//! - per account: 5, plus 2 per IAM user and 1 more for each user with a
//!   console password;
//! - per account and region: 7 to 9 (GuardDuty costs a second call where a
//!   detector exists; the default VPC lookup is skipped where the region has
//!   no default security group, because then it has no VPC);
//! - per organization: 1, plus 1 per customer-written service control
//!   policy, plus 1 per distinct multi-region trail.
//!
//! 30 accounts in 4 regions with no IAM users: 150 + 120 x 8 + a few = about
//! 1,100 calls.

mod calls;
mod collect;
mod demo;
mod score;

pub use collect::collect;
pub use demo::demo;
pub use score::score;

use crate::commands::scan::core::MapCtx;
use serde::{Deserialize, Serialize};

pub const SCANNED: bool = true;

pub const OPERATIONS: &[(&str, &str)] = &[
    ("iam", "get-account-summary"),
    ("iam", "get-account-password-policy"),
    ("iam", "list-users"),
    ("iam", "get-login-profile"),
    ("iam", "list-mfa-devices"),
    ("iam", "list-access-keys"),
    ("s3control", "get-public-access-block"),
    ("cloudtrail", "describe-trails"),
    ("cloudtrail", "get-trail-status"),
    ("guardduty", "list-detectors"),
    ("guardduty", "get-detector"),
    ("securityhub", "describe-hub"),
    ("configservice", "describe-configuration-recorder-status"),
    ("accessanalyzer", "list-analyzers"),
    ("ec2", "get-ebs-encryption-by-default"),
    ("ec2", "get-instance-metadata-defaults"),
    ("ec2", "describe-vpcs"),
    ("ec2", "describe-security-groups"),
    ("organizations", "list-policies"),
    ("organizations", "list-targets-for-policy"),
];

/// IAM users examined per account. Each costs 2 or 3 calls.
pub const USER_LIMIT: usize = 50;

/// What AWS answered, or why the scan could not tell.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fact<T> {
    Known(T),
    /// The AWS error code of the failed read, or a few words.
    Unknown(String),
}

impl<T> From<Result<T, String>> for Fact<T> {
    fn from(read: Result<T, String>) -> Self {
        match read {
            Ok(value) => Fact::Known(value),
            Err(why) => Fact::Unknown(why),
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Inventory {
    /// When the facts were read: seconds since the Unix epoch, by this
    /// machine's clock.
    pub scanned_at: u64,
    /// AWS calls this domain made.
    pub reads: usize,
    pub accounts: Vec<AccountPosture>,
    /// Customer-written service control policies (AWS-managed ones such as
    /// `FullAWSAccess` are left out). `None` when there is no organization.
    pub service_control_policies: Option<Fact<Vec<ServiceControlPolicy>>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountPosture {
    pub account: String,
    pub root: Fact<RootUser>,
    /// `None`: the account has no password policy of its own.
    pub password_policy: Fact<Option<PasswordPolicy>>,
    /// `None`: no account-level public access block is configured.
    pub s3_public_access_block: Fact<Option<PublicAccessBlock>>,
    pub users: Fact<Users>,
    /// Trails visible from the account: its own in one region, plus every
    /// multi-region and organization trail that reaches it.
    pub trails: Fact<Vec<Trail>>,
    /// Unknown when the account's regions could not be listed.
    pub regions: Fact<Vec<RegionPosture>>,
}

impl AccountPosture {
    /// An account none of whose settings could be read.
    pub fn unread(account: &str, why: &str) -> Self {
        let unknown = || why.to_string();
        Self {
            account: account.to_string(),
            root: Fact::Unknown(unknown()),
            password_policy: Fact::Unknown(unknown()),
            s3_public_access_block: Fact::Unknown(unknown()),
            users: Fact::Unknown(unknown()),
            trails: Fact::Unknown(unknown()),
            regions: Fact::Unknown(unknown()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RootUser {
    pub mfa: bool,
    pub access_keys: bool,
    /// `None` when the summary does not say (`AccountPasswordPresent` absent).
    pub password: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PasswordPolicy {
    pub minimum_length: u64,
    /// `None`: passwords may be reused.
    pub reuse_prevention: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PublicAccessBlock {
    pub block_public_acls: bool,
    pub ignore_public_acls: bool,
    pub block_public_policy: bool,
    pub restrict_public_buckets: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Users {
    /// IAM users in the account.
    pub total: usize,
    /// The first [`USER_LIMIT`] of them, in the order AWS listed them.
    pub examined: Vec<User>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct User {
    pub name: String,
    pub console_password: Fact<bool>,
    /// Number of MFA devices. Read only for a user with a console password.
    pub mfa_devices: Option<Fact<usize>>,
    pub access_keys: Fact<Vec<AccessKey>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AccessKey {
    pub id: String,
    pub active: bool,
    /// `CreateDate` as AWS printed it.
    pub created: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Trail {
    pub arn: String,
    pub name: String,
    pub multi_region: bool,
    pub organization: bool,
    pub log_file_validation: bool,
    pub kms_key: Option<String>,
    /// Read only for multi-region trails: no check looks at the others.
    pub logging: Option<Fact<bool>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegionPosture {
    pub region: String,
    /// `Status` of each GuardDuty detector. Empty: no detector.
    pub guardduty_detectors: Fact<Vec<String>>,
    pub security_hub: Fact<bool>,
    /// `recording` of each customer-managed recorder. Empty: no recorder.
    pub config_recorders: Fact<Vec<bool>>,
    pub analyzers: Fact<Vec<Analyzer>>,
    pub ebs_encryption_by_default: Fact<bool>,
    /// Account-level `HttpTokens` default. `None`: no default is set.
    pub imds_http_tokens: Fact<Option<String>>,
    /// Ids of default VPCs.
    pub default_vpcs: Fact<Vec<String>>,
    /// The `default` security group of every VPC in the region.
    pub default_security_groups: Fact<Vec<DefaultSecurityGroup>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Analyzer {
    /// `ACCOUNT`, `ORGANIZATION`, `ACCOUNT_UNUSED_ACCESS`, ...
    pub kind: String,
    pub status: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DefaultSecurityGroup {
    pub id: String,
    pub vpc: String,
    pub inbound_rules: usize,
    pub outbound_rules: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ServiceControlPolicy {
    pub id: String,
    pub name: String,
    /// How many roots, organizational units and accounts it is attached to.
    pub targets: Fact<usize>,
}

/// Posture facts are not resources: nothing to adopt, nothing for the ledger.
pub fn map(_inventory: &super::Inventory, _out: &mut MapCtx) {}

#[cfg(test)]
mod tests {
    use super::score::{Outcome, Score};
    use super::*;
    use crate::commands::scan::aws::ReplayAws;
    use crate::commands::scan::core::Unread;
    use crate::commands::scan::synth::{self, DEMO_REGIONS};
    use crate::commands::scan::{scan, ScanOptions, ScanResult};

    // A whole scan runs every domain, so these tests look only at this
    // domain's part of the result: its inventory, its score, and the unread
    // calls that are its own.

    /// The reads of a scan that got no answer and were made by this domain.
    /// Two EC2 operations are shared with other domains; the filter this
    /// domain passes tells its calls apart.
    fn own_unread(result: &ScanResult) -> Vec<&Unread> {
        result
            .unread
            .iter()
            .filter(|unread| {
                let shared = unread.call.starts_with("ec2 describe-vpcs")
                    || unread.call.starts_with("ec2 describe-security-groups");
                let filtered = unread.call.contains("Name=is-default,Values=true")
                    || unread.call.contains("Name=group-name,Values=default");
                OPERATIONS.iter().any(|(service, operation)| {
                    unread.call.starts_with(&format!("{service} {operation}"))
                }) && (!shared || filtered)
            })
            .collect()
    }

    fn options() -> ScanOptions<'static> {
        ScanOptions {
            only: vec!["security".to_string()],
            name: "acme",
            namespace: "default",
            provider_config: "default",
            regions: DEMO_REGIONS
                .iter()
                .map(|region| region.to_string())
                .collect(),
        }
    }

    /// The demo organization as it scans once `demo` is wired into `synth::acme()`.
    fn demo_scan() -> ScanResult {
        let mut aws = synth::acme();
        demo(&mut aws);
        scan(&aws, &options()).unwrap()
    }

    /// Subjects with `outcome` for `check`, sorted.
    fn outcomes<'s>(score: &'s super::score::Score, check: &str, outcome: Outcome) -> Vec<&'s str> {
        let mut subjects: Vec<&str> = score
            .checks
            .iter()
            .find(|scored| scored.id == check)
            .unwrap_or_else(|| panic!("no check {check}"))
            .results
            .iter()
            .filter(|result| result.outcome == outcome)
            .map(|result| result.subject.as_str())
            .collect();
        subjects.sort_unstable();
        subjects
    }

    #[test]
    fn the_demo_answers_every_call_and_only_legacy_app_is_denied() {
        let result = demo_scan();
        // Ten denied reads, all in Legacy App. In particular nothing is
        // `NotRecorded` or `UnexpectedAnswer`: the demo answers every call
        // `collect` makes, in full.
        let unread = own_unread(&result);
        assert_eq!(unread.len(), 10, "{unread:?}");
        for unread in unread {
            assert!(unread.call.contains("[account 131313131313]"), "{unread:?}");
            assert!(unread.code.starts_with("AccessDenied"), "{unread:?}");
        }
        assert_eq!(result.inventory.security.accounts.len(), 12);
        assert_eq!(result.inventory.security.reads, 267);
    }

    #[test]
    fn posture_adds_nothing_to_manifests_or_ledger() {
        let result = demo_scan();
        let mut out = MapCtx::new("acme", "default", "default");
        map(&result.inventory, &mut out);
        assert!(out.ledger.entries.is_empty());
        assert!(out.ledger.errors.is_empty());
        assert!(out.manifests.is_empty());
        assert!(out.foundation.is_empty());
        // And nothing of this domain's services reached the scan's ledger.
        assert!(!result.ledger.entries.iter().any(|entry| {
            [
                "iam:user",
                "cloudtrail:",
                "guardduty:",
                "securityhub:",
                "config:",
                "access-analyzer:",
            ]
            .iter()
            .any(|kind| entry.resource.kind.starts_with(kind))
        }));
    }

    #[test]
    fn the_demo_score_is_mixed() {
        let result = demo_scan();
        let score = score(&result.inventory);
        assert_eq!(score.checks.len(), 20);
        // 2 organization results + 18 checks x 12 accounts.
        assert_eq!(score.passed + score.failed + score.unknown, 218);
        assert_eq!((score.passed, score.failed, score.unknown), (193, 18, 7));
        assert_eq!(score.percent, Some(193.0 * 100.0 / 211.0));

        let (management, staging, dev, sandbox, legacy) = (
            "111111111111",
            "888888888888",
            "999999999999",
            "121212121212",
            "131313131313",
        );
        for (check, failing) in [
            ("scp-enabled", vec![]),
            ("scp-attached", vec![]),
            ("root-access-keys", vec![sandbox]),
            ("root-mfa", vec![dev, sandbox]),
            ("password-length", vec![dev]),
            ("password-reuse", vec![management, dev]),
            ("iam-user-mfa", vec![dev]),
            ("access-key-age", vec![dev]),
            ("s3-public-access-block", vec![sandbox]),
            ("cloudtrail-logging", vec![]),
            ("cloudtrail-validation", vec![]),
            ("cloudtrail-encryption", vec![]),
            ("guardduty", vec![sandbox]),
            ("security-hub", vec![sandbox]),
            ("config-recorder", vec![sandbox]),
            ("access-analyzer", vec![]),
            ("ebs-encryption", vec![dev]),
            ("imdsv2-default", vec![staging, dev]),
            ("default-vpc", vec![staging, dev]),
            ("default-security-group", vec![dev]),
        ] {
            let mut failing = failing;
            failing.sort_unstable();
            assert_eq!(outcomes(&score, check, Outcome::Fail), failing, "{check}");
        }
        // What Legacy App's role may not read is unknown, not failed.
        for check in &score.checks {
            let denied = [
                "s3-public-access-block",
                "cloudtrail-logging",
                "cloudtrail-validation",
                "cloudtrail-encryption",
                "guardduty",
                "security-hub",
                "config-recorder",
            ]
            .contains(&check.id);
            let expected = if denied { vec![legacy] } else { vec![] };
            assert_eq!(
                outcomes(&score, check.id, Outcome::Unknown),
                expected,
                "{}",
                check.id
            );
        }
        // Its own analyzers are unreadable, but the organization's analyzer
        // in the Audit account covers it.
        assert!(outcomes(&score, "access-analyzer", Outcome::Pass).contains(&legacy));

        let md = score.markdown();
        assert!(
            md.contains("**91.5%**: 193 of 211 results passed, 18 failed."),
            "{md}"
        );
        assert!(
            md.contains("- `999999999999` (Dev): active access key older than 90 days: ci-deploy"),
            "{md}"
        );
        assert!(
            md.contains("- `999999999999` (Dev): console password without MFA: alice"),
            "{md}"
        );
        assert!(
            md.contains("- `121212121212` (Sandbox): the configuration recorder is stopped in us-east-1; no configuration recorder in eu-west-1"),
            "{md}"
        );
        assert!(
            md.contains(
                "- `131313131313` (Legacy App): AccessDeniedException in us-east-1, eu-west-1"
            ),
            "{md}"
        );
    }

    #[test]
    fn a_recorded_demo_replays_to_the_same_score() {
        let dir = std::env::temp_dir().join(format!("hops-scan-security-{}", uuid::Uuid::new_v4()));
        let mut aws = synth::acme();
        demo(&mut aws);
        aws.dump(&dir).unwrap();
        let live = scan(&aws, &options()).unwrap();
        let replayed = scan(&ReplayAws::new(dir.clone()), &options()).unwrap();
        std::fs::remove_dir_all(dir).unwrap();

        let calls = |result: &ScanResult| -> Vec<(String, String)> {
            own_unread(result)
                .iter()
                .map(|unread| (unread.call.clone(), unread.code.clone()))
                .collect()
        };
        assert_eq!(calls(&live), calls(&replayed));
        assert_eq!(calls(&live).len(), 10);
        assert_eq!(
            serde_json::to_value(score(&live.inventory)).unwrap(),
            serde_json::to_value(score(&replayed.inventory)).unwrap()
        );
        assert_eq!(
            score(&live.inventory).markdown(),
            score(&replayed.inventory).markdown()
        );
    }

    #[test]
    fn the_inventory_round_trips_through_json() {
        // `inventory.json` is written from this; scoring it later must give
        // the same answer as scoring it now.
        let result = demo_scan();
        let text = serde_json::to_string(&result.inventory).unwrap();
        let read_back: crate::commands::scan::domains::Inventory =
            serde_json::from_str(&text).unwrap();
        assert_eq!(
            serde_json::to_value(score(&result.inventory)).unwrap(),
            serde_json::to_value(score(&read_back)).unwrap()
        );
        assert!(
            text.contains(r#""security_hub":{"unknown":"AccessDeniedException"}"#),
            "{text}"
        );
        assert!(
            text.contains(r#""password_policy":{"known":null}"#),
            "{text}"
        );
    }

    #[test]
    fn a_lone_account_is_scored_without_organization_checks() {
        use crate::commands::scan::aws::{AwsCall, MemoryAws};
        let mut aws = MemoryAws::default();
        aws.answer(
            AwsCall::new("sts", "get-caller-identity"),
            serde_json::json!({ "Account": "100000000001", "Arn": "arn:aws:iam::100000000001:user/solo" }),
        );
        aws.fail(
            AwsCall::new("organizations", "describe-organization"),
            "AWSOrganizationsNotInUseException",
            "Your account is not a member of an organization.",
        );
        demo::tidy_account(
            &mut aws,
            "100000000001",
            DEMO_REGIONS,
            serde_json::json!([]),
        );
        let result = scan(&aws, &options()).unwrap();
        assert!(own_unread(&result).is_empty(), "{:?}", own_unread(&result));
        assert!(result.inventory.security.service_control_policies.is_none());

        let score = score(&result.inventory);
        assert_eq!(score.checks.len(), 18);
        assert!(score
            .checks
            .iter()
            .all(|check| !check.id.starts_with("scp-")));
        // No trail and no analyzer of its own: 3 CloudTrail checks and the
        // analyzer check fail, the other 14 pass.
        assert_eq!((score.passed, score.failed, score.unknown), (14, 4, 0));
        assert_eq!(score.checks[0].results[0].name, None);
    }

    #[test]
    #[ignore = "prints the demo report section; run with --ignored --nocapture to read it"]
    fn print_the_demo_score() {
        println!("{}", score(&demo_scan().inventory).markdown());
    }
}
