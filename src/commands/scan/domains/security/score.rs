//! From posture facts to a score. Pure: no AWS, no clock.
//!
//! One result per check and account (or per check, for the organization).
//! A check on a regional setting passes only when every scanned region
//! passes, fails when any region fails, and is unknown otherwise.
//! The score is passed / (passed + failed). Unknown results are shown and
//! counted separately; they are never a pass.
//!
//! References are the control a check belongs to: the CIS AWS Foundations
//! Benchmark v3.0.0 control number and the AWS Security Hub control id (as
//! mapped by the Security Hub user guide). A check decides exactly what its
//! title says, which for some is less than the whole control; see the
//! comments in `CHECKS`.

use super::{AccountPosture, Analyzer, Fact, RegionPosture, Trail, User, USER_LIMIT};
use crate::commands::scan::domains::Inventory;
use serde::Serialize;
use std::fmt::Write as _;

const MAX_KEY_AGE_SECONDS: i64 = 90 * 24 * 60 * 60;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Score {
    /// passed / (passed + failed), as a percentage. `None` when no check
    /// could be decided.
    pub percent: Option<f64>,
    pub passed: usize,
    pub failed: usize,
    pub unknown: usize,
    /// AWS calls the facts took.
    pub reads: usize,
    pub checks: Vec<CheckScore>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckScore {
    /// Stable across versions; safe to key on.
    pub id: &'static str,
    pub title: &'static str,
    /// CIS AWS Foundations Benchmark v3.0.0 control number.
    pub cis: Option<&'static str>,
    /// AWS Security Hub control id.
    pub security_hub: Option<&'static str>,
    /// The Hops package template that sets this, when one does. Found by
    /// reading `xrs/aws/*/functions/render/`; today only one check has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hops: Option<&'static str>,
    pub passed: usize,
    pub failed: usize,
    pub unknown: usize,
    pub results: Vec<CheckResult>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckResult {
    /// Account id, or the organization id for an organization-wide check.
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub outcome: Outcome,
    /// Why it failed, or why it could not be decided.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Pass,
    Fail,
    Unknown,
}

enum Verdict {
    Pass,
    Fail(String),
    Unknown(String),
}
use Verdict::{Fail, Pass, Unknown};

enum Decide {
    Organization(fn(&Inventory) -> Verdict),
    Account(fn(&AccountPosture, &Inventory) -> Verdict),
    /// Decided per region, then folded into one result per account.
    Region(fn(&RegionPosture, &Inventory) -> Verdict),
}

struct Check {
    id: &'static str,
    title: &'static str,
    cis: &'static str,
    security_hub: &'static str,
    hops: &'static str,
    decide: Decide,
}

const CHECKS: &[Check] = &[
    Check {
        id: "scp-enabled",
        title: "Service control policies are enabled on the organization root",
        cis: "",
        security_hub: "",
        hops: "`xrs/aws/organization/functions/render/100-organization.yaml.gotmpl` sets the Organization's `enabledPolicyTypes`, which `000-state-init.yaml.gotmpl` defaults to a list that includes `SERVICE_CONTROL_POLICY`",
        decide: Decide::Organization(scp_enabled),
    },
    Check {
        id: "scp-attached",
        title: "A customer-written service control policy is attached somewhere",
        cis: "",
        security_hub: "",
        hops: "",
        decide: Decide::Organization(scp_attached),
    },
    Check {
        id: "root-access-keys",
        title: "Root user has no access keys",
        cis: "1.4",
        security_hub: "IAM.4",
        hops: "",
        decide: Decide::Account(root_access_keys),
    },
    Check {
        // Wider than the control on purpose: a root user whose credentials
        // were removed has nothing for MFA to protect. Security Hub may
        // still report IAM.9 for such an account.
        id: "root-mfa",
        title: "Root user has MFA, or has no password and no access keys",
        cis: "1.5",
        security_hub: "IAM.9",
        hops: "",
        decide: Decide::Account(root_mfa),
    },
    Check {
        id: "password-length",
        title: "IAM password policy requires 14 or more characters",
        cis: "1.8",
        security_hub: "IAM.15",
        hops: "",
        decide: Decide::Account(password_length),
    },
    Check {
        id: "password-reuse",
        title: "IAM password policy remembers the last 24 passwords",
        cis: "1.9",
        security_hub: "IAM.16",
        hops: "",
        decide: Decide::Account(password_reuse),
    },
    Check {
        id: "iam-user-mfa",
        title: "Every IAM user with a console password has MFA",
        cis: "1.10",
        security_hub: "IAM.5",
        hops: "",
        decide: Decide::Account(iam_user_mfa),
    },
    Check {
        id: "access-key-age",
        title: "No IAM user has an active access key older than 90 days",
        cis: "1.14",
        security_hub: "IAM.3",
        hops: "",
        decide: Decide::Account(access_key_age),
    },
    Check {
        // The account-level half of CIS 2.1.4; buckets are out of scope.
        id: "s3-public-access-block",
        title: "S3 account-level public access block has all four settings on",
        cis: "2.1.4",
        security_hub: "S3.1",
        hops: "",
        decide: Decide::Account(s3_public_access_block),
    },
    Check {
        // Narrower than the control: which events the trail selects is not read.
        id: "cloudtrail-logging",
        title: "A multi-region CloudTrail trail is logging (the account's own or the organization's)",
        cis: "3.1",
        security_hub: "CloudTrail.1",
        hops: "",
        decide: Decide::Account(cloudtrail_logging),
    },
    Check {
        // The control wants this of every trail; this looks at the trails
        // that satisfy the check above.
        id: "cloudtrail-validation",
        title: "A logging multi-region CloudTrail trail validates its log files",
        cis: "3.2",
        security_hub: "CloudTrail.4",
        hops: "",
        decide: Decide::Account(cloudtrail_validation),
    },
    Check {
        id: "cloudtrail-encryption",
        title: "A logging multi-region CloudTrail trail is encrypted with a KMS key",
        cis: "3.5",
        security_hub: "CloudTrail.2",
        hops: "",
        decide: Decide::Account(cloudtrail_encryption),
    },
    Check {
        id: "guardduty",
        title: "GuardDuty is enabled in every scanned region",
        cis: "",
        security_hub: "GuardDuty.1",
        hops: "",
        decide: Decide::Region(guardduty),
    },
    Check {
        // `describe-hub` is the API of what AWS now calls Security Hub CSPM,
        // the service the CIS control is about.
        id: "security-hub",
        title: "Security Hub CSPM is enabled in every scanned region",
        cis: "4.16",
        security_hub: "",
        hops: "",
        decide: Decide::Region(security_hub),
    },
    Check {
        // Narrower than the control: what the recorder records, and with
        // which role, is not read.
        id: "config-recorder",
        title: "AWS Config is recording in every scanned region",
        cis: "3.3",
        security_hub: "Config.1",
        hops: "",
        decide: Decide::Region(config_recorder),
    },
    Check {
        // Wider than the control on purpose: an organization analyzer covers
        // member accounts that have no analyzer of their own.
        id: "access-analyzer",
        title: "An IAM Access Analyzer external access analyzer covers every scanned region",
        cis: "1.20",
        security_hub: "IAM.28",
        hops: "",
        decide: Decide::Region(access_analyzer),
    },
    Check {
        id: "ebs-encryption",
        title: "EBS encryption by default is on in every scanned region",
        cis: "2.2.1",
        security_hub: "EC2.7",
        hops: "",
        decide: Decide::Region(ebs_encryption),
    },
    Check {
        // CIS 5.6 / EC2.8 are about running instances, not this default.
        id: "imdsv2-default",
        title: "New instances require IMDSv2 by account default in every scanned region",
        cis: "",
        security_hub: "",
        hops: "",
        decide: Decide::Region(imdsv2_default),
    },
    Check {
        id: "default-vpc",
        title: "The default VPC has been removed in every scanned region",
        cis: "",
        security_hub: "",
        hops: "",
        decide: Decide::Region(default_vpc),
    },
    Check {
        id: "default-security-group",
        title: "Default security groups allow no traffic in every scanned region",
        cis: "5.4",
        security_hub: "EC2.2",
        hops: "",
        decide: Decide::Region(default_security_group),
    },
];

pub fn score(inventory: &Inventory) -> Score {
    let security = &inventory.security;
    let named = |account: &AccountPosture, verdict: Verdict| {
        let name = inventory
            .organization
            .accounts
            .iter()
            .find(|known| known.id == account.account)
            .map(|known| known.name.clone());
        result(&account.account, name, verdict)
    };

    let mut score = Score {
        percent: None,
        passed: 0,
        failed: 0,
        unknown: 0,
        reads: security.reads,
        checks: Vec::new(),
    };
    for check in CHECKS {
        let results: Vec<CheckResult> = match check.decide {
            // Without an organization there is nothing to ask the question of.
            Decide::Organization(_) if !inventory.organization.present => Vec::new(),
            Decide::Organization(decide) => {
                vec![result(&inventory.organization.id, None, decide(inventory))]
            }
            Decide::Account(decide) => security
                .accounts
                .iter()
                .map(|account| named(account, decide(account, inventory)))
                .collect(),
            Decide::Region(decide) => security
                .accounts
                .iter()
                .map(|account| {
                    named(
                        account,
                        every_region(account, |region| decide(region, inventory)),
                    )
                })
                .collect(),
        };
        if results.is_empty() {
            continue;
        }
        let count = |outcome| {
            results
                .iter()
                .filter(|result| result.outcome == outcome)
                .count()
        };
        let (passed, failed, unknown) = (
            count(Outcome::Pass),
            count(Outcome::Fail),
            count(Outcome::Unknown),
        );
        score.passed += passed;
        score.failed += failed;
        score.unknown += unknown;
        let cited = |reference: &'static str| (!reference.is_empty()).then_some(reference);
        score.checks.push(CheckScore {
            id: check.id,
            title: check.title,
            cis: cited(check.cis),
            security_hub: cited(check.security_hub),
            hops: cited(check.hops),
            passed,
            failed,
            unknown,
            results,
        });
    }
    let decided = score.passed + score.failed;
    score.percent = (decided > 0).then(|| score.passed as f64 * 100.0 / decided as f64);
    score
}

impl Score {
    /// The report section. States only what was read; in particular there is
    /// no "score after moving to Hops", because no package sets these yet.
    pub fn markdown(&self) -> String {
        let mut md = String::new();
        let _ = writeln!(md, "## Security score\n");
        if self.checks.is_empty() {
            let _ = writeln!(md, "No security posture was read.");
            return md;
        }
        let decided = self.passed + self.failed;
        match self.percent {
            Some(percent) => {
                let _ = writeln!(
                    md,
                    "**{percent:.1}%**: {} of {decided} results passed, {} failed.",
                    self.passed, self.failed
                );
            }
            None => {
                let _ = writeln!(md, "No score: not one check could be decided.");
            }
        }
        if self.unknown > 0 {
            let _ = writeln!(
                md,
                "{} more could not be decided because a read was denied or not possible. They are not in the score, in either direction.",
                self.unknown
            );
        }
        let _ = writeln!(
            md,
            "\nThis is the state today, from {} read-only AWS calls. There is one result per check and account; a check on a regional setting passes only when every scanned region passes. CIS is the CIS AWS Foundations Benchmark v3.0.0 control a check belongs to, Security Hub the AWS Security Hub control. A check decides what its title says, which can be less than the whole control.",
            self.reads
        );

        let _ = writeln!(
            md,
            "\n| Check | CIS | Security Hub | Pass | Fail | Unknown |"
        );
        let _ = writeln!(md, "|---|---|---|---:|---:|---:|");
        for check in &self.checks {
            let _ = writeln!(
                md,
                "| {} | {} | {} | {} | {} | {} |",
                check.title,
                check.cis.unwrap_or(""),
                check.security_hub.unwrap_or(""),
                check.passed,
                check.failed,
                check.unknown
            );
        }

        self.list(&mut md, "Failed", Outcome::Fail);
        self.list(&mut md, "Could not be decided", Outcome::Unknown);

        let set_by_hops: Vec<&CheckScore> = self
            .checks
            .iter()
            .filter(|check| check.hops.is_some())
            .collect();
        if !set_by_hops.is_empty() {
            let _ = writeln!(md, "\n### Covered by a Hops package\n");
            let _ = writeln!(
                md,
                "What the package sets once it manages the resource. The imports a scan writes are observe-only and set nothing.\n"
            );
            for check in set_by_hops {
                let _ = writeln!(md, "- {}: {}", check.title, check.hops.unwrap_or_default());
            }
        }
        md
    }

    fn list(&self, md: &mut String, heading: &str, outcome: Outcome) {
        let mut wrote_heading = false;
        for check in &self.checks {
            let results: Vec<&CheckResult> = check
                .results
                .iter()
                .filter(|result| result.outcome == outcome)
                .collect();
            if results.is_empty() {
                continue;
            }
            if !wrote_heading {
                let _ = writeln!(md, "\n### {heading}");
                wrote_heading = true;
            }
            let _ = writeln!(md, "\n**{}** (`{}`)\n", check.title, check.id);
            for result in results {
                let name = result
                    .name
                    .as_ref()
                    .map(|name| format!(" ({name})"))
                    .unwrap_or_default();
                let detail = result.detail.as_deref().unwrap_or_default();
                let _ = writeln!(md, "- `{}`{name}: {detail}", result.subject);
            }
        }
    }
}

fn result(subject: &str, name: Option<String>, verdict: Verdict) -> CheckResult {
    let (outcome, detail) = match verdict {
        Pass => (Outcome::Pass, None),
        Fail(why) => (Outcome::Fail, Some(why)),
        Unknown(why) => (Outcome::Unknown, Some(why)),
    };
    CheckResult {
        subject: subject.to_string(),
        name,
        outcome,
        detail,
    }
}

/// An unknown fact is an unknown result, whatever the check.
fn decide<T>(fact: &Fact<T>, judge: impl FnOnce(&T) -> Verdict) -> Verdict {
    match fact {
        Fact::Known(value) => judge(value),
        Fact::Unknown(why) => Unknown(why.clone()),
    }
}

fn pass_if(ok: bool, otherwise: impl Into<String>) -> Verdict {
    if ok {
        Pass
    } else {
        Fail(otherwise.into())
    }
}

/// Folds one verdict per region into one for the account: any failing region
/// fails it, else any unknown region makes it unknown.
fn every_region(account: &AccountPosture, judge: impl Fn(&RegionPosture) -> Verdict) -> Verdict {
    decide(&account.regions, |regions| {
        // (reason, regions it applies to), in the order first seen.
        let mut failed: Vec<(String, Vec<&str>)> = Vec::new();
        let mut unknown: Vec<(String, Vec<&str>)> = Vec::new();
        for region in regions {
            let (group, why) = match judge(region) {
                Pass => continue,
                Fail(why) => (&mut failed, why),
                Unknown(why) => (&mut unknown, why),
            };
            match group.iter_mut().find(|(reason, _)| *reason == why) {
                Some((_, seen)) => seen.push(region.region.as_str()),
                None => group.push((why, vec![region.region.as_str()])),
            }
        }
        let describe = |group: &[(String, Vec<&str>)]| {
            group
                .iter()
                .map(|(why, regions)| format!("{why} in {}", regions.join(", ")))
                .collect::<Vec<_>>()
                .join("; ")
        };
        if !failed.is_empty() {
            Fail(describe(&failed))
        } else if !unknown.is_empty() {
            Unknown(describe(&unknown))
        } else {
            Pass
        }
    })
}

fn scp_enabled(inventory: &Inventory) -> Verdict {
    let roots = &inventory.organization.roots;
    if roots.is_empty() {
        return Unknown("the organization root could not be read".to_string());
    }
    pass_if(
        roots.iter().all(|root| {
            root.policy_types
                .iter()
                .any(|kind| kind == "SERVICE_CONTROL_POLICY")
        }),
        "the policy type SERVICE_CONTROL_POLICY is not enabled on the root",
    )
}

fn scp_attached(inventory: &Inventory) -> Verdict {
    let Some(policies) = &inventory.security.service_control_policies else {
        return Unknown("service control policies were not read".to_string());
    };
    decide(policies, |policies| {
        if policies
            .iter()
            .any(|policy| matches!(policy.targets, Fact::Known(targets) if targets > 0))
        {
            return Pass;
        }
        // An unread policy might be the attached one.
        if let Some(why) = policies.iter().find_map(|policy| match &policy.targets {
            Fact::Unknown(why) => Some(why),
            Fact::Known(_) => None,
        }) {
            return Unknown(why.clone());
        }
        Fail(match policies.len() {
            0 => "there is no customer-written service control policy".to_string(),
            count => format!("none of the {count} customer-written service control policies is attached to anything"),
        })
    })
}

fn root_access_keys(account: &AccountPosture, _: &Inventory) -> Verdict {
    decide(&account.root, |root| {
        pass_if(!root.access_keys, "the root user has access keys")
    })
}

fn root_mfa(account: &AccountPosture, _: &Inventory) -> Verdict {
    decide(&account.root, |root| {
        let no_credentials = root.password == Some(false) && !root.access_keys;
        pass_if(
            root.mfa || no_credentials,
            "the root user has no MFA device",
        )
    })
}

const NO_PASSWORD_POLICY: &str = "the account has no password policy of its own";

fn password_length(account: &AccountPosture, _: &Inventory) -> Verdict {
    decide(&account.password_policy, |policy| match policy {
        None => Fail(NO_PASSWORD_POLICY.to_string()),
        Some(policy) => pass_if(
            policy.minimum_length >= 14,
            format!("the minimum length is {}", policy.minimum_length),
        ),
    })
}

fn password_reuse(account: &AccountPosture, _: &Inventory) -> Verdict {
    decide(&account.password_policy, |policy| match policy {
        None => Fail(NO_PASSWORD_POLICY.to_string()),
        Some(policy) => match policy.reuse_prevention {
            Some(remembered) => pass_if(
                remembered >= 24,
                format!("only the last {remembered} passwords are remembered"),
            ),
            None => Fail("passwords may be reused".to_string()),
        },
    })
}

/// `violates` says whether a user breaks the rule, or why that is unknown.
/// One violation fails the account whatever else is unknown; a pass needs
/// every user of the account examined and decided.
fn every_user(
    account: &AccountPosture,
    what: &str,
    violates: impl Fn(&User) -> Result<bool, String>,
) -> Verdict {
    decide(&account.users, |users| {
        let mut violators = Vec::new();
        let mut undecided = Vec::new();
        for user in &users.examined {
            match violates(user) {
                Ok(true) => violators.push(user.name.as_str()),
                Ok(false) => {}
                Err(why) => undecided.push(why),
            }
        }
        if !violators.is_empty() {
            let shown = violators
                .iter()
                .take(5)
                .copied()
                .collect::<Vec<_>>()
                .join(", ");
            let more = match violators.len().saturating_sub(5) {
                0 => String::new(),
                more => format!(" and {more} more"),
            };
            return Fail(format!("{what}: {shown}{more}"));
        }
        if let Some(why) = undecided.first() {
            return Unknown(format!(
                "{} of {} IAM users could not be read ({why})",
                undecided.len(),
                users.total
            ));
        }
        let unexamined = users.total.saturating_sub(users.examined.len());
        if unexamined > 0 {
            return Unknown(format!(
                "{unexamined} of {} IAM users were not examined; the scan reads at most {USER_LIMIT} per account",
                users.total
            ));
        }
        Pass
    })
}

fn iam_user_mfa(account: &AccountPosture, _: &Inventory) -> Verdict {
    every_user(account, "console password without MFA", |user| {
        match (&user.console_password, &user.mfa_devices) {
            (Fact::Known(false), _) => Ok(false),
            (Fact::Known(true), Some(Fact::Known(devices))) => Ok(*devices == 0),
            (Fact::Known(true), Some(Fact::Unknown(why))) | (Fact::Unknown(why), _) => {
                Err(why.clone())
            }
            (Fact::Known(true), None) => Err("MFA devices were not read".to_string()),
        }
    })
}

fn access_key_age(account: &AccountPosture, inventory: &Inventory) -> Verdict {
    let scanned_at = i64::try_from(inventory.security.scanned_at).unwrap_or(i64::MAX);
    every_user(account, "active access key older than 90 days", |user| {
        let keys = match &user.access_keys {
            Fact::Known(keys) => keys,
            Fact::Unknown(why) => return Err(why.clone()),
        };
        let mut problem = None;
        for key in keys.iter().filter(|key| key.active) {
            match unix_seconds(&key.created).map(|created| scanned_at - created) {
                Some(age) if age > MAX_KEY_AGE_SECONDS => return Ok(true),
                Some(age) if age >= 0 => {}
                // A key from the future means the clock the age is measured
                // against is wrong, so no age can be trusted.
                Some(_) => {
                    problem = Some("an access key is newer than this machine's clock".to_string())
                }
                None => {
                    problem = Some(format!(
                        "the creation date `{}` is not a timestamp",
                        key.created
                    ))
                }
            }
        }
        problem.map_or(Ok(false), Err)
    })
}

fn s3_public_access_block(account: &AccountPosture, _: &Inventory) -> Verdict {
    decide(&account.s3_public_access_block, |block| {
        let Some(block) = block else {
            return Fail("no account-level public access block is configured".to_string());
        };
        let off: Vec<&str> = [
            ("BlockPublicAcls", block.block_public_acls),
            ("IgnorePublicAcls", block.ignore_public_acls),
            ("BlockPublicPolicy", block.block_public_policy),
            ("RestrictPublicBuckets", block.restrict_public_buckets),
        ]
        .iter()
        .filter(|(_, on)| !on)
        .map(|(setting, _)| *setting)
        .collect();
        pass_if(off.is_empty(), format!("off: {}", off.join(", ")))
    })
}

/// Passes when a multi-region trail that is logging also has `property`.
fn logging_trail(
    account: &AccountPosture,
    property: fn(&Trail) -> bool,
    otherwise: &str,
) -> Verdict {
    decide(&account.trails, |trails| {
        let mut unread = None;
        for trail in trails
            .iter()
            .filter(|trail| trail.multi_region && property(trail))
        {
            match &trail.logging {
                Some(Fact::Known(true)) => return Pass,
                Some(Fact::Known(false)) => {}
                Some(Fact::Unknown(why)) => unread = Some(why.as_str()),
                None => unread = Some("not read"),
            }
        }
        match unread {
            Some(why) => Unknown(format!(
                "whether a trail is logging could not be read ({why})"
            )),
            None => Fail(otherwise.to_string()),
        }
    })
}

fn cloudtrail_logging(account: &AccountPosture, _: &Inventory) -> Verdict {
    logging_trail(account, |_| true, "no multi-region trail is logging")
}

fn cloudtrail_validation(account: &AccountPosture, _: &Inventory) -> Verdict {
    logging_trail(
        account,
        |trail| trail.log_file_validation,
        "no logging multi-region trail has log file validation",
    )
}

fn cloudtrail_encryption(account: &AccountPosture, _: &Inventory) -> Verdict {
    logging_trail(
        account,
        |trail| trail.kms_key.is_some(),
        "no logging multi-region trail is encrypted with a KMS key",
    )
}

fn guardduty(region: &RegionPosture, _: &Inventory) -> Verdict {
    decide(&region.guardduty_detectors, |statuses| {
        if statuses.is_empty() {
            return Fail("no GuardDuty detector".to_string());
        }
        pass_if(
            statuses.iter().any(|status| status == "ENABLED"),
            format!("the GuardDuty detector is {}", statuses.join(", ")),
        )
    })
}

fn security_hub(region: &RegionPosture, _: &Inventory) -> Verdict {
    decide(&region.security_hub, |enabled| {
        pass_if(*enabled, "Security Hub CSPM is not enabled")
    })
}

fn config_recorder(region: &RegionPosture, _: &Inventory) -> Verdict {
    decide(&region.config_recorders, |recorders| {
        if recorders.is_empty() {
            return Fail("no configuration recorder".to_string());
        }
        pass_if(
            recorders.iter().any(|recording| *recording),
            "the configuration recorder is stopped",
        )
    })
}

fn access_analyzer(region: &RegionPosture, inventory: &Inventory) -> Verdict {
    let active = |analyzer: &Analyzer, kinds: &[&str]| {
        analyzer.status == "ACTIVE" && kinds.contains(&analyzer.kind.as_str())
    };
    let mut unread = None;
    match &region.analyzers {
        Fact::Known(own)
            if own
                .iter()
                .any(|analyzer| active(analyzer, &["ACCOUNT", "ORGANIZATION"])) =>
        {
            return Pass;
        }
        Fact::Known(_) => {}
        Fact::Unknown(why) => unread = Some(why.clone()),
    }
    // An organization analyzer lives in the management account or a delegated
    // administrator and covers every member account in its region. Which
    // account that is cannot always be read, so look in all of them; one
    // that could not be read might be the one holding it.
    for account in &inventory.security.accounts {
        let analyzers = match &account.regions {
            Fact::Known(regions) => regions
                .iter()
                .find(|other| other.region == region.region)
                .map(|other| &other.analyzers),
            Fact::Unknown(why) => {
                unread.get_or_insert_with(|| {
                    format!("account {} could not be read: {why}", account.account)
                });
                None
            }
        };
        match analyzers {
            Some(Fact::Known(analyzers))
                if analyzers
                    .iter()
                    .any(|analyzer| active(analyzer, &["ORGANIZATION"])) =>
            {
                return Pass;
            }
            Some(Fact::Unknown(why)) => {
                unread.get_or_insert_with(|| {
                    format!("account {} could not be read: {why}", account.account)
                });
            }
            _ => {}
        }
    }
    match unread {
        Some(why) => Unknown(why),
        None => Fail("no external access analyzer".to_string()),
    }
}

fn ebs_encryption(region: &RegionPosture, _: &Inventory) -> Verdict {
    decide(&region.ebs_encryption_by_default, |on| {
        pass_if(*on, "EBS encryption by default is off")
    })
}

fn imdsv2_default(region: &RegionPosture, _: &Inventory) -> Verdict {
    decide(&region.imds_http_tokens, |tokens| match tokens.as_deref() {
        Some("required") => Pass,
        Some(other) => Fail(format!("the account default for HttpTokens is `{other}`")),
        None => Fail("no account default for HttpTokens".to_string()),
    })
}

fn default_vpc(region: &RegionPosture, _: &Inventory) -> Verdict {
    decide(&region.default_vpcs, |vpcs| {
        pass_if(vpcs.is_empty(), format!("default VPC {}", vpcs.join(", ")))
    })
}

fn default_security_group(region: &RegionPosture, _: &Inventory) -> Verdict {
    decide(&region.default_security_groups, |groups| {
        let open: Vec<&str> = groups
            .iter()
            .filter(|group| group.inbound_rules + group.outbound_rules > 0)
            .map(|group| group.id.as_str())
            .collect();
        pass_if(
            open.is_empty(),
            format!("rules in default security group {}", open.join(", ")),
        )
    })
}

/// Seconds since the Unix epoch of a timestamp as the AWS CLI prints it:
/// `2023-04-01T12:00:00+00:00`, `2023-04-01T12:00:00Z`, with or without
/// fractional seconds. `None` for anything else.
fn unix_seconds(timestamp: &str) -> Option<i64> {
    let number = |from: usize, to: usize| -> Option<i64> {
        let digits = timestamp.get(from..to)?;
        digits
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| digits.parse().ok())?
    };
    let separator = |at: usize, expected: &[u8]| {
        timestamp
            .as_bytes()
            .get(at)
            .is_some_and(|byte| expected.contains(byte))
    };
    if !(separator(4, b"-")
        && separator(7, b"-")
        && separator(10, b"T ")
        && separator(13, b":")
        && separator(16, b":"))
    {
        return None;
    }
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }

    let mut rest = timestamp.get(19..)?;
    if let Some(fraction) = rest.strip_prefix('.') {
        rest = fraction.trim_start_matches(|ch: char| ch.is_ascii_digit());
    }
    let offset = match rest {
        "" | "Z" => 0,
        _ => {
            let sign = match rest.as_bytes().first()? {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let zone = rest.get(1..)?;
            if zone.len() != 5 || zone.as_bytes()[2] != b':' {
                return None;
            }
            let part = |range: std::ops::Range<usize>| -> Option<i64> {
                let digits = zone.get(range)?;
                digits
                    .bytes()
                    .all(|byte| byte.is_ascii_digit())
                    .then(|| digits.parse().ok())?
            };
            sign * (part(0..2)? * 3600 + part(3..5)? * 60)
        }
    };

    // Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's
    // `days_from_civil`).
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;

    Some(days * 86_400 + hour * 3600 + minute * 60 + second - offset)
}

#[cfg(test)]
mod tests {
    use super::super::{
        AccessKey, DefaultSecurityGroup, PasswordPolicy, PublicAccessBlock, RootUser,
        ServiceControlPolicy, Users,
    };
    use super::*;
    use crate::commands::scan::domains::organization;

    const ACCOUNT: &str = "100000000001";
    /// 2026-12-01T00:00:00Z
    const NOW: u64 = 1_796_083_200;

    fn unknown<T>(why: &str) -> Fact<T> {
        Fact::Unknown(why.to_string())
    }

    fn tidy_region(region: &str) -> RegionPosture {
        RegionPosture {
            region: region.to_string(),
            guardduty_detectors: Fact::Known(vec!["ENABLED".to_string()]),
            security_hub: Fact::Known(true),
            config_recorders: Fact::Known(vec![true]),
            analyzers: Fact::Known(vec![Analyzer {
                kind: "ACCOUNT".to_string(),
                status: "ACTIVE".to_string(),
            }]),
            ebs_encryption_by_default: Fact::Known(true),
            imds_http_tokens: Fact::Known(Some("required".to_string())),
            default_vpcs: Fact::Known(Vec::new()),
            default_security_groups: Fact::Known(Vec::new()),
        }
    }

    fn tidy_trail() -> Trail {
        Trail {
            arn: "arn:aws:cloudtrail:us-east-1:100000000001:trail/main".to_string(),
            name: "main".to_string(),
            multi_region: true,
            organization: false,
            log_file_validation: true,
            kms_key: Some("arn:aws:kms:us-east-1:100000000001:key/1".to_string()),
            logging: Some(Fact::Known(true)),
        }
    }

    /// An account that passes every check.
    fn tidy(account: &str) -> AccountPosture {
        AccountPosture {
            account: account.to_string(),
            root: Fact::Known(RootUser {
                mfa: true,
                access_keys: false,
                password: Some(true),
            }),
            password_policy: Fact::Known(Some(PasswordPolicy {
                minimum_length: 14,
                reuse_prevention: Some(24),
            })),
            s3_public_access_block: Fact::Known(Some(PublicAccessBlock {
                block_public_acls: true,
                ignore_public_acls: true,
                block_public_policy: true,
                restrict_public_buckets: true,
            })),
            users: Fact::Known(Users {
                total: 0,
                examined: Vec::new(),
            }),
            trails: Fact::Known(vec![tidy_trail()]),
            regions: Fact::Known(vec![tidy_region("us-east-1"), tidy_region("eu-west-1")]),
        }
    }

    fn whole(accounts: Vec<AccountPosture>) -> Inventory {
        let mut inventory = Inventory::default();
        inventory.security.scanned_at = NOW;
        inventory.security.accounts = accounts;
        inventory
    }

    fn outcome(score: &Score, check: &str, subject: &str) -> (Outcome, String) {
        let check = score
            .checks
            .iter()
            .find(|scored| scored.id == check)
            .unwrap_or_else(|| panic!("no check {check}"));
        let result = check
            .results
            .iter()
            .find(|result| result.subject == subject)
            .unwrap_or_else(|| panic!("no result for {subject}"));
        (result.outcome, result.detail.clone().unwrap_or_default())
    }

    /// Outcome of one check for a tidy account after `change`.
    fn after(check: &str, change: impl FnOnce(&mut AccountPosture)) -> (Outcome, String) {
        let mut account = tidy(ACCOUNT);
        change(&mut account);
        outcome(&score(&whole(vec![account])), check, ACCOUNT)
    }

    fn region(account: &mut AccountPosture, index: usize) -> &mut RegionPosture {
        match &mut account.regions {
            Fact::Known(regions) => &mut regions[index],
            Fact::Unknown(_) => panic!("regions are unknown"),
        }
    }

    fn user(name: &str) -> User {
        User {
            name: name.to_string(),
            console_password: Fact::Known(false),
            mfa_devices: None,
            access_keys: Fact::Known(Vec::new()),
        }
    }

    fn with_users(account: &mut AccountPosture, users: Vec<User>) {
        account.users = Fact::Known(Users {
            total: users.len(),
            examined: users,
        });
    }

    fn key(created: &str, active: bool) -> AccessKey {
        AccessKey {
            id: "AKIAEXAMPLE".to_string(),
            active,
            created: created.to_string(),
        }
    }

    fn pass() -> (Outcome, String) {
        (Outcome::Pass, String::new())
    }

    fn fail(detail: &str) -> (Outcome, String) {
        (Outcome::Fail, detail.to_string())
    }

    fn undecided(detail: &str) -> (Outcome, String) {
        (Outcome::Unknown, detail.to_string())
    }

    #[test]
    fn check_ids_and_references_are_stable() {
        let table: Vec<(&str, &str, &str)> = CHECKS
            .iter()
            .map(|check| (check.id, check.cis, check.security_hub))
            .collect();
        assert_eq!(
            table,
            [
                ("scp-enabled", "", ""),
                ("scp-attached", "", ""),
                ("root-access-keys", "1.4", "IAM.4"),
                ("root-mfa", "1.5", "IAM.9"),
                ("password-length", "1.8", "IAM.15"),
                ("password-reuse", "1.9", "IAM.16"),
                ("iam-user-mfa", "1.10", "IAM.5"),
                ("access-key-age", "1.14", "IAM.3"),
                ("s3-public-access-block", "2.1.4", "S3.1"),
                ("cloudtrail-logging", "3.1", "CloudTrail.1"),
                ("cloudtrail-validation", "3.2", "CloudTrail.4"),
                ("cloudtrail-encryption", "3.5", "CloudTrail.2"),
                ("guardduty", "", "GuardDuty.1"),
                ("security-hub", "4.16", ""),
                ("config-recorder", "3.3", "Config.1"),
                ("access-analyzer", "1.20", "IAM.28"),
                ("ebs-encryption", "2.2.1", "EC2.7"),
                ("imdsv2-default", "", ""),
                ("default-vpc", "", ""),
                ("default-security-group", "5.4", "EC2.2"),
            ]
        );
    }

    #[test]
    fn a_tidy_account_passes_every_account_check() {
        let score = score(&whole(vec![tidy(ACCOUNT)]));
        // No organization: the two organization checks have nobody to ask.
        assert_eq!(score.checks.len(), CHECKS.len() - 2);
        for check in &score.checks {
            assert_eq!(
                (check.passed, check.failed, check.unknown),
                (1, 0, 0),
                "{}",
                check.id
            );
        }
        assert_eq!((score.passed, score.failed, score.unknown), (18, 0, 0));
        assert_eq!(score.percent, Some(100.0));
    }

    #[test]
    fn unknown_is_left_out_of_the_score_and_never_a_pass() {
        let mut one_gap = tidy("100000000002");
        one_gap.root = unknown("AccessDenied");
        let mut failing = tidy("100000000003");
        failing.password_policy = Fact::Known(None);
        let score = score(&whole(vec![tidy(ACCOUNT), one_gap, failing]));
        // 3 x 18 results: two unknown (both root checks), two failed (both password checks).
        assert_eq!((score.passed, score.failed, score.unknown), (50, 2, 2));
        assert_eq!(score.percent, Some(50.0 * 100.0 / 52.0));
        assert_eq!(
            outcome(&score, "root-mfa", "100000000002"),
            undecided("AccessDenied")
        );
    }

    #[test]
    fn an_unread_account_is_unknown_everywhere_and_gives_no_score() {
        let score = score(&whole(vec![AccountPosture::unread(
            ACCOUNT,
            "NoCredentials",
        )]));
        assert_eq!((score.passed, score.failed, score.unknown), (0, 0, 18));
        assert_eq!(score.percent, None);
        for check in &score.checks {
            assert_eq!(check.results[0].outcome, Outcome::Unknown, "{}", check.id);
            assert_eq!(
                check.results[0].detail.as_deref(),
                Some("NoCredentials"),
                "{}",
                check.id
            );
        }
        let md = score.markdown();
        assert!(
            md.contains("No score: not one check could be decided."),
            "{md}"
        );
        assert!(!md.contains('%'), "{md}");
    }

    #[test]
    fn no_accounts_no_score() {
        let score = score(&Inventory::default());
        assert!(score.checks.is_empty());
        assert_eq!(score.percent, None);
        assert!(score.markdown().contains("No security posture was read."));
    }

    #[test]
    fn root_user() {
        let root = |mfa, access_keys, password| {
            move |account: &mut AccountPosture| {
                account.root = Fact::Known(RootUser {
                    mfa,
                    access_keys,
                    password,
                })
            }
        };
        assert_eq!(
            after("root-access-keys", root(true, true, Some(true))),
            fail("the root user has access keys")
        );
        assert_eq!(
            after("root-access-keys", root(false, false, Some(true))),
            pass()
        );

        assert_eq!(after("root-mfa", root(true, true, Some(true))), pass());
        assert_eq!(
            after("root-mfa", root(false, false, Some(true))),
            fail("the root user has no MFA device")
        );
        // Credentials removed: nothing left for MFA to protect.
        assert_eq!(after("root-mfa", root(false, false, Some(false))), pass());
        // No password, but access keys still work.
        assert_eq!(
            after("root-mfa", root(false, true, Some(false))),
            fail("the root user has no MFA device")
        );
        // The summary did not say whether a password exists: assume nothing.
        assert_eq!(
            after("root-mfa", root(false, false, None)),
            fail("the root user has no MFA device")
        );
    }

    #[test]
    fn password_policy() {
        let policy = |minimum_length, reuse_prevention| {
            move |account: &mut AccountPosture| {
                account.password_policy = Fact::Known(Some(PasswordPolicy {
                    minimum_length,
                    reuse_prevention,
                }))
            }
        };
        assert_eq!(after("password-length", policy(14, None)), pass());
        assert_eq!(
            after("password-length", policy(13, Some(24))),
            fail("the minimum length is 13")
        );
        assert_eq!(after("password-reuse", policy(8, Some(24))), pass());
        assert_eq!(
            after("password-reuse", policy(14, Some(23))),
            fail("only the last 23 passwords are remembered")
        );
        assert_eq!(
            after("password-reuse", policy(14, None)),
            fail("passwords may be reused")
        );

        let none = |account: &mut AccountPosture| account.password_policy = Fact::Known(None);
        assert_eq!(after("password-length", none), fail(NO_PASSWORD_POLICY));
        assert_eq!(after("password-reuse", none), fail(NO_PASSWORD_POLICY));
        let denied =
            |account: &mut AccountPosture| account.password_policy = unknown("AccessDenied");
        assert_eq!(after("password-length", denied), undecided("AccessDenied"));
    }

    #[test]
    fn s3_public_access() {
        assert_eq!(
            after("s3-public-access-block", |account| account
                .s3_public_access_block =
                Fact::Known(None)),
            fail("no account-level public access block is configured")
        );
        assert_eq!(
            after("s3-public-access-block", |account| {
                account.s3_public_access_block = Fact::Known(Some(PublicAccessBlock {
                    block_public_acls: true,
                    ignore_public_acls: false,
                    block_public_policy: true,
                    restrict_public_buckets: false,
                }))
            }),
            fail("off: IgnorePublicAcls, RestrictPublicBuckets")
        );
        assert_eq!(
            after("s3-public-access-block", |account| account
                .s3_public_access_block =
                unknown("NoRegion")),
            undecided("NoRegion")
        );
    }

    #[test]
    fn iam_users_and_mfa() {
        let users =
            |users: Vec<User>| move |account: &mut AccountPosture| with_users(account, users);
        let signs_in = |name: &str, devices: Fact<usize>| User {
            console_password: Fact::Known(true),
            mfa_devices: Some(devices),
            ..user(name)
        };
        assert_eq!(after("iam-user-mfa", users(vec![user("robot")])), pass());
        assert_eq!(
            after("iam-user-mfa", users(vec![signs_in("ann", Fact::Known(2))])),
            pass()
        );
        assert_eq!(
            after(
                "iam-user-mfa",
                users(vec![
                    signs_in("ann", Fact::Known(1)),
                    signs_in("bob", Fact::Known(0))
                ])
            ),
            fail("console password without MFA: bob")
        );
        assert_eq!(
            after(
                "iam-user-mfa",
                users(vec![signs_in("ann", unknown("AccessDenied"))])
            ),
            undecided("1 of 1 IAM users could not be read (AccessDenied)")
        );
        // One known violation fails the account even when another user is unreadable.
        assert_eq!(
            after(
                "iam-user-mfa",
                users(vec![
                    signs_in("ann", unknown("AccessDenied")),
                    signs_in("bob", Fact::Known(0))
                ])
            ),
            fail("console password without MFA: bob")
        );
        let hidden = User {
            console_password: unknown("AccessDenied"),
            ..user("hidden")
        };
        assert_eq!(
            after("iam-user-mfa", users(vec![hidden])),
            undecided("1 of 1 IAM users could not be read (AccessDenied)")
        );
        assert_eq!(
            after("iam-user-mfa", |account| account.users =
                unknown("AccessDenied")),
            undecided("AccessDenied")
        );

        // Seven violators: the first five are named.
        let many: Vec<User> = (1..=7)
            .map(|n| signs_in(&format!("u{n}"), Fact::Known(0)))
            .collect();
        assert_eq!(
            after("iam-user-mfa", users(many)),
            fail("console password without MFA: u1, u2, u3, u4, u5 and 2 more")
        );
    }

    #[test]
    fn users_past_the_limit_can_fail_the_account_but_not_pass_it() {
        let beyond = |examined: Vec<User>| {
            move |account: &mut AccountPosture| {
                account.users = Fact::Known(Users {
                    total: examined.len() + 10,
                    examined,
                })
            }
        };
        let detail = format!(
            "10 of 11 IAM users were not examined; the scan reads at most {USER_LIMIT} per account"
        );
        assert_eq!(
            after("iam-user-mfa", beyond(vec![user("robot")])),
            undecided(&detail)
        );
        assert_eq!(
            after("access-key-age", beyond(vec![user("robot")])),
            undecided(&detail)
        );
        let stale = User {
            access_keys: Fact::Known(vec![key("2020-01-01T00:00:00+00:00", true)]),
            ..user("stale")
        };
        assert_eq!(
            after("access-key-age", beyond(vec![stale])),
            fail("active access key older than 90 days: stale")
        );
    }

    #[test]
    fn access_key_age_is_measured_to_the_second() {
        let keys = |keys: Vec<AccessKey>| {
            move |account: &mut AccountPosture| {
                with_users(
                    account,
                    vec![User {
                        access_keys: Fact::Known(keys),
                        ..user("robot")
                    }],
                )
            }
        };
        let old = fail("active access key older than 90 days: robot");
        // NOW is 2026-12-01T00:00:00Z; 90 days earlier is 2026-09-02T00:00:00Z.
        assert_eq!(
            after(
                "access-key-age",
                keys(vec![key("2026-09-02T00:00:00+00:00", true)])
            ),
            pass()
        );
        assert_eq!(
            after(
                "access-key-age",
                keys(vec![key("2026-09-01T23:59:59+00:00", true)])
            ),
            old
        );
        // The same instants written with another offset.
        assert_eq!(
            after(
                "access-key-age",
                keys(vec![key("2026-09-02T02:00:00+02:00", true)])
            ),
            pass()
        );
        assert_eq!(
            after(
                "access-key-age",
                keys(vec![key("2026-09-01T18:59:59-05:00", true)])
            ),
            old
        );
        assert_eq!(
            after(
                "access-key-age",
                keys(vec![key("2026-09-01T23:59:59Z", true)])
            ),
            old
        );
        // An inactive key is not a rotation finding, however old.
        assert_eq!(
            after(
                "access-key-age",
                keys(vec![key("2019-01-01T00:00:00+00:00", false)])
            ),
            pass()
        );
        assert_eq!(after("access-key-age", keys(Vec::new())), pass());

        assert_eq!(
            after("access-key-age", keys(vec![key("last tuesday", true)])),
            undecided("1 of 1 IAM users could not be read (the creation date `last tuesday` is not a timestamp)")
        );
        assert_eq!(
            after("access-key-age", keys(vec![key("2027-01-01T00:00:00+00:00", true)])),
            undecided("1 of 1 IAM users could not be read (an access key is newer than this machine's clock)")
        );
        // An old key is a violation even next to a key that cannot be dated.
        assert_eq!(
            after(
                "access-key-age",
                keys(vec![
                    key("last tuesday", true),
                    key("2020-01-01T00:00:00+00:00", true)
                ])
            ),
            old
        );
        assert_eq!(
            after("access-key-age", |account| {
                with_users(
                    account,
                    vec![User {
                        access_keys: unknown("AccessDenied"),
                        ..user("robot")
                    }],
                )
            }),
            undecided("1 of 1 IAM users could not be read (AccessDenied)")
        );
    }

    #[test]
    fn timestamps_as_the_cli_prints_them() {
        assert_eq!(unix_seconds("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(unix_seconds("2026-12-01T00:00:00+00:00"), Some(NOW as i64));
        assert_eq!(
            unix_seconds("2024-02-29T12:30:15+00:00"),
            Some(1_709_209_815)
        );
        assert_eq!(
            unix_seconds("2024-02-29T12:30:15.123000+00:00"),
            Some(1_709_209_815)
        );
        assert_eq!(
            unix_seconds("2024-02-29T12:30:15.123Z"),
            Some(1_709_209_815)
        );
        assert_eq!(unix_seconds("2024-02-29T12:30:15"), Some(1_709_209_815));
        assert_eq!(
            unix_seconds("2024-02-29T14:30:15+02:00"),
            Some(1_709_209_815)
        );
        assert_eq!(unix_seconds("2000-03-01T00:00:00Z"), Some(951_868_800));
        for odd in [
            "",
            "2024",
            "2024-02-29",
            "2024-13-01T00:00:00Z",
            "2024-02-29T25:00:00Z",
            "2024/02/29T12:30:15Z",
            "2024-02-29T12:30:15+0200",
            "2024-02-29T12:30:15 UTC",
            "1709209815",
            "２０２４-02-29T12:30:15Z",
            "+024-02-29T12:30:15Z",
        ] {
            assert_eq!(unix_seconds(odd), None, "{odd}");
        }
    }

    #[test]
    fn cloudtrail() {
        let trails = |trails: Vec<Trail>| {
            move |account: &mut AccountPosture| account.trails = Fact::Known(trails.clone())
        };
        let checks = [
            "cloudtrail-logging",
            "cloudtrail-validation",
            "cloudtrail-encryption",
        ];
        let outcomes =
            |change: &dyn Fn(&mut AccountPosture)| checks.map(|check| after(check, change).0);
        use Outcome::{Fail, Pass, Unknown};

        assert_eq!(outcomes(&trails(vec![tidy_trail()])), [Pass, Pass, Pass]);
        assert_eq!(outcomes(&trails(Vec::new())), [Fail, Fail, Fail]);
        assert_eq!(
            after("cloudtrail-logging", trails(Vec::new())),
            fail("no multi-region trail is logging")
        );

        let single_region = Trail {
            multi_region: false,
            logging: None,
            ..tidy_trail()
        };
        assert_eq!(outcomes(&trails(vec![single_region])), [Fail, Fail, Fail]);

        let stopped = Trail {
            logging: Some(Fact::Known(false)),
            ..tidy_trail()
        };
        assert_eq!(outcomes(&trails(vec![stopped.clone()])), [Fail, Fail, Fail]);

        let plain = Trail {
            log_file_validation: false,
            kms_key: None,
            ..tidy_trail()
        };
        assert_eq!(outcomes(&trails(vec![plain.clone()])), [Pass, Fail, Fail]);
        assert_eq!(
            after("cloudtrail-encryption", trails(vec![plain.clone()])),
            fail("no logging multi-region trail is encrypted with a KMS key")
        );
        // The strict trail is stopped, the logging one is plain.
        assert_eq!(
            outcomes(&trails(vec![stopped, plain.clone()])),
            [Pass, Fail, Fail]
        );

        let unread = Trail {
            logging: Some(unknown("AccessDeniedException")),
            ..tidy_trail()
        };
        assert_eq!(
            outcomes(&trails(vec![unread.clone()])),
            [Unknown, Unknown, Unknown]
        );
        // A plain trail is known to log; whether the strict one does is not.
        assert_eq!(
            outcomes(&trails(vec![unread, plain])),
            [Pass, Unknown, Unknown]
        );
        assert_eq!(
            outcomes(&|account| account.trails = unknown("AccessDeniedException")),
            [Unknown, Unknown, Unknown]
        );
    }

    #[test]
    fn regional_settings() {
        for (check, change, expected) in [
            (
                "guardduty",
                (|region| region.guardduty_detectors = Fact::Known(Vec::new()))
                    as fn(&mut RegionPosture),
                "no GuardDuty detector in eu-west-1",
            ),
            (
                "guardduty",
                |region| region.guardduty_detectors = Fact::Known(vec!["DISABLED".to_string()]),
                "the GuardDuty detector is DISABLED in eu-west-1",
            ),
            (
                "security-hub",
                |region| region.security_hub = Fact::Known(false),
                "Security Hub CSPM is not enabled in eu-west-1",
            ),
            (
                "config-recorder",
                |region| region.config_recorders = Fact::Known(Vec::new()),
                "no configuration recorder in eu-west-1",
            ),
            (
                "config-recorder",
                |region| region.config_recorders = Fact::Known(vec![false]),
                "the configuration recorder is stopped in eu-west-1",
            ),
            (
                "ebs-encryption",
                |region| region.ebs_encryption_by_default = Fact::Known(false),
                "EBS encryption by default is off in eu-west-1",
            ),
            (
                "imdsv2-default",
                |region| region.imds_http_tokens = Fact::Known(None),
                "no account default for HttpTokens in eu-west-1",
            ),
            (
                "imdsv2-default",
                |region| region.imds_http_tokens = Fact::Known(Some("optional".to_string())),
                "the account default for HttpTokens is `optional` in eu-west-1",
            ),
            (
                "default-vpc",
                |region| region.default_vpcs = Fact::Known(vec!["vpc-1".to_string()]),
                "default VPC vpc-1 in eu-west-1",
            ),
            (
                "default-security-group",
                |region| {
                    region.default_security_groups = Fact::Known(vec![
                        DefaultSecurityGroup {
                            id: "sg-shut".to_string(),
                            vpc: "vpc-1".to_string(),
                            inbound_rules: 0,
                            outbound_rules: 0,
                        },
                        DefaultSecurityGroup {
                            id: "sg-out".to_string(),
                            vpc: "vpc-2".to_string(),
                            inbound_rules: 0,
                            outbound_rules: 1,
                        },
                    ])
                },
                "rules in default security group sg-out in eu-west-1",
            ),
        ] {
            assert_eq!(
                after(check, |account| change(region(account, 1))),
                fail(expected),
                "{check}"
            );
        }

        // A locked-down default group passes; so does a second, enabled detector.
        assert_eq!(
            after("default-security-group", |account| {
                region(account, 0).default_security_groups =
                    Fact::Known(vec![DefaultSecurityGroup {
                        id: "sg-shut".to_string(),
                        vpc: "vpc-1".to_string(),
                        inbound_rules: 0,
                        outbound_rules: 0,
                    }])
            }),
            pass()
        );
        assert_eq!(
            after("guardduty", |account| {
                region(account, 0).guardduty_detectors =
                    Fact::Known(vec!["DISABLED".to_string(), "ENABLED".to_string()])
            }),
            pass()
        );
    }

    #[test]
    fn regions_fold_into_one_result_per_account() {
        // The same reason in two regions is said once.
        assert_eq!(
            after("ebs-encryption", |account| {
                region(account, 0).ebs_encryption_by_default = Fact::Known(false);
                region(account, 1).ebs_encryption_by_default = Fact::Known(false);
            }),
            fail("EBS encryption by default is off in us-east-1, eu-west-1")
        );
        // A failing region fails the account, whatever is unknown elsewhere.
        assert_eq!(
            after("ebs-encryption", |account| {
                region(account, 0).ebs_encryption_by_default = unknown("UnauthorizedOperation");
                region(account, 1).ebs_encryption_by_default = Fact::Known(false);
            }),
            fail("EBS encryption by default is off in eu-west-1")
        );
        // One unknown region is enough to withhold the pass.
        assert_eq!(
            after("ebs-encryption", |account| {
                region(account, 0).ebs_encryption_by_default = unknown("UnauthorizedOperation");
            }),
            undecided("UnauthorizedOperation in us-east-1")
        );
        assert_eq!(
            after("guardduty", |account| {
                region(account, 0).guardduty_detectors = Fact::Known(Vec::new());
                region(account, 1).guardduty_detectors = Fact::Known(vec!["DISABLED".to_string()]);
            }),
            fail("no GuardDuty detector in us-east-1; the GuardDuty detector is DISABLED in eu-west-1")
        );
        // Regions that could not be listed: every regional check is unknown.
        assert_eq!(
            after("default-vpc", |account| account.regions =
                unknown("NoRegion")),
            undecided("NoRegion")
        );
    }

    #[test]
    fn access_analyzer_counts_the_organization_analyzer() {
        fn analyzers(account: &mut AccountPosture, analyzers: Fact<Vec<Analyzer>>) {
            for index in 0..2 {
                region(account, index).analyzers = analyzers.clone();
            }
        }
        let analyzer = |kind: &str, status: &str| Analyzer {
            kind: kind.to_string(),
            status: status.to_string(),
        };
        let score_with = |own: Fact<Vec<Analyzer>>, other: Option<AccountPosture>| {
            let mut account = tidy(ACCOUNT);
            analyzers(&mut account, own);
            let mut accounts = vec![account];
            accounts.extend(other);
            outcome(&score(&whole(accounts)), "access-analyzer", ACCOUNT)
        };
        let nothing = || Fact::Known(Vec::new());
        let missing = fail("no external access analyzer in us-east-1, eu-west-1");

        assert_eq!(
            score_with(Fact::Known(vec![analyzer("ACCOUNT", "ACTIVE")]), None),
            pass()
        );
        assert_eq!(
            score_with(Fact::Known(vec![analyzer("ORGANIZATION", "ACTIVE")]), None),
            pass()
        );
        assert_eq!(score_with(nothing(), None), missing);
        // Unused-access analyzers and analyzers that are not active do not count.
        assert_eq!(
            score_with(
                Fact::Known(vec![
                    analyzer("ACCOUNT_UNUSED_ACCESS", "ACTIVE"),
                    analyzer("ORGANIZATION_UNUSED_ACCESS", "ACTIVE"),
                    analyzer("ACCOUNT", "DISABLED"),
                    analyzer("ORGANIZATION", "FAILED"),
                ]),
                None
            ),
            missing
        );

        // Another account's own analyzer covers only that account.
        assert_eq!(score_with(nothing(), Some(tidy("100000000002"))), missing);
        // The organization's analyzer, held by another account, covers this one.
        let mut audit = tidy("100000000002");
        analyzers(
            &mut audit,
            Fact::Known(vec![analyzer("ORGANIZATION", "ACTIVE")]),
        );
        assert_eq!(score_with(nothing(), Some(audit.clone())), pass());
        assert_eq!(
            score_with(unknown("AccessDeniedException"), Some(audit.clone())),
            pass()
        );
        // ...but only in the regions where it exists.
        region(&mut audit, 1).analyzers = nothing();
        assert_eq!(
            score_with(nothing(), Some(audit)),
            fail("no external access analyzer in eu-west-1")
        );

        // An account that could not be read might hold the organization's analyzer.
        assert_eq!(
            score_with(
                nothing(),
                Some(AccountPosture::unread("100000000002", "NoCredentials"))
            ),
            undecided(
                "account 100000000002 could not be read: NoCredentials in us-east-1, eu-west-1"
            )
        );
        let mut hidden = tidy("100000000002");
        analyzers(&mut hidden, unknown("AccessDeniedException"));
        assert_eq!(
            score_with(nothing(), Some(hidden)),
            undecided("account 100000000002 could not be read: AccessDeniedException in us-east-1, eu-west-1")
        );
        assert_eq!(
            score_with(unknown("AccessDeniedException"), None),
            undecided("AccessDeniedException in us-east-1, eu-west-1")
        );
    }

    fn organization(policy_types: &[&str]) -> Inventory {
        let mut inventory = whole(vec![tidy(ACCOUNT)]);
        inventory.organization = organization::Inventory {
            present: true,
            id: "o-test".to_string(),
            roots: vec![organization::Root {
                id: "r-1".to_string(),
                name: "Root".to_string(),
                policy_types: policy_types.iter().map(|kind| kind.to_string()).collect(),
            }],
            accounts: vec![organization::Account {
                id: ACCOUNT.to_string(),
                name: "Workload".to_string(),
                status: "ACTIVE".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        };
        inventory.security.service_control_policies = Some(Fact::Known(Vec::new()));
        inventory
    }

    fn policy(id: &str, targets: Fact<usize>) -> ServiceControlPolicy {
        ServiceControlPolicy {
            id: id.to_string(),
            name: id.to_string(),
            targets,
        }
    }

    #[test]
    fn service_control_policies_enabled() {
        let enabled = |inventory: &Inventory| outcome(&score(inventory), "scp-enabled", "o-test");
        assert_eq!(
            enabled(&organization(&["SERVICE_CONTROL_POLICY", "TAG_POLICY"])),
            pass()
        );
        assert_eq!(
            enabled(&organization(&["TAG_POLICY"])),
            fail("the policy type SERVICE_CONTROL_POLICY is not enabled on the root")
        );
        // The root could not be listed: the organization inventory has none.
        let mut unread = organization(&[]);
        unread.organization.roots.clear();
        assert_eq!(
            enabled(&unread),
            undecided("the organization root could not be read")
        );
    }

    #[test]
    fn service_control_policies_attached() {
        let attached = |policies: Option<Fact<Vec<ServiceControlPolicy>>>| {
            let mut inventory = organization(&["SERVICE_CONTROL_POLICY"]);
            inventory.security.service_control_policies = policies;
            outcome(&score(&inventory), "scp-attached", "o-test")
        };
        assert_eq!(
            attached(Some(Fact::Known(Vec::new()))),
            fail("there is no customer-written service control policy")
        );
        assert_eq!(
            attached(Some(Fact::Known(vec![
                policy("p-1", Fact::Known(0)),
                policy("p-2", Fact::Known(0))
            ]))),
            fail("none of the 2 customer-written service control policies is attached to anything")
        );
        assert_eq!(
            attached(Some(Fact::Known(vec![
                policy("p-1", Fact::Known(0)),
                policy("p-2", Fact::Known(3))
            ]))),
            pass()
        );
        // The unread policy might be the attached one...
        assert_eq!(
            attached(Some(Fact::Known(vec![
                policy("p-1", Fact::Known(0)),
                policy("p-2", unknown("AccessDeniedException"))
            ]))),
            undecided("AccessDeniedException")
        );
        // ...unless another is known to be.
        assert_eq!(
            attached(Some(Fact::Known(vec![
                policy("p-1", Fact::Known(1)),
                policy("p-2", unknown("AccessDeniedException"))
            ]))),
            pass()
        );
        assert_eq!(
            attached(Some(unknown("AccessDeniedException"))),
            undecided("AccessDeniedException")
        );
        assert_eq!(
            attached(None),
            undecided("service control policies were not read")
        );
    }

    #[test]
    fn the_report_section_says_what_was_read_and_nothing_more() {
        let mut failing = tidy(ACCOUNT);
        failing.root = Fact::Known(RootUser {
            mfa: false,
            access_keys: true,
            password: Some(true),
        });
        region(&mut failing, 1).security_hub = unknown("AccessDeniedException");
        let mut inventory = organization(&["SERVICE_CONTROL_POLICY"]);
        inventory.security.accounts = vec![failing];
        inventory.security.reads = 42;
        let score = score(&inventory);
        assert_eq!((score.passed, score.failed, score.unknown), (16, 3, 1));
        let md = score.markdown();

        assert!(
            md.starts_with("## Security score\n\n**84.2%**: 16 of 19 results passed, 3 failed.\n"),
            "{md}"
        );
        assert!(md.contains("1 more could not be decided"), "{md}");
        assert!(md.contains("from 42 read-only AWS calls"), "{md}");
        assert!(
            md.contains("| Check | CIS | Security Hub | Pass | Fail | Unknown |"),
            "{md}"
        );
        assert!(
            md.contains("| Root user has no access keys | 1.4 | IAM.4 | 0 | 1 | 0 |"),
            "{md}"
        );
        assert!(
            md.contains(
                "| Security Hub CSPM is enabled in every scanned region | 4.16 |  | 0 | 0 | 1 |"
            ),
            "{md}"
        );
        assert!(
            md.contains(
                "| GuardDuty is enabled in every scanned region |  | GuardDuty.1 | 1 | 0 | 0 |"
            ),
            "{md}"
        );
        assert!(
            md.contains("### Failed\n\n**A customer-written service control policy is attached somewhere** (`scp-attached`)\n\n- `o-test`: there is no customer-written service control policy\n"),
            "{md}"
        );
        assert!(
            md.contains("**Root user has no access keys** (`root-access-keys`)\n\n- `100000000001` (Workload): the root user has access keys\n"),
            "{md}"
        );
        assert!(
            md.contains("### Could not be decided\n\n**Security Hub CSPM is enabled in every scanned region** (`security-hub`)\n\n- `100000000001` (Workload): AccessDeniedException in eu-west-1\n"),
            "{md}"
        );
        assert!(
            md.contains("### Covered by a Hops package\n\nWhat the package sets once it manages the resource. The imports a scan writes are observe-only and set nothing.\n\n- Service control policies are enabled on the organization root: `xrs/aws/organization/functions/render/100-organization.yaml.gotmpl` sets"),
            "{md}"
        );
        // One number, for today. Nothing about what moving to Hops would give.
        assert_eq!(md.matches('%').count(), 1, "{md}");
        assert!(!md.to_lowercase().contains("after"), "{md}");
    }

    #[test]
    fn a_clean_score_has_no_failed_or_undecided_lists() {
        let md = score(&whole(vec![tidy(ACCOUNT)])).markdown();
        assert!(
            md.contains("**100.0%**: 18 of 18 results passed, 0 failed."),
            "{md}"
        );
        assert!(!md.contains("### Failed"), "{md}");
        assert!(!md.contains("### Could not be decided"), "{md}");
        assert!(!md.contains("could not be decided because"), "{md}");
        assert!(!md.contains("### Covered by a Hops package"), "{md}");
    }

    #[test]
    fn the_score_serializes_for_the_json_report() {
        let mut account = tidy(ACCOUNT);
        account.root = unknown("AccessDenied");
        account.password_policy = Fact::Known(None);
        let value = serde_json::to_value(score(&organization_with(account))).unwrap();
        assert_eq!(value["passed"], 15);
        assert_eq!(value["failed"], 3);
        assert_eq!(value["unknown"], 2);
        assert_eq!(value["percent"], serde_json::json!(15.0 * 100.0 / 18.0));
        let enabled = &value["checks"][0];
        assert_eq!(enabled["id"], "scp-enabled");
        assert_eq!(enabled["cis"], serde_json::Value::Null);
        assert!(enabled["hops"]
            .as_str()
            .unwrap()
            .contains("100-organization.yaml.gotmpl"));
        assert_eq!(
            enabled["results"],
            serde_json::json!([{ "subject": "o-test", "outcome": "pass" }])
        );
        let root = &value["checks"][2];
        assert_eq!(
            root,
            &serde_json::json!({
                "id": "root-access-keys",
                "title": "Root user has no access keys",
                "cis": "1.4",
                "securityHub": "IAM.4",
                "passed": 0,
                "failed": 0,
                "unknown": 1,
                "results": [{
                    "subject": ACCOUNT,
                    "name": "Workload",
                    "outcome": "unknown",
                    "detail": "AccessDenied",
                }],
            })
        );
        assert_eq!(value["checks"][4]["results"][0]["outcome"], "fail");
    }

    fn organization_with(account: AccountPosture) -> Inventory {
        let mut inventory = organization(&["SERVICE_CONTROL_POLICY"]);
        inventory.security.accounts = vec![account];
        inventory
    }
}
