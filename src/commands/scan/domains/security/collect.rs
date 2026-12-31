//! Reads posture facts. No verdicts here: see `score.rs`.
//!
//! Which error codes are answers rather than failed reads is decided by the
//! four small functions below, and nowhere else.
//!
//! An empty answer (`{}`) is never a fact. The reader prints one when the
//! CLI printed nothing, and made-up organizations answer one for calls they
//! hold no data for. Every fact therefore needs a key the real answer always
//! has; without it the fact is unknown (`UnexpectedAnswer`). The only keys
//! whose absence is read as a value are ones AWS itself leaves out:
//! `PasswordReusePrevention` (reuse not prevented), `KmsKeyId` (no key),
//! `HttpTokens` inside a present `AccountLevel` (no default set), and
//! `AccountPasswordPresent` (older summaries; read as "not said").

use super::{
    calls, AccessKey, AccountPosture, Analyzer, DefaultSecurityGroup, Fact, Inventory,
    PasswordPolicy, PublicAccessBlock, RegionPosture, RootUser, ServiceControlPolicy, Trail, User,
    Users, USER_LIMIT,
};
use crate::commands::scan::aws::{AwsCall, AwsError};
use crate::commands::scan::core::Ctx;
use crate::commands::scan::domains::Scope;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// `iam get-account-password-policy` and `iam get-login-profile` answer
/// `NoSuchEntity` when there is no policy / no console password.
fn no_such_entity(error: &AwsError) -> bool {
    error.code == "NoSuchEntity"
}

/// `s3control get-public-access-block` answers this when the account has
/// never configured a public access block: all four settings are off.
fn no_public_access_block(error: &AwsError) -> bool {
    error.code == "NoSuchPublicAccessBlockConfiguration"
}

/// `securityhub describe-hub` (the service AWS now calls Security Hub CSPM)
/// has no "disabled" answer; it fails instead.
/// - `InvalidAccessException` with "... is not subscribed to AWS Security
///   Hub" is how a disabled Security Hub answers. The same code without that
///   message is documented as "no permission", so it stays unknown.
/// - `ResourceNotFoundException`: the hub does not exist. The call names no
///   other resource, so that too means Security Hub is not enabled.
/// - `AccessDeniedException` (IAM said no) is not listed: unknown.
fn security_hub_off(error: &AwsError) -> bool {
    error.code == "ResourceNotFoundException"
        || (error.code == "InvalidAccessException" && error.message.contains("not subscribed"))
}

/// The scan cannot get into the account at all, so every further read would
/// fail the same way: no credentials to try (`NoCredentials`, from the
/// reader), or the member role could not be assumed (the denial names
/// `sts:AssumeRole`; a denied `iam:GetAccountSummary` names that instead).
fn cannot_enter(error: &AwsError) -> bool {
    error.code == "NoCredentials" || error.message.contains("sts:AssumeRole")
}

/// Reason given when an account's regions could not be listed. The failed
/// listing itself is already noted as unread by `Ctx::regions`.
const NO_REGION: &str = "NoRegion";
const UNEXPECTED: &str = "UnexpectedAnswer";

/// `Err` holds the short reason the fact is unknown.
type Read<T> = Result<T, String>;

pub fn collect(ctx: &Ctx, scope: &Scope) -> Inventory {
    let reads = AtomicUsize::new(0);
    let reader = Reader { ctx, reads: &reads };
    let in_scope = scope.accounts();
    // Accounts side by side, all but whether their trails are logging.
    let read = reader.each(in_scope.clone(), |reader, account| reader.account(&account));
    // An organization trail shows up in every account and is asked about
    // once, by the first account that lists it. So: account after account.
    let mut trail_logging: BTreeMap<String, Fact<bool>> = BTreeMap::new();
    let mut accounts = Vec::new();
    for (mut posture, listed) in read {
        if let Some(listed) = listed {
            let reader = Reader {
                ctx: &listed.place,
                reads: &reads,
            };
            for (arn, home_region) in &listed.multi_region {
                trail_logging.entry(arn.clone()).or_insert_with(|| {
                    reader.trail_logging(arn, home_region, &posture.account, &in_scope)
                });
            }
            if let Fact::Known(trails) = &mut posture.trails {
                for trail in trails.iter_mut().filter(|trail| trail.multi_region) {
                    trail.logging = trail_logging.get(&trail.arn).cloned();
                }
            }
        }
        accounts.push(posture);
    }
    let service_control_policies = scope
        .organization
        .present
        .then(|| reader.service_control_policies().into());
    Inventory {
        scanned_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|since| since.as_secs())
            .unwrap_or_default(),
        reads: reads.load(Ordering::Relaxed),
        accounts,
        service_control_policies,
    }
}

/// The multi-region trails one account lists. Whether they are logging is
/// read after every account's other facts.
struct ListedTrails<'a> {
    /// Where those reads go in the unread list: where the trails were listed.
    place: Ctx<'a>,
    /// (ARN, home region), in the order listed.
    multi_region: Vec<(String, String)>,
}

struct Reader<'c, 'a> {
    ctx: &'c Ctx<'a>,
    /// Reads made by every reader of this scan together.
    reads: &'c AtomicUsize,
}

impl<'a> Reader<'_, 'a> {
    fn attempt(&self, call: &AwsCall) -> Result<Value, AwsError> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.ctx.try_read(call)
    }

    /// Runs `f` on every item side by side, each with a reader of its own.
    fn each<I: Send, T: Send>(
        &self,
        items: Vec<I>,
        f: impl Fn(&Reader<'_, 'a>, I) -> T + Sync,
    ) -> Vec<T> {
        let reads = self.reads;
        self.ctx
            .for_each_parallel(items, |ctx, item| f(&Reader { ctx, reads }, item))
    }

    /// Notes the failed read and returns the reason its fact is unknown.
    fn failed(&self, call: &AwsCall, error: &AwsError) -> String {
        self.ctx.note_unread(call, error);
        error.code.clone()
    }

    /// The answer has a shape this code does not know: unknown, and said so.
    fn odd(&self, call: &AwsCall, what: &str) -> String {
        self.failed(
            call,
            &AwsError::new(UNEXPECTED, format!("the answer has {what}")),
        )
    }

    fn read(&self, call: &AwsCall) -> Read<Value> {
        self.attempt(call)
            .map_err(|error| self.failed(call, &error))
    }

    /// `Ok(None)` when AWS answered with an error that `off` recognises as
    /// "this is not set up".
    fn read_unless(&self, call: &AwsCall, off: fn(&AwsError) -> bool) -> Read<Option<Value>> {
        match self.attempt(call) {
            Ok(answer) => Ok(Some(answer)),
            Err(error) if off(&error) => Ok(None),
            Err(error) => Err(self.failed(call, &error)),
        }
    }

    fn list<'v>(&self, call: &AwsCall, answer: &'v Value, key: &str) -> Read<&'v Vec<Value>> {
        answer[key]
            .as_array()
            .ok_or_else(|| self.odd(call, &format!("no `{key}` list")))
    }

    /// Everything about one account except whether its multi-region trails
    /// are logging; those trails are returned for the caller to ask about.
    fn account(&self, account: &str) -> (AccountPosture, Option<ListedTrails<'a>>) {
        // The first read doubles as the probe for "can the scan get in".
        let summary = calls::account_summary(account);
        let root = match self.attempt(&summary) {
            Ok(answer) => self.root_user(&summary, &answer).into(),
            Err(error) if cannot_enter(&error) => {
                return (
                    AccountPosture::unread(account, &self.failed(&summary, &error)),
                    None,
                );
            }
            Err(error) => Fact::Unknown(self.failed(&summary, &error)),
        };

        let regions = self.ctx.regions(account);
        // S3 Control and CloudTrail give account-wide answers but have to be
        // asked in some region; any region of the account will do.
        let home = regions.first().map(String::as_str);
        let mut listed = None;
        let posture = AccountPosture {
            account: account.to_string(),
            root,
            password_policy: self.password_policy(account).into(),
            s3_public_access_block: self.public_access_block(account, home).into(),
            users: self.users(account).into(),
            trails: self.trails(account, home, &mut listed).into(),
            regions: if regions.is_empty() {
                Fact::Unknown(NO_REGION.to_string())
            } else {
                Fact::Known(self.each(regions.clone(), |reader, region| {
                    reader.region(account, &region)
                }))
            },
        };
        (posture, listed)
    }

    fn root_user(&self, call: &AwsCall, answer: &Value) -> Read<RootUser> {
        let flag = |key: &str| answer["SummaryMap"][key].as_u64().map(|count| count > 0);
        match (flag("AccountMFAEnabled"), flag("AccountAccessKeysPresent")) {
            (Some(mfa), Some(access_keys)) => Ok(RootUser {
                mfa,
                access_keys,
                password: flag("AccountPasswordPresent"),
            }),
            _ => Err(self.odd(call, "no AccountMFAEnabled or AccountAccessKeysPresent")),
        }
    }

    fn password_policy(&self, account: &str) -> Read<Option<PasswordPolicy>> {
        let call = calls::password_policy(account);
        let Some(answer) = self.read_unless(&call, no_such_entity)? else {
            return Ok(None);
        };
        let policy = &answer["PasswordPolicy"];
        let minimum_length = policy["MinimumPasswordLength"]
            .as_u64()
            .ok_or_else(|| self.odd(&call, "no PasswordPolicy.MinimumPasswordLength"))?;
        Ok(Some(PasswordPolicy {
            minimum_length,
            // AWS leaves the key out when reuse is not prevented.
            reuse_prevention: policy["PasswordReusePrevention"].as_u64(),
        }))
    }

    fn public_access_block(
        &self,
        account: &str,
        home: Option<&str>,
    ) -> Read<Option<PublicAccessBlock>> {
        let call = calls::public_access_block(account, home.ok_or(NO_REGION)?);
        let Some(answer) = self.read_unless(&call, no_public_access_block)? else {
            return Ok(None);
        };
        let setting = |key: &str| answer["PublicAccessBlockConfiguration"][key].as_bool();
        match (
            setting("BlockPublicAcls"),
            setting("IgnorePublicAcls"),
            setting("BlockPublicPolicy"),
            setting("RestrictPublicBuckets"),
        ) {
            (
                Some(block_public_acls),
                Some(ignore_public_acls),
                Some(block_public_policy),
                Some(restrict_public_buckets),
            ) => Ok(Some(PublicAccessBlock {
                block_public_acls,
                ignore_public_acls,
                block_public_policy,
                restrict_public_buckets,
            })),
            _ => Err(self.odd(
                &call,
                "not all four PublicAccessBlockConfiguration settings",
            )),
        }
    }

    fn users(&self, account: &str) -> Read<Users> {
        let call = calls::users(account);
        let answer = self.read(&call)?;
        let listed = self.list(&call, &answer, "Users")?;
        // Side by side, up to the limit or the first user without a name.
        let within_limit = listed.len().min(USER_LIMIT);
        let names: Vec<&str> = listed[..within_limit]
            .iter()
            .map_while(|user| user["UserName"].as_str())
            .collect();
        let nameless = names.len() < within_limit;
        let examined = self.each(names, |reader, name| reader.user(account, name));
        if nameless {
            return Err(self.odd(&call, "a user without UserName"));
        }
        Ok(Users {
            total: listed.len(),
            examined,
        })
    }

    fn user(&self, account: &str, name: &str) -> User {
        let console_password: Fact<bool> = self.console_password(account, name).into();
        // MFA only matters for a user who can sign in to the console.
        let mfa_devices = (console_password == Fact::Known(true)).then(|| {
            let call = calls::mfa_devices(account, name);
            self.read(&call)
                .and_then(|answer| self.list(&call, &answer, "MFADevices").map(Vec::len))
                .into()
        });
        User {
            name: name.to_string(),
            console_password,
            mfa_devices,
            access_keys: self.access_keys(account, name).into(),
        }
    }

    fn console_password(&self, account: &str, user: &str) -> Read<bool> {
        let call = calls::login_profile(account, user);
        match self.read_unless(&call, no_such_entity)? {
            None => Ok(false),
            // As with the hub: only an answer that holds the profile counts.
            Some(answer) if answer["LoginProfile"].is_object() => Ok(true),
            Some(_) => Err(self.odd(&call, "no LoginProfile")),
        }
    }

    fn access_keys(&self, account: &str, user: &str) -> Read<Vec<AccessKey>> {
        let call = calls::access_keys(account, user);
        let answer = self.read(&call)?;
        self.list(&call, &answer, "AccessKeyMetadata")?
            .iter()
            .map(|key| {
                match (
                    key["AccessKeyId"].as_str(),
                    key["Status"].as_str(),
                    key["CreateDate"].as_str(),
                ) {
                    (Some(id), Some(status), Some(created)) => Ok(AccessKey {
                        id: id.to_string(),
                        active: status == "Active",
                        created: created.to_string(),
                    }),
                    _ => Err(self.odd(&call, "a key without AccessKeyId, Status or CreateDate")),
                }
            })
            .collect()
    }

    /// The account's trails, each multi-region one with `logging` still to
    /// be filled in from what `listed` is set to.
    fn trails(
        &self,
        account: &str,
        home: Option<&str>,
        listed: &mut Option<ListedTrails<'a>>,
    ) -> Read<Vec<Trail>> {
        let region = home.ok_or(NO_REGION)?;
        let call = calls::trails(account, region);
        let answer = self.read(&call)?;
        let mut trails = Vec::new();
        let list = self.list(&call, &answer, "trailList")?;
        // Taken before any trail is looked at: a scan that reads one thing at
        // a time asks about a trail before it looks at the next one.
        let listed = listed.insert(ListedTrails {
            place: self.ctx.fork(),
            multi_region: Vec::new(),
        });
        for trail in list {
            let (Some(arn), Some(multi_region), Some(log_file_validation)) = (
                trail["TrailARN"].as_str(),
                trail["IsMultiRegionTrail"].as_bool(),
                trail["LogFileValidationEnabled"].as_bool(),
            ) else {
                return Err(self.odd(
                    &call,
                    "a trail without TrailARN, IsMultiRegionTrail or LogFileValidationEnabled",
                ));
            };
            if multi_region {
                let home_region = trail["HomeRegion"].as_str().unwrap_or(region);
                listed
                    .multi_region
                    .push((arn.to_string(), home_region.to_string()));
            }
            trails.push(Trail {
                arn: arn.to_string(),
                name: trail["Name"].as_str().unwrap_or_default().to_string(),
                multi_region,
                organization: trail["IsOrganizationTrail"].as_bool().unwrap_or(false),
                log_file_validation,
                // AWS leaves the key out when the trail has no KMS key.
                kms_key: trail["KmsKeyId"].as_str().map(str::to_string),
                logging: None,
            });
        }
        Ok(trails)
    }

    fn trail_logging(
        &self,
        arn: &str,
        home_region: &str,
        viewer: &str,
        in_scope: &[String],
    ) -> Fact<bool> {
        // arn:aws:cloudtrail:<region>:<owner account>:trail/<name>. The owner
        // can always read its own trail; a member looking at the
        // organization's trail might not be allowed to.
        let owner = arn
            .split(':')
            .nth(4)
            .filter(|owner| in_scope.iter().any(|account| account == owner))
            .unwrap_or(viewer);
        let call = calls::trail_status(owner, home_region, arn);
        self.read(&call)
            .and_then(|answer| {
                answer["IsLogging"]
                    .as_bool()
                    .ok_or_else(|| self.odd(&call, "no IsLogging"))
            })
            .into()
    }

    fn region(&self, account: &str, region: &str) -> RegionPosture {
        let default_security_groups: Fact<Vec<DefaultSecurityGroup>> =
            self.default_security_groups(account, region).into();
        // Every VPC has a default security group. No such group: no VPC, so
        // no default VPC either, and nothing to ask.
        let default_vpcs = match &default_security_groups {
            Fact::Known(groups) if groups.is_empty() => Fact::Known(Vec::new()),
            _ => self.default_vpcs(account, region).into(),
        };
        RegionPosture {
            region: region.to_string(),
            guardduty_detectors: self.guardduty_detectors(account, region).into(),
            security_hub: self.security_hub(account, region).into(),
            config_recorders: self.config_recorders(account, region).into(),
            analyzers: self.analyzers(account, region).into(),
            ebs_encryption_by_default: self.ebs_encryption(account, region).into(),
            imds_http_tokens: self.imds_http_tokens(account, region).into(),
            default_vpcs,
            default_security_groups,
        }
    }

    fn guardduty_detectors(&self, account: &str, region: &str) -> Read<Vec<String>> {
        let call = calls::detectors(account, region);
        let answer = self.read(&call)?;
        let mut statuses = Vec::new();
        for id in self.list(&call, &answer, "DetectorIds")? {
            let id = id
                .as_str()
                .ok_or_else(|| self.odd(&call, "a detector id that is not text"))?;
            let call = calls::detector(account, region, id);
            let detector = self.read(&call)?;
            let status = detector["Status"]
                .as_str()
                .ok_or_else(|| self.odd(&call, "no Status"))?;
            statuses.push(status.to_string());
        }
        Ok(statuses)
    }

    fn security_hub(&self, account: &str, region: &str) -> Read<bool> {
        let call = calls::hub(account, region);
        match self.read_unless(&call, security_hub_off)? {
            None => Ok(false),
            // "Enabled" is an answer that names the hub. An answer without
            // one (an empty `{}`) says nothing either way.
            Some(answer) if answer["HubArn"].is_string() => Ok(true),
            Some(_) => Err(self.odd(&call, "no HubArn")),
        }
    }

    fn config_recorders(&self, account: &str, region: &str) -> Read<Vec<bool>> {
        let call = calls::recorder_status(account, region);
        let answer = self.read(&call)?;
        self.list(&call, &answer, "ConfigurationRecordersStatus")?
            .iter()
            .map(|recorder| {
                recorder["recording"]
                    .as_bool()
                    .ok_or_else(|| self.odd(&call, "a recorder without `recording`"))
            })
            .collect()
    }

    fn analyzers(&self, account: &str, region: &str) -> Read<Vec<Analyzer>> {
        let call = calls::analyzers(account, region);
        let answer = self.read(&call)?;
        self.list(&call, &answer, "analyzers")?
            .iter()
            .map(
                |analyzer| match (analyzer["type"].as_str(), analyzer["status"].as_str()) {
                    (Some(kind), Some(status)) => Ok(Analyzer {
                        kind: kind.to_string(),
                        status: status.to_string(),
                    }),
                    _ => Err(self.odd(&call, "an analyzer without type or status")),
                },
            )
            .collect()
    }

    fn ebs_encryption(&self, account: &str, region: &str) -> Read<bool> {
        let call = calls::ebs_encryption(account, region);
        self.read(&call)?["EbsEncryptionByDefault"]
            .as_bool()
            .ok_or_else(|| self.odd(&call, "no EbsEncryptionByDefault"))
    }

    fn imds_http_tokens(&self, account: &str, region: &str) -> Read<Option<String>> {
        let call = calls::metadata_defaults(account, region);
        let answer = self.read(&call)?;
        // Shape to verify against a live account: with no defaults set the
        // CLI is expected to print `{"AccountLevel": {}}`. Should it print
        // `{}` instead, this reads as unknown, not as a fail.
        let defaults = answer["AccountLevel"]
            .as_object()
            .ok_or_else(|| self.odd(&call, "no AccountLevel"))?;
        Ok(defaults
            .get("HttpTokens")
            .and_then(Value::as_str)
            .map(str::to_string))
    }

    fn default_security_groups(
        &self,
        account: &str,
        region: &str,
    ) -> Read<Vec<DefaultSecurityGroup>> {
        let call = calls::default_security_groups(account, region);
        let answer = self.read(&call)?;
        self.list(&call, &answer, "SecurityGroups")?
            .iter()
            .map(|group| {
                match (
                    group["GroupId"].as_str(),
                    group["IpPermissions"].as_array(),
                    group["IpPermissionsEgress"].as_array(),
                ) {
                    (Some(id), Some(inbound), Some(outbound)) => Ok(DefaultSecurityGroup {
                        id: id.to_string(),
                        vpc: group["VpcId"].as_str().unwrap_or_default().to_string(),
                        inbound_rules: inbound.len(),
                        outbound_rules: outbound.len(),
                    }),
                    _ => Err(self.odd(
                        &call,
                        "a security group without GroupId, IpPermissions or IpPermissionsEgress",
                    )),
                }
            })
            .collect()
    }

    fn default_vpcs(&self, account: &str, region: &str) -> Read<Vec<String>> {
        let call = calls::default_vpcs(account, region);
        let answer = self.read(&call)?;
        self.list(&call, &answer, "Vpcs")?
            .iter()
            .map(|vpc| {
                vpc["VpcId"]
                    .as_str()
                    .map(str::to_string)
                    .ok_or_else(|| self.odd(&call, "a VPC without VpcId"))
            })
            .collect()
    }

    fn service_control_policies(&self) -> Read<Vec<ServiceControlPolicy>> {
        let call = calls::policies();
        let answer = self.read(&call)?;
        let mut custom = Vec::new();
        for policy in self.list(&call, &answer, "Policies")? {
            let (Some(id), Some(aws_managed)) =
                (policy["Id"].as_str(), policy["AwsManaged"].as_bool())
            else {
                return Err(self.odd(&call, "a policy without Id or AwsManaged"));
            };
            // `FullAWSAccess` is attached everywhere by default and restricts nothing.
            if aws_managed {
                continue;
            }
            let call = calls::policy_targets(id);
            let targets = self
                .read(&call)
                .and_then(|answer| self.list(&call, &answer, "Targets").map(Vec::len))
                .into();
            custom.push(ServiceControlPolicy {
                id: id.to_string(),
                name: policy["Name"].as_str().unwrap_or_default().to_string(),
                targets,
            });
        }
        Ok(custom)
    }
}

#[cfg(test)]
mod tests {
    use super::super::demo::{account_summary, default_security_group, tidy_account, trail, users};
    use super::super::score::{score, Outcome, Score};
    use super::*;
    use crate::commands::scan::aws::{AwsReader, MemoryAws};
    use crate::commands::scan::core::Unread;
    use crate::commands::scan::domains::{self, organization, Caller};
    use serde_json::json;

    const ACCOUNT: &str = "100000000001";
    const REGIONS: &[&str] = &["us-east-1", "eu-west-1"];
    /// Calls for a tidy account in two regions: 5 for the account and 8 per
    /// region (no default security group, so no default VPC lookup).
    const TIDY_READS: usize = 5 + 2 * 8;

    fn tidy() -> MemoryAws {
        let mut aws = MemoryAws::default();
        tidy_account(&mut aws, ACCOUNT, REGIONS, json!([]));
        aws
    }

    /// The organization these accounts are in. No accounts: no organization,
    /// and the scan looks at the lone caller account.
    fn organization_of(accounts: &[&str]) -> organization::Inventory {
        organization::Inventory {
            present: !accounts.is_empty(),
            id: "o-test".to_string(),
            roots: vec![organization::Root {
                id: "r-1".to_string(),
                name: "Root".to_string(),
                policy_types: vec!["SERVICE_CONTROL_POLICY".to_string()],
            }],
            accounts: accounts
                .iter()
                .map(|id| organization::Account {
                    id: id.to_string(),
                    status: "ACTIVE".to_string(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
    }

    /// Runs this domain alone, so everything unread is this domain's.
    fn collect_in(
        aws: &dyn AwsReader,
        regions: &[&str],
        accounts: &[&str],
    ) -> (Inventory, Vec<Unread>) {
        let ctx = Ctx::new(
            aws,
            regions.iter().map(|region| region.to_string()).collect(),
        );
        let caller = Caller {
            account: ACCOUNT.to_string(),
            arn: String::new(),
        };
        let organization = organization_of(accounts);
        let scope = Scope {
            caller: &caller,
            organization: &organization,
            ipam: None,
        };
        (collect(&ctx, &scope), ctx.unread())
    }

    /// 2026-12-01T00:00:00Z, the scan time scores below are taken at.
    const NOW: u64 = 1_796_083_200;

    fn scored(
        aws: &dyn AwsReader,
        accounts: &[&str],
        organization: organization::Inventory,
    ) -> (Score, Vec<Unread>) {
        let (mut security, unread) = collect_in(aws, REGIONS, accounts);
        security.scanned_at = NOW;
        let whole = domains::Inventory {
            organization,
            security,
            ..Default::default()
        };
        (score(&whole), unread)
    }

    /// Facts of the lone account `ACCOUNT`, and what could not be read.
    fn collect_one(aws: &MemoryAws) -> (AccountPosture, Vec<Unread>, usize) {
        let (inventory, unread) = collect_in(aws, REGIONS, &[]);
        assert!(inventory.service_control_policies.is_none());
        (inventory.accounts[0].clone(), unread, inventory.reads)
    }

    fn regions(account: &AccountPosture) -> &[RegionPosture] {
        match &account.regions {
            Fact::Known(regions) => regions,
            Fact::Unknown(why) => panic!("regions are unknown: {why}"),
        }
    }

    fn unknown<T>(code: &str) -> Fact<T> {
        Fact::Unknown(code.to_string())
    }

    #[test]
    fn a_tidy_account_is_read_without_gaps() {
        let (account, unread, reads) = collect_one(&tidy());
        assert!(unread.is_empty(), "{unread:?}");
        assert_eq!(reads, TIDY_READS);
        assert_eq!(
            account.root,
            Fact::Known(RootUser {
                mfa: false,
                access_keys: false,
                password: Some(false),
            })
        );
        assert_eq!(
            account.password_policy,
            Fact::Known(Some(PasswordPolicy {
                minimum_length: 14,
                reuse_prevention: Some(24),
            }))
        );
        assert!(matches!(&account.users, Fact::Known(users) if users.total == 0));
        assert_eq!(account.trails, Fact::Known(Vec::new()));
        let regions = regions(&account);
        assert_eq!(regions.len(), 2);
        assert_eq!(regions[1].region, "eu-west-1");
        assert_eq!(
            regions[1].guardduty_detectors,
            Fact::Known(vec!["ENABLED".to_string()])
        );
        assert_eq!(regions[1].security_hub, Fact::Known(true));
        assert_eq!(regions[1].config_recorders, Fact::Known(vec![true]));
        assert_eq!(
            regions[1].imds_http_tokens,
            Fact::Known(Some("required".to_string()))
        );
        // No default security group: no VPC, so the default VPC was not asked for.
        assert_eq!(regions[1].default_vpcs, Fact::Known(Vec::new()));
    }

    #[test]
    fn no_password_policy_is_an_answer_and_a_denied_read_is_not() {
        let mut aws = tidy();
        aws.fail(
            calls::password_policy(ACCOUNT),
            "NoSuchEntity",
            "cannot be found",
        );
        let (account, unread, _) = collect_one(&aws);
        assert_eq!(account.password_policy, Fact::Known(None));
        assert!(unread.is_empty(), "{unread:?}");

        aws.fail(
            calls::password_policy(ACCOUNT),
            "AccessDenied",
            "not authorized",
        );
        let (account, unread, _) = collect_one(&aws);
        assert_eq!(account.password_policy, unknown("AccessDenied"));
        assert_eq!(unread.len(), 1);
        assert!(unread[0].call.contains("get-account-password-policy"));
    }

    #[test]
    fn a_password_policy_without_reuse_prevention_says_so() {
        let mut aws = tidy();
        aws.answer(
            calls::password_policy(ACCOUNT),
            json!({ "PasswordPolicy": { "MinimumPasswordLength": 8 } }),
        );
        let (account, _, _) = collect_one(&aws);
        assert_eq!(
            account.password_policy,
            Fact::Known(Some(PasswordPolicy {
                minimum_length: 8,
                reuse_prevention: None,
            }))
        );
    }

    #[test]
    fn no_public_access_block_is_an_answer_and_a_denied_read_is_not() {
        let mut aws = tidy();
        let call = calls::public_access_block(ACCOUNT, "us-east-1");
        aws.fail(
            call.clone(),
            "NoSuchPublicAccessBlockConfiguration",
            "was not found",
        );
        let (account, unread, _) = collect_one(&aws);
        assert_eq!(account.s3_public_access_block, Fact::Known(None));
        assert!(unread.is_empty(), "{unread:?}");

        aws.fail(call.clone(), "AccessDenied", "not authorized");
        let (account, unread, _) = collect_one(&aws);
        assert_eq!(account.s3_public_access_block, unknown("AccessDenied"));
        assert_eq!(unread.len(), 1);

        // Three settings are not four.
        aws.answer(
            call,
            json!({ "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": true,
            }}),
        );
        let (account, unread, _) = collect_one(&aws);
        assert_eq!(account.s3_public_access_block, unknown("UnexpectedAnswer"));
        assert_eq!(unread[0].code, "UnexpectedAnswer");
    }

    #[test]
    fn security_hub_error_codes_are_told_apart() {
        for (code, message, expected) in [
            (
                "InvalidAccessException",
                "Account 100000000001 is not subscribed to AWS Security Hub",
                Fact::Known(false),
            ),
            (
                "ResourceNotFoundException",
                "Hub not found",
                Fact::Known(false),
            ),
            // The same code without the message is "no permission".
            (
                "InvalidAccessException",
                "The account doesn't have permission to perform this action.",
                unknown("InvalidAccessException"),
            ),
            (
                "AccessDeniedException",
                "not authorized to perform: securityhub:DescribeHub",
                unknown("AccessDeniedException"),
            ),
            (
                "ThrottlingException",
                "Rate exceeded",
                unknown("ThrottlingException"),
            ),
        ] {
            let mut aws = tidy();
            aws.fail(calls::hub(ACCOUNT, "eu-west-1"), code, message);
            let (account, unread, _) = collect_one(&aws);
            let regions = regions(&account);
            assert_eq!(regions[0].security_hub, Fact::Known(true));
            assert_eq!(regions[1].security_hub, expected, "{code}: {message}");
            // An answer is not an unread; a failed read is.
            let is_answer = matches!(expected, Fact::Known(_));
            assert_eq!(unread.is_empty(), is_answer, "{code}: {unread:?}");
        }
    }

    #[test]
    fn mfa_is_read_only_for_users_who_can_sign_in() {
        let mut aws = tidy();
        aws.answer(
            calls::users(ACCOUNT),
            users(ACCOUNT, &["robot", "person", "hidden"]),
        );
        aws.fail(
            calls::login_profile(ACCOUNT, "robot"),
            "NoSuchEntity",
            "cannot be found",
        );
        aws.answer(
            calls::access_keys(ACCOUNT, "robot"),
            json!({ "AccessKeyMetadata": [
                { "UserName": "robot", "AccessKeyId": "AKIA1", "Status": "Active", "CreateDate": "2026-01-02T03:04:05+00:00" },
                { "UserName": "robot", "AccessKeyId": "AKIA2", "Status": "Inactive", "CreateDate": "2020-01-02T03:04:05+00:00" },
            ]}),
        );
        aws.answer(
            calls::login_profile(ACCOUNT, "person"),
            json!({ "LoginProfile": { "UserName": "person" } }),
        );
        aws.answer(
            calls::mfa_devices(ACCOUNT, "person"),
            json!({ "MFADevices": [{ "UserName": "person", "SerialNumber": "arn:aws:iam::100000000001:mfa/person" }] }),
        );
        aws.answer(
            calls::access_keys(ACCOUNT, "person"),
            json!({ "AccessKeyMetadata": [] }),
        );
        aws.fail(
            calls::login_profile(ACCOUNT, "hidden"),
            "AccessDenied",
            "not authorized",
        );
        aws.fail(
            calls::access_keys(ACCOUNT, "hidden"),
            "AccessDenied",
            "not authorized",
        );

        let (account, unread, reads) = collect_one(&aws);
        // robot: 2 calls, person: 3, hidden: 2 (its MFA is not asked for).
        assert_eq!(reads, TIDY_READS + 7);
        assert_eq!(unread.len(), 2);
        let Fact::Known(users) = &account.users else {
            panic!("users are unknown");
        };
        assert_eq!(users.total, 3);
        let [robot, person, hidden] = users.examined.as_slice() else {
            panic!("expected three users");
        };
        assert_eq!(robot.console_password, Fact::Known(false));
        assert_eq!(robot.mfa_devices, None);
        assert_eq!(
            robot.access_keys,
            Fact::Known(vec![
                AccessKey {
                    id: "AKIA1".into(),
                    active: true,
                    created: "2026-01-02T03:04:05+00:00".into()
                },
                AccessKey {
                    id: "AKIA2".into(),
                    active: false,
                    created: "2020-01-02T03:04:05+00:00".into()
                },
            ])
        );
        assert_eq!(person.console_password, Fact::Known(true));
        assert_eq!(person.mfa_devices, Some(Fact::Known(1)));
        assert_eq!(hidden.console_password, unknown("AccessDenied"));
        assert_eq!(hidden.mfa_devices, None);
        assert_eq!(hidden.access_keys, unknown("AccessDenied"));
    }

    #[test]
    fn only_the_first_users_are_examined() {
        let mut aws = tidy();
        let names: Vec<String> = (0..USER_LIMIT + 10).map(|n| format!("user-{n}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        aws.answer(calls::users(ACCOUNT), users(ACCOUNT, &names));
        for name in &names {
            aws.fail(
                calls::login_profile(ACCOUNT, name),
                "NoSuchEntity",
                "cannot be found",
            );
            aws.answer(
                calls::access_keys(ACCOUNT, name),
                json!({ "AccessKeyMetadata": [] }),
            );
        }
        let (account, unread, reads) = collect_one(&aws);
        assert!(unread.is_empty(), "{unread:?}");
        assert_eq!(reads, TIDY_READS + 2 * USER_LIMIT);
        assert!(matches!(
            &account.users,
            Fact::Known(users) if users.total == USER_LIMIT + 10 && users.examined.len() == USER_LIMIT
        ));
    }

    #[test]
    fn an_account_the_scan_cannot_enter_costs_one_read() {
        for (code, message) in [
            ("NoCredentials", "no way to read account 100000000001: pass --member-role"),
            (
                "AccessDenied",
                "User: arn:aws:sts::111111111111:assumed-role/ReadOnly/scan is not authorized to perform: sts:AssumeRole on resource: arn:aws:iam::100000000001:role/OrganizationAccountAccessRole",
            ),
        ] {
            let mut aws = tidy();
            aws.fail(calls::account_summary(ACCOUNT), code, message);
            let (account, unread, reads) = collect_one(&aws);
            assert_eq!(reads, 1, "{code}");
            assert_eq!(unread.len(), 1, "{code}");
            assert_eq!(account.root, unknown(code));
            assert_eq!(account.password_policy, unknown(code));
            assert_eq!(account.trails, unknown(code));
            assert!(matches!(&account.regions, Fact::Unknown(why) if why == code));
        }
    }

    #[test]
    fn a_denied_summary_alone_does_not_give_up_on_the_account() {
        let mut aws = tidy();
        aws.fail(
            calls::account_summary(ACCOUNT),
            "AccessDenied",
            "User: arn:aws:sts::100000000001:assumed-role/Narrow/scan is not authorized to perform: iam:GetAccountSummary on resource: *",
        );
        let (account, unread, reads) = collect_one(&aws);
        assert_eq!(account.root, unknown("AccessDenied"));
        assert!(matches!(account.password_policy, Fact::Known(Some(_))));
        assert_eq!(regions(&account).len(), 2);
        assert_eq!(reads, TIDY_READS);
        assert_eq!(unread.len(), 1);
    }

    #[test]
    fn an_answer_without_its_list_is_unknown_not_empty() {
        let mut aws = tidy();
        // A list the CLI always prints is missing: must not read as "none".
        aws.answer(calls::detectors(ACCOUNT, "us-east-1"), json!({}));
        aws.answer(
            calls::default_security_groups(ACCOUNT, "us-east-1"),
            json!({ "Groups": [] }),
        );
        aws.answer(
            calls::default_vpcs(ACCOUNT, "us-east-1"),
            json!({ "Vpcs": [] }),
        );
        aws.answer(
            calls::users(ACCOUNT),
            json!({ "Users": [{ "UserId": "AIDA" }] }),
        );
        aws.answer(
            calls::ebs_encryption(ACCOUNT, "us-east-1"),
            json!({ "EbsEncryptionByDefault": "yes" }),
        );
        let (account, unread, _) = collect_one(&aws);
        let region = &regions(&account)[0];
        assert_eq!(region.guardduty_detectors, unknown("UnexpectedAnswer"));
        assert_eq!(region.default_security_groups, unknown("UnexpectedAnswer"));
        // The groups are unknown, so the default VPC is asked for after all.
        assert_eq!(region.default_vpcs, Fact::Known(Vec::new()));
        assert_eq!(
            region.ebs_encryption_by_default,
            unknown("UnexpectedAnswer")
        );
        assert!(matches!(&account.users, Fact::Unknown(why) if why == "UnexpectedAnswer"));
        assert_eq!(unread.len(), 4);
        assert!(unread
            .iter()
            .all(|unread| unread.code == "UnexpectedAnswer"));
        assert!(unread
            .iter()
            .any(|unread| unread.message.contains("no `DetectorIds` list")));
    }

    #[test]
    fn guardduty_with_no_detector_or_a_suspended_one() {
        let mut aws = tidy();
        aws.answer(
            calls::detectors(ACCOUNT, "us-east-1"),
            json!({ "DetectorIds": [] }),
        );
        aws.answer(
            calls::detector(ACCOUNT, "eu-west-1", "12abc34d567e8fa901bc2d34e56789f0"),
            json!({ "Status": "DISABLED", "ServiceRole": "arn:aws:iam::100000000001:role/x" }),
        );
        let (account, unread, reads) = collect_one(&aws);
        assert!(unread.is_empty(), "{unread:?}");
        assert_eq!(reads, TIDY_READS - 1);
        assert_eq!(
            regions(&account)[0].guardduty_detectors,
            Fact::Known(Vec::new())
        );
        assert_eq!(
            regions(&account)[1].guardduty_detectors,
            Fact::Known(vec!["DISABLED".to_string()])
        );

        aws.fail(
            calls::detector(ACCOUNT, "eu-west-1", "12abc34d567e8fa901bc2d34e56789f0"),
            "AccessDeniedException",
            "not authorized",
        );
        let (account, unread, _) = collect_one(&aws);
        assert_eq!(
            regions(&account)[1].guardduty_detectors,
            unknown("AccessDeniedException")
        );
        assert_eq!(unread.len(), 1);
    }

    #[test]
    fn imds_defaults_that_are_not_set_are_an_answer() {
        let mut aws = tidy();
        aws.answer(
            calls::metadata_defaults(ACCOUNT, "us-east-1"),
            json!({ "AccountLevel": {} }),
        );
        aws.answer(calls::metadata_defaults(ACCOUNT, "eu-west-1"), json!({}));
        let (account, unread, _) = collect_one(&aws);
        assert_eq!(regions(&account)[0].imds_http_tokens, Fact::Known(None));
        assert_eq!(
            regions(&account)[1].imds_http_tokens,
            unknown("UnexpectedAnswer")
        );
        assert_eq!(unread.len(), 1);
    }

    #[test]
    fn default_vpcs_and_their_security_groups_are_read_together() {
        let mut aws = tidy();
        aws.answer(
            calls::default_security_groups(ACCOUNT, "us-east-1"),
            json!({ "SecurityGroups": [
                default_security_group(ACCOUNT, "sg-open", "vpc-default", true),
                default_security_group(ACCOUNT, "sg-shut", "vpc-app", false),
            ]}),
        );
        aws.answer(
            calls::default_vpcs(ACCOUNT, "us-east-1"),
            json!({ "Vpcs": [{ "VpcId": "vpc-default", "IsDefault": true }] }),
        );
        let (account, unread, reads) = collect_one(&aws);
        assert!(unread.is_empty(), "{unread:?}");
        assert_eq!(reads, TIDY_READS + 1);
        let region = &regions(&account)[0];
        assert_eq!(
            region.default_vpcs,
            Fact::Known(vec!["vpc-default".to_string()])
        );
        assert_eq!(
            region.default_security_groups,
            Fact::Known(vec![
                DefaultSecurityGroup {
                    id: "sg-open".into(),
                    vpc: "vpc-default".into(),
                    inbound_rules: 1,
                    outbound_rules: 1
                },
                DefaultSecurityGroup {
                    id: "sg-shut".into(),
                    vpc: "vpc-app".into(),
                    inbound_rules: 0,
                    outbound_rules: 0
                },
            ])
        );
    }

    #[test]
    fn without_a_region_nothing_regional_is_claimed() {
        // No region chosen and `ec2 describe-regions` has no answer.
        let (inventory, unread) = collect_in(&tidy(), &[], &[]);
        let account = &inventory.accounts[0];
        assert!(matches!(&account.regions, Fact::Unknown(why) if why == "NoRegion"));
        assert_eq!(account.s3_public_access_block, unknown("NoRegion"));
        assert_eq!(account.trails, unknown("NoRegion"));
        assert!(matches!(account.password_policy, Fact::Known(Some(_))));
        // Summary, password policy, users. The failed region listing is the
        // one unread, noted by the shared context.
        assert_eq!(inventory.reads, 3);
        assert_eq!(unread.len(), 1);
        assert!(unread[0].call.contains("describe-regions"));
    }

    const MEMBER: &str = "100000000002";
    const OTHER: &str = "100000000003";

    fn organization(accounts: &[&str], trails: Value) -> MemoryAws {
        let mut aws = MemoryAws::default();
        for account in accounts {
            tidy_account(&mut aws, account, REGIONS, trails.clone());
        }
        aws.answer(calls::policies(), json!({ "Policies": [] }));
        aws
    }

    #[test]
    fn an_organization_trail_is_asked_for_its_status_once_as_its_owner() {
        let trail = trail(ACCOUNT, "org", true);
        let arn = trail["TrailARN"].as_str().unwrap();
        // The member is scanned first; the status is still read as the owner.
        let accounts = [MEMBER, ACCOUNT, OTHER];
        let mut aws = organization(&accounts, json!([trail]));
        aws.answer(
            calls::trail_status(ACCOUNT, "us-east-1", arn),
            json!({ "IsLogging": true }),
        );

        let (inventory, unread) = collect_in(&aws, REGIONS, &accounts);
        assert!(unread.is_empty(), "{unread:?}");
        assert_eq!(inventory.reads, 3 * TIDY_READS + 1 + 1);
        for account in &inventory.accounts {
            let Fact::Known(trails) = &account.trails else {
                panic!("trails are unknown");
            };
            assert_eq!(
                trails[0].logging,
                Some(Fact::Known(true)),
                "{}",
                account.account
            );
            assert!(
                trails[0].organization && trails[0].multi_region && trails[0].log_file_validation
            );
            assert!(trails[0].kms_key.is_some());
        }
    }

    #[test]
    fn a_trail_owned_outside_the_scan_is_asked_about_as_the_viewer() {
        let trail = trail("999999999999", "elsewhere", true);
        let arn = trail["TrailARN"].as_str().unwrap();
        let mut aws = organization(&[ACCOUNT], json!([trail]));
        aws.fail(
            calls::trail_status(ACCOUNT, "us-east-1", arn),
            "AccessDeniedException",
            "not authorized",
        );
        let (inventory, unread) = collect_in(&aws, REGIONS, &[ACCOUNT]);
        assert_eq!(unread.len(), 1);
        assert!(matches!(
            &inventory.accounts[0].trails,
            Fact::Known(trails) if trails[0].logging == Some(unknown("AccessDeniedException"))
        ));
    }

    #[test]
    fn a_single_region_trail_is_listed_without_a_status_read() {
        let mut single = trail(ACCOUNT, "one-region", false);
        single["IsMultiRegionTrail"] = json!(false);
        single.as_object_mut().unwrap().remove("KmsKeyId");
        let mut aws = tidy();
        aws.answer(
            calls::trails(ACCOUNT, "us-east-1"),
            json!({ "trailList": [single] }),
        );
        let (account, unread, reads) = collect_one(&aws);
        assert!(unread.is_empty(), "{unread:?}");
        assert_eq!(reads, TIDY_READS);
        assert!(matches!(
            &account.trails,
            Fact::Known(trails) if trails[0].logging.is_none() && trails[0].kms_key.is_none() && !trails[0].multi_region
        ));
    }

    #[test]
    fn only_customer_written_policies_are_followed_to_their_targets() {
        let mut aws = organization(&[ACCOUNT], json!([]));
        aws.answer(
            calls::policies(),
            json!({ "Policies": [
                { "Id": "p-FullAWSAccess", "Name": "FullAWSAccess", "AwsManaged": true },
                { "Id": "p-used", "Name": "guardrail", "AwsManaged": false },
                { "Id": "p-idle", "Name": "draft", "AwsManaged": false },
                { "Id": "p-hidden", "Name": "secret", "AwsManaged": false },
            ]}),
        );
        aws.answer(
            calls::policy_targets("p-used"),
            json!({ "Targets": [{ "TargetId": "r-1", "Type": "ROOT" }, { "TargetId": "ou-1", "Type": "ORGANIZATIONAL_UNIT" }] }),
        );
        aws.answer(calls::policy_targets("p-idle"), json!({ "Targets": [] }));
        aws.fail(
            calls::policy_targets("p-hidden"),
            "AccessDeniedException",
            "not authorized",
        );

        let (inventory, unread) = collect_in(&aws, REGIONS, &[ACCOUNT]);
        assert_eq!(inventory.reads, TIDY_READS + 1 + 3);
        assert_eq!(unread.len(), 1);
        assert_eq!(
            inventory.service_control_policies,
            Some(Fact::Known(vec![
                ServiceControlPolicy {
                    id: "p-used".into(),
                    name: "guardrail".into(),
                    targets: Fact::Known(2)
                },
                ServiceControlPolicy {
                    id: "p-idle".into(),
                    name: "draft".into(),
                    targets: Fact::Known(0)
                },
                ServiceControlPolicy {
                    id: "p-hidden".into(),
                    name: "secret".into(),
                    targets: unknown("AccessDeniedException")
                },
            ]))
        );

        aws.fail(calls::policies(), "AccessDeniedException", "not authorized");
        let (inventory, _) = collect_in(&aws, REGIONS, &[ACCOUNT]);
        assert_eq!(
            inventory.service_control_policies,
            Some(unknown("AccessDeniedException"))
        );
    }

    #[test]
    fn thirty_accounts_in_four_regions_take_about_a_thousand_calls() {
        let regions = ["us-east-1", "us-west-2", "eu-west-1", "ap-southeast-2"];
        let ids: Vec<String> = (1..=30).map(|n| format!("2000000000{n:02}")).collect();
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        let trail = trail(ids[0], "org", true);
        let mut aws = MemoryAws::default();
        for id in &ids {
            tidy_account(&mut aws, id, &regions, json!([trail]));
        }
        aws.answer(
            calls::trail_status(ids[0], "us-east-1", trail["TrailARN"].as_str().unwrap()),
            json!({ "IsLogging": true }),
        );
        aws.answer(
            calls::policies(),
            json!({ "Policies": [
                { "Id": "p-FullAWSAccess", "Name": "FullAWSAccess", "AwsManaged": true },
                { "Id": "p-1", "Name": "one", "AwsManaged": false },
                { "Id": "p-2", "Name": "two", "AwsManaged": false },
            ]}),
        );
        aws.answer(
            calls::policy_targets("p-1"),
            json!({ "Targets": [{ "TargetId": "r-1" }] }),
        );
        aws.answer(calls::policy_targets("p-2"), json!({ "Targets": [] }));

        let (inventory, unread) = collect_in(&aws, &regions, &ids);
        assert!(unread.is_empty(), "{unread:?}");
        // 30 x (5 + 4 x 8) for the accounts, 1 trail status, 1 + 2 for the policies.
        assert_eq!(inventory.reads, 30 * (5 + 4 * 8) + 1 + 3);
        assert_eq!(inventory.reads, 1114);
    }

    #[test]
    fn the_summary_must_say_both_root_facts() {
        let mut aws = tidy();
        aws.answer(
            calls::account_summary(ACCOUNT),
            json!({ "SummaryMap": { "AccountMFAEnabled": 1 } }),
        );
        let (account, unread, _) = collect_one(&aws);
        assert_eq!(account.root, unknown("UnexpectedAnswer"));
        assert_eq!(unread.len(), 1);

        // An older summary without AccountPasswordPresent is still usable.
        let mut summary = account_summary(true, false, true);
        summary["SummaryMap"]
            .as_object_mut()
            .unwrap()
            .remove("AccountPasswordPresent");
        aws.answer(calls::account_summary(ACCOUNT), summary);
        let (account, _, _) = collect_one(&aws);
        assert_eq!(
            account.root,
            Fact::Known(RootUser {
                mfa: true,
                access_keys: false,
                password: None
            })
        );
    }

    #[test]
    fn the_error_codes_that_are_answers() {
        let error = |code: &str, message: &str| AwsError::new(code, message);
        assert!(no_such_entity(&error("NoSuchEntity", "")));
        assert!(!no_such_entity(&error("AccessDenied", "NoSuchEntity")));
        assert!(no_public_access_block(&error(
            "NoSuchPublicAccessBlockConfiguration",
            ""
        )));
        assert!(!no_public_access_block(&error("NoSuchEntity", "")));
        assert!(cannot_enter(&error("NoCredentials", "")));
        assert!(!cannot_enter(&error(
            "AccessDenied",
            "not authorized to perform: iam:GetAccountSummary"
        )));
        // A recording with no answer is a gap in the recording, not a locked account.
        assert!(!cannot_enter(&error(
            "NotRecorded",
            "no answer for iam get-account-summary"
        )));
    }

    /// Answers `{}` to every call: "nothing there", as a made-up organization
    /// does for calls it holds no data for.
    struct Nothing;

    impl AwsReader for Nothing {
        fn call(&self, _: &AwsCall) -> Result<Value, AwsError> {
            Ok(json!({}))
        }
    }

    #[test]
    fn empty_answers_to_everything_decide_nothing() {
        let accounts = [ACCOUNT, MEMBER];
        // As the organization domain would have it from `{}`: no root read.
        let mut organization = organization_of(&accounts);
        organization.roots.clear();
        let (inventory, unread) = collect_in(&Nothing, REGIONS, &accounts);

        for account in &inventory.accounts {
            assert_eq!(account.root, unknown("UnexpectedAnswer"));
            assert_eq!(account.password_policy, unknown("UnexpectedAnswer"));
            assert_eq!(account.s3_public_access_block, unknown("UnexpectedAnswer"));
            assert!(matches!(&account.users, Fact::Unknown(why) if why == "UnexpectedAnswer"));
            assert_eq!(account.trails, unknown("UnexpectedAnswer"));
            for region in regions(account) {
                assert_eq!(region.guardduty_detectors, unknown("UnexpectedAnswer"));
                assert_eq!(region.security_hub, unknown("UnexpectedAnswer"));
                assert_eq!(region.config_recorders, unknown("UnexpectedAnswer"));
                assert_eq!(region.analyzers, unknown("UnexpectedAnswer"));
                assert_eq!(
                    region.ebs_encryption_by_default,
                    unknown("UnexpectedAnswer")
                );
                assert_eq!(region.imds_http_tokens, unknown("UnexpectedAnswer"));
                assert_eq!(region.default_vpcs, unknown("UnexpectedAnswer"));
                assert_eq!(region.default_security_groups, unknown("UnexpectedAnswer"));
            }
        }
        assert_eq!(
            inventory.service_control_policies,
            Some(unknown("UnexpectedAnswer"))
        );
        // Every read is reported, none is taken for "nothing there":
        // 2 x (5 + 2 x 8) for the accounts and 1 for the policies.
        assert_eq!(inventory.reads, 43);
        assert_eq!(unread.len(), 43);
        assert!(unread
            .iter()
            .all(|unread| unread.code == "UnexpectedAnswer"));

        let (score, _) = scored(&Nothing, &accounts, organization);
        assert_eq!((score.passed, score.failed), (0, 0));
        assert_eq!(score.unknown, 2 + 2 * 18);
        assert_eq!(score.percent, None);
    }

    /// One account that passes all 20 checks and makes every kind of call
    /// this domain can make, with the calls it makes.
    fn everything() -> (MemoryAws, Vec<AwsCall>) {
        let trail = trail(ACCOUNT, "main", false);
        let arn = trail["TrailARN"].as_str().unwrap().to_string();
        let mut aws = MemoryAws::default();
        tidy_account(&mut aws, ACCOUNT, REGIONS, json!([trail]));
        aws.answer(
            calls::trail_status(ACCOUNT, "us-east-1", &arn),
            json!({ "IsLogging": true }),
        );
        aws.answer(calls::users(ACCOUNT), users(ACCOUNT, &["ann"]));
        aws.answer(
            calls::login_profile(ACCOUNT, "ann"),
            json!({ "LoginProfile": { "UserName": "ann" } }),
        );
        aws.answer(
            calls::mfa_devices(ACCOUNT, "ann"),
            json!({ "MFADevices": [{ "UserName": "ann", "SerialNumber": "arn:aws:iam::100000000001:mfa/ann" }] }),
        );
        aws.answer(
            calls::access_keys(ACCOUNT, "ann"),
            json!({ "AccessKeyMetadata": [
                { "UserName": "ann", "AccessKeyId": "AKIA1", "Status": "Active", "CreateDate": "2026-11-01T00:00:00+00:00" },
            ]}),
        );
        aws.answer(
            calls::policies(),
            json!({ "Policies": [{ "Id": "p-1", "Name": "guardrail", "AwsManaged": false }] }),
        );
        aws.answer(
            calls::policy_targets("p-1"),
            json!({ "Targets": [{ "TargetId": "r-1", "Type": "ROOT" }] }),
        );

        let mut made = vec![
            calls::account_summary(ACCOUNT),
            calls::password_policy(ACCOUNT),
            calls::public_access_block(ACCOUNT, "us-east-1"),
            calls::users(ACCOUNT),
            calls::login_profile(ACCOUNT, "ann"),
            calls::mfa_devices(ACCOUNT, "ann"),
            calls::access_keys(ACCOUNT, "ann"),
            calls::trails(ACCOUNT, "us-east-1"),
            calls::trail_status(ACCOUNT, "us-east-1", &arn),
            calls::policies(),
            calls::policy_targets("p-1"),
        ];
        for region in REGIONS {
            aws.answer(
                calls::analyzers(ACCOUNT, region),
                json!({ "analyzers": [{ "name": "account", "type": "ACCOUNT", "status": "ACTIVE" }] }),
            );
            aws.answer(
                calls::default_security_groups(ACCOUNT, region),
                json!({ "SecurityGroups": [default_security_group(ACCOUNT, "sg-shut", "vpc-app", false)] }),
            );
            aws.answer(calls::default_vpcs(ACCOUNT, region), json!({ "Vpcs": [] }));
            made.extend([
                calls::detectors(ACCOUNT, region),
                calls::detector(ACCOUNT, region, "12abc34d567e8fa901bc2d34e56789f0"),
                calls::hub(ACCOUNT, region),
                calls::recorder_status(ACCOUNT, region),
                calls::analyzers(ACCOUNT, region),
                calls::ebs_encryption(ACCOUNT, region),
                calls::metadata_defaults(ACCOUNT, region),
                calls::default_security_groups(ACCOUNT, region),
                calls::default_vpcs(ACCOUNT, region),
            ]);
        }
        (aws, made)
    }

    #[test]
    fn one_empty_answer_never_passes_or_fails_a_check() {
        let (aws, made) = everything();
        let (score, unread) = scored(&aws, &[ACCOUNT], organization_of(&[ACCOUNT]));
        assert!(unread.is_empty(), "{unread:?}");
        assert_eq!((score.passed, score.failed, score.unknown), (20, 0, 0));
        // The list below is every call the scan made, no more and no fewer.
        let (inventory, _) = collect_in(&aws, REGIONS, &[ACCOUNT]);
        assert_eq!(inventory.reads, made.len());

        for call in made {
            let (mut aws, _) = everything();
            aws.answer(call.clone(), json!({}));
            let (score, unread) = scored(&aws, &[ACCOUNT], organization_of(&[ACCOUNT]));
            // Had `{}` been taken for "enabled" or "none", nothing would be
            // unknown; had it been taken for "off", something would fail.
            assert_eq!(score.failed, 0, "{call}");
            assert!(
                score.unknown >= 1,
                "{call}: an empty answer was taken for a fact"
            );
            assert_eq!(score.passed + score.unknown, 20, "{call}");
            assert!(
                unread
                    .iter()
                    .any(|unread| unread.call == call.to_string()
                        && unread.code == "UnexpectedAnswer"),
                "{call}: {unread:?}"
            );
        }
    }

    #[test]
    fn an_empty_answer_is_not_an_enabled_hub_or_a_console_password() {
        let (mut aws, _) = everything();
        aws.answer(calls::hub(ACCOUNT, "eu-west-1"), json!({}));
        aws.answer(calls::login_profile(ACCOUNT, "ann"), json!({}));
        let (inventory, unread) = collect_in(&aws, REGIONS, &[ACCOUNT]);
        let account = &inventory.accounts[0];
        assert_eq!(regions(account)[0].security_hub, Fact::Known(true));
        assert_eq!(
            regions(account)[1].security_hub,
            unknown("UnexpectedAnswer")
        );
        let Fact::Known(users) = &account.users else {
            panic!("users are unknown");
        };
        assert_eq!(
            users.examined[0].console_password,
            unknown("UnexpectedAnswer")
        );
        // Whether she can sign in is unknown, so her MFA was not asked for.
        assert_eq!(users.examined[0].mfa_devices, None);
        assert_eq!(unread.len(), 2);

        let (score, _) = scored(&aws, &[ACCOUNT], organization_of(&[ACCOUNT]));
        let unknown_checks: Vec<&str> = score
            .checks
            .iter()
            .filter(|check| check.results[0].outcome == Outcome::Unknown)
            .map(|check| check.id)
            .collect();
        assert_eq!(unknown_checks, ["iam-user-mfa", "security-hub"]);
        assert_eq!(score.failed, 0);
    }
}
