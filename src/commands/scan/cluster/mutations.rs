//! The mutation check: did anything the scan or the check cluster's
//! providers ran as change AWS? Asked of CloudTrail, read-only.
//!
//! For every account the scan covered and every region given, it reads the
//! management events CloudTrail holds as writes (`lookup-events` with the
//! attribute `ReadOnly=false`) for a time window, and lists the ones made
//! by an identity the scan or the providers used. One such event, or one
//! account and region that could not be read in full, and the check fails.
//!
//! An event is the scan's or the providers' when one of these holds:
//! - its principal is one of `principals`: the event's `userIdentity.arn`
//!   or the ARN of the role behind an assumed-role session equals it, or
//!   ends with `/<it>` (a bare role, user or session name);
//! - its access key id is one of `access_keys`;
//! - its user agent contains one of [`PROVIDER_AGENTS`].
//!
//! A write that AWS refused is listed too, with its error code: it is an
//! attempt to change AWS by something that was meant to be observe-only.
//!
//! # Assumptions, and what breaks them
//! - CloudTrail's event history is on in every account and region (it is by
//!   default and cannot be turned off) and holds management events only.
//!   Data events (S3 objects, Lambda invokes) are not in it; nothing a
//!   provider does for the kinds Hops models is a data event.
//! - Events reach the history within [`DELIVERY_DELAY_MINUTES`] of the
//!   call. AWS documents about 5 minutes on average and no upper bound. A
//!   window that ended less than that ago is reported as read too early,
//!   and fails; `--wait` sleeps until it is over instead.
//! - Events of global services (IAM, Organizations, STS, Identity Center's
//!   account-level calls) are recorded in the partition's global region, so
//!   that region is always read, whatever regions are given.
//! - CloudTrail limits lookups to two a second per account and region. The
//!   reads are made one at a time, and the `aws` CLI retries a throttled
//!   page (`LiveAws` sets adaptive retries).
//! - The `aws` CLI follows the pages itself, up to [`MAX_EVENTS`] events. An
//!   answer with a `NextToken` was cut there: that account and region is
//!   reported as not read in full, and the check fails.
//! - `readOnly` is CloudTrail's own classification of each API call.

use crate::commands::scan::aws::{AwsCall, AwsReader};
use serde::Serialize;
use serde_json::Value;
use std::fmt::Write as _;

/// The one operation this module adds to what a scan may call.
pub const OPERATIONS: &[(&str, &str)] = &[("cloudtrail", "lookup-events")];

pub const DELIVERY_DELAY_MINUTES: u64 = 15;
/// Writes in one account and region in a window of an hour or so are far
/// fewer; more than this is reported, not paged through.
const MAX_EVENTS: &str = "5000";
/// What a provider of the AWS family puts in its user agent: its own
/// markers (provider-upjet-aws v2.11.0 `internal/clients/provider_config.go:99-100`)
/// and the Terraform provider it wraps.
pub const PROVIDER_AGENTS: &[&str] = &["crossplane-provider-aws", "upbound-provider-aws", "terraform-provider-aws"];
/// The session name `LiveAws` gives the roles it assumes in member accounts.
pub const SCAN_SESSION: &str = "hops-scan";
/// The session name to give credentials made for the check's providers, so
/// that their events are found without naming them.
pub const CHECK_SESSION: &str = "hops-scan-check";

/// `YYYY-MM-DDTHH:MM:SSZ` as seconds since 1970, or `None` for anything else.
pub fn parse_time(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    let shape = b"0000-00-00T00:00:00Z";
    if bytes.len() != shape.len() {
        return None;
    }
    for (byte, shape) in bytes.iter().zip(shape) {
        let fits = if *shape == b'0' { byte.is_ascii_digit() } else { byte == shape };
        if !fits {
            return None;
        }
    }
    let number = |from: usize, to: usize| text[from..to].parse::<u64>().ok();
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if day == 0 || day > days_in_month[month as usize - 1] {
        return None;
    }
    let leap_days_before = |year: u64| (year - 1) / 4 - (year - 1) / 100 + (year - 1) / 400;
    let days = (year - 1970) * 365 + leap_days_before(year) - leap_days_before(1970)
        + days_in_month[..month as usize - 1].iter().sum::<u64>()
        + day
        - 1;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Identities {
    pub principals: Vec<String>,
    pub access_keys: Vec<String>,
    pub user_agents: Vec<String>,
}

impl Identities {
    /// What is always looked for: the scan's own caller and sessions, the
    /// session name the check's credentials are asked to carry, and the
    /// providers' user agents.
    pub fn of_scan(caller_arn: &str) -> Self {
        let mut principals = vec![SCAN_SESSION.to_string(), CHECK_SESSION.to_string()];
        if !caller_arn.is_empty() {
            principals.insert(0, caller_arn.to_string());
        }
        Self {
            principals,
            access_keys: Vec::new(),
            user_agents: PROVIDER_AGENTS.iter().map(|agent| agent.to_string()).collect(),
        }
    }

    /// Why this event is one of ours, or `None`.
    fn matches(&self, event: &Event) -> Option<String> {
        let named = |arn: &str, principal: &String| !arn.is_empty() && (arn == principal || arn.ends_with(&format!("/{principal}")));
        for principal in &self.principals {
            if named(&event.principal, principal) || named(&event.role, principal) {
                return Some(format!("principal {principal}"));
            }
        }
        if self.access_keys.iter().any(|key| !key.is_empty() && *key == event.access_key) {
            // The key id is in the event itself; it is not repeated here.
            return Some("access key".to_string());
        }
        self.user_agents
            .iter()
            .find(|agent| event.user_agent.contains(agent.as_str()))
            .map(|agent| format!("user agent {agent}"))
    }
}

/// One write CloudTrail recorded.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    pub account: String,
    pub region: String,
    pub time: String,
    pub source: String,
    pub name: String,
    pub id: String,
    /// `userIdentity.arn`.
    pub principal: String,
    /// The role behind an assumed-role session.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub role: String,
    #[serde(skip)]
    pub access_key: String,
    pub user_agent: String,
    /// Set when AWS refused the call.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error_code: String,
    /// Which rule made it one of ours.
    pub matched: String,
}

fn event(account: &str, region: &str, listed: &Value) -> Event {
    let text = |value: &Value| match value {
        Value::String(text) => text.clone(),
        Value::Null => String::new(),
        // A CLI configured for numeric timestamps prints `EventTime` as a number.
        other => other.to_string(),
    };
    // The whole record, as a JSON string inside the answer.
    let record: Value = listed["CloudTrailEvent"].as_str().and_then(|record| serde_json::from_str(record).ok()).unwrap_or(Value::Null);
    let identity = &record["userIdentity"];
    let first = |candidates: [&Value; 2]| candidates.into_iter().map(text).find(|found| !found.is_empty()).unwrap_or_default();
    Event {
        account: account.to_string(),
        region: region.to_string(),
        time: first([&record["eventTime"], &listed["EventTime"]]),
        source: first([&listed["EventSource"], &record["eventSource"]]),
        name: first([&listed["EventName"], &record["eventName"]]),
        id: first([&listed["EventId"], &record["eventID"]]),
        // An IAM user's event may carry only the user name.
        principal: first([&identity["arn"], &listed["Username"]]),
        role: text(&identity["sessionContext"]["sessionIssuer"]["arn"]),
        access_key: first([&listed["AccessKeyId"], &identity["accessKeyId"]]),
        user_agent: text(&record["userAgent"]),
        error_code: text(&record["errorCode"]),
        matched: String::new(),
    }
}

/// What one account and region answered.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Lookup {
    pub account: String,
    pub region: String,
    /// Writes by anyone in the window.
    pub write_events: usize,
    /// Of those, by an identity the scan or the providers used.
    pub ours: usize,
    /// Why it could not be read, when it could not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unread: Option<String>,
    /// The answer was cut at [`MAX_EVENTS`]: there are more events than were read.
    pub truncated: bool,
}

pub struct Query {
    pub accounts: Vec<String>,
    pub regions: Vec<String>,
    /// `YYYY-MM-DDTHH:MM:SSZ`, both.
    pub start: String,
    pub end: String,
    pub identities: Identities,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MutationReport {
    pub start: String,
    pub end: String,
    pub delivery_delay_minutes: u64,
    /// Minutes still to wait before every event of the window can be
    /// expected in CloudTrail; 0 when it was read late enough.
    pub read_too_early_by_minutes: u64,
    pub identities: Identities,
    pub lookups: Vec<Lookup>,
    /// Every write by an identity the scan or the providers used.
    pub events: Vec<Event>,
}

/// The region a partition records its global services' events in.
pub fn global_region(partition: &str) -> &'static str {
    match partition {
        "aws-cn" => "cn-north-1",
        "aws-us-gov" => "us-gov-west-1",
        _ => "us-east-1",
    }
}

/// Seconds to wait from `now` until every event of a window that ends at
/// `end` can be expected in CloudTrail.
pub fn seconds_until_delivered(end: u64, now: u64) -> u64 {
    (end + DELIVERY_DELAY_MINUTES * 60).saturating_sub(now)
}

/// Reads the window from every account and region. `now` is the time of
/// the read, in seconds since 1970.
pub fn lookup(aws: &dyn AwsReader, query: &Query, now: u64) -> Result<MutationReport, String> {
    let time = |flag: &str, text: &str| parse_time(text).ok_or_else(|| format!("{flag} {text}: expected a UTC time as YYYY-MM-DDTHH:MM:SSZ"));
    let (start, end) = (time("--start", &query.start)?, time("--end", &query.end)?);
    if end <= start {
        return Err(format!("--end {} is not after --start {}", query.end, query.start));
    }
    let mut report = MutationReport {
        start: query.start.clone(),
        end: query.end.clone(),
        delivery_delay_minutes: DELIVERY_DELAY_MINUTES,
        read_too_early_by_minutes: seconds_until_delivered(end, now).div_ceil(60),
        identities: query.identities.clone(),
        ..MutationReport::default()
    };
    for account in &query.accounts {
        for region in &query.regions {
            let call = AwsCall::new("cloudtrail", "lookup-events")
                .account(account)
                .region(region)
                .arg("--lookup-attributes", "AttributeKey=ReadOnly,AttributeValue=false")
                .arg("--start-time", &query.start)
                .arg("--end-time", &query.end)
                .arg("--max-items", MAX_EVENTS);
            let mut found = Lookup { account: account.clone(), region: region.clone(), ..Lookup::default() };
            match aws.call(&call) {
                Err(error) => found.unread = Some(format!("{}: {}", error.code, error.message)),
                Ok(answer) => match answer["Events"].as_array() {
                    // An answer that is not CloudTrail's proves nothing.
                    None => found.unread = Some("the answer has no Events list".to_string()),
                    Some(events) => {
                        found.truncated = !answer["NextToken"].is_null();
                        for listed in events {
                            let mut event = event(account, region, listed);
                            found.write_events += 1;
                            if let Some(matched) = query.identities.matches(&event) {
                                event.matched = matched;
                                found.ours += 1;
                                report.events.push(event);
                            }
                        }
                    }
                },
            }
            report.lookups.push(found);
        }
    }
    Ok(report)
}

impl MutationReport {
    pub fn unread(&self) -> impl Iterator<Item = &Lookup> {
        self.lookups.iter().filter(|lookup| lookup.unread.is_some() || lookup.truncated)
    }

    /// True only when every account and region was read in full, late
    /// enough, and holds no write of ours.
    pub fn proven(&self) -> bool {
        self.events.is_empty() && self.unread().next().is_none() && self.read_too_early_by_minutes == 0 && !self.lookups.is_empty()
    }

    pub fn sentence(&self) -> String {
        let read = self.lookups.len() - self.unread().count();
        format!(
            "{} write events by the scan's or the providers' identities between {} and {}, in {} of {} account-regions read in full.",
            self.events.len(),
            self.start,
            self.end,
            read,
            self.lookups.len()
        )
    }

    pub fn markdown(&self) -> String {
        let mut md = format!("## Mutation check\n\n{}\n\n", self.sentence());
        let _ = writeln!(
            md,
            "**Result:** {}\n",
            match (self.proven(), self.events.is_empty()) {
                (true, _) => "no mutation: CloudTrail holds no write by these identities in the window.",
                (false, false) => "MUTATIONS FOUND: the writes below were made, or attempted, by these identities.",
                (false, true) => "NOT PROVEN: no write was found, but not everything could be read; see below.",
            }
        );
        let _ = writeln!(
            md,
            "CloudTrail was asked for every management event it holds as a write (`ReadOnly=false`) in the window, per account and region. Events can take up to about {} minutes to arrive.",
            self.delivery_delay_minutes
        );
        if self.read_too_early_by_minutes > 0 {
            let _ = writeln!(
                md,
                "\n**Read too early:** the window ended less than {} minutes before this was read; events of its last {} minutes may be missing. Run it again later, or with `--wait`.",
                self.delivery_delay_minutes, self.read_too_early_by_minutes
            );
        }
        let list = |items: &[String]| items.iter().map(|item| format!("`{item}`")).collect::<Vec<_>>().join(", ");
        let _ = writeln!(md, "\nAn event counts when its principal is one of {}", list(&self.identities.principals));
        if !self.identities.access_keys.is_empty() {
            let _ = writeln!(md, "or it was signed with one of the {} access keys given", self.identities.access_keys.len());
        }
        let _ = writeln!(md, "or its user agent contains one of {}.", list(&self.identities.user_agents));

        if !self.events.is_empty() {
            let _ = writeln!(md, "\n### Writes found\n\n| Time | Account | Region | Event | Principal | Error | Why it counts |\n|---|---|---|---|---|---|---|");
            for event in &self.events {
                let _ = writeln!(
                    md,
                    "| {} | {} | {} | `{}` `{}` | `{}` | {} | {} |",
                    event.time,
                    event.account,
                    event.region,
                    event.source,
                    event.name,
                    event.principal,
                    if event.error_code.is_empty() { "none: it was carried out" } else { &event.error_code },
                    event.matched
                );
            }
        }
        if self.unread().next().is_some() {
            let _ = writeln!(md, "\n### Not read in full\n");
            for lookup in self.unread() {
                let why = match &lookup.unread {
                    Some(why) => why.clone(),
                    None => format!("more than {MAX_EVENTS} write events; only the first {} were read", lookup.write_events),
                };
                let _ = writeln!(md, "- account {} in {}: {why}", lookup.account, lookup.region);
            }
        }
        let _ = writeln!(md, "\n| Account | Region | Write events by anyone | By these identities | Read |\n|---|---|---:|---:|---|");
        for lookup in &self.lookups {
            let read = match (&lookup.unread, lookup.truncated) {
                (Some(_), _) => "no",
                (None, true) => "in part",
                (None, false) => "yes",
            };
            let _ = writeln!(md, "| {} | {} | {} | {} | {read} |", lookup.account, lookup.region, lookup.write_events, lookup.ours);
        }
        md
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scan::aws::{ensure_read_only, MemoryAws};
    use crate::commands::scan::domains::operations;
    use serde_json::json;

    const START: &str = "2026-03-01T10:00:00Z";
    const END: &str = "2026-03-01T10:40:00Z";
    const MANAGEMENT: &str = "111111111111";
    const MEMBER: &str = "222222222222";
    const CALLER: &str = "arn:aws:sts::111111111111:assumed-role/ReadOnly/scan";

    fn call(account: &str, region: &str) -> AwsCall {
        AwsCall::new("cloudtrail", "lookup-events")
            .account(account)
            .region(region)
            .arg("--lookup-attributes", "AttributeKey=ReadOnly,AttributeValue=false")
            .arg("--start-time", START)
            .arg("--end-time", END)
            .arg("--max-items", MAX_EVENTS)
    }

    /// An event as `aws cloudtrail lookup-events` prints it. All made up.
    fn written(name: &str, arn: &str, role: &str, agent: &str, error: Option<&str>) -> Value {
        let mut record = json!({
            "eventVersion": "1.09",
            "userIdentity": { "type": "AssumedRole", "arn": arn, "accountId": "222222222222", "accessKeyId": "ASIAMADEUPKEY000001" },
            "eventTime": "2026-03-01T10:12:13Z",
            "eventSource": "ec2.amazonaws.com",
            "eventName": name,
            "awsRegion": "us-east-1",
            "userAgent": agent,
            "readOnly": false,
        });
        if !role.is_empty() {
            record["userIdentity"]["sessionContext"] = json!({ "sessionIssuer": { "type": "Role", "arn": role, "userName": role.rsplit('/').next() } });
        }
        if let Some(error) = error {
            record["errorCode"] = json!(error);
        }
        json!({
            "EventId": format!("made-up-{name}"),
            "EventName": name,
            "ReadOnly": "false",
            "AccessKeyId": "ASIAMADEUPKEY000001",
            "EventTime": "2026-03-01T10:12:13+00:00",
            "EventSource": "ec2.amazonaws.com",
            "Username": arn.rsplit('/').next(),
            "Resources": [],
            "CloudTrailEvent": record.to_string(),
        })
    }

    fn query(regions: &[&str]) -> Query {
        Query {
            accounts: vec![MANAGEMENT.to_string(), MEMBER.to_string()],
            regions: regions.iter().map(|region| region.to_string()).collect(),
            start: START.to_string(),
            end: END.to_string(),
            identities: Identities::of_scan(CALLER),
        }
    }

    /// Long after the window: nothing is read too early.
    fn later() -> u64 {
        parse_time(END).unwrap() + 3600
    }

    fn aws(answers: Vec<(&str, &str, Value)>) -> MemoryAws {
        let mut aws = MemoryAws::default();
        for (account, region, events) in answers {
            aws.answer(call(account, region), events);
        }
        aws
    }

    #[test]
    fn lookup_events_is_the_only_operation_allowed_beyond_the_read_prefixes() {
        assert_eq!(ensure_read_only("cloudtrail", "lookup-events"), Ok(()));
        // Nothing else that looks up, in CloudTrail or anywhere.
        for (service, operation) in [
            ("cloudtrail", "lookup-anything"),
            ("cloudtrail", "lookup-events-and-delete"),
            ("ec2", "lookup-events"),
            ("cloudtrail", "put-event-selectors"),
            ("cloudtrail", "stop-logging"),
            ("cloudtrail", "delete-trail"),
        ] {
            let error = ensure_read_only(service, operation).unwrap_err();
            assert_eq!(error.code, "NotReadOnly", "{service} {operation}");
        }
        // And of everything a scan may call, it is the one name that does
        // not start as a read does.
        let odd: Vec<(&str, &str)> = operations()
            .filter(|(_, operation)| !["describe-", "list-", "get-", "batch-get-"].iter().any(|prefix| operation.starts_with(prefix)))
            .collect();
        assert_eq!(odd, [("cloudtrail", "lookup-events")]);
        assert_eq!(OPERATIONS, [("cloudtrail", "lookup-events")]);
    }

    #[test]
    fn a_time_is_utc_to_the_second_or_refused() {
        assert_eq!(parse_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_time("2000-03-01T00:00:00Z"), Some(951_868_800));
        assert_eq!(parse_time("2026-12-29T23:59:59Z"), Some(1_798_588_799));
        assert_eq!(parse_time("2024-02-29T12:00:00Z"), Some(1_709_208_000));
        for wrong in ["2026-02-29T00:00:00Z", "2026-13-01T00:00:00Z", "2026-03-01T10:00:00", "2026-03-01 10:00:00Z", "2026-03-01T10:00:00+01:00", "2026-03-01T24:00:00Z", "yesterday", ""] {
            assert_eq!(parse_time(wrong), None, "{wrong}");
        }
        let error = lookup(&MemoryAws::default(), &Query { start: "noon".to_string(), ..query(&[]) }, 0).unwrap_err();
        assert_eq!(error, "--start noon: expected a UTC time as YYYY-MM-DDTHH:MM:SSZ");
        let error = lookup(&MemoryAws::default(), &Query { end: START.to_string(), ..query(&[]) }, 0).unwrap_err();
        assert!(error.contains("is not after --start"), "{error}");
    }

    #[test]
    fn no_write_by_our_identities_in_every_account_and_region_is_proof() {
        let someone_else = written("RunInstances", "arn:aws:sts::222222222222:assumed-role/Deploy/ci", "arn:aws:iam::222222222222:role/Deploy", "aws-cli/2.17", None);
        let aws = aws(vec![
            (MANAGEMENT, "us-east-1", json!({ "Events": [] })),
            (MANAGEMENT, "eu-west-1", json!({ "Events": [] })),
            (MEMBER, "us-east-1", json!({ "Events": [someone_else] })),
            (MEMBER, "eu-west-1", json!({ "Events": [] })),
        ]);
        let report = lookup(&aws, &query(&["us-east-1", "eu-west-1"]), later()).unwrap();
        assert!(report.proven(), "{}", report.markdown());
        assert_eq!(report.lookups.len(), 4);
        // Other people's writes are counted, and are nobody's finding.
        assert_eq!((report.lookups[2].write_events, report.lookups[2].ours), (1, 0));
        assert_eq!(report.sentence(), "0 write events by the scan's or the providers' identities between 2026-03-01T10:00:00Z and 2026-03-01T10:40:00Z, in 4 of 4 account-regions read in full.");
        assert!(report.markdown().contains("**Result:** no mutation"));
        assert!(report.markdown().contains("| 222222222222 | us-east-1 | 1 | 0 | yes |"));
    }

    #[test]
    fn a_write_is_ours_by_principal_role_session_access_key_or_user_agent() {
        let events = json!({ "Events": [
            // The scan's own caller.
            written("CreateTags", CALLER, "arn:aws:iam::111111111111:role/ReadOnly", "aws-cli/2.17", None),
            // The same role in another session is somebody else.
            written("DeleteTags", "arn:aws:sts::111111111111:assumed-role/ReadOnly/pat", "arn:aws:iam::111111111111:role/ReadOnly", "console", None),
            // A session the scan opened in a member account.
            written("ModifyVpcAttribute", "arn:aws:sts::222222222222:assumed-role/OrganizationAccountAccessRole/hops-scan", "arn:aws:iam::222222222222:role/OrganizationAccountAccessRole", "aws-cli/2.17", None),
            // The check's credentials, by the session name they were given.
            written("CreateVpc", "arn:aws:sts::222222222222:assumed-role/Admin/hops-scan-check", "arn:aws:iam::222222222222:role/Admin", "x", Some("Client.UnauthorizedOperation")),
            // A provider, whoever it ran as.
            written("CreateSubnet", "arn:aws:sts::222222222222:assumed-role/Other/aws-go-sdk-1", "arn:aws:iam::222222222222:role/Other", "APN/1.0 HashiCorp/1.0 Terraform/1.5 terraform-provider-aws/5.0 crossplane-provider-aws/v2.11.0", None),
            // A role named with --principal.
            written("DeleteSubnet", "arn:aws:sts::222222222222:assumed-role/HopsReadOnly/aws-go-sdk-2", "arn:aws:iam::222222222222:role/HopsReadOnly", "y", None),
            // A name that only ends the same is not that role.
            written("DeleteVpc", "arn:aws:sts::222222222222:assumed-role/NotHopsReadOnly/s", "arn:aws:iam::222222222222:role/NotHopsReadOnly", "y", None),
        ] });
        let aws = aws(vec![(MANAGEMENT, "us-east-1", events), (MEMBER, "us-east-1", json!({ "Events": [] }))]);
        let mut query = query(&["us-east-1"]);
        query.identities.principals.push("HopsReadOnly".to_string());
        let report = lookup(&aws, &query, later()).unwrap();
        let found: Vec<(&str, &str)> = report.events.iter().map(|event| (event.name.as_str(), event.matched.as_str())).collect();
        assert_eq!(found, [
            ("CreateTags", "principal arn:aws:sts::111111111111:assumed-role/ReadOnly/scan"),
            ("ModifyVpcAttribute", "principal hops-scan"),
            ("CreateVpc", "principal hops-scan-check"),
            ("CreateSubnet", "user agent crossplane-provider-aws"),
            ("DeleteSubnet", "principal HopsReadOnly"),
        ]);
        assert!(!report.proven());
        assert_eq!((report.lookups[0].write_events, report.lookups[0].ours), (7, 5));
        let markdown = report.markdown();
        assert!(markdown.contains("**Result:** MUTATIONS FOUND"), "{markdown}");
        // A refused write is listed with its error; a made one says so.
        assert!(markdown.contains("| `ec2.amazonaws.com` `CreateVpc` | `arn:aws:sts::222222222222:assumed-role/Admin/hops-scan-check` | Client.UnauthorizedOperation | principal hops-scan-check |"), "{markdown}");
        assert!(markdown.contains("`CreateTags` | `arn:aws:sts::111111111111:assumed-role/ReadOnly/scan` | none: it was carried out |"), "{markdown}");

        // By access key, and the key id is in neither report.
        let mut by_key = Query { identities: Identities::default(), ..query };
        by_key.identities.access_keys.push("ASIAMADEUPKEY000001".to_string());
        let report = lookup(&aws, &by_key, later()).unwrap();
        assert_eq!(report.events.len(), 7);
        assert!(report.events.iter().all(|event| event.matched == "access key"));
        assert!(!report.markdown().contains("ASIAMADEUPKEY000001"));
        assert!(!serde_json::to_string(&report.events).unwrap().contains("ASIAMADEUPKEY000001"));
    }

    #[test]
    fn what_could_not_be_read_in_full_is_not_proof() {
        let mut aws = aws(vec![
            (MANAGEMENT, "us-east-1", json!({ "Events": [], "NextToken": "made-up-token" })),
            (MEMBER, "eu-west-1", json!({ "Trails": [] })),
        ]);
        aws.fail(call(MEMBER, "us-east-1"), "AccessDeniedException", "not authorized to perform: cloudtrail:LookupEvents");
        // MANAGEMENT eu-west-1 has no answer at all.
        let report = lookup(&aws, &query(&["us-east-1", "eu-west-1"]), later()).unwrap();
        assert!(!report.proven());
        assert_eq!(report.events, Vec::new());
        let unread: Vec<(&str, &str, bool)> = report.unread().map(|lookup| (lookup.account.as_str(), lookup.region.as_str(), lookup.truncated)).collect();
        assert_eq!(unread, [
            (MANAGEMENT, "us-east-1", true),
            (MANAGEMENT, "eu-west-1", false),
            (MEMBER, "us-east-1", false),
            (MEMBER, "eu-west-1", false),
        ]);
        let markdown = report.markdown();
        for expected in [
            "**Result:** NOT PROVEN",
            "- account 111111111111 in us-east-1: more than 5000 write events; only the first 0 were read",
            "- account 111111111111 in eu-west-1: NotRecorded: no answer for cloudtrail lookup-events",
            "- account 222222222222 in us-east-1: AccessDeniedException: not authorized to perform: cloudtrail:LookupEvents",
            "- account 222222222222 in eu-west-1: the answer has no Events list",
            "in 0 of 4 account-regions read in full.",
        ] {
            assert!(markdown.contains(expected), "missing `{expected}` in:\n{markdown}");
        }
        // Nothing asked is nothing proven.
        assert!(!lookup(&MemoryAws::default(), &query(&[]), later()).unwrap().proven());
    }

    #[test]
    fn a_window_read_before_its_events_can_have_arrived_is_not_proof() {
        let aws = aws(vec![(MANAGEMENT, "us-east-1", json!({ "Events": [] })), (MEMBER, "us-east-1", json!({ "Events": [] }))]);
        let end = parse_time(END).unwrap();
        // Four minutes after the window: eleven more to wait.
        let report = lookup(&aws, &query(&["us-east-1"]), end + 4 * 60).unwrap();
        assert_eq!(report.read_too_early_by_minutes, 11);
        assert!(!report.proven());
        assert!(report.markdown().contains("**Read too early:** the window ended less than 15 minutes before this was read; events of its last 11 minutes may be missing."));
        assert_eq!(seconds_until_delivered(end, end + 4 * 60), 11 * 60);

        let report = lookup(&aws, &query(&["us-east-1"]), end + 15 * 60).unwrap();
        assert_eq!(report.read_too_early_by_minutes, 0);
        assert!(report.proven());
        assert_eq!(seconds_until_delivered(end, end + 3600), 0);
    }

    #[test]
    fn global_services_are_read_where_their_partition_records_them() {
        assert_eq!(global_region("aws"), "us-east-1");
        assert_eq!(global_region("aws-us-gov"), "us-gov-west-1");
        assert_eq!(global_region("aws-cn"), "cn-north-1");
    }

    #[test]
    fn an_event_with_numbers_for_times_or_no_record_is_still_read() {
        let bare = json!({ "EventId": "e1", "EventName": "CreateUser", "EventTime": 1772359933.0, "EventSource": "iam.amazonaws.com", "Username": "hops-scan-check" });
        let aws = aws(vec![(MANAGEMENT, "us-east-1", json!({ "Events": [bare] })), (MEMBER, "us-east-1", json!({ "Events": [] }))]);
        let mut query = query(&["us-east-1"]);
        // An IAM user's name is all such an event says of its principal.
        query.identities.principals = vec!["hops-scan-check".to_string()];
        let report = lookup(&aws, &query, later()).unwrap();
        assert_eq!(report.events.len(), 1);
        assert_eq!((report.events[0].time.as_str(), report.events[0].principal.as_str()), ("1772359933.0", "hops-scan-check"));
    }
}
