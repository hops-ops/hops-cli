//! Made-up posture for the `--demo` organization: mostly tidy, with the gaps
//! real organizations have and one account the scan may only partly read.
//!
//! Answers have the shape the `aws` CLI prints. Calls come from `calls.rs`,
//! the same functions `collect` uses.

use super::calls;
use crate::commands::scan::aws::MemoryAws;
use crate::commands::scan::synth::DEMO_REGIONS;
use serde_json::{json, Value};

const MANAGEMENT: &str = "111111111111";
const AUDIT: &str = "333333333333";
const STAGING: &str = "888888888888";
const DEV: &str = "999999999999";
const SANDBOX: &str = "121212121212";
const LEGACY: &str = "131313131313";

/// Active accounts of `synth::acme()`. The suspended one is not scanned.
const ACCOUNTS: &[&str] = &[
    MANAGEMENT,
    "222222222222",
    AUDIT,
    "444444444444",
    "555555555555",
    "666666666666",
    "777777777777",
    STAGING,
    DEV,
    SANDBOX,
    LEGACY,
];

pub fn demo(aws: &mut MemoryAws) {
    // One organization trail, owned by the management account, seen by all.
    let trail = trail(MANAGEMENT, "acme-organization", true);
    aws.answer(
        calls::trail_status(MANAGEMENT, "us-east-1", trail["TrailARN"].as_str().unwrap_or_default()),
        json!({ "IsLogging": true, "LatestDeliveryTime": "2026-12-01T08:00:00+00:00" }),
    );
    for account in ACCOUNTS {
        tidy_account(aws, account, DEMO_REGIONS, json!([trail]));
    }

    aws.answer(
        calls::policies(),
        json!({ "Policies": [
            policy("p-FullAWSAccess", "FullAWSAccess", true),
            policy("p-demo0001", "deny-leaving-the-organization", false),
            policy("p-demo0002", "region-guardrail-draft", false),
        ]}),
    );
    aws.answer(
        calls::policy_targets("p-demo0001"),
        json!({ "Targets": [{
            "TargetId": "r-demo",
            "Arn": format!("arn:aws:organizations::{MANAGEMENT}:root/o-acme0demo1/r-demo"),
            "Name": "Root",
            "Type": "ROOT",
        }]}),
    );
    aws.answer(calls::policy_targets("p-demo0002"), json!({ "Targets": [] }));

    // Management: the root user keeps its password, with MFA. One
    // break-glass IAM user with MFA. Passwords may be reused too soon.
    aws.answer(calls::account_summary(MANAGEMENT), account_summary(true, false, true));
    aws.answer(calls::password_policy(MANAGEMENT), password_policy(14, Some(5)));
    aws.answer(calls::users(MANAGEMENT), users(MANAGEMENT, &["break-glass"]));
    aws.answer(
        calls::login_profile(MANAGEMENT, "break-glass"),
        json!({ "LoginProfile": {
            "UserName": "break-glass",
            "CreateDate": "2023-04-01T12:30:00+00:00",
            "PasswordResetRequired": false,
        }}),
    );
    aws.answer(
        calls::mfa_devices(MANAGEMENT, "break-glass"),
        json!({ "MFADevices": [{
            "UserName": "break-glass",
            "SerialNumber": format!("arn:aws:iam::{MANAGEMENT}:mfa/break-glass"),
            "EnableDate": "2023-04-01T12:35:00+00:00",
        }]}),
    );
    aws.answer(calls::access_keys(MANAGEMENT, "break-glass"), json!({ "AccessKeyMetadata": [] }));

    // Audit holds the organization's Access Analyzer in both regions.
    for region in DEMO_REGIONS {
        aws.answer(
            calls::analyzers(AUDIT, region),
            json!({ "analyzers": [{
                "arn": format!("arn:aws:access-analyzer:{region}:{AUDIT}:analyzer/organization"),
                "name": "organization",
                "type": "ORGANIZATION",
                "createdAt": "2023-04-03T09:00:00+00:00",
                "status": "ACTIVE",
            }]}),
        );
    }

    // Staging: one forgotten default VPC, its default group locked down, and
    // IMDSv1 still allowed there.
    aws.answer(
        calls::default_security_groups(STAGING, "eu-west-1"),
        json!({ "SecurityGroups": [default_security_group(STAGING, "sg-0staging0default", "vpc-0staging0default", false)] }),
    );
    aws.answer(
        calls::default_vpcs(STAGING, "eu-west-1"),
        json!({ "Vpcs": [default_vpc(STAGING, "vpc-0staging0default")] }),
    );
    aws.answer(
        calls::metadata_defaults(STAGING, "eu-west-1"),
        json!({ "AccountLevel": { "HttpTokens": "optional", "ManagedBy": "account" } }),
    );

    // Dev: nobody set a baseline. Two IAM users: a pipeline with an old key
    // and a person who signs in without MFA.
    aws.answer(calls::account_summary(DEV), account_summary(false, false, true));
    aws.fail(
        calls::password_policy(DEV),
        "NoSuchEntity",
        &format!("The Password Policy with domain name {DEV} cannot be found."),
    );
    aws.answer(calls::users(DEV), users(DEV, &["ci-deploy", "alice"]));
    aws.fail(
        calls::login_profile(DEV, "ci-deploy"),
        "NoSuchEntity",
        "Login Profile for User ci-deploy cannot be found.",
    );
    aws.answer(
        calls::access_keys(DEV, "ci-deploy"),
        json!({ "AccessKeyMetadata": [{
            "UserName": "ci-deploy",
            "AccessKeyId": "AKIADEMODEMODEMODEMO",
            "Status": "Active",
            "CreateDate": "2023-02-10T16:20:00+00:00",
        }]}),
    );
    aws.answer(
        calls::login_profile(DEV, "alice"),
        json!({ "LoginProfile": {
            "UserName": "alice",
            "CreateDate": "2024-06-18T10:00:00+00:00",
            "PasswordResetRequired": false,
        }}),
    );
    aws.answer(calls::mfa_devices(DEV, "alice"), json!({ "MFADevices": [] }));
    aws.answer(calls::access_keys(DEV, "alice"), json!({ "AccessKeyMetadata": [] }));
    for (region, group, vpc) in [
        ("us-east-1", "sg-0dev0default0use1", "vpc-0dev0default0use1"),
        ("eu-west-1", "sg-0dev0default0euw1", "vpc-0dev0default0euw1"),
    ] {
        aws.answer(
            calls::default_security_groups(DEV, region),
            json!({ "SecurityGroups": [default_security_group(DEV, group, vpc, true)] }),
        );
        aws.answer(calls::default_vpcs(DEV, region), json!({ "Vpcs": [default_vpc(DEV, vpc)] }));
        aws.answer(
            calls::ebs_encryption(DEV, region),
            json!({ "EbsEncryptionByDefault": false, "SseType": "sse-ebs" }),
        );
        aws.answer(calls::metadata_defaults(DEV, region), json!({ "AccountLevel": {} }));
    }

    // Sandbox: the root user has access keys and no MFA, S3 public access was
    // never blocked, and the detective services are half on.
    aws.answer(calls::account_summary(SANDBOX), account_summary(false, true, true));
    aws.fail(
        calls::public_access_block(SANDBOX, DEMO_REGIONS[0]),
        "NoSuchPublicAccessBlockConfiguration",
        "The public access block configuration was not found",
    );
    for region in DEMO_REGIONS {
        aws.fail(
            calls::hub(SANDBOX, region),
            "InvalidAccessException",
            &format!("Account {SANDBOX} is not subscribed to AWS Security Hub"),
        );
    }
    aws.answer(
        calls::recorder_status(SANDBOX, "us-east-1"),
        json!({ "ConfigurationRecordersStatus": [{
            "name": "default",
            "lastStopTime": "2025-03-02T11:00:00+00:00",
            "recording": false,
            "lastStatus": "SUCCESS",
        }]}),
    );
    aws.answer(
        calls::recorder_status(SANDBOX, "eu-west-1"),
        json!({ "ConfigurationRecordersStatus": [] }),
    );
    aws.answer(calls::detectors(SANDBOX, "eu-west-1"), json!({ "DetectorIds": [] }));

    // Legacy App: the role the scan gets there may read IAM and EC2 but not
    // the security services. Those checks are unknown, not failed.
    aws.fail(
        calls::public_access_block(LEGACY, DEMO_REGIONS[0]),
        "AccessDenied",
        &denied("s3:GetAccountPublicAccessBlock"),
    );
    aws.fail(
        calls::trails(LEGACY, DEMO_REGIONS[0]),
        "AccessDeniedException",
        &denied("cloudtrail:DescribeTrails"),
    );
    for region in DEMO_REGIONS {
        for (call, action) in [
            (calls::detectors(LEGACY, region), "guardduty:ListDetectors"),
            (calls::hub(LEGACY, region), "securityhub:DescribeHub"),
            (calls::recorder_status(LEGACY, region), "config:DescribeConfigurationRecorderStatus"),
            (calls::analyzers(LEGACY, region), "access-analyzer:ListAnalyzers"),
        ] {
            aws.fail(call, "AccessDeniedException", &denied(action));
        }
    }
}

fn denied(action: &str) -> String {
    format!(
        "User: arn:aws:sts::{LEGACY}:assumed-role/LegacyReadOnly/hops-scan is not authorized to perform: {action} because no identity-based policy allows the {action} action"
    )
}

/// Answers every call the scan makes for an account in good order: root
/// credentials removed, a strict password policy, public access blocked, no
/// IAM users, every detective service on, no default VPC. `trails` is what
/// `describe-trails` lists; the caller answers `get-trail-status` for it.
pub(super) fn tidy_account(aws: &mut MemoryAws, account: &str, regions: &[&str], trails: Value) {
    aws.answer(calls::account_summary(account), account_summary(false, false, false));
    aws.answer(calls::password_policy(account), password_policy(14, Some(24)));
    aws.answer(calls::users(account), json!({ "Users": [] }));
    if let Some(home) = regions.first() {
        aws.answer(
            calls::public_access_block(account, home),
            json!({ "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": true,
                "IgnorePublicAcls": true,
                "BlockPublicPolicy": true,
                "RestrictPublicBuckets": true,
            }}),
        );
        aws.answer(calls::trails(account, home), json!({ "trailList": trails }));
    }
    for region in regions {
        let detector = "12abc34d567e8fa901bc2d34e56789f0";
        aws.answer(calls::detectors(account, region), json!({ "DetectorIds": [detector] }));
        aws.answer(
            calls::detector(account, region, detector),
            json!({
                "CreatedAt": "2023-04-02T10:00:00.000Z",
                "FindingPublishingFrequency": "SIX_HOURS",
                "ServiceRole": format!("arn:aws:iam::{account}:role/aws-service-role/guardduty.amazonaws.com/AWSServiceRoleForAmazonGuardDuty"),
                "Status": "ENABLED",
                "UpdatedAt": "2023-04-02T10:00:00.000Z",
            }),
        );
        aws.answer(
            calls::hub(account, region),
            json!({
                "HubArn": format!("arn:aws:securityhub:{region}:{account}:hub/default"),
                "SubscribedAt": "2023-04-02T10:05:00.000Z",
                "AutoEnableControls": true,
                "ControlFindingGenerator": "SECURITY_CONTROL",
            }),
        );
        aws.answer(
            calls::recorder_status(account, region),
            json!({ "ConfigurationRecordersStatus": [{
                "name": "default",
                "lastStartTime": "2023-04-02T10:10:00+00:00",
                "recording": true,
                "lastStatus": "SUCCESS",
                "lastStatusChangeTime": "2026-12-01T08:00:00+00:00",
            }]}),
        );
        aws.answer(calls::analyzers(account, region), json!({ "analyzers": [] }));
        aws.answer(
            calls::ebs_encryption(account, region),
            json!({ "EbsEncryptionByDefault": true, "SseType": "sse-ebs" }),
        );
        aws.answer(
            calls::metadata_defaults(account, region),
            json!({ "AccountLevel": { "HttpTokens": "required", "ManagedBy": "account" } }),
        );
        aws.answer(calls::default_security_groups(account, region), json!({ "SecurityGroups": [] }));
    }
}

/// A multi-region trail with log file validation and a KMS key, homed in
/// us-east-1, as `describe-trails` lists it.
pub(super) fn trail(owner: &str, name: &str, organization: bool) -> Value {
    json!({
        "Name": name,
        "S3BucketName": format!("{name}-logs"),
        "IncludeGlobalServiceEvents": true,
        "IsMultiRegionTrail": true,
        "HomeRegion": "us-east-1",
        "TrailARN": format!("arn:aws:cloudtrail:us-east-1:{owner}:trail/{name}"),
        "LogFileValidationEnabled": true,
        "KmsKeyId": format!("arn:aws:kms:us-east-1:{owner}:key/1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d"),
        "HasCustomEventSelectors": false,
        "HasInsightSelectors": false,
        "IsOrganizationTrail": organization,
    })
}

pub(super) fn account_summary(mfa: bool, access_keys: bool, password: bool) -> Value {
    json!({ "SummaryMap": {
        "AccountMFAEnabled": u8::from(mfa),
        "AccountAccessKeysPresent": u8::from(access_keys),
        "AccountPasswordPresent": u8::from(password),
        "AccountSigningCertificatesPresent": 0,
        "Users": 0,
        "UsersQuota": 5000,
        "Groups": 0,
        "GroupsQuota": 300,
        "MFADevices": u8::from(mfa),
        "MFADevicesInUse": u8::from(mfa),
        "AccessKeysPerUserQuota": 2,
    }})
}

pub(super) fn password_policy(minimum_length: u64, reuse_prevention: Option<u64>) -> Value {
    let mut policy = json!({
        "MinimumPasswordLength": minimum_length,
        "RequireSymbols": true,
        "RequireNumbers": true,
        "RequireUppercaseCharacters": true,
        "RequireLowercaseCharacters": true,
        "AllowUsersToChangePassword": true,
        "ExpirePasswords": false,
    });
    if let Some(remembered) = reuse_prevention {
        policy["PasswordReusePrevention"] = json!(remembered);
    }
    json!({ "PasswordPolicy": policy })
}

pub(super) fn users(account: &str, names: &[&str]) -> Value {
    json!({ "Users": names.iter().map(|name| json!({
        "Path": "/",
        "UserName": name,
        "UserId": format!("AIDADEMO{}", name.to_uppercase().replace('-', "")),
        "Arn": format!("arn:aws:iam::{account}:user/{name}"),
        "CreateDate": "2023-02-10T16:00:00+00:00",
    })).collect::<Vec<_>>() })
}

fn policy(id: &str, name: &str, aws_managed: bool) -> Value {
    let owner = if aws_managed { "aws" } else { MANAGEMENT };
    json!({
        "Id": id,
        "Arn": format!("arn:aws:organizations::{owner}:policy/service_control_policy/{id}"),
        "Name": name,
        "Description": "",
        "Type": "SERVICE_CONTROL_POLICY",
        "AwsManaged": aws_managed,
    })
}

fn default_vpc(account: &str, id: &str) -> Value {
    json!({
        "VpcId": id,
        "OwnerId": account,
        "State": "available",
        "CidrBlock": "172.31.0.0/16",
        "DhcpOptionsId": "dopt-0demo",
        "InstanceTenancy": "default",
        "IsDefault": true,
    })
}

/// A VPC's default security group: as AWS creates it (members may talk to
/// each other, everything may leave) when `open`, else with every rule
/// removed.
pub(super) fn default_security_group(account: &str, id: &str, vpc: &str, open: bool) -> Value {
    let (inbound, outbound) = if open {
        (
            json!([{
                "IpProtocol": "-1",
                "UserIdGroupPairs": [{ "GroupId": id, "UserId": account }],
                "IpRanges": [],
                "Ipv6Ranges": [],
                "PrefixListIds": [],
            }]),
            json!([{
                "IpProtocol": "-1",
                "UserIdGroupPairs": [],
                "IpRanges": [{ "CidrIp": "0.0.0.0/0" }],
                "Ipv6Ranges": [],
                "PrefixListIds": [],
            }]),
        )
    } else {
        (json!([]), json!([]))
    };
    json!({
        "GroupId": id,
        "GroupName": "default",
        "Description": "default VPC security group",
        "OwnerId": account,
        "VpcId": vpc,
        "IpPermissions": inbound,
        "IpPermissionsEgress": outbound,
    })
}
