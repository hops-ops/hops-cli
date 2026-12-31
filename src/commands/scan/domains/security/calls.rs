//! Every AWS call the security domain makes, in one place, so that `collect`
//! and the made-up answers in `demo` cannot drift apart: an answer is found
//! only when the call matches to the last argument.

use crate::commands::scan::aws::AwsCall;

fn global(service: &str, operation: &str, account: &str) -> AwsCall {
    AwsCall::new(service, operation).account(account)
}

fn regional(service: &str, operation: &str, account: &str, region: &str) -> AwsCall {
    global(service, operation, account).region(region)
}

pub fn account_summary(account: &str) -> AwsCall {
    global("iam", "get-account-summary", account)
}

pub fn password_policy(account: &str) -> AwsCall {
    global("iam", "get-account-password-policy", account)
}

pub fn users(account: &str) -> AwsCall {
    global("iam", "list-users", account)
}

pub fn login_profile(account: &str, user: &str) -> AwsCall {
    global("iam", "get-login-profile", account).arg("--user-name", user)
}

pub fn mfa_devices(account: &str, user: &str) -> AwsCall {
    global("iam", "list-mfa-devices", account).arg("--user-name", user)
}

pub fn access_keys(account: &str, user: &str) -> AwsCall {
    global("iam", "list-access-keys", account).arg("--user-name", user)
}

/// The setting is account-wide; S3 Control still wants a region to ask in.
pub fn public_access_block(account: &str, region: &str) -> AwsCall {
    regional("s3control", "get-public-access-block", account, region).arg("--account-id", account)
}

/// Trails homed in `region`, plus the shadow of every multi-region and
/// organization trail homed elsewhere (the CLI includes shadow trails unless
/// told not to).
pub fn trails(account: &str, region: &str) -> AwsCall {
    regional("cloudtrail", "describe-trails", account, region)
}

pub fn trail_status(account: &str, region: &str, arn: &str) -> AwsCall {
    regional("cloudtrail", "get-trail-status", account, region).arg("--name", arn)
}

pub fn detectors(account: &str, region: &str) -> AwsCall {
    regional("guardduty", "list-detectors", account, region)
}

pub fn detector(account: &str, region: &str, id: &str) -> AwsCall {
    regional("guardduty", "get-detector", account, region).arg("--detector-id", id)
}

pub fn hub(account: &str, region: &str) -> AwsCall {
    regional("securityhub", "describe-hub", account, region)
}

/// With no recorder named, this answers for the customer-managed recorder.
pub fn recorder_status(account: &str, region: &str) -> AwsCall {
    regional(
        "configservice",
        "describe-configuration-recorder-status",
        account,
        region,
    )
}

pub fn analyzers(account: &str, region: &str) -> AwsCall {
    regional("accessanalyzer", "list-analyzers", account, region)
}

pub fn ebs_encryption(account: &str, region: &str) -> AwsCall {
    regional("ec2", "get-ebs-encryption-by-default", account, region)
}

pub fn metadata_defaults(account: &str, region: &str) -> AwsCall {
    regional("ec2", "get-instance-metadata-defaults", account, region)
}

pub fn default_vpcs(account: &str, region: &str) -> AwsCall {
    regional("ec2", "describe-vpcs", account, region)
        .arg("--filters", "Name=is-default,Values=true")
}

/// Every VPC has exactly one security group named `default`, and no other
/// group may take that name.
pub fn default_security_groups(account: &str, region: &str) -> AwsCall {
    regional("ec2", "describe-security-groups", account, region)
        .arg("--filters", "Name=group-name,Values=default")
}

pub fn policies() -> AwsCall {
    AwsCall::new("organizations", "list-policies").arg("--filter", "SERVICE_CONTROL_POLICY")
}

pub fn policy_targets(policy: &str) -> AwsCall {
    AwsCall::new("organizations", "list-targets-for-policy").arg("--policy-id", policy)
}
