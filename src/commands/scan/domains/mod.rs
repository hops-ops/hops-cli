//! Scan domains. Each domain owns one slice of AWS: the read-only operations
//! it needs, the inventory it collects, and how that inventory maps onto Hops
//! manifests. A domain lives entirely in its own file or directory.

pub mod ecr;
pub mod eks;
pub mod identity_center;
pub mod ipam;
pub mod network;
pub mod organization;
pub mod security;

use serde::{Deserialize, Serialize};

const CORE_OPERATIONS: &[(&str, &str)] =
    &[("sts", "get-caller-identity"), ("ec2", "describe-regions")];

/// Every AWS operation a scan is able to make. Anything else is refused.
pub fn operations() -> impl Iterator<Item = (&'static str, &'static str)> {
    [
        CORE_OPERATIONS,
        organization::OPERATIONS,
        identity_center::OPERATIONS,
        ipam::OPERATIONS,
        network::OPERATIONS,
        eks::OPERATIONS,
        ecr::OPERATIONS,
        security::OPERATIONS,
        super::cluster::OPERATIONS,
    ]
    .into_iter()
    .flatten()
    .copied()
}

/// The credentials the scan ran with.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Caller {
    pub account: String,
    pub arn: String,
}

/// What a domain is asked to look at.
pub struct Scope<'a> {
    pub caller: &'a Caller,
    pub organization: &'a organization::Inventory,
    /// What the IPAM domain collected, for the network domain, which is read
    /// after it. `None` for every other domain (they are read at the same
    /// time as IPAM), and when IPAM is not scanned at all.
    pub ipam: Option<&'a ipam::Inventory>,
}

impl Scope<'_> {
    /// Ids of the accounts to look inside: every active account of the
    /// organization, or just the caller's account when there is none.
    pub fn accounts(&self) -> Vec<String> {
        if self.organization.present {
            self.organization
                .active_accounts()
                .map(|account| account.id.clone())
                .collect()
        } else {
            vec![self.caller.account.clone()]
        }
    }
}

/// Everything the scan read, in a shape independent of AWS CLI output.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Inventory {
    pub caller: Caller,
    pub organization: organization::Inventory,
    pub identity_center: identity_center::Inventory,
    pub ipam: ipam::Inventory,
    pub network: network::Inventory,
    pub eks: eks::Inventory,
    pub ecr: ecr::Inventory,
    pub security: security::Inventory,
}

/// What a scan covers today, by domain: (what it is, whether it is scanned).
pub fn coverage() -> [(&'static str, bool); 7] {
    [
        (
            "Organization, organizational units, accounts",
            organization::SCANNED,
        ),
        ("IAM Identity Center", identity_center::SCANNED),
        ("IPAM", ipam::SCANNED),
        ("Networks (VPCs, subnets, routing, NAT)", network::SCANNED),
        ("EKS clusters", eks::SCANNED),
        ("ECR pull-through caches", ecr::SCANNED),
        ("Security posture (for the score)", security::SCANNED),
    ]
}
