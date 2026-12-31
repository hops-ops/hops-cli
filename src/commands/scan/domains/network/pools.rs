//! Which IPAM pool a VPC's or a subnet's range came from.
//!
//! `describe-vpcs` never names the pool behind an IPv4 range, and for an IPv6
//! range from IPAM it says only `IPAM Managed`. So the pool is found from the
//! other side: `ec2 get-ipam-pool-allocations` lists what one pool has given
//! out. It is asked in the account that owns the IPAM and in the pool's locale
//! (the CLI reference: "The Region you use should be the IPAM pool locale"),
//! for every pool of a region in which a VPC could be mapped. A pool without a
//! locale gives ranges to other pools only and is not asked.
//!
//! Answer shape, from the CLI reference: `IpamPoolAllocations[]`, each with
//! `Cidr`, `IpamPoolAllocationId`, `Description`, `ResourceId`,
//! `ResourceType`, `ResourceRegion`, `ResourceOwner` and `Tags`. Not checked
//! against a live answer (this code never calls AWS):
//! - That a VPC's allocation carries `ResourceId` (the VPC id),
//!   `ResourceRegion` and `ResourceOwner` (the VPC's account). The reference's
//!   one example is a `custom` allocation, which has neither id nor region.
//!   A key that is missing counts as a match; one that differs does not.
//! - That a subnet which took its range from a pool is listed as
//!   `ResourceType: subnet` under its subnet id.
//! - How `Cidr` is spelled for IPv6. Ranges are compared by value.
//!
//! A pool that imports what it finds (`AutoImport`) also lists VPCs that were
//! created with a range written out by hand. The two cannot be told apart, and
//! need not be: EC2 does not report the pool of an IPv4 range either, so a
//! network that names the pool describes the live VPC just as well.

use crate::commands::scan::aws::AwsCall;
use crate::commands::scan::core::Ctx;
use crate::commands::scan::domains::ipam;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// What one pool gave to VPCs and subnets.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PoolAllocations {
    pub pool_id: String,
    /// The account that owns the pool's IPAM; the read was made there.
    pub account: String,
    /// The pool's locale.
    pub region: String,
    /// `None` when the allocations could not be read.
    pub allocations: Option<Vec<Allocation>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Allocation {
    pub cidr: String,
    /// `vpc` or `subnet`; allocations to anything else are not kept.
    pub resource_type: String,
    pub resource_id: String,
    /// Empty when the answer did not say.
    pub resource_region: String,
    pub resource_owner: String,
}

/// Reads the allocations of every pool whose locale is one of `regions`.
pub fn collect(
    ctx: &Ctx,
    ipam: &ipam::Inventory,
    regions: &BTreeSet<&str>,
) -> Vec<PoolAllocations> {
    let text =
        |value: &serde_json::Value, key: &str| value[key].as_str().unwrap_or_default().to_string();
    let mut asked = Vec::new();
    for owner in &ipam.ipams {
        for pool in owner.pools.iter().flatten() {
            let Some(locale) = pool
                .locale
                .as_deref()
                .filter(|locale| regions.contains(locale))
            else {
                continue;
            };
            // A pool on its way out answers with an error, and gives nothing out.
            if pool.state.starts_with("delete") {
                continue;
            }
            asked.push((owner.account.as_str(), locale, pool.id.as_str()));
        }
    }
    ctx.for_each_parallel(asked, |ctx, (account, locale, pool_id)| {
        let call = AwsCall::new("ec2", "get-ipam-pool-allocations")
            .account(account)
            .region(locale)
            .arg("--ipam-pool-id", pool_id);
        let allocations = ctx.read(call).map(|answer| {
            answer["IpamPoolAllocations"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|item| matches!(item["ResourceType"].as_str(), Some("vpc" | "subnet")))
                .map(|item| Allocation {
                    cidr: text(item, "Cidr"),
                    resource_type: text(item, "ResourceType"),
                    resource_id: text(item, "ResourceId"),
                    resource_region: text(item, "ResourceRegion"),
                    resource_owner: text(item, "ResourceOwner"),
                })
                .collect()
        });
        PoolAllocations {
            pool_id: pool_id.to_string(),
            account: account.to_string(),
            region: locale.to_string(),
            allocations,
        }
    })
}

/// A range by value: AWS may spell the same IPv6 range in more than one way.
fn range(text: &str) -> Option<(IpAddr, u8)> {
    let (address, length) = text.split_once('/')?;
    Some((address.parse().ok()?, length.parse().ok()?))
}

fn same_range(one: &str, other: &str) -> bool {
    match (range(one), range(other)) {
        (Some(one), Some(other)) => one == other,
        _ => !one.is_empty() && one == other,
    }
}

/// One live resource holding one range.
pub struct Holder<'h> {
    /// `vpc` or `subnet`.
    pub kind: &'h str,
    pub id: &'h str,
    pub account: &'h str,
    pub region: &'h str,
    pub cidr: &'h str,
}

/// The pool a range came from.
#[derive(Clone, Copy)]
pub struct Source<'a> {
    pub pool: &'a ipam::Pool,
    /// The pool is in its IPAM's public scope: its ranges are public ones.
    pub public: bool,
}

/// What the scan knows about IPAM pools while it maps networks.
pub struct Pools<'a> {
    /// False when the scan did not read IPAM at all.
    pub scanned: bool,
    pub ipam: &'a ipam::Inventory,
    known: BTreeMap<&'a str, Source<'a>>,
    read: &'a [PoolAllocations],
    /// Pool id -> its name in `Foundation.spec.ipam.pools`, for adopted pools.
    names: BTreeMap<String, String>,
}

impl<'a> Pools<'a> {
    pub fn new(
        scanned: bool,
        ipam: &'a ipam::Inventory,
        read: &'a [PoolAllocations],
        names: BTreeMap<String, String>,
    ) -> Self {
        let mut known = BTreeMap::new();
        for owner in &ipam.ipams {
            for pool in owner.pools.iter().flatten() {
                // An IPAM has exactly one public scope; every other scope is
                // private. The same test the IPAM domain sorts pools by.
                let public =
                    pool.scope_type == "public" || pool.scope_id == owner.public_default_scope_id;
                known.insert(pool.id.as_str(), Source { pool, public });
            }
        }
        Self {
            scanned,
            ipam,
            known,
            read,
            names,
        }
    }

    /// The pool that gave `holder` its range, when a pool the scan read lists it.
    pub fn source(&self, holder: &Holder) -> Option<Source<'a>> {
        let matches = |allocation: &Allocation| {
            allocation.resource_type == holder.kind
                && allocation.resource_id == holder.id
                && (allocation.resource_region.is_empty()
                    || allocation.resource_region == holder.region)
                && (allocation.resource_owner.is_empty()
                    || allocation.resource_owner == holder.account)
                && same_range(&allocation.cidr, holder.cidr)
        };
        self.read
            .iter()
            .filter(|pool| pool.region == holder.region)
            .find(|pool| pool.allocations.iter().flatten().any(matches))
            .and_then(|pool| self.known.get(pool.pool_id.as_str()).copied())
    }

    /// Pools of `region` whose allocations could not be read.
    pub fn unread(&self, region: &str) -> Vec<&'a str> {
        self.read
            .iter()
            .filter(|pool| pool.region == region && pool.allocations.is_none())
            .map(|pool| pool.pool_id.as_str())
            .collect()
    }

    /// How a Foundation network points at a pool: by the name the pool has in
    /// `spec.ipam.pools` when the Foundation holds it, by id when it does not.
    pub fn reference(&self, pool_id: &str) -> (&'static str, String) {
        match self.names.get(pool_id) {
            Some(name) => ("poolRef", name.clone()),
            None => ("poolId", pool_id.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_are_compared_by_value() {
        assert!(same_range("10.4.0.0/16", "10.4.0.0/16"));
        assert!(!same_range("10.4.0.0/16", "10.4.0.0/17"));
        assert!(!same_range("10.4.0.0/16", "10.5.0.0/16"));
        // The same IPv6 range, written with and without its zero group.
        assert!(same_range("fd7a:c3e0:1210:0::/56", "fd7a:c3e0:1210::/56"));
        assert!(same_range("FD7A:C3E0:1210::/56", "fd7a:c3e0:1210::/56"));
        assert!(!same_range("fd7a:c3e0:1210::/56", "fd7a:c3e0:1210::/64"));
        // Nothing equals nothing.
        assert!(!same_range("", ""));
        assert!(!same_range("garbage", "10.4.0.0/16"));
    }
}
