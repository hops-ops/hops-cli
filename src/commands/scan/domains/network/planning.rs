//! Resource planning pools a Network holds itself.
//!
//! A planning pool is an IPAM pool made from one VPC (its `SourceResource`):
//! it holds the VPC's range, for the subnets of that VPC to take theirs from.
//! The Network package has a place for it next to the VPC,
//! `ipam.resourcePlanning.ipv4` and `.ipv6`, and the Foundation passes that
//! block on as it is (`010-state-foundation-networks.yaml.gotmpl:161`,
//! `500-networks.yaml.gotmpl:55-57`, at df33709).
//!
//! What the package decides by itself there (Network package at f16b2d5,
//! `functions/render`), and so what a pool must be like to be written there:
//! - One pool per family, a child of the pool the VPC takes its own range
//!   from, which has to be stated (`20-ipam-planning-pools.yaml.gotmpl:12`,
//!   `:31`, `:71-78`, `:101`).
//! - The pool, and its CIDR, are managed from the network's own region
//!   (`20:27`, `20:93`, `21-ipam-planning-cidrs.yaml.gotmpl:26`, `:73`), and
//!   the pool's locale is that region too (`20:30`, `:100`). AWS manages a
//!   pool from its IPAM's home region. The pool's `forProvider` could say so,
//!   its CIDR has none: a VPC outside the home region is out.
//! - One CIDR, the whole range of the VPC (`21:29`, `:76`).
//! - Every subnet the layout has takes its range from the planning pool
//!   (`007-state-network-subnets.yaml.gotmpl:142-147`). The listed form
//!   states no pool for its subnets, and is left out here. So planning pools
//!   are only ever written where the network is in the layout form, which is
//!   mostly the Foundation's networks (`mod.rs`, "Where a VPC is written").
//! - A public IPv6 pool is given an AWS service and a public IP source
//!   (`20:95-98`), so it must have both.
//!
//! A planning pool that is not like that stays in the IPAM package's hands: a
//! child pool like any other, with `sourceResource` stated (`ipam.rs`). So
//! does one with child pools of its own, which could not name it there.
//!
//! The CIDR's external name, `cidrExternalName`, is `<cidr>_<pool id>`. The
//! provider takes it as the Terraform id (`config/externalname.go:1408` of
//! provider-upjet-aws v2.11.0, `config.IdentifierFromProvider`), which
//! `internal/service/ec2/vpc_ipam_pool_cidr.go` of upbound/
//! terraform-provider-aws at 582d6d5ef287 joins with `_` (`:230-237`) and
//! takes apart again, refusing any other form (`:239-247`). Its read looks the
//! CIDR up by the two parts and reports the CIDR as AWS spells it and the
//! pool id from the name (`:148-175`). `cidr` is `ForceNew`, so the range in
//! the name and the one the package states have to be the same text.

use super::layout::{Form, Ipv4, Ipv6, Plan};
use super::pools::Pools;
use super::{RegionScan, Vpc};
use crate::commands::scan::core::{observe_only, MapCtx};
use crate::commands::scan::domains::ipam;
use serde_json::{json, Value};

pub struct Planning<'a> {
    ipam: &'a ipam::Ipam,
    /// Name of the ProviderConfig that reaches the IPAM's account.
    provider_config: String,
    /// `ipv4` or `ipv6`, the pool, and the VPC's range in it.
    pub pools: Vec<(&'static str, &'a ipam::Pool, &'a str)>,
}

impl<'a> Planning<'a> {
    /// The planning pools of `vpc` that its network, `plan`, renders as they
    /// are. `None` when there are none.
    pub fn of(
        out: &MapCtx,
        scan: &RegionScan,
        vpc: &'a Vpc,
        plan: &Plan,
        pools: &Pools<'a>,
    ) -> Option<Self> {
        let Form::Layout {
            subnet_ipv4_pool,
            subnet_ipv6_pool,
            ..
        } = &plan.form
        else {
            return None;
        };
        // Family, the pool the VPC's range is from, that range, the pool the
        // subnets' ranges are from, and whether these are public addresses.
        let mut families = Vec::new();
        if let Ipv4::Pool { pool, .. } = &plan.ipv4 {
            families.push((
                "ipv4",
                pool,
                vpc.cidr.as_str(),
                subnet_ipv4_pool.as_ref(),
                false,
            ));
        }
        if let (Ipv6::Pool { pool, public, .. }, Some(block)) = (&plan.ipv6, vpc.ipv6.first()) {
            let subnets = subnet_ipv6_pool.as_ref().map(|(pool, _)| pool);
            families.push(("ipv6", pool, block.cidr.as_str(), subnets, *public));
        }

        // One provider config for both families, so both from one IPAM.
        pools
            .ipam
            .ipams
            .iter()
            .filter(|ipam| ipam.region == scan.region)
            .find_map(|ipam| {
                let known = ipam.pools.as_deref().unwrap_or_default();
                let is_held = |pool: &ipam::Pool,
                               family: &str,
                               source: &str,
                               cidr: &str,
                               subnets: Option<&String>,
                               public: bool| {
                    pool.source_resource.as_ref().is_some_and(|of| {
                        of.kind == "vpc"
                            && of.id == vpc.id
                            && of.region == scan.region
                            && of.owner == vpc.owner_id
                    }) && pool.address_family == family
                        && pool.source_pool_id.as_deref() == Some(source)
                        && pool.locale.as_deref() == Some(scan.region.as_str())
                        && !pool.state.starts_with("delete")
                        && pool.provisioned() == [cidr]
                        && (plan.zones.is_empty() || subnets == Some(&pool.id))
                        && (!public
                            || (pool.public_ip_source.is_some() && pool.aws_service.is_some()))
                        && !known
                            .iter()
                            .any(|child| child.source_pool_id.as_ref() == Some(&pool.id))
                };
                let held: Vec<_> = families
                    .iter()
                    .filter_map(|(family, source, cidr, subnets, public)| {
                        let pool = known
                            .iter()
                            .find(|pool| is_held(pool, family, source, cidr, *subnets, *public))?;
                        Some((*family, pool, *cidr))
                    })
                    .collect();
                let provider_config = out.provider_config_for(&ipam.account)?;
                (!held.is_empty()).then_some(Self {
                    ipam,
                    provider_config,
                    pools: held,
                })
            })
    }

    /// `ipam.resourcePlanning` of the network.
    pub fn spec(&self) -> Value {
        let mut spec = json!({
            "providerConfigRef": { "name": self.provider_config, "kind": "ProviderConfig" },
            "managementPolicies": observe_only(),
        });
        for (family, pool, cidr) in &self.pools {
            spec[*family] = ipam::planning_entry(pool, cidr);
        }
        spec
    }

    /// Accounts for the pools and their CIDRs: `xr` adopts them, at `path`.
    pub fn enter(&self, out: &mut MapCtx, xr: &str, path: &str) {
        for (family, pool, cidr) in &self.pools {
            ipam::enter_planning(out, self.ipam, pool, cidr, xr, &format!("{path}.{family}"));
        }
    }
}
