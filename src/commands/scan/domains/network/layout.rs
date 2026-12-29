//! Does a live VPC have a shape the Network package renders?
//!
//! The package has two forms. The *layout* form (`subnetLayout`) computes the
//! subnets, and is the only one a Foundation network can ask for. The *listed*
//! form (an explicit `subnets` list) takes each subnet as written, and only a
//! Network of its own can use it. A VPC is tried against the layout first.
//!
//! What the layout form renders, read from the released Network package
//! (`xrs/aws/network` at `origin/main`, `functions/render`; the file each rule
//! comes from is named with it). `i` is the position of a zone in the zone
//! letters sorted alphabetically, `o1.o2` the first two octets of the VPC
//! range:
//!
//! 1. One VPC with DNS support and DNS hostnames on. The template merges the
//!    spec *under* `true` defaults, so neither can be turned off (000, 10).
//!    Its IPv4 range is either written out (`vpc.cidr`) or taken from an IPAM
//!    pool (`ipam.ipv4`: the VPC then states the pool and a netmask length,
//!    never the range) (005, 10).
//! 2. In every zone one public and one private subnet. Neither tier can be
//!    turned off: `enabled | default true` turns `false` back into `true`
//!    (000). An empty zone list falls back to a, b, c.
//! 3. A zone is the region name plus the letter given (`printf "%s%s"`, 007).
//! 4. Public subnet `i` is `o1.o2.<i>.0/<public netmask>`, private subnet `i`
//!    is `o1.o2.<16*(i+1)>.0/<private netmask>`, computed from the VPC range
//!    whether that was written out or came from a pool. Only the netmask
//!    lengths are free, and one length holds for the whole tier. Or, with
//!    `subnetLayout.ipv4PoolId`, every subnet takes a range of its tier's
//!    netmask length from that one pool and nothing is computed (007, 50).
//! 5. Public subnets map a public IP on launch, private ones do not (007, 50).
//! 6. The VPC's IPv6 range is Amazon-provided (`vpc.ipv6.amazonProvided`) or
//!    comes from an IPAM pool. For a pool a Foundation network can only say
//!    `ipam.ipv6Ula`, the private kind; the Network package also knows
//!    `ipam.ipv6Gua`, but the Foundation does not pass it on. Subnets:
//!    - Amazon-provided: public subnet `i` gets the VPC's /64 number `i`,
//!      private subnet `i` number `i + zones`; both assign IPv6 on creation.
//!    - Private range from a pool: public subnets get no IPv6 range and do
//!      not assign; private subnet `i` gets /64 number `i` and assigns.
//!    - With `subnetLayout.ipv6PoolId`, whatever the VPC's kind: every subnet
//!      takes a range of `subnetLayout.ipv6NetmaskLength` from that pool and
//!      assigns.
//!    - Subnets that take IPv4 from a pool and name no IPv6 pool get no IPv6
//!      range at all (007, 50).
//! 7. One internet gateway, always, since there are always public subnets (008, 60).
//! 8. One public route table with `0.0.0.0/0` to the internet gateway, and
//!    `::/0` to it as well when the VPC has IPv6. Every public subnet is
//!    associated with it explicitly (60, 80).
//! 9. One private route table per zone, each private subnet associated with
//!    its zone's table explicitly (008, 80).
//! 10. With an IPv6 range of any kind on the VPC: one egress-only internet
//!     gateway, and `::/0` to it in every private route table. Without: none
//!     (008, 61).
//! 11. NAT is off, or `SingleAz` (one public NAT gateway with one elastic IP
//!     in a public subnet, every private route table sending `0.0.0.0/0` to
//!     it; it sits in the first zone unless `nat.singleAzSuffix` names
//!     another, and `nat.additionalAzSuffixes` adds gateways in other zones
//!     that no route table uses), or `HighlyAvailable` (one per zone, each
//!     private route table using its own zone's gateway) (008, 70).
//! 12. External names exist for the VPC, each subnet (`public-a`), each route
//!     table (`public`, `private-a`), each association (`public-a`), the two
//!     gateways, and each NAT gateway and elastic IP by zone letter. There are
//!     none for routes, the transit gateway attachment or the flow log.
//!
//! A VPC fits the layout when its subnets fill exactly those slots. NAT
//! gateways that do not match rule 11 do not stop the VPC from fitting: the
//! network is written with NAT off, which renders none, and the gateways are
//! reported one by one.
//!
//! What the listed form renders instead. It is chosen by a written-out
//! `vpc.cidr` together with a non-empty `subnets` list; `ipam.ipv4` always
//! means the layout (005). Rules 1, 3, 5 and 12 hold as they are, and:
//!
//! - L1. One subnet per item, with the IPv4 range, zone and tier (`public`)
//!   the item gives; an item without a range renders nothing. Zones need not
//!   hold both tiers, and a tier may be missing altogether (007, 50).
//! - L2. A listed subnet never gets an IPv6 range and never assigns IPv6
//!   addresses on creation, whatever range the VPC has: the item's `ipv6`
//!   block is accepted and then read by no template (007 builds the subnet
//!   without `ipv6CidrBlock`; 50 renders IPv6 only from that).
//! - L3. The VPC's own IPv6 range is as in rule 6, and here `ipam.ipv6Gua`
//!   can be said as well (10).
//! - L4. With a public subnet: one internet gateway and the public route
//!   table of rule 8. Without: neither (008, 60, 80).
//! - L5. One private route table per zone that has a private subnet (rule 9);
//!   with an IPv6 range and a private subnet, the egress-only gateway of rule
//!   10 (008, 61).
//! - L6. NAT as in rule 11, and only with both tiers present. Gateways go in
//!   public subnets, so `HighlyAvailable` is one per zone that has a public
//!   subnet; the private route table of a zone without one then gets no NAT
//!   route. "The first zone" is the first of all zones, public subnet or not
//!   (008, 70).
//! - L7. A subnet's external name is on its item. A route table association
//!   is still imported under `<tier>-<zone>`, so two subnets of one tier in
//!   one zone would be handed the same association: the list holds one subnet
//!   per tier and zone when it imports (80).
//! - L8. The item's name is used bare for the subnet resource and its `Name`
//!   tag, with no network name in front (007, 50). The scan writes
//!   `<network>-<tier>-<zone>`, which is what the layout would call it.
//!
//! IPv4 ranges from an IPAM pool are written out in the listed form (it has
//! no other way). That plans no change: EC2 does not report the pool of an
//! IPv4 range and the provider does not read it back, so a stated range
//! describes the live VPC or subnet exactly; the pool keeps its allocation.

use super::pools::{Holder, Pools, Source};
use super::{Gateway, NatGateway, RegionScan, RouteTable, Subnet, Vpc};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;

const ANY_IPV4: &str = "0.0.0.0/0";
const ANY_IPV6: &str = "::/0";
/// What `describe-vpcs` gives as the `Ipv6Pool` of a range from an IPAM pool,
/// whichever pool that is.
const IPAM_MANAGED: &str = "IPAM Managed";

/// A VPC with the pieces that belong to it.
pub struct Bundle<'a> {
    /// The account the VPC and its pieces are in.
    pub account: &'a str,
    pub vpc: &'a Vpc,
    pub subnets: Vec<&'a Subnet>,
    pub route_tables: Vec<&'a RouteTable>,
    pub igws: Vec<&'a Gateway>,
    pub eigws: Vec<&'a Gateway>,
    pub nats: Vec<&'a NatGateway>,
}

impl<'a> Bundle<'a> {
    pub fn of(scan: &'a RegionScan, vpc: &'a Vpc) -> Self {
        let attached = |gateway: &&Gateway| gateway.vpc_ids.contains(&vpc.id);
        Self {
            account: &scan.account,
            vpc,
            subnets: scan.subnets.iter().filter(|subnet| subnet.vpc_id == vpc.id).collect(),
            route_tables: scan.route_tables.iter().filter(|table| table.vpc_id == vpc.id).collect(),
            igws: scan.internet_gateways.iter().filter(attached).collect(),
            eigws: scan.egress_only_gateways.iter().filter(attached).collect(),
            nats: scan.nat_gateways.iter().filter(|nat| nat.vpc_id == vpc.id).collect(),
        }
    }
}

/// A subnet in its place in the layout.
pub struct Slot<'a> {
    pub subnet: &'a Subnet,
    pub table: &'a RouteTable,
    /// Id of the association between the two.
    pub association: &'a str,
}

pub enum Nat<'a> {
    /// The VPC has no NAT gateways.
    Off,
    /// It has NAT gateways, but not arranged the way the layout arranges them.
    Unplaced(String),
    Placed {
        strategy: &'static str,
        /// `SingleAz` only: the zone whose NAT gateway every private route
        /// table uses.
        single: Option<String>,
        /// Zone letter -> the NAT gateway in that zone's public subnet.
        by_zone: BTreeMap<String, &'a NatGateway>,
    },
}

/// Where the VPC's IPv4 range comes from, as a network states it.
pub enum Ipv4 {
    /// Written out as `vpc.cidr`.
    Stated,
    /// Taken from an IPAM pool, `netmask` bits long.
    Pool { pool: String, netmask: u8 },
}

/// Where the VPC's IPv6 range comes from, as a network states it.
pub enum Ipv6 {
    None,
    Amazon,
    /// A range taken from an IPAM pool, `netmask` bits long. `public` when the
    /// pool is in the public scope (`ipam.ipv6Gua`, not `ipam.ipv6Ula`).
    Pool { pool: String, netmask: u8, public: bool },
}

/// Which of the package's two forms holds the VPC.
pub enum Form {
    /// `subnetLayout`: one netmask length per tier, ranges computed.
    Layout {
        public_netmask: u8,
        private_netmask: u8,
        /// The IPAM pool every subnet takes its IPv4 range from. `None` when
        /// the ranges are the ones computed from the VPC range.
        subnet_ipv4_pool: Option<String>,
        /// The IPAM pool every subnet takes its IPv6 range from, and how long
        /// those ranges are.
        subnet_ipv6_pool: Option<(String, u8)>,
    },
    /// An explicit `subnets` list.
    Listed,
}

/// How a live VPC fills a Network.
pub struct Plan<'a> {
    pub form: Form,
    /// Letters of every zone that holds a subnet, sorted.
    pub zones: Vec<String>,
    /// Zone letter -> slot. The layout form has both tiers in every zone.
    pub public: BTreeMap<String, Slot<'a>>,
    pub private: BTreeMap<String, Slot<'a>>,
    pub ipv4: Ipv4,
    pub ipv6: Ipv6,
    /// Present exactly when there is a public subnet.
    pub igw: Option<&'a Gateway>,
    /// Present exactly when the VPC has an IPv6 range and a private subnet.
    pub eigw: Option<&'a Gateway>,
    pub nat: Nat<'a>,
}

impl<'a> Plan<'a> {
    /// Every subnet slot with its tier (`public`, `private`) and zone letter.
    pub fn slots(&self) -> Vec<(&'static str, &str, &Slot<'a>)> {
        let public = self.public.iter().map(|(zone, slot)| ("public", zone.as_str(), slot));
        let private = self.private.iter().map(|(zone, slot)| ("private", zone.as_str(), slot));
        public.chain(private).collect()
    }

    /// Every route table under its external-name key (`public`, `private-a`).
    pub fn tables(&self) -> Vec<(String, &'a RouteTable)> {
        let public = self.public.values().next().map(|slot| ("public".to_string(), slot.table));
        let private = self
            .private
            .iter()
            .map(|(zone, slot)| (format!("private-{zone}"), slot.table));
        public.into_iter().chain(private).collect()
    }

    pub fn table_key(&self, id: &str) -> Option<String> {
        self.tables().into_iter().find(|(_, table)| table.id == id).map(|(key, _)| key)
    }

    /// The routes the package renders into a route table: (destination, target).
    pub fn routes(&self, table_key: &str) -> Vec<(String, String)> {
        let mut routes = Vec::new();
        match table_key.strip_prefix("private-") {
            None => {
                if let Some(igw) = self.igw {
                    routes.push((ANY_IPV4.to_string(), igw.id.clone()));
                    if !matches!(self.ipv6, Ipv6::None) {
                        routes.push((ANY_IPV6.to_string(), igw.id.clone()));
                    }
                }
            }
            Some(zone) => {
                if let Nat::Placed { single, by_zone, .. } = &self.nat {
                    if let Some(nat) = by_zone.get(single.as_deref().unwrap_or(zone)) {
                        routes.push((ANY_IPV4.to_string(), nat.id.clone()));
                    }
                }
                if let Some(eigw) = self.eigw {
                    routes.push((ANY_IPV6.to_string(), eigw.id.clone()));
                }
            }
        }
        routes
    }
}

fn target<'t>(table: &'t RouteTable, destination: &str) -> Option<&'t str> {
    table
        .routes
        .iter()
        .find(|route| route.destination == destination)
        .map(|route| route.target.as_str())
}

/// The letter of a zone name: `us-east-1a` in `us-east-1` is `a`. Local and
/// wavelength zones (`us-west-2-lax-1a`) have none.
fn zone_letter(region: &str, zone: &str) -> Option<String> {
    let letter = zone.strip_prefix(region)?;
    (letter.len() == 1 && letter.chars().all(|ch| ch.is_ascii_lowercase())).then(|| letter.to_string())
}

fn netmask(cidr: &str) -> Option<u8> {
    cidr.rsplit_once('/')?.1.parse().ok()
}

/// The IPv4 range the layout gives a subnet (rule 4), built on the text of the
/// VPC range exactly as the template builds it.
fn layout_cidr(vpc_cidr: &str, third_octet: usize, netmask: u8) -> Option<String> {
    let mut octets = vpc_cidr.split('/').next()?.split('.');
    let (first, second) = (octets.next()?, octets.next()?);
    Some(format!("{first}.{second}.{third_octet}.0/{netmask}"))
}

/// The /64 the layout gives subnet number `index` of a VPC's IPv6 range
/// (rule 6), built on the text exactly as the template builds it: the last two
/// hex digits of the fourth group are replaced by the index.
fn layout_ipv6(vpc_cidr: &str, index: usize) -> Option<String> {
    let base = vpc_cidr.split('/').next()?;
    let groups: Vec<&str> = base.strip_suffix("::").unwrap_or(base).split(':').collect();
    let group = |n: usize| groups.get(n).copied().unwrap_or_default();
    let fourth = group(3);
    let fourth = if fourth.len() > 2 {
        format!("{}{index:02x}", fourth.get(..fourth.len() - 2)?)
    } else {
        format!("{index:x}")
    };
    Some(format!("{}:{}:{}:{fourth}::/64", group(0), group(1), group(2)))
}

/// IPv6 ranges are compared by value: AWS and the template may write the same
/// range differently (`...:0::/64` and `...::/64`). That happens for the first
/// /64 of a VPC range whose fourth group is zero (`fd00:1:2::/56`), which is
/// what the first /56 handed out by an IPAM pool often looks like. The subnet
/// is the one the package renders, so the VPC fits; whether the provider then
/// sees the two spellings as a difference is the package's to settle (it
/// compares the text), and is listed with the package gaps.
fn ipv6_range(text: &str) -> Option<(Ipv6Addr, u8)> {
    let (address, length) = text.split_once('/')?;
    Some((address.parse().ok()?, length.parse().ok()?))
}

/// The pool that lists this range for this resource, if a scanned one does.
fn source<'p>(pools: &Pools<'p>, bundle: &Bundle, region: &str, kind: &str, id: &str, cidr: &str) -> Option<Source<'p>> {
    pools.source(&Holder {
        kind,
        id,
        account: bundle.account,
        region,
        cidr,
    })
}

type Slots<'a> = BTreeMap<String, Slot<'a>>;

/// Decides whether the VPC fits, and in which form. `Err` is the reason,
/// written for its owner and phrased to follow the VPC's id ("vpc-1 has ...").
pub fn classify<'a>(region: &str, bundle: &Bundle<'a>, pools: &Pools) -> Result<Plan<'a>, String> {
    let vpc = bundle.vpc;

    // Rule 1.
    match (vpc.dns_support, vpc.dns_hostnames) {
        (Some(true), Some(true)) => {}
        (None, _) | (_, None) => {
            return Err("the scan could not read its DNS settings, and a Network always turns DNS support and DNS hostnames on".to_string());
        }
        (support, _) => {
            let which = if support == Some(false) { "DNS support" } else { "DNS hostnames" };
            return Err(format!(
                "has {which} turned off; a Network always turns DNS support and DNS hostnames on"
            ));
        }
    }

    // Rule 1: a range a pool lists is stated as that pool and its length.
    let ipv4 = match source(pools, bundle, region, "vpc", &vpc.id, &vpc.cidr) {
        Some(found) => Ipv4::Pool {
            pool: found.pool.id.clone(),
            netmask: netmask(&vpc.cidr)
                .ok_or_else(|| format!("has an IPv4 range ({}) the scan cannot make sense of", vpc.cidr))?,
        },
        None => Ipv4::Stated,
    };

    // Rule 6, L3.
    let names_its_pool = "a Network names the pool it takes its range from";
    let ipv6 = match vpc.ipv6.as_slice() {
        [] => Ipv6::None,
        [block] if block.pool.eq_ignore_ascii_case("amazon") => Ipv6::Amazon,
        [block] if block.pool.eq_ignore_ascii_case(IPAM_MANAGED) => {
            match source(pools, bundle, region, "vpc", &vpc.id, &block.cidr) {
                Some(found) => Ipv6::Pool {
                    pool: found.pool.id.clone(),
                    netmask: netmask(&block.cidr)
                        .ok_or_else(|| format!("has an IPv6 range ({}) the scan cannot make sense of", block.cidr))?,
                    public: found.public,
                },
                None if !pools.scanned => {
                    return Err(format!(
                        "its IPv6 range {} comes from an IPAM pool, and which pool is unknown because IPAM was not scanned (--only left it out); {names_its_pool}",
                        block.cidr
                    ));
                }
                None => {
                    let unread = pools.unread(region);
                    return Err(if unread.is_empty() {
                        format!(
                            "its IPv6 range {} comes from an IPAM pool, but no IPAM pool this scan read lists it, so the pool belongs to an IPAM outside the scan (owned by an account, or homed in a region, that was not scanned); {names_its_pool}",
                            block.cidr
                        )
                    } else {
                        format!(
                            "its IPv6 range {} comes from an IPAM pool, and the scan could not read what {} gave out, so it cannot tell which pool; {names_its_pool}",
                            block.cidr,
                            unread.join(", ")
                        )
                    });
                }
            }
        }
        [block] => {
            return Err(format!(
                "its IPv6 range {} comes from address pool \"{}\", which is neither Amazon's nor an IPAM pool; a Network takes its IPv6 range from one of those two",
                block.cidr, block.pool
            ));
        }
        blocks => {
            return Err(format!("has {} IPv6 ranges; a Network holds one", blocks.len()));
        }
    };
    let dual_stack = !matches!(ipv6, Ipv6::None);

    // With no subnet listed a Network is in the layout form, which has some.
    if bundle.subnets.is_empty() {
        return Err("has no subnets; a Network always has some: with none listed it lays out a public and a private subnet in each of its zones".to_string());
    }

    // Rules 3, 8, 9: put every subnet in a slot. A subnet is public when its
    // route table sends 0.0.0.0/0 to an internet gateway.
    let mut public: BTreeMap<String, Vec<Slot<'a>>> = BTreeMap::new();
    let mut private: BTreeMap<String, Vec<Slot<'a>>> = BTreeMap::new();
    for subnet in bundle.subnets.iter().copied() {
        let zone = zone_letter(region, &subnet.zone).ok_or_else(|| {
            format!(
                "subnet {} is in zone \"{}\", which is not a lettered availability zone of {region}; the scan only places subnets in those",
                subnet.id, subnet.zone
            )
        })?;
        let (table, association) = bundle
            .route_tables
            .iter()
            .copied()
            .find_map(|table| {
                table
                    .associations
                    .iter()
                    .find(|association| association.subnet_id.as_deref() == Some(subnet.id.as_str()))
                    .map(|association| (table, association.id.as_str()))
            })
            .ok_or_else(|| {
                format!(
                    "subnet {} has no route table association of its own (it follows the VPC's main route table); a Network associates every subnet with a route table explicitly",
                    subnet.id
                )
            })?;
        let slot = Slot { subnet, table, association };
        let tier = if target(table, ANY_IPV4).is_some_and(|target| target.starts_with("igw-")) {
            &mut public
        } else {
            &mut private
        };
        tier.entry(zone).or_default().push(slot);
    }

    // Rule 2, L7.
    let single = |tier: &str, slots: BTreeMap<String, Vec<Slot<'a>>>| {
        let mut one_each = BTreeMap::new();
        for (zone, mut slots) in slots {
            if slots.len() > 1 {
                return Err(format!(
                    "has {} subnets in {region}{zone} that are {} {tier}; a Network holds one {tier} subnet per zone: its layout has one, and of an explicit subnets list it can import only one route table association per tier and zone (routeTables.associationExternalNames.{tier}-{zone})",
                    slots.len(),
                    if slots.len() == 2 { "both" } else { "all" }
                ));
            }
            one_each.extend(slots.pop().map(|slot| (zone, slot)));
        }
        Ok(one_each)
    };
    let public: Slots<'a> = single("public", public)?;
    let private: Slots<'a> = single("private", private)?;

    // Rule 8, L4.
    let public_table = public.values().next().map(|slot| slot.table);
    let public_tables: Vec<&str> = {
        let mut ids: Vec<&str> = public.values().map(|slot| slot.table.id.as_str()).collect();
        ids.sort();
        ids.dedup();
        ids
    };
    if public_tables.len() > 1 {
        return Err(format!(
            "its public subnets use {} route tables ({}); a Network holds one public route table for all of them",
            public_tables.len(),
            public_tables.join(", ")
        ));
    }
    // Rule 9, L5.
    let mut private_tables: BTreeMap<&str, &str> = BTreeMap::new();
    for (zone, slot) in &private {
        if let Some(other) = private_tables.insert(slot.table.id.as_str(), zone.as_str()) {
            return Err(format!(
                "the private subnets in {region}{other} and {region}{zone} share route table {}; a Network holds one private route table per zone",
                slot.table.id
            ));
        }
    }

    // Rule 5.
    if let Some(slot) = public.values().find(|slot| !slot.subnet.map_public_ip) {
        return Err(format!(
            "public subnet {} does not give instances a public IP on launch; a Network turns that on for every public subnet",
            slot.subnet.id
        ));
    }
    if let Some(slot) = private.values().find(|slot| slot.subnet.map_public_ip) {
        return Err(format!(
            "private subnet {} gives instances a public IP on launch; a Network turns that off for every private subnet",
            slot.subnet.id
        ));
    }

    // Rules 7 and 8, L4. A public table routes to an internet gateway by definition.
    let igw = match public_table {
        None => None,
        Some(table) => {
            let id = target(table, ANY_IPV4).unwrap_or_default();
            let igw = bundle.igws.iter().copied().find(|igw| igw.id == id).ok_or_else(|| {
                format!(
                    "its public route table {} routes to internet gateway {id}, which is not attached to this VPC",
                    table.id
                )
            })?;
            if dual_stack && target(table, ANY_IPV6) != Some(id) {
                return Err(format!(
                    "has an IPv6 range, but its public route table {} does not send ::/0 to the internet gateway; a Network always adds that route",
                    table.id
                ));
            }
            Some(igw)
        }
    };

    // Rule 10, L5.
    let mut eigw = None;
    if dual_stack {
        for (zone, slot) in &private {
            let found = target(slot.table, ANY_IPV6)
                .and_then(|id| bundle.eigws.iter().copied().find(|eigw| eigw.id == id));
            match (found, eigw) {
                (Some(found), None) => eigw = Some(found),
                (Some(found), Some(first)) if found.id == first.id => {}
                (Some(_), Some(_)) => {
                    return Err("its private route tables use more than one egress-only internet gateway; a Network has one".to_string());
                }
                (None, _) => {
                    return Err(format!(
                        "has an IPv6 range, but the private route table in {region}{zone} ({}) does not send ::/0 to an egress-only internet gateway of this VPC; a Network always adds that route",
                        slot.table.id
                    ));
                }
            }
        }
    }

    let form = match layout_form(region, bundle, pools, &public, &private, &ipv6) {
        Ok(form) => form,
        Err(layout) => match listed_form(&public, &private) {
            Ok(()) => Form::Listed,
            Err(listed) => {
                return Err(format!(
                    "{layout}. A Network with an explicit subnets list cannot hold this VPC either: {listed}"
                ));
            }
        },
    };

    let zones: BTreeSet<&String> = public.keys().chain(private.keys()).collect();
    let mut plan = Plan {
        form,
        zones: zones.into_iter().cloned().collect(),
        public,
        private,
        ipv4,
        ipv6,
        igw,
        eigw,
        nat: Nat::Off,
    };
    plan.nat = place_nat(region, &plan, &bundle.nats);
    Ok(plan)
}

/// Rules 2, 4 and 6: do the subnets sit where the layout form puts them? Also
/// refuses what a Foundation network, the only user of this form, cannot say.
fn layout_form(
    region: &str,
    bundle: &Bundle,
    pools: &Pools,
    public: &Slots,
    private: &Slots,
    ipv6: &Ipv6,
) -> Result<Form, String> {
    let vpc = bundle.vpc;
    if let Ipv6::Pool { pool, public: true, .. } = ipv6 {
        return Err(format!(
            "its IPv6 range {} is a public one from IPAM pool {pool}. The Network package can take such a range (ipam.ipv6Gua), but a Foundation network passes only ipam.ipv4 and ipam.ipv6Ula on to it",
            vpc.ipv6[0].cidr
        ));
    }

    // Rule 2.
    if public.is_empty() {
        return Err("has only private subnets (none routes 0.0.0.0/0 to an internet gateway); the Network layout always has a public and a private subnet in each of its zones".to_string());
    }
    if private.is_empty() {
        return Err("has only public subnets; the Network layout always has a public and a private subnet in each of its zones".to_string());
    }
    for (has, lacks, zones, others) in [("public", "private", public, private), ("private", "public", private, public)] {
        if let Some(zone) = zones.keys().find(|zone| !others.contains_key(*zone)) {
            return Err(format!(
                "has a {has} subnet but no {lacks} subnet in {region}{zone}; the Network layout holds one public and one private subnet in every zone it uses"
            ));
        }
    }
    let zones: Vec<&String> = public.keys().collect();

    // Rules 4 and 6.
    let netmask_of = |slots: &Slots| {
        let subnet = slots[zones[0]].subnet;
        netmask(&subnet.cidr).ok_or_else(|| format!("subnet {} has no IPv4 range; the Network layout gives every subnet one", subnet.id))
    };
    let public_netmask = netmask_of(public)?;
    let private_netmask = netmask_of(private)?;

    // Subnets take their ranges from a pool all together or not at all.
    let mut ipv4_from: BTreeSet<Option<&str>> = BTreeSet::new();
    let mut ipv6_from: BTreeSet<Option<(&str, u8)>> = BTreeSet::new();
    for subnet in public.values().chain(private.values()).map(|slot| slot.subnet) {
        ipv4_from.insert(
            source(pools, bundle, region, "subnet", &subnet.id, &subnet.cidr).map(|found| found.pool.id.as_str()),
        );
        ipv6_from.insert(match subnet.ipv6_cidrs.as_slice() {
            [] => None,
            [cidr] => source(pools, bundle, region, "subnet", &subnet.id, cidr)
                .map(|found| (found.pool.id.as_str(), netmask(cidr).unwrap_or_default())),
            ranges => {
                return Err(format!(
                    "subnet {} has {} IPv6 ranges; the Network layout gives a subnet one at most",
                    subnet.id,
                    ranges.len()
                ));
            }
        });
    }
    let subnet_ipv4_pool = match (ipv4_from.len(), ipv4_from.first()) {
        (1, Some(pool)) => pool.map(str::to_string),
        _ => {
            return Err("its subnets do not all get their IPv4 range the same way: some take it from an IPAM pool and others do not, or from another pool. The Network layout either computes every subnet's range from the VPC range or takes every one from a single IPAM pool".to_string());
        }
    };
    let subnet_ipv6_pool = match (ipv6_from.len(), ipv6_from.first()) {
        (1, Some(found)) => found.map(|(pool, length)| (pool.to_string(), length)),
        _ => {
            return Err("its subnets do not all get their IPv6 range the same way: some take it from an IPAM pool and others do not, or from another pool, or at another length. The Network layout either computes every subnet's IPv6 range from the VPC's or takes every one, at one length, from a single IPAM pool".to_string());
        }
    };

    for (index, zone) in zones.iter().copied().enumerate() {
        for (tier, slot, third_octet, length, amazon_index) in [
            ("public", &public[zone], index, public_netmask, index),
            ("private", &private[zone], 16 * (index + 1), private_netmask, index + zones.len()),
        ] {
            let subnet = slot.subnet;
            if subnet_ipv4_pool.is_some() {
                if netmask(&subnet.cidr) != Some(length) {
                    return Err(format!(
                        "{tier} subnet {} in {region}{zone} is {}, and the {tier} subnet in {region}{} is a /{length}; subnets that take their range from an IPAM pool all have the one netmask length of their tier",
                        subnet.id,
                        if subnet.cidr.is_empty() { "IPv6-only" } else { &subnet.cidr },
                        zones[0]
                    ));
                }
            } else {
                let wanted = layout_cidr(&vpc.cidr, third_octet, length).unwrap_or_default();
                if subnet.cidr != wanted {
                    return Err(format!(
                        "{tier} subnet {} in {region}{zone} is {}; from the VPC range {} the Network layout computes {wanted} for that subnet, and only the netmask lengths can be chosen",
                        subnet.id,
                        if subnet.cidr.is_empty() { "IPv6-only" } else { &subnet.cidr },
                        vpc.cidr
                    ));
                }
            }

            // Which /64 of the VPC's range the layout computes for this
            // subnet, or why it gives the subnet none.
            let number = if subnet_ipv6_pool.is_some() {
                // The pool chose the range; nothing to compute.
                if !subnet.assign_ipv6 {
                    return Err(format!(
                        "{tier} subnet {} does not assign IPv6 addresses on creation; the Network layout turns that on for a subnet with an IPv6 range",
                        subnet.id
                    ));
                }
                continue;
            } else if subnet_ipv4_pool.is_some() {
                Err("the Network layout gives subnets that take their IPv4 range from an IPAM pool an IPv6 range only from an IPAM pool as well")
            } else {
                match (ipv6, tier) {
                    (Ipv6::None, _) => Err("its VPC has no IPv6 range, and the Network layout then gives no subnet one"),
                    (Ipv6::Amazon, _) => Ok(amazon_index),
                    (Ipv6::Pool { .. }, "public") => Err("the VPC's IPv6 range is a private one from an IPAM pool, and the Network layout then gives only the private subnets an IPv6 range"),
                    (Ipv6::Pool { .. }, _) => Ok(index),
                }
            };
            let number = match number {
                Ok(number) => number,
                Err(why) => {
                    if subnet.ipv6_cidrs.is_empty() && !subnet.assign_ipv6 {
                        continue;
                    }
                    return Err(format!(
                        "{tier} subnet {} in {region}{zone} {}; {why}",
                        subnet.id,
                        match subnet.ipv6_cidrs.first() {
                            Some(cidr) => format!("has IPv6 range {cidr}"),
                            None => "assigns IPv6 addresses on creation".to_string(),
                        }
                    ));
                }
            };
            let wanted = layout_ipv6(&vpc.ipv6[0].cidr, number).unwrap_or_default();
            let fits = match subnet.ipv6_cidrs.as_slice() {
                [live] => ipv6_range(&wanted).is_some() && ipv6_range(live) == ipv6_range(&wanted),
                _ => false,
            };
            if !fits {
                return Err(format!(
                    "{tier} subnet {} in {region}{zone} has IPv6 range {}; from the VPC's IPv6 range {} the Network layout computes {wanted} for that subnet",
                    subnet.id,
                    if subnet.ipv6_cidrs.is_empty() { "none".to_string() } else { subnet.ipv6_cidrs.join(" and ") },
                    vpc.ipv6[0].cidr
                ));
            }
            if !subnet.assign_ipv6 {
                return Err(format!(
                    "{tier} subnet {} does not assign IPv6 addresses on creation; the Network layout turns that on for a subnet with an IPv6 range",
                    subnet.id
                ));
            }
        }
    }

    Ok(Form::Layout {
        public_netmask,
        private_netmask,
        subnet_ipv4_pool,
        subnet_ipv6_pool,
    })
}

/// L1 and L2: can an explicit `subnets` list say each subnet as it is? What
/// the list does not constrain (zones, tiers, ranges) needs no check, and the
/// rest of the listed form is what `classify` checks for both forms.
fn listed_form(public: &Slots, private: &Slots) -> Result<(), String> {
    let tiers = [("public", public), ("private", private)];
    for (tier, slot) in tiers.iter().flat_map(|(tier, slots)| slots.values().map(move |slot| (tier, slot))) {
        let subnet = slot.subnet;
        if subnet.cidr.is_empty() {
            return Err(format!(
                "{tier} subnet {} has no IPv4 range, and a Network renders nothing for a listed subnet without one",
                subnet.id
            ));
        }
        if let Some(cidr) = subnet.ipv6_cidrs.first() {
            return Err(format!(
                "{tier} subnet {} has IPv6 range {cidr}, and a Network gives a listed subnet no IPv6 range (it accepts subnets[].ipv6 and renders nothing from it)",
                subnet.id
            ));
        }
        if subnet.assign_ipv6 {
            return Err(format!(
                "{tier} subnet {} assigns IPv6 addresses on creation, and a Network never turns that on for a listed subnet",
                subnet.id
            ));
        }
    }
    Ok(())
}

/// Rule 11, L6.
fn place_nat<'a>(region: &str, plan: &Plan<'a>, nats: &[&'a NatGateway]) -> Nat<'a> {
    if nats.is_empty() {
        return Nat::Off;
    }
    if plan.private.is_empty() {
        return Nat::Unplaced(
            "the VPC has no private subnet, and a Network only has NAT gateways when it has public and private subnets both"
                .to_string(),
        );
    }
    let mut by_zone: BTreeMap<String, &'a NatGateway> = BTreeMap::new();
    for nat in nats.iter().copied() {
        if nat.state != "available" {
            return Nat::Unplaced(format!("NAT gateway {} is in state \"{}\", not available", nat.id, nat.state));
        }
        if nat.regional {
            return Nat::Unplaced(format!(
                "NAT gateway {} is a regional NAT gateway (one gateway for every zone) and a Network only has NAT gateways that sit in one public subnet",
                nat.id
            ));
        }
        if nat.connectivity != "public" {
            return Nat::Unplaced(format!(
                "NAT gateway {} is a {} NAT gateway and a Network only has public ones",
                nat.id, nat.connectivity
            ));
        }
        if nat.allocation_ids.len() != 1 {
            return Nat::Unplaced(format!(
                "NAT gateway {} has {} elastic IPs and a Network gives each NAT gateway one",
                nat.id,
                nat.allocation_ids.len()
            ));
        }
        let zone = plan
            .public
            .iter()
            .find(|(_, slot)| slot.subnet.id == nat.subnet_id)
            .map(|(zone, _)| zone.clone());
        let Some(zone) = zone else {
            return Nat::Unplaced(format!(
                "NAT gateway {} is not in a public subnet, where a Network puts NAT gateways",
                nat.id
            ));
        };
        if by_zone.insert(zone.clone(), nat).is_some() {
            return Nat::Unplaced(format!(
                "{region}{zone} has more than one NAT gateway and a Network has at most one per zone"
            ));
        }
    }

    let default_route = |zone: &str| target(plan.private[zone].table, ANY_IPV4);
    // One gateway that every private route table uses is SingleAz, wherever it
    // sits; gateways beside it that no route table uses are its "additional"
    // ones. With one zone this is also what HighlyAvailable renders; SingleAz
    // is the default.
    let single = by_zone
        .iter()
        .find(|(_, nat)| plan.private.keys().all(|zone| default_route(zone) == Some(nat.id.as_str())))
        .map(|(zone, _)| zone.clone());
    if single.is_some() {
        return Nat::Placed { strategy: "SingleAz", single, by_zone };
    }
    // HighlyAvailable puts a gateway in every zone with a public subnet. A
    // private route table uses the one in its own zone, and none at all where
    // its zone has no public subnet (only the listed form has such zones).
    let uses_its_own = |zone: &String| match by_zone.get(zone) {
        Some(nat) => default_route(zone) == Some(nat.id.as_str()),
        None => !default_route(zone).is_some_and(|target| target.starts_with("nat-")),
    };
    if by_zone.len() == plan.public.len() && plan.private.keys().all(uses_its_own) {
        return Nat::Placed { strategy: "HighlyAvailable", single: None, by_zone };
    }
    Nat::Unplaced(format!(
        "there {} for {} zone(s), and the private route tables neither all send 0.0.0.0/0 to the same one nor each to the one in their own zone; a Network has either one NAT gateway that every private route table uses or one in every zone, each used by its zone's route table",
        if by_zone.len() == 1 { "is 1 NAT gateway".to_string() } else { format!("are {} NAT gateways", by_zone.len()) },
        plan.zones.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zone_letter_comes_from_the_zone_name() {
        assert_eq!(zone_letter("us-east-1", "us-east-1a").as_deref(), Some("a"));
        assert_eq!(zone_letter("eu-west-1", "eu-west-1c").as_deref(), Some("c"));
        // A zone id, a local zone, another region, nothing at all.
        assert_eq!(zone_letter("us-east-1", "use1-az4"), None);
        assert_eq!(zone_letter("us-west-2", "us-west-2-lax-1a"), None);
        assert_eq!(zone_letter("us-east-1", "us-east-2a"), None);
        assert_eq!(zone_letter("us-east-1", ""), None);
    }

    #[test]
    fn ipv4_ranges_follow_the_template_arithmetic() {
        assert_eq!(layout_cidr("10.20.0.0/16", 0, 24).as_deref(), Some("10.20.0.0/24"));
        assert_eq!(layout_cidr("10.20.0.0/16", 2, 24).as_deref(), Some("10.20.2.0/24"));
        assert_eq!(layout_cidr("10.20.0.0/16", 48, 20).as_deref(), Some("10.20.48.0/20"));
        // The template ignores the third octet of the VPC range.
        assert_eq!(layout_cidr("10.20.64.0/18", 16, 20).as_deref(), Some("10.20.16.0/20"));
        assert_eq!(layout_cidr("", 0, 24), None);
        assert_eq!(netmask("10.20.0.0/24"), Some(24));
        assert_eq!(netmask(""), None);
    }

    #[test]
    fn ipv6_ranges_follow_the_template_arithmetic() {
        assert_eq!(
            layout_ipv6("2600:1f18:abcd:ef00::/56", 4).as_deref(),
            Some("2600:1f18:abcd:ef04::/64")
        );
        // AWS drops leading zeros of a group.
        assert_eq!(layout_ipv6("2600:1f18:abcd:e00::/56", 1).as_deref(), Some("2600:1f18:abcd:e01::/64"));
        // A fourth group of zero is not written at all; the template then
        // writes the index bare, which is the same range AWS writes shorter.
        let first = layout_ipv6("2600:1f18:abcd::/56", 0).unwrap();
        assert_eq!(first, "2600:1f18:abcd:0::/64");
        assert_eq!(ipv6_range(&first), ipv6_range("2600:1f18:abcd::/64"));
        assert_ne!(ipv6_range(&first), ipv6_range("2600:1f18:abcd:1::/64"));
        // Garbage in gives something that is not a range, not a panic.
        assert_eq!(ipv6_range(&layout_ipv6("é:é:é:éé::/56", 0).unwrap_or_default()), None);
        assert_eq!(ipv6_range(&layout_ipv6("", 0).unwrap_or_default()), None);
    }
}
