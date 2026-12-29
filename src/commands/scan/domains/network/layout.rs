//! Does a live VPC have the shape the Network package's layout renders?
//!
//! What a Foundation network renders, read from `xrs/aws/network/functions/render`
//! (the file each rule comes from is named with it). `i` is the position of a
//! zone in the zone letters sorted alphabetically, `o1.o2` the first two
//! octets of the VPC range:
//!
//! 1. One VPC with DNS support and DNS hostnames on. The template merges the
//!    spec *under* `true` defaults, so neither can be turned off (000, 10).
//! 2. In every zone one public and one private subnet. Neither tier can be
//!    turned off: `enabled | default true` turns `false` back into `true`
//!    (000). An empty zone list falls back to a, b, c.
//! 3. A zone is the region name plus the letter given (`printf "%s%s"`, 007).
//! 4. Public subnet `i` is `o1.o2.<i>.0/<public netmask>`, private subnet `i`
//!    is `o1.o2.<16*(i+1)>.0/<private netmask>`. Only the netmask lengths are
//!    free, and one length holds for the whole tier (007).
//! 5. Public subnets map a public IP on launch, private ones do not (007, 50).
//! 6. With an IPv6 range on the VPC (Amazon-provided is the only kind a
//!    Foundation network can ask for without IPAM), public subnet `i` gets the
//!    VPC's /64 number `i`, private subnet `i` number `i + zones`, and both
//!    assign IPv6 addresses on creation (007, 50).
//! 7. One internet gateway, always, since there are always public subnets (008, 60).
//! 8. One public route table with `0.0.0.0/0` to the internet gateway, and
//!    `::/0` to it as well when the VPC has IPv6. Every public subnet is
//!    associated with it explicitly (60, 80).
//! 9. One private route table per zone, each private subnet associated with
//!    its zone's table explicitly (008, 80).
//! 10. With IPv6: one egress-only internet gateway, and `::/0` to it in every
//!     private route table. Without IPv6: none (008, 61).
//! 11. NAT is off, or `SingleAz` (one public NAT gateway with one elastic IP in
//!     the public subnet of the first zone, every private route table sending
//!     `0.0.0.0/0` to it), or `HighlyAvailable` (the same per zone, each
//!     private route table using its own zone's gateway) (008, 70).
//! 12. External names exist for the VPC, each subnet (`public-a`), each route
//!     table (`public`, `private-a`), each association (`public-a`), the two
//!     gateways, and each NAT gateway and elastic IP by zone letter. There are
//!     none for routes, the transit gateway attachment or the flow log.
//!
//! A VPC fits when its subnets fill exactly those slots. NAT gateways that do
//! not match rule 11 do not stop the VPC from fitting: the network is written
//! with NAT off, which renders none, and the gateways are reported one by one.

use super::{Gateway, NatGateway, RegionScan, RouteTable, Subnet, Vpc};
use std::collections::BTreeMap;
use std::net::Ipv6Addr;

const ANY_IPV4: &str = "0.0.0.0/0";
const ANY_IPV6: &str = "::/0";

/// A VPC with the pieces that belong to it.
pub struct Bundle<'a> {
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
        /// Zone letter -> the NAT gateway in that zone's public subnet.
        by_zone: BTreeMap<String, &'a NatGateway>,
    },
}

/// How a live VPC fills the layout.
pub struct Plan<'a> {
    /// Zone letters, sorted.
    pub zones: Vec<String>,
    /// Zone letter -> slot.
    pub public: BTreeMap<String, Slot<'a>>,
    pub private: BTreeMap<String, Slot<'a>>,
    pub public_netmask: u8,
    pub private_netmask: u8,
    pub igw: &'a Gateway,
    /// Present exactly when the VPC has an IPv6 range.
    pub eigw: Option<&'a Gateway>,
    pub nat: Nat<'a>,
}

impl<'a> Plan<'a> {
    /// Every subnet slot under its external-name key (`public-a`, `private-b`).
    pub fn slots(&self) -> Vec<(String, &Slot<'a>)> {
        let public = self.public.iter().map(|(zone, slot)| (format!("public-{zone}"), slot));
        let private = self.private.iter().map(|(zone, slot)| (format!("private-{zone}"), slot));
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

    /// The routes the layout renders into a route table: (destination, target).
    pub fn routes(&self, table_key: &str) -> Vec<(String, String)> {
        let mut routes = Vec::new();
        match table_key.strip_prefix("private-") {
            None => {
                routes.push((ANY_IPV4.to_string(), self.igw.id.clone()));
                if self.eigw.is_some() {
                    routes.push((ANY_IPV6.to_string(), self.igw.id.clone()));
                }
            }
            Some(zone) => {
                if let Nat::Placed { strategy, by_zone } = &self.nat {
                    let zone = if *strategy == "SingleAz" { self.zones[0].as_str() } else { zone };
                    if let Some(nat) = by_zone.get(zone) {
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
/// range differently (`...:0::/64` and `...::/64`).
fn ipv6_range(text: &str) -> Option<(Ipv6Addr, u8)> {
    let (address, length) = text.split_once('/')?;
    Some((address.parse().ok()?, length.parse().ok()?))
}

/// Decides whether the VPC fits. `Err` is the reason, written for its owner
/// and phrased to follow the VPC's id ("vpc-1 has ...").
pub fn classify<'a>(region: &str, bundle: &Bundle<'a>) -> Result<Plan<'a>, String> {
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

    let dual_stack = match vpc.ipv6.as_slice() {
        [] => false,
        [block] if block.pool.eq_ignore_ascii_case("amazon") => true,
        [block] => {
            return Err(format!(
                "its IPv6 range {} comes from pool \"{}\"; this scan only maps Amazon-provided IPv6 ranges so far",
                block.cidr, block.pool
            ));
        }
        blocks => {
            return Err(format!("has {} IPv6 ranges; a Network holds one", blocks.len()));
        }
    };

    if bundle.subnets.is_empty() {
        return Err("has no subnets; a Network always has a public and a private subnet in each of its zones".to_string());
    }

    // Rules 2, 3, 8, 9: put every subnet in a slot. A subnet is public when
    // its route table sends 0.0.0.0/0 to an internet gateway.
    let mut public: BTreeMap<String, Vec<Slot<'a>>> = BTreeMap::new();
    let mut private: BTreeMap<String, Vec<Slot<'a>>> = BTreeMap::new();
    for subnet in bundle.subnets.iter().copied() {
        let zone = zone_letter(region, &subnet.zone).ok_or_else(|| {
            format!(
                "subnet {} is in zone \"{}\", which is not a lettered availability zone of {region}; the layout only places subnets in those",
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
                    "subnet {} has no route table association of its own (it follows the VPC's main route table); the layout associates every subnet with a route table explicitly",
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

    if public.is_empty() {
        return Err("has only private subnets (none routes 0.0.0.0/0 to an internet gateway); a Network always has a public and a private subnet in each of its zones".to_string());
    }
    if private.is_empty() {
        return Err("has only public subnets; a Network always has a public and a private subnet in each of its zones".to_string());
    }
    let single = |tier: &str, slots: BTreeMap<String, Vec<Slot<'a>>>| {
        let mut one_each = BTreeMap::new();
        for (zone, mut slots) in slots {
            if slots.len() > 1 {
                return Err(format!(
                    "has {} subnets in {region}{zone} that are {} {tier}; the Network layout holds one {tier} subnet per zone",
                    slots.len(),
                    if slots.len() == 2 { "both" } else { "all" }
                ));
            }
            one_each.extend(slots.pop().map(|slot| (zone, slot)));
        }
        Ok(one_each)
    };
    let public = single("public", public)?;
    let private = single("private", private)?;
    for (has, lacks, zones, others) in [("public", "private", &public, &private), ("private", "public", &private, &public)] {
        if let Some(zone) = zones.keys().find(|zone| !others.contains_key(*zone)) {
            return Err(format!(
                "has a {has} subnet but no {lacks} subnet in {region}{zone}; the Network layout holds one public and one private subnet in every zone it uses"
            ));
        }
    }
    let zones: Vec<String> = public.keys().cloned().collect();

    let public_table = public[&zones[0]].table;
    let public_tables: Vec<&str> = {
        let mut ids: Vec<&str> = public.values().map(|slot| slot.table.id.as_str()).collect();
        ids.sort();
        ids.dedup();
        ids
    };
    if public_tables.len() > 1 {
        return Err(format!(
            "its public subnets use {} route tables ({}); the Network layout holds one public route table for all of them",
            public_tables.len(),
            public_tables.join(", ")
        ));
    }
    let mut private_tables: BTreeMap<&str, &str> = BTreeMap::new();
    for (zone, slot) in &private {
        if let Some(other) = private_tables.insert(slot.table.id.as_str(), zone.as_str()) {
            return Err(format!(
                "the private subnets in {region}{other} and {region}{zone} share route table {}; the Network layout holds one private route table per zone",
                slot.table.id
            ));
        }
    }

    // Rule 5.
    if let Some(slot) = public.values().find(|slot| !slot.subnet.map_public_ip) {
        return Err(format!(
            "public subnet {} does not give instances a public IP on launch; the Network layout turns that on for every public subnet",
            slot.subnet.id
        ));
    }
    if let Some(slot) = private.values().find(|slot| slot.subnet.map_public_ip) {
        return Err(format!(
            "private subnet {} gives instances a public IP on launch; the Network layout turns that off for every private subnet",
            slot.subnet.id
        ));
    }

    // Rules 4 and 6.
    let netmask_of = |slots: &BTreeMap<String, Slot<'a>>| {
        let subnet = slots[&zones[0]].subnet;
        netmask(&subnet.cidr).ok_or_else(|| format!("subnet {} has no IPv4 range; the Network layout gives every subnet one", subnet.id))
    };
    let public_netmask = netmask_of(&public)?;
    let private_netmask = netmask_of(&private)?;
    for (index, zone) in zones.iter().enumerate() {
        for (tier, slot, third_octet, length, ipv6_index) in [
            ("public", &public[zone], index, public_netmask, index),
            ("private", &private[zone], 16 * (index + 1), private_netmask, index + zones.len()),
        ] {
            let subnet = slot.subnet;
            let wanted = layout_cidr(&vpc.cidr, third_octet, length).unwrap_or_default();
            if subnet.cidr != wanted {
                return Err(format!(
                    "{tier} subnet {} in {region}{zone} is {}; from the VPC range {} the Network layout computes {wanted} for that subnet, and only the netmask lengths can be chosen",
                    subnet.id,
                    if subnet.cidr.is_empty() { "IPv6-only" } else { &subnet.cidr },
                    vpc.cidr
                ));
            }
            if !dual_stack {
                continue;
            }
            let wanted = layout_ipv6(&vpc.ipv6[0].cidr, ipv6_index).unwrap_or_default();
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
                    "{tier} subnet {} does not assign IPv6 addresses on creation; the Network layout turns that on in a dual-stack VPC",
                    subnet.id
                ));
            }
        }
    }

    // Rules 7 and 8. The public table routes to an internet gateway by definition.
    let igw_id = target(public_table, ANY_IPV4).unwrap_or_default();
    let igw = bundle.igws.iter().copied().find(|igw| igw.id == igw_id).ok_or_else(|| {
        format!(
            "its public route table {} routes to internet gateway {igw_id}, which is not attached to this VPC",
            public_table.id
        )
    })?;

    // Rule 10.
    let mut eigw = None;
    if dual_stack {
        if target(public_table, ANY_IPV6) != Some(igw_id) {
            return Err(format!(
                "has an IPv6 range, but its public route table {} does not send ::/0 to the internet gateway; the Network layout always adds that route",
                public_table.id
            ));
        }
        for (zone, slot) in &private {
            let found = target(slot.table, ANY_IPV6)
                .and_then(|id| bundle.eigws.iter().copied().find(|eigw| eigw.id == id));
            match (found, eigw) {
                (Some(found), None) => eigw = Some(found),
                (Some(found), Some(first)) if found.id == first.id => {}
                (Some(_), Some(_)) => {
                    return Err("its private route tables use more than one egress-only internet gateway; the Network layout has one".to_string());
                }
                (None, _) => {
                    return Err(format!(
                        "has an IPv6 range, but the private route table in {region}{zone} ({}) does not send ::/0 to an egress-only internet gateway of this VPC; the Network layout always adds that route",
                        slot.table.id
                    ));
                }
            }
        }
    }

    let mut plan = Plan {
        zones,
        public,
        private,
        public_netmask,
        private_netmask,
        igw,
        eigw,
        nat: Nat::Off,
    };
    plan.nat = place_nat(region, &plan, &bundle.nats);
    Ok(plan)
}

/// Rule 11.
fn place_nat<'a>(region: &str, plan: &Plan<'a>, nats: &[&'a NatGateway]) -> Nat<'a> {
    if nats.is_empty() {
        return Nat::Off;
    }
    let mut by_zone: BTreeMap<String, &'a NatGateway> = BTreeMap::new();
    for nat in nats.iter().copied() {
        if nat.state != "available" {
            return Nat::Unplaced(format!("NAT gateway {} is in state \"{}\", not available", nat.id, nat.state));
        }
        if nat.regional {
            return Nat::Unplaced(format!(
                "NAT gateway {} is a regional NAT gateway (one gateway for every zone) and the Network layout only has NAT gateways that sit in one public subnet",
                nat.id
            ));
        }
        if nat.connectivity != "public" {
            return Nat::Unplaced(format!(
                "NAT gateway {} is a {} NAT gateway and the Network layout only has public ones",
                nat.id, nat.connectivity
            ));
        }
        if nat.allocation_ids.len() != 1 {
            return Nat::Unplaced(format!(
                "NAT gateway {} has {} elastic IPs and the Network layout gives each NAT gateway one",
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
                "NAT gateway {} is not in a public subnet, where the Network layout puts NAT gateways",
                nat.id
            ));
        };
        if by_zone.insert(zone.clone(), nat).is_some() {
            return Nat::Unplaced(format!(
                "{region}{zone} has more than one NAT gateway and the Network layout has at most one per zone"
            ));
        }
    }

    let sends_to = |zone: &str, nat: &NatGateway| target(plan.private[zone].table, ANY_IPV4) == Some(nat.id.as_str());
    let first = &plan.zones[0];
    if by_zone.len() == 1 {
        // With one zone this is also what HighlyAvailable renders; SingleAz is the default.
        let Some(nat) = by_zone.get(first).copied() else {
            let zone = by_zone.keys().next().cloned().unwrap_or_default();
            return Nat::Unplaced(format!(
                "the only NAT gateway is in {region}{zone}, and with one NAT gateway the Network layout puts it in the first zone ({region}{first})"
            ));
        };
        if let Some(zone) = plan.zones.iter().find(|zone| !sends_to(zone, nat)) {
            return Nat::Unplaced(format!(
                "the private route table of {region}{zone} does not send 0.0.0.0/0 to NAT gateway {}, as the Network layout would with one NAT gateway",
                nat.id
            ));
        }
        return Nat::Placed { strategy: "SingleAz", by_zone };
    }
    if by_zone.len() == plan.zones.len() {
        if let Some(zone) = plan.zones.iter().find(|zone| !sends_to(zone, by_zone[zone.as_str()])) {
            return Nat::Unplaced(format!(
                "the private route table of {region}{zone} does not send 0.0.0.0/0 to that zone's NAT gateway, as the Network layout would with one NAT gateway per zone"
            ));
        }
        return Nat::Placed { strategy: "HighlyAvailable", by_zone };
    }
    Nat::Unplaced(format!(
        "there are {} NAT gateways for {} zones, and the Network layout has either one (in the first zone) or one in every zone",
        by_zone.len(),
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
