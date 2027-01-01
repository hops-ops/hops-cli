//! Does a live VPC have a shape the Network package renders?
//!
//! The package has two forms. The *layout* form (`subnetLayout`) computes the
//! subnets. The *listed* form (an explicit `subnets` list) takes each subnet
//! as written. A VPC is tried against the layout first.
//!
//! The rules are read from the Network package as it is on its branch
//! `feat/scan-import-network-fixes` (`xrs/aws/network`, head f16b2d5, on the
//! released `origin/main` 83f4e72; `functions/render`, the file each rule
//! comes from is named with it), and what a Foundation network can say from
//! the Foundation package on `feat/scan-import-network-shapes` (head df33709).
//! What the released Network package renders differently is marked "branch
//! only": a manifest that uses it plans changes, or imports nothing, under the
//! released package. Rules 15 to 18, L3 and L9 are branch only as a whole.
//! Rules 15 to 17 and L3 came with 01f3a1b, rule 18 with 4b99139 and L9 with
//! f16b2d5; an earlier head does not know them.
//!
//! Next to each external name the branch has a `forProvider` pass-through
//! (branch only): each key in it is rendered after the template's own and
//! replaces that field whole. The scan states with it what a template
//! otherwise fixes: every resource's complete tag map (`tags`; without it
//! the package stamps `Name`, `hops.ops.com.ai/*`, `kubernetes.io/role/*`
//! and `spec.tags`), and the settings named in rules 1, 5, 6 and 11; and what
//! no template mentions, where it is not at its default (`stated_settings` in
//! `mod.rs`).
//!
//! What the layout form renders. `i` is the position of a zone in the zone
//! letters sorted alphabetically, `o1.o2` the first two octets of the VPC
//! range:
//!
//! 1. One VPC. DNS support and DNS hostnames are on unless
//!    `vpc.forProvider.enableDnsSupport` / `enableDnsHostnames` say `false`
//!    (branch only: the released package turns `false` back into `true`).
//!    The scan states both as they are, and the instance tenancy with them
//!    (`vpc.forProvider.instanceTenancy`), which no template sets (000, 10).
//!    Its IPv4 range is either written out (`vpc.cidr`) or taken from an IPAM pool
//!    (`ipam.ipv4`: the VPC then states the pool and a netmask length, never
//!    the range) (005, 10).
//! 2. In every zone one public and one private subnet. A tier is left out as
//!    a whole with `subnetLayout.public.enabled: false` or
//!    `private.enabled: false` (branch only: released, `false` is turned back
//!    into `true`); with both off there are no subnets at all. The Foundation
//!    passes `subnetLayout` and `vpc` down as they are written (010, 500 of
//!    the Foundation package). An empty zone list falls back to a, b, c.
//! 3. A zone is the region name plus the letter given (`printf "%s%s"`, 007).
//! 4. Public subnet `i` is `o1.o2.<i>.0/<public netmask>`, private subnet `i`
//!    is `o1.o2.<16*(i+1)>.0/<private netmask>`, computed from the VPC range
//!    whether that was written out or came from a pool, and whether or not
//!    the other tier is there. Only the netmask lengths are free, and one
//!    length holds for the whole tier. Or, with `subnetLayout.ipv4PoolId`,
//!    every subnet takes a range of its tier's netmask length from that one
//!    pool and nothing is computed (007, 50).
//! 5. Public subnets map a public IP on launch, private ones do not, unless
//!    the subnet's `forProvider.mapPublicIpOnLaunch` says otherwise (007, 50).
//!    The scan states it for every subnet, so a subnet's tier is only where
//!    its route table sends `0.0.0.0/0`, or `::/0` for a table that only
//!    IPv6-only subnets use (L9).
//! 6. The VPC's IPv6 range is Amazon-provided (`vpc.ipv6.amazonProvided`) or
//!    comes from an IPAM pool: `ipam.ipv6Ula` for a pool in a private scope,
//!    `ipam.ipv6Gua` for one in the public scope. Subnets:
//!    - Amazon-provided or public pool: public subnet `i` gets the VPC's /64
//!      number `i`, private subnet `i` number `i + zones` (also when there
//!      are no public subnets); both assign IPv6 on creation.
//!    - Private range from a pool: public subnets get no IPv6 range and do
//!      not assign; private subnet `i` gets /64 number `i` and assigns.
//!    - /64 number `n` is the VPC's range with the low byte of its fourth
//!      group set to `n`, spelled as EC2 spells it (RFC 5952), which matters
//!      because the provider compares the text (branch only: released, the
//!      first /64 of a range whose fourth group is zero is spelled
//!      `...:0::/64`, which EC2 never reports).
//!    - With `subnetLayout.ipv6PoolId`, whatever the VPC's kind: every subnet
//!      takes a range of `subnetLayout.ipv6NetmaskLength` from that pool and
//!      assigns.
//!    - Subnets that take IPv4 from a pool and name no IPv6 pool get no IPv6
//!      range at all (007, 50).
//!    - A subnet with an IPv6 range assigns addresses from it on creation;
//!      the layout has no field for one that does not, so the scan states
//!      what each such subnet does in its `forProvider`
//!      (`assignIpv6AddressOnCreation`).
//! 7. One internet gateway exactly when there are public subnets (008, 60).
//! 8. With public subnets, one public route table with `0.0.0.0/0` to the
//!    internet gateway, and `::/0` to it as well when the VPC has IPv6. Every
//!    public subnet is associated with it explicitly (60, 80).
//! 9. One private route table per zone that has a private subnet, each
//!    private subnet associated with its zone's table explicitly (008, 80).
//! 10. With an IPv6 range of any kind on the VPC and private subnets: one
//!     egress-only internet gateway, always, and `::/0` to it in every private
//!     route table. Without: none (008, 61).
//! 11. NAT only with both tiers. It is off, or `SingleAz` (one public NAT
//!     gateway with one elastic IP in a public subnet, every private route
//!     table sending `0.0.0.0/0` to it; it sits in the first zone unless
//!     `nat.singleAzSuffix` names another, and `nat.additionalAzSuffixes`
//!     adds gateways in other zones that no default route uses), or
//!     `HighlyAvailable` (one per zone, each private route table using its
//!     own zone's gateway) (008, 70). So at most one NAT gateway per zone can
//!     be said, and which one a table uses is free: a table that does not use
//!     the one it would get by default states its own route (rule 15). The scan
//!     takes the strategy that gets the most tables right. Every NAT gateway
//!     is rendered with an
//!     elastic IP and `connectivityType: public`, every elastic IP with
//!     `domain: vpc`; the scan states both from live (`nat.forProvider`,
//!     `nat.eipForProvider`), and a private NAT gateway, which has no
//!     elastic IP, stays outside.
//! 12. External names exist for the VPC, each subnet (`public-a`), each route
//!     table (`public`, `private-a`), each association (`public-a`), the two
//!     gateways, each NAT gateway and elastic IP by zone letter, the transit
//!     gateway attachment and the flow log. There are none for the default
//!     routes (8, 10, 11); the provider finds those by table and destination.
//! 13. With `transitGateway.enabled` and `config.tgwId`, one attachment of
//!     the VPC to that transit gateway, in every private subnet unless
//!     `transitGateway.forProvider.subnetIdRefs` names the subnet resources
//!     it is in; the scan always names them. It is rendered once the VPC is
//!     observed ready (008, 90). A second attachment of the VPC has no place.
//! 14. With `flowLogs.enabled` and `config.logDestinationArn`, one flow log
//!     of the whole VPC, to CloudWatch Logs (`config.destination:
//!     cloudwatch`), to S3 (`s3`) or to a delivery stream
//!     (`kinesis-data-firehose`; branch only), recording `config.trafficType`,
//!     with the role `config.iamRoleArn` unless it goes to S3; and one more
//!     for each item of `additionalFlowLogs`, which has a name and no
//!     `enabled` (branch only) (008, 91). The rest is said in its
//!     `forProvider`: the role of a flow log to S3, that the first one goes to
//!     a delivery stream ([`flow_log_config`]), the
//!     role of another account it delivers to (`deliverCrossAccountRole`),
//!     its file options and tag fields, and
//!     `maxAggregationInterval`. That last one always, when it was read:
//!     unstated, the provider takes 600 seconds (`vpc_flow_log.go`, a schema
//!     default on a field that forces a new resource) and would replace a flow
//!     log that has 60. A flow log of a subnet has no place.
//! 15. Routes next to the default ones: `routeTables.routes.<table key>`, each
//!     with its destination, the id of its target as EC2 reports it and its
//!     external name, `<route table id>_<destination>`. One for `0.0.0.0/0` or
//!     `::/0` replaces the table's default route for it. A table that has no
//!     default route where the package would add one says
//!     `routeTables.defaultRoutes.<table key>: false`, which leaves out both,
//!     and then the one it does have is stated like any other (008, 81). The
//!     kinds of target there are words for are [`ROUTE_TARGETS`]; a route to
//!     an instance by its id alone is not among them. What AWS puts
//!     into a table and takes out again is not stated: `local` routes, the
//!     prefix list route of a gateway endpoint, and propagated routes.
//! 16. Each item of `vpc.secondaryCidrs` is one more IPv4 range on the VPC,
//!     found by the id of its association (006, 11). The layout computes
//!     every subnet from the primary range, so a VPC with a subnet in another
//!     one has its subnets listed.
//! 17. Each item of `vpcEndpoints` is one VPC endpoint, and one association
//!     each for its route tables (gateway endpoints, by table key), subnets
//!     (the other types, by subnet name, or `<tier>-<zone>` in the layout
//!     form) and security groups (interface endpoints, by id). The package
//!     names the associations after the ids of the two ends, so every end must
//!     be a resource of this network, and the types are gateway, interface and
//!     gateway load balancer (008, 92).
//! 18. Each key in `routeTables.additionalKeys` is one more route table, that
//!     no subnet has to use: no association, and no default routes unless
//!     `defaultRoutes` asks for them, so every route it has is stated like
//!     any other (rule 15). The key is `public-<key>` or `private-<key>`, and
//!     decides no more than the tags the package would give the table, which
//!     the scan states anyway. The scan calls a table after its own id
//!     (`private-0ccccccccccccccc2`), which is 8 or 17 hex digits and so never
//!     a key a subnet's table has (L3); `public` when it leads to an internet
//!     gateway. There is room for [`SPARE_TABLES`] (008, 80; the XRD). This
//!     holds without any subnet too.
//!
//! A VPC fits the layout when its subnets fill exactly those slots. NAT
//! gateways that do not match rule 11 do not stop the VPC from fitting: the
//! network is written with NAT off, which renders none, the gateways are
//! reported one by one, and the routes to them are stated.
//!
//! What a Foundation network can say of these: all of it, in either form, but
//! that a subnet is IPv6-only (L9). It passes `subnets` down as given
//! (`500-networks.yaml.gotmpl`), but its XRD has no `ipv6.native`
//! (`apis/foundations/definition.yaml:903-926`, `spec.networks[].subnets[]`),
//! so a control plane would drop it. The layout has no such subnets, so a VPC
//! that has one is a Network of its own anyway (`mod.rs`, "Where a VPC is
//! written").
//!
//! What the listed form renders instead. It is chosen by a written-out
//! `vpc.cidr` together with a non-empty `subnets` list; `ipam.ipv4` always
//! means the layout (005). Rules 1, 3, 5, 6 (the VPC's own range), 7 to 10
//! and 12 to 17 hold as they are, and:
//!
//! - L1. One subnet per item, with the IPv4 range, zone and tier (`public`)
//!   the item gives; an item without a range renders nothing, unless it says
//!   the subnet is IPv6-only (L9). Zones need not hold both tiers, a tier may
//!   be missing altogether, and a zone may hold several subnets of a tier
//!   (007, 50).
//! - L2. A subnet has at most one IPv6 /64, rendered exactly as the item
//!   writes it: `ipv6.ulaCidr` when set, else `ipv6.amazonProvidedCidr`.
//!   Nothing else reads which of the two it was. With a /64 the subnet
//!   assigns IPv6 addresses on creation unless `ipv6.assignAddressOnCreation`
//!   says `false`; without one it never assigns (007, 50; branch only:
//!   released, the item's `ipv6` block is accepted and read by no template).
//!   The scan writes the /64 as EC2 reports it, under `ulaCidr` when the
//!   VPC's range is from a private pool and under `amazonProvidedCidr`
//!   otherwise (Amazon-provided, or a public pool, which the layout treats
//!   alike), and always says whether the subnet assigns.
//! - L3. A subnet names its route table with `routeTable: <key>`: the table is
//!   then `<tier>-<key>`. Without it a public subnet uses `public` and a
//!   private one `private-<its zone>` (rules 8 and 9), so any subnets can
//!   share a table and any can have one of their own. The scan calls a table
//!   after the first subnet listed that uses it (`private-a`; `private-a-2`
//!   for a table only the second private subnet of zone a uses; `public` for
//!   the first public table), and writes `routeTable` only where the subnet
//!   would get another table without it. Every key thus starts with the
//!   letter of the zone of its first subnet, which is the zone whose NAT
//!   gateway a private table uses with `HighlyAvailable` (008).
//! - L6. NAT as in rule 11. Gateways go in public subnets, so
//!   `HighlyAvailable` is one per zone that has a public subnet; the private
//!   route table of a zone without one then gets no NAT route. A zone's
//!   gateway sits in the first public subnet listed for that zone. "The first
//!   zone" is the first of all zones, public subnet or not (008, 70).
//! - L7. A subnet's external name is on its item. A route table association
//!   is imported under `<tier>-<zone>`, which both package versions read.
//!   Branch only: the subnet's name is looked up before that key, so a
//!   second subnet of a tier in one zone can import its own association. The
//!   scan writes `<tier>-<zone>` for the first subnet of a tier in a zone and
//!   the subnet's name for any further one (80).
//! - L8. The item's name is used bare for the subnet resource and its `Name`
//!   tag, with no network name in front (007, 50). The scan writes
//!   `<network>-<tier>-<zone>`, which is what the layout would call it, and
//!   `<network>-<tier>-<zone>-2` and up for further subnets of a tier in one
//!   zone. `<network>` is the name of the Network XR, for one of the
//!   Foundation's `<foundation>-<name>`, so that no two networks name one
//!   subnet resource.
//!
//! - L9. An IPv6-only subnet is an item with `ipv6.native: true`, its /64 and
//!   no `cidr` (the XRD refuses one, and `native` without a /64). It has a
//!   route table and an association like any other. Its table gets the default
//!   `::/0` of its tier (rules 8 and 10), but a default `0.0.0.0/0` only if a
//!   subnet with an IPv4 range uses that table too; one that a table has all
//!   the same is stated (rule 15), and so is a NAT64 route (`64:ff9b::/96` to
//!   a NAT gateway). It holds no NAT gateway: rules 11 and L6 are about the
//!   public subnets that have an IPv4 range. Left alone the transit gateway
//!   attachment would leave it out, but the scan names the attachment's
//!   subnets anyway (rule 13) (007, 008, 50, 90).
//!
//! IPv4 ranges from an IPAM pool are written out in the listed form (it has
//! no other way), and so is a subnet's /64 that came from a pool. That plans
//! no change: EC2 does not report the pool of an IPv4 range or of a subnet's
//! IPv6 range and the provider does not read either back, so a stated range
//! describes the live VPC or subnet exactly; the pool keeps its allocation.
//!
//! What neither form can say stays a misfit: a VPC with an IPv6 range and
//! private subnets but no egress-only gateway (rule 10: the package would
//! make one), a subnet without a route table association of its own (rules 8
//! and 9: it would make one), and a subnet with more than one IPv6 range.

use super::pools::{Holder, Pools, Source};
use super::{
    stated_settings, Endpoint, FlowLog, Gateway, NatGateway, RegionScan, Route, RouteTable, Subnet,
    TransitGatewayAttachment, Vpc,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;

const ANY_IPV4: &str = "0.0.0.0/0";
const ANY_IPV6: &str = "::/0";
/// What `describe-vpcs` gives as the `Ipv6Pool` of a range from an IPAM pool,
/// whichever pool that is.
const IPAM_MANAGED: &str = "IPAM Managed";

/// The most keys `routeTables.additionalKeys` takes (`maxItems` in
/// `apis/networks/definition.yaml`), which is as many route tables as AWS lets
/// a VPC have before somebody asks for more.
pub const SPARE_TABLES: usize = 200;

/// How the ids of the route targets a Network has a field for start (rule 15,
/// `81-routes.yaml.gotmpl`). A Cloud WAN core network and an ODB network are
/// named by ARN.
const ROUTE_TARGETS: &[&str] = &[
    "tgw-", "pcx-", "vpce-", "eni-", "nat-", "igw-", "vgw-", "eigw-", "lgw-", "cagw-",
];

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
    /// Its transit gateway attachments, by id.
    pub attachments: Vec<&'a TransitGatewayAttachment>,
    /// The flow logs of the VPC itself (not of a subnet in it), by id.
    pub flow_logs: Vec<&'a FlowLog>,
    /// Its VPC endpoints, by id.
    pub endpoints: Vec<&'a Endpoint>,
}

impl<'a> Bundle<'a> {
    pub fn of(scan: &'a RegionScan, vpc: &'a Vpc) -> Self {
        let attached = |gateway: &&Gateway| gateway.vpc_ids.contains(&vpc.id);
        // In the order of their ids, so that which one a Network holds when
        // there are several does not follow the order AWS lists them in.
        let mut attachments: Vec<&TransitGatewayAttachment> = scan
            .transit_gateway_attachments
            .iter()
            .filter(|attachment| attachment.vpc_id == vpc.id)
            .collect();
        attachments.sort_by_key(|attachment| &attachment.id);
        let mut flow_logs: Vec<&FlowLog> = scan
            .flow_logs
            .iter()
            .filter(|flow_log| flow_log.resource_id == vpc.id)
            .collect();
        flow_logs.sort_by_key(|flow_log| &flow_log.id);
        let mut endpoints: Vec<&Endpoint> = scan
            .endpoints
            .iter()
            .filter(|endpoint| endpoint.vpc_id == vpc.id)
            .collect();
        endpoints.sort_by_key(|endpoint| &endpoint.id);
        Self {
            account: &scan.account,
            vpc,
            subnets: scan
                .subnets
                .iter()
                .filter(|subnet| subnet.vpc_id == vpc.id)
                .collect(),
            route_tables: scan
                .route_tables
                .iter()
                .filter(|table| table.vpc_id == vpc.id)
                .collect(),
            igws: scan.internet_gateways.iter().filter(attached).collect(),
            eigws: scan.egress_only_gateways.iter().filter(attached).collect(),
            nats: scan
                .nat_gateways
                .iter()
                .filter(|nat| nat.vpc_id == vpc.id)
                .collect(),
            attachments,
            flow_logs,
            endpoints,
        }
    }
}

/// A subnet in its place in a Network.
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
    Pool {
        pool: String,
        netmask: u8,
        public: bool,
    },
}

impl Ipv6 {
    /// The `subnets[].ipv6` field a listed subnet's /64 is written under (L2).
    pub fn listed_field(&self) -> &'static str {
        match self {
            Ipv6::Pool { public: false, .. } => "ulaCidr",
            _ => "amazonProvidedCidr",
        }
    }
}

/// Which of the package's two forms holds the VPC.
pub enum Form {
    /// `subnetLayout`: one netmask length per tier, ranges computed. A tier
    /// without a netmask length is one the VPC has no subnet of
    /// (`enabled: false`).
    Layout {
        public_netmask: Option<u8>,
        private_netmask: Option<u8>,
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
    /// Whether this is written as a Network of its own rather than among the
    /// Foundation's networks (`mod.rs`, "Where a VPC is written").
    pub own: bool,
    /// Letters of every zone that holds a subnet, sorted.
    pub zones: Vec<String>,
    /// Zone letter -> the tier's subnet in that zone; where the listed form
    /// has several, the one listed first.
    pub public: BTreeMap<String, Slot<'a>>,
    pub private: BTreeMap<String, Slot<'a>>,
    /// Listed form only: the further subnets of a tier in a zone, in the
    /// order they are listed: (tier, zone letter, slot).
    pub more: Vec<(&'static str, String, Slot<'a>)>,
    /// The route tables nothing is associated with, by id (rule 18). Not the
    /// VPC's main table, which has an association that says so.
    pub spare: Vec<&'a RouteTable>,
    /// The ids of the route tables a subnet with an IPv4 range uses: the only
    /// ones with a default route for IPv4 (L9).
    pub ipv4_tables: BTreeSet<&'a str>,
    pub ipv4: Ipv4,
    pub ipv6: Ipv6,
    /// Present exactly when there is a public subnet.
    pub igw: Option<&'a Gateway>,
    /// Present exactly when the VPC has an IPv6 range and a private subnet.
    pub eigw: Option<&'a Gateway>,
    pub nat: Nat<'a>,
}

impl<'a> Plan<'a> {
    /// Every subnet in the order a list holds them, with its tier (`public`,
    /// `private`), zone letter and key: `<tier>-<zone>`, and
    /// `<tier>-<zone>-<n>` from 2 up for a further subnet of a tier in a zone.
    pub fn slots(&self) -> Vec<(&'static str, &str, String, &Slot<'a>)> {
        let mut slots = Vec::new();
        for (tier, firsts) in [("public", &self.public), ("private", &self.private)] {
            slots.extend(
                firsts
                    .iter()
                    .map(|(zone, slot)| (tier, zone.as_str(), format!("{tier}-{zone}"), slot)),
            );
        }
        let mut count: BTreeMap<(&str, &str), usize> = BTreeMap::new();
        for (tier, zone, slot) in &self.more {
            let number = count.entry((*tier, zone.as_str())).or_insert(1);
            *number += 1;
            slots.push((
                *tier,
                zone.as_str(),
                format!("{tier}-{zone}-{number}"),
                slot,
            ));
        }
        slots
    }

    /// Every route table a subnet uses, once, under its key in `routeTables`
    /// (L3): `public`, `private-a`, or the key of the first subnet that uses it.
    pub fn used_tables(&self) -> Vec<(String, &'a RouteTable)> {
        let mut tables: Vec<(String, &'a RouteTable)> = Vec::new();
        for (tier, _, key, slot) in self.slots() {
            if tables.iter().any(|(_, table)| table.id == slot.table.id) {
                continue;
            }
            let first_public = tier == "public" && tables.is_empty();
            tables.push((
                if first_public {
                    "public".to_string()
                } else {
                    key
                },
                slot.table,
            ));
        }
        tables
    }

    /// Every route table the network has: those, and the ones no subnet uses.
    pub fn tables(&self) -> Vec<(String, &'a RouteTable)> {
        let mut tables = self.used_tables();
        tables.extend(self.spare.iter().map(|table| {
            let public = table
                .routes
                .iter()
                .any(|route| route.target.starts_with("igw-"));
            let id = table.id.trim_start_matches("rtb-");
            (
                format!("{}-{id}", if public { "public" } else { "private" }),
                *table,
            )
        }));
        tables
    }

    /// Whether the table is one no subnet uses.
    pub fn is_spare(&self, id: &str) -> bool {
        self.spare.iter().any(|table| table.id == id)
    }

    pub fn table_key(&self, id: &str) -> Option<String> {
        self.tables()
            .into_iter()
            .find(|(_, table)| table.id == id)
            .map(|(key, _)| key)
    }

    /// The `routeTable` a listed subnet has to state (L3): its table's key
    /// without the tier. `None` when it gets that table without saying so.
    pub fn stated_table(&self, tier: &str, zone: &str, slot: &Slot) -> Option<String> {
        let key = self.table_key(&slot.table.id)?;
        let unstated = if tier == "public" {
            tier.to_string()
        } else {
            format!("{tier}-{zone}")
        };
        if key == unstated {
            return None;
        }
        key.split_once('-').map(|(_, key)| key.to_string())
    }

    /// The routes the package renders into a route table by itself:
    /// (destination, target).
    fn default_routes(&self, table_key: &str, table: &RouteTable) -> Vec<(&'static str, &'a str)> {
        // A table no subnet uses gets none (rule 18).
        if self.is_spare(&table.id) {
            return Vec::new();
        }
        let mut routes = Vec::new();
        match table_key.strip_prefix("private-") {
            None => {
                if let Some(igw) = self.igw {
                    routes.push((ANY_IPV4, igw.id.as_str()));
                    if !matches!(self.ipv6, Ipv6::None) {
                        routes.push((ANY_IPV6, igw.id.as_str()));
                    }
                }
            }
            Some(key) => {
                if let Nat::Placed {
                    single, by_zone, ..
                } = &self.nat
                {
                    // The key starts with the letter of the table's zone (L3).
                    let zone = single
                        .as_deref()
                        .or(key.split('-').next())
                        .unwrap_or_default();
                    routes.extend(by_zone.get(zone).map(|nat| (ANY_IPV4, nat.id.as_str())));
                }
                routes.extend(self.eigw.map(|eigw| (ANY_IPV6, eigw.id.as_str())));
            }
        }
        routes.retain(|(destination, _)| {
            *destination != ANY_IPV4 || self.ipv4_tables.contains(table.id.as_str())
        });
        routes
    }

    /// Rule 15: what the network says of the routes of one of its tables.
    pub fn routes(
        &self,
        table_key: &str,
        table: &'a RouteTable,
        endpoints: &[&Endpoint],
    ) -> Routes<'a> {
        let mut routes = Routes::default();
        for route in table
            .routes
            .iter()
            .filter(|route| !comes_with(route, endpoints))
        {
            match unstatable(route) {
                None => routes.stated.push(route),
                Some(why) => routes.left_out.push((route, why)),
            }
        }
        let defaults = self.default_routes(table_key, table);
        routes.no_defaults = defaults.iter().any(|(destination, _)| {
            !routes
                .stated
                .iter()
                .any(|route| route.destination == *destination)
        });
        if !routes.no_defaults {
            routes.stated.retain(|route| {
                !defaults.contains(&(route.destination.as_str(), route.target.as_str()))
            });
        }
        routes
    }

    /// Rule 17: why this network cannot hold a VPC endpoint, if it cannot.
    /// Phrased to follow nothing: the reason stands alone.
    pub fn refuses(&self, endpoint: &Endpoint) -> Option<String> {
        let what = format!("this VPC endpoint for {}", endpoint.service);
        let gateway = match endpoint.kind.as_str() {
            "Gateway" => true,
            "Interface" | "GatewayLoadBalancer" => false,
            "" => return Some(format!("the scan got no type for {what}, and what a Network says of an endpoint depends on it")),
            other => {
                return Some(format!(
                    "{what} is of type {other}; a Network has gateway, interface and gateway load balancer endpoints (92-vpc-endpoints)"
                ));
            }
        };
        if endpoint.service.is_empty() {
            return Some(
                "the scan got no service name for this VPC endpoint, and a Network states it"
                    .to_string(),
            );
        }
        if !endpoint.state.eq_ignore_ascii_case("available") {
            return Some(format!(
                "{what} is in state \"{}\", not available",
                endpoint.state
            ));
        }
        let elsewhere = if gateway {
            endpoint.route_table_ids.iter().find(|id| self.table_key(id).is_none()).map(|id| {
                format!("is associated with route table {id}, which the Network does not have (see that table's entry)")
            })
        } else {
            let known = |id: &String| self.slots().iter().any(|(.., slot)| slot.subnet.id == *id);
            endpoint.subnet_ids.iter().find(|id| !known(id)).map(|id| {
                format!("is in subnet {id}, which the scan does not know as a subnet of this VPC")
            })
        };
        elsewhere.map(|elsewhere| {
            format!("{what} {elsewhere}; a Network names what an endpoint is attached to among its own resources (92-vpc-endpoints)")
        })
    }
}

/// What a network says of the routes of one route table (rule 15).
#[derive(Default)]
pub struct Routes<'a> {
    /// The table lacks a default route the package would render:
    /// `routeTables.defaultRoutes.<table key>: false`.
    pub no_defaults: bool,
    /// `routeTables.routes.<table key>`: every route the package does not
    /// render by itself.
    pub stated: Vec<&'a Route>,
    /// The routes a network cannot say, each with the reason, phrased to
    /// follow a semicolon.
    pub left_out: Vec<(&'a Route, &'static str)>,
}

/// Whether nobody made `route`: every table has the one inside the VPC, and a
/// gateway endpoint adds and removes its own, to a prefix list. The only
/// endpoint one can route to by hand is that of a gateway load balancer.
fn comes_with(route: &Route, endpoints: &[&Endpoint]) -> bool {
    let by_hand = |endpoint: &&Endpoint| {
        endpoint.id == route.target && endpoint.kind == "GatewayLoadBalancer"
    };
    route.target == "local"
        || (route.target.starts_with("vpce-")
            && route.destination.starts_with("pl-")
            && !endpoints.iter().any(by_hand))
}

/// The routes of a table no network has that a network would have stated one
/// by one. A default route to a gateway is one the package renders with the
/// table, and is part of it here too.
pub fn made_routes<'t>(
    table: &'t RouteTable,
    endpoints: &'t [&Endpoint],
) -> impl Iterator<Item = &'t Route> {
    let default = |route: &Route| {
        [ANY_IPV4, ANY_IPV6].contains(&route.destination.as_str())
            && ["igw-", "nat-", "eigw-"]
                .iter()
                .any(|gateway| route.target.starts_with(gateway))
    };
    table
        .routes
        .iter()
        .filter(move |route| !comes_with(route, endpoints) && !default(route))
}

fn unstatable(route: &Route) -> Option<&'static str> {
    // `RouteOrigin` of the EC2 API: by a virtual private gateway, and by a
    // VPC route server.
    if ["EnableVgwRoutePropagation", "Advertisement"].contains(&route.origin.as_str()) {
        return Some("AWS propagates it into the table and takes it out again, and a Network states only the routes somebody made");
    }
    let by_id = ROUTE_TARGETS
        .iter()
        .any(|prefix| route.target.starts_with(prefix));
    let by_arn = route.target.starts_with("arn:")
        && [":networkmanager:", ":odb:"]
            .iter()
            .any(|service| route.target.contains(service));
    if !by_id && !by_arn {
        return Some("a Network's route has no field for a target of that kind (81-routes)");
    }
    route
        .destination
        .is_empty()
        .then_some("the scan got no destination for it")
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
    (letter.len() == 1 && letter.chars().all(|ch| ch.is_ascii_lowercase()))
        .then(|| letter.to_string())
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
/// (rule 6): the low byte of the fourth group is the index. Written as the
/// template writes it and EC2 reports it, the RFC 5952 form, which is also how
/// `Ipv6Addr` prints.
fn layout_ipv6(vpc_cidr: &str, index: usize) -> Option<String> {
    let address: Ipv6Addr = vpc_cidr.split_once('/')?.0.parse().ok()?;
    let mut groups = address.segments();
    groups[3] = (groups[3] & 0xff00) | u16::from(u8::try_from(index).ok()?);
    groups[4..].fill(0);
    Some(format!("{}/64", Ipv6Addr::from(groups)))
}

/// The pool that lists this range for this resource, if a scanned one does.
fn source<'p>(
    pools: &Pools<'p>,
    bundle: &Bundle,
    region: &str,
    kind: &str,
    id: &str,
    cidr: &str,
) -> Option<Source<'p>> {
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
pub fn classify<'a>(
    scan: &RegionScan,
    bundle: &Bundle<'a>,
    pools: &Pools,
) -> Result<Plan<'a>, String> {
    let vpc = bundle.vpc;
    let region = scan.region.as_str();

    // Rule 1: both DNS settings are written as they are, so both must be known.
    if vpc.dns_support.is_none() || vpc.dns_hostnames.is_none() {
        return Err("the scan could not read its DNS settings (DNS support and DNS hostnames), and a Network states both".to_string());
    }
    // Rule 1: a range a pool lists is stated as that pool and its length.
    let ipv4 = match source(pools, bundle, region, "vpc", &vpc.id, &vpc.cidr) {
        Some(found) => Ipv4::Pool {
            pool: found.pool.id.clone(),
            netmask: netmask(&vpc.cidr).ok_or_else(|| {
                format!(
                    "has an IPv4 range ({}) the scan cannot make sense of",
                    vpc.cidr
                )
            })?,
        },
        None => Ipv4::Stated,
    };

    // Rule 6.
    let names_its_pool = "a Network names the pool it takes its range from";
    let ipv6 = match vpc.ipv6.as_slice() {
        [] => Ipv6::None,
        [block] if block.pool.eq_ignore_ascii_case("amazon") => Ipv6::Amazon,
        [block] if block.pool.eq_ignore_ascii_case(IPAM_MANAGED) => {
            match source(pools, bundle, region, "vpc", &vpc.id, &block.cidr) {
                Some(found) => Ipv6::Pool {
                    pool: found.pool.id.clone(),
                    netmask: netmask(&block.cidr).ok_or_else(|| {
                        format!(
                            "has an IPv6 range ({}) the scan cannot make sense of",
                            block.cidr
                        )
                    })?,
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
            return Err(format!(
                "has {} IPv6 ranges; a Network holds one",
                blocks.len()
            ));
        }
    };

    // Rules 3, 8, 9: put every subnet in a slot. A subnet is public when its
    // route table sends 0.0.0.0/0 to an internet gateway, or ::/0 when only
    // IPv6-only subnets use the table (L9): the subnets that share a table are
    // all of one tier.
    let with_ipv4 = |id: &str| {
        bundle
            .subnets
            .iter()
            .any(|subnet| subnet.id == id && !subnet.ipv6_only())
    };
    let ipv4_tables: BTreeSet<&str> = bundle
        .route_tables
        .iter()
        .filter(|table| {
            table
                .associations
                .iter()
                .filter_map(|of| of.subnet_id.as_deref())
                .any(with_ipv4)
        })
        .map(|table| table.id.as_str())
        .collect();
    let way_out = |table: &'a RouteTable| {
        target(
            table,
            if ipv4_tables.contains(table.id.as_str()) {
                ANY_IPV4
            } else {
                ANY_IPV6
            },
        )
        .unwrap_or_default()
    };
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
        let slot = Slot {
            subnet,
            table,
            association,
        };
        let tier = if way_out(table).starts_with("igw-") {
            &mut public
        } else {
            &mut private
        };
        tier.entry(zone).or_default().push(slot);
    }

    // Rule 2, L1: the first subnet of a tier in each zone, and any more.
    let mut more = Vec::new();
    let mut first = |tier: &'static str, slots: BTreeMap<String, Vec<Slot<'a>>>| -> Slots<'a> {
        let mut firsts = BTreeMap::new();
        for (zone, mut slots) in slots {
            // L6: a zone's NAT gateway sits in the first public subnet listed
            // there. Otherwise by id, so the order is the same on every scan.
            let holds_nat = |slot: &Slot| {
                bundle
                    .nats
                    .iter()
                    .any(|nat| nat.subnet_id == slot.subnet.id)
            };
            slots.sort_by(|a, b| (!holds_nat(a), &a.subnet.id).cmp(&(!holds_nat(b), &b.subnet.id)));
            let mut slots = slots.into_iter();
            firsts.extend(slots.next().map(|slot| (zone.clone(), slot)));
            more.extend(slots.map(|slot| (tier, zone.clone(), slot)));
        }
        firsts
    };
    let public: Slots<'a> = first("public", public);
    let private: Slots<'a> = first("private", private);

    // Rules 7 and 8. A public table routes to an internet gateway by definition.
    let mut igw = None;
    if let Some(slot) = public.values().next() {
        let id = way_out(slot.table);
        igw = Some(bundle.igws.iter().copied().find(|igw| igw.id == id).ok_or_else(|| {
            format!(
                "its public route table {} routes to internet gateway {id}, which is not attached to this VPC",
                slot.table.id
            )
        })?);
    }

    // Rule 10: the one the private route tables use, else the one there is.
    let mut eigw = None;
    if !matches!(ipv6, Ipv6::None) && !private.is_empty() {
        let used = of_tier("private", &private, &more)
            .filter_map(|slot| target(slot.table, ANY_IPV6))
            .find_map(|id| bundle.eigws.iter().copied().find(|eigw| eigw.id == id));
        eigw = used.or_else(|| bundle.eigws.iter().copied().min_by_key(|eigw| &eigw.id));
        if eigw.is_none() {
            return Err("has an IPv6 range and private subnets, but no egress-only internet gateway; a Network always makes one for them (008-state-network-routing)".to_string());
        }
    }

    let mut spare: Vec<&RouteTable> = bundle
        .route_tables
        .iter()
        .copied()
        .filter(|table| table.associations.is_empty())
        .collect();
    spare.sort_by_key(|table| &table.id);
    spare.truncate(SPARE_TABLES);

    let zones: BTreeSet<&String> = public.keys().chain(private.keys()).collect();
    let mut plan = Plan {
        form: Form::Listed,
        own: true,
        zones: zones.into_iter().cloned().collect(),
        public,
        private,
        more,
        spare,
        ipv4_tables,
        ipv4,
        ipv6,
        igw,
        eigw,
        nat: Nat::Off,
    };
    // A VPC the layout explains but for which route table a subnet uses is
    // still one of the Foundation's networks, with its subnets listed.
    let layout = layout_form(region, bundle, pools, &plan);
    plan.own = layout.is_err();
    match layout.and_then(|form| layout_tables(region, &plan).map(|()| form)) {
        Ok(form) => plan.form = form,
        Err(layout) => listed_form(&plan).map_err(|listed| {
            format!("{layout}. A Network with an explicit subnets list cannot hold this VPC either: {listed}")
        })?,
    }
    plan.nat = place_nat(region, &plan, &bundle.nats);
    Ok(plan)
}

/// A tier's subnets: the first of each zone, then the further ones.
fn of_tier<'s, 'a>(
    tier: &'static str,
    firsts: &'s Slots<'a>,
    more: &'s [(&'static str, String, Slot<'a>)],
) -> impl Iterator<Item = &'s Slot<'a>> {
    let more = more
        .iter()
        .filter(move |(of, _, _)| *of == tier)
        .map(|(_, _, slot)| slot);
    firsts.values().chain(more)
}

/// Rules 8 and 9: does every subnet use the route table the layout gives it?
/// Only a listed subnet can name another (L3).
fn layout_tables(region: &str, plan: &Plan) -> Result<(), String> {
    let named = plan
        .slots()
        .into_iter()
        .find(|(tier, zone, _, slot)| plan.stated_table(tier, zone, slot).is_some());
    named.map_or(Ok(()), |(tier, zone, _, slot)| {
        Err(format!(
            "its {tier} subnet in {region}{zone} uses route table {}, and the Network layout has {}",
            slot.table.id,
            if tier == "public" { "one route table for all public subnets" } else { "a route table of its own for the private subnet of each zone" }
        ))
    })
}

/// Rules 2, 4 and 6: do the subnets sit where the layout form puts them?
fn layout_form(region: &str, bundle: &Bundle, pools: &Pools, plan: &Plan) -> Result<Form, String> {
    let vpc = bundle.vpc;
    let Plan {
        public,
        private,
        more,
        ipv6,
        ..
    } = plan;

    // Rule 2. A tier with no subnet at all is one the layout leaves out.
    if let Some((tier, zone, _)) = more.first() {
        return Err(format!(
            "has more than one {tier} subnet in {region}{zone}; the Network layout has one subnet of a tier per zone"
        ));
    }
    if !public.is_empty() && !private.is_empty() {
        for (has, lacks, zones, others) in [
            ("public", "private", public, private),
            ("private", "public", private, public),
        ] {
            if let Some(zone) = zones.keys().find(|zone| !others.contains_key(*zone)) {
                return Err(format!(
                    "has a {has} subnet but no {lacks} subnet in {region}{zone}; the Network layout holds a tier in every zone it uses or not at all"
                ));
            }
        }
    }
    let zones: Vec<&String> = if public.is_empty() {
        private.keys().collect()
    } else {
        public.keys().collect()
    };

    // Rules 4 and 6.
    let netmask_of = |slots: &Slots| match zones.first().and_then(|zone| slots.get(*zone)) {
        None => Ok(None),
        Some(slot) => netmask(&slot.subnet.cidr).map(Some).ok_or_else(|| {
            format!(
                "subnet {} has no IPv4 range; the Network layout gives every subnet one",
                slot.subnet.id
            )
        }),
    };
    let public_netmask = netmask_of(public)?;
    let private_netmask = netmask_of(private)?;

    // Subnets take their ranges from a pool all together or not at all.
    let mut ipv4_from: BTreeSet<Option<&str>> = BTreeSet::new();
    let mut ipv6_from: BTreeSet<Option<(&str, u8)>> = BTreeSet::new();
    for subnet in public
        .values()
        .chain(private.values())
        .map(|slot| slot.subnet)
    {
        ipv4_from.insert(
            source(pools, bundle, region, "subnet", &subnet.id, &subnet.cidr)
                .map(|found| found.pool.id.as_str()),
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
        (0, _) => None,
        (1, Some(pool)) => pool.map(str::to_string),
        _ => {
            return Err("its subnets do not all get their IPv4 range the same way: some take it from an IPAM pool and others do not, or from another pool. The Network layout either computes every subnet's range from the VPC range or takes every one from a single IPAM pool".to_string());
        }
    };
    let subnet_ipv6_pool = match (ipv6_from.len(), ipv6_from.first()) {
        (0, _) => None,
        (1, Some(found)) => found.map(|(pool, length)| (pool.to_string(), length)),
        _ => {
            return Err("its subnets do not all get their IPv6 range the same way: some take it from an IPAM pool and others do not, or from another pool, or at another length. The Network layout either computes every subnet's IPv6 range from the VPC's or takes every one, at one length, from a single IPAM pool".to_string());
        }
    };

    for (index, zone) in zones.iter().copied().enumerate() {
        for (tier, slots, third_octet, length, amazon_index) in [
            ("public", public, index, public_netmask, index),
            (
                "private",
                private,
                16 * (index + 1),
                private_netmask,
                index + zones.len(),
            ),
        ] {
            let (Some(slot), Some(length)) = (slots.get(zone), length) else {
                continue;
            };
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
                continue;
            } else if subnet_ipv4_pool.is_some() {
                Err("the Network layout gives subnets that take their IPv4 range from an IPAM pool an IPv6 range only from an IPAM pool as well")
            } else {
                match (ipv6, tier) {
                    (Ipv6::None, _) => Err("its VPC has no IPv6 range, and the Network layout then gives no subnet one"),
                    (Ipv6::Amazon | Ipv6::Pool { public: true, .. }, _) => Ok(amazon_index),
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
            // As text: that is how the provider compares the two.
            if subnet.ipv6_cidrs.len() != 1 || subnet.ipv6_cidrs[0] != wanted {
                return Err(format!(
                    "{tier} subnet {} in {region}{zone} has IPv6 range {}; from the VPC's IPv6 range {} the Network layout computes {wanted} for that subnet",
                    subnet.id,
                    if subnet.ipv6_cidrs.is_empty() { "none".to_string() } else { subnet.ipv6_cidrs.join(" and ") },
                    vpc.ipv6[0].cidr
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

/// L1, L2 and L9: can an explicit `subnets` list say each subnet as it is? What
/// the list does not constrain (zones, tiers, ranges) needs no check, and the
/// rest of the listed form is what `classify` checks for both forms.
fn listed_form(plan: &Plan) -> Result<(), String> {
    for (tier, firsts) in [("public", &plan.public), ("private", &plan.private)] {
        for subnet in of_tier(tier, firsts, &plan.more).map(|slot| slot.subnet) {
            if subnet.cidr.is_empty() && !subnet.ipv6_only() {
                return Err(format!(
                    "{tier} subnet {} has no IPv4 range and the answer does not say that it is IPv6-only; a Network renders nothing for a listed subnet that is neither",
                    subnet.id
                ));
            }
            if subnet.ipv6_only() && subnet.ipv6_cidrs.is_empty() {
                return Err(format!(
                    "{tier} subnet {} is IPv6-only and the scan got no IPv6 range for it, and a Network states it",
                    subnet.id
                ));
            }
            if subnet.ipv6_cidrs.len() > 1 {
                return Err(format!(
                    "{tier} subnet {} has {} IPv6 ranges, and a Network gives a listed subnet one at most",
                    subnet.id,
                    subnet.ipv6_cidrs.len()
                ));
            }
            if subnet.ipv6_cidrs.is_empty() && subnet.assign_ipv6 {
                return Err(format!(
                    "{tier} subnet {} assigns IPv6 addresses on creation without having an IPv6 range, and a Network turns that on only for a listed subnet with a range",
                    subnet.id
                ));
            }
        }
    }
    Ok(())
}

/// Rule 14: `config` for a flow log of the VPC, and next to it the
/// `forProvider` fields for what `config` has no word for (all but the tags);
/// or why a Network cannot state it. Phrased to follow nothing: the reason
/// stands alone.
///
/// `first` is the one that goes to `flowLogs`. When that one delivers to Data
/// Firehose, `forProvider` says so and `config.destination` is left out: that
/// is how it was written before the package had a word for it, it renders the
/// same, and a scan does not rewrite a file about a VPC that did not change.
pub fn flow_log_config(
    scan: &RegionScan,
    flow_log: &FlowLog,
    first: bool,
) -> Result<(Value, Map<String, Value>), String> {
    let destination = match flow_log.destination_type.as_str() {
        "cloud-watch-logs" => "cloudwatch",
        own_word @ ("s3" | "kinesis-data-firehose") => own_word,
        "" => return Err("the scan got no destination type for this flow log, and a Network states where its flow log delivers".to_string()),
        other => {
            return Err(format!(
                "this flow log delivers to \"{other}\", which is not a destination the scan knows; it knows CloudWatch Logs, S3 and Data Firehose"
            ));
        }
    };
    let Some(arn) = scan.flow_log_destination(flow_log) else {
        return Err("the scan got no destination for this flow log, and a Network renders its flow log only with one (91-flow-logs)".to_string());
    };
    if !["ALL", "ACCEPT", "REJECT"].contains(&flow_log.traffic_type.as_str()) {
        return Err(format!(
            "this flow log records traffic type \"{}\"; a Network's flow log records ALL, ACCEPT or REJECT",
            flow_log.traffic_type
        ));
    }
    let mut config = json!({ "logDestinationArn": arn, "trafficType": flow_log.traffic_type });
    let mut for_provider = Map::new();
    let spelled_out = first && destination == "kinesis-data-firehose";
    if spelled_out {
        for_provider.insert("logDestinationType".to_string(), json!(destination));
    } else {
        config["destination"] = json!(destination);
    }
    if !flow_log.role_arn.is_empty() {
        // The package leaves `config.iamRoleArn` out of a flow log to S3.
        if spelled_out || destination == "s3" {
            for_provider.insert("iamRoleArn".to_string(), json!(flow_log.role_arn));
        } else {
            config["iamRoleArn"] = json!(flow_log.role_arn);
        }
    }
    if !flow_log.cross_account_role_arn.is_empty() {
        for_provider.insert(
            "deliverCrossAccountRole".to_string(),
            json!(flow_log.cross_account_role_arn),
        );
    }
    if let Some(seconds) = flow_log.aggregation_interval {
        for_provider.insert("maxAggregationInterval".to_string(), json!(seconds));
    }
    for_provider.extend(stated_settings(&flow_log.settings));
    Ok((config, for_provider))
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
            return Nat::Unplaced(format!(
                "NAT gateway {} is in state \"{}\", not available",
                nat.id, nat.state
            ));
        }
        if nat.regional {
            return Nat::Unplaced(format!(
                "NAT gateway {} is a regional NAT gateway (one gateway for every zone) and a Network only has NAT gateways that sit in one public subnet",
                nat.id
            ));
        }
        if nat.connectivity != "public" {
            return Nat::Unplaced(format!(
                "NAT gateway {} is a {} NAT gateway, which has no elastic IP, and a Network renders an elastic IP for every NAT gateway it has (70-nat-gateways)",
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
            .slots()
            .into_iter()
            .find(|(tier, _, _, slot)| *tier == "public" && slot.subnet.id == nat.subnet_id)
            .map(|(_, zone, _, _)| zone.to_string());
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

    // One gateway for every private route table, wherever it sits (with those
    // beside it as "additional" ones), or in every zone with a public subnet
    // one for the tables of that zone, and none for a table whose zone has no
    // public subnet (only the listed form has such zones). An IPv6-only subnet
    // holds no NAT gateway and does not count (L9).
    let slots = plan.slots();
    let could_hold_one: BTreeSet<&str> = slots
        .iter()
        .filter(|(tier, .., slot)| *tier == "public" && !slot.subnet.ipv6_only())
        .map(|(_, zone, ..)| *zone)
        .collect();
    let mut arrangements: Vec<Option<String>> = by_zone.keys().cloned().map(Some).collect();
    if by_zone.len() == could_hold_one.len() {
        arrangements.push(None);
    }
    // How many private tables get the NAT gateway they use, or none when they
    // use none. The others state their own route (rule 15), and a table without
    // a default route for IPv4 has nothing to get.
    let tables = plan.used_tables();
    let right = |single: &Option<String>| {
        let private = tables
            .iter()
            .filter_map(|(key, table)| Some((key.strip_prefix("private-")?, table)));
        private
            .filter(|(_, table)| plan.ipv4_tables.contains(table.id.as_str()))
            .filter(|(key, table)| {
                let live = target(table, ANY_IPV4).filter(|target| target.starts_with("nat-"));
                let zone = single
                    .as_deref()
                    .or(key.split('-').next())
                    .unwrap_or_default();
                live == by_zone.get(zone).map(|nat| nat.id.as_str())
            })
            .count()
    };
    // The first of the best, so that one gateway for all is `SingleAz`, the
    // package's default, also where there is only one zone.
    let single = arrangements.into_iter().rev().max_by_key(right).flatten();
    Nat::Placed {
        strategy: if single.is_some() {
            "SingleAz"
        } else {
            "HighlyAvailable"
        },
        single,
        by_zone,
    }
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
        assert_eq!(
            layout_cidr("10.20.0.0/16", 0, 24).as_deref(),
            Some("10.20.0.0/24")
        );
        assert_eq!(
            layout_cidr("10.20.0.0/16", 2, 24).as_deref(),
            Some("10.20.2.0/24")
        );
        assert_eq!(
            layout_cidr("10.20.0.0/16", 48, 20).as_deref(),
            Some("10.20.48.0/20")
        );
        // The template ignores the third octet of the VPC range.
        assert_eq!(
            layout_cidr("10.20.64.0/18", 16, 20).as_deref(),
            Some("10.20.16.0/20")
        );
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
        assert_eq!(
            layout_ipv6("2600:1f18:abcd:e00::/56", 1).as_deref(),
            Some("2600:1f18:abcd:e01::/64")
        );
        // A fourth group of zero is not written at all, by AWS or the template.
        assert_eq!(
            layout_ipv6("2600:1f18:abcd::/56", 0).as_deref(),
            Some("2600:1f18:abcd::/64")
        );
        assert_eq!(
            layout_ipv6("2600:1f18:abcd::/56", 1).as_deref(),
            Some("2600:1f18:abcd:1::/64")
        );
        assert_eq!(
            layout_ipv6("fd00:0:0:100::/56", 0).as_deref(),
            Some("fd00:0:0:100::/64")
        );
        assert_eq!(layout_ipv6("fd00::/56", 0).as_deref(), Some("fd00::/64"));
        // Only the low byte of the fourth group is the subnet's number.
        assert_eq!(
            layout_ipv6("2600:1f18:abcd:ef12::/56", 3).as_deref(),
            Some("2600:1f18:abcd:ef03::/64")
        );
        assert_eq!(layout_ipv6("2600:1f18:abcd:ef00::/56", 256), None);
        // Garbage in gives no range, not a panic.
        assert_eq!(layout_ipv6("é:é:é:éé::/56", 0), None);
        assert_eq!(layout_ipv6("", 0), None);
    }
}
