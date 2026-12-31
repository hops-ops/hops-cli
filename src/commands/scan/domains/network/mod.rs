//! Networks: VPCs and what hangs off them, mapped onto `Foundation.spec.networks`
//! or onto `Network` XRs of their own.
//!
//! Where a VPC is written. One rule: whether the layout explains it. The
//! Network package (`xrs/aws/network`) either lays a VPC's subnets out itself
//! (`subnetLayout`) or takes them one by one (`subnets`). A VPC whose subnets
//! are where the layout puts them is one of the Foundation's networks, for
//! each of which it renders one `Network` XR. That includes one the layout has
//! no word for only because of which route table a subnet uses: its subnets are
//! listed there. A VPC with subnets the layout does not explain (ranges of its
//! own choosing, several of a tier in a zone, a tier in some zones only, an
//! IPv6 /64 out of place or missing, no IPv4 range) is a `Network` of its own,
//! at `networks/<account>/<region>/<name>.yaml`. A VPC is written one way or
//! the other, never both. `layout.rs` holds the rules of both forms.
//!
//! This is a choice, not a limit, but for the IPv6-only subnets: the
//! Foundation passes `subnets` and all of `ipam` on (its 500-networks), and
//! rendered everything here exactly when it was given the listed VPCs too (its
//! XRD has no field for the IPv6-only ones: `layout.rs`, "What a Foundation
//! network can say of these"). They stay apart because the Foundation's
//! networks say how the organization lays its networks out, which a VPC laid
//! out by hand does not, and because a file of its own can be reviewed, moved
//! and brought under management without touching the one that holds the
//! accounts. What does not decide:
//! - Flow logs, VPC endpoints, routes, route tables, further IPv4 ranges: the
//!   Foundation passes them all on.
//! - IPAM. Either form can have ranges from a pool. Naming a pool of the
//!   Foundation by name takes a Foundation network, but only a layout can take
//!   its IPv4 range from a pool, so whatever would gain by it is there.
//! - The account. Both kinds reach it through the ProviderConfig the
//!   Foundation makes for it and names after it; the Foundation holds its own
//!   network back until the account is ready. A VPC in an account the
//!   Foundation does not hold has no ProviderConfig, and fits neither.
//!
//! Package versions. What is written is exact for the Network package on its
//! branch `feat/scan-import-network-fixes` (head f16b2d5) and the Foundation
//! package on `feat/scan-import-network-shapes` (head df33709), neither
//! released when this was written. An older Foundation drops `ipam.ipv6Gua`
//! from a network: that VPC would be stated without its IPv6 range. One before
//! 3a26a04 drops `additionalFlowLogs`, `vpcEndpoints` and a subnet's
//! `routeTable`. The scan's requirements list such fields (`requirements.rs`,
//! `undefined`); `crossplane render`, which the plan check runs, does not drop
//! them, so the plan alone would not tell. The released Network package
//! (`origin/main` 83f4e72) renders these differently, so under it they plan
//! changes or import nothing:
//! - Every `forProvider` and `eipForProvider` written next to an external
//!   name (see "What each resource states for itself"), and the external
//!   names of the transit gateway attachment and the flow log: not read, so
//!   the package's own tags and settings are rendered and the attachment and
//!   flow log would be created anew.
//! - `subnets[].ipv6` (a listed subnet's /64 and whether it assigns): ignored.
//! - `subnetLayout.public.enabled` / `private.enabled: false`: turned back
//!   into `true`.
//! - An association keyed by subnet name (written only for a second subnet of
//!   a tier in one zone): not looked up. `<tier>-<zone>` keys, which is what
//!   every other association gets, are read by both.
//! - The first layout /64 of an IPv6 range whose fourth group is zero is
//!   spelled `...:0::/64`, which is not how EC2 reports it.
//! - `subnets[].routeTable`, `routeTables.routes`, `routeTables.defaultRoutes`,
//!   `vpc.secondaryCidrs`, `additionalFlowLogs` and `vpcEndpoints`: not known.
//!   Nor is `routeTables.additionalKeys`, which the branch has only since
//!   4b99139; where it is not known the tables it names are left out without a
//!   word, and their routes are refused. Nor is `subnets[].ipv6.native`, which
//!   it has since f16b2d5: before that an IPv6-only subnet is left out.
//! - VPC endpoints need provider-aws-ec2 v2.7.0 or later, which the package
//!   does not ask for by itself; the scan's requirements say so when it wrote
//!   one (`requirements.rs`).
//!
//! What each resource states for itself. The package decides a number of
//! things for every resource it renders: its tags (`Name`,
//! `hops.ops.com.ai/*`, `kubernetes.io/role/*`, plus the network's `tags`)
//! and a few settings it fixes or derives. An imported resource has whatever
//! it has. So next to each external name the scan writes, under
//! `forProvider`, what the live resource says for every such field it read;
//! the package puts that after its own fields, where it wins:
//! - `tags`, on the VPC, every subnet, route table, internet and egress-only
//!   gateway, NAT gateway, elastic IP, VPC endpoint, flow log and the transit
//!   gateway attachment: the resource's whole tag map, `{}` when it has none. Left out
//!   are the tags nobody can state: AWS's own (`aws:` keys) and the five the
//!   provider adds to what it manages (`crossplane-kind`, `crossplane-name`,
//!   `crossplane-providerconfig`, `crossplane-namespace`,
//!   `crossplane-providerconfig-kind`). No `tags` is written for the network
//!   as a whole: no resource is left that would take it.
//! - `vpc.forProvider`: `enableDnsSupport`, `enableDnsHostnames` and
//!   `instanceTenancy`.
//! - A subnet: `mapPublicIpOnLaunch`, always, since the package derives it
//!   from the tier and a live subnet need not follow its tier; and in the
//!   layout form, where the package turns it on by itself,
//!   `assignIpv6AddressOnCreation` for a subnet with an IPv6 range.
//! - `nat.forProvider.<zone>`: `connectivityType`. `nat.eipForProvider.<zone>`:
//!   `domain`.
//! - `flowLogs.forProvider` and that of each of `additionalFlowLogs`: what the
//!   `config` next to it has no word for (`layout.rs`, rule 14).
//! - On a subnet, the transit gateway attachment, a flow log and an elastic
//!   IP: each of their [`Settings`] that is not at its default. The package
//!   renders nothing for these.
//!
//! Routes and secondary IPv4 ranges have no tags in AWS and nothing else to
//! state.
//!
//! A resource the scan could not read states nothing: an elastic IP when
//! `describe-addresses` failed or does not list it gets no `eipForProvider`
//! entry, never an empty `tags`. The package then renders its own tags for
//! it, and the plan check reports the field as unread.
//!
//! What is read, per account and region: VPCs first. The rest (subnets, route
//! tables, gateways, NAT gateways, endpoints, transit gateway attachments,
//! flow logs, and the two DNS attributes of each VPC) is read only where the
//! account owns a VPC that is not the default one, because nothing else could
//! be mapped there. Last, for the regions where that was the case, what each
//! IPAM pool of the scanned IPAMs has given out (`pools.rs`), because EC2 does
//! not say which pool a VPC's range came from.
//!
//! Ranges from IPAM pools:
//! - A VPC whose IPv4 range a pool lists is written with `ipam.ipv4` (the pool
//!   and the length of the range) and without `vpc.cidr`, the way a network
//!   built from a pool is written. The pool is named by `poolRef` when the
//!   Foundation's own IPAM holds it and by `poolId` when it does not. With
//!   `poolRef` the Foundation renders the network only once its IPAM reports
//!   the pool's id.
//! - A VPC whose IPv6 range is a private one from a pool is written with
//!   `ipam.ipv6Ula` in the same way. "Private" is the pool's scope, not the
//!   look of the address.
//! - Subnets that all took their range from one pool are written with
//!   `subnetLayout.ipv4PoolId` (and `ipv6PoolId`, `ipv6NetmaskLength`), by
//!   id: the layout has no reference by name for these.
//! - A VPC whose IPv6 range is a public one from a pool is written with
//!   `ipam.ipv6Gua`, always by the pool's id: the Foundation looks up no name
//!   there, it passes the block on as it is.
//! - An IPv6 range from a pool the scan cannot name stays
//!   a misfit in either form: IPAM was not scanned, the allocations could not
//!   be read, or no pool of a scanned IPAM lists the range (its IPAM is
//!   outside the scan: owned by an account, or homed in a region, that was
//!   not scanned).
//! - When IPAM was not scanned, a pool's allocations could not be read, or no
//!   pool lists a VPC's IPv4 range, the range is written out as `vpc.cidr`.
//!   EC2 never reports the pool of an IPv4 range, so this describes the live
//!   VPC equally well.
//! - Why naming the pool plans no change (read from the provider's source,
//!   not tried on a cluster): the VPC resource then states the pool id and a
//!   netmask length and no range. The provider does not read the IPv4 pool
//!   back from EC2 and ignores a differing range once a netmask length is
//!   stated; for IPv6 it keeps the stated pool when EC2 answers `IPAM Managed`
//!   and derives the netmask length from the live range. So only the netmask
//!   lengths can differ, and they are written from the live ranges.
//!
//! A Network of its own:
//! - Is named after the VPC's `Name` tag as it is. The package names and tags
//!   what it renders after the XR (`<name>-public`, `<name>-private-rt-a`,
//!   `<name>-nat-a`), so a VPC that a Network of that name built keeps its
//!   names. Its subnets are listed as `<name>-<tier>-<zone>`.
//! - Never takes a name the Foundation gives one of its networks' XRs
//!   (`<foundation>-<network>`): both live in one namespace, and so do the
//!   resources they render.
//! - With listed subnets, states the VPC's IPv4 range and every subnet's
//!   ranges as they are, also when they came from an IPAM pool (see
//!   `layout.rs`). A subnet's IPv6 /64 is written as EC2 reports it, with
//!   whether the subnet assigns addresses from it.
//! - Names an IPAM pool by its id (`ipam.ipv6Ula`, `ipam.ipv6Gua`): a Network
//!   has no reference to a pool by name.
//!
//! In either kind of network:
//! - A VPC with subnets of one tier only, where the layout puts them, is a
//!   layout with the other tier turned off; a VPC with no subnets at all is
//!   one with both off.
//!
//! How resources are accounted for:
//! - A VPC that fits: the VPC, each subnet, route table, subnet association,
//!   internet gateway, egress-only gateway, NAT gateway and its elastic IP are
//!   adopted, each with its external name, under `Foundation/<name>` or
//!   `Network/<name>`.
//! - Its attachment to a transit gateway is adopted as `transitGateway`, with
//!   the subnets it is in named as the Subnet resources the package renders
//!   (`forProvider.subnetIdRefs`; left alone the package would name every
//!   private subnet with an IPv4 range). A Network renders one attachment: the
//!   one with the lowest id that is available and whose subnets are all subnets
//!   of this network is taken, and any other is a misfit that says so.
//! - Its flow logs are adopted, with where they deliver and what they record:
//!   the one with the lowest id that the scan can state as `flowLogs`, any
//!   further ones as `additionalFlowLogs`, called after their `Name` tag or
//!   else their id. One the answers say too little about is a misfit, and so is
//!   one of a single subnet. A flow
//!   log made by log group name, for which AWS lists no destination ARN, is
//!   written with the ARN of that log group, which is what the provider
//!   reports for it (`flow_log_destination`).
//! - Its further IPv4 ranges are adopted as `vpc.secondaryCidrs`, each called
//!   after the range, which is written out also when an IPAM pool gave it.
//! - Its VPC endpoints are adopted as `vpcEndpoints`, called after the service
//!   (`s3`, `ecr-api`), with the route tables or subnets and the security
//!   groups they are attached to. The attachments have no ids in AWS and no
//!   ledger entries: the endpoint's entry stands for them. Out of scope is an
//!   endpoint AWS reports as `RequesterManaged`: a service made it and keeps
//!   it. An endpoint's policy, IP address type and DNS options are neither read
//!   nor stated.
//! - A VPC that does not fit: the VPC says why; its pieces are misfits that
//!   point at the VPC.
//! - Pieces the package has no place for are misfits one by one, and the VPC
//!   is still adopted without them: further transit gateway attachments
//!   (above), route tables a gateway is associated with, VPC endpoints on a
//!   table the Network does not have or of
//!   a type the package does not have, NAT gateways in an arrangement a Network
//!   does not have (more than one in a zone, or a private one: the package
//!   renders an elastic IP for every NAT gateway), and gateways of a tier the
//!   VPC has no subnet of.
//! - Routes. The default routes the package renders by itself are part of
//!   their route table's entry, not resources of their own. Every other route
//!   is stated in `routeTables.routes` and has an `ec2:route` entry
//!   (`<route table id>/<destination>`), adopted; a route the package cannot
//!   state, or that AWS propagates into the table, is an `ec2:route` misfit so
//!   it is not dropped silently. It does not make the route table differ from
//!   what the package renders, since the package never lists routes inside a
//!   route table. `local` routes and routes a gateway VPC endpoint put there
//!   are skipped (the endpoint's own entry stands for them). The routes of a
//!   table that is not adopted are counted the same way, and are misfits, also
//!   where the table is the main one that AWS made: the routes in it somebody
//!   added.
//! - A route table nothing is associated with is adopted with its routes
//!   (`routeTables.additionalKeys`; `layout.rs`, rule 18), so that Hops can
//!   manage it, or remove it. It is not in use, and its ledger entry has a
//!   note that says so, and of which table in use it looks like a duplicate
//!   when its tags say that ([`left_behind`]).
//! - A route table's `Main` association is how AWS marks the main table, not a
//!   resource. The main route table AWS creates with every VPC is out of scope
//!   when no subnet uses it: nobody made it, and AWS deletes it only with the
//!   VPC.
//! - The default VPC of a region is out of scope together with everything in
//!   it: AWS creates it, nobody lays it out deliberately, and its shape (public
//!   subnets only, all on the main route table) is not one a Network has.
//! - Resources shared into an account through RAM carry the owner's `OwnerId`
//!   and are counted in the owner only. When the owner is outside the scan,
//!   they are out of scope.
//!
//! Assumptions:
//! - The `aws` CLI returns whole lists (it pages itself).
//! - `describe-nat-gateways`, `describe-egress-only-internet-gateways` and
//!   `describe-flow-logs` answers carry no owner. They are taken to list only
//!   the account's own resources; should one show up in a second account, it
//!   is still counted once (first account wins).
//! - The package renders an elastic IP with a NAT gateway and nowhere else
//!   (`70-nat-gateways:14`). One on an instance or a network interface, or that
//!   nothing uses, is a misfit; one AWS made for a service of its own
//!   (`ServiceManaged`) is out of scope. They are read in every region, also
//!   one with no VPC but the default one. A failed read leaves them unknown
//!   and stops nothing: no VPC fits or misfits by them. Answer shape, from the
//!   CLI reference: `Addresses[]`, each with `AllocationId`, `Domain`, `Tags`,
//!   and `InstanceId`, `NetworkInterfaceId` and `ServiceManaged` where it has
//!   them.
//! - Nothing else adds `networkDefaults` or `tags` to the Foundation. Either
//!   would complete every network this writes: what a network states wins,
//!   `false`, `""` and `{}` included (its 010, `foundation.fillDefaults`), but
//!   what it leaves out would be filled in, a flow log for one.
//! - The Network XR is named `<foundation>-<network>` and that name is also a
//!   label value, so both together must stay within 63 characters. Names are
//!   cut to leave room for a Foundation name; a very long one can still
//!   overflow.
//! - Nothing but this domain writes `Network` XRs into the namespace, and the
//!   Foundation names its networks' XRs `<foundation>-<network>` (read from
//!   the Foundation package).
//! - `describe-vpcs` gives `InstanceTenancy`; for a VPC without it no
//!   tenancy is stated. Not read, and so neither stated nor checked: a VPC's
//!   network address usage metrics, a subnet's private DNS hostname type and
//!   a flow log's log format. The provider plans nothing for these when a spec
//!   leaves them out (each is optional and computed).
//! - Settings a template never mentions, but that the provider turns off or
//!   resets when a spec leaves them out ([`Settings`]): a subnet's DNS64,
//!   resource-name DNS records and Outpost settings, a transit
//!   gateway attachment's three options, a flow log's file options and tag
//!   fields, an elastic IP's customer-owned pool. Each is stated only where it
//!   is not what silence means anyway ([`stated_settings`]), so a resource at
//!   its defaults is written as it was before the scan knew of them. That a
//!   subnet is IPv6-only is read with them and has a field of its own
//!   (`subnets[].ipv6.native`; `layout.rs`, L9).
//! - `describe-transit-gateway-vpc-attachments` gives `SubnetIds` and
//!   `State`, and
//!   `describe-flow-logs` gives `TrafficType`, `LogDestinationType`,
//!   `LogDestination`, `LogGroupName`, `DeliverLogsPermissionArn`,
//!   `DeliverCrossAccountRole` and `MaxAggregationInterval` (CLI reference;
//!   `types.FlowLog` of aws-sdk-go-v2 `service/ec2` v1.316.1). An attachment
//!   without `SubnetIds` or `State`, or a flow log without a destination type,
//!   is a misfit: nothing is guessed for it. Which roles a flow log to Data
//!   Firehose carries in a real answer was not seen: each is stated when it is
//!   there.
//! - `describe-vpc-endpoints` gives `VpcEndpointType`, `State`,
//!   `RequesterManaged`, `RouteTableIds`, `SubnetIds`, `Groups[].GroupId` and
//!   `PrivateDnsEnabled`, and `describe-route-tables` gives each route's
//!   `Origin` (`types.VpcEndpoint` and `types.Route` of the same SDK). An
//!   endpoint without a type or a service, or that is not available, is a
//!   misfit; one without `RequesterManaged` is taken to be the account's own.
//!   A route without `Origin` is taken to be one somebody made.
//! - The partition of a log group ARN built from a log group name is taken
//!   from the region's prefix (`cn-`, `us-gov-`, else `aws`); other
//!   partitions are not known here.
//!
//! Resource planning pools (IPAM pools made from one VPC, for its subnets) are
//! written with the network, as `ipam.resourcePlanning`, where the Network
//! package renders them as they are; the Foundation passes the block on.
//! `planning.rs` has the rules. The IPAM domain, which reads what each pool
//! was made from, owns every other pool, and leaves out the ones
//! [`planning_pools`] names.

mod demo;
mod layout;
mod planning;
mod pools;
#[cfg(test)]
mod tests;

pub use demo::{demo, demo_allocations};

use super::{ipam, Scope};
use crate::commands::scan::aws::{AwsCall, AwsError};
use crate::commands::scan::core::{
    dns_label, observe_only, Ctx, Manifest, MapCtx, Names, Resource,
};
use layout::{Bundle, Form, Ipv4, Ipv6, Nat, Plan};
use planning::Planning;
use pools::{PoolAllocations, Pools};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const SCANNED: bool = true;

pub const OPERATIONS: &[(&str, &str)] = &[
    ("ec2", "describe-vpcs"),
    ("ec2", "describe-vpc-attribute"),
    ("ec2", "describe-subnets"),
    ("ec2", "describe-route-tables"),
    ("ec2", "describe-internet-gateways"),
    ("ec2", "describe-egress-only-internet-gateways"),
    ("ec2", "describe-nat-gateways"),
    ("ec2", "describe-addresses"),
    ("ec2", "describe-vpc-endpoints"),
    ("ec2", "describe-transit-gateway-vpc-attachments"),
    ("ec2", "describe-flow-logs"),
    ("ec2", "get-ipam-pool-allocations"),
];

pub type Tags = BTreeMap<String, String>;

/// Settings of a resource by the provider's name for them, each as AWS
/// answered it. One the answer did not have is not here: an older `aws` CLI
/// leaves out what it does not know of, and so does an older recording.
pub type Settings = Map<String, Value>;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Inventory {
    /// One entry per account and region whose VPC list could be read.
    pub regions: Vec<RegionScan>,
    /// False when the scan did not read IPAM (`--only` without `ipam`); which
    /// pool a range came from is then unknown.
    #[serde(default)]
    pub ipam_scanned: bool,
    /// What the IPAM pools of the scanned regions gave to VPCs and subnets.
    #[serde(default)]
    pub pool_allocations: Vec<PoolAllocations>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RegionScan {
    pub account: String,
    pub region: String,
    pub vpcs: Vec<Vpc>,
    /// False when only `vpcs` was read (nothing here could be mapped).
    pub pieces_read: bool,
    /// Reads of pieces that got no usable answer. While this is not empty the
    /// scan cannot tell whether a VPC here fits.
    pub unread: Vec<String>,
    pub subnets: Vec<Subnet>,
    pub route_tables: Vec<RouteTable>,
    pub internet_gateways: Vec<Gateway>,
    pub egress_only_gateways: Vec<Gateway>,
    pub nat_gateways: Vec<NatGateway>,
    /// The elastic IPs of the region. `None` when they could not be read.
    #[serde(default)]
    pub addresses: Option<Vec<Address>>,
    pub endpoints: Vec<Endpoint>,
    pub transit_gateway_attachments: Vec<TransitGatewayAttachment>,
    pub flow_logs: Vec<FlowLog>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Vpc {
    pub id: String,
    pub owner_id: String,
    /// The primary IPv4 range.
    pub cidr: String,
    pub secondary_cidrs: Vec<CidrAssociation>,
    pub ipv6: Vec<Ipv6Block>,
    pub is_default: bool,
    /// `None` when the attribute was not or could not be read.
    pub dns_support: Option<bool>,
    pub dns_hostnames: Option<bool>,
    /// `default`, `dedicated` or `host`.
    #[serde(default)]
    pub tenancy: String,
    pub tags: Tags,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CidrAssociation {
    pub id: String,
    pub cidr: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Ipv6Block {
    pub cidr: String,
    /// `Amazon` for an Amazon-provided range, `IPAM Managed` for one from an
    /// IPAM pool (whichever pool), otherwise the id of an address pool. The
    /// CLI reference only calls this "the ID of the IPv6 address pool"; the
    /// first two are what real answers carry.
    pub pool: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Subnet {
    pub id: String,
    pub owner_id: String,
    pub vpc_id: String,
    /// Zone name (`us-east-1a`). The zone id (`use1-az4`) names a different
    /// physical zone in every account and says nothing about the letter.
    pub zone: String,
    pub zone_id: String,
    pub cidr: String,
    pub ipv6_cidrs: Vec<String>,
    pub map_public_ip: bool,
    pub assign_ipv6: bool,
    /// [`SUBNET_SETTINGS`].
    #[serde(default)]
    pub settings: Settings,
    pub tags: Tags,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RouteTable {
    pub id: String,
    pub owner_id: String,
    pub vpc_id: String,
    pub routes: Vec<Route>,
    pub associations: Vec<Association>,
    pub tags: Tags,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Route {
    /// An IPv4 or IPv6 range, or a prefix list id.
    pub destination: String,
    /// Id of what the route points at, `local`, or empty when unrecognised.
    pub target: String,
    /// How it got there: `CreateRouteTable`, `CreateRoute`,
    /// `EnableVgwRoutePropagation` or `Advertisement`.
    #[serde(default)]
    pub origin: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Association {
    pub id: String,
    pub subnet_id: Option<String>,
    /// Set for an edge association (a gateway routed through this table).
    pub gateway_id: Option<String>,
    pub main: bool,
}

/// An internet gateway or an egress-only internet gateway.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Gateway {
    pub id: String,
    /// Empty for egress-only gateways: AWS does not report their owner.
    pub owner_id: String,
    pub vpc_ids: Vec<String>,
    pub tags: Tags,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NatGateway {
    pub id: String,
    pub vpc_id: String,
    pub subnet_id: String,
    pub state: String,
    /// `public` or `private`.
    pub connectivity: String,
    /// One gateway for every zone of the VPC, rather than one in a subnet.
    pub regional: bool,
    /// Allocation ids of its elastic IPs.
    pub allocation_ids: Vec<String>,
    pub tags: Tags,
}

/// An elastic IP.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Address {
    pub allocation_id: String,
    /// `vpc` for every address made since EC2-Classic went away.
    pub domain: String,
    /// The pool of an Outpost's own addresses it is from. Empty for any other.
    #[serde(default)]
    pub customer_owned_pool: String,
    /// Id of the instance, else of the network interface it is on.
    #[serde(default)]
    pub attached_to: String,
    /// The AWS service that made it for itself (`alb`, `nlb`, `rnat`, `rds`).
    #[serde(default)]
    pub service_managed: String,
    pub tags: Tags,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Endpoint {
    pub id: String,
    pub owner_id: String,
    pub vpc_id: String,
    pub service: String,
    /// `Gateway`, `Interface`, `GatewayLoadBalancer` and a few more. Empty
    /// when the answer gave none, as it does in some partitions.
    #[serde(default)]
    pub kind: String,
    /// `available`, `pending`, `failed`, and so on, in either case.
    #[serde(default)]
    pub state: String,
    /// Made by an AWS service, which keeps it in its own hands.
    #[serde(default)]
    pub requester_managed: bool,
    #[serde(default)]
    pub private_dns: Option<bool>,
    /// What it is attached to, each sorted by id.
    #[serde(default)]
    pub route_table_ids: Vec<String>,
    #[serde(default)]
    pub subnet_ids: Vec<String>,
    #[serde(default)]
    pub security_group_ids: Vec<String>,
    /// What an endpoint of type `Resource` or `ServiceNetwork` leads to,
    /// where another names a service.
    #[serde(default)]
    pub resource_configuration_arn: String,
    #[serde(default)]
    pub service_network_arn: String,
    pub tags: Tags,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TransitGatewayAttachment {
    pub id: String,
    pub transit_gateway_id: String,
    pub vpc_id: String,
    pub vpc_owner_id: String,
    /// The subnets it is in, sorted. Empty when the answer named none.
    #[serde(default)]
    pub subnet_ids: Vec<String>,
    /// `available`, `pendingAcceptance`, `failed`, and so on.
    #[serde(default)]
    pub state: String,
    /// [`ATTACHMENT_SETTINGS`].
    #[serde(default)]
    pub settings: Settings,
    pub tags: Tags,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FlowLog {
    pub id: String,
    /// The VPC, subnet or network interface it records.
    pub resource_id: String,
    /// `ALL`, `ACCEPT` or `REJECT`.
    #[serde(default)]
    pub traffic_type: String,
    /// `cloud-watch-logs`, `s3` or `kinesis-data-firehose`.
    #[serde(default)]
    pub destination_type: String,
    /// The ARN of the log group, bucket or delivery stream. Empty when the
    /// answer gave none: the CLI reference shows a flow log to CloudWatch
    /// Logs with a `LogGroupName` and no `LogDestination`.
    #[serde(default)]
    pub destination: String,
    /// The log group's name, where the answer gave one.
    #[serde(default)]
    pub log_group: String,
    /// The role that delivers it (`DeliverLogsPermissionArn`).
    #[serde(default)]
    pub role_arn: String,
    /// The role of the account it delivers to, when that is another account
    /// (`DeliverCrossAccountRole`).
    #[serde(default)]
    pub cross_account_role_arn: String,
    /// Seconds it gathers records for before it writes them: 60 or 600.
    /// `None` when the answer did not say.
    #[serde(default)]
    pub aggregation_interval: Option<u64>,
    /// `destinationOptions` and `tagFieldSpecification`, where it has any.
    #[serde(default)]
    pub settings: Settings,
    pub tags: Tags,
}

impl RegionScan {
    /// Resources without an owner in the answer are taken to be the account's own.
    pub fn owns(&self, owner_id: &str) -> bool {
        owner_id.is_empty() || owner_id == self.account
    }

    /// What `describe-addresses` said of an elastic IP, when it was read and
    /// listed it.
    pub fn address(&self, allocation: &str) -> Option<&Address> {
        self.addresses
            .iter()
            .flatten()
            .find(|address| address.allocation_id == allocation)
    }

    /// Where a flow log delivers, as the provider reports it: the ARN AWS
    /// gives. For a flow log to CloudWatch Logs that AWS lists with a log
    /// group name and no ARN (one made by name), the ARN of that group, put
    /// together as the provider does when it reads such a flow log
    /// (`internal/service/ec2/vpc_flow_log.go:302-307` of
    /// upbound/terraform-provider-aws at 70894c6370d2). `None` when the
    /// answer gave neither.
    pub fn flow_log_destination(&self, flow_log: &FlowLog) -> Option<String> {
        if !flow_log.destination.is_empty() {
            return Some(flow_log.destination.clone());
        }
        // The partition is the region's, told from its name as the SDKs do;
        // the secret-cloud partitions are not known here.
        let partition = match &self.region {
            region if region.starts_with("cn-") => "aws-cn",
            region if region.starts_with("us-gov-") => "aws-us-gov",
            _ => "aws",
        };
        (flow_log.destination_type == "cloud-watch-logs" && !flow_log.log_group.is_empty()).then(
            || {
                format!(
                    "arn:{partition}:logs:{}:{}:log-group:{}",
                    self.region, self.account, flow_log.log_group
                )
            },
        )
    }

    /// How the ledger names one live resource read here: by kind and id, in
    /// this account and region, with its `Name` tag when it has one. The plan
    /// check builds the identity of what a managed resource imports with this
    /// too, so the two cannot drift apart.
    pub fn resource(&self, kind: &str, id: &str, tags: Option<&Tags>) -> Resource {
        let resource = Resource::new(kind, id)
            .in_account(&self.account)
            .in_region(&self.region);
        match tags.and_then(|tags| tags.get("Name")) {
            Some(name) if !name.is_empty() => resource.named(name),
            _ => resource,
        }
    }
}

/// The ledger piece of an elastic IP: by its allocation id, with its tags
/// when the addresses of the region could be read.
fn address_piece<'s>(scan: &'s RegionScan, allocation: &'s str) -> Piece<'s> {
    let piece = Piece::new(scan, "ec2:elastic-ip", allocation);
    match scan.address(allocation) {
        Some(address) => piece.tagged(&address.tags),
        None => piece,
    }
}

impl Inventory {
    /// The id of the IPAM pool that lists `cidr` as given to this VPC or
    /// subnet (`kind` is `vpc` or `subnet`), when a pool the scan read does.
    pub fn pool_of(
        &self,
        ipam: &ipam::Inventory,
        scan: &RegionScan,
        kind: &str,
        id: &str,
        cidr: &str,
    ) -> Option<String> {
        let holder = pools::Holder {
            kind,
            id,
            account: &scan.account,
            region: &scan.region,
            cidr,
        };
        Pools::new(
            self.ipam_scanned,
            ipam,
            &self.pool_allocations,
            BTreeMap::new(),
        )
        .source(&holder)
        .map(|source| source.pool.id.clone())
    }
}

fn text(value: &Value, key: &str) -> String {
    value[key].as_str().unwrap_or_default().to_string()
}

fn list<'v>(value: &'v Value, key: &str) -> &'v [Value] {
    value[key].as_array().map(Vec::as_slice).unwrap_or(&[])
}

fn tags(value: &Value) -> Tags {
    list(value, "Tags")
        .iter()
        .map(|tag| (text(tag, "Key"), text(tag, "Value")))
        .collect()
}

/// AWS keeps blocks that were removed in the list for a while; only blocks
/// that are associated (or carry no state at all) count.
fn associated(block: &Value, state_key: &str) -> bool {
    block[state_key]["State"]
        .as_str()
        .is_none_or(|state| state == "associated")
}

fn gone(value: &Value) -> bool {
    value["State"]
        .as_str()
        .is_some_and(|state| state.eq_ignore_ascii_case("deleted"))
}

fn parse_vpc(value: &Value) -> Vpc {
    let cidr = text(value, "CidrBlock");
    Vpc {
        id: text(value, "VpcId"),
        owner_id: text(value, "OwnerId"),
        secondary_cidrs: list(value, "CidrBlockAssociationSet")
            .iter()
            .filter(|block| {
                associated(block, "CidrBlockState") && block["CidrBlock"] != cidr.as_str()
            })
            .map(|block| CidrAssociation {
                id: text(block, "AssociationId"),
                cidr: text(block, "CidrBlock"),
            })
            .collect(),
        ipv6: list(value, "Ipv6CidrBlockAssociationSet")
            .iter()
            .filter(|block| associated(block, "Ipv6CidrBlockState"))
            .map(|block| Ipv6Block {
                cidr: text(block, "Ipv6CidrBlock"),
                pool: text(block, "Ipv6Pool"),
            })
            .collect(),
        cidr,
        is_default: value["IsDefault"].as_bool().unwrap_or(false),
        dns_support: None,
        dns_hostnames: None,
        tenancy: text(value, "InstanceTenancy"),
        tags: tags(value),
    }
}

impl Subnet {
    /// Whether it has no IPv4 addresses at all: no range, and AWS says so
    /// (`Ipv6Native`). A subnet whose answer has neither is not known to be.
    pub fn ipv6_only(&self) -> bool {
        self.cidr.is_empty() && self.settings.get("ipv6Native") == Some(&Value::Bool(true))
    }
}

/// Where `describe-subnets` holds each setting of a subnet, as the provider
/// reads it (`internal/service/ec2/vpc_subnet.go:794-833`).
const SUBNET_SETTINGS: &[(&str, &str)] = &[
    ("/CustomerOwnedIpv4Pool", "customerOwnedIpv4Pool"),
    ("/EnableDns64", "enableDns64"),
    ("/EnableLniAtDeviceIndex", "enableLniAtDeviceIndex"),
    ("/Ipv6Native", "ipv6Native"),
    ("/MapCustomerOwnedIpOnLaunch", "mapCustomerOwnedIpOnLaunch"),
    ("/OutpostArn", "outpostArn"),
    (
        "/PrivateDnsNameOptionsOnLaunch/EnableResourceNameDnsARecord",
        "enableResourceNameDnsARecordOnLaunch",
    ),
    (
        "/PrivateDnsNameOptionsOnLaunch/EnableResourceNameDnsAAAARecord",
        "enableResourceNameDnsAaaaRecordOnLaunch",
    ),
];

/// The same for `describe-transit-gateway-vpc-attachments`
/// (`transitgateway_vpc_attachment.go:229-234`).
const ATTACHMENT_SETTINGS: &[(&str, &str)] = &[
    ("/Options/ApplianceModeSupport", "applianceModeSupport"),
    ("/Options/DnsSupport", "dnsSupport"),
    ("/Options/Ipv6Support", "ipv6Support"),
];

fn settings(answer: &Value, fields: &[(&str, &str)]) -> Settings {
    fields
        .iter()
        .filter_map(|(at, field)| {
            let value = answer.pointer(at).filter(|value| !value.is_null())?;
            Some((field.to_string(), value.clone()))
        })
        .collect()
}

/// The settings of a flow log (`vpc_flow_log.go:328-347`, flattened at
/// `:428-489`). Only one to S3 has file options.
fn flow_log_settings(answer: &Value) -> Settings {
    let mut settings = Settings::new();
    let options = &answer["DestinationOptions"];
    if options.is_object() {
        let on = |key: &str| options[key].as_bool().unwrap_or(false);
        settings.insert(
            "destinationOptions".to_string(),
            json!({
                "fileFormat": text(options, "FileFormat"),
                "hiveCompatiblePartitions": on("HiveCompatiblePartitions"),
                "perHourPartition": on("PerHourPartition"),
            }),
        );
    }
    let fields: Vec<Value> = list(answer, "TagFieldSpecifications")
        .iter()
        .map(|field| json!({ "resourceType": field["ResourceType"], "tagKeys": field["TagKeys"] }))
        .collect();
    if !fields.is_empty() {
        settings.insert("tagFieldSpecification".to_string(), Value::Array(fields));
    }
    settings
}

/// The settings a network has to state: those that are not what the provider
/// makes of a spec without them. That is off, zero or nothing but for the
/// ones named here (the `Default` of each schema; the `unstated:` rules of
/// `verify/live/network.rs` say the same to the plan check).
fn stated_settings(settings: &Settings) -> Settings {
    let silence = |field: &str| match field {
        "applianceModeSupport" | "ipv6Support" => json!("disable"),
        "dnsSupport" => json!("enable"),
        "destinationOptions" => {
            json!({ "fileFormat": "plain-text", "hiveCompatiblePartitions": false, "perHourPartition": false })
        }
        _ => Value::Null,
    };
    let nothing = |value: &Value| [json!(false), json!(0), json!("")].contains(value);
    settings
        .iter()
        .filter(|(field, value)| !nothing(value) && **value != silence(field))
        .map(|(field, value)| (field.clone(), value.clone()))
        .collect()
}

fn parse_subnet(value: &Value) -> Subnet {
    Subnet {
        id: text(value, "SubnetId"),
        owner_id: text(value, "OwnerId"),
        vpc_id: text(value, "VpcId"),
        zone: text(value, "AvailabilityZone"),
        zone_id: text(value, "AvailabilityZoneId"),
        cidr: text(value, "CidrBlock"),
        ipv6_cidrs: list(value, "Ipv6CidrBlockAssociationSet")
            .iter()
            .filter(|block| associated(block, "Ipv6CidrBlockState"))
            .map(|block| text(block, "Ipv6CidrBlock"))
            .collect(),
        map_public_ip: value["MapPublicIpOnLaunch"].as_bool().unwrap_or(false),
        assign_ipv6: value["AssignIpv6AddressOnCreation"]
            .as_bool()
            .unwrap_or(false),
        settings: settings(value, SUBNET_SETTINGS),
        tags: tags(value),
    }
}

/// Keys of a route that can hold its target, most specific first.
const ROUTE_TARGETS: &[&str] = &[
    // `GatewayId` repeats this one.
    "OdbNetworkArn",
    "GatewayId",
    "NatGatewayId",
    "EgressOnlyInternetGatewayId",
    "TransitGatewayId",
    "VpcPeeringConnectionId",
    "LocalGatewayId",
    "CarrierGatewayId",
    "CoreNetworkArn",
    "NetworkInterfaceId",
    "InstanceId",
];

fn parse_route_table(value: &Value) -> RouteTable {
    let optional = |value: &Value, key: &str| value[key].as_str().map(str::to_string);
    RouteTable {
        id: text(value, "RouteTableId"),
        owner_id: text(value, "OwnerId"),
        vpc_id: text(value, "VpcId"),
        routes: list(value, "Routes")
            .iter()
            .map(|route| Route {
                destination: [
                    "DestinationCidrBlock",
                    "DestinationIpv6CidrBlock",
                    "DestinationPrefixListId",
                ]
                .iter()
                .find_map(|key| route[*key].as_str())
                .unwrap_or_default()
                .to_string(),
                target: ROUTE_TARGETS
                    .iter()
                    .find_map(|key| route[*key].as_str())
                    .unwrap_or_default()
                    .to_string(),
                origin: text(route, "Origin"),
            })
            .collect(),
        associations: list(value, "Associations")
            .iter()
            .map(|association| Association {
                id: text(association, "RouteTableAssociationId"),
                subnet_id: optional(association, "SubnetId"),
                gateway_id: optional(association, "GatewayId"),
                main: association["Main"].as_bool().unwrap_or(false),
            })
            .collect(),
        tags: tags(value),
    }
}

fn parse_gateway(value: &Value, id_key: &str) -> Gateway {
    Gateway {
        id: text(value, id_key),
        owner_id: text(value, "OwnerId"),
        vpc_ids: list(value, "Attachments")
            .iter()
            .filter_map(|attachment| attachment["VpcId"].as_str().map(str::to_string))
            .collect(),
        tags: tags(value),
    }
}

fn parse_nat_gateway(value: &Value) -> NatGateway {
    NatGateway {
        id: text(value, "NatGatewayId"),
        vpc_id: text(value, "VpcId"),
        subnet_id: text(value, "SubnetId"),
        state: text(value, "State"),
        // NAT gateways older than the private kind report no connectivity type.
        connectivity: value["ConnectivityType"]
            .as_str()
            .unwrap_or("public")
            .to_string(),
        regional: value["AvailabilityMode"] == "regional",
        allocation_ids: list(value, "NatGatewayAddresses")
            .iter()
            .filter_map(|address| address["AllocationId"].as_str().map(str::to_string))
            .collect(),
        tags: tags(value),
    }
}

fn parse_endpoint(value: &Value) -> Endpoint {
    let sorted = |ids: &mut dyn Iterator<Item = &Value>| {
        let mut ids: Vec<String> = ids
            .filter_map(|id| id.as_str().map(str::to_string))
            .collect();
        ids.sort();
        ids
    };
    Endpoint {
        id: text(value, "VpcEndpointId"),
        owner_id: text(value, "OwnerId"),
        vpc_id: text(value, "VpcId"),
        service: text(value, "ServiceName"),
        kind: text(value, "VpcEndpointType"),
        state: text(value, "State"),
        requester_managed: value["RequesterManaged"].as_bool().unwrap_or(false),
        private_dns: value["PrivateDnsEnabled"].as_bool(),
        route_table_ids: sorted(&mut list(value, "RouteTableIds").iter()),
        subnet_ids: sorted(&mut list(value, "SubnetIds").iter()),
        security_group_ids: sorted(
            &mut list(value, "Groups").iter().map(|group| &group["GroupId"]),
        ),
        resource_configuration_arn: text(value, "ResourceConfigurationArn"),
        service_network_arn: text(value, "ServiceNetworkArn"),
        tags: tags(value),
    }
}

pub fn collect(ctx: &Ctx, scope: &Scope) -> Inventory {
    let mut inventory = Inventory {
        ipam_scanned: scope.ipam.is_some(),
        ..Inventory::default()
    };
    let regions = ctx.for_each_region(scope.accounts(), collect_region);
    inventory.regions = regions.into_iter().flatten().collect();
    if let Some(ipam) = scope.ipam {
        // Only where a VPC could be mapped does it matter which pool gave what.
        let regions: BTreeSet<&str> = inventory
            .regions
            .iter()
            .filter(|scan| scan.pieces_read)
            .map(|scan| scan.region.as_str())
            .collect();
        inventory.pool_allocations = pools::collect(ctx, ipam, &regions);
    }
    inventory
}

/// Reads one list. `None` when the read failed. An item without its id cannot
/// be accounted for, so it is reported and the list counts as not fully read.
fn read_list(
    ctx: &Ctx,
    call: AwsCall,
    key: &str,
    id_key: &str,
    unread: &mut Vec<String>,
) -> Option<Vec<Value>> {
    let Some(answer) = ctx.read(call.clone()) else {
        unread.push(call.operation);
        return None;
    };
    let (items, broken): (Vec<&Value>, Vec<&Value>) = list(&answer, key)
        .iter()
        .partition(|item| item[id_key].is_string());
    if !broken.is_empty() {
        ctx.note_unread(
            &call,
            &AwsError::new(
                "UnexpectedShape",
                format!("{} of {key} have no {id_key}", broken.len()),
            ),
        );
        unread.push(call.operation);
    }
    // What AWS still lists as deleted is not there any more.
    Some(
        items
            .into_iter()
            .filter(|item| !gone(item))
            .cloned()
            .collect(),
    )
}

/// `None` when not even the VPC list could be read (already noted as unread).
fn collect_region(ctx: &Ctx, account: &str, region: &str) -> Option<RegionScan> {
    let call = |operation: &str| {
        AwsCall::new("ec2", operation)
            .account(account)
            .region(region)
    };
    let mut unread = Vec::new();

    let mut scan = RegionScan {
        account: account.to_string(),
        region: region.to_string(),
        vpcs: read_list(ctx, call("describe-vpcs"), "Vpcs", "VpcId", &mut unread)?
            .iter()
            .map(parse_vpc)
            .collect(),
        ..RegionScan::default()
    };
    // Wherever there are VPCs or none, for an elastic IP is in no VPC. Not
    // through `pieces`: nothing is decided by an address, so a failed read
    // (noted by `read`) must not leave the region's VPCs unjudged.
    scan.addresses = ctx.read(call("describe-addresses")).map(|answer| {
        list(&answer, "Addresses")
            .iter()
            .filter(|address| address["AllocationId"].is_string())
            .map(|address| Address {
                allocation_id: text(address, "AllocationId"),
                domain: text(address, "Domain"),
                customer_owned_pool: text(address, "CustomerOwnedIpv4Pool"),
                attached_to: ["InstanceId", "NetworkInterfaceId"]
                    .map(|on| text(address, on))
                    .into_iter()
                    .find(|id| !id.is_empty())
                    .unwrap_or_default(),
                service_managed: text(address, "ServiceManaged"),
                tags: tags(address),
            })
            .collect()
    });
    let buildable =
        |vpc: &Vpc| !vpc.is_default && (vpc.owner_id.is_empty() || vpc.owner_id == account);
    if !scan.vpcs.iter().any(buildable) {
        scan.unread = unread;
        return Some(scan);
    }
    scan.pieces_read = true;

    let mut pieces = |operation: &str, key: &str, id_key: &str| -> Vec<Value> {
        read_list(ctx, call(operation), key, id_key, &mut unread).unwrap_or_default()
    };
    scan.subnets = pieces("describe-subnets", "Subnets", "SubnetId")
        .iter()
        .map(parse_subnet)
        .collect();
    scan.route_tables = pieces("describe-route-tables", "RouteTables", "RouteTableId")
        .iter()
        .map(parse_route_table)
        .collect();
    scan.internet_gateways = pieces(
        "describe-internet-gateways",
        "InternetGateways",
        "InternetGatewayId",
    )
    .iter()
    .map(|gateway| parse_gateway(gateway, "InternetGatewayId"))
    .collect();
    scan.egress_only_gateways = pieces(
        "describe-egress-only-internet-gateways",
        "EgressOnlyInternetGateways",
        "EgressOnlyInternetGatewayId",
    )
    .iter()
    .map(|gateway| parse_gateway(gateway, "EgressOnlyInternetGatewayId"))
    .collect();
    scan.nat_gateways = pieces("describe-nat-gateways", "NatGateways", "NatGatewayId")
        .iter()
        .map(parse_nat_gateway)
        .collect();
    scan.endpoints = pieces("describe-vpc-endpoints", "VpcEndpoints", "VpcEndpointId")
        .iter()
        .map(parse_endpoint)
        .collect();
    scan.transit_gateway_attachments = pieces(
        "describe-transit-gateway-vpc-attachments",
        "TransitGatewayVpcAttachments",
        "TransitGatewayAttachmentId",
    )
    .iter()
    .map(|attachment| {
        let mut subnet_ids: Vec<String> = list(attachment, "SubnetIds")
            .iter()
            .filter_map(|subnet| subnet.as_str().map(str::to_string))
            .collect();
        subnet_ids.sort();
        TransitGatewayAttachment {
            id: text(attachment, "TransitGatewayAttachmentId"),
            transit_gateway_id: text(attachment, "TransitGatewayId"),
            vpc_id: text(attachment, "VpcId"),
            vpc_owner_id: text(attachment, "VpcOwnerId"),
            subnet_ids,
            state: text(attachment, "State"),
            settings: settings(attachment, ATTACHMENT_SETTINGS),
            tags: tags(attachment),
        }
    })
    .collect();
    scan.flow_logs = pieces("describe-flow-logs", "FlowLogs", "FlowLogId")
        .iter()
        .map(|flow_log| FlowLog {
            id: text(flow_log, "FlowLogId"),
            resource_id: text(flow_log, "ResourceId"),
            traffic_type: text(flow_log, "TrafficType"),
            destination_type: text(flow_log, "LogDestinationType"),
            destination: text(flow_log, "LogDestination"),
            log_group: text(flow_log, "LogGroupName"),
            role_arn: text(flow_log, "DeliverLogsPermissionArn"),
            cross_account_role_arn: text(flow_log, "DeliverCrossAccountRole"),
            aggregation_interval: flow_log["MaxAggregationInterval"].as_u64(),
            settings: flow_log_settings(flow_log),
            tags: tags(flow_log),
        })
        .collect();

    // `describe-vpcs` does not say whether DNS support and hostnames are on,
    // and a network states both.
    let buildable_vpcs: Vec<&mut Vpc> = scan.vpcs.iter_mut().filter(|vpc| buildable(vpc)).collect();
    ctx.for_each_parallel(buildable_vpcs, |ctx, vpc| {
        let attribute = |name: &str, key: &str| {
            ctx.read(
                call("describe-vpc-attribute")
                    .arg("--vpc-id", &vpc.id)
                    .arg("--attribute", name),
            )
            .and_then(|answer| answer[key]["Value"].as_bool())
        };
        vpc.dns_support = attribute("enableDnsSupport", "EnableDnsSupport");
        vpc.dns_hostnames = attribute("enableDnsHostnames", "EnableDnsHostnames");
    });

    unread.sort();
    unread.dedup();
    scan.unread = unread;
    Some(scan)
}

/// The ledger, plus a note of what was entered, so that a resource AWS lists
/// in two accounts is entered once.
struct Books<'o> {
    out: &'o mut MapCtx,
    entered: BTreeSet<(String, String)>,
}

/// One live resource about to be entered in the ledger.
struct Piece<'s> {
    scan: &'s RegionScan,
    kind: &'static str,
    id: &'s str,
    tags: Option<&'s Tags>,
}

impl<'s> Piece<'s> {
    fn new(scan: &'s RegionScan, kind: &'static str, id: &'s str) -> Self {
        Self {
            scan,
            kind,
            id,
            tags: None,
        }
    }

    fn tagged(mut self, tags: &'s Tags) -> Self {
        self.tags = Some(tags);
        self
    }
}

impl Books<'_> {
    fn enter(&mut self, piece: &Piece) -> Resource {
        self.entered
            .insert((piece.scan.region.clone(), piece.id.to_string()));
        piece.scan.resource(piece.kind, piece.id, piece.tags)
    }

    fn entered(&self, scan: &RegionScan, id: &str) -> bool {
        self.entered
            .contains(&(scan.region.clone(), id.to_string()))
    }

    /// `xr` is the XR that imports the piece (`Foundation/acme`, `Network/shared`).
    fn adopted(&mut self, piece: Piece, xr: &str, path: String) {
        let resource = self.enter(&piece);
        self.out.ledger.adopted(resource, xr, &path);
    }

    fn adopted_noting(&mut self, piece: Piece, xr: &str, path: String, note: String) {
        let resource = self.enter(&piece);
        self.out.ledger.adopted_noting(resource, xr, &path, note);
    }

    fn misfit(&mut self, piece: Piece, reason: impl Into<String>) {
        let resource = self.enter(&piece);
        self.out.ledger.misfit(resource, reason);
    }

    fn out_of_scope(&mut self, piece: Piece, reason: impl Into<String>) {
        let resource = self.enter(&piece);
        self.out.ledger.out_of_scope(resource, reason);
    }
}

/// What became of a VPC, as far as its pieces are concerned.
enum Fate {
    Adopted,
    Misfit,
    Default,
}

/// Names handed out while mapping.
#[derive(Default)]
struct Naming {
    /// The Foundation's networks, unique within it.
    networks: Names,
    /// `Network` XRs in the namespace: the ones the Foundation renders for its
    /// networks, and the ones written on their own.
    xrs: Names,
}

pub fn map(inventory: &super::Inventory, out: &mut MapCtx) {
    let scans = &inventory.network.regions;
    let scanned: BTreeSet<&str> = scans.iter().map(|scan| scan.account.as_str()).collect();
    let pools = Pools::new(
        inventory.network.ipam_scanned,
        &inventory.ipam,
        &inventory.network.pool_allocations,
        ipam::pool_refs(out),
    );

    // What becomes of every VPC is decided before anything is written, because
    // a Network of its own may not take the name of an XR the Foundation
    // renders, and those are known only once every VPC has been looked at.
    // `None` is a default VPC.
    let mut verdicts = Vec::new();
    for scan in scans {
        for vpc in scan.vpcs.iter().filter(|vpc| scan.owns(&vpc.owner_id)) {
            let bundle = Bundle::of(scan, vpc);
            let verdict = (!vpc.is_default).then(|| verdict(out, scan, &bundle, &pools));
            verdicts.push((scan, bundle, verdict));
        }
    }
    // Names are a function of the live VPCs alone: they are given in the order
    // of the VPC ids, so which of two VPCs keeps a name they both want follows
    // neither the order the regions were read in (`--region`, or AWS's own
    // when it names none) nor the order AWS lists accounts or VPCs in. First
    // the Foundation's networks, whose XR names a Network of its own may not
    // take; `adopt` then finds every name already given.
    let mut by_id: Vec<_> = verdicts
        .iter()
        .filter_map(|(scan, bundle, verdict)| match verdict {
            Some(Ok((_, plan))) => {
                Some((&bundle.vpc.id, &scan.region, *scan, bundle.vpc, plan.own))
            }
            _ => None,
        })
        .collect();
    by_id.sort_by_key(|(id, region, ..)| (*id, *region));
    let mut naming = Naming::default();
    for (_, _, scan, vpc, _) in by_id.iter().filter(|(.., own)| !own) {
        let name = network_name(&mut naming.networks, &out.name, scan, vpc);
        naming.xrs.assign(
            &format!("foundation/{name}"),
            &format!("{}-{name}", out.name),
            "network",
        );
    }
    for (_, _, scan, vpc, _) in by_id.iter().filter(|(.., own)| *own) {
        standalone_name(&mut naming.xrs, scan, vpc);
    }

    // What is written is in an order of its own too: account by account as the
    // organization lists them, and within an account by VPC id, whichever
    // region a VPC is in.
    let order = account_order(scans);
    verdicts.sort_by(|(a, one, _), (b, other, _)| {
        (order[a.account.as_str()], &one.vpc.id, &a.region).cmp(&(
            order[b.account.as_str()],
            &other.vpc.id,
            &b.region,
        ))
    });

    let mut networks = Vec::new();
    let mut books = Books {
        out,
        entered: BTreeSet::new(),
    };

    // First every VPC in the account that owns it, with its pieces.
    for (scan, bundle, verdict) in &verdicts {
        let fate = match verdict {
            None => {
                default_vpc(&mut books, scan, bundle);
                Fate::Default
            }
            Some(Ok((reach, plan))) => {
                networks.extend(adopt(
                    &mut books,
                    &mut naming,
                    scan,
                    bundle,
                    plan,
                    &pools,
                    reach,
                ));
                Fate::Adopted
            }
            Some(Err(reason)) => {
                reject(&mut books, scan, bundle, reason);
                Fate::Misfit
            }
        };
        subnet_flow_logs(&mut books, scan, bundle, &fate);
    }

    // Then whatever is left: shared in from elsewhere, or belonging to no VPC
    // here. In an order of their own too, not the one the regions were read in.
    let mut rest: Vec<&RegionScan> = scans.iter().collect();
    rest.sort_by_key(|scan| (order[scan.account.as_str()], &scan.region));
    for scan in rest {
        strays(&mut books, scan, &scanned);
    }

    if !networks.is_empty() {
        out.foundation
            .insert("networks".to_string(), Value::Array(networks));
    }
}

/// Ids of the resource planning pools the networks of this scan hold, for the
/// IPAM domain, which is mapped first and leaves them out. Every VPC with a
/// verdict is written, so what is found here is what [`map`] writes: neither
/// depends on the names pools have in the Foundation, which are not known yet.
pub fn planning_pools(inventory: &super::Inventory, out: &MapCtx) -> BTreeSet<String> {
    let network = &inventory.network;
    let pools = Pools::new(
        network.ipam_scanned,
        &inventory.ipam,
        &network.pool_allocations,
        BTreeMap::new(),
    );
    let mut held = BTreeSet::new();
    for scan in &network.regions {
        for vpc in scan
            .vpcs
            .iter()
            .filter(|vpc| scan.owns(&vpc.owner_id) && !vpc.is_default)
        {
            let Ok((_, plan)) = verdict(out, scan, &Bundle::of(scan, vpc), &pools) else {
                continue;
            };
            if let Some(planning) = Planning::of(out, scan, vpc, &plan, &pools) {
                held.extend(planning.pools.iter().map(|(_, pool, _)| pool.id.clone()));
            }
        }
    }
    held
}

/// The place of every account among the accounts the scan read: the order
/// the organization lists them in, which no region has a part in.
fn account_order(scans: &[RegionScan]) -> BTreeMap<&str, usize> {
    let mut order = BTreeMap::new();
    for scan in scans {
        let next = order.len();
        order.entry(scan.account.as_str()).or_insert(next);
    }
    order
}

/// How generated manifests reach an account.
struct Reach {
    /// Its Foundation account name. `None` for the management account and for
    /// a lone account, which a Foundation network reaches without naming one.
    account: Option<String>,
    /// The ProviderConfig a Network of its own uses there.
    provider_config: String,
}

/// `Err` is why nothing generated can hold a VPC in `account`.
fn reach(out: &MapCtx, account: &str) -> Result<Reach, String> {
    let provider_config = out.provider_config_for(account).ok_or_else(|| {
        format!("is in account {account}, which is not one of the Foundation's accounts, so no generated Network can reach it")
    })?;
    let member = out
        .management_account
        .as_deref()
        .is_some_and(|management| management != account);
    Ok(Reach {
        account: if member {
            out.accounts.get(account).map(str::to_string)
        } else {
            None
        },
        provider_config,
    })
}

fn verdict<'a>(
    out: &MapCtx,
    scan: &'a RegionScan,
    bundle: &Bundle<'a>,
    pools: &Pools,
) -> Result<(Reach, Plan<'a>), String> {
    let reach = reach(out, &scan.account)?;
    if !scan.unread.is_empty() {
        return Err(format!(
            "the scan could not read everything in {} ({}), so it cannot tell whether this VPC fits a Network",
            scan.region,
            scan.unread.join(", ")
        ));
    }
    Ok((reach, layout::classify(scan, bundle, pools)?))
}

/// The name of the network within the Foundation.
///
/// Prefers the VPC's `Name` tag, without a leading `<foundation>-`: the
/// Network XR is named `<foundation>-<network>`, so for a VPC a Foundation of
/// this name built, this gives back the name it was built under.
fn network_name(names: &mut Names, foundation: &str, scan: &RegionScan, vpc: &Vpc) -> String {
    let wanted = vpc.tags.get("Name").map(String::as_str).unwrap_or_default();
    let wanted = wanted
        .strip_prefix(&format!("{foundation}-"))
        .unwrap_or(wanted);
    // Room for `<foundation>-` in front and for the id `Names` adds on a clash.
    let room = 63usize.saturating_sub(foundation.len() + 1 + 7).max(1);
    let wanted: String = dns_label(wanted)
        .unwrap_or_default()
        .chars()
        .take(room)
        .collect();
    names.assign(&format!("{}/{}", scan.region, vpc.id), &wanted, "vpc")
}

/// The name of a Network written on its own: the VPC's `Name` tag as it is,
/// because the package names and tags everything it renders after the XR.
/// `xrs` must already hold the names of the XRs the Foundation renders.
fn standalone_name(xrs: &mut Names, scan: &RegionScan, vpc: &Vpc) -> String {
    let wanted = vpc.tags.get("Name").map(String::as_str).unwrap_or_default();
    // The name is also a label value (63 characters); room for the id `Names`
    // adds on a clash.
    let wanted: String = dns_label(wanted)
        .unwrap_or_default()
        .chars()
        .take(63 - 7)
        .collect();
    xrs.assign(&format!("{}/{}", scan.region, vpc.id), &wanted, "vpc")
}

/// Tags the provider writes on every resource it manages, from the managed
/// resource's own kind, name, namespace and provider config. No spec can
/// state them, and the plan check ignores them on both sides.
const PROVIDER_TAGS: [&str; 5] = [
    "crossplane-kind",
    "crossplane-name",
    "crossplane-namespace",
    "crossplane-providerconfig",
    "crossplane-providerconfig-kind",
];

/// The complete tag map an import states for one resource
/// (`forProvider.tags`): its live tags, all but the ones nobody can state.
/// `aws:` tags belong to AWS, [`PROVIDER_TAGS`] to the provider. A resource
/// without tags states `{}`, which is how the package is told "none".
fn stated_tags(tags: &Tags) -> Value {
    let stated: Map<String, Value> = tags
        .iter()
        .filter(|(key, _)| !key.starts_with("aws:") && !PROVIDER_TAGS.contains(&key.as_str()))
        .map(|(key, value)| (key.clone(), json!(value)))
        .collect();
    Value::Object(stated)
}

/// Writes a VPC that fits and enters each of its pieces. Gives back the
/// Foundation network, or nothing when the VPC became a Network of its own
/// (its manifest is then already with the others).
fn adopt<'a>(
    books: &mut Books,
    naming: &mut Naming,
    scan: &'a RegionScan,
    bundle: &Bundle<'a>,
    plan: &Plan<'a>,
    pools: &Pools,
    reach: &Reach,
) -> Option<Value> {
    let vpc = bundle.vpc;
    let listed = matches!(plan.form, Form::Listed);
    let own = plan.own;
    // The XR that imports the pieces, and where in it this VPC is written.
    let (name, xr, root) = if own {
        let name = standalone_name(&mut naming.xrs, scan, vpc);
        let xr = format!("Network/{name}");
        (name, xr, "spec".to_string())
    } else {
        let name = network_name(&mut naming.networks, &books.out.name, scan, vpc);
        let root = format!("spec.networks[{name}]");
        (name, books.out.foundation_ref(), root)
    };
    let at = |path: &str| format!("{root}.{path}");
    // What the package calls the resources it renders starts with the name of
    // the Network XR, which the Foundation makes from its own and the network's.
    let rendered_as = if own {
        name.clone()
    } else {
        format!("{}-{name}", books.out.name)
    };

    books.adopted(
        Piece::new(scan, "ec2:vpc", &vpc.id).tagged(&vpc.tags),
        &xr,
        at("vpc.externalName"),
    );
    if let Some(igw) = plan.igw {
        books.adopted(
            Piece::new(scan, "ec2:internet-gateway", &igw.id).tagged(&igw.tags),
            &xr,
            at("internetGateway.externalName"),
        );
    }

    // The layout form imports subnets by key, the listed form on each item.
    let mut subnet_names = Map::new();
    let mut subnet_settings = Map::new();
    let mut subnets = Vec::new();
    // Subnet id -> the name of the managed resource the package renders for
    // it, and what the network calls the subnet (`vpcEndpoints[].subnets`).
    let mut subnet_resources: BTreeMap<&str, String> = BTreeMap::new();
    let mut subnet_keys: BTreeMap<&str, String> = BTreeMap::new();
    let mut table_names = Map::new();
    let mut table_settings = Map::new();
    let mut association_names = Map::new();
    let mut routes = Map::new();
    let mut no_default_routes = Map::new();
    let mut additional_keys = Vec::new();
    for (tier, zone, key, slot) in plan.slots() {
        let subnet = slot.subnet;
        subnet_resources.insert(&subnet.id, format!("{rendered_as}-{key}"));
        // Whether instances get a public IP is the subnet's own setting, said
        // whatever its tier (rule 5).
        let mut settings = stated_settings(&subnet.settings);
        settings.insert(
            "mapPublicIpOnLaunch".to_string(),
            json!(subnet.map_public_ip),
        );
        settings.insert("tags".to_string(), stated_tags(&subnet.tags));
        // Associations are imported under `<tier>-<zone>`; a further subnet of
        // a tier in a zone under its own name (`layout.rs`, L7).
        let mut association_key = key.clone();
        let path = if listed {
            let item = format!("{rendered_as}-{key}");
            if key != format!("{tier}-{zone}") {
                association_key.clone_from(&item);
            }
            subnet_keys.insert(&subnet.id, item.clone());
            let mut listing = json!({
                "name": item,
                "externalName": subnet.id,
                "managementPolicies": observe_only(),
                "availabilityZone": zone,
                "public": tier == "public",
            });
            if let Some(table) = plan.stated_table(tier, zone, slot) {
                listing["routeTable"] = json!(table);
            }
            // `classify` lets a listed subnet have one IPv6 range at most.
            if let Some(cidr) = subnet.ipv6_cidrs.first() {
                let field = plan.ipv6.listed_field();
                listing["ipv6"] =
                    json!({ field: cidr, "assignAddressOnCreation": subnet.assign_ipv6 });
            }
            // L9: an IPv6-only subnet says so where another has its IPv4 range.
            if subnet.ipv6_only() {
                settings.remove("ipv6Native");
                listing["ipv6"]["native"] = json!(true);
            } else {
                listing["cidr"] = json!(subnet.cidr);
            }
            listing["forProvider"] = Value::Object(settings);
            subnets.push(listing);
            format!("subnets[{item}].externalName")
        } else {
            // The layout turns assigning on for a subnet with an IPv6 range
            // and has no field of its own to say otherwise (rule 6).
            if !subnet.ipv6_cidrs.is_empty() {
                settings.insert(
                    "assignIpv6AddressOnCreation".to_string(),
                    json!(subnet.assign_ipv6),
                );
            }
            subnet_keys.insert(&subnet.id, key.clone());
            subnet_names.insert(key.clone(), json!(subnet.id));
            subnet_settings.insert(key.clone(), Value::Object(settings));
            format!("subnetLayout.externalNames.{key}")
        };
        association_names.insert(association_key.clone(), json!(slot.association));
        books.adopted(
            Piece::new(scan, "ec2:subnet", &subnet.id).tagged(&subnet.tags),
            &xr,
            at(&path),
        );
        books.adopted(
            Piece::new(scan, "ec2:route-table-association", slot.association),
            &xr,
            at(&format!(
                "routeTables.associationExternalNames.{association_key}"
            )),
        );
    }
    let used = plan.used_tables();
    let twin_of = |table: &RouteTable| {
        left_behind(
            &table.tags,
            used.iter().map(|(_, used)| (used.id.as_str(), &used.tags)),
        )
    };
    for (key, table) in plan.tables() {
        table_names.insert(key.clone(), json!(table.id));
        table_settings.insert(key.clone(), json!({ "tags": stated_tags(&table.tags) }));
        let piece = Piece::new(scan, "ec2:route-table", &table.id).tagged(&table.tags);
        let path = at(&format!("routeTables.externalNames.{key}"));
        if plan.is_spare(&table.id) {
            // Rule 18.
            additional_keys.push(key.clone());
            let note = format!(
                "Nothing is associated with this route table, so it is not in use.{}",
                twin_of(table)
            );
            books.adopted_noting(piece, &xr, path, note);
        } else {
            books.adopted(piece, &xr, path);
        }
        // Rule 15. The default routes are part of the table's entry; every
        // route the network states has one of its own.
        let said = plan.routes(&key, table, &bundle.endpoints);
        if said.no_defaults {
            no_default_routes.insert(key.clone(), json!(false));
        }
        let route_id = |route: &Route| format!("{}/{}", table.id, route.destination);
        let mut stated = Vec::new();
        for route in said.stated {
            stated.push(json!({
                "destination": route.destination,
                "target": route.target,
                "externalName": format!("{}_{}", table.id, route.destination),
            }));
            books.adopted(
                Piece::new(scan, "ec2:route", &route_id(route)),
                &xr,
                at(&format!(
                    "routeTables.routes.{key}[{}].externalName",
                    route.destination
                )),
            );
        }
        if !stated.is_empty() {
            routes.insert(key.clone(), Value::Array(stated));
        }
        for (route, why) in said.left_out {
            let target = if route.target.is_empty() {
                "an unrecognised target"
            } else {
                &route.target
            };
            books.misfit(
                Piece::new(scan, "ec2:route", &route_id(route)),
                format!(
                    "sends {} to {target}; {why}, so this route stays outside the manifests. Route table {} itself is adopted as it is.",
                    route.destination, table.id
                ),
            );
        }
    }

    let mut network = Map::new();
    if own {
        network.insert("region".to_string(), json!(scan.region));
        network.insert(
            "providerConfigRef".to_string(),
            json!({ "name": reach.provider_config, "kind": "ProviderConfig" }),
        );
    } else {
        network.insert("name".to_string(), json!(name));
        if let Some(account) = &reach.account {
            network.insert("account".to_string(), json!(account));
        }
        network.insert("region".to_string(), json!(scan.region));
    }
    network.insert("managementPolicies".to_string(), observe_only());

    let mut vpc_spec = json!({
        "externalName": vpc.id,
        "managementPolicies": observe_only(),
        "forProvider": { "tags": stated_tags(&vpc.tags) },
    });
    // Said as they are, on or off; `classify` lets only a VPC whose settings
    // are known through.
    for (key, setting) in [
        ("enableDnsSupport", vpc.dns_support),
        ("enableDnsHostnames", vpc.dns_hostnames),
    ] {
        if let Some(setting) = setting {
            vpc_spec["forProvider"][key] = json!(setting);
        }
    }
    if !vpc.tenancy.is_empty() {
        vpc_spec["forProvider"]["instanceTenancy"] = json!(vpc.tenancy);
    }
    // A range from a pool is stated as the pool and its length, never as the
    // range. A Network gives the pool's id and has to say `enabled`; the
    // Foundation finds one of its own IPv4 or private IPv6 pools by name.
    let by_id = |pool: &str, netmask: u8| json!({ "enabled": true, "poolId": pool, "netmaskLength": netmask });
    let from_pool = |pool: &str, netmask: u8| {
        if own {
            by_id(pool, netmask)
        } else {
            let (key, value) = pools.reference(pool);
            json!({ key: value, "netmaskLength": netmask })
        }
    };
    let mut ipam_spec = Map::new();
    match &plan.ipv4 {
        // The listed form cannot take its IPv4 range from a pool (`layout.rs`).
        Ipv4::Pool { pool, netmask } if !listed => {
            ipam_spec.insert("ipv4".to_string(), from_pool(pool, *netmask));
        }
        Ipv4::Stated | Ipv4::Pool { .. } => vpc_spec["cidr"] = json!(vpc.cidr),
    }
    match &plan.ipv6 {
        Ipv6::None => {}
        Ipv6::Amazon => vpc_spec["ipv6"] = json!({ "amazonProvided": { "enabled": true } }),
        // The Foundation passes this one on as it is, to the Network.
        Ipv6::Pool {
            pool,
            netmask,
            public: true,
        } => {
            ipam_spec.insert("ipv6Gua".to_string(), by_id(pool, *netmask));
        }
        Ipv6::Pool {
            pool,
            netmask,
            public: false,
        } => {
            ipam_spec.insert("ipv6Ula".to_string(), from_pool(pool, *netmask));
        }
    }
    if let Some(planning) = Planning::of(books.out, scan, vpc, plan, pools) {
        ipam_spec.insert("resourcePlanning".to_string(), planning.spec());
        planning.enter(books.out, &xr, &at("ipam.resourcePlanning"));
    }
    if !ipam_spec.is_empty() {
        network.insert("ipam".to_string(), Value::Object(ipam_spec));
    }
    if let Some(eigw) = plan.eigw {
        network.insert(
            "egressOnlyInternetGateway".to_string(),
            json!({
                "externalName": eigw.id,
                "managementPolicies": observe_only(),
                "forProvider": { "tags": stated_tags(&eigw.tags) },
            }),
        );
        books.adopted(
            Piece::new(scan, "ec2:egress-only-internet-gateway", &eigw.id).tagged(&eigw.tags),
            &xr,
            at("egressOnlyInternetGateway.externalName"),
        );
    }
    let without = format!("VPC {} is adopted without it.", vpc.id);

    // Rule 16. A range is told apart by what it is: a VPC has it once.
    let mut secondary_cidrs = Vec::new();
    for association in &vpc.secondary_cidrs {
        let piece = Piece::new(scan, "ec2:vpc-cidr-block-association", &association.id);
        let Some(name) = dns_label(&association.cidr) else {
            books.misfit(piece, format!("the scan got no IPv4 range for this association, and a Network states it. {without}"));
            continue;
        };
        books.adopted(
            piece,
            &xr,
            at(&format!("vpc.secondaryCidrs[{name}].externalName")),
        );
        secondary_cidrs.push(
            json!({ "name": name, "cidr": association.cidr, "externalName": association.id }),
        );
    }
    if !secondary_cidrs.is_empty() {
        vpc_spec["secondaryCidrs"] = Value::Array(secondary_cidrs);
    }
    network.insert("vpc".to_string(), vpc_spec);
    match &plan.form {
        Form::Listed => {
            network.insert("subnets".to_string(), Value::Array(subnets));
        }
        Form::Layout {
            public_netmask,
            private_netmask,
            subnet_ipv4_pool,
            subnet_ipv6_pool,
        } => {
            // A tier the VPC has no subnet of is turned off.
            let tier = |netmask: &Option<u8>| match netmask {
                Some(netmask) => json!({ "enabled": true, "netmaskLength": netmask }),
                None => json!({ "enabled": false }),
            };
            let mut subnet_layout = json!({
                "public": tier(public_netmask),
                "private": tier(private_netmask),
            });
            // With no subnets at all the zones do not matter, and an empty
            // list would only fall back to the package's default.
            if !plan.zones.is_empty() {
                subnet_layout["availabilityZones"] = json!(plan.zones);
                subnet_layout["externalNames"] = Value::Object(subnet_names);
                subnet_layout["forProvider"] = Value::Object(subnet_settings);
                subnet_layout["managementPolicies"] = observe_only();
            }
            if let Some(pool) = subnet_ipv4_pool {
                subnet_layout["ipv4PoolId"] = json!(pool);
            }
            if let Some((pool, netmask)) = subnet_ipv6_pool {
                subnet_layout["ipv6PoolId"] = json!(pool);
                subnet_layout["ipv6NetmaskLength"] = json!(netmask);
            }
            network.insert("subnetLayout".to_string(), subnet_layout);
        }
    }
    if let Some(igw) = plan.igw {
        network.insert(
            "internetGateway".to_string(),
            json!({
                "externalName": igw.id,
                "managementPolicies": observe_only(),
                "forProvider": { "tags": stated_tags(&igw.tags) },
            }),
        );
    }
    // A VPC may have none but its main table.
    if !table_names.is_empty() {
        let mut route_tables = json!({
            "externalNames": table_names,
            "associationExternalNames": association_names,
            "forProvider": table_settings,
            "managementPolicies": observe_only(),
        });
        if !additional_keys.is_empty() {
            additional_keys.sort();
            route_tables["additionalKeys"] = json!(additional_keys);
        }
        if !routes.is_empty() {
            route_tables["routes"] = Value::Object(routes);
        }
        if !no_default_routes.is_empty() {
            route_tables["defaultRoutes"] = Value::Object(no_default_routes);
        }
        network.insert("routeTables".to_string(), route_tables);
    }

    let nat = match &plan.nat {
        Nat::Placed {
            strategy,
            single,
            by_zone,
        } => {
            let mut nat_names = Map::new();
            let mut nat_settings = Map::new();
            let mut eip_names = Map::new();
            let mut eip_settings = Map::new();
            for (zone, gateway) in by_zone {
                nat_names.insert(zone.clone(), json!(gateway.id));
                nat_settings.insert(
                    zone.clone(),
                    json!({ "connectivityType": gateway.connectivity, "tags": stated_tags(&gateway.tags) }),
                );
                books.adopted(
                    Piece::new(scan, "ec2:nat-gateway", &gateway.id).tagged(&gateway.tags),
                    &xr,
                    at(&format!("nat.externalNames.{zone}")),
                );
                // `classify` places a NAT gateway only when it has exactly one address.
                for allocation in &gateway.allocation_ids {
                    eip_names.insert(zone.clone(), json!(allocation));
                    // An address the scan could not read states nothing: the
                    // package then renders its own tags for it, and the plan
                    // check reports them as not read. Never `{}` for unknown.
                    if let Some(address) = scan.address(allocation) {
                        let mut settings = json!({ "tags": stated_tags(&address.tags) });
                        if !address.domain.is_empty() {
                            settings["domain"] = json!(address.domain);
                        }
                        if !address.customer_owned_pool.is_empty() {
                            settings["customerOwnedIpv4Pool"] = json!(address.customer_owned_pool);
                        }
                        eip_settings.insert(zone.clone(), settings);
                    }
                    books.adopted(
                        address_piece(scan, allocation),
                        &xr,
                        at(&format!("nat.eipExternalNames.{zone}")),
                    );
                }
            }
            let mut nat = json!({
                "enabled": true,
                "strategy": strategy,
                "externalNames": nat_names,
                "eipExternalNames": eip_names,
                "forProvider": nat_settings,
                "managementPolicies": observe_only(),
            });
            if !eip_settings.is_empty() {
                nat["eipForProvider"] = Value::Object(eip_settings);
            }
            if let Some(single) = single {
                // The first zone is where the one gateway goes unless told otherwise.
                if plan.zones.first() != Some(single) {
                    nat["singleAzSuffix"] = json!(single);
                }
                let additional: Vec<&String> =
                    by_zone.keys().filter(|zone| *zone != single).collect();
                if !additional.is_empty() {
                    nat["additionalAzSuffixes"] = json!(additional);
                }
            }
            nat
        }
        other => {
            if let Nat::Unplaced(why) = other {
                let reason = format!(
                    "{why}, so the Network cannot hold this VPC's NAT gateways. VPC {} is adopted without them.",
                    vpc.id
                );
                for gateway in &bundle.nats {
                    nat_gateway(books, scan, gateway, &reason);
                }
            }
            // Off twice over: the released Foundation can put a default's
            // `enabled: true` back over a `false`, and then this still holds.
            json!({ "enabled": false, "strategy": "None" })
        }
    };
    network.insert("nat".to_string(), nat);

    // Rule 13: the one transit gateway attachment, in the subnets it is in.
    let mut attached = false;
    for attachment in &bundle.attachments {
        let piece = Piece::new(scan, "ec2:transit-gateway-vpc-attachment", &attachment.id)
            .tagged(&attachment.tags);
        if attached {
            books.misfit(
                piece,
                format!(
                    "a second transit gateway attachment of VPC {} (to {}); a Network renders one attachment (90-transit-gateway). {without}",
                    vpc.id, attachment.transit_gateway_id
                ),
            );
            continue;
        }
        // One that failed, was rejected or is on its way out is still listed.
        if attachment.state != "available" {
            books.misfit(
                piece,
                format!(
                    "attaches VPC {} to transit gateway {} and is in state \"{}\", not available. {without}",
                    vpc.id, attachment.transit_gateway_id, attachment.state
                ),
            );
            continue;
        }
        let mut subnet_refs: Vec<&String> = attachment
            .subnet_ids
            .iter()
            .filter_map(|subnet| subnet_resources.get(subnet.as_str()))
            .collect();
        subnet_refs.sort();
        if subnet_refs.is_empty() || subnet_refs.len() != attachment.subnet_ids.len() {
            books.misfit(
                piece,
                format!(
                    "attaches VPC {} to transit gateway {}, but the scan cannot tell which of the VPC's subnets it is in ({} named), and a Network's attachment names its subnets; left alone it would name every private subnet with an IPv4 range (90-transit-gateway). {without}",
                    vpc.id,
                    attachment.transit_gateway_id,
                    if attachment.subnet_ids.is_empty() { "none".to_string() } else { attachment.subnet_ids.join(", ") }
                ),
            );
            continue;
        }
        attached = true;
        let subnet_refs: Vec<Value> = subnet_refs
            .into_iter()
            .map(|name| json!({ "name": name }))
            .collect();
        let mut settings = stated_settings(&attachment.settings);
        settings.insert("subnetIdRefs".to_string(), Value::Array(subnet_refs));
        settings.insert("tags".to_string(), stated_tags(&attachment.tags));
        network.insert(
            "transitGateway".to_string(),
            json!({
                "enabled": true,
                "externalName": attachment.id,
                "managementPolicies": observe_only(),
                "config": { "tgwId": attachment.transit_gateway_id },
                "forProvider": settings,
            }),
        );
        books.adopted(piece, &xr, at("transitGateway.externalName"));
    }

    // Rule 14: the flow logs of the VPC itself, the first in a place of its own.
    let mut more_flow_logs = Vec::new();
    let mut flow_log_names = Names::default();
    for flow_log in &bundle.flow_logs {
        let piece = Piece::new(scan, "ec2:flow-log", &flow_log.id).tagged(&flow_log.tags);
        let (config, mut for_provider) =
            match layout::flow_log_config(scan, flow_log, !network.contains_key("flowLogs")) {
                Ok(stated) => stated,
                Err(why) => {
                    books.misfit(piece, format!("{why}. {without}"));
                    continue;
                }
            };
        for_provider.insert("tags".to_string(), stated_tags(&flow_log.tags));
        let mut stated = json!({
            "externalName": flow_log.id,
            "managementPolicies": observe_only(),
            "config": config,
            "forProvider": for_provider,
        });
        if network.contains_key("flowLogs") {
            let wanted = flow_log
                .tags
                .get("Name")
                .and_then(|name| dns_label(name))
                .unwrap_or_else(|| flow_log.id.clone());
            let name = flow_log_names.assign(&flow_log.id, &wanted, "flow-log");
            books.adopted(
                piece,
                &xr,
                at(&format!("additionalFlowLogs[{name}].externalName")),
            );
            stated["name"] = json!(name);
            more_flow_logs.push(stated);
        } else {
            books.adopted(piece, &xr, at("flowLogs.externalName"));
            stated["enabled"] = json!(true);
            network.insert("flowLogs".to_string(), stated);
        }
    }
    if !more_flow_logs.is_empty() {
        network.insert(
            "additionalFlowLogs".to_string(),
            Value::Array(more_flow_logs),
        );
    }

    // Rule 17: the VPC endpoints, each with what it is attached to. The
    // package derives the names of the attachments, and an endpoint's entry
    // in the ledger stands for them.
    let mut endpoints = Vec::new();
    let mut endpoint_names = Names::default();
    for endpoint in &bundle.endpoints {
        let piece = Piece::new(scan, "ec2:vpc-endpoint", &endpoint.id).tagged(&endpoint.tags);
        if endpoint.requester_managed {
            books.out_of_scope(piece, requester_managed(endpoint));
            continue;
        }
        if let Some(why) = plan.refuses(endpoint) {
            books.misfit(piece, format!("{why}. {without}"));
            continue;
        }
        // `s3` of `com.amazonaws.us-east-1.s3`; all of any other name.
        let service = endpoint
            .service
            .strip_prefix(&format!("com.amazonaws.{}.", scan.region))
            .unwrap_or(&endpoint.service);
        let name = endpoint_names.assign(&endpoint.id, service, "endpoint");
        let mut stated = json!({
            "name": name,
            "type": endpoint.kind,
            "serviceName": endpoint.service,
            "externalName": endpoint.id,
            "managementPolicies": observe_only(),
            "forProvider": { "tags": stated_tags(&endpoint.tags) },
        });
        if endpoint.kind == "Gateway" {
            let mut keys: Vec<String> = endpoint
                .route_table_ids
                .iter()
                .filter_map(|id| plan.table_key(id))
                .collect();
            keys.sort();
            stated["routeTables"] = json!(keys);
        } else {
            let mut keys: Vec<&String> = endpoint
                .subnet_ids
                .iter()
                .filter_map(|id| subnet_keys.get(id.as_str()))
                .collect();
            keys.sort();
            stated["subnets"] = json!(keys);
        }
        if endpoint.kind == "Interface" {
            stated["securityGroupIds"] = json!(endpoint.security_group_ids);
            if let Some(enabled) = endpoint.private_dns {
                stated["privateDnsEnabled"] = json!(enabled);
            }
        }
        books.adopted(
            piece,
            &xr,
            at(&format!("vpcEndpoints[{name}].externalName")),
        );
        endpoints.push(stated);
    }
    if !endpoints.is_empty() {
        network.insert("vpcEndpoints".to_string(), Value::Array(endpoints));
    }

    // Pieces of the VPC a Network has no slot for.
    for table in &bundle.route_tables {
        if plan.table_key(&table.id).is_some() {
            edge_associations(books, scan, table, &without);
            continue;
        }
        let piece = Piece::new(scan, "ec2:route-table", &table.id).tagged(&table.tags);
        if table
            .associations
            .iter()
            .any(|association| association.main)
        {
            books.out_of_scope(
                piece,
                "the VPC's main route table, which AWS creates with the VPC and deletes only with it; no subnet uses it and the Network leaves it alone (one that managed it would have to leave `Delete` out of `routeTables.managementPolicies`)",
            );
        } else {
            let why = match table.associations.first() {
                Some(association) => format!(
                    "this route table is associated with {}, and a Network associates its route tables with its own subnets only",
                    association.gateway_id.as_ref().or(association.subnet_id.as_ref()).map_or("nothing the scan knows", String::as_str)
                ),
                None => format!("no subnet uses this route table, and a Network has room for {} of those", layout::SPARE_TABLES),
            };
            books.misfit(piece, format!("{why}.{} {without}", twin_of(table)));
        }
        let because = format!("this route is in route table {}, which the Network does not have (see that table's entry). {without}", table.id);
        for route in layout::made_routes(table, &bundle.endpoints) {
            books.misfit(
                Piece::new(
                    scan,
                    "ec2:route",
                    &format!("{}/{}", table.id, route.destination),
                ),
                &because,
            );
        }
        edge_associations(books, scan, table, &without);
    }
    // A gateway no route of the VPC points at carries no traffic.
    let idle = |gateway: &Gateway, twin: &str| {
        let routed = bundle
            .route_tables
            .iter()
            .flat_map(|table| &table.routes)
            .any(|route| route.target == gateway.id);
        match twin.is_empty() || routed {
            true => "",
            false => " No route of the VPC points at it, so it is not in use.",
        }
    };
    for gateway in &bundle.igws {
        if plan.igw.is_none_or(|igw| igw.id != gateway.id) {
            let why = if plan.igw.is_some() {
                "a second internet gateway on the VPC; a Network has one"
            } else {
                "the VPC has no public subnet, and a Network only has an internet gateway when it has one"
            };
            let twin = left_behind(
                &gateway.tags,
                plan.igw.map(|igw| (igw.id.as_str(), &igw.tags)),
            );
            books.misfit(
                Piece::new(scan, "ec2:internet-gateway", &gateway.id).tagged(&gateway.tags),
                format!("{why}.{twin}{} {without}", idle(gateway, &twin)),
            );
        }
    }
    for gateway in &bundle.eigws {
        if plan.eigw.is_none_or(|eigw| eigw.id != gateway.id) {
            let why = if plan.eigw.is_some() {
                "a second egress-only internet gateway on the VPC; a Network has one"
            } else if matches!(plan.ipv6, Ipv6::None) {
                "the VPC has no IPv6 range, and a Network only has an egress-only internet gateway when it does"
            } else {
                "the VPC has no private subnet, and a Network only has an egress-only internet gateway for private subnets"
            };
            let twin = left_behind(
                &gateway.tags,
                plan.eigw.map(|eigw| (eigw.id.as_str(), &eigw.tags)),
            );
            books.misfit(
                Piece::new(scan, "ec2:egress-only-internet-gateway", &gateway.id)
                    .tagged(&gateway.tags),
                format!("{why}.{twin}{} {without}", idle(gateway, &twin)),
            );
        }
    }

    if !own {
        return Some(Value::Object(network));
    }
    // Filed like the other XRs outside the Foundation: under the account's
    // Foundation name, `management`, or the id of an account that has neither.
    let account = match &reach.account {
        Some(name) => name.clone(),
        None if books.out.management_account.as_deref() == Some(scan.account.as_str()) => {
            "management".to_string()
        }
        None => scan.account.clone(),
    };
    let namespace = books.out.namespace.clone();
    books.out.manifests.push(Manifest {
        path: format!("networks/{account}/{}/{name}.yaml", scan.region),
        document: json!({
            "apiVersion": "aws.hops.ops.com.ai/v1alpha1",
            "kind": "Network",
            "metadata": { "name": name, "namespace": namespace },
            "spec": Value::Object(network),
        }),
    });
    None
}

/// What the tags say of a resource of a VPC that a Network has no place
/// for, when one of the `adopted` resources (id and tags; the same kind, in
/// the same VPC) carries the same `crossplane-name` and `crossplane-kind`.
///
/// The provider writes those two on what it manages, from the managed
/// resource's name and kind. Two live resources with one such pair were
/// made for one managed resource, which can have kept track of one only:
/// the adopted one is in use by the VPC, so this is the one left behind.
/// That is as far as the tags go; nothing here says who made it or when.
/// Empty when the tags do not say it: no `crossplane-name`, or no adopted
/// resource with the same one and the same `crossplane-kind` (or none).
fn left_behind<'t>(tags: &Tags, adopted: impl IntoIterator<Item = (&'t str, &'t Tags)>) -> String {
    let Some(name) = tags.get("crossplane-name").filter(|name| !name.is_empty()) else {
        return String::new();
    };
    let kind = tags.get("crossplane-kind");
    let twin = adopted.into_iter().find(|(_, other)| {
        other.get("crossplane-name") == Some(name) && other.get("crossplane-kind") == kind
    });
    let Some((id, twin_tags)) = twin else {
        return String::new();
    };
    let called = match twin_tags.get("Name") {
        Some(called) if !called.is_empty() => format!(" ({called})"),
        _ => String::new(),
    };
    let same = if kind.is_some() {
        "`crossplane-name` and `crossplane-kind` tags"
    } else {
        "`crossplane-name` tag"
    };
    format!(
        " It carries the same {same} (`{name}`) as {id}{called}, which is adopted: it looks like a duplicate of that one, left behind by a control plane that made both and kept track of one."
    )
}

fn nat_gateway(books: &mut Books, scan: &RegionScan, gateway: &NatGateway, reason: &str) {
    books.misfit(
        Piece::new(scan, "ec2:nat-gateway", &gateway.id).tagged(&gateway.tags),
        reason,
    );
    for allocation in &gateway.allocation_ids {
        books.misfit(address_piece(scan, allocation), reason);
    }
}

/// Edge associations (a gateway routed through a table) exist in no layout.
fn edge_associations(books: &mut Books, scan: &RegionScan, table: &RouteTable, without: &str) {
    for association in &table.associations {
        if let Some(gateway) = &association.gateway_id {
            books.misfit(
                Piece::new(scan, "ec2:route-table-association", &association.id),
                format!(
                    "routes gateway {gateway} through route table {}; a Network only associates subnets. {without}",
                    table.id
                ),
            );
        }
    }
}

/// Enters a VPC that does not fit, and its pieces as misfits pointing at it.
fn reject(books: &mut Books, scan: &RegionScan, bundle: &Bundle, reason: &str) {
    let vpc = bundle.vpc;
    books.misfit(
        Piece::new(scan, "ec2:vpc", &vpc.id).tagged(&vpc.tags),
        reason,
    );
    let because = format!(
        "its VPC {} does not fit a Network, so nothing in it can be adopted (see that VPC's entry)",
        vpc.id
    );

    for subnet in &bundle.subnets {
        books.misfit(
            Piece::new(scan, "ec2:subnet", &subnet.id).tagged(&subnet.tags),
            &because,
        );
    }
    let every_subnet_has_a_table = bundle.subnets.iter().all(|subnet| {
        bundle
            .route_tables
            .iter()
            .flat_map(|table| &table.associations)
            .any(|association| association.subnet_id.as_deref() == Some(subnet.id.as_str()))
    });
    for table in &bundle.route_tables {
        let piece = Piece::new(scan, "ec2:route-table", &table.id).tagged(&table.tags);
        let main = table
            .associations
            .iter()
            .any(|association| association.main);
        let used = table
            .associations
            .iter()
            .any(|association| !association.main);
        if main && !used && every_subnet_has_a_table {
            books.out_of_scope(
                piece,
                "the VPC's main route table, which AWS creates with the VPC; no subnet uses it",
            );
        } else {
            books.misfit(piece, &because);
        }
        for route in layout::made_routes(table, &bundle.endpoints) {
            books.misfit(
                Piece::new(
                    scan,
                    "ec2:route",
                    &format!("{}/{}", table.id, route.destination),
                ),
                &because,
            );
        }
        for association in table
            .associations
            .iter()
            .filter(|association| !association.main)
        {
            books.misfit(
                Piece::new(scan, "ec2:route-table-association", &association.id),
                &because,
            );
        }
    }
    for gateway in &bundle.igws {
        books.misfit(
            Piece::new(scan, "ec2:internet-gateway", &gateway.id).tagged(&gateway.tags),
            &because,
        );
    }
    for gateway in &bundle.eigws {
        books.misfit(
            Piece::new(scan, "ec2:egress-only-internet-gateway", &gateway.id).tagged(&gateway.tags),
            &because,
        );
    }
    for gateway in &bundle.nats {
        nat_gateway(books, scan, gateway, &because);
    }
    for attachment in &bundle.attachments {
        books.misfit(
            Piece::new(scan, "ec2:transit-gateway-vpc-attachment", &attachment.id)
                .tagged(&attachment.tags),
            &because,
        );
    }
    for flow_log in &bundle.flow_logs {
        books.misfit(
            Piece::new(scan, "ec2:flow-log", &flow_log.id).tagged(&flow_log.tags),
            &because,
        );
    }
    for association in &vpc.secondary_cidrs {
        books.misfit(
            Piece::new(scan, "ec2:vpc-cidr-block-association", &association.id),
            &because,
        );
    }
    for endpoint in &bundle.endpoints {
        let piece = Piece::new(scan, "ec2:vpc-endpoint", &endpoint.id).tagged(&endpoint.tags);
        match endpoint.requester_managed {
            true => books.out_of_scope(piece, requester_managed(endpoint)),
            false => books.misfit(piece, &because),
        }
    }
}

/// Why an endpoint AWS reports as `RequesterManaged` is nobody's to describe.
fn requester_managed(endpoint: &Endpoint) -> String {
    format!(
        "a VPC endpoint for {} that an AWS service made and manages (AWS reports it as RequesterManaged): it is that service's, not the Network's",
        endpoint.service
    )
}

/// The default VPC and everything in it is left alone.
fn default_vpc(books: &mut Books, scan: &RegionScan, bundle: &Bundle) {
    let vpc = bundle.vpc;
    let reason = if scan.pieces_read {
        "the region's default VPC, which AWS creates; nobody lays it out deliberately and its shape is not one a Network has"
    } else {
        "the region's default VPC, which AWS creates; nobody lays it out deliberately and its shape is not one a Network has. Nothing else here could be mapped, so its subnets and gateway were not read"
    };
    books.out_of_scope(
        Piece::new(scan, "ec2:vpc", &vpc.id).tagged(&vpc.tags),
        reason,
    );
    let because = format!(
        "belongs to the default VPC {}, which is out of scope",
        vpc.id
    );

    for subnet in &bundle.subnets {
        books.out_of_scope(
            Piece::new(scan, "ec2:subnet", &subnet.id).tagged(&subnet.tags),
            &because,
        );
    }
    for table in &bundle.route_tables {
        books.out_of_scope(
            Piece::new(scan, "ec2:route-table", &table.id).tagged(&table.tags),
            &because,
        );
        for route in layout::made_routes(table, &bundle.endpoints) {
            books.out_of_scope(
                Piece::new(
                    scan,
                    "ec2:route",
                    &format!("{}/{}", table.id, route.destination),
                ),
                &because,
            );
        }
        for association in table
            .associations
            .iter()
            .filter(|association| !association.main)
        {
            books.out_of_scope(
                Piece::new(scan, "ec2:route-table-association", &association.id),
                &because,
            );
        }
    }
    for gateway in &bundle.igws {
        books.out_of_scope(
            Piece::new(scan, "ec2:internet-gateway", &gateway.id).tagged(&gateway.tags),
            &because,
        );
    }
    for gateway in &bundle.eigws {
        books.out_of_scope(
            Piece::new(scan, "ec2:egress-only-internet-gateway", &gateway.id).tagged(&gateway.tags),
            &because,
        );
    }
    for gateway in &bundle.nats {
        books.out_of_scope(
            Piece::new(scan, "ec2:nat-gateway", &gateway.id).tagged(&gateway.tags),
            &because,
        );
        for allocation in &gateway.allocation_ids {
            books.out_of_scope(address_piece(scan, allocation), &because);
        }
    }
    for attachment in &bundle.attachments {
        books.out_of_scope(
            Piece::new(scan, "ec2:transit-gateway-vpc-attachment", &attachment.id)
                .tagged(&attachment.tags),
            &because,
        );
    }
    for flow_log in &bundle.flow_logs {
        books.out_of_scope(
            Piece::new(scan, "ec2:flow-log", &flow_log.id).tagged(&flow_log.tags),
            &because,
        );
    }
    for association in &vpc.secondary_cidrs {
        books.out_of_scope(
            Piece::new(scan, "ec2:vpc-cidr-block-association", &association.id),
            &because,
        );
    }
    for endpoint in &bundle.endpoints {
        books.out_of_scope(
            Piece::new(scan, "ec2:vpc-endpoint", &endpoint.id).tagged(&endpoint.tags),
            &because,
        );
    }
}

/// Flow logs of single subnets, which no Network can hold, whatever the VPC
/// looks like. The flow logs of the VPC itself went with the VPC (rule 14).
fn subnet_flow_logs(books: &mut Books, scan: &RegionScan, bundle: &Bundle, fate: &Fate) {
    let vpc = bundle.vpc;
    for flow_log in &scan.flow_logs {
        if !bundle
            .subnets
            .iter()
            .any(|subnet| subnet.id == flow_log.resource_id)
        {
            continue;
        }
        let piece = Piece::new(scan, "ec2:flow-log", &flow_log.id).tagged(&flow_log.tags);
        let reason = format!(
            "flow log of subnet {}; a Network renders a flow log for the whole VPC only (91-flow-logs).",
            flow_log.resource_id
        );
        match fate {
            Fate::Default => books.out_of_scope(
                piece,
                format!(
                    "belongs to the default VPC {}, which is out of scope",
                    vpc.id
                ),
            ),
            Fate::Adopted => books.misfit(
                piece,
                format!("{reason} VPC {} is adopted without it.", vpc.id),
            ),
            Fate::Misfit => books.misfit(piece, reason),
        }
    }
}

/// Enters a resource no VPC of this account claimed. `owner` is empty where
/// AWS reports none; `vpc` is empty for a gateway attached to nothing.
fn stray(books: &mut Books, scanned: &BTreeSet<&str>, piece: Piece, owner: &str, vpc: &str) {
    let scan = piece.scan;
    if books.entered(scan, piece.id) {
        return;
    }
    if !scan.owns(owner) {
        // Counted in the owner's account, when the scan reads that account.
        if !scanned.contains(owner) {
            books.out_of_scope(
                piece,
                format!(
                    "shared into account {} by account {owner}, which this scan did not read",
                    scan.account
                ),
            );
        }
    } else if vpc.is_empty() {
        books.misfit(
            piece,
            "is not attached to any VPC; a Network only holds what belongs to its VPC",
        );
    } else {
        books.misfit(
            piece,
            format!(
                "belongs to {vpc}, which is not in a VPC account {} owns; a Network only holds pieces that live in the VPC's own account",
                scan.account
            ),
        );
    }
}

/// Everything in this account and region that no VPC of the account claimed.
fn strays(books: &mut Books, scan: &RegionScan, scanned: &BTreeSet<&str>) {
    let first = |ids: &[String]| ids.first().cloned().unwrap_or_default();

    for vpc in &scan.vpcs {
        stray(
            books,
            scanned,
            Piece::new(scan, "ec2:vpc", &vpc.id).tagged(&vpc.tags),
            &vpc.owner_id,
            &vpc.id,
        );
    }
    for subnet in &scan.subnets {
        let piece = Piece::new(scan, "ec2:subnet", &subnet.id).tagged(&subnet.tags);
        stray(books, scanned, piece, &subnet.owner_id, &subnet.vpc_id);
    }
    for table in &scan.route_tables {
        let piece = Piece::new(scan, "ec2:route-table", &table.id).tagged(&table.tags);
        stray(books, scanned, piece, &table.owner_id, &table.vpc_id);
    }
    for gateway in &scan.internet_gateways {
        let piece = Piece::new(scan, "ec2:internet-gateway", &gateway.id).tagged(&gateway.tags);
        stray(
            books,
            scanned,
            piece,
            &gateway.owner_id,
            &first(&gateway.vpc_ids),
        );
    }
    for gateway in &scan.egress_only_gateways {
        let piece =
            Piece::new(scan, "ec2:egress-only-internet-gateway", &gateway.id).tagged(&gateway.tags);
        stray(books, scanned, piece, "", &first(&gateway.vpc_ids));
    }
    for gateway in &scan.nat_gateways {
        let piece = Piece::new(scan, "ec2:nat-gateway", &gateway.id).tagged(&gateway.tags);
        stray(books, scanned, piece, "", &gateway.vpc_id);
        for allocation in &gateway.allocation_ids {
            stray(
                books,
                scanned,
                address_piece(scan, allocation),
                "",
                &gateway.vpc_id,
            );
        }
    }
    // Those of NAT gateways are entered already.
    for address in scan.addresses.iter().flatten() {
        if books.entered(scan, &address.allocation_id) {
            continue;
        }
        let piece = address_piece(scan, &address.allocation_id);
        let place = match address.attached_to.as_str() {
            "" => "nothing uses this elastic IP".to_string(),
            on => format!("this elastic IP is on {on}"),
        };
        if address.service_managed.is_empty() {
            books.misfit(piece, format!("{place}, and a Network renders one for each NAT gateway only (70-nat-gateways)"));
        } else {
            books.out_of_scope(
                piece,
                format!("AWS made this elastic IP for a service of its own (`{}`) and gives it back with what it is for", address.service_managed),
            );
        }
    }
    for endpoint in &scan.endpoints {
        let piece = Piece::new(scan, "ec2:vpc-endpoint", &endpoint.id).tagged(&endpoint.tags);
        stray(books, scanned, piece, &endpoint.owner_id, &endpoint.vpc_id);
    }
    for attachment in &scan.transit_gateway_attachments {
        // The transit gateway's owner sees every attachment; the VPC's owner counts it.
        let piece = Piece::new(scan, "ec2:transit-gateway-vpc-attachment", &attachment.id)
            .tagged(&attachment.tags);
        stray(
            books,
            scanned,
            piece,
            &attachment.vpc_owner_id,
            &attachment.vpc_id,
        );
    }
    for flow_log in &scan.flow_logs {
        let piece = Piece::new(scan, "ec2:flow-log", &flow_log.id).tagged(&flow_log.tags);
        if flow_log.resource_id.starts_with("vpc-") || flow_log.resource_id.starts_with("subnet-") {
            stray(books, scanned, piece, "", &flow_log.resource_id);
        } else if !books.entered(scan, &flow_log.id) {
            books.out_of_scope(
                piece,
                format!(
                    "records {}, which is not a VPC or a subnet; outside what a Network describes",
                    flow_log.resource_id
                ),
            );
        }
    }
}
