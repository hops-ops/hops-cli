//! VPCs and what hangs off them: the managed resource kinds the Network
//! package renders, from `domains::network::Inventory`.
//!
//! Only this domain's builder edits this file. `live/mod.rs` says how a kind
//! is added; `live/organization.rs` is the worked example.
//!
//! # The kinds
//! Every AWS managed resource kind in the templates of the Network package
//! (`functions/render/*.gotmpl`, branch `feat/scan-import-network-fixes`), with the
//! provider's external name (`config/externalname.go` of
//! provider-upjet-aws), which is what a synthesizer is asked for:
//!
//! | Kind | Template | External name |
//! |------|----------|---------------|
//! | `VPC` | `10-vpc` | the VPC id |
//! | `VPCIPv4CidrBlockAssociation` | `11-vpc-secondary-cidrs` | the association id (`vpc-cidr-assoc-…`) |
//! | `Subnet` | `50-subnets` | the subnet id |
//! | `InternetGateway` | `60-internet-gateway` | the gateway id |
//! | `EgressOnlyInternetGateway` | `61-egress-only-igw` | the gateway id |
//! | `EIP` | `70-nat-gateways` | the allocation id |
//! | `NATGateway` | `70-nat-gateways` | the gateway id |
//! | `RouteTable` | `80-route-tables` | the route table id |
//! | `RouteTableAssociation` | `80-route-tables` | the association id (`rtbassoc-…`) |
//! | `Route` | `60`, `61`, `70`, `81-routes` | `<route table id>_<destination>` |
//! | `TransitGatewayVPCAttachment` | `90-transit-gateway` | the attachment id |
//! | `FlowLog` | `91-flow-logs` | the flow log id |
//! | `VPCEndpoint` | `92-vpc-endpoints` | the endpoint id |
//! | `VPCEndpointRouteTableAssociation` | `92-vpc-endpoints` | `<endpoint id>/<route table id>` |
//! | `VPCEndpointSubnetAssociation` | `92-vpc-endpoints` | `<endpoint id>/<subnet id>` |
//! | `VPCEndpointSecurityGroupAssociation` | `92-vpc-endpoints` | `<endpoint id>/<security group id>` |
//!
//! The package also renders `VPCIpamPool` and `VPCIpamPoolCidr`
//! (`20-ipam-planning-pools`, `21-ipam-planning-cidrs`): the planning pools of
//! a network that carves its own subnets out of IPAM. They are IPAM pools, so
//! the IPAM domain's file is where they are registered (one kind has one
//! entry).
//!
//! A default route (`60`, `61`, `70`) is rendered without an external name:
//! the package has no field for one. The provider finds a route by its route
//! table and destination (`verify/identity.rs` derives the same), so it is
//! imported all the same. A route the network states (`81-routes`) has one.
//!
//! # What the package sets and the scan states
//! Next to every external name the package takes a `forProvider` whose keys
//! replace the template's own. `domains::network` states with it every field
//! a template would otherwise fix to a value of its own, from what it read:
//! - `tags` of every kind that has them: the whole live map, without `aws:`
//!   keys and the provider's own five;
//! - `VPC.enableDnsSupport`, `.enableDnsHostnames`, `.instanceTenancy`;
//! - `Subnet.mapPublicIpOnLaunch`, and `.assignIpv6AddressOnCreation` where
//!   the layout would turn it on;
//! - `NATGateway.connectivityType`, `EIP.domain`;
//! - what no template mentions and the provider would reset, where it is not
//!   at the value silence means (`domains::network`, `Settings`): of a
//!   `Subnet`, `TransitGatewayVPCAttachment`, `FlowLog` and `EIP`;
//! - `TransitGatewayVPCAttachment.subnetIds` (as `subnetIdRefs`, naming the
//!   subnet resources), `FlowLog.trafficType`, `.logDestinationType`,
//!   `.logDestination`, `.iamRoleArn` (through `flowLogs.config`, or where
//!   that cannot say them through its `forProvider`),
//!   `.deliverCrossAccountRole`, `.maxAggregationInterval`;
//! - `VPCEndpoint.vpcEndpointType`, `.serviceName`, `.privateDnsEnabled`.
//!
//! What is left for a template to decide is what `classify` checks against
//! live before it lets a VPC through: ranges, zones, which table a subnet
//! uses, the default routes.
//!
//! # What has no ledger entry of its own
//! Some managed resources stand for a line of another live resource. They
//! return that one's ledger resource with their own fields, so it counts as
//! exact only when all of them are, and one that is not there holds it back
//! too ([`part_of`]):
//! - a default route: a route has no id in AWS, it is a line of a route
//!   table, and the ledger has it that way (`domains::network`: "routes are
//!   part of their route table"). A route the network states is in the ledger
//!   (`ec2:route`, `<route table id>/<destination>`), and that is what its
//!   `Route` returns. The two are told apart by the external name, which the
//!   package renders for a stated route only;
//! - what a VPC endpoint is attached to: the three association kinds return
//!   the endpoint. AWS lists the attachments on the endpoint and gives them
//!   no id. An attachment the network leaves out goes unnoticed here, as the
//!   provider would not notice it either: it reads the endpoint's own lists
//!   back, and plans nothing for them when they are not stated
//!   (`internal/service/ec2/vpc_endpoint.go`: `route_table_ids`,
//!   `subnet_ids` and `security_group_ids` are optional and computed).
//!
//! # What is stated as live
//! Every value comes from the inventory. Where the provider does not read a
//! field back from AWS, the value AWS holds for it is stated instead:
//! - `ipv4IpamPoolId` and `ipv6IpamPoolId` of a VPC or a subnet: the pool
//!   that lists the range as given to it (`ec2 get-ipam-pool-allocations`).
//!   EC2 never names the pool of an IPv4 range, and says only `IPAM Managed`
//!   for an IPv6 one. Absent when no pool the scan read lists the range;
//! - `ipv4NetmaskLength`: the length of the IPv4 range. `ipv6NetmaskLength`:
//!   the length of the IPv6 range, unless Amazon provided it (the provider
//!   reports none then);
//! - `assignGeneratedIpv6CidrBlock`: whether the VPC's IPv6 range is
//!   Amazon-provided, which is how the provider reads it.
//!
//! # Parameters the provider never reads back
//! Declared `write-only:` on the `Kind` lines, so not compared and listed
//! in the plan with the value the package sets, beside the value stated
//! above where there is one. Read in upbound/terraform-provider-aws at
//! 582d6d5ef287:
//! - a VPC's `ipv4IpamPoolId` and `ipv4NetmaskLength`: the read of
//!   `internal/service/ec2/vpc_.go` never sets them;
//! - a subnet's `ipv4IpamPoolId`, `ipv4NetmaskLength`, `ipv6IpamPoolId` and
//!   `ipv6NetmaskLength`: the read of `vpc_subnet.go` sets none of them.
//!
//! A VPC's two IPv6 parameters are not in that list and stay compared. The
//! provider does read `ipv6NetmaskLength` back (from the range, unless
//! Amazon provided it: `vpc_.go:790-795`). `ipv6IpamPoolId` it reads as
//! nothing for an Amazon range, as the pool EC2 names for any other, and
//! keeps from the spec only when EC2 says `IPAM Managed` (`vpc_.go:781-788`);
//! for that last case the value stated above is the pool that lists the
//! range, so a package that names another pool shows as a difference the
//! provider itself would not plan.
//!
//! # Assumptions
//! - Ids of these kinds are unique within a region. A subnet or VPC shared
//!   with another account is listed in both; the owner's copy is the one the
//!   ledger counts, so it is the one returned.
//! - A managed resource states its region, and the live resource is looked
//!   for there. One that states none is looked for in every region read.
//! - The associations of a VPC endpoint state no `id`: what the provider
//!   gives them is a hash (`a-<endpoint id><hash>`), and nothing refers to it.
//! - A VPC has at most one IPv6 range that counts (`classify` adopts no VPC
//!   with more); the first is reported, as the provider does.
//! - `FlowLog.logDestination` is the ARN as `ec2 describe-flow-logs` gives
//!   it, or for a flow log AWS lists with a log group name only, the ARN the
//!   provider makes of that name (`RegionScan::flow_log_destination`). The
//!   provider strips a trailing `:*` from a log group ARN before it creates
//!   a flow log (`vpc_flow_log.go:246-247`); whether AWS ever reports one
//!   with it is not known here, and nothing is stripped on either side.
//!
//! # Not read by the scan
//! A field is called unread below when AWS always has a value for it and the
//! answer had none: from an older `aws` CLI, say, or a recording of one. With
//! the value there, the entry says nothing.
//! - `EIP`: `domain`, `tags` and `customerOwnedIpv4Pool` where
//!   `ec2 describe-addresses` could not be read; the address is then known
//!   only as the allocation id its NAT gateway holds, and the scan states
//!   none of them for it.
//! - `Subnet`: `enableDns64`, `ipv6Native` and the two resource-name records.
//!   `privateDnsHostnameTypeOnLaunch` is not read at all, nor stated: it is
//!   optional and computed (`vpc_subnet.go:180-185`), so the provider plans
//!   nothing for a spec without it.
//! - `TransitGatewayVPCAttachment`: its three options, and `subnetIds` where
//!   the answer named none (the scan adopts no such attachment).
//! - `FlowLog`: `maxAggregationInterval`.
//! - `NATGateway`: `availabilityZoneAddress` of a regional gateway, which the
//!   scan does not adopt.
//! - `VPCEndpointSecurityGroupAssociation`: `replaceDefaultAssociation`, which
//!   is no property of anything in AWS but an order to the provider, to take
//!   the VPC's default group off the endpoint. The package states `false`
//!   (since 9ea4709), so the entry says something only of a package that does
//!   not: see the kind's rules.
//! - `VPCEndpoint`: its policy, IP address type and DNS options. The scan does
//!   not state them and the package renders none, and the provider then plans
//!   nothing for them (same file: all three are optional and computed).

use super::{Kind, Live};
use crate::commands::scan::core::Resource;
use crate::commands::scan::domains::network::{Endpoint, RegionScan, Tags};
use crate::commands::scan::domains::Inventory;
use crate::commands::scan::verify::identity::annotation;
use serde_json::{json, Map, Value};

const GROUP: &str = "ec2.aws.m.upbound.io";

pub(super) const KINDS: &[Kind] = &[
    Kind {
        group: GROUP,
        kind: "VPC",
        ledger: "ec2:vpc",
        sets: &[
            "write-only:ipv4IpamPoolId",
            "write-only:ipv4NetmaskLength",
            // `internal/service/ec2/vpc_.go:60-150`.
            "unstated:assignGeneratedIpv6CidrBlock",
            "unstated:enableDnsSupport=true",
            "unstated:instanceTenancy=default",
            "unstated:ipv6IpamPoolId",
            "unstated:ipv6NetmaskLength",
        ],
        live: vpc,
    },
    Kind {
        group: GROUP,
        kind: "Subnet",
        ledger: "ec2:subnet",
        sets: &[
            "write-only:ipv4IpamPoolId",
            "write-only:ipv4NetmaskLength",
            "write-only:ipv6IpamPoolId",
            "write-only:ipv6NetmaskLength",
            // `vpc_subnet.go`; read back by `resourceSubnetFlatten` (`:794-833`).
            "unstated:assignIpv6AddressOnCreation",
            "unstated:customerOwnedIpv4Pool",
            "unstated:enableDns64",
            "unstated:enableLniAtDeviceIndex",
            "unstated:enableResourceNameDnsARecordOnLaunch",
            "unstated:enableResourceNameDnsAaaaRecordOnLaunch",
            "unstated:ipv6Native",
            "unstated:mapCustomerOwnedIpOnLaunch",
            "unstated:mapPublicIpOnLaunch",
            "unstated:outpostArn",
        ],
        live: subnet,
    },
    Kind {
        group: GROUP,
        kind: "InternetGateway",
        ledger: "ec2:internet-gateway",
        sets: &[],
        live: internet_gateway,
    },
    Kind {
        group: GROUP,
        kind: "EgressOnlyInternetGateway",
        ledger: "ec2:egress-only-internet-gateway",
        sets: &[],
        live: egress_only_gateway,
    },
    Kind {
        group: GROUP,
        kind: "EIP",
        ledger: "ec2:elastic-ip",
        // `ec2_eip.go:427`. `address` and `associateWithPrivateIp` are never read.
        sets: &["unstated:customerOwnedIpv4Pool"],
        live: elastic_ip,
    },
    Kind {
        group: GROUP,
        kind: "NATGateway",
        ledger: "ec2:nat-gateway",
        // `vpc_nat_gateway.go:369-418`.
        sets: &[
            "unstated:allocationId",
            "unstated:availabilityZoneAddress",
            "unstated:connectivityType=public",
            "unstated:subnetId",
        ],
        live: nat_gateway,
    },
    Kind {
        group: GROUP,
        kind: "RouteTable",
        ledger: "ec2:route-table",
        sets: &[],
        live: route_table,
    },
    Kind {
        group: GROUP,
        kind: "RouteTableAssociation",
        ledger: "ec2:route-table-association",
        // `vpc_route_table_association.go:137-141`.
        sets: &["unstated:gatewayId", "unstated:subnetId"],
        live: route_table_association,
    },
    Kind {
        group: GROUP,
        kind: "Route",
        // Or `ec2:route-table`, for a default route.
        ledger: "ec2:route",
        // `vpc_route.go:343-376`. `networkInterfaceId` is computed; the
        // destination is part of what the route is found by.
        sets: &[
            "unstated:carrierGatewayId",
            "unstated:coreNetworkArn",
            "unstated:egressOnlyGatewayId",
            "unstated:gatewayId",
            "unstated:localGatewayId",
            "unstated:natGatewayId",
            "unstated:odbNetworkArn",
            "unstated:transitGatewayId",
            "unstated:vpcEndpointId",
            "unstated:vpcPeeringConnectionId",
        ],
        live: route,
    },
    Kind {
        group: GROUP,
        kind: "TransitGatewayVPCAttachment",
        ledger: "ec2:transit-gateway-vpc-attachment",
        // `transitgateway_vpc_attachment.go:229-234`.
        sets: &[
            "subnetIds",
            "unstated:applianceModeSupport=disable",
            "unstated:dnsSupport=enable",
            "unstated:ipv6Support=disable",
        ],
        live: transit_gateway_attachment,
    },
    Kind {
        group: GROUP,
        kind: "FlowLog",
        ledger: "ec2:flow-log",
        // `vpc_flow_log.go`, all `ForceNew`. `destinationOptions` left out
        // passes only with its defaults: the suppression covers the block's
        // count and not what is in it (`internal/verify/diff.go:16`).
        sets: &[
            "unstated:deliverCrossAccountRole",
            r#"unstated:destinationOptions=|{"fileFormat":"plain-text","hiveCompatiblePartitions":false,"perHourPartition":false}"#,
            "unstated:destinationOptions.fileFormat=plain-text",
            "unstated:destinationOptions.hiveCompatiblePartitions",
            "unstated:destinationOptions.perHourPartition",
            "unstated:eniId",
            "unstated:iamRoleArn",
            "unstated:logDestinationType=cloud-watch-logs",
            "unstated:maxAggregationInterval=600",
            "unstated:regionalNatGatewayId",
            "unstated:subnetId",
            "tagFieldSpecification",
            "unstated:tagFieldSpecification",
            "unstated:trafficType",
            "unstated:transitGatewayAttachmentId",
            "unstated:transitGatewayId",
            "unstated:vpcId",
        ],
        live: flow_log,
    },
    Kind {
        group: GROUP,
        kind: "VPCIPv4CidrBlockAssociation",
        ledger: "ec2:vpc-cidr-block-association",
        // `vpc_ipv4_cidr_block_association.go`: the read sets the range and
        // the VPC and never these two (`:154-155`), and without a default
        // there is nothing to plan for one left out.
        sets: &["write-only:ipv4IpamPoolId", "write-only:ipv4NetmaskLength"],
        live: cidr_association,
    },
    Kind {
        group: GROUP,
        kind: "VPCEndpoint",
        ledger: "ec2:vpc-endpoint",
        // `vpc_endpoint.go:58-270`, all `ForceNew`. `autoAccept` is never
        // read and has no default; the blocks `dnsOptions` and
        // `subnetConfiguration` are computed, like every other parameter.
        sets: &[
            "unstated:resourceConfigurationArn",
            "unstated:serviceName",
            "unstated:serviceNetworkArn",
            "unstated:vpcEndpointType=Gateway",
        ],
        live: endpoint,
    },
    Kind {
        group: GROUP,
        kind: "VPCEndpointRouteTableAssociation",
        ledger: "ec2:vpc-endpoint",
        sets: &[],
        live: |inventory, name, rendered| {
            attached(inventory, name, rendered, "routeTableId", |of| {
                &of.route_table_ids
            })
        },
    },
    Kind {
        group: GROUP,
        kind: "VPCEndpointSubnetAssociation",
        ledger: "ec2:vpc-endpoint",
        sets: &[],
        live: |inventory, name, rendered| {
            attached(inventory, name, rendered, "subnetId", |of| &of.subnet_ids)
        },
    },
    Kind {
        group: GROUP,
        kind: "VPCEndpointSecurityGroupAssociation",
        ledger: "ec2:vpc-endpoint",
        // `vpc_endpoint_security_group_association.go:37-42`: `false` by
        // default and `ForceNew`. AWS has no such value and the read sets
        // none (`:119-141`; Terraform's own import does, `:232`, which the
        // provider does not run). So left out, it is planned from nothing to
        // `false` and the update is refused.
        sets: &[
            "write-only:replaceDefaultAssociation",
            "unstated:replaceDefaultAssociation",
        ],
        live: |inventory, name, rendered| {
            let live = attached(inventory, name, rendered, "securityGroupId", |of| {
                &of.security_group_ids
            })?;
            Some(Live {
                unread: &["replaceDefaultAssociation"],
                ..live
            })
        },
    },
];

/// The scans a managed resource may live in: those of the region it states.
fn scans<'i>(
    inventory: &'i Inventory,
    rendered: &'i Value,
) -> impl Iterator<Item = &'i RegionScan> {
    let region = rendered["spec"]["forProvider"]["region"]
        .as_str()
        .filter(|region| !region.is_empty());
    inventory
        .network
        .regions
        .iter()
        .filter(move |scan| region.is_none_or(|region| scan.region == region))
}

/// The first hit of `pick`, preferring one in the account that owns what it
/// found (`owner` gives the owner AWS reported, empty when it reports none).
fn find<'i, T>(
    inventory: &'i Inventory,
    rendered: &'i Value,
    pick: impl Fn(&'i RegionScan) -> Option<T>,
    owner: impl Fn(&T) -> &str,
) -> Option<(&'i RegionScan, T)> {
    let mut found = None;
    for scan in scans(inventory, rendered) {
        let Some(hit) = pick(scan) else { continue };
        if scan.owns(owner(&hit)) {
            return Some((scan, hit));
        }
        found.get_or_insert((scan, hit));
    }
    found
}

/// The start of every `atProvider`: the id and the region the provider reports.
fn observed(scan: &RegionScan, id: &str) -> Map<String, Value> {
    let mut fields = Map::new();
    fields.insert("id".to_string(), json!(id));
    fields.insert("region".to_string(), json!(scan.region));
    fields
}

fn set(fields: &mut Map<String, Value>, key: &str, value: impl Into<Value>) {
    fields.insert(key.to_string(), value.into());
}

fn tags(tags: &Tags) -> Value {
    json!(tags)
}

/// The prefix length of a range (`16` of `10.0.0.0/16`).
fn netmask(cidr: &str) -> Option<u8> {
    cidr.split_once('/')?.1.parse().ok()
}

fn vpc(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let (scan, vpc) = find(
        inventory,
        rendered,
        |scan| scan.vpcs.iter().find(|vpc| vpc.id == external_name),
        |vpc| &vpc.owner_id,
    )?;
    let pool = |cidr: &str| {
        inventory
            .network
            .pool_of(&inventory.ipam, scan, "vpc", &vpc.id, cidr)
    };
    let mut fields = observed(scan, &vpc.id);
    set(&mut fields, "ownerId", vpc.owner_id.as_str());
    set(&mut fields, "cidrBlock", vpc.cidr.as_str());
    set(&mut fields, "instanceTenancy", vpc.tenancy.as_str());
    set(&mut fields, "tags", tags(&vpc.tags));
    if let Some(enabled) = vpc.dns_support {
        set(&mut fields, "enableDnsSupport", enabled);
    }
    if let Some(enabled) = vpc.dns_hostnames {
        set(&mut fields, "enableDnsHostnames", enabled);
    }
    if let Some(length) = netmask(&vpc.cidr) {
        set(&mut fields, "ipv4NetmaskLength", length);
    }
    if let Some(pool) = pool(&vpc.cidr) {
        set(&mut fields, "ipv4IpamPoolId", pool);
    }
    match vpc.ipv6.first() {
        None => set(&mut fields, "assignGeneratedIpv6CidrBlock", false),
        Some(block) => {
            let amazon = block.pool == "Amazon";
            set(&mut fields, "ipv6CidrBlock", block.cidr.as_str());
            set(&mut fields, "assignGeneratedIpv6CidrBlock", amazon);
            if !amazon {
                if let Some(length) = netmask(&block.cidr) {
                    set(&mut fields, "ipv6NetmaskLength", length);
                }
                // An address pool that is not IPAM's is named by EC2 itself.
                let named = (!block.pool.is_empty() && block.pool != "IPAM Managed")
                    .then(|| block.pool.clone());
                if let Some(pool) = pool(&block.cidr).or(named) {
                    set(&mut fields, "ipv6IpamPoolId", pool);
                }
            }
        }
    }
    Some(Live {
        resource: scan.resource("ec2:vpc", &vpc.id, Some(&vpc.tags)),
        at_provider: Value::Object(fields),
        unread: if vpc.dns_support.is_some() {
            &[]
        } else {
            &["enableDnsSupport"]
        },
    })
}

fn subnet(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let (scan, subnet) = find(
        inventory,
        rendered,
        |scan| {
            scan.subnets
                .iter()
                .find(|subnet| subnet.id == external_name)
        },
        |subnet| &subnet.owner_id,
    )?;
    let pool = |cidr: &str| {
        inventory
            .network
            .pool_of(&inventory.ipam, scan, "subnet", &subnet.id, cidr)
    };
    let mut fields = observed(scan, &subnet.id);
    set(&mut fields, "ownerId", subnet.owner_id.as_str());
    set(&mut fields, "vpcId", subnet.vpc_id.as_str());
    set(&mut fields, "availabilityZone", subnet.zone.as_str());
    set(&mut fields, "availabilityZoneId", subnet.zone_id.as_str());
    set(&mut fields, "cidrBlock", subnet.cidr.as_str());
    set(&mut fields, "mapPublicIpOnLaunch", subnet.map_public_ip);
    set(
        &mut fields,
        "assignIpv6AddressOnCreation",
        subnet.assign_ipv6,
    );
    set(&mut fields, "tags", tags(&subnet.tags));
    fields.extend(subnet.settings.clone());
    if let Some(length) = netmask(&subnet.cidr) {
        set(&mut fields, "ipv4NetmaskLength", length);
    }
    if let Some(pool) = pool(&subnet.cidr) {
        set(&mut fields, "ipv4IpamPoolId", pool);
    }
    if let Some(cidr) = subnet.ipv6_cidrs.first() {
        set(&mut fields, "ipv6CidrBlock", cidr.as_str());
        if let Some(pool) = pool(cidr) {
            set(&mut fields, "ipv6IpamPoolId", pool);
            if let Some(length) = netmask(cidr) {
                set(&mut fields, "ipv6NetmaskLength", length);
            }
        }
    }
    Some(Live {
        resource: scan.resource("ec2:subnet", &subnet.id, Some(&subnet.tags)),
        at_provider: Value::Object(fields),
        // What EC2 says of every subnet. Of the others it says nothing for a
        // subnet that is not on an Outpost, and the provider reads that as no
        // value.
        unread: &[
            "enableDns64",
            "enableResourceNameDnsARecordOnLaunch",
            "enableResourceNameDnsAaaaRecordOnLaunch",
            "ipv6Native",
        ],
    })
}

fn internet_gateway(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let (scan, gateway) = find(
        inventory,
        rendered,
        |scan| {
            scan.internet_gateways
                .iter()
                .find(|gateway| gateway.id == external_name)
        },
        |gateway| &gateway.owner_id,
    )?;
    let mut fields = observed(scan, &gateway.id);
    set(&mut fields, "ownerId", gateway.owner_id.as_str());
    set(&mut fields, "tags", tags(&gateway.tags));
    if let Some(vpc) = gateway.vpc_ids.first() {
        set(&mut fields, "vpcId", vpc.as_str());
    }
    Some(Live {
        resource: scan.resource("ec2:internet-gateway", &gateway.id, Some(&gateway.tags)),
        at_provider: Value::Object(fields),
        unread: &[],
    })
}

fn egress_only_gateway(
    inventory: &Inventory,
    external_name: &str,
    rendered: &Value,
) -> Option<Live> {
    let (scan, gateway) = find(
        inventory,
        rendered,
        |scan| {
            scan.egress_only_gateways
                .iter()
                .find(|gateway| gateway.id == external_name)
        },
        |_| "",
    )?;
    let mut fields = observed(scan, &gateway.id);
    set(&mut fields, "tags", tags(&gateway.tags));
    if let Some(vpc) = gateway.vpc_ids.first() {
        set(&mut fields, "vpcId", vpc.as_str());
    }
    Some(Live {
        resource: scan.resource(
            "ec2:egress-only-internet-gateway",
            &gateway.id,
            Some(&gateway.tags),
        ),
        at_provider: Value::Object(fields),
        unread: &[],
    })
}

/// An elastic IP is in the ledger through the NAT gateway that holds it, so
/// that is where it is looked for; what `describe-addresses` said about it,
/// if it could be read, is what is known of the address itself.
fn elastic_ip(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let (scan, allocation) = find(
        inventory,
        rendered,
        |scan| {
            scan.nat_gateways
                .iter()
                .flat_map(|gateway| &gateway.allocation_ids)
                .find(|allocation| *allocation == external_name)
        },
        |_| "",
    )?;
    let mut fields = observed(scan, allocation);
    set(&mut fields, "allocationId", allocation.as_str());
    let address = scan.address(allocation);
    if let Some(address) = address {
        set(&mut fields, "domain", address.domain.as_str());
        if !address.customer_owned_pool.is_empty() {
            set(
                &mut fields,
                "customerOwnedIpv4Pool",
                address.customer_owned_pool.as_str(),
            );
        }
        set(&mut fields, "tags", tags(&address.tags));
    }
    Some(Live {
        resource: scan.resource(
            "ec2:elastic-ip",
            allocation,
            address.map(|address| &address.tags),
        ),
        at_provider: Value::Object(fields),
        // An address the read did not list has nothing to state.
        unread: if address.is_some() {
            &[]
        } else {
            &["customerOwnedIpv4Pool", "domain", "tags"]
        },
    })
}

fn nat_gateway(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let (scan, gateway) = find(
        inventory,
        rendered,
        |scan| {
            scan.nat_gateways
                .iter()
                .find(|gateway| gateway.id == external_name)
        },
        |_| "",
    )?;
    let mut fields = observed(scan, &gateway.id);
    set(
        &mut fields,
        "connectivityType",
        gateway.connectivity.as_str(),
    );
    set(&mut fields, "vpcId", gateway.vpc_id.as_str());
    set(&mut fields, "subnetId", gateway.subnet_id.as_str());
    set(&mut fields, "tags", tags(&gateway.tags));
    if let Some(allocation) = gateway.allocation_ids.first() {
        set(&mut fields, "allocationId", allocation.as_str());
    }
    Some(Live {
        resource: scan.resource("ec2:nat-gateway", &gateway.id, Some(&gateway.tags)),
        at_provider: Value::Object(fields),
        // The provider reads it for a regional gateway only.
        unread: if gateway.regional {
            &["availabilityZoneAddress"]
        } else {
            &[]
        },
    })
}

fn route_table(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let (scan, table) = find(
        inventory,
        rendered,
        |scan| {
            scan.route_tables
                .iter()
                .find(|table| table.id == external_name)
        },
        |table| &table.owner_id,
    )?;
    let mut fields = observed(scan, &table.id);
    set(&mut fields, "ownerId", table.owner_id.as_str());
    set(&mut fields, "vpcId", table.vpc_id.as_str());
    set(&mut fields, "tags", tags(&table.tags));
    Some(Live {
        resource: scan.resource("ec2:route-table", &table.id, Some(&table.tags)),
        at_provider: Value::Object(fields),
        unread: &[],
    })
}

fn route_table_association(
    inventory: &Inventory,
    external_name: &str,
    rendered: &Value,
) -> Option<Live> {
    let (scan, (table, association)) = find(
        inventory,
        rendered,
        |scan| {
            scan.route_tables.iter().find_map(|table| {
                let association = table
                    .associations
                    .iter()
                    .find(|association| association.id == external_name)?;
                Some((table, association))
            })
        },
        |(table, _)| &table.owner_id,
    )?;
    let mut fields = observed(scan, &association.id);
    set(&mut fields, "routeTableId", table.id.as_str());
    if let Some(subnet) = &association.subnet_id {
        set(&mut fields, "subnetId", subnet.as_str());
    }
    if let Some(gateway) = &association.gateway_id {
        set(&mut fields, "gatewayId", gateway.as_str());
    }
    Some(Live {
        resource: scan.resource("ec2:route-table-association", &association.id, None),
        at_provider: Value::Object(fields),
        unread: &[],
    })
}

/// The `atProvider` field that holds a route's target, by what the target is.
fn target_field(target: &str) -> Option<&'static str> {
    const PREFIXES: &[(&str, &str)] = &[
        ("igw-", "gatewayId"),
        ("vgw-", "gatewayId"),
        ("nat-", "natGatewayId"),
        ("eigw-", "egressOnlyGatewayId"),
        ("tgw-", "transitGatewayId"),
        ("pcx-", "vpcPeeringConnectionId"),
        ("vpce-", "vpcEndpointId"),
        ("eni-", "networkInterfaceId"),
        ("lgw-", "localGatewayId"),
        ("cagw-", "carrierGatewayId"),
        ("arn:", "coreNetworkArn"),
    ];
    if target == "local" {
        return Some("gatewayId");
    }
    if target.starts_with("arn:") && target.contains(":odb:") {
        return Some("odbNetworkArn");
    }
    PREFIXES
        .iter()
        .find(|(prefix, _)| target.starts_with(prefix))
        .map(|(_, field)| *field)
}

/// CRC-32 (IEEE), the checksum Terraform's `StringHashcode` takes.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// The id the provider gives a route: `r-<route table id><hash of the
/// destination>` (`routeCreateID` of the Terraform provider).
fn route_id(table: &str, destination: &str) -> String {
    format!("r-{table}{}", crc32(destination.as_bytes()))
}

/// A route has no id of its own in AWS. The provider's external name is
/// `<route table id>_<destination>`, and the ledger counts it with its table
/// unless the network states it.
fn route(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    // No route table id holds `_`, and no destination does either.
    let (table_id, destination) = external_name.split_once('_')?;
    let (scan, (table, route)) = find(
        inventory,
        rendered,
        |scan| {
            let table = scan
                .route_tables
                .iter()
                .find(|table| table.id == table_id)?;
            let route = table
                .routes
                .iter()
                .find(|route| route.destination == destination)?;
            Some((table, route))
        },
        |(table, _)| &table.owner_id,
    )?;
    let mut fields = observed(scan, &route_id(&table.id, &route.destination));
    set(&mut fields, "routeTableId", table.id.as_str());
    let destination_field = if route.destination.starts_with("pl-") {
        "destinationPrefixListId"
    } else if route.destination.contains(':') {
        "destinationIpv6CidrBlock"
    } else {
        "destinationCidrBlock"
    };
    set(&mut fields, destination_field, route.destination.as_str());
    if let Some(field) = target_field(&route.target) {
        set(&mut fields, field, route.target.as_str());
    }
    let resource = match annotation(rendered) {
        Some(_) => scan.resource(
            "ec2:route",
            &format!("{}/{}", table.id, route.destination),
            None,
        ),
        None => scan.resource("ec2:route-table", &table.id, Some(&table.tags)),
    };
    Some(Live {
        resource,
        at_provider: Value::Object(fields),
        unread: &[],
    })
}

/// The live resource that a managed resource which imports nothing would add a
/// line to: a route's table, an association's VPC endpoint. What the files say
/// of that resource is then not what is live.
pub fn part_of(
    inventory: &Inventory,
    group: &str,
    kind: &str,
    external_name: &str,
    rendered: &Value,
) -> Option<Resource> {
    let (owner, look): (_, fn(&Inventory, &str, &Value) -> Option<Live>) = match kind {
        _ if group != GROUP => return None,
        "Route" => (external_name.split_once('_')?.0, route_table),
        "VPCEndpointRouteTableAssociation"
        | "VPCEndpointSubnetAssociation"
        | "VPCEndpointSecurityGroupAssociation" => (external_name.split_once('/')?.0, endpoint),
        _ => return None,
    };
    look(inventory, owner, rendered).map(|live| live.resource)
}

/// One more IPv4 range of a VPC. The provider reads the range and the VPC
/// (`vpc_ipv4_cidr_block_association.go:138-158`).
fn cidr_association(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let (scan, (vpc, association)) = find(
        inventory,
        rendered,
        |scan| {
            scan.vpcs.iter().find_map(|vpc| {
                let association = vpc
                    .secondary_cidrs
                    .iter()
                    .find(|association| association.id == external_name)?;
                Some((vpc, association))
            })
        },
        |(vpc, _)| &vpc.owner_id,
    )?;
    let mut fields = observed(scan, &association.id);
    set(&mut fields, "vpcId", vpc.id.as_str());
    set(&mut fields, "cidrBlock", association.cidr.as_str());
    Some(Live {
        resource: scan.resource("ec2:vpc-cidr-block-association", &association.id, None),
        at_provider: Value::Object(fields),
        unread: &[],
    })
}

fn find_endpoint<'i>(
    inventory: &'i Inventory,
    id: &str,
    rendered: &'i Value,
) -> Option<(&'i RegionScan, &'i Endpoint)> {
    find(
        inventory,
        rendered,
        |scan| scan.endpoints.iter().find(|endpoint| endpoint.id == id),
        |endpoint| &endpoint.owner_id,
    )
}

fn endpoint(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let (scan, endpoint) = find_endpoint(inventory, external_name, rendered)?;
    let mut fields = observed(scan, &endpoint.id);
    set(&mut fields, "ownerId", endpoint.owner_id.as_str());
    set(&mut fields, "vpcId", endpoint.vpc_id.as_str());
    set(&mut fields, "serviceName", endpoint.service.as_str());
    set(&mut fields, "vpcEndpointType", endpoint.kind.as_str());
    set(&mut fields, "state", endpoint.state.as_str());
    set(&mut fields, "requesterManaged", endpoint.requester_managed);
    set(
        &mut fields,
        "routeTableIds",
        json!(endpoint.route_table_ids),
    );
    set(&mut fields, "subnetIds", json!(endpoint.subnet_ids));
    set(
        &mut fields,
        "securityGroupIds",
        json!(endpoint.security_group_ids),
    );
    set(&mut fields, "tags", tags(&endpoint.tags));
    for (field, arn) in [
        (
            "resourceConfigurationArn",
            &endpoint.resource_configuration_arn,
        ),
        ("serviceNetworkArn", &endpoint.service_network_arn),
    ] {
        if !arn.is_empty() {
            set(&mut fields, field, arn.as_str());
        }
    }
    if let Some(enabled) = endpoint.private_dns {
        set(&mut fields, "privateDnsEnabled", enabled);
    }
    Some(Live {
        resource: scan.resource("ec2:vpc-endpoint", &endpoint.id, Some(&endpoint.tags)),
        at_provider: Value::Object(fields),
        unread: &[],
    })
}

/// One attachment of a VPC endpoint, `<endpoint id>/<child id>`: there when
/// the endpoint lists the child, which is how the provider looks for it
/// (`find.go:3341-3391`).
fn attached(
    inventory: &Inventory,
    external_name: &str,
    rendered: &Value,
    field: &str,
    children: fn(&Endpoint) -> &[String],
) -> Option<Live> {
    let (id, child) = external_name.split_once('/')?;
    let (scan, endpoint) = find_endpoint(inventory, id, rendered)?;
    let child = children(endpoint).iter().find(|listed| *listed == child)?;
    Some(Live {
        resource: scan.resource("ec2:vpc-endpoint", &endpoint.id, Some(&endpoint.tags)),
        at_provider: json!({ "region": scan.region, "vpcEndpointId": endpoint.id, field: child }),
        unread: &[],
    })
}

fn transit_gateway_attachment(
    inventory: &Inventory,
    external_name: &str,
    rendered: &Value,
) -> Option<Live> {
    let (scan, attachment) = find(
        inventory,
        rendered,
        |scan| {
            scan.transit_gateway_attachments
                .iter()
                .find(|attachment| attachment.id == external_name)
        },
        |attachment| &attachment.vpc_owner_id,
    )?;
    let mut fields = observed(scan, &attachment.id);
    set(
        &mut fields,
        "transitGatewayId",
        attachment.transit_gateway_id.as_str(),
    );
    set(&mut fields, "vpcId", attachment.vpc_id.as_str());
    set(&mut fields, "vpcOwnerId", attachment.vpc_owner_id.as_str());
    set(&mut fields, "tags", tags(&attachment.tags));
    fields.extend(attachment.settings.clone());
    if !attachment.subnet_ids.is_empty() {
        set(&mut fields, "subnetIds", json!(attachment.subnet_ids));
    }
    Some(Live {
        resource: scan.resource(
            "ec2:transit-gateway-vpc-attachment",
            &attachment.id,
            Some(&attachment.tags),
        ),
        at_provider: Value::Object(fields),
        // EC2 says all of these of every attachment, and one is in at least
        // one subnet: none means none was read.
        unread: &[
            "applianceModeSupport",
            "dnsSupport",
            "ipv6Support",
            "subnetIds",
        ],
    })
}

fn flow_log(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let (scan, flow_log) = find(
        inventory,
        rendered,
        |scan| {
            scan.flow_logs
                .iter()
                .find(|flow_log| flow_log.id == external_name)
        },
        |_| "",
    )?;
    let mut fields = observed(scan, &flow_log.id);
    set(&mut fields, "tags", tags(&flow_log.tags));
    let recorded = match flow_log
        .resource_id
        .split_once('-')
        .map(|(prefix, _)| prefix)
    {
        Some("vpc") => Some("vpcId"),
        Some("subnet") => Some("subnetId"),
        Some("eni") => Some("eniId"),
        Some("tgw") if flow_log.resource_id.starts_with("tgw-attach-") => {
            Some("transitGatewayAttachmentId")
        }
        Some("tgw") => Some("transitGatewayId"),
        Some("nat") => Some("regionalNatGatewayId"),
        _ => None,
    };
    if let Some(field) = recorded {
        set(&mut fields, field, flow_log.resource_id.as_str());
    }
    // What the answer left out is left out here: "live has no value".
    let destination = scan.flow_log_destination(flow_log).unwrap_or_default();
    for (field, value) in [
        ("trafficType", &flow_log.traffic_type),
        ("logDestinationType", &flow_log.destination_type),
        ("logDestination", &destination),
        ("iamRoleArn", &flow_log.role_arn),
        ("deliverCrossAccountRole", &flow_log.cross_account_role_arn),
    ] {
        if !value.is_empty() {
            set(&mut fields, field, value.as_str());
        }
    }
    if let Some(seconds) = flow_log.aggregation_interval {
        set(&mut fields, "maxAggregationInterval", seconds);
    }
    fields.extend(flow_log.settings.clone());
    Some(Live {
        resource: scan.resource("ec2:flow-log", &flow_log.id, Some(&flow_log.tags)),
        at_provider: Value::Object(fields),
        // EC2 says the interval of every flow log. File options and tag fields
        // it says only of one that has them, and the provider reads none as no
        // value.
        unread: &["maxAggregationInterval"],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scan::core::{Disposition, Resource};
    use crate::commands::scan::verify::compare::{differences, Why};
    use crate::commands::scan::verify::live::kind_of;
    use crate::commands::scan::verify::testing::{demo, plan_of, under, Status};

    fn in_region(region: &str) -> Value {
        json!({ "spec": { "forProvider": { "region": region } } })
    }

    fn at(account: &str, region: &str, kind: &str, id: &str) -> Resource {
        Resource::new(kind, id)
            .in_account(account)
            .in_region(region)
    }

    /// The ledger's entry has the `Name` tag too; the check ignores it.
    fn same(live: &Live, wanted: &Resource) -> bool {
        let found = &live.resource;
        (&found.kind, &found.id, &found.account, &found.region)
            == (&wanted.kind, &wanted.id, &wanted.account, &wanted.region)
    }

    #[test]
    fn a_vpc_states_what_the_templates_set() {
        let result = demo();
        let live = vpc(&result.inventory, "vpc-0e770001", &in_region("eu-west-1"))
            .expect("the analytics VPC");
        assert!(same(
            &live,
            &at("777777777777", "eu-west-1", "ec2:vpc", "vpc-0e770001")
        ));
        assert_eq!(live.resource.name.as_deref(), Some("analytics"));
        assert_eq!(
            live.at_provider,
            json!({
                "id": "vpc-0e770001",
                "region": "eu-west-1",
                "ownerId": "777777777777",
                "cidrBlock": "10.21.0.0/16",
                "ipv4NetmaskLength": 16,
                "instanceTenancy": "default",
                "enableDnsSupport": true,
                "enableDnsHostnames": true,
                // Amazon gave it its IPv6 range: no pool and no length.
                "assignGeneratedIpv6CidrBlock": true,
                "ipv6CidrBlock": "2a05:d018:abc:de00::/56",
                "tags": { "Name": "analytics" },
            })
        );
        assert!(live.unread.is_empty());
    }

    #[test]
    fn a_range_from_ipam_names_the_pool_that_lists_it() {
        let result = demo();
        let live = vpc(&result.inventory, "vpc-0a440002", &in_region("us-east-1"))
            .expect("the platform VPC");
        let observed = &live.at_provider;
        assert_eq!(observed["cidrBlock"], "10.4.0.0/16");
        assert_eq!(observed["ipv4IpamPoolId"], "ipam-pool-0a1b2c3d4e5f6a7bb");
        assert_eq!(observed["ipv4NetmaskLength"], 16);
        // EC2 says `IPAM Managed`; the pool's own list of allocations names it.
        assert_eq!(observed["ipv6IpamPoolId"], "ipam-pool-0a1b2c3d4e5f6a7bf");
        assert_eq!(observed["ipv6NetmaskLength"], 56);
        assert_eq!(observed["ipv6CidrBlock"], "fd7a:c3e0:1210:1200::/56");
        assert_eq!(observed["assignGeneratedIpv6CidrBlock"], false);

        // A range written out by hand has a length and no pool.
        let core = vpc(&result.inventory, "vpc-0a440001", &in_region("us-east-1")).unwrap();
        assert_eq!(core.at_provider["ipv4NetmaskLength"], 16);
        assert!(core.at_provider.get("ipv4IpamPoolId").is_none());
        assert!(core.at_provider.get("ipv6CidrBlock").is_none());
        assert_eq!(core.at_provider["assignGeneratedIpv6CidrBlock"], false);
    }

    #[test]
    fn what_is_shared_into_another_account_is_the_owners() {
        let result = demo();
        let listed: Vec<&str> = result
            .inventory
            .network
            .regions
            .iter()
            .filter(|scan| {
                scan.subnets
                    .iter()
                    .any(|subnet| subnet.id == "subnet-0a440001pria")
            })
            .map(|scan| scan.account.as_str())
            .collect();
        assert_eq!(listed, ["444444444444", "666666666666"]);
        for region in [in_region("us-east-1"), Value::Null] {
            let live = subnet(&result.inventory, "subnet-0a440001pria", &region).unwrap();
            assert!(same(
                &live,
                &at(
                    "444444444444",
                    "us-east-1",
                    "ec2:subnet",
                    "subnet-0a440001pria"
                )
            ));
            // The owner's copy of the VPC is the one whose DNS settings were read.
            let live = vpc(&result.inventory, "vpc-0a440001", &region).unwrap();
            assert!(same(
                &live,
                &at("444444444444", "us-east-1", "ec2:vpc", "vpc-0a440001")
            ));
            assert_eq!(live.at_provider["enableDnsSupport"], true);
        }
    }

    #[test]
    fn a_resource_is_looked_for_in_the_region_it_states() {
        let result = demo();
        let inventory = &result.inventory;
        assert!(vpc(inventory, "vpc-0e770001", &in_region("us-east-1")).is_none());
        assert!(subnet(inventory, "subnet-0a440001pria", &in_region("eu-west-1")).is_none());
        assert!(vpc(inventory, "vpc-nowhere", &Value::Null).is_none());
        assert!(route_table_association(inventory, "rtbassoc-nowhere", &Value::Null).is_none());
        assert!(route(inventory, "rtb-0a440002pub", &Value::Null).is_none());
        assert!(route(inventory, "rtb-0a440002pub_10.99.0.0/16", &Value::Null).is_none());
    }

    #[test]
    fn a_subnet_states_what_the_templates_set() {
        let result = demo();
        let live = subnet(
            &result.inventory,
            "subnet-0a440002pria",
            &in_region("us-east-1"),
        )
        .unwrap();
        assert_eq!(
            live.at_provider,
            json!({
                "id": "subnet-0a440002pria",
                "region": "us-east-1",
                "ownerId": "444444444444",
                "vpcId": "vpc-0a440002",
                "availabilityZone": "us-east-1a",
                "availabilityZoneId": "use1-az4",
                "cidrBlock": "10.4.16.0/20",
                "ipv4NetmaskLength": 20,
                // Cut from the VPC's range, not given by a pool: no pool, no length.
                "ipv6CidrBlock": "fd7a:c3e0:1210:1200::/64",
                "mapPublicIpOnLaunch": false,
                "assignIpv6AddressOnCreation": true,
                "enableDns64": false,
                "enableResourceNameDnsARecordOnLaunch": false,
                "enableResourceNameDnsAaaaRecordOnLaunch": false,
                "ipv6Native": false,
                "mapCustomerOwnedIpOnLaunch": false,
                "tags": { "Name": "platform-private-a", "ipam": "acme" },
            })
        );
        let on_the_outpost = subnet(
            &result.inventory,
            "subnet-0e990001prix",
            &in_region("eu-west-1"),
        )
        .unwrap()
        .at_provider;
        assert_eq!(
            on_the_outpost["outpostArn"],
            "arn:aws:outposts:eu-west-1:999999999999:outpost/op-0e990001"
        );
        assert_eq!(
            on_the_outpost["customerOwnedIpv4Pool"],
            "ipv4pool-coip-0e990001"
        );
        assert_eq!(on_the_outpost["mapCustomerOwnedIpOnLaunch"], true);
        let native = subnet(
            &result.inventory,
            "subnet-0e1c0001pria",
            &in_region("eu-west-1"),
        )
        .unwrap()
        .at_provider;
        assert_eq!(
            (&native["ipv6Native"], &native["enableDns64"]),
            (&json!(true), &json!(true))
        );
    }

    /// An answer from before EC2, or the `aws` that asked, had a setting: it is
    /// not known, which is not the same as off. What EC2 leaves out when there
    /// is none is none.
    #[test]
    fn a_setting_the_answer_did_not_have_is_unread_where_ec2_always_says_it() {
        let mut result = demo();
        for scan in &mut result.inventory.network.regions {
            scan.subnets
                .iter_mut()
                .for_each(|subnet| subnet.settings.clear());
            scan.transit_gateway_attachments
                .iter_mut()
                .for_each(|attachment| attachment.settings.clear());
            for flow_log in &mut scan.flow_logs {
                flow_log.settings.clear();
                flow_log.aggregation_interval = None;
            }
        }
        for (kind, id, wanted) in [
            (
                "Subnet",
                "subnet-0a440001pria",
                vec![
                    "enableDns64",
                    "enableResourceNameDnsARecordOnLaunch",
                    "enableResourceNameDnsAaaaRecordOnLaunch",
                    "ipv6Native",
                ],
            ),
            (
                "TransitGatewayVPCAttachment",
                "tgw-attach-0a440001",
                vec!["applianceModeSupport", "dnsSupport", "ipv6Support"],
            ),
            ("FlowLog", "fl-0a770001", vec!["maxAggregationInterval"]),
        ] {
            let known = kind_of(GROUP, kind).unwrap();
            let live = (known.live)(&result.inventory, id, &in_region("us-east-1")).unwrap();
            // Rendered with everything the scan does know.
            let rendered = live.at_provider.clone();
            let found: Vec<_> = differences(&rendered, &live, known.sets)
                .into_iter()
                .map(|difference| (difference.path, difference.why))
                .collect();
            let wanted: Vec<_> = wanted
                .into_iter()
                .map(|field| (format!("spec.forProvider.{field}"), Why::NotRead))
                .collect();
            assert_eq!(found, wanted, "{kind}");
        }
    }

    #[test]
    fn gateways_tables_and_associations_point_at_what_they_belong_to() {
        let result = demo();
        let inventory = &result.inventory;
        let region = in_region("us-east-1");

        let igw = internet_gateway(inventory, "igw-0a440002", &region).unwrap();
        assert_eq!(igw.at_provider["vpcId"], "vpc-0a440002");
        let eigw = egress_only_gateway(inventory, "eigw-0a440002", &region).unwrap();
        assert_eq!(eigw.at_provider["vpcId"], "vpc-0a440002");
        assert!(same(
            &eigw,
            &at(
                "444444444444",
                "us-east-1",
                "ec2:egress-only-internet-gateway",
                "eigw-0a440002"
            )
        ));

        let nat = nat_gateway(inventory, "nat-0a440002a", &region).unwrap();
        assert_eq!(nat.at_provider["connectivityType"], "public");
        assert_eq!(nat.at_provider["subnetId"], "subnet-0a440002puba");
        assert_eq!(nat.at_provider["allocationId"], "eipalloc-0a440002a");
        assert_eq!(
            nat.at_provider["tags"],
            json!({ "Name": "platform-nat-a", "ipam": "acme" })
        );

        let table = route_table(inventory, "rtb-0a440002pria", &region).unwrap();
        assert_eq!(table.at_provider["vpcId"], "vpc-0a440002");
        let association =
            route_table_association(inventory, "rtbassoc-0a440002pria", &region).unwrap();
        assert_eq!(
            association.at_provider,
            json!({
                "id": "rtbassoc-0a440002pria",
                "region": "us-east-1",
                "routeTableId": "rtb-0a440002pria",
                "subnetId": "subnet-0a440002pria",
            })
        );
        assert!(same(
            &association,
            &at(
                "444444444444",
                "us-east-1",
                "ec2:route-table-association",
                "rtbassoc-0a440002pria"
            )
        ));
    }

    #[test]
    fn an_elastic_ip_states_its_domain_and_tags_when_the_addresses_were_read() {
        let mut result = demo();
        let region = in_region("us-east-1");
        let live = elastic_ip(&result.inventory, "eipalloc-0a440002a", &region).unwrap();
        assert!(same(
            &live,
            &at(
                "444444444444",
                "us-east-1",
                "ec2:elastic-ip",
                "eipalloc-0a440002a"
            )
        ));
        assert_eq!(live.at_provider["id"], "eipalloc-0a440002a");
        assert_eq!(live.at_provider["domain"], "vpc");
        assert!(live.at_provider["tags"].is_object());
        assert!(live.unread.is_empty());
        for scan in &mut result.inventory.network.regions {
            for address in scan.addresses.iter_mut().flatten() {
                address.customer_owned_pool = "ipv4pool-coip-1".to_string();
            }
        }
        let live = elastic_ip(&result.inventory, "eipalloc-0a440002a", &region).unwrap();
        assert_eq!(live.at_provider["customerOwnedIpv4Pool"], "ipv4pool-coip-1");

        // The read failed: the address is still its NAT gateway's, and what
        // the templates set on it is reported as not read.
        for scan in &mut result.inventory.network.regions {
            scan.addresses = None;
        }
        let live = elastic_ip(&result.inventory, "eipalloc-0a440002a", &region).unwrap();
        assert_eq!(
            live.at_provider,
            json!({ "id": "eipalloc-0a440002a", "region": "us-east-1", "allocationId": "eipalloc-0a440002a" })
        );
        assert_eq!(live.unread, ["customerOwnedIpv4Pool", "domain", "tags"]);
        // An address no NAT gateway holds is not in the ledger, so not found.
        assert!(elastic_ip(&result.inventory, "eipalloc-unused", &region).is_none());
    }

    #[test]
    fn a_route_is_found_by_table_and_destination_and_imports_its_table() {
        let result = demo();
        let inventory = &result.inventory;
        let region = in_region("us-east-1");
        let table = at(
            "444444444444",
            "us-east-1",
            "ec2:route-table",
            "rtb-0a440002pria",
        );

        let ipv4 = route(inventory, "rtb-0a440002pria_0.0.0.0/0", &region).unwrap();
        assert!(same(&ipv4, &table));
        assert_eq!(
            ipv4.at_provider,
            json!({
                "id": "r-rtb-0a440002pria1080289494",
                "region": "us-east-1",
                "routeTableId": "rtb-0a440002pria",
                "destinationCidrBlock": "0.0.0.0/0",
                "natGatewayId": "nat-0a440002a",
            })
        );
        let ipv6 = route(inventory, "rtb-0a440002pria_::/0", &region).unwrap();
        assert!(same(&ipv6, &table));
        assert_eq!(ipv6.at_provider["id"], "r-rtb-0a440002pria2750132062");
        assert_eq!(ipv6.at_provider["destinationIpv6CidrBlock"], "::/0");
        assert_eq!(ipv6.at_provider["egressOnlyGatewayId"], "eigw-0a440002");
        let public = route(inventory, "rtb-0a440002pub_::/0", &region).unwrap();
        assert_eq!(public.at_provider["gatewayId"], "igw-0a440002");
        let local = route(inventory, "rtb-0a440002pub_10.4.0.0/16", &region).unwrap();
        assert_eq!(local.at_provider["gatewayId"], "local");

        // One the network states has a name, and a ledger entry of its own.
        let mut named = region.clone();
        named["metadata"]["annotations"]["crossplane.io/external-name"] =
            json!("rtb-0a440001prib_10.0.0.0/8");
        let stated = route(inventory, "rtb-0a440001prib_10.0.0.0/8", &named).unwrap();
        assert!(same(
            &stated,
            &at(
                "444444444444",
                "us-east-1",
                "ec2:route",
                "rtb-0a440001prib/10.0.0.0/8"
            )
        ));
        assert_eq!(stated.at_provider["transitGatewayId"], "tgw-0a440001");
        assert_eq!(kind_of(GROUP, "Route").unwrap().ledger, "ec2:route");
    }

    #[test]
    fn a_secondary_range_is_found_by_its_association() {
        let result = demo();
        let region = in_region("us-east-1");
        let id = "vpc-cidr-assoc-0a440001second";
        let live = cidr_association(&result.inventory, id, &region).unwrap();
        assert!(same(
            &live,
            &at(
                "444444444444",
                "us-east-1",
                "ec2:vpc-cidr-block-association",
                id
            )
        ));
        assert_eq!(
            live.at_provider,
            json!({ "id": id, "region": "us-east-1", "vpcId": "vpc-0a440001", "cidrBlock": "100.64.0.0/16" })
        );
        // The primary range is the VPC's own, not one of these.
        assert!(cidr_association(&result.inventory, "vpc-cidr-assoc-0a440001", &region).is_none());
    }

    #[test]
    fn an_endpoint_and_what_it_is_attached_to_are_one_ledger_resource() {
        let result = demo();
        let region = in_region("us-east-1");
        let ledger = |id: &str| at("777777777777", "us-east-1", "ec2:vpc-endpoint", id);
        let live = endpoint(&result.inventory, "vpce-0a770001s3", &region).unwrap();
        assert!(same(&live, &ledger("vpce-0a770001s3")));
        assert_eq!(live.at_provider["vpcEndpointType"], "Gateway");
        assert_eq!(
            live.at_provider["serviceName"],
            "com.amazonaws.us-east-1.s3"
        );
        assert_eq!(live.at_provider["tags"], json!({}));
        // Not in the answer, so not stated as off.
        assert!(live.at_provider.get("privateDnsEnabled").is_none());

        let ecr = endpoint(&result.inventory, "vpce-0a770001ecr", &region).unwrap();
        assert_eq!(ecr.at_provider["privateDnsEnabled"], true);
        assert_eq!(
            ecr.at_provider["subnetIds"],
            json!(["subnet-0a770001pria", "subnet-0a770001prib"])
        );

        let association = |kind: &str, name: &str| {
            (kind_of(GROUP, kind).unwrap().live)(&result.inventory, name, &region)
        };
        let table = association(
            "VPCEndpointRouteTableAssociation",
            "vpce-0a770001s3/rtb-0a770001prib",
        )
        .unwrap();
        assert!(same(&table, &ledger("vpce-0a770001s3")));
        assert_eq!(
            table.at_provider,
            json!({ "region": "us-east-1", "vpcEndpointId": "vpce-0a770001s3", "routeTableId": "rtb-0a770001prib" })
        );
        // One that is not there would be a line of the endpoint, or of the table.
        let part = |kind: &str, name: &str| part_of(&result.inventory, GROUP, kind, name, &region);
        assert_eq!(
            part(
                "VPCEndpointSubnetAssociation",
                "vpce-0a770001s3/subnet-0a99"
            )
            .unwrap()
            .id,
            "vpce-0a770001s3"
        );
        assert_eq!(
            part("Route", "rtb-0a770001pria_10.99.0.0/16").unwrap().kind,
            "ec2:route-table"
        );
        assert!(part("Route", "rtb-none_10.99.0.0/16").is_none());
        assert!(part("Subnet", "subnet-0a99").is_none());
        // A table it is not on, an endpoint nobody has, half a name.
        for name in [
            "vpce-0a770001s3/rtb-0a770001pub",
            "vpce-none/rtb-0a770001prib",
            "vpce-0a770001s3",
        ] {
            assert!(
                association("VPCEndpointRouteTableAssociation", name).is_none(),
                "{name}"
            );
        }
        let subnet = association(
            "VPCEndpointSubnetAssociation",
            "vpce-0a770001ecr/subnet-0a770001pria",
        )
        .unwrap();
        assert_eq!(subnet.at_provider["subnetId"], "subnet-0a770001pria");
        let group = association(
            "VPCEndpointSecurityGroupAssociation",
            "vpce-0a770001ecr/sg-0a770001ecr",
        )
        .unwrap();
        assert_eq!(group.at_provider["securityGroupId"], "sg-0a770001ecr");
        assert!(same(&group, &ledger("vpce-0a770001ecr")));
    }

    #[test]
    fn an_attachment_states_the_subnets_it_is_in() {
        let mut result = demo();
        let region = in_region("us-east-1");
        let live =
            transit_gateway_attachment(&result.inventory, "tgw-attach-0a440001", &region).unwrap();
        assert!(same(
            &live,
            &at(
                "444444444444",
                "us-east-1",
                "ec2:transit-gateway-vpc-attachment",
                "tgw-attach-0a440001"
            )
        ));
        assert_eq!(
            live.at_provider,
            json!({
                "id": "tgw-attach-0a440001",
                "region": "us-east-1",
                "transitGatewayId": "tgw-0a440001",
                "vpcId": "vpc-0a440001",
                "vpcOwnerId": "444444444444",
                "subnetIds": ["subnet-0a440001pria", "subnet-0a440001prib", "subnet-0a440001pric"],
                "applianceModeSupport": "enable",
                "dnsSupport": "enable",
                "ipv6Support": "disable",
                "tags": {},
            })
        );

        // An answer that named no subnet: not stated as "in none".
        for scan in &mut result.inventory.network.regions {
            for attachment in &mut scan.transit_gateway_attachments {
                attachment.subnet_ids.clear();
            }
        }
        let live =
            transit_gateway_attachment(&result.inventory, "tgw-attach-0a440001", &region).unwrap();
        assert!(live.at_provider.get("subnetIds").is_none());
        assert!(live.unread.contains(&"subnetIds"));
    }

    #[test]
    fn a_flow_log_states_where_it_delivers_and_what_it_records() {
        let result = demo();
        let inventory = &result.inventory;
        // To a bucket: no role, and the ARN as AWS gives it.
        let to_s3 = flow_log(inventory, "fl-0e330001", &in_region("eu-west-1")).unwrap();
        assert!(same(
            &to_s3,
            &at("333333333333", "eu-west-1", "ec2:flow-log", "fl-0e330001")
        ));
        assert_eq!(
            to_s3.at_provider,
            json!({
                "id": "fl-0e330001",
                "region": "eu-west-1",
                "vpcId": "vpc-0e330001",
                "trafficType": "ALL",
                "logDestinationType": "s3",
                "logDestination": "arn:aws:s3:::acme-flow-logs",
                "destinationOptions": { "fileFormat": "parquet", "hiveCompatiblePartitions": true, "perHourPartition": true },
                "maxAggregationInterval": 600,
                "tags": {},
            })
        );

        // Made by log group name: AWS lists no ARN, and the provider reports
        // the ARN of that group.
        let listed = inventory
            .network
            .regions
            .iter()
            .flat_map(|scan| &scan.flow_logs)
            .find(|flow_log| flow_log.id == "fl-0a770001")
            .unwrap();
        assert_eq!(
            (listed.destination.as_str(), listed.log_group.as_str()),
            ("", "/vpc/data-prod")
        );
        let to_logs = flow_log(inventory, "fl-0a770001", &in_region("us-east-1")).unwrap();
        assert_eq!(
            to_logs.at_provider["logDestinationType"],
            "cloud-watch-logs"
        );
        assert_eq!(
            to_logs.at_provider["logDestination"],
            "arn:aws:logs:us-east-1:777777777777:log-group:/vpc/data-prod"
        );
        assert_eq!(
            to_logs.at_provider["iamRoleArn"],
            "arn:aws:iam::777777777777:role/flow-logs"
        );
        assert_eq!(
            to_logs.at_provider["tags"],
            json!({ "Name": "data-prod-flow-logs" })
        );
        assert_eq!(
            to_logs.at_provider["tagFieldSpecification"],
            json!([{ "resourceType": "instance", "tagKeys": ["team", "service"] }])
        );
        // One to a log group has no files.
        assert!(to_logs.at_provider.get("destinationOptions").is_none());

        // To a delivery stream of another account, every minute.
        let to_stream = flow_log(inventory, "fl-0e440001", &in_region("eu-west-1")).unwrap();
        assert_eq!(
            to_stream.at_provider,
            json!({
                "id": "fl-0e440001",
                "region": "eu-west-1",
                "vpcId": "vpc-0e440001",
                "trafficType": "ALL",
                "logDestinationType": "kinesis-data-firehose",
                "logDestination": "arn:aws:firehose:eu-west-1:222222222222:deliverystream/flow-logs",
                "iamRoleArn": "arn:aws:iam::444444444444:role/flow-logs-out",
                "deliverCrossAccountRole": "arn:aws:iam::222222222222:role/flow-logs-in",
                "maxAggregationInterval": 60,
                "tags": { "Name": "core-to-log-archive" },
            })
        );
    }

    /// The ids Terraform is known to give the two default routes.
    #[test]
    fn route_ids_are_the_providers() {
        assert_eq!(
            route_id("rtb-4e616f6d69", "0.0.0.0/0"),
            "r-rtb-4e616f6d691080289494"
        );
        assert_eq!(
            route_id("rtb-4e616f6d69", "::/0"),
            "r-rtb-4e616f6d692750132062"
        );
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(
            target_field("arn:aws:networkmanager::1:core-network/core-network-1"),
            Some("coreNetworkArn")
        );
        assert_eq!(
            target_field("arn:aws:odb:us-east-1:1:odb-network/odbnet-1"),
            Some("odbNetworkArn")
        );
        assert_eq!(target_field("pl-1"), None);
        assert_eq!(target_field(""), None);
    }

    /// Every network resource the demo adopts is found again under its ledger
    /// id, in its own account and region, by the kind registered to import it.
    #[test]
    fn every_adopted_resource_is_found_under_its_ledger_id() {
        let result = demo();
        let mut found = 0;
        for entry in &result.ledger.entries {
            if !matches!(entry.disposition, Disposition::Adopted { .. }) {
                continue;
            }
            // The kind of the resource itself comes before those of its parts.
            let Some(known) = KINDS
                .iter()
                .find(|known| known.ledger == entry.resource.kind)
            else {
                continue;
            };
            let mut region = in_region(entry.resource.region.as_deref().unwrap());
            // The ledger's id of a route is not quite its external name.
            let name = match known.kind {
                "Route" => entry.resource.id.replacen('/', "_", 1),
                _ => entry.resource.id.clone(),
            };
            region["metadata"]["annotations"]["crossplane.io/external-name"] = json!(name);
            let live = (known.live)(&result.inventory, &name, &region)
                .unwrap_or_else(|| panic!("{} {name} is not found", known.kind));
            assert_eq!(live.resource, entry.resource, "{}", known.kind);
            if known.kind != "Route" {
                assert_eq!(live.at_provider["id"], entry.resource.id.as_str());
            }
            assert_eq!(
                live.at_provider["region"],
                entry.resource.region.as_deref().unwrap()
            );
            found += 1;
        }
        assert!(found > 200, "{found}");
    }

    // With Docker, `crossplane` and the packages:
    //
    //   HOPS_PACKAGES_DIR=<dir> HOPS_PACKAGE_OVERRIDES=<dir>:<dir> \
    //     cargo test --bin hops-cli scan::verify::live::network -- --ignored --nocapture
    //
    // Nothing stands between the demo's networks and a plan with no change:
    // every resource the package renders for them is found live and is the
    // same in every field compared, those it leaves out included; nothing
    // rendered would be created; nothing adopted is left without an import.
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn rendered_networks_are_exactly_what_is_live() {
        let report = plan_of(&demo(), &["Network", "Foundation"]);
        // The Foundation composes other domains' XRs too; theirs to assert on.
        for xr in report.xrs.iter().filter(|xr| xr.xr.starts_with("Network/")) {
            assert_eq!(xr.problems, Vec::<String>::new(), "{}", xr.xr);
        }
        let resources: Vec<_> = under(&report, "Network")
            .into_iter()
            // `Usage` and the like: not AWS, listed and not judged.
            .filter(|resource| resource.status != Status::OutsideAws)
            .collect();
        assert!(resources
            .iter()
            .any(|resource| resource.owner == "Network/analytics"));
        assert!(resources
            .iter()
            .any(|resource| resource.owner.starts_with("Foundation/")));
        let mut inexact = Vec::new();
        for resource in &resources {
            let label = format!("{} > {}/{}", resource.owner, resource.kind, resource.name);
            assert!(
                kind_of(GROUP, &resource.kind).is_some(),
                "{label} is not registered"
            );
            assert!(
                resource.live.is_some(),
                "{label}: {:?} {}",
                resource.status,
                resource.detail
            );
            if resource.status != Status::AdoptedExact {
                let differences: Vec<String> = resource
                    .differences
                    .iter()
                    .map(|difference| {
                        format!(
                            "{} is {:?} (rendered {}, live {:?})",
                            difference.path, difference.why, difference.rendered, difference.live
                        )
                    })
                    .collect();
                inexact.push(format!(
                    "{label}: {:?} {} {differences:?}",
                    resource.status, resource.detail
                ));
            }
        }
        assert_eq!(inexact, Vec::<String>::new());
        for kind in [
            "VPC",
            "Subnet",
            "InternetGateway",
            "EgressOnlyInternetGateway",
            "RouteTable",
            "RouteTableAssociation",
            "Route",
            "NATGateway",
            "EIP",
            "TransitGatewayVPCAttachment",
            "FlowLog",
            "VPCIPv4CidrBlockAssociation",
            "VPCEndpoint",
            "VPCEndpointRouteTableAssociation",
            "VPCEndpointSubnetAssociation",
            "VPCEndpointSecurityGroupAssociation",
        ] {
            assert!(
                resources.iter().any(|resource| resource.kind == kind),
                "no {kind} rendered"
            );
        }
        // Every adopted piece of a network is imported by something rendered,
        // and nothing rendered imports what the scan did not adopt.
        let ours = |kind: &str| KINDS.iter().any(|known| known.ledger == kind);
        let orphans: Vec<_> = report
            .adopted_but_not_imported
            .iter()
            .filter(|orphan| ours(&orphan.live.kind))
            .map(|orphan| format!("{} {}: {}", orphan.live.kind, orphan.live.id, orphan.reason))
            .collect();
        assert_eq!(orphans, Vec::<String>::new());
        let strangers: Vec<_> = report
            .imported_but_not_adopted
            .iter()
            .filter(|stranger| ours(&stranger.live.kind))
            .map(|stranger| {
                format!(
                    "{} imports {} {}",
                    stranger.managed_resource, stranger.live.kind, stranger.live.id
                )
            })
            .collect();
        assert_eq!(strangers, Vec::<String>::new());
    }

    // Of each newer shape one import that is wrong. None may count as exact.
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn a_wrong_import_of_one_of_the_newer_shapes_is_never_exact() {
        let mut result = demo();
        let mut wrong = |name: &str, path: &str, value: Value| {
            let network = result
                .manifests
                .iter_mut()
                .find_map(|manifest| match manifest.document["kind"].as_str()? {
                    "Network" if manifest.document["metadata"]["name"] == name => {
                        Some(&mut manifest.document["spec"])
                    }
                    "Foundation" => manifest.document["spec"]["networks"]
                        .as_array_mut()?
                        .iter_mut()
                        .find(|network| network["name"] == name),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("no network {name}"));
            let field = network
                .pointer_mut(path)
                .unwrap_or_else(|| panic!("{name} states no {path}"));
            assert_ne!(*field, value, "{name}{path} is no mistake");
            *field = value;
        };
        wrong(
            "core",
            "/routeTables/routes/private-a/0/target",
            json!("tgw-0a99"),
        );
        // The name of one route, the destination of another.
        wrong(
            "core",
            "/routeTables/routes/private-b/0/destination",
            json!("10.0.0.0/9"),
        );
        // A route that is not there.
        wrong(
            "core",
            "/routeTables/routes/private-c/0/externalName",
            json!("rtb-0a440001pric_10.99.0.0/16"),
        );
        wrong("core", "/vpc/secondaryCidrs/0/cidr", json!("100.65.0.0/16"));
        wrong(
            "data-prod",
            "/additionalFlowLogs/0/config/trafficType",
            json!("ALL"),
        );
        wrong(
            "data-prod",
            "/vpcEndpoints/0/privateDnsEnabled",
            json!(false),
        );
        // A subnet, a security group and a route table the endpoints are not attached to.
        wrong("data-prod", "/vpcEndpoints/0/subnets/1", json!("private-c"));
        wrong(
            "data-prod",
            "/vpcEndpoints/0/securityGroupIds/0",
            json!("sg-0a99"),
        );
        wrong(
            "data-prod",
            "/vpcEndpoints/1/routeTables/2",
            json!("public"),
        );
        // A subnet on another route table than it says, and a table that has
        // no default route after all.
        wrong("dev-eu", "/subnets/3/routeTable", json!("a-2"));
        wrong(
            "dev-eu",
            "/routeTables/defaultRoutes/private-a-2",
            json!(true),
        );
        // Of IPv6-only subnets: another /64, a setting it does not have, one
        // not said to be IPv6-only, which the package passes over without a
        // word; of their tables, NAT64 to another gateway and a `::/0` that is
        // not there.
        wrong(
            "v6-mixed",
            "/subnets/1/ipv6/amazonProvidedCidr",
            json!("2a05:d018:abc:fd09::/64"),
        );
        wrong(
            "v6-mixed",
            "/subnets/3/forProvider/enableDns64",
            json!(false),
        );
        wrong("v6-only", "/subnets/0/ipv6/native", json!(false));
        wrong(
            "v6-mixed",
            "/routeTables/routes/private-b/0/target",
            json!("nat-0a99"),
        );
        wrong(
            "v6-mixed",
            "/routeTables/defaultRoutes/private-c",
            json!(true),
        );
        // Of the tables no subnet uses: a route to another gateway, a table
        // that is not there, tags it does not have, and one named but not
        // listed, which the package passes over without a word.
        wrong(
            "platform",
            "/routeTables/routes/private-0a440002dead1/0/target",
            json!("eigw-0a99"),
        );
        wrong(
            "platform",
            "/routeTables/externalNames/private-0a440002dead2",
            json!("rtb-0a99"),
        );
        wrong(
            "platform",
            "/routeTables/forProvider/public-0a440002dead3/tags",
            json!({ "Name": "platform" }),
        );
        wrong(
            "storefront-staging-eu",
            "/routeTables/additionalKeys",
            json!([]),
        );

        let report = plan_of(&result, &["Foundation", "Network"]);
        let mut found: Vec<_> = under(&report, "Network")
            .into_iter()
            .filter(|resource| {
                !matches!(resource.status, Status::AdoptedExact | Status::OutsideAws)
            })
            .map(|resource| {
                let paths: Vec<&str> = resource
                    .differences
                    .iter()
                    .map(|difference| difference.path.trim_start_matches("spec.forProvider."))
                    .collect();
                (
                    resource.external_name.as_deref().unwrap_or("unknown"),
                    resource.status,
                    paths,
                )
            })
            .collect();
        found.sort_by_key(|(id, _, _)| *id);
        assert_eq!(
            found,
            [
                (
                    "fl-0a770001stream",
                    Status::AdoptedWithDifferences,
                    vec!["trafficType"]
                ),
                (
                    "rtb-0a440001pria_10.0.0.0/8",
                    Status::AdoptedWithDifferences,
                    vec!["transitGatewayId"]
                ),
                (
                    "rtb-0a440001prib_10.0.0.0/8",
                    Status::AdoptedWithDifferences,
                    vec!["destinationCidrBlock"]
                ),
                ("rtb-0a440001pric_10.99.0.0/16", Status::WouldCreate, vec![]),
                (
                    "rtb-0a440002dead1_::/0",
                    Status::AdoptedWithDifferences,
                    vec!["egressOnlyGatewayId"]
                ),
                (
                    "rtb-0a440002dead2_::/0",
                    Status::AdoptedWithDifferences,
                    vec!["routeTableId"]
                ),
                (
                    "rtb-0a440002dead3",
                    Status::AdoptedWithDifferences,
                    vec![
                        "tags.Name",
                        "tags[hops.ops.com.ai/network]",
                        "tags[hops.ops.com.ai/tier]"
                    ]
                ),
                ("rtb-0a99", Status::WouldCreate, vec![]),
                ("rtb-0e1c0002db_::/0", Status::WouldCreate, vec![]),
                (
                    "rtb-0e1c0002prib_64:ff9b::/96",
                    Status::AdoptedWithDifferences,
                    vec!["natGatewayId"]
                ),
                ("rtb-0e990001db_0.0.0.0/0", Status::WouldCreate, vec![]),
                // Of the subnet that is not rendered.
                (
                    "rtbassoc-0e1c0001pria",
                    Status::AdoptedWithDifferences,
                    vec!["subnetIdRef"]
                ),
                (
                    "rtbassoc-0e990001prib",
                    Status::AdoptedWithDifferences,
                    vec!["routeTableId"]
                ),
                (
                    "subnet-0e1c0002prib",
                    Status::AdoptedWithDifferences,
                    vec!["enableDns64"]
                ),
                (
                    "subnet-0e1c0002pubb",
                    Status::AdoptedWithDifferences,
                    vec!["ipv6CidrBlock"]
                ),
                (
                    "vpc-cidr-assoc-0a440001second",
                    Status::AdoptedWithDifferences,
                    vec!["cidrBlock"]
                ),
                (
                    "vpce-0a770001ecr",
                    Status::AdoptedWithDifferences,
                    vec!["privateDnsEnabled"]
                ),
                ("vpce-0a770001ecr/sg-0a99", Status::WouldCreate, vec![]),
                (
                    "vpce-0a770001ecr/subnet-0a770001pric",
                    Status::WouldCreate,
                    vec![]
                ),
                (
                    "vpce-0a770001s3/rtb-0a770001pub",
                    Status::WouldCreate,
                    vec![]
                ),
            ]
        );
        // And what they stand for, or would add a line to, is not proven.
        let proven = |id: &str| {
            let mut parts = under(&report, "Network")
                .into_iter()
                .filter(|part| part.stands_for().is_some_and(|live| live.id == id))
                .peekable();
            parts.peek().is_some() && parts.all(|part| part.status == Status::AdoptedExact)
        };
        for id in [
            "fl-0a770001stream",
            "rtb-0a440001pria/10.0.0.0/8",
            "rtb-0a440001prib/10.0.0.0/8",
            "rtb-0a440001pric/10.0.0.0/8",
            "rtb-0a440001pric",
            "rtb-0a440002dead1/::/0",
            "rtb-0a440002dead2",
            "rtb-0a440002dead3",
            "rtb-0e880001old",
            "rtb-0e1c0002db",
            "rtb-0e1c0002prib/64:ff9b::/96",
            "rtb-0e990001db",
            "rtbassoc-0e1c0001pria",
            "rtbassoc-0e990001prib",
            "subnet-0e1c0001pria",
            "subnet-0e1c0002prib",
            "subnet-0e1c0002pubb",
            "vpc-cidr-assoc-0a440001second",
            "vpce-0a770001ecr",
            "vpce-0a770001s3",
        ] {
            assert!(!proven(id), "{id}");
        }
        assert!(
            proven("rtb-0a440001prib")
                && proven("fl-0a770001")
                && proven("rtb-0e990001db/10.90.0.0/16")
        );
        assert!(proven("rtb-0a440002dead1") && proven("rtb-0a440002dead3/::/0"));
        assert!(
            proven("subnet-0e1c0002pric")
                && proven("rtb-0e1c0002prib")
                && proven("rtb-0e1c0002db/0.0.0.0/0")
        );
    }

    // The same, with one thing wrong in each of two of the Foundation's
    // networks: what is rendered then is not what is live, and the check has
    // to say so.
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn a_wrong_import_of_a_network_is_a_difference() {
        let mut result = demo();
        let foundation = result
            .manifests
            .iter_mut()
            .find(|manifest| manifest.document["kind"] == "Foundation")
            .unwrap();
        let networks = foundation.document["spec"]["networks"]
            .as_array_mut()
            .unwrap();
        let mut network = |name: &str, path: &str, value: Value| {
            let network = networks
                .iter_mut()
                .find(|network| network["name"] == name)
                .unwrap();
            let field = network
                .pointer_mut(path)
                .unwrap_or_else(|| panic!("{name} states no {path}"));
            assert_ne!(*field, value, "{name}{path} is no mistake");
            *field = value;
        };
        // A flow log to a delivery stream, every ten minutes instead of every one.
        network(
            "core-440001",
            "/flowLogs/forProvider/maxAggregationInterval",
            json!(600),
        );
        // An IPv6 range from the private pool instead of the public one.
        network(
            "edge",
            "/ipam/ipv6Gua/poolId",
            json!("ipam-pool-0a1b2c3d4e5f6a7bf"),
        );

        let report = plan_of(&result, &["Foundation"]);
        let mut wrong: Vec<_> = under(&report, "Network")
            .into_iter()
            .filter(|resource| resource.status != Status::OutsideAws)
            .map(|resource| {
                let paths: Vec<&str> = resource
                    .differences
                    .iter()
                    .map(|difference| difference.path.as_str())
                    .collect();
                (
                    resource.external_name.as_deref().unwrap_or_default(),
                    resource.status,
                    paths,
                )
            })
            .filter(|(_, status, _)| *status != Status::AdoptedExact)
            .collect();
        wrong.sort_by_key(|(id, _, _)| *id);
        assert_eq!(
            wrong,
            [
                (
                    "fl-0e440001",
                    Status::AdoptedWithDifferences,
                    vec!["spec.forProvider.maxAggregationInterval"]
                ),
                (
                    "vpc-0a440003",
                    Status::AdoptedWithDifferences,
                    vec!["spec.forProvider.ipv6IpamPoolId"]
                ),
            ]
        );
    }
}
