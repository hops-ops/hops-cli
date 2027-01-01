//! Made-up networks for `hops scan --demo` and for this domain's tests.
//!
//! [`Site`] holds the EC2 answers of one account in one region, in the shape
//! the `aws` CLI prints them. [`Site::layout`] adds a VPC exactly as the
//! Network package would build it from its layout, [`Site::listed`] one as it
//! would build it from an explicit list of subnets; the untidy cases start
//! from one of those and bend it.
//!
//! Answer shapes follow the AWS CLI reference for `ec2 describe-*` and
//! `ec2 get-ipam-pool-allocations`. The IPv6 association of a VPC is written
//! as real answers are known to carry it: `Ipv6Pool: Amazon`,
//! `IpSource: amazon`, `Ipv6AddressAttribute: public` for an Amazon-provided
//! range, and `Ipv6Pool: IPAM Managed`, `IpSource: none`,
//! `Ipv6AddressAttribute: private` for a private range from an IPAM pool.
//! Not checked against a live account (this code never calls AWS):
//! - `IpSource` of a public range from an IPAM pool (written as `amazon`).
//! - A shared VPC and its subnets, route tables and internet gateway appear in
//!   the participant account with the owner's `OwnerId`.
//! - What `pools.rs` lists about pool allocations.

use crate::commands::scan::aws::{AwsCall, MemoryAws};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::Ipv6Addr;

/// Where the IPv6 range [`Site::ipv6`] gives a VPC comes from.
#[derive(Clone, Copy, PartialEq)]
pub enum Ipv6Range {
    Amazon,
    /// From an IPAM pool in a private scope.
    PrivatePool,
    /// From an IPAM pool in the public scope.
    PublicPool,
}

/// How [`Site::layout`] sets up NAT.
#[derive(Clone, Copy, PartialEq)]
pub enum NatGateways {
    None,
    /// One, in the first zone.
    Single,
    PerZone,
}

/// The EC2 answers of one account in one region.
pub struct Site {
    pub account: String,
    pub region: String,
    pub vpcs: Vec<Value>,
    /// VPC id -> (DNS support, DNS hostnames).
    pub dns: BTreeMap<String, (bool, bool)>,
    pub subnets: Vec<Value>,
    pub route_tables: Vec<Value>,
    pub internet_gateways: Vec<Value>,
    pub egress_only_gateways: Vec<Value>,
    pub nat_gateways: Vec<Value>,
    pub addresses: Vec<Value>,
    pub endpoints: Vec<Value>,
    pub attachments: Vec<Value>,
    pub flow_logs: Vec<Value>,
}

fn name_tag(name: &str) -> Value {
    json!([{ "Key": "Name", "Value": name }])
}

fn route(destination_key: &str, destination: &str, target_key: &str, target: &str) -> Value {
    let origin = if target == "local" {
        "CreateRouteTable"
    } else {
        "CreateRoute"
    };
    json!({ destination_key: destination, target_key: target, "Origin": origin, "State": "active" })
}

/// Zone ids are dealt per account and do not follow the zone letter.
fn zone_id(region: &str, zone: &str) -> String {
    let short = match region {
        "us-east-1" => "use1",
        "eu-west-1" => "euw1",
        _ => "demo",
    };
    let number = match zone {
        "a" => 4,
        "b" => 6,
        "c" => 1,
        _ => 2,
    };
    format!("{short}-az{number}")
}

/// Finds the item of an answer list by its id, to bend it.
pub fn item<'v>(items: &'v mut [Value], id_key: &str, id: &str) -> &'v mut Value {
    items
        .iter_mut()
        .find(|item| item[id_key] == id)
        .unwrap_or_else(|| panic!("demo data has no {id_key} {id}"))
}

impl Site {
    pub fn new(account: &str, region: &str) -> Self {
        Self {
            account: account.to_string(),
            region: region.to_string(),
            vpcs: Vec::new(),
            dns: BTreeMap::new(),
            subnets: Vec::new(),
            route_tables: Vec::new(),
            internet_gateways: Vec::new(),
            egress_only_gateways: Vec::new(),
            nat_gateways: Vec::new(),
            addresses: Vec::new(),
            endpoints: Vec::new(),
            attachments: Vec::new(),
            flow_logs: Vec::new(),
        }
    }

    /// A VPC with its main route table and nothing else. Its id is `vpc-<tag>`.
    pub fn vpc(&mut self, tag: &str, name: &str, cidr: &str) -> String {
        let id = format!("vpc-{tag}");
        self.vpcs.push(json!({
            "VpcId": id,
            "OwnerId": self.account,
            "CidrBlock": cidr,
            "State": "available",
            "IsDefault": false,
            "InstanceTenancy": "default",
            "DhcpOptionsId": "dopt-0demo",
            "CidrBlockAssociationSet": [{
                "AssociationId": format!("vpc-cidr-assoc-{tag}"),
                "CidrBlock": cidr,
                "CidrBlockState": { "State": "associated" },
            }],
            "Tags": name_tag(name),
        }));
        self.dns.insert(id.clone(), (true, true));
        let main = self.route_table(&id, &format!("rtb-{tag}main"), "", cidr);
        self.route_tables.last_mut().unwrap()["Associations"] = json!([{
            "Main": true,
            "RouteTableAssociationId": format!("rtbassoc-{tag}main"),
            "RouteTableId": main,
            "AssociationState": { "State": "associated" },
        }]);
        id
    }

    /// A route table holding only the local route.
    pub fn route_table(&mut self, vpc: &str, id: &str, name: &str, vpc_cidr: &str) -> String {
        self.route_tables.push(json!({
            "RouteTableId": id,
            "VpcId": vpc,
            "OwnerId": self.account,
            "Routes": [route("DestinationCidrBlock", vpc_cidr, "GatewayId", "local")],
            "Associations": [],
            "PropagatingVgws": [],
            "Tags": if name.is_empty() { json!([]) } else { name_tag(name) },
        }));
        id.to_string()
    }

    pub fn add_route(
        &mut self,
        table: &str,
        destination_key: &str,
        destination: &str,
        target_key: &str,
        target: &str,
    ) {
        item(&mut self.route_tables, "RouteTableId", table)["Routes"]
            .as_array_mut()
            .unwrap()
            .push(route(destination_key, destination, target_key, target));
    }

    /// A subnet, associated with `table` unless that is empty.
    pub fn subnet(
        &mut self,
        vpc: &str,
        id: &str,
        name: &str,
        zone: &str,
        cidr: &str,
        public: bool,
        table: &str,
    ) {
        self.subnets.push(json!({
            "SubnetId": id,
            "VpcId": vpc,
            "OwnerId": self.account,
            "AvailabilityZone": format!("{}{zone}", self.region),
            "AvailabilityZoneId": zone_id(&self.region, zone),
            "CidrBlock": cidr,
            "State": "available",
            "MapPublicIpOnLaunch": public,
            "AssignIpv6AddressOnCreation": false,
            "MapCustomerOwnedIpOnLaunch": false,
            "DefaultForAz": false,
            "Ipv6CidrBlockAssociationSet": [],
            "EnableDns64": false,
            "Ipv6Native": false,
            "PrivateDnsNameOptionsOnLaunch": {
                "HostnameType": "ip-name",
                "EnableResourceNameDnsARecord": false,
                "EnableResourceNameDnsAAAARecord": false,
            },
            "Tags": name_tag(name),
        }));
        if !table.is_empty() {
            self.associate(id, table);
        }
    }

    /// Puts the keys of `answer` over what the answer says of a subnet.
    pub fn set_subnet(&mut self, id: &str, answer: Value) {
        let subnet = item(&mut self.subnets, "SubnetId", id)
            .as_object_mut()
            .unwrap();
        subnet.extend(answer.as_object().unwrap().clone());
    }

    /// Associates a subnet with a route table, replacing any association it had.
    pub fn associate(&mut self, subnet: &str, table: &str) {
        for other in &mut self.route_tables {
            other["Associations"]
                .as_array_mut()
                .unwrap()
                .retain(|association| association["SubnetId"] != subnet);
        }
        item(&mut self.route_tables, "RouteTableId", table)["Associations"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "Main": false,
                "RouteTableAssociationId": format!("rtbassoc-{}", subnet.trim_start_matches("subnet-")),
                "RouteTableId": table,
                "SubnetId": subnet,
                "AssociationState": { "State": "associated" },
            }));
    }

    /// A public NAT gateway `nat-<tag>` with one elastic IP `eipalloc-<tag>`.
    pub fn nat_gateway(&mut self, vpc: &str, tag: &str, name: &str, subnet: &str) -> String {
        let id = format!("nat-{tag}");
        self.nat_gateways.push(json!({
            "NatGatewayId": id,
            "VpcId": vpc,
            "SubnetId": subnet,
            "State": "available",
            "ConnectivityType": "public",
            "NatGatewayAddresses": [{
                "AllocationId": format!("eipalloc-{tag}"),
                "NetworkInterfaceId": format!("eni-{tag}"),
                "PrivateIp": "10.0.0.10",
                "PublicIp": "203.0.113.10",
                "IsPrimary": true,
                "Status": "succeeded",
            }],
            "Tags": name_tag(name),
        }));
        self.addresses.push(json!({
            "AllocationId": format!("eipalloc-{tag}"),
            "AssociationId": format!("eipassoc-{tag}"),
            "Domain": "vpc",
            "NetworkInterfaceId": format!("eni-{tag}"),
            "NetworkInterfaceOwnerId": self.account,
            "PrivateIpAddress": "10.0.0.10",
            "PublicIp": "203.0.113.10",
            "PublicIpv4Pool": "amazon",
            "NetworkBorderGroup": self.region,
            "Tags": name_tag(&format!("{name}-eip")),
        }));
        id
    }

    /// An elastic IP that is no NAT gateway's; `extra` says whose it is.
    pub fn address(&mut self, allocation: &str, name: &str, extra: Value) {
        let mut address = json!({
            "AllocationId": allocation,
            "Domain": "vpc",
            "PublicIp": "203.0.113.20",
            "PublicIpv4Pool": "amazon",
            "NetworkBorderGroup": self.region,
            "Tags": name_tag(name),
        });
        address
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        self.addresses.push(address);
    }

    /// One more IPv4 range on a VPC.
    pub fn second_range(&mut self, vpc: &str, association: &str, cidr: &str) {
        item(&mut self.vpcs, "VpcId", vpc)["CidrBlockAssociationSet"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "AssociationId": association,
                "CidrBlock": cidr,
                "CidrBlockState": { "State": "associated" },
            }));
    }

    /// A VPC endpoint for an AWS service of the region (`s3`), attached to
    /// nothing, with the fields of `more` put over these.
    pub fn endpoint(&mut self, vpc: &str, id: &str, service: &str, more: Value) {
        let mut endpoint = json!({
            "VpcEndpointId": id,
            "OwnerId": self.account,
            "VpcId": vpc,
            "ServiceName": format!("com.amazonaws.{}.{service}", self.region),
            "State": "available",
            "RequesterManaged": false,
            "RouteTableIds": [],
            "SubnetIds": [],
            "Groups": [],
            "Tags": [],
        });
        endpoint
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        self.endpoints.push(endpoint);
    }

    /// A VPC exactly as the Network layout builds it: per zone a public /24
    /// and a private /20, one public route table, a private one per zone, an
    /// internet gateway, and NAT as asked. Ids are made from `tag`
    /// (`subnet-<tag>puba`, `rtb-<tag>pria`, `nat-<tag>a`, ...).
    pub fn layout(
        &mut self,
        tag: &str,
        name: &str,
        cidr: &str,
        zones: &[&str],
        nat: NatGateways,
    ) -> String {
        let vpc = self.vpc(tag, name, cidr);
        let octets: Vec<&str> = cidr.split('.').collect();
        let range =
            |third: usize, length: u8| format!("{}.{}.{third}.0/{length}", octets[0], octets[1]);

        let igw = format!("igw-{tag}");
        self.internet_gateways.push(json!({
            "InternetGatewayId": igw,
            "OwnerId": self.account,
            "Attachments": [{ "State": "available", "VpcId": vpc }],
            "Tags": name_tag(name),
        }));
        let public_table = self.route_table(
            &vpc,
            &format!("rtb-{tag}pub"),
            &format!("{name}-public"),
            cidr,
        );
        self.add_route(
            &public_table,
            "DestinationCidrBlock",
            "0.0.0.0/0",
            "GatewayId",
            &igw,
        );

        let mut gateways = Vec::new();
        for (index, zone) in zones.iter().enumerate() {
            let public = format!("subnet-{tag}pub{zone}");
            self.subnet(
                &vpc,
                &public,
                &format!("{name}-public-{zone}"),
                zone,
                &range(index, 24),
                true,
                &public_table,
            );
            if nat == NatGateways::PerZone || (nat == NatGateways::Single && index == 0) {
                gateways.push(self.nat_gateway(
                    &vpc,
                    &format!("{tag}{zone}"),
                    &format!("{name}-nat-{zone}"),
                    &public,
                ));
            }
        }
        for (index, zone) in zones.iter().enumerate() {
            let table = self.route_table(
                &vpc,
                &format!("rtb-{tag}pri{zone}"),
                &format!("{name}-private-rt-{zone}"),
                cidr,
            );
            if let Some(gateway) = gateways.get(index).or(gateways.first()) {
                self.add_route(
                    &table,
                    "DestinationCidrBlock",
                    "0.0.0.0/0",
                    "NatGatewayId",
                    gateway,
                );
            }
            self.subnet(
                &vpc,
                &format!("subnet-{tag}pri{zone}"),
                &format!("{name}-private-{zone}"),
                zone,
                &range(16 * (index + 1), 20),
                false,
                &table,
            );
        }
        vpc
    }

    /// A VPC exactly as the Network package builds it from an explicit
    /// `subnets` list, each subnet given as (public, zone, range): one public
    /// route table and an internet gateway when there is a public subnet, a
    /// private route table per zone that has a private subnet, and with `nat`
    /// one NAT gateway in the first public subnet that every private route
    /// table uses. Ids and names are made as in [`Site::layout`].
    pub fn listed(
        &mut self,
        tag: &str,
        name: &str,
        cidr: &str,
        subnets: &[(bool, &str, &str)],
        nat: bool,
    ) -> String {
        let vpc = self.vpc(tag, name, cidr);
        let mut gateway = None;
        if subnets.iter().any(|(public, ..)| *public) {
            let igw = format!("igw-{tag}");
            self.internet_gateways.push(json!({
                "InternetGatewayId": igw,
                "OwnerId": self.account,
                "Attachments": [{ "State": "available", "VpcId": vpc }],
                "Tags": name_tag(name),
            }));
            let table = self.route_table(
                &vpc,
                &format!("rtb-{tag}pub"),
                &format!("{name}-public"),
                cidr,
            );
            self.add_route(
                &table,
                "DestinationCidrBlock",
                "0.0.0.0/0",
                "GatewayId",
                &igw,
            );
            for (_, zone, range) in subnets.iter().filter(|(public, ..)| *public) {
                let subnet = format!("subnet-{tag}pub{zone}");
                self.subnet(
                    &vpc,
                    &subnet,
                    &format!("{name}-public-{zone}"),
                    zone,
                    range,
                    true,
                    &table,
                );
                if nat && gateway.is_none() {
                    gateway = Some(self.nat_gateway(
                        &vpc,
                        &format!("{tag}{zone}"),
                        &format!("{name}-nat-{zone}"),
                        &subnet,
                    ));
                }
            }
        }
        for (_, zone, range) in subnets.iter().filter(|(public, ..)| !*public) {
            let table = self.route_table(
                &vpc,
                &format!("rtb-{tag}pri{zone}"),
                &format!("{name}-private-rt-{zone}"),
                cidr,
            );
            if let Some(gateway) = &gateway {
                self.add_route(
                    &table,
                    "DestinationCidrBlock",
                    "0.0.0.0/0",
                    "NatGatewayId",
                    gateway,
                );
            }
            let subnet = format!("subnet-{tag}pri{zone}");
            self.subnet(
                &vpc,
                &subnet,
                &format!("{name}-private-{zone}"),
                zone,
                range,
                false,
                &table,
            );
        }
        vpc
    }

    /// Gives a [`Site::listed`] VPC an Amazon-provided IPv6 /56 (`prefix` as
    /// in [`Site::ipv6`]) the way the package does for listed subnets: the
    /// range on the VPC, the IPv6 default routes, an egress-only gateway
    /// `eigw-<tag>` when there is a private route table, and a /64 on each
    /// subnet named in `subnets`: (the end of its id as in `puba`, the number
    /// of its /64, whether it assigns IPv6 addresses on creation).
    pub fn listed_ipv6(&mut self, tag: &str, prefix: &str, subnets: &[(&str, u8, bool)]) {
        for (subnet, number, assign) in subnets {
            // As EC2 writes a range: no leading zeros, zero groups left out.
            let range: Ipv6Addr = format!("{prefix}{number:02x}::")
                .parse()
                .expect("prefix is 14 hex digits");
            let subnet_id = format!("subnet-{tag}{subnet}");
            let subnet = item(&mut self.subnets, "SubnetId", &subnet_id);
            subnet["AssignIpv6AddressOnCreation"] = json!(assign);
            subnet["Ipv6CidrBlockAssociationSet"] = json!([{
                "AssociationId": format!("subnet-cidr-assoc-{tag}{}", subnet_id.rsplit(tag).next().unwrap_or_default()),
                "Ipv6CidrBlock": format!("{range}/64"),
                "Ipv6CidrBlockState": { "State": "associated" },
            }]);
        }
        let vpc = format!("vpc-{tag}");
        item(&mut self.vpcs, "VpcId", &vpc)["Ipv6CidrBlockAssociationSet"] = json!([{
            "AssociationId": format!("vpc-cidr-assoc-{tag}v6"),
            "Ipv6CidrBlock": format!("{prefix}00::/56"),
            "Ipv6CidrBlockState": { "State": "associated" },
            "NetworkBorderGroup": self.region,
            "Ipv6Pool": "Amazon",
            "IpSource": "amazon",
            "Ipv6AddressAttribute": "public",
        }]);
        let tables: Vec<String> = self
            .route_tables
            .iter()
            .filter(|table| table["VpcId"] == vpc.as_str())
            .filter_map(|table| table["RouteTableId"].as_str().map(str::to_string))
            .collect();
        let eigw = format!("eigw-{tag}");
        let private = format!("rtb-{tag}pri");
        if tables.iter().any(|table| table.starts_with(&private)) {
            self.egress_only_gateways.push(json!({
                "EgressOnlyInternetGatewayId": eigw,
                "Attachments": [{ "State": "attached", "VpcId": vpc }],
                "Tags": [],
            }));
        }
        for table in tables {
            if table == format!("rtb-{tag}pub") {
                self.add_route(
                    &table,
                    "DestinationIpv6CidrBlock",
                    "::/0",
                    "GatewayId",
                    &format!("igw-{tag}"),
                );
            } else if table.starts_with(&private) {
                self.add_route(
                    &table,
                    "DestinationIpv6CidrBlock",
                    "::/0",
                    "EgressOnlyInternetGatewayId",
                    &eigw,
                );
            }
        }
    }

    /// Gives a [`Site::layout`] VPC an Amazon-provided IPv6 range.
    pub fn dual_stack(&mut self, tag: &str, prefix: &str, zones: &[&str]) {
        self.ipv6(tag, prefix, zones, Ipv6Range::Amazon);
    }

    /// Gives a [`Site::layout`] VPC an IPv6 /56 (`prefix` is its first 14 hex
    /// digits, as in `2600:1f18:abcd:ef`), the subnets the /64s the layout
    /// computes for that kind of range, an egress-only gateway `eigw-<tag>`
    /// and the IPv6 default routes.
    pub fn ipv6(&mut self, tag: &str, prefix: &str, zones: &[&str], range: Ipv6Range) {
        let vpc = format!("vpc-{tag}");
        let (pool, source, attribute) = match range {
            Ipv6Range::Amazon => ("Amazon", "amazon", "public"),
            Ipv6Range::PrivatePool => ("IPAM Managed", "none", "private"),
            Ipv6Range::PublicPool => ("IPAM Managed", "amazon", "public"),
        };
        item(&mut self.vpcs, "VpcId", &vpc)["Ipv6CidrBlockAssociationSet"] = json!([{
            "AssociationId": format!("vpc-cidr-assoc-{tag}v6"),
            "Ipv6CidrBlock": format!("{prefix}00::/56"),
            "Ipv6CidrBlockState": { "State": "associated" },
            "NetworkBorderGroup": self.region,
            "Ipv6Pool": pool,
            "IpSource": source,
            "Ipv6AddressAttribute": attribute,
        }]);
        let eigw = format!("eigw-{tag}");
        self.egress_only_gateways.push(json!({
            "EgressOnlyInternetGatewayId": eigw,
            "Attachments": [{ "State": "attached", "VpcId": vpc }],
            "Tags": [],
        }));
        self.add_route(
            &format!("rtb-{tag}pub"),
            "DestinationIpv6CidrBlock",
            "::/0",
            "GatewayId",
            &format!("igw-{tag}"),
        );
        for (index, zone) in zones.iter().enumerate() {
            self.add_route(
                &format!("rtb-{tag}pri{zone}"),
                "DestinationIpv6CidrBlock",
                "::/0",
                "EgressOnlyInternetGatewayId",
                &eigw,
            );
            // With a private range only the private subnets get a /64, counted from 0.
            let numbered = match range {
                Ipv6Range::PrivatePool => vec![("pri", index)],
                Ipv6Range::Amazon | Ipv6Range::PublicPool => {
                    vec![("pub", index), ("pri", index + zones.len())]
                }
            };
            for (tier, number) in numbered {
                let subnet = item(
                    &mut self.subnets,
                    "SubnetId",
                    &format!("subnet-{tag}{tier}{zone}"),
                );
                subnet["AssignIpv6AddressOnCreation"] = json!(true);
                subnet["Ipv6CidrBlockAssociationSet"] = json!([{
                    "AssociationId": format!("subnet-cidr-assoc-{tag}{tier}{zone}"),
                    "Ipv6CidrBlock": format!("{prefix}{number:02x}::/64"),
                    "Ipv6CidrBlockState": { "State": "associated" },
                }]);
            }
        }
    }

    /// The default VPC AWS puts in every region: three public subnets on the
    /// main route table, and an internet gateway.
    pub fn default_vpc(&mut self, tag: &str) -> String {
        let id = self.vpc(tag, "", "172.31.0.0/16");
        let vpc = item(&mut self.vpcs, "VpcId", &id);
        vpc["IsDefault"] = json!(true);
        vpc["Tags"] = json!([]);
        let igw = format!("igw-{tag}");
        self.internet_gateways.push(json!({
            "InternetGatewayId": igw,
            "OwnerId": self.account,
            "Attachments": [{ "State": "available", "VpcId": id }],
            "Tags": [],
        }));
        self.add_route(
            &format!("rtb-{tag}main"),
            "DestinationCidrBlock",
            "0.0.0.0/0",
            "GatewayId",
            &igw,
        );
        for (index, zone) in ["a", "b", "c"].iter().enumerate() {
            let subnet = format!("subnet-{tag}{zone}");
            self.subnet(
                &id,
                &subnet,
                "",
                zone,
                &format!("172.31.{}.0/20", index * 16),
                true,
                "",
            );
            let subnet = item(&mut self.subnets, "SubnetId", &subnet);
            subnet["DefaultForAz"] = json!(true);
            subnet["Tags"] = json!([]);
        }
        id
    }

    /// Puts a tag on every resource of the site that carries tags.
    pub fn tag_everything(&mut self, key: &str, value: &str) {
        let lists = [
            &mut self.vpcs,
            &mut self.subnets,
            &mut self.route_tables,
            &mut self.internet_gateways,
            &mut self.egress_only_gateways,
            &mut self.nat_gateways,
            &mut self.addresses,
        ];
        for item in lists.into_iter().flatten() {
            item["Tags"]
                .as_array_mut()
                .unwrap()
                .push(json!({ "Key": key, "Value": value }));
        }
    }

    /// What `owner` shows a participant account of a VPC it shares: the VPC
    /// and the named subnets, still carrying the owner's `OwnerId`.
    pub fn share_from(&mut self, owner: &Site, vpc: &str, subnets: &[&str]) {
        self.vpcs.extend(
            owner
                .vpcs
                .iter()
                .filter(|item| item["VpcId"] == vpc)
                .cloned(),
        );
        self.subnets.extend(
            owner
                .subnets
                .iter()
                .filter(|item| subnets.iter().any(|id| item["SubnetId"] == *id))
                .cloned(),
        );
    }

    fn call(&self, operation: &str) -> AwsCall {
        AwsCall::new("ec2", operation)
            .account(&self.account)
            .region(&self.region)
    }

    /// Adds the site's answers to `aws`.
    pub fn install(&self, aws: &mut MemoryAws) {
        for (operation, key, items) in [
            ("describe-vpcs", "Vpcs", &self.vpcs),
            ("describe-subnets", "Subnets", &self.subnets),
            ("describe-route-tables", "RouteTables", &self.route_tables),
            (
                "describe-internet-gateways",
                "InternetGateways",
                &self.internet_gateways,
            ),
            (
                "describe-egress-only-internet-gateways",
                "EgressOnlyInternetGateways",
                &self.egress_only_gateways,
            ),
            ("describe-nat-gateways", "NatGateways", &self.nat_gateways),
            ("describe-addresses", "Addresses", &self.addresses),
            ("describe-vpc-endpoints", "VpcEndpoints", &self.endpoints),
            (
                "describe-transit-gateway-vpc-attachments",
                "TransitGatewayVpcAttachments",
                &self.attachments,
            ),
            ("describe-flow-logs", "FlowLogs", &self.flow_logs),
        ] {
            aws.answer(self.call(operation), json!({ key: items }));
        }
        for (vpc, (support, hostnames)) in &self.dns {
            for (attribute, key, value) in [
                ("enableDnsSupport", "EnableDnsSupport", support),
                ("enableDnsHostnames", "EnableDnsHostnames", hostnames),
            ] {
                aws.answer(
                    self.call("describe-vpc-attribute")
                        .arg("--vpc-id", vpc)
                        .arg("--attribute", attribute),
                    json!({ "VpcId": vpc, key: { "Value": value } }),
                );
            }
        }
    }
}

/// Accounts of `synth::acme()` that a scan looks inside.
const ACCOUNTS: &[&str] = &[
    "111111111111",
    "222222222222",
    "333333333333",
    "444444444444",
    "555555555555",
    "666666666666",
    "777777777777",
    "888888888888",
    "999999999999",
    "121212121212",
    "131313131313",
    "151515151515",
];

const ZONES: &[&str] = &["a", "b", "c"];

/// The demo VPC whose ranges come from the demo IPAM's pools.
const PLATFORM: &str = "0a440002";
/// The demo VPC with a public IPv6 range from the demo IPAM.
const EDGE: &str = "0a440003";
/// Two demo VPCs whose subnets take their ranges from planning pools: one in
/// Storefront Staging with a private IPv6 range, one in the Network account
/// with a public one.
const CHECKOUT: &str = "0a880001";
const BILLING: &str = "0a440004";

/// What a pool of the demo IPAM (`ipam::demo`) gave out, as
/// `ec2 get-ipam-pool-allocations` lists it. The IPAM demo answers that read
/// with this for each of its pools.
pub fn demo_allocations(pool: &str) -> Vec<Value> {
    let allocation = |cidr: &str, kind: &str, id: &str| {
        let digest = cidr.bytes().fold(0u128, |digest, byte| {
            digest.wrapping_mul(31).wrapping_add(byte.into())
        });
        let mut allocation = json!({
            "Cidr": cidr,
            "IpamPoolAllocationId": format!("ipam-pool-alloc-{digest:032x}"),
            "ResourceId": id,
            "ResourceType": kind,
            "ResourceOwner": "444444444444",
        });
        if kind == "vpc" {
            allocation["ResourceRegion"] = json!("us-east-1");
        }
        allocation
    };
    let vpc = |cidr: &str, tag: &str| allocation(cidr, "vpc", &format!("vpc-{tag}"));
    let subnet = |cidr: &str, tag: &str| allocation(cidr, "subnet", &format!("subnet-{tag}"));
    // To Storefront Staging, or in another region.
    let with = |mut allocation: Value, key: &str, value: &str| {
        allocation[key] = json!(value);
        allocation
    };
    let staging = |allocation: Value| with(allocation, "ResourceOwner", "888888888888");
    match pool {
        // use1: its child pool, and the VPCs in it.
        "ipam-pool-0a1b2c3d4e5f6a7bb" => vec![
            allocation("10.0.0.0/16", "ipam-pool", "ipam-pool-0a1b2c3d4e5f6a7bd"),
            vpc("10.4.0.0/16", PLATFORM),
            staging(vpc("10.5.0.0/16", CHECKOUT)),
            vpc("10.6.0.0/16", BILLING),
        ],
        // euw1
        "ipam-pool-0a1b2c3d4e5f6a7bc" => vec![with(
            vpc("10.41.0.0/16", "0e440001"),
            "ResourceRegion",
            "eu-west-1",
        )],
        // ula-use1
        "ipam-pool-0a1b2c3d4e5f6a7bf" => vec![
            vpc("fd7a:c3e0:1210:1200::/56", PLATFORM),
            staging(vpc("fd7a:c3e0:1210:1300::/56", CHECKOUT)),
        ],
        // public-v6
        "ipam-pool-0a1b2c3d4e5f6a7b4" => vec![
            vpc("2600:1f28:3d:c100::/56", EDGE),
            vpc("2600:1f28:3d:c200::/56", BILLING),
        ],
        // The planning pools of the two VPCs, IPv4 and IPv6.
        "ipam-pool-0a1b2c3d4e5f6a7b6" => vec![
            staging(subnet("10.5.0.0/20", "0a880001pria")),
            staging(subnet("10.5.16.0/20", "0a880001prib")),
        ],
        "ipam-pool-0a1b2c3d4e5f6a7b7" => vec![
            staging(subnet("fd7a:c3e0:1210:1300::/64", "0a880001pria")),
            staging(subnet("fd7a:c3e0:1210:1301::/64", "0a880001prib")),
        ],
        "ipam-pool-0a1b2c3d4e5f6a7b8" => vec![subnet("10.6.0.0/24", "0a440004pria")],
        "ipam-pool-0a1b2c3d4e5f6a7b9" => vec![subnet("2600:1f28:3d:c200::/64", "0a440004pria")],
        _ => Vec::new(),
    }
}

/// Says that the IPv6 range [`Site::listed_ipv6`] gave a VPC is from an IPAM
/// pool, not from Amazon.
fn from_ipam(site: &mut Site, tag: &str, source: &str, attribute: &str) {
    let vpc = item(&mut site.vpcs, "VpcId", &format!("vpc-{tag}"));
    let range = &mut vpc["Ipv6CidrBlockAssociationSet"][0];
    range["Ipv6Pool"] = json!("IPAM Managed");
    range["IpSource"] = json!(source);
    range["Ipv6AddressAttribute"] = json!(attribute);
}

/// Networks for the demo organization, in `us-east-1` and `eu-west-1`.
///
/// Tidy: three-zone VPCs with NAT per zone, with one NAT gateway (once not in
/// the first zone), with none, one of them dual-stack, one with both ranges
/// from IPAM pools, one with a public IPv6 range from one, one with private
/// subnets only, two of those with subnets from planning pools, one in the
/// management account, two with the same name, one whose name is not
/// Kubernetes-safe, one with VPC endpoints and a second flow log, and one
/// whose private subnets share a route table across zones, so that it lists
/// its subnets there. Outside the layout, so written as Networks of their own:
/// one with a public subnet in a single zone, one with two in one zone, one
/// with ranges of its own choosing, one with a second private subnet in a zone
/// and a shared route table, and two with subnets that have IPv6 addresses
/// only. Untidy: a VPC in an account the Foundation does not hold, and route
/// tables nobody uses, three of them duplicates a control plane left behind.
///
/// What a Network only says when told, each somewhere: tags of every kind
/// (none at all, AWS's own, the provider's own), public subnets that give no
/// public IP, a subnet that does not assign from its IPv6 range, dedicated
/// tenancy, transit gateway attachments (in every private subnet of a layout,
/// for traffic that passes an appliance; in some of the subnets of a list, at
/// its defaults), and flow logs to S3 (as Parquet files by the hour, and at
/// the defaults), to a log group by name with tags of the instances in it, and
/// to a delivery stream of another account. Subnets with DNS64, with DNS
/// records by resource name, on an Outpost rack and on an Outpost server.
pub fn demo(aws: &mut MemoryAws) {
    let mut sites: BTreeMap<(&str, &str), Site> = BTreeMap::new();
    for account in ACCOUNTS {
        for region in ["us-east-1", "eu-west-1"] {
            sites.insert((*account, region), Site::new(account, region));
        }
    }
    let mut at =
        |account: &'static str, region: &'static str| sites.remove(&(account, region)).unwrap();
    let mut done = Vec::new();

    // Management account: a tidy VPC a CloudFormation stack made, so every
    // piece carries tags only AWS can write; next to the default VPC nobody
    // removed.
    let mut site = at("111111111111", "us-east-1");
    site.layout(
        "0a110001",
        "tools",
        "10.1.0.0/16",
        ZONES,
        NatGateways::Single,
    );
    site.tag_everything("aws:cloudformation:stack-name", "tools-network");
    site.default_vpc("0a1d0001");
    done.push(site);

    // Log Archive: DNS hostnames were never turned on, which a network says
    // with `vpc.forProvider.enableDnsHostnames: false`, and its public
    // subnets give no public IPs, which each says for itself.
    let mut site = at("222222222222", "us-east-1");
    let vpc = site.layout(
        "0a220001",
        "log-archive",
        "10.2.0.0/16",
        ZONES,
        NatGateways::None,
    );
    site.dns.insert(vpc, (true, false));
    for zone in ZONES {
        item(
            &mut site.subnets,
            "SubnetId",
            &format!("subnet-0a220001pub{zone}"),
        )["MapPublicIpOnLaunch"] = json!(false);
    }
    done.push(site);

    // Audit: only the default VPC and a forgotten elastic IP here, and in
    // Europe a VPC on dedicated hardware with only the private subnets of
    // the layout
    // (`subnetLayout.public.enabled: false`) and a flow log to S3.
    let mut site = at("333333333333", "us-east-1");
    site.default_vpc("0a3d0001");
    site.address("eipalloc-0a3d0001", "vpn-2023", json!({}));
    done.push(site);
    let mut site = at("333333333333", "eu-west-1");
    let vpc = site.vpc("0e330001", "audit-private", "10.3.0.0/16");
    item(&mut site.vpcs, "VpcId", &vpc)["InstanceTenancy"] = json!("dedicated");
    for (index, zone) in ["a", "b"].iter().enumerate() {
        let table = site.route_table(&vpc, &format!("rtb-0e330001pri{zone}"), "", "10.3.0.0/16");
        let cidr = format!("10.3.{}.0/20", 16 * (index + 1));
        site.subnet(
            &vpc,
            &format!("subnet-0e330001pri{zone}"),
            "audit",
            zone,
            &cidr,
            false,
            &table,
        );
    }
    site.flow_logs.push(json!({
        "FlowLogId": "fl-0e330001",
        "ResourceId": vpc,
        "TrafficType": "ALL",
        "LogDestinationType": "s3",
        "LogDestination": "arn:aws:s3:::acme-flow-logs",
        "DestinationOptions": { "FileFormat": "parquet", "HiveCompatiblePartitions": true, "PerHourPartition": true },
        "MaxAggregationInterval": 600,
        "FlowLogStatus": "ACTIVE",
        "Tags": [],
    }));
    done.push(site);

    // Network account, which also owns the IPAM. "platform" took both its
    // ranges from IPAM pools (see `demo_allocations`): IPv4 from the regional
    // pool, whose allocations must carry the tag `ipam=acme`, and a private
    // IPv6 range. It is tagged first, while it is alone on the site.
    let mut network = at("444444444444", "us-east-1");
    network.layout(
        PLATFORM,
        "platform",
        "10.4.0.0/16",
        ZONES,
        NatGateways::Single,
    );
    network.ipv6(PLATFORM, "fd7a:c3e0:1210:12", ZONES, Ipv6Range::PrivatePool);
    network.tag_everything("ipam", "acme");
    // A provider managed the VPC once and left its own tags on it.
    item(&mut network.vpcs, "VpcId", &format!("vpc-{PLATFORM}"))["Tags"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({ "Key": "crossplane-kind", "Value": "vpc.ec2.aws.upbound.io" }),
            json!({ "Key": "crossplane-name", "Value": "platform" }),
            json!({ "Key": "crossplane-providerconfig", "Value": "default" }),
        ]);
    // It has made some of its route tables more than once, too: three that
    // nothing uses, under the names of two in use, with the routes those had.
    let table = |id: &str, name: &str, tier: &str| {
        (
            format!("rtb-{PLATFORM}{id}"),
            json!([
                { "Key": "crossplane-kind", "Value": "routetable.ec2.aws.m.upbound.io" },
                { "Key": "crossplane-name", "Value": name },
                { "Key": "crossplane-providerconfig", "Value": "default" },
                { "Key": "hops.ops.com.ai/network", "Value": "platform" },
                { "Key": "hops.ops.com.ai/tier", "Value": tier },
            ]),
        )
    };
    for (id, tags) in [
        table("pub", "platform-public", "public"),
        table("pria", "platform-private-rt-a", "private"),
    ] {
        let table = item(&mut network.route_tables, "RouteTableId", &id);
        table["Tags"]
            .as_array_mut()
            .unwrap()
            .extend(tags.as_array().unwrap().clone());
    }
    for (id, name, tier) in [
        ("dead1", "platform-private-rt-a", "private"),
        ("dead2", "platform-private-rt-a", "private"),
        ("dead3", "platform-public", "public"),
    ] {
        let (id, tags) = table(id, name, tier);
        network.route_table(&format!("vpc-{PLATFORM}"), &id, "", "10.4.0.0/16");
        if tier == "public" {
            network.add_route(
                &id,
                "DestinationCidrBlock",
                "0.0.0.0/0",
                "GatewayId",
                &format!("igw-{PLATFORM}"),
            );
            network.add_route(
                &id,
                "DestinationIpv6CidrBlock",
                "::/0",
                "GatewayId",
                &format!("igw-{PLATFORM}"),
            );
        } else {
            network.add_route(
                &id,
                "DestinationIpv6CidrBlock",
                "::/0",
                "EgressOnlyInternetGatewayId",
                &format!("eigw-{PLATFORM}"),
            );
        }
        item(&mut network.route_tables, "RouteTableId", &id)["Tags"] = tags;
    }
    // "edge" has a public IPv6 range from an IPAM pool (`ipam.ipv6Gua`).
    network.layout(EDGE, "edge", "10.44.0.0/16", &["a", "b"], NatGateways::None);
    network.ipv6(EDGE, "2600:1f28:3d:c1", &["a", "b"], Ipv6Range::PublicPool);
    // Its private subnets reach what has IPv4 only through DNS64.
    for zone in ["a", "b"] {
        network.set_subnet(
            &format!("subnet-{EDGE}pri{zone}"),
            json!({ "EnableDns64": true }),
        );
    }

    // "billing" and "checkout" (below) hand their ranges to planning pools,
    // and every subnet takes its own from those. They have private subnets
    // only, at ranges the layout would not compute.
    network.listed(
        BILLING,
        "billing",
        "10.6.0.0/16",
        &[(false, "a", "10.6.0.0/24")],
        false,
    );
    network.listed_ipv6(BILLING, "2600:1f28:3d:c2", &[("pria", 0, true)]);
    from_ipam(&mut network, BILLING, "amazon", "public");

    // Two VPCs both called "core". The American one has no NAT, reaches the
    // rest through a transit gateway, carries a second IPv4 range, and shares
    // its private subnets with Storefront Prod.
    let core = network.layout("0a440001", "core", "10.40.0.0/16", ZONES, NatGateways::None);
    network.second_range(&core, "vpc-cidr-assoc-0a440001second", "100.64.0.0/16");
    network.attachments.push(json!({
        "TransitGatewayAttachmentId": "tgw-attach-0a440001",
        "TransitGatewayId": "tgw-0a440001",
        "VpcId": core,
        "VpcOwnerId": "444444444444",
        "State": "available",
        "SubnetIds": ["subnet-0a440001pria", "subnet-0a440001prib", "subnet-0a440001pric"],
        "Options": { "ApplianceModeSupport": "enable", "DnsSupport": "enable", "Ipv6Support": "disable" },
        "Tags": [],
    }));
    for zone in ZONES {
        network.add_route(
            &format!("rtb-0a440001pri{zone}"),
            "DestinationCidrBlock",
            "10.0.0.0/8",
            "TransitGatewayId",
            "tgw-0a440001",
        );
    }
    // The European one sends its flow log to a delivery stream of the Log
    // Archive account, which takes a role in each account, every minute.
    let mut site = at("444444444444", "eu-west-1");
    let core_eu = site.layout(
        "0e440001",
        "core",
        "10.41.0.0/16",
        &["a", "b"],
        NatGateways::Single,
    );
    site.flow_logs.push(json!({
        "FlowLogId": "fl-0e440001",
        "ResourceId": core_eu,
        "TrafficType": "ALL",
        "LogDestinationType": "kinesis-data-firehose",
        "LogDestination": "arn:aws:firehose:eu-west-1:222222222222:deliverystream/flow-logs",
        "DeliverLogsPermissionArn": "arn:aws:iam::444444444444:role/flow-logs-out",
        "DeliverCrossAccountRole": "arn:aws:iam::222222222222:role/flow-logs-in",
        "MaxAggregationInterval": 60,
        "FlowLogStatus": "ACTIVE",
        "Tags": name_tag("core-to-log-archive"),
    }));
    done.push(site);

    // Shared Services: built with a common Terraform module; its subnet
    // ranges are not the ones the layout computes. Rejected traffic is logged
    // to a bucket.
    let mut site = at("555555555555", "us-east-1");
    let shared = site.layout(
        "0a550001",
        "shared",
        "10.50.0.0/16",
        ZONES,
        NatGateways::Single,
    );
    site.flow_logs.push(json!({
        "FlowLogId": "fl-0a550001",
        "ResourceId": shared,
        "TrafficType": "REJECT",
        "LogDestinationType": "s3",
        "LogDestination": "arn:aws:s3:::acme-flow-logs/shared/",
        "DestinationOptions": { "FileFormat": "plain-text", "HiveCompatiblePartitions": false, "PerHourPartition": false },
        "MaxAggregationInterval": 600,
        "FlowLogStatus": "ACTIVE",
        "Tags": name_tag("shared-rejected"),
    }));
    for (index, zone) in ZONES.iter().enumerate() {
        item(
            &mut site.subnets,
            "SubnetId",
            &format!("subnet-0a550001pub{zone}"),
        )["CidrBlock"] = json!(format!("10.50.{}.0/24", 101 + index));
        item(
            &mut site.subnets,
            "SubnetId",
            &format!("subnet-0a550001pri{zone}"),
        )["CidrBlock"] = json!(format!("10.50.{}.0/24", 1 + index));
    }
    done.push(site);

    // Storefront Prod: tidy, NAT per zone, every piece tagged alike. It also
    // sees the Network account's private subnets, shared through RAM.
    let mut site = at("666666666666", "us-east-1");
    site.layout(
        "0a660001",
        "storefront-prod",
        "10.10.0.0/16",
        ZONES,
        NatGateways::PerZone,
    );
    site.tag_everything("env", "prod");
    site.tag_everything("team", "storefront");
    // Next to the elastic IPs of the NAT gateways: a bastion host's, and one
    // of those a load balancer has.
    site.address("eipalloc-0a660001ssh", "bastion", json!({ "AssociationId": "eipassoc-0a660001ssh", "InstanceId": "i-0a660001ssh", "NetworkInterfaceId": "eni-0a660001ssh" }));
    site.address("eipalloc-0a660001alb", "", json!({ "AssociationId": "eipassoc-0a660001alb", "NetworkInterfaceId": "eni-0a660001alb", "ServiceManaged": "alb" }));
    site.default_vpc("0a6d0001");
    site.share_from(
        &network,
        &core,
        &[
            "subnet-0a440001pria",
            "subnet-0a440001prib",
            "subnet-0a440001pric",
        ],
    );
    done.push(site);
    done.push(network);

    // Data Prod: tidy and dual-stack, with VPC endpoints and two flow logs.
    // The endpoints: a gateway one for S3, an interface one for ECR, which has
    // the VPC's default security group next to its own, and one a service made
    // for itself.
    // The flow logs: one to a log group, made by name, and one to a delivery
    // stream.
    // One public subnet does not assign addresses from its IPv6 range.
    let mut site = at("777777777777", "us-east-1");
    let vpc = site.layout(
        "0a770001",
        "data-prod",
        "10.20.0.0/16",
        ZONES,
        NatGateways::Single,
    );
    site.dual_stack("0a770001", "2600:1f18:abcd:ef", ZONES);
    item(&mut site.subnets, "SubnetId", "subnet-0a770001puba")["AssignIpv6AddressOnCreation"] =
        json!(false);
    site.endpoints.push(json!({
        "VpcEndpointId": "vpce-0a770001s3",
        "VpcEndpointType": "Gateway",
        "VpcId": vpc,
        "ServiceName": "com.amazonaws.us-east-1.s3",
        "State": "available",
        "RouteTableIds": ["rtb-0a770001pria", "rtb-0a770001prib", "rtb-0a770001pric"],
        "OwnerId": "777777777777",
        "Tags": [],
    }));
    for zone in ZONES {
        site.add_route(
            &format!("rtb-0a770001pri{zone}"),
            "DestinationPrefixListId",
            "pl-63a5400a",
            "GatewayId",
            "vpce-0a770001s3",
        );
    }
    site.endpoint(
        &vpc,
        "vpce-0a770001ecr",
        "ecr.api",
        json!({
            "VpcEndpointType": "Interface",
            "SubnetIds": ["subnet-0a770001prib", "subnet-0a770001pria"],
            "Groups": [
                { "GroupId": "sg-0a770001ecr", "GroupName": "endpoints" },
                { "GroupId": "sg-0a770001def", "GroupName": "default" },
            ],
            "PrivateDnsEnabled": true,
            "Tags": name_tag("data-prod-ecr"),
        }),
    );
    site.endpoint(
        &vpc,
        "vpce-0a770001db",
        "rds",
        json!({ "VpcEndpointType": "Interface", "SubnetIds": ["subnet-0a770001pric"], "RequesterManaged": true }),
    );
    site.flow_logs.push(json!({
        "FlowLogId": "fl-0a770001",
        "ResourceId": vpc,
        "TrafficType": "ALL",
        "LogDestinationType": "cloud-watch-logs",
        "LogGroupName": "/vpc/data-prod",
        "DeliverLogsPermissionArn": "arn:aws:iam::777777777777:role/flow-logs",
        "TagFieldSpecifications": [{ "ResourceType": "instance", "TagKeys": ["team", "service"] }],
        "MaxAggregationInterval": 600,
        "FlowLogStatus": "ACTIVE",
        "Tags": name_tag("data-prod-flow-logs"),
    }));
    site.flow_logs.push(json!({
        "FlowLogId": "fl-0a770001stream",
        "ResourceId": vpc,
        "TrafficType": "REJECT",
        "LogDestinationType": "kinesis-data-firehose",
        "LogDestination": "arn:aws:firehose:us-east-1:777777777777:deliverystream/rejected-traffic",
        "MaxAggregationInterval": 600,
        "FlowLogStatus": "ACTIVE",
        "Tags": [],
    }));
    done.push(site);
    // In Europe, a VPC a Network built from an explicit subnets list: a
    // public subnet in zone a only, private ones in a and b, one NAT gateway,
    // and an Amazon-provided IPv6 range each subnet has a /64 of. Only the
    // subnet in zone b assigns IPv6 addresses on creation, and names what is in
    // it after the instance.
    let mut site = at("777777777777", "eu-west-1");
    site.listed(
        "0e770001",
        "analytics",
        "10.21.0.0/16",
        &[
            (true, "a", "10.21.0.0/24"),
            (false, "a", "10.21.16.0/20"),
            (false, "b", "10.21.32.0/20"),
        ],
        true,
    );
    site.listed_ipv6(
        "0e770001",
        "2a05:d018:abc:de",
        &[("puba", 0, false), ("pria", 1, false), ("prib", 2, true)],
    );
    site.set_subnet(
        "subnet-0e770001prib",
        json!({ "PrivateDnsNameOptionsOnLaunch": {
            "HostnameType": "resource-name", "EnableResourceNameDnsARecord": true, "EnableResourceNameDnsAAAARecord": true,
        } }),
    );
    done.push(site);

    // Storefront Staging: two zones, a name that is not Kubernetes-safe, its
    // one NAT gateway in the second zone, and a route table nobody uses.
    let mut site = at("888888888888", "eu-west-1");
    let vpc = site.layout(
        "0e880001",
        "Storefront Staging (EU)",
        "10.30.0.0/16",
        &["a", "b"],
        NatGateways::None,
    );
    let gateway = site.nat_gateway(&vpc, "0e880001b", "staging-nat", "subnet-0e880001pubb");
    for zone in ["a", "b"] {
        site.add_route(
            &format!("rtb-0e880001pri{zone}"),
            "DestinationCidrBlock",
            "0.0.0.0/0",
            "NatGatewayId",
            &gateway,
        );
    }
    site.route_table(&vpc, "rtb-0e880001old", "old-experiment", "10.30.0.0/16");
    done.push(site);

    let mut site = at("888888888888", "us-east-1");
    site.listed(
        CHECKOUT,
        "checkout",
        "10.5.0.0/16",
        &[(false, "a", "10.5.0.0/20"), (false, "b", "10.5.16.0/20")],
        false,
    );
    site.listed_ipv6(
        CHECKOUT,
        "fd7a:c3e0:1210:13",
        &[("pria", 0, true), ("prib", 1, true)],
    );
    from_ipam(&mut site, CHECKOUT, "none", "private");
    done.push(site);

    // Dev: a second public subnet in one zone, and in Europe, private subnets
    // of two zones that share one route table, and one with a table of its own
    // that leads to a peered VPC and nowhere else: only a subnets list can say
    // these.
    let mut site = at("999999999999", "us-east-1");
    let vpc = site.layout(
        "0a990001",
        "dev",
        "10.90.0.0/16",
        ZONES,
        NatGateways::Single,
    );
    site.subnet(
        &vpc,
        "subnet-0a990001dmz",
        "dev-dmz",
        "a",
        "10.90.200.0/24",
        true,
        "rtb-0a990001pub",
    );
    // Attached to the Network account's transit gateway, in that subnet and
    // in the private ones of the other two zones.
    site.attachments.push(json!({
        "TransitGatewayAttachmentId": "tgw-attach-0a990001",
        "TransitGatewayId": "tgw-0a440001",
        "VpcId": vpc,
        "VpcOwnerId": "999999999999",
        "State": "available",
        "SubnetIds": ["subnet-0a990001pric", "subnet-0a990001dmz", "subnet-0a990001prib"],
        "Options": { "ApplianceModeSupport": "disable", "DnsSupport": "enable", "Ipv6Support": "disable" },
        "Tags": name_tag("dev-to-core"),
    }));
    done.push(site);
    let mut site = at("999999999999", "eu-west-1");
    site.layout(
        "0e990001",
        "dev-eu",
        "10.91.0.0/16",
        &["a", "b"],
        NatGateways::Single,
    );
    site.associate("subnet-0e990001prib", "rtb-0e990001pria");
    site.route_tables
        .retain(|table| table["RouteTableId"] != "rtb-0e990001prib");
    site.route_table(
        "vpc-0e990001",
        "rtb-0e990001db",
        "dev-eu-db",
        "10.91.0.0/16",
    );
    site.add_route(
        "rtb-0e990001db",
        "DestinationCidrBlock",
        "10.90.0.0/16",
        "VpcPeeringConnectionId",
        "pcx-0e990001",
    );
    site.subnet(
        "vpc-0e990001",
        "subnet-0e990001prix",
        "dev-eu-db",
        "a",
        "10.91.200.0/24",
        false,
        "rtb-0e990001db",
    );
    // That one is on an Outpost rack, and gives out the Outpost's own
    // addresses; another is on an Outpost server.
    let outpost = "arn:aws:outposts:eu-west-1:999999999999:outpost/op-0e99000";
    site.set_subnet(
        "subnet-0e990001prix",
        json!({
            "OutpostArn": format!("{outpost}1"),
            "CustomerOwnedIpv4Pool": "ipv4pool-coip-0e990001",
            "MapCustomerOwnedIpOnLaunch": true,
        }),
    );
    site.set_subnet(
        "subnet-0e990001prib",
        json!({ "OutpostArn": format!("{outpost}2"), "EnableLniAtDeviceIndex": 1 }),
    );
    done.push(site);

    // Sandbox: a default VPC, and in Europe two with subnets that have no IPv4
    // addresses at all. One has nothing else. The other has a public and a
    // private subnet with both, and IPv6-only ones next to them: a public one
    // whose route table leads to the internet gateway for IPv6 alone, a private
    // one that reaches IPv4 through the NAT gateway (NAT64), one on a table
    // with no way out for IPv6, and one that shares the table of the private
    // subnet with both.
    let mut site = at("121212121212", "us-east-1");
    site.default_vpc("0a1c0001");
    done.push(site);
    let mut site = at("121212121212", "eu-west-1");
    site.listed(
        "0e1c0001",
        "v6-only",
        "10.92.0.0/16",
        &[(false, "a", "10.92.0.0/24")],
        false,
    );
    site.listed_ipv6("0e1c0001", "2a05:d018:abc:fe", &[("pria", 0, true)]);
    let ipv6_only = |dns64: bool| {
        json!({
            "CidrBlock": null, "Ipv6Native": true, "MapPublicIpOnLaunch": false, "EnableDns64": dns64,
            "PrivateDnsNameOptionsOnLaunch": {
                "HostnameType": "resource-name", "EnableResourceNameDnsARecord": false, "EnableResourceNameDnsAAAARecord": dns64,
            },
        })
    };
    site.set_subnet("subnet-0e1c0001pria", ipv6_only(true));
    let vpc = site.listed(
        "0e1c0002",
        "v6-mixed",
        "10.93.0.0/16",
        &[(true, "a", "10.93.0.0/24"), (false, "a", "10.93.16.0/20")],
        true,
    );
    let isolated = "rtb-0e1c0002db";
    site.route_table(
        &vpc,
        "rtb-0e1c0002pub6",
        "v6-mixed-public-6",
        "10.93.0.0/16",
    );
    site.route_table(
        &vpc,
        "rtb-0e1c0002prib",
        "v6-mixed-private-rt-b",
        "10.93.0.0/16",
    );
    site.route_table(&vpc, isolated, "v6-mixed-db", "10.93.0.0/16");
    for (end, zone, public, table) in [
        ("pubb", "b", true, "rtb-0e1c0002pub6"),
        ("prib", "b", false, "rtb-0e1c0002prib"),
        ("pric", "c", false, isolated),
        ("prix", "a", false, "rtb-0e1c0002pria"),
    ] {
        let id = format!("subnet-0e1c0002{end}");
        site.subnet(
            &vpc,
            &id,
            &format!("v6-mixed-{end}"),
            zone,
            "",
            public,
            table,
        );
        site.set_subnet(&id, ipv6_only(end == "prib"));
    }
    site.listed_ipv6(
        "0e1c0002",
        "2a05:d018:abc:fd",
        &[
            ("puba", 0, true),
            ("pria", 1, true),
            ("pubb", 2, true),
            ("prib", 3, true),
            ("pric", 4, false),
            ("prix", 5, true),
        ],
    );
    site.add_route(
        "rtb-0e1c0002pub6",
        "DestinationIpv6CidrBlock",
        "::/0",
        "GatewayId",
        "igw-0e1c0002",
    );
    site.add_route(
        "rtb-0e1c0002prib",
        "DestinationIpv6CidrBlock",
        "64:ff9b::/96",
        "NatGatewayId",
        "nat-0e1c0002a",
    );
    site.add_route(
        isolated,
        "DestinationCidrBlock",
        "0.0.0.0/0",
        "NatGatewayId",
        "nat-0e1c0002a",
    );
    site.attachments.push(json!({
        "TransitGatewayAttachmentId": "tgw-attach-0e1c0002",
        "TransitGatewayId": "tgw-0e440001",
        "VpcId": vpc,
        "VpcOwnerId": "121212121212",
        "State": "available",
        "SubnetIds": ["subnet-0e1c0002pria"],
        "Options": { "ApplianceModeSupport": "disable", "DnsSupport": "enable", "Ipv6Support": "enable" },
        "Tags": [],
    }));
    done.push(site);

    // Legacy App: tidy, and as good as any other account's. In Europe too, but
    // for one route table that the private subnets of both zones share, so
    // that they have to be listed: with a transit gateway attachment and an
    // endpoint in them.
    let mut site = at("131313131313", "us-east-1");
    site.layout(
        "0a130001",
        "legacy-app",
        "10.130.0.0/16",
        ZONES,
        NatGateways::Single,
    );
    done.push(site);
    let mut site = at("131313131313", "eu-west-1");
    let vpc = site.layout(
        "0e130001",
        "legacy-app-eu",
        "10.131.0.0/16",
        &["a", "b"],
        NatGateways::Single,
    );
    site.associate("subnet-0e130001prib", "rtb-0e130001pria");
    site.route_tables
        .retain(|table| table["RouteTableId"] != "rtb-0e130001prib");
    site.attachments.push(json!({
        "TransitGatewayAttachmentId": "tgw-attach-0e130001",
        "TransitGatewayId": "tgw-0e440001",
        "VpcId": vpc,
        "VpcOwnerId": "131313131313",
        "State": "available",
        "SubnetIds": ["subnet-0e130001pria", "subnet-0e130001prib"],
        "Options": { "ApplianceModeSupport": "disable", "DnsSupport": "enable", "Ipv6Support": "disable" },
        "Tags": [],
    }));
    site.endpoint(
        &vpc,
        "vpce-0e130001ecr",
        "ecr.api",
        json!({
            "VpcEndpointType": "Interface",
            "SubnetIds": ["subnet-0e130001prib"],
            "Groups": [{ "GroupId": "sg-0e130001ecr", "GroupName": "endpoints" }],
            "PrivateDnsEnabled": true,
        }),
    );
    done.push(site);

    // Partner Lab is not in the Foundation (see `synth::acme`), so its VPC
    // has no Foundation account to live under.
    let mut site = at("151515151515", "us-east-1");
    site.vpc("0a150001", "partner-lab", "10.150.0.0/16");
    site.add_route(
        "rtb-0a150001main",
        "DestinationCidrBlock",
        "10.0.0.0/8",
        "TransitGatewayId",
        "tgw-0a440001",
    );
    done.push(site);

    // Every account and region left has no VPC at all.
    for site in done.iter().chain(sites.values()) {
        site.install(aws);
    }
}
