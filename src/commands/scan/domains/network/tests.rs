use super::demo::{demo, item, NatGateways, Site};
use super::OPERATIONS;
use crate::commands::scan::aws::{AwsCall, MemoryAws, ReplayAws};
use crate::commands::scan::core::{Disposition, Entry, Unread};
use crate::commands::scan::synth::{self, OrgBuilder};
use crate::commands::scan::{scan, ScanOptions, ScanResult};
use serde_json::{json, Value};

const ACCOUNT: &str = "100000000001";
const REGION: &str = "us-east-1";
const ZONES: &[&str] = &["a", "b", "c"];

fn options(regions: &[&str]) -> ScanOptions<'static> {
    ScanOptions {
        only: vec!["network".to_string()],
        name: "acme",
        namespace: "default",
        provider_config: "default",
        regions: regions.iter().map(|region| region.to_string()).collect(),
    }
}

/// One account that is not in an organization.
fn lone_account() -> MemoryAws {
    let mut aws = MemoryAws::default();
    aws.answer(
        AwsCall::new("sts", "get-caller-identity"),
        json!({ "Account": ACCOUNT, "Arn": "arn:aws:iam::100000000001:user/solo" }),
    );
    aws.fail(
        AwsCall::new("organizations", "describe-organization"),
        "AWSOrganizationsNotInUseException",
        "Your account is not a member of an organization.",
    );
    aws
}

fn site() -> Site {
    Site::new(ACCOUNT, REGION)
}

/// A site holding one VPC `vpc-1` laid out exactly as a Network lays it out.
fn tidy(nat: NatGateways) -> Site {
    let mut site = site();
    site.layout("1", "main", "10.9.0.0/16", ZONES, nat);
    site
}

fn scan_site(site: &Site) -> ScanResult {
    let mut aws = lone_account();
    site.install(&mut aws);
    scan(&aws, &options(&[REGION])).unwrap()
}

fn networks(result: &ScanResult) -> Vec<Value> {
    result
        .manifests
        .iter()
        .find(|manifest| manifest.document["kind"] == "Foundation")
        .and_then(|manifest| manifest.document["spec"]["networks"].as_array().cloned())
        .unwrap_or_default()
}

fn network(result: &ScanResult, name: &str) -> Value {
    networks(result)
        .into_iter()
        .find(|network| network["name"] == name)
        .unwrap_or_else(|| panic!("no network {name}"))
}

fn entries<'r>(result: &'r ScanResult, id: &str) -> Vec<&'r Entry> {
    result
        .ledger
        .entries
        .iter()
        .filter(|entry| entry.resource.id == id && KINDS.contains(&entry.resource.kind.as_str()))
        .collect()
}

fn entry<'r>(result: &'r ScanResult, id: &str) -> &'r Entry {
    match entries(result, id).as_slice() {
        [entry] => entry,
        found => panic!("{id} has {} ledger entries, wanted one", found.len()),
    }
}

fn adopted_at<'r>(result: &'r ScanResult, id: &str) -> &'r str {
    match &entry(result, id).disposition {
        Disposition::Adopted { path, .. } => path,
        other => panic!("{id} should be adopted, got {other:?}"),
    }
}

fn misfit<'r>(result: &'r ScanResult, id: &str) -> &'r str {
    match &entry(result, id).disposition {
        Disposition::Misfit { reason } => reason,
        other => panic!("{id} should be a misfit, got {other:?}"),
    }
}

fn out_of_scope<'r>(result: &'r ScanResult, id: &str) -> &'r str {
    match &entry(result, id).disposition {
        Disposition::OutOfScope { reason } => reason,
        other => panic!("{id} should be out of scope, got {other:?}"),
    }
}

/// The kinds this domain enters. Other domains enter theirs for the same
/// made-up accounts, and those are not counted here.
const KINDS: &[&str] = &[
    "ec2:vpc",
    "ec2:vpc-cidr-block-association",
    "ec2:subnet",
    "ec2:route-table",
    "ec2:route-table-association",
    "ec2:route",
    "ec2:internet-gateway",
    "ec2:egress-only-internet-gateway",
    "ec2:nat-gateway",
    "ec2:elastic-ip",
    "ec2:vpc-endpoint",
    "ec2:transit-gateway-vpc-attachment",
    "ec2:flow-log",
];

/// (adopted, misfit, out of scope) among this domain's entries.
fn counts(result: &ScanResult) -> (usize, usize, usize) {
    let mut counts = (0, 0, 0);
    for entry in result.ledger.entries.iter().filter(|entry| KINDS.contains(&entry.resource.kind.as_str())) {
        match entry.disposition {
            Disposition::Adopted { .. } => counts.0 += 1,
            Disposition::Misfit { .. } => counts.1 += 1,
            Disposition::OutOfScope { .. } => counts.2 += 1,
        }
    }
    counts
}

/// Reads of this domain that got no usable answer. Other domains read the
/// same made-up accounts, where these tests answer nothing for them; one of
/// them lists VPCs too, but with a filter, which this domain never uses.
fn unread(result: &ScanResult) -> Vec<&Unread> {
    result
        .unread
        .iter()
        .filter(|unread| {
            let mut words = unread.call.split(' ');
            let call = (words.next().unwrap_or_default(), words.next().unwrap_or_default());
            OPERATIONS.contains(&call) && !unread.call.contains(" --filters ")
        })
        .collect()
}

/// This domain read everything it asked for and entered nothing twice.
fn clean(result: &ScanResult) {
    assert!(unread(result).is_empty(), "{:?}", unread(result));
    assert!(errors(result).is_empty(), "{:?}", errors(result));
}

/// Ledger errors about this domain's kinds.
fn errors(result: &ScanResult) -> Vec<&String> {
    result
        .ledger
        .errors
        .iter()
        .filter(|error| KINDS.iter().any(|kind| error.starts_with(&format!("{kind} "))))
        .collect()
}

/// What this domain made of a scan: its networks and its ledger entries.
fn outcome(result: &ScanResult) -> (Vec<Value>, Vec<Value>) {
    let entries = result
        .ledger
        .entries
        .iter()
        .filter(|entry| KINDS.contains(&entry.resource.kind.as_str()))
        .map(|entry| serde_json::to_value(entry).unwrap())
        .collect();
    (networks(result), entries)
}

// ---------------------------------------------------------------------------
// A VPC that fits
// ---------------------------------------------------------------------------

#[test]
fn a_tidy_vpc_becomes_one_network_with_every_external_name() {
    let result = scan_site(&tidy(NatGateways::Single));
    clean(&result);
    assert_eq!(
        networks(&result),
        vec![json!({
            // A lone account has no Foundation accounts: no `account`.
            "name": "main",
            "region": "us-east-1",
            "managementPolicies": ["Observe"],
            "vpc": { "cidr": "10.9.0.0/16", "externalName": "vpc-1", "managementPolicies": ["Observe"] },
            "subnetLayout": {
                "availabilityZones": ["a", "b", "c"],
                "public": { "enabled": true, "netmaskLength": 24 },
                "private": { "enabled": true, "netmaskLength": 20 },
                "externalNames": {
                    "public-a": "subnet-1puba", "public-b": "subnet-1pubb", "public-c": "subnet-1pubc",
                    "private-a": "subnet-1pria", "private-b": "subnet-1prib", "private-c": "subnet-1pric",
                },
                "managementPolicies": ["Observe"],
            },
            "internetGateway": { "externalName": "igw-1", "managementPolicies": ["Observe"] },
            "routeTables": {
                "externalNames": {
                    "public": "rtb-1pub",
                    "private-a": "rtb-1pria", "private-b": "rtb-1prib", "private-c": "rtb-1pric",
                },
                "associationExternalNames": {
                    "public-a": "rtbassoc-1puba", "public-b": "rtbassoc-1pubb", "public-c": "rtbassoc-1pubc",
                    "private-a": "rtbassoc-1pria", "private-b": "rtbassoc-1prib", "private-c": "rtbassoc-1pric",
                },
                "managementPolicies": ["Observe"],
            },
            "nat": {
                "enabled": true,
                "strategy": "SingleAz",
                "externalNames": { "a": "nat-1a" },
                "eipExternalNames": { "a": "eipalloc-1a" },
                "managementPolicies": ["Observe"],
            },
        })]
    );

    // 1 VPC, 6 subnets, 4 route tables, 6 associations, 1 internet gateway,
    // 1 NAT gateway, 1 elastic IP; the unused main route table is left alone.
    assert_eq!(counts(&result), (20, 0, 1));
    assert_eq!(adopted_at(&result, "vpc-1"), "spec.networks[main].vpc.externalName");
    assert_eq!(adopted_at(&result, "subnet-1prib"), "spec.networks[main].subnetLayout.externalNames.private-b");
    assert_eq!(adopted_at(&result, "rtb-1pub"), "spec.networks[main].routeTables.externalNames.public");
    assert_eq!(
        adopted_at(&result, "rtbassoc-1pubc"),
        "spec.networks[main].routeTables.associationExternalNames.public-c"
    );
    assert_eq!(adopted_at(&result, "igw-1"), "spec.networks[main].internetGateway.externalName");
    assert_eq!(adopted_at(&result, "nat-1a"), "spec.networks[main].nat.externalNames.a");
    assert_eq!(adopted_at(&result, "eipalloc-1a"), "spec.networks[main].nat.eipExternalNames.a");
    assert!(out_of_scope(&result, "rtb-1main").contains("main route table"));

    let vpc = entry(&result, "vpc-1");
    assert_eq!(vpc.resource.kind, "ec2:vpc");
    assert_eq!(vpc.resource.name.as_deref(), Some("main"));
    assert_eq!(vpc.resource.account.as_deref(), Some(ACCOUNT));
    assert_eq!(vpc.resource.region.as_deref(), Some(REGION));
}

#[test]
fn nat_strategy_is_read_from_where_the_gateways_are() {
    let nat = |site: &Site| network(&scan_site(site), "main")["nat"].clone();

    // `strategy: None` keeps NAT off whatever a Foundation default says.
    assert_eq!(nat(&tidy(NatGateways::None)), json!({ "enabled": false, "strategy": "None" }));
    assert_eq!(nat(&tidy(NatGateways::Single))["strategy"], "SingleAz");

    let per_zone = nat(&tidy(NatGateways::PerZone));
    assert_eq!(per_zone["strategy"], "HighlyAvailable");
    assert_eq!(per_zone["externalNames"], json!({ "a": "nat-1a", "b": "nat-1b", "c": "nat-1c" }));
    assert_eq!(
        per_zone["eipExternalNames"],
        json!({ "a": "eipalloc-1a", "b": "eipalloc-1b", "c": "eipalloc-1c" })
    );

    // In one zone both strategies render the same; the package default is used.
    let mut one_zone = site();
    one_zone.layout("1", "main", "10.9.0.0/16", &["b"], NatGateways::PerZone);
    let result = scan_site(&one_zone);
    let network = network(&result, "main");
    assert_eq!(network["nat"]["strategy"], "SingleAz");
    assert_eq!(network["subnetLayout"]["availabilityZones"], json!(["b"]));
    // The first zone of the layout is its first letter, here b: index 0.
    assert_eq!(adopted_at(&result, "subnet-1pubb"), "spec.networks[main].subnetLayout.externalNames.public-b");
}

#[test]
fn netmask_lengths_are_taken_from_the_subnets() {
    let mut site = site();
    site.layout("1", "main", "10.9.0.0/16", &["a"], NatGateways::None);
    // Only the lengths are free: the base addresses stay where the layout puts them.
    item(&mut site.subnets, "SubnetId", "subnet-1puba")["CidrBlock"] = json!("10.9.0.0/22");
    item(&mut site.subnets, "SubnetId", "subnet-1pria")["CidrBlock"] = json!("10.9.16.0/21");
    let layout = network(&scan_site(&site), "main")["subnetLayout"].clone();
    assert_eq!(layout["public"]["netmaskLength"], 22);
    assert_eq!(layout["private"]["netmaskLength"], 21);
}

#[test]
fn a_dual_stack_vpc_fits_with_its_egress_only_gateway() {
    let mut site = tidy(NatGateways::Single);
    site.dual_stack("1", "2600:1f18:abcd:ef", ZONES);
    let result = scan_site(&site);
    clean(&result);
    let network = network(&result, "main");
    assert_eq!(network["vpc"]["ipv6"], json!({ "amazonProvided": { "enabled": true } }));
    assert_eq!(
        network["egressOnlyInternetGateway"],
        json!({ "externalName": "eigw-1", "managementPolicies": ["Observe"] })
    );
    assert_eq!(
        adopted_at(&result, "eigw-1"),
        "spec.networks[main].egressOnlyInternetGateway.externalName"
    );
    // The IPv6 default routes are the layout's own, not extra ones.
    assert_eq!(counts(&result), (21, 0, 1));
}

#[test]
fn a_dual_stack_vpc_must_follow_the_ipv6_layout_too() {
    let reason = |bend: &dyn Fn(&mut Site)| {
        let mut site = tidy(NatGateways::None);
        site.dual_stack("1", "2600:1f18:abcd:ef", ZONES);
        bend(&mut site);
        let result = scan_site(&site);
        assert!(networks(&result).is_empty());
        misfit(&result, "vpc-1").to_string()
    };

    // Private subnets come after the public ones: a is number 3, not 0.
    let moved = reason(&|site| {
        item(&mut site.subnets, "SubnetId", "subnet-1pria")["Ipv6CidrBlockAssociationSet"][0]["Ipv6CidrBlock"] =
            json!("2600:1f18:abcd:ef09::/64");
    });
    assert!(moved.contains("the Network layout computes 2600:1f18:abcd:ef03::/64"), "{moved}");

    let none = reason(&|site| {
        item(&mut site.subnets, "SubnetId", "subnet-1pubb")["Ipv6CidrBlockAssociationSet"] = json!([]);
    });
    assert!(none.contains("public subnet subnet-1pubb in us-east-1b has IPv6 range none"), "{none}");

    let unassigned = reason(&|site| {
        item(&mut site.subnets, "SubnetId", "subnet-1pubb")["AssignIpv6AddressOnCreation"] = json!(false);
    });
    assert!(unassigned.contains("does not assign IPv6 addresses on creation"), "{unassigned}");

    let no_route = reason(&|site| {
        item(&mut site.route_tables, "RouteTableId", "rtb-1prib")["Routes"]
            .as_array_mut()
            .unwrap()
            .retain(|route| route["DestinationIpv6CidrBlock"] != "::/0");
    });
    assert!(no_route.contains("private route table in us-east-1b (rtb-1prib) does not send ::/0"), "{no_route}");

    let pool = reason(&|site| {
        item(&mut site.vpcs, "VpcId", "vpc-1")["Ipv6CidrBlockAssociationSet"][0]["Ipv6Pool"] =
            json!("ipam-pool-0abc");
    });
    assert!(pool.contains("only maps Amazon-provided IPv6 ranges so far"), "{pool}");

    // A range AWS still lists as disassociated is not a range of the VPC.
    let mut site = tidy(NatGateways::None);
    item(&mut site.vpcs, "VpcId", "vpc-1")["Ipv6CidrBlockAssociationSet"] = json!([{
        "Ipv6CidrBlock": "2600:1f18:abcd:ef00::/56",
        "Ipv6CidrBlockState": { "State": "disassociated" },
        "Ipv6Pool": "Amazon",
    }]);
    assert!(network(&scan_site(&site), "main")["vpc"].get("ipv6").is_none());
}

// ---------------------------------------------------------------------------
// A VPC that does not fit
// ---------------------------------------------------------------------------

#[test]
fn a_vpc_outside_the_layout_is_a_misfit_with_a_plain_reason() {
    type Bend = fn(&mut Site);
    let cases: &[(&str, Bend, &str)] = &[
        (
            "two public subnets in one zone",
            |site| site.subnet("vpc-1", "subnet-extra", "dmz", "a", "10.9.200.0/24", true, "rtb-1pub"),
            "has 2 subnets in us-east-1a that are both public; the Network layout holds one public subnet per zone",
        ),
        (
            "three private subnets in one zone",
            |site| {
                site.subnet("vpc-1", "subnet-db1", "db", "b", "10.9.201.0/24", false, "rtb-1prib");
                site.subnet("vpc-1", "subnet-db2", "db", "b", "10.9.202.0/24", false, "rtb-1prib");
            },
            "has 3 subnets in us-east-1b that are all private",
        ),
        (
            "private subnets sharing a route table",
            |site| {
                site.associate("subnet-1prib", "rtb-1pria");
                site.associate("subnet-1pric", "rtb-1pria");
            },
            "the private subnets in us-east-1a and us-east-1b share route table rtb-1pria; the Network layout holds one private route table per zone",
        ),
        (
            "public subnets on two route tables",
            |site| {
                site.route_table("vpc-1", "rtb-pub2", "", "10.9.0.0/16");
                site.add_route("rtb-pub2", "DestinationCidrBlock", "0.0.0.0/0", "GatewayId", "igw-1");
                site.associate("subnet-1pubc", "rtb-pub2");
            },
            "its public subnets use 2 route tables (rtb-1pub, rtb-pub2)",
        ),
        (
            "a zone with no private subnet",
            |site| {
                site.subnets.retain(|subnet| subnet["SubnetId"] != "subnet-1pric");
                site.route_tables.retain(|table| table["RouteTableId"] != "rtb-1pric");
            },
            "has a public subnet but no private subnet in us-east-1c",
        ),
        (
            "no public subnets at all",
            |site| {
                site.subnets.retain(|subnet| subnet["MapPublicIpOnLaunch"] == false);
                site.route_tables.retain(|table| table["RouteTableId"] != "rtb-1pub");
                site.internet_gateways.clear();
            },
            "has only private subnets",
        ),
        (
            "no private subnets at all",
            |site| {
                site.subnets.retain(|subnet| subnet["MapPublicIpOnLaunch"] == true);
                site.route_tables
                    .retain(|table| !table["RouteTableId"].as_str().unwrap().starts_with("rtb-1pri"));
            },
            "has only public subnets",
        ),
        (
            "no subnets",
            |site| {
                site.subnets.clear();
                site.route_tables.retain(|table| table["RouteTableId"] == "rtb-1main");
            },
            "has no subnets",
        ),
        (
            "subnet ranges the layout would not compute",
            |site| item(&mut site.subnets, "SubnetId", "subnet-1pubb")["CidrBlock"] = json!("10.9.101.0/24"),
            "public subnet subnet-1pubb in us-east-1b is 10.9.101.0/24; from the VPC range 10.9.0.0/16 the Network layout computes 10.9.1.0/24",
        ),
        (
            "one subnet of a tier with another netmask length",
            |site| item(&mut site.subnets, "SubnetId", "subnet-1pric")["CidrBlock"] = json!("10.9.48.0/21"),
            "private subnet subnet-1pric in us-east-1c is 10.9.48.0/21; from the VPC range 10.9.0.0/16 the Network layout computes 10.9.48.0/20",
        ),
        (
            "DNS hostnames off",
            |site| {
                site.dns.insert("vpc-1".to_string(), (true, false));
            },
            "has DNS hostnames turned off; a Network always turns DNS support and DNS hostnames on",
        ),
        (
            "DNS support off",
            |site| {
                site.dns.insert("vpc-1".to_string(), (false, false));
            },
            "has DNS support turned off",
        ),
        (
            "a subnet left on the main route table",
            |site| {
                item(&mut site.route_tables, "RouteTableId", "rtb-1prib")["Associations"] = json!([]);
            },
            "subnet subnet-1prib has no route table association of its own (it follows the VPC's main route table)",
        ),
        (
            "a public subnet that gives no public IPs",
            |site| item(&mut site.subnets, "SubnetId", "subnet-1puba")["MapPublicIpOnLaunch"] = json!(false),
            "public subnet subnet-1puba does not give instances a public IP on launch",
        ),
        (
            "a private subnet that gives public IPs",
            |site| item(&mut site.subnets, "SubnetId", "subnet-1pric")["MapPublicIpOnLaunch"] = json!(true),
            "private subnet subnet-1pric gives instances a public IP on launch",
        ),
        (
            "a subnet in a local zone",
            |site| {
                item(&mut site.subnets, "SubnetId", "subnet-1pubc")["AvailabilityZone"] = json!("us-east-1-bos-1a")
            },
            "subnet subnet-1pubc is in zone \"us-east-1-bos-1a\", which is not a lettered availability zone of us-east-1",
        ),
        (
            // The zone id says nothing about the letter and must not be used for it.
            "a subnet without a zone name",
            |site| {
                item(&mut site.subnets, "SubnetId", "subnet-1pubc")
                    .as_object_mut()
                    .unwrap()
                    .remove("AvailabilityZone");
            },
            "subnet subnet-1pubc is in zone \"\"",
        ),
        (
            "an IPv6-only subnet",
            |site| {
                item(&mut site.subnets, "SubnetId", "subnet-1pubb")
                    .as_object_mut()
                    .unwrap()
                    .remove("CidrBlock");
            },
            "public subnet subnet-1pubb in us-east-1b is IPv6-only",
        ),
    ];

    for (what, bend, wanted) in cases {
        let mut site = tidy(NatGateways::Single);
        bend(&mut site);
        let result = scan_site(&site);
        clean(&result);
        assert!(networks(&result).is_empty(), "{what}: nothing should be written");
        let reason = misfit(&result, "vpc-1");
        assert!(reason.contains(wanted), "{what}: {reason}");
        let (adopted, misfits, _) = counts(&result);
        assert_eq!(adopted, 0, "{what}");
        assert!(misfits > 0, "{what}");
    }
}

#[test]
fn the_pieces_of_a_misfit_vpc_are_misfits_that_point_at_it() {
    let mut site = tidy(NatGateways::Single);
    site.subnet("vpc-1", "subnet-extra", "dmz", "a", "10.9.200.0/24", true, "rtb-1pub");
    site.egress_only_gateways.push(json!({
        "EgressOnlyInternetGatewayId": "eigw-1",
        "Attachments": [{ "State": "attached", "VpcId": "vpc-1" }],
    }));
    let result = scan_site(&site);
    clean(&result);

    for id in [
        "subnet-1puba", "subnet-extra", "subnet-1pric", "rtb-1pub", "rtb-1prib", "rtbassoc-1puba", "rtbassoc-extra",
        "igw-1", "eigw-1", "nat-1a", "eipalloc-1a",
    ] {
        let reason = misfit(&result, id);
        assert!(reason.contains("its VPC vpc-1 does not fit a Network"), "{id}: {reason}");
    }
    // 1 VPC, 7 subnets, 4 route tables, 7 associations, 2 gateways, NAT, elastic IP.
    assert_eq!(counts(&result), (0, 23, 1));
    assert!(out_of_scope(&result, "rtb-1main").contains("main route table"));

    // A main route table that subnets do rely on is part of the misfit.
    let mut site = tidy(NatGateways::None);
    item(&mut site.route_tables, "RouteTableId", "rtb-1prib")["Associations"] = json!([]);
    assert!(misfit(&scan_site(&site), "rtb-1main").contains("its VPC vpc-1 does not fit"));
}

// ---------------------------------------------------------------------------
// Pieces the layout has no place for
// ---------------------------------------------------------------------------

#[test]
fn nat_gateways_outside_the_layout_are_misfits_and_the_vpc_is_adopted_without_them() {
    let unplaced = |bend: &dyn Fn(&mut Site)| {
        let mut site = tidy(NatGateways::None);
        bend(&mut site);
        let result = scan_site(&site);
        clean(&result);
        assert_eq!(network(&result, "main")["nat"], json!({ "enabled": false, "strategy": "None" }));
        assert!(matches!(entry(&result, "vpc-1").disposition, Disposition::Adopted { .. }));
        result
    };
    let route_all_to = |site: &mut Site, gateway: &str| {
        for zone in ZONES {
            site.add_route(&format!("rtb-1pri{zone}"), "DestinationCidrBlock", "0.0.0.0/0", "NatGatewayId", gateway);
        }
    };

    // One NAT gateway, but in the second zone.
    let result = unplaced(&|site| {
        site.nat_gateway("vpc-1", "x", "nat", "subnet-1pubb");
        route_all_to(site, "nat-x");
    });
    let reason = misfit(&result, "nat-x");
    assert!(
        reason.contains("the only NAT gateway is in us-east-1b, and with one NAT gateway the Network layout puts it in the first zone (us-east-1a)"),
        "{reason}"
    );
    assert!(reason.ends_with("VPC vpc-1 is adopted without them."), "{reason}");
    assert_eq!(misfit(&result, "eipalloc-x"), reason);
    // The routes to it are not the layout's, so they are reported too.
    let route = misfit(&result, "rtb-1pria/0.0.0.0/0");
    assert!(route.contains("sends 0.0.0.0/0 to nat-x"), "{route}");
    assert!(route.contains("Route table rtb-1pria itself is adopted as it is."), "{route}");
    assert_eq!(entry(&result, "rtb-1pria/0.0.0.0/0").resource.kind, "ec2:route");
    assert_eq!(counts(&result), (18, 5, 1));

    // Two NAT gateways for three zones.
    let result = unplaced(&|site| {
        site.nat_gateway("vpc-1", "x", "nat", "subnet-1puba");
        site.nat_gateway("vpc-1", "y", "nat", "subnet-1pubb");
    });
    assert!(misfit(&result, "nat-y").contains("there are 2 NAT gateways for 3 zones"));

    // In the first zone, but one private route table goes elsewhere.
    let result = unplaced(&|site| {
        site.nat_gateway("vpc-1", "x", "nat", "subnet-1puba");
        site.add_route("rtb-1pria", "DestinationCidrBlock", "0.0.0.0/0", "NatGatewayId", "nat-x");
        site.add_route("rtb-1prib", "DestinationCidrBlock", "0.0.0.0/0", "NatGatewayId", "nat-x");
        site.add_route("rtb-1pric", "DestinationCidrBlock", "0.0.0.0/0", "TransitGatewayId", "tgw-1");
    });
    assert!(misfit(&result, "nat-x")
        .contains("the private route table of us-east-1c does not send 0.0.0.0/0 to NAT gateway nat-x"));

    // A private NAT gateway, one in a private subnet, one with two addresses, one that failed.
    let result = unplaced(&|site| {
        site.nat_gateway("vpc-1", "x", "nat", "subnet-1puba");
        item(&mut site.nat_gateways, "NatGatewayId", "nat-x")["ConnectivityType"] = json!("private");
        item(&mut site.nat_gateways, "NatGatewayId", "nat-x")["NatGatewayAddresses"] = json!([{ "PrivateIp": "10.9.0.5" }]);
    });
    assert!(misfit(&result, "nat-x").contains("is a private NAT gateway"));
    assert!(entries(&result, "eipalloc-x").is_empty());

    let result = unplaced(&|site| {
        site.nat_gateway("vpc-1", "x", "nat", "subnet-1pria");
    });
    assert!(misfit(&result, "nat-x").contains("is not in a public subnet"));

    // A regional NAT gateway sits in no subnet and has an address per zone.
    let result = unplaced(&|site| {
        site.nat_gateway("vpc-1", "x", "nat", "subnet-1puba");
        let gateway = item(&mut site.nat_gateways, "NatGatewayId", "nat-x");
        gateway["AvailabilityMode"] = json!("regional");
        gateway.as_object_mut().unwrap().remove("SubnetId");
        gateway["NatGatewayAddresses"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "AllocationId": "eipalloc-second", "AvailabilityZone": "us-east-1b" }));
    });
    assert!(misfit(&result, "nat-x").contains("is a regional NAT gateway"));
    assert!(misfit(&result, "eipalloc-second").contains("is a regional NAT gateway"));

    let result = unplaced(&|site| {
        site.nat_gateway("vpc-1", "x", "nat", "subnet-1puba");
        item(&mut site.nat_gateways, "NatGatewayId", "nat-x")["NatGatewayAddresses"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "AllocationId": "eipalloc-second" }));
    });
    assert!(misfit(&result, "nat-x").contains("has 2 elastic IPs"));
    assert!(misfit(&result, "eipalloc-second").contains("has 2 elastic IPs"));

    let result = unplaced(&|site| {
        site.nat_gateway("vpc-1", "x", "nat", "subnet-1puba");
        item(&mut site.nat_gateways, "NatGatewayId", "nat-x")["State"] = json!("failed");
    });
    assert!(misfit(&result, "nat-x").contains("is in state \"failed\""));

    // A NAT gateway AWS still lists as deleted is not there.
    let result = unplaced(&|site| {
        site.nat_gateway("vpc-1", "x", "nat", "subnet-1puba");
        item(&mut site.nat_gateways, "NatGatewayId", "nat-x")["State"] = json!("deleted");
    });
    assert!(entries(&result, "nat-x").is_empty());
    assert!(entries(&result, "eipalloc-x").is_empty());
}

#[test]
fn pieces_the_package_cannot_hold_are_misfits_one_by_one() {
    let mut site = tidy(NatGateways::Single);
    // A second IPv4 range, and one AWS still lists after it was removed.
    item(&mut site.vpcs, "VpcId", "vpc-1")["CidrBlockAssociationSet"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({ "AssociationId": "vpc-cidr-assoc-2", "CidrBlock": "100.64.0.0/16", "CidrBlockState": { "State": "associated" } }),
            json!({ "AssociationId": "vpc-cidr-assoc-3", "CidrBlock": "100.65.0.0/16", "CidrBlockState": { "State": "disassociated" } }),
        ]);
    // An unused route table, a route to a transit gateway, an S3 endpoint and its routes.
    site.route_table("vpc-1", "rtb-spare", "spare", "10.9.0.0/16");
    site.add_route("rtb-1pria", "DestinationCidrBlock", "10.0.0.0/8", "TransitGatewayId", "tgw-1");
    site.add_route("rtb-1pria", "DestinationPrefixListId", "pl-1", "GatewayId", "vpce-s3");
    site.add_route("rtb-1pub", "DestinationCidrBlock", "192.168.0.0/16", "VpcPeeringConnectionId", "pcx-1");
    site.endpoints.push(json!({
        "VpcEndpointId": "vpce-s3", "VpcId": "vpc-1", "OwnerId": ACCOUNT,
        "ServiceName": "com.amazonaws.us-east-1.s3", "VpcEndpointType": "Gateway", "State": "available",
    }));
    site.attachments.push(json!({
        "TransitGatewayAttachmentId": "tgw-attach-1", "TransitGatewayId": "tgw-1",
        "VpcId": "vpc-1", "VpcOwnerId": ACCOUNT, "State": "available",
    }));
    site.flow_logs.extend([
        json!({ "FlowLogId": "fl-vpc", "ResourceId": "vpc-1" }),
        json!({ "FlowLogId": "fl-subnet", "ResourceId": "subnet-1puba" }),
        json!({ "FlowLogId": "fl-eni", "ResourceId": "eni-1" }),
    ]);
    // An egress-only gateway on a VPC without IPv6, and an edge association.
    site.egress_only_gateways.push(json!({
        "EgressOnlyInternetGatewayId": "eigw-1",
        "Attachments": [{ "State": "attached", "VpcId": "vpc-1" }],
    }));
    item(&mut site.route_tables, "RouteTableId", "rtb-spare")["Associations"] = json!([{
        "RouteTableAssociationId": "rtbassoc-edge", "RouteTableId": "rtb-spare", "GatewayId": "igw-1", "Main": false,
    }]);
    // An internet gateway attached to nothing.
    site.internet_gateways.push(json!({ "InternetGatewayId": "igw-loose", "OwnerId": ACCOUNT, "Attachments": [] }));

    let result = scan_site(&site);
    clean(&result);
    // The VPC itself is adopted exactly as the tidy one is.
    assert_eq!(networks(&result), networks(&scan_site(&tidy(NatGateways::Single))));

    for (id, kind, wanted) in [
        ("vpc-cidr-assoc-2", "ec2:vpc-cidr-block-association", "a second IPv4 range (100.64.0.0/16)"),
        ("rtb-spare", "ec2:route-table", "no subnet uses this route table"),
        ("rtb-1pria/10.0.0.0/8", "ec2:route", "sends 10.0.0.0/8 to tgw-1"),
        ("rtb-1pub/192.168.0.0/16", "ec2:route", "sends 192.168.0.0/16 to pcx-1"),
        ("vpce-s3", "ec2:vpc-endpoint", "the Network package has no VPC endpoints"),
        ("tgw-attach-1", "ec2:transit-gateway-vpc-attachment", "has no way to import an existing one"),
        ("fl-vpc", "ec2:flow-log", "has no way to import an existing one"),
        ("fl-subnet", "ec2:flow-log", "a Network only has a flow log for the whole VPC"),
        ("eigw-1", "ec2:egress-only-internet-gateway", "the VPC has no IPv6 range"),
        ("rtbassoc-edge", "ec2:route-table-association", "routes gateway igw-1 through route table rtb-spare"),
    ] {
        let reason = misfit(&result, id);
        assert_eq!(entry(&result, id).resource.kind, kind);
        assert!(reason.contains(wanted), "{id}: {reason}");
        assert!(reason.contains("adopted"), "{id} should say the rest is still adopted: {reason}");
    }
    assert!(misfit(&result, "igw-loose").contains("is not attached to any VPC"));
    assert!(out_of_scope(&result, "fl-eni").contains("records eni-1"));
    // Not there any more, and the endpoint stands for the route it added.
    assert!(entries(&result, "vpc-cidr-assoc-3").is_empty());
    assert!(entries(&result, "rtb-1pria/pl-1").is_empty());
    assert_eq!(counts(&result), (20, 11, 2));
}

#[test]
fn the_main_route_table_is_adopted_when_the_layout_uses_it() {
    let mut site = tidy(NatGateways::None);
    // Public subnets associated, explicitly, with the main route table.
    site.add_route("rtb-1main", "DestinationCidrBlock", "0.0.0.0/0", "GatewayId", "igw-1");
    for zone in ZONES {
        site.associate(&format!("subnet-1pub{zone}"), "rtb-1main");
    }
    site.route_tables.retain(|table| table["RouteTableId"] != "rtb-1pub");
    let result = scan_site(&site);
    clean(&result);
    assert_eq!(network(&result, "main")["routeTables"]["externalNames"]["public"], "rtb-1main");
    assert_eq!(counts(&result), (18, 0, 0));
}

// ---------------------------------------------------------------------------
// Default VPCs, sharing, accounts
// ---------------------------------------------------------------------------

#[test]
fn a_default_vpc_is_out_of_scope_and_its_pieces_are_not_read_for_it_alone() {
    // Only the VPC list has an answer: any other read would show up as unread.
    let mut alone = site();
    alone.default_vpc("d");
    let mut aws = lone_account();
    aws.answer(
        AwsCall::new("ec2", "describe-vpcs").account(ACCOUNT).region(REGION),
        json!({ "Vpcs": alone.vpcs }),
    );
    let result = scan(&aws, &options(&[REGION])).unwrap();
    clean(&result);
    assert_eq!(counts(&result), (0, 0, 1));
    assert!(out_of_scope(&result, "vpc-d").contains("default VPC"));
    assert!(out_of_scope(&result, "vpc-d").contains("were not read"));
    assert!(networks(&result).is_empty());

    // Next to a VPC someone built, its pieces are read and left out one by one.
    let mut mixed = tidy(NatGateways::None);
    mixed.default_vpc("d");
    mixed.endpoints.push(json!({ "VpcEndpointId": "vpce-d", "VpcId": "vpc-d", "OwnerId": ACCOUNT }));
    let result = scan_site(&mixed);
    clean(&result);
    assert_eq!(networks(&result).len(), 1);
    for id in ["subnet-da", "subnet-db", "subnet-dc", "rtb-dmain", "igw-d", "vpce-d"] {
        assert!(out_of_scope(&result, id).contains("belongs to the default VPC vpc-d"), "{id}");
    }
    // 18 adopted; the default VPC with 3 subnets, route table, gateway, endpoint; the other main route table.
    assert_eq!(counts(&result), (18, 0, 8));
}

#[test]
fn a_region_without_vpcs_reads_nothing_more_and_reports_nothing() {
    // An empty list, and an answer with no list at all, both mean no VPCs.
    for answer in [json!({ "Vpcs": [] }), json!({})] {
        let mut aws = lone_account();
        aws.answer(AwsCall::new("ec2", "describe-vpcs").account(ACCOUNT).region(REGION), answer);
        let result = scan(&aws, &options(&[REGION])).unwrap();
        clean(&result);
        assert_eq!(counts(&result), (0, 0, 0));
        assert!(networks(&result).is_empty());
        assert_eq!(result.inventory.network.regions.len(), 1);
        assert!(!result.inventory.network.regions[0].pieces_read);
    }
}

/// Management account 100000000001; `owner` and `guest` in one unit; `stray`
/// directly under the root, so it is not a Foundation account.
fn small_org() -> MemoryAws {
    let mut org = OrgBuilder::new("o-test", ACCOUNT);
    let root = org.root();
    let unit = org.unit(&root, "ou-work", "Workloads");
    org.account(&unit, "200000000002", "Owner", "owner@example.com", "ACTIVE");
    org.account(&unit, "300000000003", "Guest", "guest@example.com", "ACTIVE");
    org.account(&root, "400000000004", "Stray", "stray@example.com", "ACTIVE");
    org.build()
}

#[test]
fn shared_subnets_are_counted_in_the_owner_only() {
    let mut owner = Site::new("200000000002", REGION);
    owner.layout("1", "shared", "10.9.0.0/16", ZONES, NatGateways::None);
    owner.attachments.push(json!({
        "TransitGatewayAttachmentId": "tgw-attach-1", "TransitGatewayId": "tgw-1",
        "VpcId": "vpc-1", "VpcOwnerId": "200000000002", "State": "available",
    }));
    // The guest has a VPC of its own, sees the owner's subnets through RAM,
    // and owns the transit gateway, so it sees the owner's attachment too.
    let mut guest = Site::new("300000000003", REGION);
    guest.layout("2", "guest", "10.8.0.0/16", ZONES, NatGateways::None);
    guest.share_from(&owner, "vpc-1", &["subnet-1pria", "subnet-1prib"]);
    guest.attachments = owner.attachments.clone();
    // The management account only sees the shared VPC: nothing of its own to map.
    let mut management = Site::new(ACCOUNT, REGION);
    management.share_from(&owner, "vpc-1", &["subnet-1pric"]);

    let mut aws = small_org();
    for site in [&owner, &guest, &management, &Site::new("400000000004", REGION)] {
        site.install(&mut aws);
    }
    let result = scan(&aws, &options(&[REGION])).unwrap();
    clean(&result);

    for id in ["vpc-1", "subnet-1pria", "subnet-1prib", "subnet-1pric", "tgw-attach-1"] {
        assert_eq!(entry(&result, id).resource.account.as_deref(), Some("200000000002"), "{id}");
    }
    assert_eq!(network(&result, "shared")["account"], "owner");
    assert_eq!(network(&result, "guest")["account"], "guest");
    // Two VPCs of 18 pieces each, two main route tables, one attachment.
    assert_eq!(counts(&result), (36, 1, 2));
}

#[test]
fn what_an_unscanned_account_shares_in_is_out_of_scope() {
    let mut elsewhere = Site::new("999999999999", REGION);
    elsewhere.layout("9", "theirs", "10.7.0.0/16", ZONES, NatGateways::None);
    let mut site = tidy(NatGateways::None);
    site.share_from(&elsewhere, "vpc-9", &["subnet-9pria"]);
    let result = scan_site(&site);
    clean(&result);
    for id in ["vpc-9", "subnet-9pria"] {
        assert_eq!(
            out_of_scope(&result, id),
            "shared into account 100000000001 by account 999999999999, which this scan did not read"
        );
    }
    assert_eq!(networks(&result).len(), 1);
}

#[test]
fn a_vpc_goes_under_its_foundation_account_or_is_a_misfit() {
    let mut aws = small_org();
    let mut sites = Vec::new();
    for (account, tag) in [(ACCOUNT, "0abc0001"), ("200000000002", "0abc0002"), ("300000000003", "0abc0003"), ("400000000004", "0abc0004")] {
        let mut site = Site::new(account, REGION);
        site.layout(tag, "main", "10.9.0.0/16", &["a"], NatGateways::None);
        sites.push(site);
    }
    for site in &sites {
        site.install(&mut aws);
    }
    let result = scan(&aws, &options(&[REGION])).unwrap();
    clean(&result);

    // The management account's network names no account. Names stay unique.
    let networks = networks(&result);
    let summary: Vec<(&str, Option<&str>)> = networks
        .iter()
        .map(|network| (network["name"].as_str().unwrap(), network["account"].as_str()))
        .collect();
    assert_eq!(summary, [("main", None), ("main-bc0002", Some("owner")), ("main-bc0003", Some("guest"))]);

    let reason = misfit(&result, "vpc-0abc0004");
    assert_eq!(
        reason,
        "is in account 400000000004, which is not one of the Foundation's accounts, so no Foundation network can reach it"
    );
    assert!(misfit(&result, "subnet-0abc0004puba").contains("its VPC vpc-0abc0004 does not fit"));
}

// ---------------------------------------------------------------------------
// Names and tags
// ---------------------------------------------------------------------------

#[test]
fn network_names_are_kubernetes_safe_unique_and_fit_the_xr_name() {
    let mut site = site();
    for (tag, name) in [
        ("0abc0001", "Payments (Prod)"),
        ("0abc0002", "payments-prod"),
        // Built by a Foundation called acme: the network was called `edge`.
        ("0abc0003", "acme-edge"),
        ("0abc0004", ""),
        ("0abc0005", "日本"),
        ("0abc0006", "a-very-long-name-that-goes-on-and-on-and-on-and-on-and-on-and-on-and-on"),
    ] {
        let vpc = site.layout(tag, name, "10.9.0.0/16", &["a"], NatGateways::None);
        if name.is_empty() {
            item(&mut site.vpcs, "VpcId", &vpc)["Tags"] = json!([]);
        }
    }
    let result = scan_site(&site);
    clean(&result);
    let names: Vec<String> = networks(&result)
        .iter()
        .map(|network| network["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        names,
        [
            "payments-prod",
            // On a clash, and when the name gives nothing usable, the end of the VPC id.
            "payments-prod-bc0002",
            "edge",
            "vpc-bc0004",
            "vpc-bc0005",
            // `acme-` plus this is 63 characters at most, clash suffix included.
            "a-very-long-name-that-goes-on-and-on-and-on-and-on",
        ]
    );
    for name in &names {
        assert!(format!("acme-{name}").len() + 7 <= 63, "{name}");
    }
    assert_eq!(entry(&result, "vpc-0abc0004").resource.name, None);
}

#[test]
fn tags_are_the_ones_every_piece_carries() {
    let mut site = tidy(NatGateways::Single);
    site.tag_everything("env", "prod");
    site.tag_everything("hops.ops.com.ai/managed", "true");
    site.tag_everything("aws:cloudformation:stack-name", "network");
    // On the VPC only, and on everything but with one value that differs.
    item(&mut site.vpcs, "VpcId", "vpc-1")["Tags"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "Key": "owner", "Value": "platform" }));
    site.tag_everything("cost-center", "42");
    item(&mut site.subnets, "SubnetId", "subnet-1pria")["Tags"]
        .as_array_mut()
        .unwrap()
        .retain(|tag| tag["Key"] != "cost-center");
    // `Name` is on every piece too, and is the package's to set.
    let result = scan_site(&site);
    assert_eq!(network(&result, "main")["tags"], json!({ "env": "prod" }));

    assert!(network(&scan_site(&tidy(NatGateways::Single)), "main").get("tags").is_none());
}

// ---------------------------------------------------------------------------
// Reads that fail, answers that are thin
// ---------------------------------------------------------------------------

#[test]
fn a_denied_read_makes_the_vpc_a_misfit_instead_of_a_guess() {
    let site = tidy(NatGateways::Single);
    let call = |operation: &str| AwsCall::new("ec2", operation).account(ACCOUNT).region(REGION);

    let mut aws = lone_account();
    site.install(&mut aws);
    aws.fail(call("describe-route-tables"), "UnauthorizedOperation", "You are not authorized.");
    let result = scan(&aws, &options(&[REGION])).unwrap();
    assert!(unread(&result).iter().any(|unread| unread.call.contains("describe-route-tables")));
    assert!(networks(&result).is_empty());
    let reason = misfit(&result, "vpc-1");
    assert!(reason.contains("could not read everything in us-east-1 (describe-route-tables)"), "{reason}");
    assert!(misfit(&result, "subnet-1puba").contains("its VPC vpc-1 does not fit"));

    // Without the DNS attributes the VPC cannot be called exact.
    let mut aws = lone_account();
    site.install(&mut aws);
    aws.fail(
        call("describe-vpc-attribute").arg("--vpc-id", "vpc-1").arg("--attribute", "enableDnsHostnames"),
        "UnauthorizedOperation",
        "You are not authorized.",
    );
    let result = scan(&aws, &options(&[REGION])).unwrap();
    assert_eq!(unread(&result).len(), 1);
    assert!(misfit(&result, "vpc-1").contains("could not read its DNS settings"));

    // Without the VPC list nothing is known, and nothing is claimed.
    let mut aws = lone_account();
    aws.fail(call("describe-vpcs"), "UnauthorizedOperation", "You are not authorized.");
    let result = scan(&aws, &options(&[REGION])).unwrap();
    assert_eq!(unread(&result).len(), 1);
    assert_eq!(counts(&result), (0, 0, 0));
    assert!(result.inventory.network.regions.is_empty());
}

#[test]
fn thin_and_odd_answers_do_not_crash_the_scan() {
    let mut site = site();
    site.vpcs.push(json!({ "VpcId": "vpc-thin" }));
    site.subnets.push(json!({ "SubnetId": "subnet-thin", "VpcId": "vpc-thin" }));
    site.route_tables.push(json!({ "RouteTableId": "rtb-thin", "VpcId": "vpc-thin", "Routes": [{}], "Associations": [{}] }));
    site.nat_gateways.push(json!({ "NatGatewayId": "nat-thin", "VpcId": "vpc-thin" }));
    // A subnet whose VPC is not in the list, and an item without its id.
    site.subnets.push(json!({ "SubnetId": "subnet-lost", "VpcId": "vpc-gone", "OwnerId": ACCOUNT }));
    site.internet_gateways.push(json!({ "Attachments": "not a list" }));
    let result = scan_site(&site);
    assert!(errors(&result).is_empty(), "{:?}", errors(&result));

    // No DNS answers were given for it, and one list was not fully readable.
    assert!(unread(&result).iter().any(|unread| unread.code == "UnexpectedShape"));
    assert!(misfit(&result, "vpc-thin").contains("could not read everything"));
    assert!(misfit(&result, "subnet-thin").contains("its VPC vpc-thin does not fit"));
    assert!(misfit(&result, "nat-thin").contains("its VPC vpc-thin does not fit"));
    assert!(misfit(&result, "subnet-lost").contains("belongs to vpc-gone, which is not in a VPC account 100000000001 owns"));
}

// ---------------------------------------------------------------------------
// The demo organization
// ---------------------------------------------------------------------------

fn demo_scan() -> ScanResult {
    let mut aws = synth::acme();
    demo(&mut aws);
    scan(&aws, &options(synth::DEMO_REGIONS)).unwrap()
}

#[test]
fn demo_networks_are_adopted_or_explained() {
    let result = demo_scan();
    clean(&result);

    let summary: Vec<(String, Option<String>, String, String)> = networks(&result)
        .iter()
        .map(|network| {
            let text = |value: &Value| value.as_str().map(str::to_string);
            (
                text(&network["name"]).unwrap(),
                text(&network["account"]),
                text(&network["region"]).unwrap(),
                text(&network["nat"]["strategy"]).unwrap(),
            )
        })
        .collect();
    let row = |name: &str, account: Option<&str>, region: &str, nat: &str| {
        (name.to_string(), account.map(str::to_string), region.to_string(), nat.to_string())
    };
    let mut wanted = vec![
        row("tools", None, "us-east-1", "SingleAz"),
        row("core", Some("network"), "us-east-1", "None"),
        row("core-440001", Some("network"), "eu-west-1", "SingleAz"),
        row("storefront-prod", Some("storefront-prod"), "us-east-1", "HighlyAvailable"),
        row("data-prod", Some("data-prod"), "us-east-1", "SingleAz"),
        row("storefront-staging-eu", Some("storefront-staging"), "eu-west-1", "None"),
    ];
    let mut found = summary.clone();
    found.sort();
    wanted.sort();
    assert_eq!(found, wanted);

    assert_eq!(
        network(&result, "storefront-prod"),
        json!({
            "name": "storefront-prod",
            "account": "storefront-prod",
            "region": "us-east-1",
            "managementPolicies": ["Observe"],
            "tags": { "env": "prod", "team": "storefront" },
            "vpc": { "cidr": "10.10.0.0/16", "externalName": "vpc-0a660001", "managementPolicies": ["Observe"] },
            "subnetLayout": {
                "availabilityZones": ["a", "b", "c"],
                "public": { "enabled": true, "netmaskLength": 24 },
                "private": { "enabled": true, "netmaskLength": 20 },
                "externalNames": {
                    "public-a": "subnet-0a660001puba", "public-b": "subnet-0a660001pubb", "public-c": "subnet-0a660001pubc",
                    "private-a": "subnet-0a660001pria", "private-b": "subnet-0a660001prib", "private-c": "subnet-0a660001pric",
                },
                "managementPolicies": ["Observe"],
            },
            "internetGateway": { "externalName": "igw-0a660001", "managementPolicies": ["Observe"] },
            "routeTables": {
                "externalNames": {
                    "public": "rtb-0a660001pub",
                    "private-a": "rtb-0a660001pria", "private-b": "rtb-0a660001prib", "private-c": "rtb-0a660001pric",
                },
                "associationExternalNames": {
                    "public-a": "rtbassoc-0a660001puba", "public-b": "rtbassoc-0a660001pubb", "public-c": "rtbassoc-0a660001pubc",
                    "private-a": "rtbassoc-0a660001pria", "private-b": "rtbassoc-0a660001prib", "private-c": "rtbassoc-0a660001pric",
                },
                "managementPolicies": ["Observe"],
            },
            "nat": {
                "enabled": true,
                "strategy": "HighlyAvailable",
                "externalNames": { "a": "nat-0a660001a", "b": "nat-0a660001b", "c": "nat-0a660001c" },
                "eipExternalNames": { "a": "eipalloc-0a660001a", "b": "eipalloc-0a660001b", "c": "eipalloc-0a660001c" },
                "managementPolicies": ["Observe"],
            },
        })
    );

    for (vpc, wanted) in [
        ("vpc-0a220001", "has DNS hostnames turned off"),
        ("vpc-0e330001", "has only private subnets"),
        ("vpc-0a550001", "the Network layout computes 10.50.0.0/24"),
        ("vpc-0a990001", "has 2 subnets in us-east-1a that are both public"),
        ("vpc-0e990001", "share route table rtb-0e990001pria"),
        ("vpc-0a130001", "is in account 131313131313, which is not one of the Foundation's accounts"),
    ] {
        let reason = misfit(&result, vpc);
        assert!(reason.contains(wanted), "{vpc}: {reason}");
    }
    for (id, wanted) in [
        ("nat-0e880001b", "the only NAT gateway is in eu-west-1b"),
        ("rtb-0e880001old", "no subnet uses this route table"),
        ("vpce-0a770001s3", "has no VPC endpoints"),
        ("fl-0a770001", "has no way to import an existing one"),
        ("tgw-attach-0a440001", "has no way to import an existing one"),
        ("vpc-cidr-assoc-0a440001second", "a second IPv4 range (100.64.0.0/16)"),
        ("rtb-0a440001prib/10.0.0.0/8", "sends 10.0.0.0/8 to tgw-0a440001"),
    ] {
        let reason = misfit(&result, id);
        assert!(reason.contains(wanted), "{id}: {reason}");
    }
    for vpc in ["vpc-0a1d0001", "vpc-0a3d0001", "vpc-0a6d0001", "vpc-0a1c0001"] {
        assert!(out_of_scope(&result, vpc).contains("default VPC"), "{vpc}");
    }
    // Shared into Storefront Prod, counted in the Network account.
    assert_eq!(
        entry(&result, "subnet-0a440001pria").resource.account.as_deref(),
        Some("444444444444")
    );

    // Adopted: tools 20, core 18, core (eu) 15, storefront-prod 24, data-prod 21, staging 13.
    assert_eq!(counts(&result), (111, 114, 26));
}

#[test]
fn a_recorded_demo_scan_replays_to_the_same_networks() {
    let mut aws = synth::acme();
    demo(&mut aws);
    let dir = std::env::temp_dir().join(format!("hops-scan-network-test-{}", uuid::Uuid::new_v4()));
    aws.dump(&dir).unwrap();
    let live = scan(&aws, &options(synth::DEMO_REGIONS)).unwrap();
    let replayed = scan(&ReplayAws::new(dir.clone()), &options(synth::DEMO_REGIONS)).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    clean(&live);
    clean(&replayed);
    assert_eq!(outcome(&live), outcome(&replayed));
    assert_eq!(counts(&replayed), (111, 114, 26));
    // The inventory is what gets written next to the report.
    assert!(serde_json::to_value(&live.inventory).unwrap()["network"]["regions"].is_array());
}
