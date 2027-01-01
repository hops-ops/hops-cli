use super::demo::{item, Ipv6Range, NatGateways, Site};
use super::{left_behind, Tags, OPERATIONS};
use crate::commands::scan::aws::{AwsCall, AwsReader, MemoryAws, ReplayAws};
use crate::commands::scan::core::{Disposition, Entry, Manifest, Unread};
use crate::commands::scan::domains::ipam;
use crate::commands::scan::synth::{self, OrgBuilder};
use crate::commands::scan::{scan, ScanOptions, ScanResult};
use serde_json::{json, Value};
use std::collections::BTreeSet;

const ACCOUNT: &str = "100000000001";
const REGION: &str = "us-east-1";
const ZONES: &[&str] = &["a", "b", "c"];

fn options(regions: &[&str]) -> ScanOptions<'static> {
    only(&["network"], regions)
}

/// A scan of the named domains (and the organization, which is always read).
fn only(domains: &[&str], regions: &[&str]) -> ScanOptions<'static> {
    ScanOptions {
        only: domains.iter().map(|domain| domain.to_string()).collect(),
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

/// The `Network` XRs written on their own, outside the Foundation.
fn standalone(result: &ScanResult) -> Vec<&Manifest> {
    result
        .manifests
        .iter()
        .filter(|manifest| manifest.document["kind"] == "Network")
        .collect()
}

/// The one `Network` XR of that name.
fn own_network<'r>(result: &'r ScanResult, name: &str) -> &'r Manifest {
    match standalone(result)
        .into_iter()
        .filter(|manifest| manifest.document["metadata"]["name"] == name)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [manifest] => manifest,
        found => panic!("{} Network XRs are called {name}, wanted one", found.len()),
    }
}

/// The XR that imports a resource.
fn adopted_by<'r>(result: &'r ScanResult, id: &str) -> &'r str {
    match &entry(result, id).disposition {
        Disposition::Adopted { xr, .. } => xr,
        other => panic!("{id} should be adopted, got {other:?}"),
    }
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

/// A piece of a network without what it states for each resource
/// (`forProvider`, `eipForProvider`), for the tests that are about the rest.
fn shape(value: &Value) -> Value {
    match value {
        Value::Object(fields) => fields
            .iter()
            .filter(|(key, _)| !matches!(key.as_str(), "forProvider" | "eipForProvider"))
            .map(|(key, value)| (key.clone(), shape(value)))
            .collect::<serde_json::Map<String, Value>>()
            .into(),
        Value::Array(items) => items.iter().map(shape).collect::<Vec<Value>>().into(),
        other => other.clone(),
    }
}

/// The `forProvider` of a resource whose only tag is its `Name`.
fn named(name: &str) -> Value {
    json!({ "tags": { "Name": name } })
}

/// The `forProvider` of a subnet that carries its `Name` tag only.
fn subnet(name: &str, public_ip: bool) -> Value {
    json!({ "mapPublicIpOnLaunch": public_ip, "tags": { "Name": name } })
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
    for entry in result
        .ledger
        .entries
        .iter()
        .filter(|entry| KINDS.contains(&entry.resource.kind.as_str()))
    {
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
            let call = (
                words.next().unwrap_or_default(),
                words.next().unwrap_or_default(),
            );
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
        .filter(|error| {
            KINDS
                .iter()
                .any(|kind| error.starts_with(&format!("{kind} ")))
        })
        .collect()
}

/// What this domain made of a scan: its networks, in the Foundation and on
/// their own, and its ledger entries.
fn outcome(result: &ScanResult) -> (Vec<Value>, Vec<Value>) {
    let entries = result
        .ledger
        .entries
        .iter()
        .filter(|entry| KINDS.contains(&entry.resource.kind.as_str()))
        .map(|entry| serde_json::to_value(entry).unwrap())
        .collect();
    let mut written = networks(result);
    written.extend(
        standalone(result)
            .into_iter()
            .map(|manifest| json!({ &manifest.path: manifest.document })),
    );
    (written, entries)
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
            // Next to each external name, what the package would otherwise
            // decide for that resource: its tags, whole, and its settings.
            "vpc": {
                "cidr": "10.9.0.0/16",
                "externalName": "vpc-1",
                "managementPolicies": ["Observe"],
                "forProvider": {
                    "enableDnsSupport": true,
                    "enableDnsHostnames": true,
                    "instanceTenancy": "default",
                    "tags": { "Name": "main" },
                },
            },
            "subnetLayout": {
                "availabilityZones": ["a", "b", "c"],
                "public": { "enabled": true, "netmaskLength": 24 },
                "private": { "enabled": true, "netmaskLength": 20 },
                "externalNames": {
                    "public-a": "subnet-1puba", "public-b": "subnet-1pubb", "public-c": "subnet-1pubc",
                    "private-a": "subnet-1pria", "private-b": "subnet-1prib", "private-c": "subnet-1pric",
                },
                "forProvider": {
                    "public-a": subnet("main-public-a", true),
                    "public-b": subnet("main-public-b", true),
                    "public-c": subnet("main-public-c", true),
                    "private-a": subnet("main-private-a", false),
                    "private-b": subnet("main-private-b", false),
                    "private-c": subnet("main-private-c", false),
                },
                "managementPolicies": ["Observe"],
            },
            "internetGateway": { "externalName": "igw-1", "managementPolicies": ["Observe"], "forProvider": named("main") },
            "routeTables": {
                "externalNames": {
                    "public": "rtb-1pub",
                    "private-a": "rtb-1pria", "private-b": "rtb-1prib", "private-c": "rtb-1pric",
                },
                "associationExternalNames": {
                    "public-a": "rtbassoc-1puba", "public-b": "rtbassoc-1pubb", "public-c": "rtbassoc-1pubc",
                    "private-a": "rtbassoc-1pria", "private-b": "rtbassoc-1prib", "private-c": "rtbassoc-1pric",
                },
                "forProvider": {
                    "public": named("main-public"),
                    "private-a": named("main-private-rt-a"),
                    "private-b": named("main-private-rt-b"),
                    "private-c": named("main-private-rt-c"),
                },
                "managementPolicies": ["Observe"],
            },
            "nat": {
                "enabled": true,
                "strategy": "SingleAz",
                "externalNames": { "a": "nat-1a" },
                "eipExternalNames": { "a": "eipalloc-1a" },
                "forProvider": { "a": { "connectivityType": "public", "tags": { "Name": "main-nat-a" } } },
                "eipForProvider": { "a": { "domain": "vpc", "tags": { "Name": "main-nat-a-eip" } } },
                "managementPolicies": ["Observe"],
            },
        })]
    );

    // 1 VPC, 6 subnets, 4 route tables, 6 associations, 1 internet gateway,
    // 1 NAT gateway, 1 elastic IP; the unused main route table is left alone.
    assert_eq!(counts(&result), (20, 0, 1));
    assert_eq!(
        adopted_at(&result, "vpc-1"),
        "spec.networks[main].vpc.externalName"
    );
    assert_eq!(
        adopted_at(&result, "subnet-1prib"),
        "spec.networks[main].subnetLayout.externalNames.private-b"
    );
    assert_eq!(
        adopted_at(&result, "rtb-1pub"),
        "spec.networks[main].routeTables.externalNames.public"
    );
    assert_eq!(
        adopted_at(&result, "rtbassoc-1pubc"),
        "spec.networks[main].routeTables.associationExternalNames.public-c"
    );
    assert_eq!(
        adopted_at(&result, "igw-1"),
        "spec.networks[main].internetGateway.externalName"
    );
    assert_eq!(
        adopted_at(&result, "nat-1a"),
        "spec.networks[main].nat.externalNames.a"
    );
    assert_eq!(
        adopted_at(&result, "eipalloc-1a"),
        "spec.networks[main].nat.eipExternalNames.a"
    );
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
    assert_eq!(
        nat(&tidy(NatGateways::None)),
        json!({ "enabled": false, "strategy": "None" })
    );
    assert_eq!(nat(&tidy(NatGateways::Single))["strategy"], "SingleAz");

    let per_zone = nat(&tidy(NatGateways::PerZone));
    assert_eq!(per_zone["strategy"], "HighlyAvailable");
    assert_eq!(
        per_zone["externalNames"],
        json!({ "a": "nat-1a", "b": "nat-1b", "c": "nat-1c" })
    );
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
    assert_eq!(
        adopted_at(&result, "subnet-1pubb"),
        "spec.networks[main].subnetLayout.externalNames.public-b"
    );
}

#[test]
fn one_nat_gateway_for_all_zones_may_sit_in_any_zone_with_spare_ones_beside_it() {
    let route_all_to = |site: &mut Site, gateway: &str| {
        for zone in ZONES {
            site.add_route(
                &format!("rtb-1pri{zone}"),
                "DestinationCidrBlock",
                "0.0.0.0/0",
                "NatGatewayId",
                gateway,
            );
        }
    };

    // The one gateway is in the second zone: the layout is told which.
    let mut site = tidy(NatGateways::None);
    site.nat_gateway("vpc-1", "x", "nat", "subnet-1pubb");
    route_all_to(&mut site, "nat-x");
    let result = scan_site(&site);
    clean(&result);
    assert_eq!(
        network(&result, "main")["nat"],
        json!({
            "enabled": true,
            "strategy": "SingleAz",
            "singleAzSuffix": "b",
            "externalNames": { "b": "nat-x" },
            "eipExternalNames": { "b": "eipalloc-x" },
            "forProvider": { "b": { "connectivityType": "public", "tags": { "Name": "nat" } } },
            "eipForProvider": { "b": { "domain": "vpc", "tags": { "Name": "nat-eip" } } },
            "managementPolicies": ["Observe"],
        })
    );
    assert_eq!(
        adopted_at(&result, "nat-x"),
        "spec.networks[main].nat.externalNames.b"
    );
    // The routes to it are the layout's own.
    assert_eq!(counts(&result), (20, 0, 1));

    // In the first zone nothing needs saying.
    let nat = network(&scan_site(&tidy(NatGateways::Single)), "main")["nat"].clone();
    assert!(
        nat.get("singleAzSuffix").is_none() && nat.get("additionalAzSuffixes").is_none(),
        "{nat}"
    );

    // A gateway in every zone, and every route table uses the one in c: the
    // other two are the layout's additional gateways.
    let mut site = tidy(NatGateways::None);
    for zone in ZONES {
        site.nat_gateway("vpc-1", zone, "nat", &format!("subnet-1pub{zone}"));
    }
    route_all_to(&mut site, "nat-c");
    let result = scan_site(&site);
    clean(&result);
    let nat = network(&result, "main")["nat"].clone();
    assert_eq!(nat["strategy"], "SingleAz");
    assert_eq!(nat["singleAzSuffix"], "c");
    assert_eq!(nat["additionalAzSuffixes"], json!(["a", "b"]));
    assert_eq!(
        nat["externalNames"],
        json!({ "a": "nat-a", "b": "nat-b", "c": "nat-c" })
    );
    assert_eq!(counts(&result), (24, 0, 1));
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
    assert_eq!(
        network["vpc"]["ipv6"],
        json!({ "amazonProvided": { "enabled": true } })
    );
    // The gateway carries no tags, which is said: left out, the package
    // would render its own.
    assert_eq!(
        network["egressOnlyInternetGateway"],
        json!({ "externalName": "eigw-1", "managementPolicies": ["Observe"], "forProvider": { "tags": {} } })
    );
    // The layout would turn assigning on by itself; every subnet says what it does.
    assert_eq!(
        network["subnetLayout"]["forProvider"]["private-b"],
        json!({ "mapPublicIpOnLaunch": false, "assignIpv6AddressOnCreation": true, "tags": { "Name": "main-private-b" } })
    );
    assert_eq!(
        adopted_at(&result, "eigw-1"),
        "spec.networks[main].egressOnlyInternetGateway.externalName"
    );
    // The IPv6 default routes are the layout's own, not extra ones.
    assert_eq!(counts(&result), (21, 0, 1));
}

/// Takes a route table's `::/0` route away.
fn drop_ipv6_default(site: &mut Site, table: &str) {
    item(&mut site.route_tables, "RouteTableId", table)["Routes"]
        .as_array_mut()
        .unwrap()
        .retain(|route| route["DestinationIpv6CidrBlock"] != "::/0");
}

#[test]
fn a_dual_stack_vpc_off_the_ipv6_layout_lists_its_subnets_as_they_are() {
    let dual_stack = |bend: &dyn Fn(&mut Site)| {
        let mut site = tidy(NatGateways::None);
        site.dual_stack("1", "2600:1f18:abcd:ef", ZONES);
        bend(&mut site);
        let result = scan_site(&site);
        clean(&result);
        assert!(networks(&result).is_empty());
        result
    };
    // The `ipv6` block of each listed subnet, by the end of its name.
    let listed = |result: &ScanResult, subnet: &str| {
        let manifest = own_network(result, "main");
        let subnets = manifest.document["spec"]["subnets"].as_array().unwrap();
        assert_eq!(subnets.len(), 6);
        subnets
            .iter()
            .find(|item| item["name"] == format!("main-{subnet}"))
            .unwrap_or_else(|| panic!("no subnet main-{subnet}"))
            .get("ipv6")
            .cloned()
    };
    let reason = |bend: &dyn Fn(&mut Site)| {
        let result = dual_stack(bend);
        assert!(standalone(&result).is_empty());
        misfit(&result, "vpc-1").to_string()
    };

    // Private subnets come after the public ones in the layout: a is number
    // 3. With another number the layout is out, and a list says the range.
    let moved = dual_stack(&|site| {
        item(&mut site.subnets, "SubnetId", "subnet-1pria")["Ipv6CidrBlockAssociationSet"][0]
            ["Ipv6CidrBlock"] = json!("2600:1f18:abcd:ef09::/64");
    });
    assert_eq!(
        listed(&moved, "private-a"),
        Some(
            json!({ "amazonProvidedCidr": "2600:1f18:abcd:ef09::/64", "assignAddressOnCreation": true })
        )
    );
    assert_eq!(
        listed(&moved, "public-b"),
        Some(
            json!({ "amazonProvidedCidr": "2600:1f18:abcd:ef01::/64", "assignAddressOnCreation": true })
        )
    );
    assert_eq!(counts(&moved), (19, 0, 1));

    // A subnet without a range has no `ipv6` at all.
    let none = dual_stack(&|site| {
        let subnet = item(&mut site.subnets, "SubnetId", "subnet-1pubb");
        subnet["Ipv6CidrBlockAssociationSet"] = json!([]);
        subnet["AssignIpv6AddressOnCreation"] = json!(false);
    });
    assert_eq!(listed(&none, "public-b"), None);
    assert!(listed(&none, "public-a").is_some());

    // A list says whether each subnet assigns from its range.
    let unassigned = dual_stack(&|site| {
        let subnet = item(&mut site.subnets, "SubnetId", "subnet-1pubb");
        subnet["Ipv6CidrBlockAssociationSet"][0]["Ipv6CidrBlock"] =
            json!("2600:1f18:abcd:ef0a::/64");
        subnet["AssignIpv6AddressOnCreation"] = json!(false);
    });
    assert_eq!(
        listed(&unassigned, "public-b"),
        Some(
            json!({ "amazonProvidedCidr": "2600:1f18:abcd:ef0a::/64", "assignAddressOnCreation": false })
        )
    );
    // In the layout, which turns assigning on, the subnet says it for itself:
    // a subnet where the layout puts it stays in the layout either way.
    let mut site = tidy(NatGateways::None);
    site.dual_stack("1", "2600:1f18:abcd:ef", ZONES);
    item(&mut site.subnets, "SubnetId", "subnet-1pubb")["AssignIpv6AddressOnCreation"] =
        json!(false);
    let result = scan_site(&site);
    clean(&result);
    assert!(standalone(&result).is_empty());
    let stated = network(&result, "main")["subnetLayout"]["forProvider"].clone();
    assert_eq!(
        stated["public-b"],
        json!({ "mapPublicIpOnLaunch": true, "assignIpv6AddressOnCreation": false, "tags": { "Name": "main-public-b" } })
    );
    assert_eq!(stated["public-a"]["assignIpv6AddressOnCreation"], true);

    // What no list can say either: two ranges on one subnet, and assigning
    // addresses without a range (not something AWS allows; the scan still
    // says so plainly).
    let two = reason(&|site| {
        item(&mut site.subnets, "SubnetId", "subnet-1pubb")["Ipv6CidrBlockAssociationSet"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "Ipv6CidrBlock": "2600:1f18:abcd:ef7f::/64",
                "Ipv6CidrBlockState": { "State": "associated" },
            }));
    });
    assert!(
        two.contains(
            "subnet subnet-1pubb has 2 IPv6 ranges; the Network layout gives a subnet one at most"
        ),
        "{two}"
    );
    assert!(two.ends_with("public subnet subnet-1pubb has 2 IPv6 ranges, and a Network gives a listed subnet one at most"), "{two}");
    let mut site = tidy(NatGateways::None);
    item(&mut site.subnets, "SubnetId", "subnet-1pria")["AssignIpv6AddressOnCreation"] =
        json!(true);
    let stray = misfit(&scan_site(&site), "vpc-1").to_string();
    assert!(
        stray.contains("private subnet subnet-1pria in us-east-1a assigns IPv6 addresses on creation; its VPC has no IPv6 range"),
        "{stray}"
    );
    assert!(
        stray.ends_with("private subnet subnet-1pria assigns IPv6 addresses on creation without having an IPv6 range, and a Network turns that on only for a listed subnet with a range"),
        "{stray}"
    );

    // Without the gateway the package would make one.
    let no_gateway = reason(&|site| {
        site.egress_only_gateways.clear();
        for zone in ZONES {
            drop_ipv6_default(site, &format!("rtb-1pri{zone}"));
        }
    });
    assert!(
        no_gateway
            .contains("has an IPv6 range and private subnets, but no egress-only internet gateway"),
        "{no_gateway}"
    );

    // One private route table that does not use it says so, in the layout.
    let mut site = tidy(NatGateways::None);
    site.dual_stack("1", "2600:1f18:abcd:ef", ZONES);
    drop_ipv6_default(&mut site, "rtb-1prib");
    let result = scan_site(&site);
    clean(&result);
    assert!(standalone(&result).is_empty());
    let tables = network(&result, "main")["routeTables"].clone();
    assert_eq!(tables["defaultRoutes"], json!({ "private-b": false }));
    assert!(tables.get("routes").is_none());

    // A range the organization brought to AWS itself.
    let pool = reason(&|site| {
        item(&mut site.vpcs, "VpcId", "vpc-1")["Ipv6CidrBlockAssociationSet"][0]["Ipv6Pool"] =
            json!("ipv6pool-ec2-0abc");
    });
    assert!(
        pool.contains("comes from address pool \"ipv6pool-ec2-0abc\", which is neither Amazon's nor an IPAM pool"),
        "{pool}"
    );

    // A range AWS still lists as disassociated is not a range of the VPC.
    let mut site = tidy(NatGateways::None);
    item(&mut site.vpcs, "VpcId", "vpc-1")["Ipv6CidrBlockAssociationSet"] = json!([{
        "Ipv6CidrBlock": "2600:1f18:abcd:ef00::/56",
        "Ipv6CidrBlockState": { "State": "disassociated" },
        "Ipv6Pool": "Amazon",
    }]);
    assert!(network(&scan_site(&site), "main")["vpc"]
        .get("ipv6")
        .is_none());
}

// ---------------------------------------------------------------------------
// A VPC that does not fit
// ---------------------------------------------------------------------------

#[test]
fn a_vpc_no_network_can_hold_is_a_misfit_with_a_plain_reason() {
    type Bend = fn(&mut Site);
    let cases: &[(&str, Bend, &str)] = &[
        (
            "an IPv6 range with nothing for private subnets to leave by",
            |site| {
                site.dual_stack("1", "2600:1f18:abcd:ef", ZONES);
                site.egress_only_gateways.clear();
            },
            "has an IPv6 range and private subnets, but no egress-only internet gateway; a Network always makes one for them",
        ),
        (
            "a subnet left on the main route table",
            |site| {
                item(&mut site.route_tables, "RouteTableId", "rtb-1prib")["Associations"] = json!([]);
            },
            "subnet subnet-1prib has no route table association of its own (it follows the VPC's main route table)",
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
            "a subnet without an IPv4 range that is not said to be IPv6-only",
            |site| {
                item(&mut site.subnets, "SubnetId", "subnet-1pubb")
                    .as_object_mut()
                    .unwrap()
                    .remove("CidrBlock");
            },
            "public subnet subnet-1pubb in us-east-1b is IPv6-only; from the VPC range 10.9.0.0/16 the Network layout computes 10.9.1.0/24 for that subnet, and only the netmask lengths can be chosen. A Network with an explicit subnets list cannot hold this VPC either: public subnet subnet-1pubb has no IPv4 range and the answer does not say that it is IPv6-only; a Network renders nothing for a listed subnet that is neither",
        ),
        (
            "an IPv6-only subnet whose range the answer lacks",
            |site| site.set_subnet("subnet-1pubb", json!({ "CidrBlock": null, "Ipv6Native": true })),
            "A Network with an explicit subnets list cannot hold this VPC either: public subnet subnet-1pubb is IPv6-only and the scan got no IPv6 range for it, and a Network states it",
        ),
    ];

    for (what, bend, wanted) in cases {
        let mut site = tidy(NatGateways::Single);
        bend(&mut site);
        let result = scan_site(&site);
        clean(&result);
        assert!(
            networks(&result).is_empty(),
            "{what}: nothing should be written"
        );
        assert!(
            standalone(&result).is_empty(),
            "{what}: nothing should be written"
        );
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
    // A subnet in a local zone, which the scan places nowhere.
    site.route_table("vpc-1", "rtb-extra", "", "10.9.0.0/16");
    site.subnet(
        "vpc-1",
        "subnet-extra",
        "db",
        "-bos-1a",
        "10.9.200.0/24",
        false,
        "rtb-extra",
    );
    site.egress_only_gateways.push(json!({
        "EgressOnlyInternetGatewayId": "eigw-1",
        "Attachments": [{ "State": "attached", "VpcId": "vpc-1" }],
    }));
    // What a Network could hold of a VPC that fits goes with the VPC too.
    site.attachments.push(json!({
        "TransitGatewayAttachmentId": "tgw-attach-1", "TransitGatewayId": "tgw-1",
        "VpcId": "vpc-1", "VpcOwnerId": ACCOUNT, "SubnetIds": ["subnet-1pria"],
    }));
    site.flow_logs.push(json!({
        "FlowLogId": "fl-1", "ResourceId": "vpc-1", "TrafficType": "ALL",
        "LogDestinationType": "s3", "LogDestination": "arn:aws:s3:::flow-logs",
    }));
    site.second_range("vpc-1", "vpc-cidr-assoc-2", "100.64.0.0/16");
    site.endpoint(
        "vpc-1",
        "vpce-s3",
        "s3",
        json!({ "VpcEndpointType": "Gateway", "RouteTableIds": ["rtb-1pria"] }),
    );
    site.endpoint(
        "vpc-1",
        "vpce-theirs",
        "s3",
        json!({ "VpcEndpointType": "Interface", "RequesterManaged": true }),
    );
    let result = scan_site(&site);
    clean(&result);

    for id in [
        "subnet-1puba",
        "subnet-extra",
        "subnet-1pric",
        "rtb-1pub",
        "rtb-1prib",
        "rtb-extra",
        "rtbassoc-1puba",
        "rtbassoc-extra",
        "igw-1",
        "eigw-1",
        "nat-1a",
        "eipalloc-1a",
        "tgw-attach-1",
        "fl-1",
        "vpc-cidr-assoc-2",
        "vpce-s3",
    ] {
        let reason = misfit(&result, id);
        assert!(
            reason.contains("its VPC vpc-1 does not fit a Network"),
            "{id}: {reason}"
        );
    }
    // 1 VPC, 7 subnets, 5 route tables, 7 associations, 2 gateways, NAT,
    // elastic IP, attachment, flow log, second range, endpoint.
    assert_eq!(counts(&result), (0, 28, 2));
    assert!(out_of_scope(&result, "vpce-theirs").contains("AWS reports it as RequesterManaged"));
    assert!(out_of_scope(&result, "rtb-1main").contains("main route table"));

    // A main route table that subnets do rely on is part of the misfit.
    let mut site = tidy(NatGateways::None);
    item(&mut site.route_tables, "RouteTableId", "rtb-1prib")["Associations"] = json!([]);
    assert!(misfit(&scan_site(&site), "rtb-1main").contains("its VPC vpc-1 does not fit"));
}

/// The package has a resource for every route but the local one and those a
/// gateway endpoint puts there, so a route in a table that is not adopted is
/// counted too. The default routes to a gateway stay part of their table, as
/// they are in one that is adopted.
#[test]
fn the_routes_somebody_made_are_counted_in_a_table_that_is_not_adopted() {
    let made = |site: &mut Site, table: &str| {
        site.add_route(
            table,
            "DestinationCidrBlock",
            "0.0.0.0/0",
            "GatewayId",
            "igw-1",
        );
        site.add_route(
            table,
            "DestinationPrefixListId",
            "pl-1",
            "GatewayId",
            "vpce-1",
        );
        site.add_route(
            table,
            "DestinationCidrBlock",
            "10.0.0.0/8",
            "TransitGatewayId",
            "tgw-1",
        );
    };
    let counted = |result: &ScanResult| -> Vec<String> {
        let routes = result
            .ledger
            .entries
            .iter()
            .filter(|entry| entry.resource.kind == "ec2:route");
        routes.map(|entry| entry.resource.id.clone()).collect()
    };

    // The VPC does not fit: a subnet has no route table of its own.
    let mut site = tidy(NatGateways::None);
    item(&mut site.route_tables, "RouteTableId", "rtb-1prib")["Associations"] = json!([]);
    made(&mut site, "rtb-1pria");
    let result = scan_site(&site);
    clean(&result);
    assert_eq!(counted(&result), ["rtb-1pria/10.0.0.0/8"]);
    assert!(
        misfit(&result, "rtb-1pria/10.0.0.0/8").contains("its VPC vpc-1 does not fit a Network")
    );

    // The VPC is adopted, without its main table and one a gateway uses.
    let mut site = tidy(NatGateways::None);
    made(&mut site, "rtb-1main");
    site.route_table("vpc-1", "rtb-edge", "", "10.9.0.0/16");
    item(&mut site.route_tables, "RouteTableId", "rtb-edge")["Associations"] = json!([{
        "RouteTableAssociationId": "rtbassoc-edge", "RouteTableId": "rtb-edge", "GatewayId": "igw-1", "Main": false,
    }]);
    made(&mut site, "rtb-edge");
    // And the default VPC, which is nobody's.
    site.default_vpc("d");
    made(&mut site, "rtb-dmain");
    let result = scan_site(&site);
    clean(&result);
    assert_eq!(
        counted(&result),
        [
            "rtb-1main/10.0.0.0/8",
            "rtb-edge/10.0.0.0/8",
            "rtb-dmain/10.0.0.0/8"
        ]
    );
    assert!(out_of_scope(&result, "rtb-1main").contains("main route table"));
    for table in ["rtb-1main", "rtb-edge"] {
        assert_eq!(
            misfit(&result, &format!("{table}/10.0.0.0/8")),
            format!("this route is in route table {table}, which the Network does not have (see that table's entry). VPC vpc-1 is adopted without it.")
        );
    }
    assert!(
        out_of_scope(&result, "rtb-dmain/10.0.0.0/8").contains("belongs to the default VPC vpc-d")
    );
}

/// The package renders an elastic IP with a NAT gateway only, and an address
/// is in no VPC: it is there whether or not the region has one to import.
#[test]
fn an_elastic_ip_of_no_nat_gateway_is_a_misfit_unless_a_service_made_it() {
    let with_addresses = |mut site: Site| {
        site.address(
            "eipalloc-host",
            "bastion",
            json!({ "InstanceId": "i-1", "NetworkInterfaceId": "eni-1" }),
        );
        site.address(
            "eipalloc-card",
            "",
            json!({ "NetworkInterfaceId": "eni-2" }),
        );
        site.address("eipalloc-idle", "", json!({}));
        site.address(
            "eipalloc-alb",
            "",
            json!({ "NetworkInterfaceId": "eni-3", "ServiceManaged": "alb" }),
        );
        scan_site(&site)
    };
    let mut default_only = site();
    default_only.default_vpc("d");
    let expected = [
        (site(), (0, 3, 1)),
        (default_only, (0, 3, 2)),
        (tidy(NatGateways::Single), (20, 3, 2)),
    ];
    for (site, count) in expected {
        let result = with_addresses(site);
        clean(&result);
        assert_eq!(counts(&result), count);
        let only = "and a Network renders one for each NAT gateway only (70-nat-gateways)";
        assert_eq!(
            misfit(&result, "eipalloc-host"),
            format!("this elastic IP is on i-1, {only}")
        );
        assert_eq!(
            entry(&result, "eipalloc-host").resource.name.as_deref(),
            Some("bastion")
        );
        assert_eq!(
            misfit(&result, "eipalloc-card"),
            format!("this elastic IP is on eni-2, {only}")
        );
        assert_eq!(
            misfit(&result, "eipalloc-idle"),
            format!("nothing uses this elastic IP, {only}")
        );
        assert!(out_of_scope(&result, "eipalloc-alb").contains("for a service of its own (`alb`)"));
    }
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
        assert_eq!(
            network(&result, "main")["nat"],
            json!({ "enabled": false, "strategy": "None" })
        );
        assert!(matches!(
            entry(&result, "vpc-1").disposition,
            Disposition::Adopted { .. }
        ));
        result
    };
    // Two in one zone. The routes to them are not the package's, so they are
    // stated: the VPC keeps every route it has.
    let result = unplaced(&|site| {
        site.nat_gateway("vpc-1", "x", "nat", "subnet-1puba");
        site.nat_gateway("vpc-1", "y", "nat", "subnet-1puba");
        site.add_route(
            "rtb-1pria",
            "DestinationCidrBlock",
            "0.0.0.0/0",
            "NatGatewayId",
            "nat-x",
        );
        site.add_route(
            "rtb-1prib",
            "DestinationCidrBlock",
            "0.0.0.0/0",
            "NatGatewayId",
            "nat-y",
        );
    });
    let reason = misfit(&result, "nat-y");
    assert!(
        reason.contains(
            "us-east-1a has more than one NAT gateway and a Network has at most one per zone"
        ),
        "{reason}"
    );
    assert!(
        reason.ends_with("VPC vpc-1 is adopted without them."),
        "{reason}"
    );
    assert_eq!(misfit(&result, "eipalloc-y"), reason);
    assert_eq!(
        network(&result, "main")["routeTables"]["routes"],
        json!({
            "private-a": [{ "destination": "0.0.0.0/0", "target": "nat-x", "externalName": "rtb-1pria_0.0.0.0/0" }],
            "private-b": [{ "destination": "0.0.0.0/0", "target": "nat-y", "externalName": "rtb-1prib_0.0.0.0/0" }],
        })
    );
    assert_eq!(counts(&result), (20, 4, 1));

    // A private NAT gateway, one in a private subnet, one with two addresses, one that failed.
    let result = unplaced(&|site| {
        site.nat_gateway("vpc-1", "x", "nat", "subnet-1puba");
        item(&mut site.nat_gateways, "NatGatewayId", "nat-x")["ConnectivityType"] =
            json!("private");
        item(&mut site.nat_gateways, "NatGatewayId", "nat-x")["NatGatewayAddresses"] =
            json!([{ "PrivateIp": "10.9.0.5" }]);
    });
    assert!(misfit(&result, "nat-x").contains("is a private NAT gateway"));
    // No NAT gateway has the address: it is on a network interface.
    assert!(misfit(&result, "eipalloc-x").contains("this elastic IP is on eni-x"));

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
    assert!(misfit(&result, "eipalloc-x").contains("this elastic IP is on eni-x"));
}

#[test]
fn a_route_table_that_does_not_use_the_nat_gateway_it_would_get_states_what_it_does() {
    let scanned = |bend: &dyn Fn(&mut Site)| {
        let mut site = tidy(NatGateways::None);
        bend(&mut site);
        let result = scan_site(&site);
        clean(&result);
        let network = network(&result, "main");
        // Strategy, zone of the one gateway, further zones, routes, tables without a default route.
        let nat = &network["nat"];
        let tables = &network["routeTables"];
        let said = json!([
            nat["strategy"],
            nat["singleAzSuffix"],
            nat["additionalAzSuffixes"],
            tables["routes"],
            tables["defaultRoutes"]
        ]);
        assert_eq!(counts(&result).1, 0);
        (result, said)
    };
    let to = |site: &mut Site, zone: &str, gateway: &str| {
        site.add_route(
            &format!("rtb-1pri{zone}"),
            "DestinationCidrBlock",
            "0.0.0.0/0",
            "NatGatewayId",
            gateway,
        );
    };
    let stated = |table: &str, target: &str| json!([{ "destination": "0.0.0.0/0", "target": target, "externalName": format!("{table}_0.0.0.0/0") }]);

    // Two gateways, and no route table uses either.
    let (result, said) = scanned(&|site| {
        site.nat_gateway("vpc-1", "x", "nat", "subnet-1puba");
        site.nat_gateway("vpc-1", "y", "nat", "subnet-1pubb");
    });
    assert_eq!(
        said,
        json!(["SingleAz", null, ["b"], null, { "private-a": false, "private-b": false, "private-c": false }])
    );
    assert_eq!(
        adopted_at(&result, "nat-y"),
        "spec.networks[main].nat.externalNames.b"
    );
    assert_eq!(counts(&result), (18 + 4, 0, 1));

    // One, and one private route table goes elsewhere: that route replaces the default.
    let (result, said) = scanned(&|site| {
        site.nat_gateway("vpc-1", "x", "nat", "subnet-1puba");
        to(site, "a", "nat-x");
        to(site, "b", "nat-x");
        site.add_route(
            "rtb-1pric",
            "DestinationCidrBlock",
            "0.0.0.0/0",
            "TransitGatewayId",
            "tgw-1",
        );
    });
    assert_eq!(
        said,
        json!(["SingleAz", null, null, { "private-c": stated("rtb-1pric", "tgw-1") }, null])
    );
    let route = entry(&result, "rtb-1pric/0.0.0.0/0");
    assert_eq!(route.resource.kind, "ec2:route");
    assert_eq!(
        adopted_at(&result, "rtb-1pric/0.0.0.0/0"),
        "spec.networks[main].routeTables.routes.private-c[0.0.0.0/0].externalName"
    );
    // The routes to the gateway are the package's own: part of their tables.
    assert!(entries(&result, "rtb-1pria/0.0.0.0/0").is_empty());
    assert_eq!(counts(&result), (18 + 2 + 1, 0, 1));

    // One per zone, and two zones use each other's: the third table and one of
    // these are right with one gateway for all, no fewer than with one each.
    let (_, said) = scanned(&|site| {
        for zone in ZONES {
            site.nat_gateway("vpc-1", zone, "nat", &format!("subnet-1pub{zone}"));
        }
        for (zone, gateway) in [("a", "nat-b"), ("b", "nat-a"), ("c", "nat-c")] {
            to(site, zone, gateway);
        }
    });
    assert_eq!(
        said,
        json!(["SingleAz", null, ["b", "c"], { "private-a": stated("rtb-1pria", "nat-b"), "private-c": stated("rtb-1pric", "nat-c") }, null])
    );
}

/// A piece the package has a place for, in a VPC that is laid out tidily.
fn with(bend: &dyn Fn(&mut Site)) -> ScanResult {
    let mut site = tidy(NatGateways::Single);
    bend(&mut site);
    let result = scan_site(&site);
    clean(&result);
    result
}

#[test]
fn the_routes_of_a_table_are_stated_one_by_one() {
    let result = with(&|site| {
        site.add_route(
            "rtb-1pria",
            "DestinationCidrBlock",
            "10.0.0.0/8",
            "TransitGatewayId",
            "tgw-1",
        );
        site.add_route(
            "rtb-1pria",
            "DestinationPrefixListId",
            "pl-corp",
            "TransitGatewayId",
            "tgw-1",
        );
        site.add_route(
            "rtb-1pub",
            "DestinationCidrBlock",
            "192.168.0.0/16",
            "VpcPeeringConnectionId",
            "pcx-1",
        );
        site.add_route(
            "rtb-1pub",
            "DestinationIpv6CidrBlock",
            "2001:db8::/32",
            "NetworkInterfaceId",
            "eni-1",
        );
        // AWS names a Cloud WAN and an ODB network by ARN, the latter twice.
        site.add_route(
            "rtb-1prib",
            "DestinationCidrBlock",
            "10.1.0.0/16",
            "CoreNetworkArn",
            "arn:aws:networkmanager::100000000001:core-network/core-network-1",
        );
        site.add_route(
            "rtb-1prib",
            "DestinationCidrBlock",
            "10.2.0.0/16",
            "OdbNetworkArn",
            "arn:aws:odb:us-east-1:100000000001:odb-network/odbnet-1",
        );
        // Not anyone's to state: local, propagated, and one of a kind there is no word for.
        site.add_route(
            "rtb-1pric",
            "DestinationCidrBlock",
            "10.3.0.0/16",
            "GatewayId",
            "vgw-1",
        );
        site.add_route(
            "rtb-1pric",
            "DestinationCidrBlock",
            "10.4.0.0/16",
            "GatewayId",
            "vgw-1",
        );
        let table = item(&mut site.route_tables, "RouteTableId", "rtb-1pric");
        table["Routes"][2]["Origin"] = json!("EnableVgwRoutePropagation");
        site.add_route(
            "rtb-1pric",
            "DestinationCidrBlock",
            "10.5.0.0/16",
            "InstanceId",
            "i-1",
        );
    });
    let route = |table: &str, destination: &str, target: &str| json!({ "destination": destination, "target": target, "externalName": format!("{table}_{destination}") });
    let tables = network(&result, "main")["routeTables"].clone();
    assert_eq!(
        tables["routes"],
        json!({
            "public": [route("rtb-1pub", "192.168.0.0/16", "pcx-1"), route("rtb-1pub", "2001:db8::/32", "eni-1")],
            "private-a": [route("rtb-1pria", "10.0.0.0/8", "tgw-1"), route("rtb-1pria", "pl-corp", "tgw-1")],
            "private-b": [
                route("rtb-1prib", "10.1.0.0/16", "arn:aws:networkmanager::100000000001:core-network/core-network-1"),
                route("rtb-1prib", "10.2.0.0/16", "arn:aws:odb:us-east-1:100000000001:odb-network/odbnet-1"),
            ],
            "private-c": [route("rtb-1pric", "10.4.0.0/16", "vgw-1")],
        })
    );
    // Every table keeps its default route.
    assert!(tables.get("defaultRoutes").is_none());
    assert_eq!(
        adopted_at(&result, "rtb-1pub/2001:db8::/32"),
        "spec.networks[main].routeTables.routes.public[2001:db8::/32].externalName"
    );
    assert_eq!(adopted_by(&result, "rtb-1pria/pl-corp"), "Foundation/acme");
    let propagated = misfit(&result, "rtb-1pric/10.3.0.0/16");
    assert!(
        propagated.contains("sends 10.3.0.0/16 to vgw-1; AWS propagates it into the table"),
        "{propagated}"
    );
    assert!(
        propagated.ends_with("Route table rtb-1pric itself is adopted as it is."),
        "{propagated}"
    );
    let instance = misfit(&result, "rtb-1pric/10.5.0.0/16");
    assert!(
        instance.contains(
            "sends 10.5.0.0/16 to i-1; a Network's route has no field for a target of that kind"
        ),
        "{instance}"
    );
    assert_eq!(counts(&result), (20 + 7, 2, 1));
}

#[test]
fn a_further_ipv4_range_is_stated_with_its_association() {
    let result = with(&|site| {
        site.second_range("vpc-1", "vpc-cidr-assoc-2", "100.64.0.0/16");
        // One AWS still lists after it was removed, and one that came without its range.
        site.second_range("vpc-1", "vpc-cidr-assoc-3", "100.65.0.0/16");
        site.second_range("vpc-1", "vpc-cidr-assoc-4", "");
        item(&mut site.vpcs, "VpcId", "vpc-1")["CidrBlockAssociationSet"][2]["CidrBlockState"]
            ["State"] = json!("disassociated");
    });
    let vpc = network(&result, "main")["vpc"].clone();
    assert_eq!(vpc["cidr"], "10.9.0.0/16");
    assert_eq!(
        vpc["secondaryCidrs"],
        json!([{ "name": "100-64-0-0-16", "cidr": "100.64.0.0/16", "externalName": "vpc-cidr-assoc-2" }])
    );
    assert_eq!(
        adopted_at(&result, "vpc-cidr-assoc-2"),
        "spec.networks[main].vpc.secondaryCidrs[100-64-0-0-16].externalName"
    );
    assert_eq!(
        entry(&result, "vpc-cidr-assoc-2").resource.kind,
        "ec2:vpc-cidr-block-association"
    );
    assert!(entries(&result, "vpc-cidr-assoc-3").is_empty());
    assert!(misfit(&result, "vpc-cidr-assoc-4")
        .contains("the scan got no IPv4 range for this association"));
    assert_eq!(counts(&result), (21, 1, 1));

    // A subnet in the second range is not one the layout computes: listed.
    let result = with(&|site| {
        site.second_range("vpc-1", "vpc-cidr-assoc-2", "100.64.0.0/16");
        site.route_table("vpc-1", "rtb-pods", "", "10.9.0.0/16");
        site.subnet(
            "vpc-1",
            "subnet-pods",
            "pods",
            "a",
            "100.64.0.0/18",
            false,
            "rtb-pods",
        );
    });
    let spec = own_network(&result, "main").document["spec"].clone();
    assert_eq!(
        spec["vpc"]["secondaryCidrs"][0]["externalName"],
        "vpc-cidr-assoc-2"
    );
    let pods = spec["subnets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|subnet| subnet["externalName"] == "subnet-pods")
        .unwrap();
    assert_eq!(pods["cidr"], "100.64.0.0/18");
    assert_eq!(pods["routeTable"], "a-2");
    assert_eq!(counts(&result), (24, 0, 1));
}

#[test]
fn a_subnet_names_its_route_table_when_it_is_not_the_one_it_would_get() {
    // What each listed subnet says, by the end of its name, and the tables.
    let said = |spec: Value| {
        let named: Vec<(String, String)> = spec["subnets"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|subnet| {
                let name = subnet["name"]
                    .as_str()
                    .unwrap()
                    .trim_start_matches("acme-")
                    .trim_start_matches("main-");
                Some((
                    name.to_string(),
                    subnet.get("routeTable")?.as_str().unwrap().to_string(),
                ))
            })
            .collect();
        (named, spec["routeTables"].clone())
    };
    let named = |pairs: &[(&str, &str)]| {
        pairs
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect::<Vec<_>>()
    };

    // One private route table for every zone. The layout explains all else, so
    // it is one of the Foundation's networks, with its subnets listed.
    let result = with(&|site| {
        site.associate("subnet-1prib", "rtb-1pria");
        site.associate("subnet-1pric", "rtb-1pria");
        site.route_tables.retain(|table| {
            table["RouteTableId"] != "rtb-1prib" && table["RouteTableId"] != "rtb-1pric"
        });
    });
    assert!(standalone(&result).is_empty());
    let main = network(&result, "main");
    assert!(main.get("subnetLayout").is_none());
    assert_eq!(main["vpc"]["cidr"], "10.9.0.0/16");
    // The Foundation passes the names on as they are, and calls the Network
    // `acme-main`: so do the names, as those of a laid out one would.
    let names: Vec<&Value> = main["subnets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|subnet| &subnet["name"])
        .collect();
    assert_eq!(names[0], "acme-main-public-a");
    assert_eq!(
        adopted_at(&result, "subnet-1prib"),
        "spec.networks[main].subnets[acme-main-private-b].externalName"
    );
    let (subnets, tables) = said(main);
    assert_eq!(subnets, named(&[("private-b", "a"), ("private-c", "a")]));
    assert_eq!(
        tables["externalNames"],
        json!({ "public": "rtb-1pub", "private-a": "rtb-1pria" })
    );
    assert_eq!(
        tables["associationExternalNames"]["private-c"],
        "rtbassoc-1pric"
    );
    assert!(tables.get("routes").is_none() && tables.get("defaultRoutes").is_none());
    assert_eq!(
        adopted_at(&result, "rtb-1pria"),
        "spec.networks[main].routeTables.externalNames.private-a"
    );
    assert_eq!(counts(&result), (18, 0, 1));

    // Two private subnets of one zone with a table each: that the layout does
    // not have, so it is a Network of its own. The second has no way out, and
    // its table says so.
    let result = with(&|site| {
        site.route_table("vpc-1", "rtb-db", "", "10.9.0.0/16");
        site.subnet(
            "vpc-1",
            "subnet-db",
            "db",
            "b",
            "10.9.201.0/24",
            false,
            "rtb-db",
        );
    });
    assert!(networks(&result).is_empty());
    let (subnets, tables) = said(own_network(&result, "main").document["spec"].clone());
    assert_eq!(subnets, named(&[("private-b-2", "b-2")]));
    assert_eq!(tables["externalNames"]["private-b"], "rtb-1prib");
    assert_eq!(tables["externalNames"]["private-b-2"], "rtb-db");
    assert_eq!(tables["defaultRoutes"], json!({ "private-b-2": false }));
    assert_eq!(counts(&result), (23, 0, 1));

    // Two public route tables: the first is `public`, as ever.
    let result = with(&|site| {
        site.route_table("vpc-1", "rtb-pub2", "", "10.9.0.0/16");
        site.add_route(
            "rtb-pub2",
            "DestinationCidrBlock",
            "0.0.0.0/0",
            "GatewayId",
            "igw-1",
        );
        site.associate("subnet-1pubc", "rtb-pub2");
    });
    let (subnets, tables) = said(network(&result, "main"));
    assert_eq!(subnets, named(&[("public-c", "c")]));
    assert_eq!(tables["externalNames"]["public"], "rtb-1pub");
    assert_eq!(tables["externalNames"]["public-c"], "rtb-pub2");
    assert!(tables.get("defaultRoutes").is_none());
    assert_eq!(counts(&result), (21, 0, 1));
}

/// L9: what an IPv6-only subnet changes for the subnets and tables around it.
#[test]
fn an_ipv6_only_subnet_neither_holds_a_nat_gateway_nor_asks_for_an_ipv4_route() {
    let ipv6_only = |site: &mut Site, id: &str, zone: &str, public: bool, table: &str| {
        site.subnet("vpc-1", id, id, zone, "", public, table);
        site.set_subnet(id, json!({
            "CidrBlock": null, "Ipv6Native": true, "MapPublicIpOnLaunch": false,
            "Ipv6CidrBlockAssociationSet": [{
                "Ipv6CidrBlock": "2600:1f18:abcd:efa0::/64", "Ipv6CidrBlockState": { "State": "associated" },
            }],
        }));
    };
    let own = |nat: NatGateways, bend: &dyn Fn(&mut Site)| {
        let mut site = tidy(nat);
        site.dual_stack("1", "2600:1f18:abcd:ef", ZONES);
        bend(&mut site);
        let result = scan_site(&site);
        clean(&result);
        assert!(networks(&result).is_empty());
        (
            own_network(&result, "main").document["spec"].clone(),
            counts(&result),
        )
    };

    // A public one in a zone of its own, on the public table: still a NAT
    // gateway in every zone that could hold one, and nothing said of routes.
    let (spec, seen) = own(NatGateways::PerZone, &|site| {
        ipv6_only(site, "subnet-6d", "d", true, "rtb-1pub")
    });
    assert_eq!(spec["nat"]["strategy"], "HighlyAvailable");
    assert_eq!(
        spec["nat"]["externalNames"],
        json!({ "a": "nat-1a", "b": "nat-1b", "c": "nat-1c" })
    );
    let last = spec["subnets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|subnet| subnet["externalName"] == "subnet-6d")
        .unwrap();
    assert_eq!(
        (&last["public"], &last["ipv6"]["native"]),
        (&json!(true), &json!(true))
    );
    assert!(last.get("routeTable").is_none());
    assert!(
        spec["routeTables"].get("routes").is_none()
            && spec["routeTables"].get("defaultRoutes").is_none()
    );
    assert_eq!(seen.1, 0);

    // On a table of its own that has `::/0` and no `0.0.0.0/0`: the tier is
    // told by the first, and the second is not missed.
    for (public, key, target, id) in [
        (true, "public-d", "GatewayId", "igw-1"),
        (false, "private-d", "EgressOnlyInternetGatewayId", "eigw-1"),
    ] {
        let on_its_own = |site: &mut Site| {
            site.route_table("vpc-1", "rtb-6d", "", "10.9.0.0/16");
            site.add_route("rtb-6d", "DestinationIpv6CidrBlock", "::/0", target, id);
            ipv6_only(site, "subnet-6d", "d", public, "rtb-6d");
        };
        let (spec, seen) = own(NatGateways::Single, &on_its_own);
        assert_eq!(spec["routeTables"]["externalNames"][key], "rtb-6d");
        assert!(
            spec["routeTables"].get("routes").is_none()
                && spec["routeTables"].get("defaultRoutes").is_none(),
            "{spec}"
        );
        assert_eq!(seen.1, 0);
    }

    // With a subnet that has an IPv4 range on it too, the second is missed: the
    // package would add it, so the table says that it has no default routes, and
    // states the one it has.
    let (spec, seen) = own(NatGateways::Single, &|site| {
        site.route_table("vpc-1", "rtb-6d", "", "10.9.0.0/16");
        site.add_route(
            "rtb-6d",
            "DestinationIpv6CidrBlock",
            "::/0",
            "EgressOnlyInternetGatewayId",
            "eigw-1",
        );
        ipv6_only(site, "subnet-6d", "d", false, "rtb-6d");
        site.subnet(
            "vpc-1",
            "subnet-4d",
            "4d",
            "d",
            "10.9.201.0/24",
            false,
            "rtb-6d",
        );
    });
    assert_eq!(
        spec["routeTables"]["defaultRoutes"],
        json!({ "private-d": false })
    );
    assert_eq!(
        spec["routeTables"]["routes"]["private-d"],
        json!([{ "destination": "::/0", "target": "eigw-1", "externalName": "rtb-6d_::/0" }])
    );
    assert_eq!(seen.1, 0);
}

#[test]
fn a_vpc_endpoint_is_stated_with_what_it_is_attached_to() {
    let result = with(&|site| {
        site.endpoint(
            "vpc-1",
            "vpce-s3",
            "s3",
            json!({
                "VpcEndpointType": "Gateway", "RouteTableIds": ["rtb-1prib", "rtb-1pria", "rtb-1pub"], "PrivateDnsEnabled": false,
                "Tags": [{ "Key": "Name", "Value": "main-s3" }],
            }),
        );
        // The endpoint put this one there and takes it away again.
        site.add_route(
            "rtb-1pria",
            "DestinationPrefixListId",
            "pl-1",
            "GatewayId",
            "vpce-s3",
        );
        site.endpoint(
            "vpc-1",
            "vpce-ecr",
            "ecr.api",
            json!({
                "VpcEndpointType": "Interface", "SubnetIds": ["subnet-1pric", "subnet-1pria"], "PrivateDnsEnabled": true,
                "Groups": [{ "GroupId": "sg-2", "GroupName": "b" }, { "GroupId": "sg-1", "GroupName": "a" }],
            }),
        );
        // A second one for a service, and one for a service of somebody else.
        site.endpoint(
            "vpc-1",
            "vpce-s3b",
            "s3",
            json!({ "VpcEndpointType": "Interface", "SubnetIds": ["subnet-1pria"] }),
        );
        site.endpoint("vpc-1", "vpce-fw", "", json!({
            "ServiceName": "com.amazonaws.vpce.us-east-1.vpce-svc-1", "VpcEndpointType": "GatewayLoadBalancer", "SubnetIds": ["subnet-1puba"],
        }));
        site.add_route(
            "rtb-1prib",
            "DestinationCidrBlock",
            "10.77.0.0/16",
            "GatewayId",
            "vpce-fw",
        );
        // One on a table no subnet uses, which the network has all the same.
        site.route_table("vpc-1", "rtb-0a1", "", "10.9.0.0/16");
        site.endpoint(
            "vpc-1",
            "vpce-ddb",
            "dynamodb",
            json!({ "VpcEndpointType": "Gateway", "RouteTableIds": ["rtb-0a1", "rtb-1pria"] }),
        );
        site.add_route(
            "rtb-0a1",
            "DestinationPrefixListId",
            "pl-2",
            "GatewayId",
            "vpce-ddb",
        );
    });
    // They change nothing about where the VPC is written.
    assert!(standalone(&result).is_empty());
    let spec = network(&result, "main");
    assert_eq!(
        spec["subnetLayout"]["availabilityZones"],
        json!(["a", "b", "c"])
    );
    let base = |name: &str, kind: &str, service: &str, id: &str, tags: Value| {
        json!({
            "name": name, "type": kind, "serviceName": service, "externalName": id,
            "managementPolicies": ["Observe"], "forProvider": { "tags": tags },
        })
    };
    let mut ecr = base(
        "ecr-api",
        "Interface",
        "com.amazonaws.us-east-1.ecr.api",
        "vpce-ecr",
        json!({}),
    );
    ecr["subnets"] = json!(["private-a", "private-c"]);
    ecr["securityGroupIds"] = json!(["sg-1", "sg-2"]);
    ecr["privateDnsEnabled"] = json!(true);
    let mut firewall = base(
        "com-amazonaws-vpce-us-east-1-vpce-svc-1",
        "GatewayLoadBalancer",
        "com.amazonaws.vpce.us-east-1.vpce-svc-1",
        "vpce-fw",
        json!({}),
    );
    firewall["subnets"] = json!(["public-a"]);
    let mut s3 = base(
        "s3",
        "Gateway",
        "com.amazonaws.us-east-1.s3",
        "vpce-s3",
        json!({ "Name": "main-s3" }),
    );
    s3["routeTables"] = json!(["private-a", "private-b", "public"]);
    let stated = spec["vpcEndpoints"].as_array().unwrap();
    assert_eq!(
        (&stated[0]["externalName"], &stated[0]["routeTables"]),
        (&json!("vpce-ddb"), &json!(["private-0a1", "private-a"]))
    );
    assert_eq!(stated[1..4], [ecr, firewall, s3]);
    // No groups and no private DNS were answered for it, and none are stated.
    assert_eq!(stated[4]["externalName"], "vpce-s3b");
    assert_ne!(stated[4]["name"], "s3");
    assert!(stated[4].get("privateDnsEnabled").is_none());
    assert_eq!(
        adopted_at(&result, "vpce-ecr"),
        "spec.networks[main].vpcEndpoints[ecr-api].externalName"
    );
    assert_eq!(adopted_by(&result, "vpce-ecr"), "Foundation/acme");
    // The route to the firewall is somebody's; the one to the prefix list is not.
    assert_eq!(
        spec["routeTables"]["routes"],
        json!({ "private-b": [{ "destination": "10.77.0.0/16", "target": "vpce-fw", "externalName": "rtb-1prib_10.77.0.0/16" }] })
    );
    assert!(entries(&result, "rtb-1pria/pl-1").is_empty());
    assert_eq!(counts(&result), (20 + 5 + 2, 0, 1));

    // In a list, a subnet goes by its item's name.
    let result = with(&|site| {
        site.subnet(
            "vpc-1",
            "subnet-2nd",
            "second",
            "a",
            "10.9.201.0/24",
            false,
            "rtb-1pria",
        );
        site.endpoint(
            "vpc-1",
            "vpce-ecr",
            "ecr.api",
            json!({ "VpcEndpointType": "Interface", "SubnetIds": ["subnet-2nd", "subnet-1puba"] }),
        );
    });
    assert_eq!(
        own_network(&result, "main").document["spec"]["vpcEndpoints"][0]["subnets"],
        json!(["main-private-a-2", "main-public-a"])
    );

    // Among the Foundation's networks the item's name starts with the
    // Foundation's, here and where the transit gateway attachment names it.
    let result = with(&|site| {
        site.associate("subnet-1prib", "rtb-1pria");
        site.endpoint(
            "vpc-1",
            "vpce-ecr",
            "ecr.api",
            json!({ "VpcEndpointType": "Interface", "SubnetIds": ["subnet-1prib"] }),
        );
        site.attachments.push(json!({
            "TransitGatewayAttachmentId": "tgw-attach-1", "TransitGatewayId": "tgw-1",
            "VpcId": "vpc-1", "VpcOwnerId": ACCOUNT, "State": "available", "SubnetIds": ["subnet-1prib"],
        }));
    });
    let main = network(&result, "main");
    assert_eq!(
        main["vpcEndpoints"][0]["subnets"],
        json!(["acme-main-private-b"])
    );
    assert_eq!(
        main["transitGateway"]["forProvider"]["subnetIdRefs"],
        json!([{ "name": "acme-main-private-b" }])
    );

    // What stays outside, each for its reason.
    let result = with(&|site| {
        site.endpoint("vpc-1", "vpce-theirs", "s3", json!({ "VpcEndpointType": "Interface", "SubnetIds": ["subnet-1pria"], "RequesterManaged": true }));
        site.endpoint(
            "vpc-1",
            "vpce-main",
            "s3",
            json!({ "VpcEndpointType": "Gateway", "RouteTableIds": ["rtb-1pria", "rtb-1main"] }),
        );
        site.endpoint(
            "vpc-1",
            "vpce-res",
            "db",
            json!({ "VpcEndpointType": "Resource", "SubnetIds": ["subnet-1pria"] }),
        );
        site.endpoint(
            "vpc-1",
            "vpce-lost",
            "sqs",
            json!({ "VpcEndpointType": "Interface", "SubnetIds": ["subnet-unknown"] }),
        );
        site.endpoint(
            "vpc-1",
            "vpce-going",
            "sns",
            json!({ "VpcEndpointType": "Interface", "State": "deleting" }),
        );
        site.endpoint("vpc-1", "vpce-untold", "kms", json!({}));
        site.endpoint(
            "vpc-1",
            "vpce-unnamed",
            "",
            json!({ "VpcEndpointType": "Interface", "ServiceName": "" }),
        );
    });
    assert_eq!(networks(&result), networks(&with(&|_| {})));
    assert!(out_of_scope(&result, "vpce-theirs")
        .contains("made and manages (AWS reports it as RequesterManaged)"));
    for (id, wanted) in [
        ("vpce-main", "is associated with route table rtb-1main, which the Network does not have (see that table's entry)"),
        ("vpce-res", "is of type Resource; a Network has gateway, interface and gateway load balancer endpoints"),
        ("vpce-lost", "is in subnet subnet-unknown, which the scan does not know as a subnet of this VPC"),
        ("vpce-going", "is in state \"deleting\", not available"),
        ("vpce-untold", "the scan got no type for this VPC endpoint"),
        ("vpce-unnamed", "the scan got no service name for this VPC endpoint"),
    ] {
        let reason = misfit(&result, id);
        assert_eq!(entry(&result, id).resource.kind, "ec2:vpc-endpoint");
        assert!(reason.contains(wanted), "{id}: {reason}");
        assert!(reason.ends_with("VPC vpc-1 is adopted without it."), "{id}: {reason}");
    }
}

/// A network of the Foundation names its pools by the names they have there.
/// It has no field for "enabled": naming one is enough.
#[test]
fn an_endpoint_does_not_change_how_a_network_names_its_pools() {
    let mut site = pooled();
    let before = network(&scan_pooled(&site, &both_ranges()), "main")["ipam"].clone();
    site.endpoint(
        "vpc-1",
        "vpce-s3",
        "s3",
        json!({ "VpcEndpointType": "Gateway", "RouteTableIds": ["rtb-1pria"] }),
    );
    let result = scan_pooled(&site, &both_ranges());
    clean(&result);
    assert!(standalone(&result).is_empty());
    let main = network(&result, "main");
    assert_eq!(main["ipam"], before);
    assert_eq!(main["vpcEndpoints"][0]["externalName"], "vpce-s3");
    assert!(main["vpc"].get("cidr").is_none());
    for range in ["ipv4", "ipv6Ula"] {
        assert!(
            before[range]["poolRef"].is_string() && before[range].get("enabled").is_none(),
            "{before}"
        );
    }
}

/// The five shapes are additions: a network whose VPC has none of them says
/// nothing about any, whichever form it is in.
#[test]
fn a_vpc_with_none_of_the_newer_shapes_says_nothing_of_them() {
    let mut dual_stack = tidy(NatGateways::PerZone);
    dual_stack.dual_stack("1", "2600:1f18:abcd:ef", ZONES);
    let mut listed = uneven(ACCOUNT);
    listed.listed_ipv6("7", "2600:1f18:abcd:ef", &[("puba", 0, true)]);
    for site in [
        tidy(NatGateways::None),
        tidy(NatGateways::Single),
        dual_stack,
        listed,
    ] {
        let result = scan_site(&site);
        clean(&result);
        let written = networks(&result).into_iter().chain(
            standalone(&result)
                .into_iter()
                .map(|own| own.document["spec"].clone()),
        );
        let written: Vec<Value> = written.collect();
        assert_eq!(written.len(), 1);
        let network = &written[0];
        for path in [
            "/vpc/secondaryCidrs",
            "/routeTables/additionalKeys",
            "/routeTables/routes",
            "/routeTables/defaultRoutes",
            "/additionalFlowLogs",
            "/vpcEndpoints",
        ] {
            assert!(network.pointer(path).is_none(), "{path}: {network}");
        }
        let subnets = network["subnets"].as_array().cloned().unwrap_or_default();
        assert!(
            subnets
                .iter()
                .all(|subnet| subnet.get("routeTable").is_none()),
            "{subnets:?}"
        );
    }
}

#[test]
fn pieces_the_package_cannot_hold_are_misfits_one_by_one() {
    let mut site = tidy(NatGateways::Single);
    // The route table of a gateway, and an S3 endpoint that is on it.
    site.route_table("vpc-1", "rtb-edge", "edge", "10.9.0.0/16");
    site.endpoint(
        "vpc-1",
        "vpce-s3",
        "s3",
        json!({ "VpcEndpointType": "Gateway", "RouteTableIds": ["rtb-edge"] }),
    );
    site.add_route(
        "rtb-edge",
        "DestinationPrefixListId",
        "pl-1",
        "GatewayId",
        "vpce-s3",
    );
    // An attachment and a flow log the answers say too little about.
    site.attachments.push(json!({
        "TransitGatewayAttachmentId": "tgw-attach-1", "TransitGatewayId": "tgw-1",
        "VpcId": "vpc-1", "VpcOwnerId": ACCOUNT, "State": "available",
    }));
    site.flow_logs.extend([
        json!({ "FlowLogId": "fl-vpc", "ResourceId": "vpc-1" }),
        json!({ "FlowLogId": "fl-subnet", "ResourceId": "subnet-1puba" }),
        json!({ "FlowLogId": "fl-eni", "ResourceId": "eni-1" }),
    ]);
    // An egress-only gateway on a VPC without IPv6.
    site.egress_only_gateways.push(json!({
        "EgressOnlyInternetGatewayId": "eigw-1",
        "Attachments": [{ "State": "attached", "VpcId": "vpc-1" }],
    }));
    item(&mut site.route_tables, "RouteTableId", "rtb-edge")["Associations"] = json!([{
        "RouteTableAssociationId": "rtbassoc-edge", "RouteTableId": "rtb-edge", "GatewayId": "igw-1", "Main": false,
    }]);
    // An internet gateway attached to nothing.
    site.internet_gateways
        .push(json!({ "InternetGatewayId": "igw-loose", "OwnerId": ACCOUNT, "Attachments": [] }));

    let result = scan_site(&site);
    clean(&result);
    // The VPC itself is adopted exactly as the tidy one is.
    assert_eq!(
        networks(&result),
        networks(&scan_site(&tidy(NatGateways::Single)))
    );

    for (id, kind, wanted) in [
        ("rtb-edge", "ec2:route-table", "this route table is associated with igw-1, and a Network associates its route tables with its own subnets only"),
        ("vpce-s3", "ec2:vpc-endpoint", "is associated with route table rtb-edge, which the Network does not have"),
        ("tgw-attach-1", "ec2:transit-gateway-vpc-attachment", "the scan cannot tell which of the VPC's subnets it is in (none named)"),
        ("fl-vpc", "ec2:flow-log", "the scan got no destination type for this flow log"),
        ("fl-subnet", "ec2:flow-log", "a Network renders a flow log for the whole VPC only"),
        ("eigw-1", "ec2:egress-only-internet-gateway", "the VPC has no IPv6 range"),
        ("rtbassoc-edge", "ec2:route-table-association", "routes gateway igw-1 through route table rtb-edge"),
    ] {
        let reason = misfit(&result, id);
        assert_eq!(entry(&result, id).resource.kind, kind);
        assert!(reason.contains(wanted), "{id}: {reason}");
        assert!(reason.contains("adopted"), "{id} should say the rest is still adopted: {reason}");
    }
    assert!(misfit(&result, "igw-loose").contains("is not attached to any VPC"));
    assert!(out_of_scope(&result, "fl-eni").contains("records eni-1"));
    // The endpoint stands for the route it added.
    assert!(entries(&result, "rtb-edge/pl-1").is_empty());
    assert_eq!(counts(&result), (20, 8, 2));
}

#[test]
fn a_transit_gateway_attachment_is_imported_in_the_subnets_it_is_in() {
    let attachment = |id: &str, gateway: &str, subnets: Value| {
        json!({
            "TransitGatewayAttachmentId": id, "TransitGatewayId": gateway, "VpcId": "vpc-1", "VpcOwnerId": ACCOUNT,
            "State": "available", "SubnetIds": subnets, "Tags": [{ "Key": "Name", "Value": "to-core" }],
        })
    };
    let mut site = tidy(NatGateways::Single);
    // Two of the three private subnets, as AWS lists them, in no order.
    site.attachments.push(attachment(
        "tgw-attach-1",
        "tgw-1",
        json!(["subnet-1pric", "subnet-1pria"]),
    ));
    let result = scan_site(&site);
    clean(&result);
    assert_eq!(
        network(&result, "main")["transitGateway"],
        json!({
            "enabled": true,
            "externalName": "tgw-attach-1",
            "managementPolicies": ["Observe"],
            "config": { "tgwId": "tgw-1" },
            "forProvider": {
                // The subnet resources, which the package names after the
                // Network XR: `<foundation>-<network>-<tier>-<zone>`.
                "subnetIdRefs": [{ "name": "acme-main-private-a" }, { "name": "acme-main-private-c" }],
                "tags": { "Name": "to-core" },
            },
        })
    );
    assert_eq!(
        adopted_at(&result, "tgw-attach-1"),
        "spec.networks[main].transitGateway.externalName"
    );
    assert_eq!(adopted_by(&result, "tgw-attach-1"), "Foundation/acme");
    assert_eq!(counts(&result), (21, 0, 1));
    let read = &result.inventory.network.regions[0].transit_gateway_attachments[0];
    assert_eq!(read.subnet_ids, ["subnet-1pria", "subnet-1pric"]);

    // A Network holds one: the one with the lower id, whatever order AWS
    // lists them in. The other is reported.
    site.attachments.insert(
        0,
        attachment("tgw-attach-2", "tgw-2", json!(["subnet-1prib"])),
    );
    let result = scan_site(&site);
    clean(&result);
    assert_eq!(
        network(&result, "main")["transitGateway"]["externalName"],
        "tgw-attach-1"
    );
    let second = misfit(&result, "tgw-attach-2");
    assert!(
        second.contains("a second transit gateway attachment of VPC vpc-1 (to tgw-2); a Network renders one attachment"),
        "{second}"
    );
    assert!(
        second.ends_with("VPC vpc-1 is adopted without it."),
        "{second}"
    );

    // In a subnet the scan does not know as the VPC's: nothing is guessed,
    // and the next attachment is the one the Network holds.
    site.attachments[1]["SubnetIds"] = json!(["subnet-1pria", "subnet-elsewhere"]);
    let result = scan_site(&site);
    let unknown = misfit(&result, "tgw-attach-1");
    assert!(unknown.contains("cannot tell which of the VPC's subnets it is in (subnet-1pria, subnet-elsewhere named)"), "{unknown}");
    assert_eq!(
        network(&result, "main")["transitGateway"]["externalName"],
        "tgw-attach-2"
    );

    // One that is not there to import: on its way out, or of unknown state.
    for (state, wanted) in [
        (json!("deleting"), "is in state \"deleting\", not available"),
        (Value::Null, "is in state \"\", not available"),
    ] {
        let mut site = tidy(NatGateways::Single);
        let mut leaving = attachment("tgw-attach-1", "tgw-1", json!(["subnet-1pria"]));
        leaving["State"] = state;
        site.attachments.push(leaving);
        let result = scan_site(&site);
        clean(&result);
        assert!(network(&result, "main").get("transitGateway").is_none());
        let reason = misfit(&result, "tgw-attach-1");
        assert!(reason.contains(wanted), "{reason}");
    }

    // In a Network of its own the subnet resources carry the listed names.
    let mut site = uneven(ACCOUNT);
    site.attachments.push(json!({
        "TransitGatewayAttachmentId": "tgw-attach-7", "TransitGatewayId": "tgw-1", "VpcId": "vpc-7",
        "VpcOwnerId": ACCOUNT, "State": "available", "SubnetIds": ["subnet-7prib", "subnet-7puba"],
    }));
    let result = scan_site(&site);
    clean(&result);
    assert_eq!(
        own_network(&result, "apps").document["spec"]["transitGateway"]["forProvider"],
        json!({ "subnetIdRefs": [{ "name": "apps-private-b" }, { "name": "apps-public-a" }], "tags": {} })
    );
    assert_eq!(adopted_by(&result, "tgw-attach-7"), "Network/apps");
    assert_eq!(
        adopted_at(&result, "tgw-attach-7"),
        "spec.transitGateway.externalName"
    );
}

#[test]
fn the_flow_log_of_a_vpc_is_imported_with_where_it_delivers() {
    let flow_logs = |logs: Vec<Value>| {
        let mut site = tidy(NatGateways::Single);
        site.flow_logs = logs;
        let result = scan_site(&site);
        clean(&result);
        result
    };
    let stated = |log: Value| network(&flow_logs(vec![log]), "main")["flowLogs"].clone();

    // To a bucket.
    let to_s3 = json!({
        "FlowLogId": "fl-s3", "ResourceId": "vpc-1", "TrafficType": "REJECT", "LogDestinationType": "s3",
        "LogDestination": "arn:aws:s3:::flow-logs/main", "Tags": [{ "Key": "Name", "Value": "main-flow-logs" }],
    });
    let result = flow_logs(vec![to_s3.clone()]);
    assert_eq!(
        network(&result, "main")["flowLogs"],
        json!({
            "enabled": true,
            "externalName": "fl-s3",
            "managementPolicies": ["Observe"],
            "config": { "destination": "s3", "logDestinationArn": "arn:aws:s3:::flow-logs/main", "trafficType": "REJECT" },
            "forProvider": { "tags": { "Name": "main-flow-logs" } },
        })
    );
    assert_eq!(
        adopted_at(&result, "fl-s3"),
        "spec.networks[main].flowLogs.externalName"
    );
    assert_eq!(counts(&result), (21, 0, 1));

    // To a log group, with the role that writes there.
    let to_logs = json!({
        "FlowLogId": "fl-logs", "ResourceId": "vpc-1", "TrafficType": "ALL", "LogDestinationType": "cloud-watch-logs",
        "LogDestination": "arn:aws:logs:us-east-1:100000000001:log-group:/vpc/main", "LogGroupName": "/vpc/main",
        "DeliverLogsPermissionArn": "arn:aws:iam::100000000001:role/flow-logs",
    });
    assert_eq!(
        stated(to_logs.clone())["config"],
        json!({
            "destination": "cloudwatch",
            "logDestinationArn": "arn:aws:logs:us-east-1:100000000001:log-group:/vpc/main",
            "iamRoleArn": "arn:aws:iam::100000000001:role/flow-logs",
            "trafficType": "ALL",
        })
    );
    // One made by log group name: AWS lists the name and no ARN, and the
    // provider reads it as the ARN of that group.
    let mut by_name = to_logs.clone();
    by_name.as_object_mut().unwrap().remove("LogDestination");
    assert_eq!(
        stated(by_name)["config"]["logDestinationArn"],
        "arn:aws:logs:us-east-1:100000000001:log-group:/vpc/main"
    );

    // To a delivery stream of another account. `config` has no word for that
    // destination, for the roles such a flow log delivers with, or for how
    // often it records: `forProvider` states them, and no destination is
    // named that is not the live one.
    let to_stream = json!({
        "FlowLogId": "fl-stream", "ResourceId": "vpc-1", "TrafficType": "ALL", "LogDestinationType": "kinesis-data-firehose",
        "LogDestination": "arn:aws:firehose:us-east-1:100000000009:deliverystream/flow-logs",
        "DeliverLogsPermissionArn": "arn:aws:iam::100000000001:role/flow-logs-out",
        "DeliverCrossAccountRole": "arn:aws:iam::100000000009:role/flow-logs-in",
        "MaxAggregationInterval": 60, "Tags": [],
    });
    let result = flow_logs(vec![to_stream.clone()]);
    assert_eq!(
        network(&result, "main")["flowLogs"],
        json!({
            "enabled": true,
            "externalName": "fl-stream",
            "managementPolicies": ["Observe"],
            "config": {
                "logDestinationArn": "arn:aws:firehose:us-east-1:100000000009:deliverystream/flow-logs",
                "trafficType": "ALL",
            },
            "forProvider": {
                "logDestinationType": "kinesis-data-firehose",
                "iamRoleArn": "arn:aws:iam::100000000001:role/flow-logs-out",
                "deliverCrossAccountRole": "arn:aws:iam::100000000009:role/flow-logs-in",
                "maxAggregationInterval": 60,
                "tags": {},
            },
        })
    );
    assert_eq!(
        adopted_at(&result, "fl-stream"),
        "spec.networks[main].flowLogs.externalName"
    );
    assert_eq!(counts(&result), (21, 0, 1));
    // The interval is stated for every destination: unstated, the provider
    // takes 600 seconds and plans to replace a flow log that has 60.
    let mut often = to_logs.clone();
    often["MaxAggregationInterval"] = json!(60);
    assert_eq!(
        stated(often)["forProvider"],
        json!({ "maxAggregationInterval": 60, "tags": {} })
    );

    // What a Network's flow log cannot be, each with its reason; the VPC is
    // adopted all the same.
    let odd = |change: &dyn Fn(&mut Value)| {
        let mut log = to_s3.clone();
        change(&mut log);
        let result = flow_logs(vec![log]);
        assert!(network(&result, "main").get("flowLogs").is_none());
        let reason = misfit(&result, "fl-s3").to_string();
        assert!(
            reason.ends_with("VPC vpc-1 is adopted without it."),
            "{reason}"
        );
        reason
    };
    let elsewhere = odd(&|log| log["LogDestinationType"] = json!("carrier-pigeon"));
    assert!(
        elsewhere
            .contains("delivers to \"carrier-pigeon\", which is not a destination the scan knows"),
        "{elsewhere}"
    );
    let nowhere = odd(&|log| {
        log.as_object_mut().unwrap().remove("LogDestination");
    });
    assert!(
        nowhere.contains("the scan got no destination for this flow log"),
        "{nowhere}"
    );
    let traffic = odd(&|log| log["TrafficType"] = json!("SOME"));
    assert!(
        traffic.contains("records traffic type \"SOME\""),
        "{traffic}"
    );

    // The first it can state, by id, is the network's; the others are stated
    // next to it.
    let mut unknown = to_s3.clone();
    unknown["FlowLogId"] = json!("fl-a-pigeon");
    unknown["LogDestinationType"] = json!("carrier-pigeon");
    let result = flow_logs(vec![
        to_stream,
        to_s3.clone(),
        to_logs.clone(),
        unknown.clone(),
    ]);
    assert!(standalone(&result).is_empty());
    let spec = network(&result, "main");
    assert_eq!(spec["flowLogs"]["externalName"], "fl-logs");
    assert_eq!(
        spec["additionalFlowLogs"],
        json!([
            {
                "name": "main-flow-logs",
                "externalName": "fl-s3",
                "managementPolicies": ["Observe"],
                "config": { "destination": "s3", "logDestinationArn": "arn:aws:s3:::flow-logs/main", "trafficType": "REJECT" },
                "forProvider": { "tags": { "Name": "main-flow-logs" } },
            },
            {
                "name": "fl-stream",
                "externalName": "fl-stream",
                "managementPolicies": ["Observe"],
                "config": {
                    "destination": "kinesis-data-firehose",
                    "logDestinationArn": "arn:aws:firehose:us-east-1:100000000009:deliverystream/flow-logs",
                    "iamRoleArn": "arn:aws:iam::100000000001:role/flow-logs-out",
                    "trafficType": "ALL",
                },
                "forProvider": {
                    "deliverCrossAccountRole": "arn:aws:iam::100000000009:role/flow-logs-in",
                    "maxAggregationInterval": 60,
                    "tags": {},
                },
            },
        ])
    );
    assert!(misfit(&result, "fl-a-pigeon").contains("carrier-pigeon"));
    assert_eq!(
        adopted_at(&result, "fl-s3"),
        "spec.networks[main].additionalFlowLogs[main-flow-logs].externalName"
    );
    assert_eq!(adopted_by(&result, "fl-stream"), "Foundation/acme");
    assert_eq!(counts(&result), (23, 1, 1));

    // Two with one name, and one that cannot be stated: names stay apart, and
    // what cannot be stated does not count.
    let mut twin = to_s3.clone();
    twin["FlowLogId"] = json!("fl-s3-twin");
    let result = flow_logs(vec![to_logs, to_s3.clone(), twin]);
    let spec = network(&result, "main");
    let names: Vec<&Value> = spec["additionalFlowLogs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|log| &log["name"])
        .collect();
    assert_eq!(names[0], "main-flow-logs");
    assert_ne!(names[0], names[1]);
    let result = flow_logs(vec![to_s3, unknown]);
    let spec = network(&result, "main");
    assert_eq!(spec["flowLogs"]["externalName"], "fl-s3");
    assert!(spec.get("additionalFlowLogs").is_none());
}

#[test]
fn the_main_route_table_is_adopted_when_the_layout_uses_it() {
    let mut site = tidy(NatGateways::None);
    // Public subnets associated, explicitly, with the main route table.
    site.add_route(
        "rtb-1main",
        "DestinationCidrBlock",
        "0.0.0.0/0",
        "GatewayId",
        "igw-1",
    );
    for zone in ZONES {
        site.associate(&format!("subnet-1pub{zone}"), "rtb-1main");
    }
    site.route_tables
        .retain(|table| table["RouteTableId"] != "rtb-1pub");
    let result = scan_site(&site);
    clean(&result);
    assert_eq!(
        network(&result, "main")["routeTables"]["externalNames"]["public"],
        "rtb-1main"
    );
    assert_eq!(counts(&result), (18, 0, 0));
}

// ---------------------------------------------------------------------------
// Default VPCs, sharing, accounts
// ---------------------------------------------------------------------------

#[test]
fn a_default_vpc_is_out_of_scope_and_its_pieces_are_not_read_for_it_alone() {
    // Only the VPCs and the elastic IPs, which are in no VPC, have an answer:
    // any other read would show up as unread.
    let mut alone = site();
    alone.default_vpc("d");
    let mut aws = lone_account();
    aws.answer(
        AwsCall::new("ec2", "describe-vpcs")
            .account(ACCOUNT)
            .region(REGION),
        json!({ "Vpcs": alone.vpcs }),
    );
    aws.answer(
        AwsCall::new("ec2", "describe-addresses")
            .account(ACCOUNT)
            .region(REGION),
        json!({ "Addresses": [] }),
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
    mixed
        .endpoints
        .push(json!({ "VpcEndpointId": "vpce-d", "VpcId": "vpc-d", "OwnerId": ACCOUNT }));
    let result = scan_site(&mixed);
    clean(&result);
    assert_eq!(networks(&result).len(), 1);
    for id in [
        "subnet-da",
        "subnet-db",
        "subnet-dc",
        "rtb-dmain",
        "igw-d",
        "vpce-d",
    ] {
        assert!(
            out_of_scope(&result, id).contains("belongs to the default VPC vpc-d"),
            "{id}"
        );
    }
    // 18 adopted; the default VPC with 3 subnets, route table, gateway, endpoint; the other main route table.
    assert_eq!(counts(&result), (18, 0, 8));
}

#[test]
fn a_region_without_vpcs_reads_only_its_elastic_ips_and_reports_nothing() {
    // An empty list, and an answer with no list at all, both mean no VPCs.
    for answer in [json!({ "Vpcs": [] }), json!({})] {
        let mut aws = lone_account();
        aws.answer(
            AwsCall::new("ec2", "describe-vpcs")
                .account(ACCOUNT)
                .region(REGION),
            answer,
        );
        aws.answer(
            AwsCall::new("ec2", "describe-addresses")
                .account(ACCOUNT)
                .region(REGION),
            json!({}),
        );
        let result = scan(&aws, &options(&[REGION])).unwrap();
        clean(&result);
        assert_eq!(counts(&result), (0, 0, 0));
        assert!(networks(&result).is_empty());
        assert_eq!(result.inventory.network.regions.len(), 1);
        assert!(!result.inventory.network.regions[0].pieces_read);
    }
}

/// Management account 100000000001; `owner` and `guest` in one unit; `stray`,
/// which is not a Foundation account.
fn small_org() -> MemoryAws {
    let mut org = OrgBuilder::new("o-test", ACCOUNT);
    let root = org.root();
    let unit = org.unit(&root, "ou-work", "Workloads");
    org.account(
        &unit,
        "200000000002",
        "Owner",
        "owner@example.com",
        "ACTIVE",
    );
    org.account(
        &unit,
        "300000000003",
        "Guest",
        "guest@example.com",
        "ACTIVE",
    );
    // Without an e-mail address, which AWS did not give, Stray cannot be in
    // the Foundation.
    org.account(&root, "400000000004", "Stray", "", "ACTIVE");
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
    for site in [
        &owner,
        &guest,
        &management,
        &Site::new("400000000004", REGION),
    ] {
        site.install(&mut aws);
    }
    let result = scan(&aws, &options(&[REGION])).unwrap();
    clean(&result);

    for id in [
        "vpc-1",
        "subnet-1pria",
        "subnet-1prib",
        "subnet-1pric",
        "tgw-attach-1",
    ] {
        assert_eq!(
            entry(&result, id).resource.account.as_deref(),
            Some("200000000002"),
            "{id}"
        );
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
    for (account, tag) in [
        (ACCOUNT, "0abc0001"),
        ("200000000002", "0abc0002"),
        ("300000000003", "0abc0003"),
        ("400000000004", "0abc0004"),
    ] {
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
        .map(|network| {
            (
                network["name"].as_str().unwrap(),
                network["account"].as_str(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("main", None),
            ("main-bc0002", Some("owner")),
            ("main-bc0003", Some("guest"))
        ]
    );

    let reason = misfit(&result, "vpc-0abc0004");
    assert_eq!(
        reason,
        "is in account 400000000004, which is not one of the Foundation's accounts, so no generated Network can reach it"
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
        (
            "0abc0006",
            "a-very-long-name-that-goes-on-and-on-and-on-and-on-and-on-and-on-and-on",
        ),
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
fn every_resource_states_its_own_tags_whole() {
    let mut site = tidy(NatGateways::Single);
    site.dual_stack("1", "2600:1f18:abcd:ef", ZONES);
    site.tag_everything("env", "prod");
    // Tags nobody can state: AWS's own, and the provider's.
    site.tag_everything("aws:cloudformation:stack-name", "network");
    for key in [
        "crossplane-kind",
        "crossplane-name",
        "crossplane-namespace",
        "crossplane-providerconfig",
        "crossplane-providerconfig-kind",
    ] {
        site.tag_everything(key, "left by a provider");
    }
    // Tags the package would stamp are the resource's like any other.
    site.tag_everything("hops.ops.com.ai/managed", "true");
    // On the VPC only; an empty value; a tag one subnet lacks.
    item(&mut site.vpcs, "VpcId", "vpc-1")["Tags"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({ "Key": "owner", "Value": "platform" }),
            json!({ "Key": "empty", "Value": "" }),
        ]);
    item(&mut site.subnets, "SubnetId", "subnet-1pria")["Tags"]
        .as_array_mut()
        .unwrap()
        .retain(|tag| tag["Key"] != "env");
    // A route table without any tag at all.
    item(&mut site.route_tables, "RouteTableId", "rtb-1prib")["Tags"] = json!([]);
    let result = scan_site(&site);
    clean(&result);
    let network = network(&result, "main");

    let all =
        |name: &str| json!({ "Name": name, "env": "prod", "hops.ops.com.ai/managed": "true" });
    assert_eq!(
        network["vpc"]["forProvider"]["tags"],
        json!({ "Name": "main", "env": "prod", "hops.ops.com.ai/managed": "true", "owner": "platform", "empty": "" })
    );
    let subnets = &network["subnetLayout"]["forProvider"];
    assert_eq!(subnets["public-a"]["tags"], all("main-public-a"));
    assert_eq!(
        subnets["private-a"]["tags"],
        json!({ "Name": "main-private-a", "hops.ops.com.ai/managed": "true" })
    );
    assert_eq!(
        network["internetGateway"]["forProvider"]["tags"],
        all("main")
    );
    // `dual_stack` gives the egress-only gateway no name.
    assert_eq!(
        network["egressOnlyInternetGateway"]["forProvider"]["tags"],
        json!({ "env": "prod", "hops.ops.com.ai/managed": "true" })
    );
    let tables = &network["routeTables"]["forProvider"];
    assert_eq!(tables["public"]["tags"], all("main-public"));
    assert_eq!(tables["private-a"]["tags"], all("main-private-rt-a"));
    // None is said as none: left out, the package would render its own.
    assert_eq!(tables["private-b"], json!({ "tags": {} }));
    assert_eq!(
        network["nat"]["forProvider"]["a"]["tags"],
        all("main-nat-a")
    );
    assert_eq!(
        network["nat"]["eipForProvider"]["a"]["tags"],
        all("main-nat-a-eip")
    );
    // Nothing is said for the network as a whole: no resource is left to take it.
    assert!(network.get("tags").is_none());
}

/// An elastic IP's tags and domain come from a read nothing else hangs on.
/// When it fails the VPC is adopted all the same, and nothing is stated for
/// the address: not its tags as none, not its domain.
#[test]
fn an_elastic_ip_the_scan_could_not_read_states_nothing_for_itself() {
    let site = tidy(NatGateways::Single);
    let result = scan_site(&site);
    clean(&result);
    let address = &result.inventory.network.regions[0]
        .addresses
        .as_ref()
        .unwrap()[0];
    assert_eq!(
        (address.allocation_id.as_str(), address.domain.as_str()),
        ("eipalloc-1a", "vpc")
    );
    assert_eq!(
        entry(&result, "eipalloc-1a").resource.name.as_deref(),
        Some("main-nat-a-eip")
    );
    assert_eq!(
        network(&result, "main")["nat"]["eipForProvider"],
        json!({ "a": { "domain": "vpc", "tags": { "Name": "main-nat-a-eip" } } })
    );

    // The addresses cannot be read: noted, and nothing else changes.
    let mut aws = lone_account();
    site.install(&mut aws);
    let call = AwsCall::new("ec2", "describe-addresses")
        .account(ACCOUNT)
        .region(REGION);
    aws.fail(call, "UnauthorizedOperation", "You are not authorized.");
    let result = scan(&aws, &options(&[REGION])).unwrap();
    let noted = unread(&result);
    assert_eq!(noted.len(), 1, "{noted:?}");
    assert!(
        noted[0].call.starts_with("ec2 describe-addresses"),
        "{noted:?}"
    );
    assert!(result.inventory.network.regions[0].addresses.is_none());
    assert_eq!(counts(&result), (20, 0, 1));
    assert!(matches!(
        entry(&result, "eipalloc-1a").disposition,
        Disposition::Adopted { .. }
    ));
    assert_eq!(entry(&result, "eipalloc-1a").resource.name, None);
    let nat = network(&result, "main")["nat"].clone();
    assert_eq!(nat["eipExternalNames"], json!({ "a": "eipalloc-1a" }));
    assert!(nat.get("eipForProvider").is_none(), "{nat}");
    // The NAT gateway itself was read.
    assert_eq!(
        nat["forProvider"]["a"]["tags"],
        json!({ "Name": "main-nat-a" })
    );

    // An address the answer does not list, beside one it does.
    let mut site = tidy(NatGateways::PerZone);
    site.addresses
        .retain(|address| address["AllocationId"] != "eipalloc-1b");
    let nat = network(&scan_site(&site), "main")["nat"].clone();
    assert_eq!(nat["eipExternalNames"].as_object().unwrap().len(), 3);
    let stated: Vec<&String> = nat["eipForProvider"].as_object().unwrap().keys().collect();
    assert_eq!(stated, ["a", "c"]);
}

// ---------------------------------------------------------------------------
// Reads that fail, answers that are thin
// ---------------------------------------------------------------------------

#[test]
fn a_denied_read_makes_the_vpc_a_misfit_instead_of_a_guess() {
    let site = tidy(NatGateways::Single);
    let call = |operation: &str| {
        AwsCall::new("ec2", operation)
            .account(ACCOUNT)
            .region(REGION)
    };

    let mut aws = lone_account();
    site.install(&mut aws);
    aws.fail(
        call("describe-route-tables"),
        "UnauthorizedOperation",
        "You are not authorized.",
    );
    let result = scan(&aws, &options(&[REGION])).unwrap();
    assert!(unread(&result)
        .iter()
        .any(|unread| unread.call.contains("describe-route-tables")));
    assert!(networks(&result).is_empty());
    let reason = misfit(&result, "vpc-1");
    assert!(
        reason.contains("could not read everything in us-east-1 (describe-route-tables)"),
        "{reason}"
    );
    assert!(misfit(&result, "subnet-1puba").contains("its VPC vpc-1 does not fit"));

    // Without the DNS attributes the VPC cannot be called exact.
    let mut aws = lone_account();
    site.install(&mut aws);
    aws.fail(
        call("describe-vpc-attribute")
            .arg("--vpc-id", "vpc-1")
            .arg("--attribute", "enableDnsHostnames"),
        "UnauthorizedOperation",
        "You are not authorized.",
    );
    let result = scan(&aws, &options(&[REGION])).unwrap();
    assert_eq!(unread(&result).len(), 1);
    assert!(misfit(&result, "vpc-1").contains("could not read its DNS settings"));

    // Without the VPC list nothing is known, and nothing is claimed.
    let mut aws = lone_account();
    aws.fail(
        call("describe-vpcs"),
        "UnauthorizedOperation",
        "You are not authorized.",
    );
    let result = scan(&aws, &options(&[REGION])).unwrap();
    assert_eq!(unread(&result).len(), 1);
    assert_eq!(counts(&result), (0, 0, 0));
    assert!(result.inventory.network.regions.is_empty());
}

#[test]
fn thin_and_odd_answers_do_not_crash_the_scan() {
    let mut site = site();
    site.vpcs.push(json!({ "VpcId": "vpc-thin" }));
    site.subnets
        .push(json!({ "SubnetId": "subnet-thin", "VpcId": "vpc-thin" }));
    site.route_tables.push(json!({ "RouteTableId": "rtb-thin", "VpcId": "vpc-thin", "Routes": [{}], "Associations": [{}] }));
    site.nat_gateways
        .push(json!({ "NatGatewayId": "nat-thin", "VpcId": "vpc-thin" }));
    // A subnet whose VPC is not in the list, and an item without its id.
    site.subnets
        .push(json!({ "SubnetId": "subnet-lost", "VpcId": "vpc-gone", "OwnerId": ACCOUNT }));
    site.internet_gateways
        .push(json!({ "Attachments": "not a list" }));
    let result = scan_site(&site);
    assert!(errors(&result).is_empty(), "{:?}", errors(&result));

    // No DNS answers were given for it, and one list was not fully readable.
    assert!(unread(&result)
        .iter()
        .any(|unread| unread.code == "UnexpectedShape"));
    assert!(misfit(&result, "vpc-thin").contains("could not read everything"));
    assert!(misfit(&result, "subnet-thin").contains("its VPC vpc-thin does not fit"));
    assert!(misfit(&result, "nat-thin").contains("its VPC vpc-thin does not fit"));
    assert!(misfit(&result, "subnet-lost")
        .contains("belongs to vpc-gone, which is not in a VPC account 100000000001 owns"));
}

// ---------------------------------------------------------------------------
// Ranges from IPAM pools
// ---------------------------------------------------------------------------

/// The account that owns the demo IPAM (`ipam::demo`), and three of its pools
/// whose locale is us-east-1: the regional IPv4 pool, its nameless child, the
/// private IPv6 pool and the public IPv6 pool.
const NETWORK: &str = "444444444444";
const USE1: &str = "ipam-pool-0a1b2c3d4e5f6a7bb";
const USE1_CHILD: &str = "ipam-pool-0a1b2c3d4e5f6a7bd";
const ULA_USE1: &str = "ipam-pool-0a1b2c3d4e5f6a7bf";
const PUBLIC_V6: &str = "ipam-pool-0a1b2c3d4e5f6a7b4";
/// Its resource planning pools in us-east-1, for the VPCs "checkout" and
/// "billing".
const CHECKOUT_V4: &str = "ipam-pool-0a1b2c3d4e5f6a7b6";
const CHECKOUT_V6: &str = "ipam-pool-0a1b2c3d4e5f6a7b7";
const BILLING_V4: &str = "ipam-pool-0a1b2c3d4e5f6a7b8";
const BILLING_V6: &str = "ipam-pool-0a1b2c3d4e5f6a7b9";
const PLANNING: [&str; 4] = [CHECKOUT_V4, CHECKOUT_V6, BILLING_V4, BILLING_V6];

/// An organization whose Network account owns the demo IPAM. Calls nobody
/// answered fail, so a read made in the wrong place shows.
fn ipam_org() -> MemoryAws {
    let mut org = OrgBuilder::new("o-test", ACCOUNT);
    let root = org.root();
    let unit = org.unit(&root, "ou-infra", "Infrastructure");
    org.account(&unit, NETWORK, "Network", "network@example.com", "ACTIVE");
    let mut aws = org.build();
    ipam::demo(&mut aws);
    aws.quiet = false;
    // The management account has no VPCs.
    site().install(&mut aws);
    aws
}

fn allocations_of(pool: &str) -> AwsCall {
    AwsCall::new("ec2", "get-ipam-pool-allocations")
        .account(NETWORK)
        .region(REGION)
        .arg("--ipam-pool-id", pool)
}

/// What a pool says it gave to a VPC or subnet of the Network account.
fn given(kind: &str, id: &str, cidr: &str) -> Value {
    json!({
        "Cidr": cidr,
        "IpamPoolAllocationId": format!("ipam-pool-alloc-{id}"),
        "ResourceId": id,
        "ResourceType": kind,
        "ResourceRegion": REGION,
        "ResourceOwner": NETWORK,
    })
}

/// Says what each pool gave out; the pools not named gave out nothing.
fn give(aws: &mut MemoryAws, gave: &[(&str, Vec<Value>)]) {
    for pool in [USE1, USE1_CHILD, ULA_USE1, PUBLIC_V6]
        .into_iter()
        .chain(PLANNING)
    {
        let allocations = gave
            .iter()
            .find(|(id, _)| *id == pool)
            .map(|(_, list)| list.clone())
            .unwrap_or_default();
        aws.answer(
            allocations_of(pool),
            json!({ "IpamPoolAllocations": allocations }),
        );
    }
}

/// `vpc-1` in the Network account, laid out the way a Network lays out a VPC
/// with a private IPv6 range: 10.0.0.0/16 and fd7a:c3e0:1210:1200::/56.
fn pooled() -> Site {
    let mut site = Site::new(NETWORK, REGION);
    site.layout("1", "main", "10.0.0.0/16", ZONES, NatGateways::Single);
    site.ipv6("1", "fd7a:c3e0:1210:12", ZONES, Ipv6Range::PrivatePool);
    site
}

fn both_ranges() -> Vec<(&'static str, Vec<Value>)> {
    vec![
        (USE1, vec![given("vpc", "vpc-1", "10.0.0.0/16")]),
        (
            ULA_USE1,
            vec![given("vpc", "vpc-1", "fd7a:c3e0:1210:1200::/56")],
        ),
    ]
}

fn scan_pooled(site: &Site, gave: &[(&str, Vec<Value>)]) -> ScanResult {
    let mut aws = ipam_org();
    site.install(&mut aws);
    give(&mut aws, gave);
    scan(&aws, &only(&["ipam", "network"], &[REGION])).unwrap()
}

#[test]
fn ranges_from_ipam_pools_are_written_as_the_pool_and_a_length() {
    let result = scan_pooled(&pooled(), &both_ranges());
    clean(&result);
    let network = network(&result, "main");
    assert_eq!(network["account"], "network");
    assert_eq!(
        network["ipam"],
        json!({
            "ipv4": { "poolRef": "use1", "netmaskLength": 16 },
            "ipv6Ula": { "poolRef": "ula-use1", "netmaskLength": 56 },
        })
    );
    // Neither range is written out, and nothing says "Amazon-provided".
    assert_eq!(
        shape(&network["vpc"]),
        json!({ "externalName": "vpc-1", "managementPolicies": ["Observe"] })
    );
    // The subnets' ranges are computed from the VPC's, so no pool is named for them.
    assert_eq!(
        shape(&network["subnetLayout"]),
        json!({
            "availabilityZones": ["a", "b", "c"],
            "public": { "enabled": true, "netmaskLength": 24 },
            "private": { "enabled": true, "netmaskLength": 20 },
            "externalNames": {
                "public-a": "subnet-1puba", "public-b": "subnet-1pubb", "public-c": "subnet-1pubc",
                "private-a": "subnet-1pria", "private-b": "subnet-1prib", "private-c": "subnet-1pric",
            },
            "managementPolicies": ["Observe"],
        })
    );
    assert_eq!(
        network["egressOnlyInternetGateway"]["externalName"],
        "eigw-1"
    );
    // 20 as for any tidy VPC with one NAT gateway, plus the egress-only gateway.
    assert_eq!(counts(&result), (21, 0, 1));

    // Asked in the account that owns the IPAM and in each pool's locale, and
    // only for pools of a region with a VPC to map: the global pools have no
    // locale, and the Ireland pool is not in us-east-1.
    let read: Vec<(&str, &str, &str)> = result
        .inventory
        .network
        .pool_allocations
        .iter()
        .map(|pool| {
            (
                pool.pool_id.as_str(),
                pool.account.as_str(),
                pool.region.as_str(),
            )
        })
        .collect();
    let mut wanted = vec![
        (USE1, NETWORK, REGION),
        (USE1_CHILD, NETWORK, REGION),
        (ULA_USE1, NETWORK, REGION),
        (PUBLIC_V6, NETWORK, REGION),
    ];
    wanted.extend(PLANNING.map(|pool| (pool, NETWORK, REGION)));
    let mut found = read.clone();
    found.sort();
    wanted.sort();
    assert_eq!(found, wanted);
}

#[test]
fn a_pool_the_foundation_does_not_hold_is_named_by_its_id() {
    // The Foundation's IPAM cannot take a pool whose CIDRs it could not read.
    let mut aws = ipam_org();
    pooled().install(&mut aws);
    give(&mut aws, &both_ranges());
    aws.fail(
        AwsCall::new("ec2", "get-ipam-pool-cidrs")
            .account(NETWORK)
            .region(REGION)
            .arg("--ipam-pool-id", ULA_USE1),
        "UnauthorizedOperation",
        "You are not authorized.",
    );
    let result = scan(&aws, &only(&["ipam", "network"], &[REGION])).unwrap();
    clean(&result);
    assert_eq!(
        network(&result, "main")["ipam"],
        json!({
            "ipv4": { "poolRef": "use1", "netmaskLength": 16 },
            "ipv6Ula": { "poolId": ULA_USE1, "netmaskLength": 56 },
        })
    );
}

#[test]
fn only_the_range_a_pool_lists_for_this_vpc_counts_as_from_that_pool() {
    let ipam = |gave: Vec<Value>| {
        let mut site = Site::new(NETWORK, REGION);
        site.layout("1", "main", "10.0.0.0/16", ZONES, NatGateways::None);
        let result = scan_pooled(&site, &[(USE1, gave)]);
        clean(&result);
        network(&result, "main")
    };
    let written_out = json!({ "cidr": "10.0.0.0/16", "externalName": "vpc-1", "managementPolicies": ["Observe"] });

    // Nothing listed: the range is written out, as for any VPC.
    let network = ipam(vec![]);
    assert!(network.get("ipam").is_none());
    assert_eq!(shape(&network["vpc"]), written_out);

    // Another VPC, another range, another region, another account, another kind of holder.
    let other = |key: &str, value: &str| {
        let mut allocation = given("vpc", "vpc-1", "10.0.0.0/16");
        allocation[key] = json!(value);
        allocation
    };
    for allocation in [
        other("ResourceId", "vpc-2"),
        other("Cidr", "10.0.0.0/17"),
        other("ResourceRegion", "eu-west-1"),
        other("ResourceOwner", "100000000001"),
        other("ResourceType", "custom"),
        other("ResourceType", "subnet"),
    ] {
        let network = ipam(vec![allocation.clone()]);
        assert!(network.get("ipam").is_none(), "{allocation}");
        assert_eq!(shape(&network["vpc"]), written_out, "{allocation}");
    }

    // An answer that leaves region and owner out still names the VPC and its range.
    let mut thin = given("vpc", "vpc-1", "10.0.0.0/16");
    thin.as_object_mut()
        .unwrap()
        .retain(|key, _| !matches!(key.as_str(), "ResourceRegion" | "ResourceOwner"));
    assert_eq!(
        ipam(vec![thin])["ipam"],
        json!({ "ipv4": { "poolRef": "use1", "netmaskLength": 16 } })
    );

    // Odd items are passed over.
    let network = ipam(vec![
        json!("junk"),
        json!({ "ResourceType": "vpc" }),
        json!({ "Cidr": 5, "ResourceId": [] }),
    ]);
    assert!(network.get("ipam").is_none());
}

#[test]
fn without_ipam_scanned_no_pool_is_guessed() {
    let mut aws = ipam_org();
    let mut site = pooled();
    // A second VPC with only its IPv4 range from a pool.
    site.layout("2", "plain", "10.5.0.0/16", ZONES, NatGateways::None);
    site.install(&mut aws);
    let mut gave = both_ranges();
    gave[0].1.push(given("vpc", "vpc-2", "10.5.0.0/16"));
    give(&mut aws, &gave);

    // With IPAM both name their pools.
    let result = scan(&aws, &only(&["ipam", "network"], &[REGION])).unwrap();
    assert_eq!(
        network(&result, "plain")["ipam"],
        json!({ "ipv4": { "poolRef": "use1", "netmaskLength": 16 } })
    );
    assert!(network(&result, "main").get("ipam").is_some());

    // Without it nothing was read about pools, and nothing is said about them.
    let result = scan(&aws, &options(&[REGION])).unwrap();
    clean(&result);
    assert!(!result.inventory.network.ipam_scanned);
    assert!(result.inventory.network.pool_allocations.is_empty());
    let reason = misfit(&result, "vpc-1");
    assert_eq!(
        reason,
        "its IPv6 range fd7a:c3e0:1210:1200::/56 comes from an IPAM pool, and which pool is unknown because IPAM was not scanned (--only left it out); a Network names the pool it takes its range from"
    );
    assert!(misfit(&result, "subnet-1pria").contains("its VPC vpc-1 does not fit"));
    // EC2 never says where an IPv4 range came from: it is written out.
    let plain = network(&result, "plain");
    assert!(plain.get("ipam").is_none());
    assert_eq!(plain["vpc"]["cidr"], "10.5.0.0/16");
}

#[test]
fn an_ipam_ipv6_range_the_scan_cannot_place_is_a_misfit() {
    let ipv4 = (USE1, vec![given("vpc", "vpc-1", "10.0.0.0/16")]);

    // No pool of the IPAM that was read lists the range.
    let result = scan_pooled(&pooled(), &[ipv4.clone()]);
    clean(&result);
    assert!(networks(&result).is_empty());
    let reason = misfit(&result, "vpc-1");
    assert!(
        reason.contains("no IPAM pool this scan read lists it, so the pool belongs to an IPAM outside the scan (owned by an account, or homed in a region, that was not scanned)"),
        "{reason}"
    );

    // The pool that might list it could not be asked.
    let mut aws = ipam_org();
    pooled().install(&mut aws);
    give(&mut aws, &[ipv4.clone()]);
    aws.fail(
        allocations_of(ULA_USE1),
        "UnauthorizedOperation",
        "You are not authorized.",
    );
    let result = scan(&aws, &only(&["ipam", "network"], &[REGION])).unwrap();
    let unread = unread(&result);
    assert_eq!(unread.len(), 1, "{unread:?}");
    assert!(
        unread[0].call.contains("get-ipam-pool-allocations") && unread[0].call.contains(ULA_USE1)
    );
    let reason = misfit(&result, "vpc-1");
    assert!(
        reason.contains(&format!(
            "the scan could not read what {ULA_USE1} gave out, so it cannot tell which pool"
        )),
        "{reason}"
    );
}

#[test]
fn a_layout_with_a_public_ipv6_pool_is_a_network_of_the_foundation() {
    // Only the form decides where a VPC is written. The Foundation passes
    // ipam.ipv6Gua on as it is: by id, and with `enabled`, since it finds no
    // public pool by name. The IPv4 pool beside it is named.
    let mut site = Site::new(NETWORK, REGION);
    site.layout("1", "main", "10.0.0.0/16", &["a", "b"], NatGateways::Single);
    site.ipv6("1", "2600:1f28:3d:c1", &["a", "b"], Ipv6Range::PublicPool);
    let gave = [
        (USE1, vec![given("vpc", "vpc-1", "10.0.0.0/16")]),
        (
            PUBLIC_V6,
            vec![given("vpc", "vpc-1", "2600:1f28:3d:c100::/56")],
        ),
    ];
    let result = scan_pooled(&site, &gave);
    clean(&result);
    assert!(standalone(&result).is_empty());
    assert_eq!(
        shape(&network(&result, "main")),
        json!({
            "name": "main",
            "account": "network",
            "region": "us-east-1",
            "managementPolicies": ["Observe"],
            "ipam": {
                "ipv4": { "poolRef": "use1", "netmaskLength": 16 },
                "ipv6Gua": { "enabled": true, "poolId": PUBLIC_V6, "netmaskLength": 56 },
            },
            "vpc": { "externalName": "vpc-1", "managementPolicies": ["Observe"] },
            "subnetLayout": {
                "availabilityZones": ["a", "b"],
                "public": { "enabled": true, "netmaskLength": 24 },
                "private": { "enabled": true, "netmaskLength": 20 },
                "externalNames": {
                    "public-a": "subnet-1puba", "public-b": "subnet-1pubb",
                    "private-a": "subnet-1pria", "private-b": "subnet-1prib",
                },
                "managementPolicies": ["Observe"],
            },
            "internetGateway": { "externalName": "igw-1", "managementPolicies": ["Observe"] },
            "egressOnlyInternetGateway": { "externalName": "eigw-1", "managementPolicies": ["Observe"] },
            "routeTables": {
                "externalNames": { "public": "rtb-1pub", "private-a": "rtb-1pria", "private-b": "rtb-1prib" },
                "associationExternalNames": {
                    "public-a": "rtbassoc-1puba", "public-b": "rtbassoc-1pubb",
                    "private-a": "rtbassoc-1pria", "private-b": "rtbassoc-1prib",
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
        })
    );
    // 1 VPC, 4 subnets, 3 route tables, 4 associations, 2 gateways, NAT, elastic IP.
    assert_eq!(counts(&result), (16, 0, 1));
    for (id, path) in [
        ("vpc-1", "spec.networks[main].vpc.externalName"),
        (
            "subnet-1prib",
            "spec.networks[main].subnetLayout.externalNames.private-b",
        ),
        (
            "rtbassoc-1puba",
            "spec.networks[main].routeTables.associationExternalNames.public-a",
        ),
        (
            "eigw-1",
            "spec.networks[main].egressOnlyInternetGateway.externalName",
        ),
    ] {
        assert_eq!(adopted_by(&result, id), "Foundation/acme", "{id}");
        assert_eq!(adopted_at(&result, id), path, "{id}");
    }

    // The subnets are numbered as for an Amazon-provided range; numbered as
    // for a private one, only a list can say them, and a list is a Network of
    // its own.
    for zone in ["a", "b"] {
        let subnet = item(&mut site.subnets, "SubnetId", &format!("subnet-1pub{zone}"));
        subnet["Ipv6CidrBlockAssociationSet"] = json!([]);
        subnet["AssignIpv6AddressOnCreation"] = json!(false);
    }
    let result = scan_pooled(&site, &gave);
    clean(&result);
    assert!(networks(&result).is_empty());
    let spec = &own_network(&result, "main").document["spec"];
    assert!(spec.get("subnetLayout").is_none());
    assert_eq!(
        spec["ipam"],
        json!({ "ipv6Gua": { "enabled": true, "poolId": PUBLIC_V6, "netmaskLength": 56 } })
    );
    assert_eq!(spec["vpc"]["cidr"], "10.0.0.0/16");
    assert_eq!(spec["subnets"][0].get("ipv6"), None);
    // A public pool's /64 goes where an Amazon-provided one does.
    assert_eq!(
        spec["subnets"][2]["ipv6"],
        json!({ "amazonProvidedCidr": "2600:1f28:3d:c102::/64", "assignAddressOnCreation": true })
    );
}

#[test]
fn a_private_ipv6_range_gives_only_the_private_subnets_a_range() {
    // Off that layout, the VPC is a Network of its own that lists its subnets.
    let listed = |bend: &dyn Fn(&mut Site)| {
        let mut site = pooled();
        bend(&mut site);
        let result = scan_pooled(&site, &both_ranges());
        clean(&result);
        assert!(networks(&result).is_empty());
        let spec = own_network(&result, "main").document["spec"].clone();
        assert_eq!(
            spec["ipam"],
            json!({ "ipv6Ula": { "enabled": true, "poolId": ULA_USE1, "netmaskLength": 56 } })
        );
        // public a, b, c, then private a, b, c.
        spec["subnets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|subnet| subnet.get("ipv6").cloned())
            .collect::<Vec<_>>()
    };
    let block = |cidr: &str| json!([{ "Ipv6CidrBlock": cidr, "Ipv6CidrBlockState": { "State": "associated" } }]);
    let ula = |cidr: &str, assign: bool| {
        Some(json!({ "ulaCidr": cidr, "assignAddressOnCreation": assign }))
    };

    // Laid out as for an Amazon-provided range: a public subnet has a /64.
    let public = listed(&|site| {
        let subnet = item(&mut site.subnets, "SubnetId", "subnet-1puba");
        subnet["Ipv6CidrBlockAssociationSet"] = block("fd7a:c3e0:1210:1203::/64");
        subnet["AssignIpv6AddressOnCreation"] = json!(true);
    });
    assert_eq!(
        public,
        [
            ula("fd7a:c3e0:1210:1203::/64", true),
            None,
            None,
            ula("fd7a:c3e0:1210:1200::/64", true),
            ula("fd7a:c3e0:1210:1201::/64", true),
            ula("fd7a:c3e0:1210:1202::/64", true),
        ]
    );

    // Private subnets are numbered from 0 in the layout; b is not number 4.
    let moved = listed(&|site| {
        item(&mut site.subnets, "SubnetId", "subnet-1prib")["Ipv6CidrBlockAssociationSet"] =
            block("fd7a:c3e0:1210:1204::/64");
    });
    assert_eq!(moved[4], ula("fd7a:c3e0:1210:1204::/64", true));

    let unassigned = listed(&|site| {
        let subnet = item(&mut site.subnets, "SubnetId", "subnet-1pric");
        subnet["Ipv6CidrBlockAssociationSet"] = block("fd7a:c3e0:1210:1205::/64");
        subnet["AssignIpv6AddressOnCreation"] = json!(false);
    });
    assert_eq!(unassigned[5], ula("fd7a:c3e0:1210:1205::/64", false));

    // The egress-only gateway belongs to any IPv6 range; a route table that
    // does not use it says so.
    let mut site = pooled();
    drop_ipv6_default(&mut site, "rtb-1pria");
    let result = scan_pooled(&site, &both_ranges());
    clean(&result);
    assert_eq!(
        network(&result, "main")["routeTables"]["defaultRoutes"],
        json!({ "private-a": false })
    );
}

/// [`pooled`], with every subnet's ranges taken from pools instead of computed:
/// IPv4 from the regional pool's child, IPv6 from the private pool. (In real
/// life both would be planning pools made for the VPC; any pool the scan
/// knows does for the classifier.) Returns the site and what the pools gave.
fn planned() -> (Site, Vec<(&'static str, Vec<Value>)>) {
    let mut site = pooled();
    let mut gave = both_ranges();
    gave.push((USE1_CHILD, Vec::new()));
    let mut number = 0;
    for (tier, base, step, length) in [("pub", 4, 1, 24), ("pri", 64, 16, 20)] {
        for (index, zone) in ZONES.iter().enumerate() {
            let id = format!("subnet-1{tier}{zone}");
            let ipv4 = format!("10.0.{}.0/{length}", base + step * index);
            let ipv6 = format!("fd7a:c3e0:1210:12a{number}::/64");
            number += 1;
            let subnet = item(&mut site.subnets, "SubnetId", &id);
            subnet["CidrBlock"] = json!(ipv4);
            subnet["AssignIpv6AddressOnCreation"] = json!(true);
            subnet["Ipv6CidrBlockAssociationSet"] =
                json!([{ "Ipv6CidrBlock": ipv6, "Ipv6CidrBlockState": { "State": "associated" } }]);
            gave[2].1.push(given("subnet", &id, &ipv4));
            gave[1].1.push(given("subnet", &id, &ipv6));
        }
    }
    (site, gave)
}

#[test]
fn subnets_that_took_their_ranges_from_one_pool_name_that_pool() {
    let (site, gave) = planned();
    let result = scan_pooled(&site, &gave);
    clean(&result);
    let layout = network(&result, "main")["subnetLayout"].clone();
    assert_eq!(layout["ipv4PoolId"], USE1_CHILD);
    assert_eq!(layout["ipv6PoolId"], ULA_USE1);
    assert_eq!(layout["ipv6NetmaskLength"], 64);
    assert_eq!(layout["public"]["netmaskLength"], 24);
    assert_eq!(layout["private"]["netmaskLength"], 20);
    assert_eq!(counts(&result), (21, 0, 1));

    // Subnets that did not all take their ranges from one pool, at one
    // length per tier, are outside the layout. A list states each range as it
    // is, which is exact: neither EC2 nor the provider reports a subnet's pool.
    let listed = |bend: &dyn Fn(&mut Site, &mut Vec<(&'static str, Vec<Value>)>)| {
        let (mut site, mut gave) = planned();
        bend(&mut site, &mut gave);
        let result = scan_pooled(&site, &gave);
        clean(&result);
        assert!(networks(&result).is_empty());
        assert_eq!(counts(&result), (21, 0, 1));
        let spec = own_network(&result, "main").document["spec"].clone();
        assert!(spec.get("subnetLayout").is_none());
        assert_eq!(spec["vpc"]["cidr"], "10.0.0.0/16");
        spec["subnets"].as_array().unwrap().clone()
    };
    let forget = |list: &mut Vec<Value>, subnet: &str| {
        list.retain(|allocation| allocation["ResourceId"] != subnet)
    };
    let as_planned = |subnets: &[Value]| {
        assert_eq!(subnets[1]["cidr"], "10.0.5.0/24");
        assert_eq!(
            subnets[1]["ipv6"],
            json!({ "ulaCidr": "fd7a:c3e0:1210:12a1::/64", "assignAddressOnCreation": true })
        );
    };

    // One subnet's range is not from the pool.
    as_planned(&listed(&|_, gave| forget(&mut gave[2].1, "subnet-1pubb")));
    as_planned(&listed(&|_, gave| forget(&mut gave[1].1, "subnet-1pubb")));

    // One length holds for a tier in the layout.
    let uneven = listed(&|site, gave| {
        item(&mut site.subnets, "SubnetId", "subnet-1pubc")["CidrBlock"] = json!("10.0.6.0/25");
        forget(&mut gave[2].1, "subnet-1pubc");
        gave[2]
            .1
            .push(given("subnet", "subnet-1pubc", "10.0.6.0/25"));
    });
    as_planned(&uneven);
    assert_eq!(uneven[2]["cidr"], "10.0.6.0/25");

    // IPv4 from a pool, IPv6 computed: the layout has no such mix.
    let half = listed(&|site, gave| {
        for (index, zone) in ZONES.iter().enumerate() {
            let id = format!("subnet-1pri{zone}");
            let ipv6 = format!("fd7a:c3e0:1210:120{index}::/64");
            item(&mut site.subnets, "SubnetId", &id)["Ipv6CidrBlockAssociationSet"][0]
                ["Ipv6CidrBlock"] = json!(ipv6);
            forget(&mut gave[1].1, &id);
            let public = format!("subnet-1pub{zone}");
            let subnet = item(&mut site.subnets, "SubnetId", &public);
            subnet["Ipv6CidrBlockAssociationSet"] = json!([]);
            subnet["AssignIpv6AddressOnCreation"] = json!(false);
            forget(&mut gave[1].1, &public);
        }
    });
    assert_eq!(half[1].get("ipv6"), None);
    assert_eq!(
        half[4]["ipv6"],
        json!({ "ulaCidr": "fd7a:c3e0:1210:1201::/64", "assignAddressOnCreation": true })
    );

    // IPv4 from a pool and no IPv6 on any subnet is a layout the package has.
    let (mut site, mut gave) = planned();
    for subnet in &mut site.subnets {
        subnet["Ipv6CidrBlockAssociationSet"] = json!([]);
        subnet["AssignIpv6AddressOnCreation"] = json!(false);
    }
    gave[1]
        .1
        .retain(|allocation| allocation["ResourceType"] == "vpc");
    let result = scan_pooled(&site, &gave);
    clean(&result);
    let layout = network(&result, "main")["subnetLayout"].clone();
    assert_eq!(layout["ipv4PoolId"], USE1_CHILD);
    assert!(layout.get("ipv6PoolId").is_none() && layout.get("ipv6NetmaskLength").is_none());
}

// ---------------------------------------------------------------------------
// Resource planning pools
// ---------------------------------------------------------------------------

/// `<XR>` and path of whatever imports a resource of the IPAM domain.
fn held_by<'r>(result: &'r ScanResult, id: &str) -> (&'r str, &'r str) {
    let entries: Vec<_> = result
        .ledger
        .entries
        .iter()
        .filter(|entry| entry.resource.id == id)
        .collect();
    match entries.as_slice() {
        [Entry {
            disposition: Disposition::Adopted { xr, path },
            ..
        }] => (xr, path),
        other => panic!("{id} should be adopted once, got {other:?}"),
    }
}

#[test]
fn a_network_holds_the_planning_pools_of_its_vpc() {
    let result = scan(
        &synth::acme(),
        &only(&["ipam", "network"], synth::DEMO_REGIONS),
    )
    .unwrap();
    clean(&result);
    // In the Foundation, though the IPAM is in another account than the VPC.
    assert_eq!(
        network(&result, "checkout")["ipam"],
        json!({
            "ipv4": { "poolRef": "use1", "netmaskLength": 16 },
            "ipv6Ula": { "poolRef": "ula-use1", "netmaskLength": 56 },
            "resourcePlanning": {
                "providerConfigRef": { "name": "network", "kind": "ProviderConfig" },
                "managementPolicies": ["Observe"],
                "ipv4": {
                    "enabled": true,
                    "scopeId": "ipam-scope-0a1b2c3d4e5f6a7b1",
                    "externalName": CHECKOUT_V4,
                    "cidrExternalName": format!("10.5.0.0/16_{CHECKOUT_V4}"),
                    "forProvider": {
                        "description": "Subnets of checkout",
                        "tags": { "Name": "checkout-ipv4" },
                        "allocationDefaultNetmaskLength": 20,
                    },
                },
                "ipv6": {
                    "enabled": true,
                    "scopeId": "ipam-scope-0a1b2c3d4e5f6a7b1",
                    "externalName": CHECKOUT_V6,
                    "cidrExternalName": format!("fd7a:c3e0:1210:1300::/56_{CHECKOUT_V6}"),
                    "forProvider": { "description": "", "tags": {} },
                },
            },
        })
    );
    // From a public IPv6 pool.
    assert_eq!(
        network(&result, "billing")["ipam"]["resourcePlanning"]["ipv6"],
        json!({
            "enabled": true,
            "scopeId": "ipam-scope-0a1b2c3d4e5f6a7b2",
            "externalName": BILLING_V6,
            "cidrExternalName": format!("2600:1f28:3d:c200::/56_{BILLING_V6}"),
            "publicIpSource": "amazon",
            "forProvider": { "description": "", "tags": {}, "awsService": "ec2", "publiclyAdvertisable": true },
        })
    );
    assert_eq!(
        held_by(&result, BILLING_V4),
        (
            "Foundation/acme",
            "spec.networks[billing].ipam.resourcePlanning.ipv4.externalName"
        )
    );

    // The IPAM domain leaves them out, and a scan without networks does not:
    // there they are pools like any other, that say whose VPC they are for.
    let pools = |result: &ScanResult| {
        let manifest = result
            .manifests
            .iter()
            .find(|manifest| manifest.document["kind"] == "Foundation")
            .unwrap();
        manifest.document["spec"]["ipam"]["pools"]["ipv4"]
            .as_array()
            .unwrap()
            .clone()
    };
    assert!(!pools(&result)
        .iter()
        .any(|pool| pool["externalName"] == CHECKOUT_V4));
    let alone = scan(&synth::acme(), &only(&["ipam"], synth::DEMO_REGIONS)).unwrap();
    let pool = pools(&alone)
        .into_iter()
        .find(|pool| pool["externalName"] == CHECKOUT_V4)
        .unwrap();
    assert_eq!(pool["sourcePoolRef"], "use1");
    assert_eq!(
        pool["forProvider"]["sourceResource"],
        json!({
            "resourceId": "vpc-0a880001",
            "resourceOwner": "888888888888",
            "resourceRegion": REGION,
            "resourceType": "vpc",
        })
    );
}

#[test]
fn a_planning_pool_its_network_would_render_otherwise_stays_in_the_ipam() {
    type Bend = fn(&mut Value, &mut Value);
    // What is bent: the IPv4 planning pool of "billing", or its CIDRs.
    let cases: &[(&str, Bend)] = &[
        ("made from another VPC", |pool, _| {
            pool["SourceResource"]["ResourceId"] = json!("vpc-0a440002")
        }),
        ("made from a VPC of another account", |pool, _| {
            pool["SourceResource"]["ResourceOwner"] = json!("888888888888")
        }),
        ("made from a VPC in another region", |pool, _| {
            pool["SourceResource"]["ResourceRegion"] = json!("eu-west-1")
        }),
        ("not a planning pool", |pool, _| {
            pool["SourceResource"] = Value::Null
        }),
        ("a child of another pool than the VPC's", |pool, _| {
            pool["SourceIpamPoolId"] = json!(USE1_CHILD)
        }),
        ("part of the VPC's range", |_, cidrs| {
            cidrs[0]["Cidr"] = json!("10.6.0.0/17")
        }),
        ("another range too", |_, cidrs| {
            let mut second = cidrs[0].clone();
            second["Cidr"] = json!("10.7.0.0/16");
            cidrs.as_array_mut().unwrap().push(second);
        }),
    ];
    let bent = |bend: &dyn Fn(&mut Vec<Value>, &mut Value)| {
        let mut aws = synth::acme();
        let at = |operation: &str| {
            AwsCall::new("ec2", operation)
                .account(NETWORK)
                .region(REGION)
        };
        let cidrs_of = |pool: &str| at("get-ipam-pool-cidrs").arg("--ipam-pool-id", pool);
        let mut pools = aws.call(&at("describe-ipam-pools")).unwrap();
        let mut cidrs = aws.call(&cidrs_of(BILLING_V4)).unwrap();
        bend(
            pools["IpamPools"].as_array_mut().unwrap(),
            &mut cidrs["IpamPoolCidrs"],
        );
        aws.answer(at("describe-ipam-pools"), pools);
        aws.answer(cidrs_of(BILLING_V4), cidrs);
        let result = scan(&aws, &only(&["ipam", "network"], &[REGION])).unwrap();
        clean(&result);
        assert!(
            result.ledger.errors.is_empty(),
            "{:?}",
            result.ledger.errors
        );
        result
    };
    let planning =
        |result: &ScanResult| network(result, "billing")["ipam"]["resourcePlanning"].clone();
    // As it is, the network holds both.
    let whole = planning(&bent(&|_, _| {}));
    assert!(whole.get("ipv4").is_some() && whole.get("ipv6").is_some());

    for (what, bend) in cases {
        let result = bent(&|pools, cidrs| bend(item(pools, "IpamPoolId", BILLING_V4), cidrs));
        let left = planning(&result);
        assert!(left.get("ipv4").is_none(), "{what}: {left}");
        // The other family does not depend on it.
        assert_eq!(left["ipv6"], whole["ipv6"], "{what}");
        assert_eq!(
            held_by(&result, BILLING_V4),
            ("Foundation/acme", "spec.ipam.pools.ipv4"),
            "{what}"
        );
    }

    // A pool under it could not name it as its parent.
    let result = bent(&|pools, _| {
        item(pools, "IpamPoolId", USE1_CHILD)["SourceIpamPoolId"] = json!(BILLING_V4);
    });
    assert!(planning(&result).get("ipv4").is_none());
    assert_eq!(
        held_by(&result, USE1_CHILD),
        ("Foundation/acme", "spec.ipam.pools.ipv4")
    );

    // A public pool without the AWS service a Network gives one: the IPAM can
    // say that it has none.
    let result = bent(&|pools, _| {
        item(pools, "IpamPoolId", BILLING_V6)
            .as_object_mut()
            .unwrap()
            .remove("AwsService");
    });
    assert!(planning(&result).get("ipv6").is_none());
    assert_eq!(
        held_by(&result, BILLING_V6),
        ("Foundation/acme", "spec.ipam.pools.ipv6.gua")
    );
    // What has no place in the IPAM either: a pool that is being deleted. What
    // it gave is not read, so the network has to list its subnets, and a list
    // names no pool.
    let result = bent(&|pools, _| {
        item(pools, "IpamPoolId", BILLING_V6)["State"] = json!("delete-in-progress")
    });
    let billing = &own_network(&result, "billing").document["spec"];
    assert!(
        billing["subnets"].is_array() && billing["ipam"].get("resourcePlanning").is_none(),
        "{billing}"
    );
    let left = result
        .ledger
        .entries
        .iter()
        .find(|entry| entry.resource.id == BILLING_V6)
        .unwrap();
    assert!(
        matches!(left.disposition, Disposition::Misfit { .. }),
        "{left:?}"
    );
}

#[test]
fn planning_pools_stay_in_the_ipam_when_not_every_subnet_is_from_them() {
    let mut aws = synth::acme();
    // Nothing says the one subnet of "billing" got its range from the pool,
    // so its network lists it, and a list names no pool.
    aws.answer(
        allocations_of(BILLING_V4),
        json!({ "IpamPoolAllocations": [] }),
    );
    let result = scan(&aws, &only(&["ipam", "network"], &[REGION])).unwrap();
    clean(&result);
    let billing = &own_network(&result, "billing").document["spec"];
    assert!(
        billing["subnets"].is_array() && billing["ipam"].get("resourcePlanning").is_none(),
        "{billing}"
    );
    assert_eq!(
        held_by(&result, BILLING_V4),
        ("Foundation/acme", "spec.ipam.pools.ipv4")
    );
    assert_eq!(
        held_by(&result, BILLING_V6),
        ("Foundation/acme", "spec.ipam.pools.ipv6.gua")
    );

    // From the pool the VPC's own range is from: a layout says so, and a
    // planning pool next to it would take that pool's place.
    let mut gave = aws.call(&allocations_of(USE1)).unwrap();
    gave["IpamPoolAllocations"]
        .as_array_mut()
        .unwrap()
        .push(given("subnet", "subnet-0a440004pria", "10.6.0.0/24"));
    aws.answer(allocations_of(USE1), gave);
    let result = scan(&aws, &only(&["ipam", "network"], &[REGION])).unwrap();
    clean(&result);
    let billing = network(&result, "billing");
    assert_eq!(billing["subnetLayout"]["ipv4PoolId"], USE1);
    let planning = &billing["ipam"]["resourcePlanning"];
    assert!(
        planning.get("ipv4").is_none() && planning.get("ipv6").is_some(),
        "{planning}"
    );
    assert_eq!(
        held_by(&result, BILLING_V4),
        ("Foundation/acme", "spec.ipam.pools.ipv4")
    );
}

#[test]
fn a_vpc_with_no_subnets_yet_holds_its_planning_pool_unless_that_is_going() {
    let mut site = Site::new(NETWORK, REGION);
    site.listed("0a440004", "billing", "10.6.0.0/16", &[], false);
    let mut aws = synth::acme();
    site.install(&mut aws);
    let at = AwsCall::new("ec2", "describe-ipam-pools")
        .account(NETWORK)
        .region(REGION);
    let mut pools = aws.call(&at).unwrap();
    for (state, held) in [("create-complete", true), ("delete-in-progress", false)] {
        item(
            pools["IpamPools"].as_array_mut().unwrap(),
            "IpamPoolId",
            BILLING_V4,
        )["State"] = json!(state);
        aws.answer(at.clone(), pools.clone());
        let result = scan(&aws, &only(&["ipam", "network"], &[REGION])).unwrap();
        clean(&result);
        let billing = network(&result, "billing");
        assert_eq!(
            billing["ipam"]["ipv4"],
            json!({ "poolRef": "use1", "netmaskLength": 16 })
        );
        let planning = billing["ipam"].get("resourcePlanning");
        assert_eq!(
            planning.is_some_and(|planning| planning["ipv4"]["externalName"] == BILLING_V4),
            held,
            "{state}"
        );
    }
}

#[test]
fn a_planning_pool_outside_the_ipams_home_region_stays_in_the_ipam() {
    // Every subnet of the VPC is from the pool, and still: the IPAM is homed
    // in us-east-1, and the package manages the pool's CIDR where the VPC is.
    let pool = "ipam-pool-0a1b2c3d4e5f6a7b3";
    let mut site = Site::new(NETWORK, "eu-west-1");
    site.layout("0e440001", "core", "10.41.0.0/16", ZONES, NatGateways::None);
    let give_eu = |pool: &str, gave: Vec<Value>| {
        let call = AwsCall::new("ec2", "get-ipam-pool-allocations")
            .account(NETWORK)
            .region("eu-west-1");
        let gave: Vec<Value> = gave
            .into_iter()
            .map(|mut allocation| {
                allocation["ResourceRegion"] = json!("eu-west-1");
                allocation
            })
            .collect();
        (
            call.arg("--ipam-pool-id", pool),
            json!({ "IpamPoolAllocations": gave }),
        )
    };
    let mut aws = synth::acme();
    let subnets = site.subnets.iter().map(|subnet| {
        given(
            "subnet",
            subnet["SubnetId"].as_str().unwrap(),
            subnet["CidrBlock"].as_str().unwrap(),
        )
    });
    for (call, answer) in [
        give_eu(pool, subnets.collect()),
        give_eu(
            "ipam-pool-0a1b2c3d4e5f6a7bc",
            vec![given("vpc", "vpc-0e440001", "10.41.0.0/16")],
        ),
    ] {
        aws.answer(call, answer);
    }
    site.install(&mut aws);
    let result = scan(&aws, &only(&["ipam", "network"], &[REGION, "eu-west-1"])).unwrap();
    clean(&result);
    let core = networks(&result)
        .into_iter()
        .find(|network| network["vpc"]["externalName"] == "vpc-0e440001")
        .unwrap();
    assert_eq!(core["subnetLayout"]["ipv4PoolId"], pool);
    assert_eq!(
        core["ipam"],
        json!({ "ipv4": { "poolRef": "euw1", "netmaskLength": 16 } })
    );
    assert_eq!(
        held_by(&result, pool),
        ("Foundation/acme", "spec.ipam.pools.ipv4")
    );
}

// ---------------------------------------------------------------------------
// Route tables nobody uses
// ---------------------------------------------------------------------------

/// The keys of the route tables the package renders for a network, worked out
/// from what the network says as the package does it (`008-state-network-routing`).
fn table_keys(network: &Value) -> BTreeSet<String> {
    let mut keys: BTreeSet<String> = BTreeSet::new();
    for subnet in network["subnets"].as_array().into_iter().flatten() {
        let named = subnet["routeTable"].as_str();
        keys.insert(match (subnet["public"].as_bool().unwrap(), named) {
            (true, None) => "public".to_string(),
            (true, Some(key)) => format!("public-{key}"),
            (false, _) => format!(
                "private-{}",
                named.or(subnet["availabilityZone"].as_str()).unwrap()
            ),
        });
    }
    let layout = &network["subnetLayout"];
    for zone in layout["availabilityZones"].as_array().into_iter().flatten() {
        if layout["public"]["enabled"] == true {
            keys.insert("public".to_string());
        }
        if layout["private"]["enabled"] == true {
            keys.insert(format!("private-{}", zone.as_str().unwrap()));
        }
    }
    for key in network["routeTables"]["additionalKeys"]
        .as_array()
        .into_iter()
        .flatten()
    {
        assert!(
            keys.insert(key.as_str().unwrap().to_string()),
            "{key} is the key of a table a subnet uses"
        );
    }
    keys
}

/// The package refuses a key it does not know under `routes` and
/// `defaultRoutes`, and passes over one under `externalNames` and
/// `forProvider` without a word: the import would be missing and nobody told.
fn every_key_is_a_table(network: &Value) {
    let tables = table_keys(network);
    let keys = |field: &str| -> BTreeSet<String> {
        network["routeTables"][field]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(key, _)| key.clone())
            .collect()
    };
    for field in ["externalNames", "forProvider"] {
        assert_eq!(
            keys(field),
            tables,
            "{field} of {}",
            network["vpc"]["externalName"]
        );
    }
    for field in ["routes", "defaultRoutes"] {
        assert!(
            keys(field).is_subset(&tables),
            "{field} of {}",
            network["vpc"]["externalName"]
        );
    }
}

/// Every network a scan wrote, in the Foundation or on its own.
fn written(result: &ScanResult) -> Vec<Value> {
    let own = standalone(result)
        .into_iter()
        .map(|manifest| manifest.document["spec"].clone());
    networks(result).into_iter().chain(own).collect()
}

#[test]
fn every_key_a_network_gives_a_route_table_is_one_of_a_table_it_has() {
    let demo = written(&demo_scan());
    assert!(demo
        .iter()
        .any(|network| network["routeTables"]["additionalKeys"].is_array()));
    assert!(demo.iter().any(|network| network["subnets"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|subnet| subnet["routeTable"].is_string())));
    demo.iter().for_each(every_key_is_a_table);
}

/// Tables like the ones a control plane leaves behind: tagged, without a
/// name, with the routes of the table each was a copy of.
fn leave_tables(site: &mut Site) {
    for (id, tier) in [
        ("rtb-0b2", "private"),
        ("rtb-0c1", "public"),
        ("rtb-0a3", "private"),
    ] {
        site.route_table("vpc-1", id, "", "10.9.0.0/16");
        item(&mut site.route_tables, "RouteTableId", id)["Tags"] = json!([
            { "Key": "crossplane-name", "Value": format!("main-{tier}") },
            { "Key": "hops.ops.com.ai/tier", "Value": tier },
        ]);
    }
    site.add_route(
        "rtb-0b2",
        "DestinationIpv6CidrBlock",
        "::/0",
        "EgressOnlyInternetGatewayId",
        "eigw-1",
    );
    for (key, destination) in [
        ("DestinationCidrBlock", "0.0.0.0/0"),
        ("DestinationIpv6CidrBlock", "::/0"),
    ] {
        site.add_route("rtb-0c1", key, destination, "GatewayId", "igw-1");
    }
}

#[test]
fn a_route_table_nothing_is_associated_with_is_adopted_with_its_routes() {
    let mut laid_out = tidy(NatGateways::PerZone);
    laid_out.dual_stack("1", "2600:1f18:abcd:ef", ZONES);
    let mut listed = tidy(NatGateways::PerZone);
    listed.dual_stack("1", "2600:1f18:abcd:ef", ZONES);
    listed.set_subnet("subnet-1pria", json!({ "CidrBlock": "10.9.200.0/24" }));
    for (site, xr, root) in [
        (laid_out, "Foundation/acme", "spec.networks[main]"),
        (listed, "Network/main", "spec"),
    ] {
        let before = scan_site(&site);
        let mut site = site;
        leave_tables(&mut site);
        let result = scan_site(&site);
        clean(&result);
        let [mut network]: [Value; 1] = written(&result).try_into().unwrap();
        every_key_is_a_table(&network);
        let tables = network["routeTables"].clone();
        assert_eq!(
            tables["additionalKeys"],
            json!(["private-0a3", "private-0b2", "public-0c1"])
        );
        assert_eq!(tables["externalNames"]["private-0b2"], "rtb-0b2");
        assert_eq!(tables["externalNames"]["public-0c1"], "rtb-0c1");
        assert_eq!(
            tables["forProvider"]["private-0b2"],
            json!({ "tags": { "hops.ops.com.ai/tier": "private" } })
        );
        // Every route is stated, the default ones too, and there is no word
        // about default routes: the package adds none to these tables.
        assert_eq!(
            tables["routes"],
            json!({
                "private-0b2": [{ "destination": "::/0", "target": "eigw-1", "externalName": "rtb-0b2_::/0" }],
                "public-0c1": [
                    { "destination": "0.0.0.0/0", "target": "igw-1", "externalName": "rtb-0c1_0.0.0.0/0" },
                    { "destination": "::/0", "target": "igw-1", "externalName": "rtb-0c1_::/0" },
                ],
            })
        );
        assert!(tables.get("defaultRoutes").is_none());
        assert_eq!(adopted_by(&result, "rtb-0b2"), xr);
        assert_eq!(
            adopted_at(&result, "rtb-0b2"),
            format!("{root}.routeTables.externalNames.private-0b2")
        );
        assert_eq!(
            adopted_at(&result, "rtb-0c1/::/0"),
            format!("{root}.routeTables.routes.public-0c1[::/0].externalName")
        );
        // Three tables and three routes more, and nothing else is different:
        // not which NAT gateway a table in use gets, not a table's key.
        let (adopted, misfits, out) = counts(&before);
        assert_eq!(counts(&result), (adopted + 6, misfits, out));
        let tables = network["routeTables"].as_object_mut().unwrap();
        tables.remove("additionalKeys");
        tables.remove("routes");
        for field in ["externalNames", "forProvider"] {
            tables[field]
                .as_object_mut()
                .unwrap()
                .retain(|key, _| !key.contains('0'));
        }
        assert_eq!([network], written(&before).as_slice());
    }
}

#[test]
fn unused_route_tables_need_no_subnet_and_there_is_room_for_two_hundred() {
    let mut site = tidy(NatGateways::None);
    site.subnets.clear();
    site.route_tables
        .retain(|table| table["RouteTableId"] == "rtb-1main");
    site.route_table("vpc-1", "rtb-0c1", "left", "10.9.0.0/16");
    site.add_route(
        "rtb-0c1",
        "DestinationCidrBlock",
        "0.0.0.0/0",
        "GatewayId",
        "igw-1",
    );
    // What AWS puts there and takes away again is not the network's to say.
    site.add_route(
        "rtb-0c1",
        "DestinationCidrBlock",
        "10.66.0.0/16",
        "GatewayId",
        "vgw-1",
    );
    item(&mut site.route_tables, "RouteTableId", "rtb-0c1")["Routes"][2]["Origin"] =
        json!("EnableVgwRoutePropagation");
    let result = scan_site(&site);
    clean(&result);
    let found = network(&result, "main");
    every_key_is_a_table(&found);
    assert_eq!(
        found["subnetLayout"],
        json!({ "public": { "enabled": false }, "private": { "enabled": false } })
    );
    assert_eq!(
        found["routeTables"],
        json!({
            "additionalKeys": ["public-0c1"],
            "externalNames": { "public-0c1": "rtb-0c1" },
            "associationExternalNames": {},
            "forProvider": { "public-0c1": { "tags": { "Name": "left" } } },
            "routes": { "public-0c1": [{ "destination": "0.0.0.0/0", "target": "igw-1", "externalName": "rtb-0c1_0.0.0.0/0" }] },
            "managementPolicies": ["Observe"],
        })
    );
    assert!(misfit(&result, "rtb-0c1/10.66.0.0/16").contains("AWS propagates it into the table"));

    let mut site = tidy(NatGateways::Single);
    for number in 0..=200 {
        site.route_table("vpc-1", &format!("rtb-{number:08x}"), "", "10.9.0.0/16");
    }
    let result = scan_site(&site);
    clean(&result);
    assert_eq!(
        network(&result, "main")["routeTables"]["additionalKeys"]
            .as_array()
            .unwrap()
            .len(),
        200
    );
    assert_eq!(
        misfit(&result, "rtb-000000c8"),
        "no subnet uses this route table, and a Network has room for 200 of those. VPC vpc-1 is adopted without it."
    );
    assert_eq!(counts(&result), (20 + 200, 1, 1));
    // The main table is nobody's to manage, and the reason says what it would take.
    let main = out_of_scope(&result, "rtb-1main");
    assert!(
        main.contains("main route table")
            && main.contains("leave `Delete` out of `routeTables.managementPolicies`"),
        "{main}"
    );
}

/// The two tags the provider writes on what it manages.
fn provider_tags(items: &mut [Value], id_key: &str, id: &str, kind: Option<&str>, name: &str) {
    let tags = item(items, id_key, id)["Tags"].as_array_mut().unwrap();
    tags.push(json!({ "Key": "crossplane-name", "Value": name }));
    if let Some(kind) = kind {
        tags.push(json!({ "Key": "crossplane-kind", "Value": kind }));
    }
}

#[test]
fn an_unused_piece_with_the_provider_tags_of_an_adopted_one_is_called_its_likely_duplicate() {
    const TABLE: Option<&str> = Some("routetable.ec2.aws.m.upbound.io");
    const GATEWAY: Option<&str> = Some("internetgateway.ec2.aws.m.upbound.io");
    let mut site = tidy(NatGateways::Single);
    // What a control plane left on the tables and the gateway it built.
    provider_tags(
        &mut site.route_tables,
        "RouteTableId",
        "rtb-1pria",
        TABLE,
        "main-private-rt-a",
    );
    provider_tags(
        &mut site.route_tables,
        "RouteTableId",
        "rtb-1prib",
        TABLE,
        "main-private-rt-b",
    );
    provider_tags(
        &mut site.internet_gateways,
        "InternetGatewayId",
        "igw-1",
        GATEWAY,
        "main",
    );
    // A second table made under the name of the first: no name, no association.
    site.route_table("vpc-1", "rtb-twin", "", "10.9.0.0/16");
    provider_tags(
        &mut site.route_tables,
        "RouteTableId",
        "rtb-twin",
        TABLE,
        "main-private-rt-a",
    );
    // The same, but a gateway is routed through it: it is in use, and stays
    // outside.
    site.route_table("vpc-1", "rtb-edge", "", "10.9.0.0/16");
    provider_tags(
        &mut site.route_tables,
        "RouteTableId",
        "rtb-edge",
        TABLE,
        "main-private-rt-b",
    );
    item(&mut site.route_tables, "RouteTableId", "rtb-edge")["Associations"] = json!([{
        "RouteTableAssociationId": "rtbassoc-edge", "RouteTableId": "rtb-edge", "GatewayId": "igw-1", "Main": false,
    }]);
    // Tags that say less: another name, the name under another kind, no kind
    // where the adopted table has one, no provider tag at all.
    for (id, kind, name) in [
        ("rtb-other", TABLE, Some("main-private-rt-z")),
        (
            "rtb-kind",
            Some("routetable.ec2.aws.upbound.io"),
            Some("main-private-rt-a"),
        ),
        ("rtb-nokind", None, Some("main-private-rt-a")),
        ("rtb-plain", None, None),
    ] {
        site.route_table("vpc-1", id, "", "10.9.0.0/16");
        if let Some(name) = name {
            provider_tags(&mut site.route_tables, "RouteTableId", id, kind, name);
        }
    }
    // A second internet gateway under the name of the first; no route points at it.
    site.internet_gateways.push(json!({
        "InternetGatewayId": "igw-twin", "OwnerId": ACCOUNT,
        "Attachments": [{ "State": "available", "VpcId": "vpc-1" }], "Tags": [],
    }));
    provider_tags(
        &mut site.internet_gateways,
        "InternetGatewayId",
        "igw-twin",
        GATEWAY,
        "main",
    );

    let result = scan_site(&site);
    clean(&result);
    assert_eq!(
        adopted_at(&result, "rtb-1pria"),
        "spec.networks[main].routeTables.externalNames.private-a"
    );
    assert_eq!(entry(&result, "rtb-1pria").note, None);
    let duplicate = "Nothing is associated with this route table, so it is not in use. It carries the same `crossplane-name` and `crossplane-kind` tags (`main-private-rt-a`) as rtb-1pria (main-private-rt-a), which is adopted: it looks like a duplicate of that one, left behind by a control plane that made both and kept track of one.";
    assert_eq!(
        adopted_at(&result, "rtb-twin"),
        "spec.networks[main].routeTables.externalNames.private-twin"
    );
    assert_eq!(entry(&result, "rtb-twin").note.as_deref(), Some(duplicate));
    // It is adopted, and whoever reads the report learns that it is clutter.
    let report = crate::commands::scan::report::markdown(&result);
    let (_, noted) = report.split_once("## Adopted, and worth a look").unwrap();
    let (noted, misfits) = noted.split_once("## Did not fit").unwrap();
    assert!(
        noted.contains(&format!(
            "- ec2:route-table `rtb-twin` in {ACCOUNT} {REGION}: {duplicate}"
        )),
        "{noted}"
    );
    assert!(!misfits.contains("rtb-twin"), "{misfits}");
    let resources = crate::commands::scan::report::json(&result)["resources"].clone();
    let listed = |id: &str| {
        resources
            .as_array()
            .unwrap()
            .iter()
            .find(|resource| resource["id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(
        (&listed("rtb-twin")["state"], &listed("rtb-twin")["note"]),
        (&json!("adopted"), &json!(duplicate))
    );
    assert!(listed("rtb-1pria").get("note").is_none());
    let edge = misfit(&result, "rtb-edge");
    assert!(
        edge.contains(
            "as rtb-1prib (main-private-rt-b), which is adopted: it looks like a duplicate"
        ),
        "{edge}"
    );
    assert!(!edge.contains("not in use"), "{edge}");
    // Without the evidence only what is certain is said. (Two duplicates are
    // not called each other's: a twin is a table in use.)
    for id in ["rtb-other", "rtb-kind", "rtb-nokind", "rtb-plain"] {
        let note = entry(&result, id).note.as_deref();
        assert_eq!(
            note,
            Some("Nothing is associated with this route table, so it is not in use."),
            "{id}"
        );
    }
    assert_eq!(
        misfit(&result, "igw-twin"),
        "a second internet gateway on the VPC; a Network has one. It carries the same `crossplane-name` and `crossplane-kind` tags (`main`) as igw-1 (main), which is adopted: it looks like a duplicate of that one, left behind by a control plane that made both and kept track of one. No route of the VPC points at it, so it is not in use. VPC vpc-1 is adopted without it."
    );
}

#[test]
fn the_duplicate_hint_says_only_what_the_tags_say() {
    let tags = |pairs: &[(&str, &str)]| -> Tags {
        pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    };
    let adopted = tags(&[("crossplane-name", "a")]);
    let named = tags(&[("crossplane-name", "a"), ("Name", "")]);
    // Neither has a kind tag: the name alone is what is the same.
    assert_eq!(
        left_behind(&tags(&[("crossplane-name", "a")]), [("rtb-1", &adopted)]),
        " It carries the same `crossplane-name` tag (`a`) as rtb-1, which is adopted: it looks like a duplicate of that one, left behind by a control plane that made both and kept track of one."
    );
    // An empty name is no name, on either side; nothing adopted, nothing to say.
    assert!(
        left_behind(&tags(&[("crossplane-name", "a")]), [("rtb-1", &named)])
            .contains("as rtb-1, which")
    );
    assert_eq!(
        left_behind(
            &tags(&[("crossplane-name", "")]),
            [("rtb-1", &tags(&[("crossplane-name", "")]))]
        ),
        ""
    );
    assert_eq!(
        left_behind(&tags(&[("crossplane-name", "a")]), None::<(&str, &Tags)>),
        ""
    );
}

// ---------------------------------------------------------------------------
// A Network of its own, with its subnets listed
// ---------------------------------------------------------------------------

/// `vpc-7` "apps" in `account`, as a Network builds it from a list of
/// subnets: a public subnet in zone a only, private subnets in a and b, and
/// one NAT gateway. The ranges are the ones the layout would compute, so only
/// the missing public subnet keeps it out of the layout.
fn uneven(account: &str) -> Site {
    let mut site = Site::new(account, REGION);
    site.listed(
        "7",
        "apps",
        "10.7.0.0/16",
        &[
            (true, "a", "10.7.0.0/24"),
            (false, "a", "10.7.16.0/20"),
            (false, "b", "10.7.32.0/20"),
        ],
        true,
    );
    site
}

#[test]
fn a_vpc_with_a_public_subnet_in_one_zone_only_becomes_a_network_of_its_own() {
    // Every subnet has a /64 of the VPC's Amazon-provided range, numbered in
    // no order the layout has, and only one of them assigns addresses from it.
    let mut aws = small_org();
    let mut site = uneven("200000000002");
    site.listed_ipv6(
        "7",
        "2600:1f18:abcd:e",
        &[("puba", 0, false), ("pria", 0x1a, false), ("prib", 2, true)],
    );
    site.install(&mut aws);
    let result = scan(&aws, &options(&[REGION])).unwrap();
    clean(&result);

    // Not a Foundation network as well.
    assert!(networks(&result).is_empty());
    assert_eq!(standalone(&result).len(), 1);
    let manifest = own_network(&result, "apps");
    assert_eq!(manifest.path, "networks/owner/us-east-1/apps.yaml");
    assert_eq!(
        manifest.document,
        json!({
            "apiVersion": "aws.hops.ops.com.ai/v1alpha1",
            "kind": "Network",
            "metadata": { "name": "apps", "namespace": "default" },
            "spec": {
                "region": "us-east-1",
                // The ProviderConfig the Foundation makes for the member account.
                "providerConfigRef": { "name": "owner", "kind": "ProviderConfig" },
                "managementPolicies": ["Observe"],
                "vpc": {
                    "externalName": "vpc-7",
                    "managementPolicies": ["Observe"],
                    "cidr": "10.7.0.0/16",
                    "ipv6": { "amazonProvided": { "enabled": true } },
                    "forProvider": {
                        "enableDnsSupport": true,
                        "enableDnsHostnames": true,
                        "instanceTenancy": "default",
                        "tags": { "Name": "apps" },
                    },
                },
                "subnets": [
                    // The /64s are spelled as EC2 spells them, which is how
                    // the provider will compare them.
                    {
                        "name": "apps-public-a", "externalName": "subnet-7puba", "managementPolicies": ["Observe"],
                        "cidr": "10.7.0.0/24", "availabilityZone": "a", "public": true,
                        "ipv6": { "amazonProvidedCidr": "2600:1f18:abcd:e00::/64", "assignAddressOnCreation": false },
                        "forProvider": subnet("apps-public-a", true),
                    },
                    {
                        "name": "apps-private-a", "externalName": "subnet-7pria", "managementPolicies": ["Observe"],
                        "cidr": "10.7.16.0/20", "availabilityZone": "a", "public": false,
                        "ipv6": { "amazonProvidedCidr": "2600:1f18:abcd:e1a::/64", "assignAddressOnCreation": false },
                        "forProvider": subnet("apps-private-a", false),
                    },
                    {
                        "name": "apps-private-b", "externalName": "subnet-7prib", "managementPolicies": ["Observe"],
                        "cidr": "10.7.32.0/20", "availabilityZone": "b", "public": false,
                        "ipv6": { "amazonProvidedCidr": "2600:1f18:abcd:e02::/64", "assignAddressOnCreation": true },
                        "forProvider": subnet("apps-private-b", false),
                    },
                ],
                "internetGateway": { "externalName": "igw-7", "managementPolicies": ["Observe"], "forProvider": named("apps") },
                "egressOnlyInternetGateway": {
                    "externalName": "eigw-7",
                    "managementPolicies": ["Observe"],
                    "forProvider": { "tags": {} },
                },
                "routeTables": {
                    "externalNames": { "public": "rtb-7pub", "private-a": "rtb-7pria", "private-b": "rtb-7prib" },
                    "associationExternalNames": {
                        "public-a": "rtbassoc-7puba", "private-a": "rtbassoc-7pria", "private-b": "rtbassoc-7prib",
                    },
                    "forProvider": {
                        "public": named("apps-public"),
                        "private-a": named("apps-private-rt-a"),
                        "private-b": named("apps-private-rt-b"),
                    },
                    "managementPolicies": ["Observe"],
                },
                // In the first zone, where one NAT gateway goes by default.
                "nat": {
                    "enabled": true,
                    "strategy": "SingleAz",
                    "externalNames": { "a": "nat-7a" },
                    "eipExternalNames": { "a": "eipalloc-7a" },
                    "forProvider": { "a": { "connectivityType": "public", "tags": { "Name": "apps-nat-a" } } },
                    "eipForProvider": { "a": { "domain": "vpc", "tags": { "Name": "apps-nat-a-eip" } } },
                    "managementPolicies": ["Observe"],
                },
            },
        })
    );

    // 1 VPC, 3 subnets, 3 route tables, 3 associations, 2 gateways, 1 NAT
    // gateway, 1 elastic IP; the unused main route table is left alone.
    assert_eq!(counts(&result), (14, 0, 1));
    for (id, path) in [
        ("vpc-7", "spec.vpc.externalName"),
        ("subnet-7puba", "spec.subnets[apps-public-a].externalName"),
        ("subnet-7prib", "spec.subnets[apps-private-b].externalName"),
        ("rtb-7pub", "spec.routeTables.externalNames.public"),
        ("rtb-7prib", "spec.routeTables.externalNames.private-b"),
        (
            "rtbassoc-7pria",
            "spec.routeTables.associationExternalNames.private-a",
        ),
        ("igw-7", "spec.internetGateway.externalName"),
        ("eigw-7", "spec.egressOnlyInternetGateway.externalName"),
        ("nat-7a", "spec.nat.externalNames.a"),
        ("eipalloc-7a", "spec.nat.eipExternalNames.a"),
    ] {
        assert_eq!(adopted_by(&result, id), "Network/apps", "{id}");
        assert_eq!(adopted_at(&result, id), path, "{id}");
    }
    assert!(out_of_scope(&result, "rtb-7main").contains("main route table"));
}

#[test]
fn a_listed_subnet_without_an_ipv6_range_says_nothing_about_ipv6() {
    // The VPC has a range and no subnet a part of it.
    let dual_stack = || {
        let mut site = uneven(ACCOUNT);
        site.listed_ipv6("7", "2600:1f18:abcd:ef", &[]);
        site
    };
    let result = scan_site(&dual_stack());
    clean(&result);
    let spec = &own_network(&result, "apps").document["spec"];
    assert_eq!(
        spec["vpc"]["ipv6"],
        json!({ "amazonProvided": { "enabled": true } })
    );
    for subnet in spec["subnets"].as_array().unwrap() {
        assert_eq!(subnet.get("ipv6"), None);
    }
    assert_eq!(counts(&result), (14, 0, 1));

    // The IPv6 default routes are rendered whatever the subnets have, unless
    // the table says it has none. That goes for both of its default routes, so
    // the one it does have is stated.
    let mut site = dual_stack();
    drop_ipv6_default(&mut site, "rtb-7prib");
    let result = scan_site(&site);
    clean(&result);
    let tables = &own_network(&result, "apps").document["spec"]["routeTables"];
    assert_eq!(tables["defaultRoutes"], json!({ "private-b": false }));
    assert_eq!(
        tables["routes"],
        json!({ "private-b": [{ "destination": "0.0.0.0/0", "target": "nat-7a", "externalName": "rtb-7prib_0.0.0.0/0" }] })
    );
    assert_eq!(counts(&result), (15, 0, 1));
}

#[test]
fn further_subnets_of_a_tier_in_one_zone_are_listed_and_import_their_association_by_name() {
    // A second public subnet in zone a, holding the NAT gateway, and two more
    // private subnets in zone b on that zone's route table.
    let mut site = tidy(NatGateways::None);
    site.subnet(
        "vpc-1",
        "subnet-0dmz",
        "dmz",
        "a",
        "10.9.200.0/24",
        true,
        "rtb-1pub",
    );
    site.subnet(
        "vpc-1",
        "subnet-db2",
        "db",
        "b",
        "10.9.202.0/24",
        false,
        "rtb-1prib",
    );
    site.subnet(
        "vpc-1",
        "subnet-db1",
        "db",
        "b",
        "10.9.201.0/24",
        false,
        "rtb-1prib",
    );
    let gateway = site.nat_gateway("vpc-1", "x", "nat", "subnet-1puba");
    for zone in ZONES {
        site.add_route(
            &format!("rtb-1pri{zone}"),
            "DestinationCidrBlock",
            "0.0.0.0/0",
            "NatGatewayId",
            &gateway,
        );
    }
    let result = scan_site(&site);
    clean(&result);
    assert!(networks(&result).is_empty());
    let spec = &own_network(&result, "main").document["spec"];
    let listed: Vec<(&str, &str)> = spec["subnets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|subnet| {
            (
                subnet["name"].as_str().unwrap(),
                subnet["externalName"].as_str().unwrap(),
            )
        })
        .collect();
    // The first of a tier in each zone, then the further ones. The package
    // puts a zone's NAT gateway in the first public subnet listed there, so
    // the subnet that holds it comes first, whatever its id.
    assert_eq!(
        listed,
        [
            ("main-public-a", "subnet-1puba"),
            ("main-public-b", "subnet-1pubb"),
            ("main-public-c", "subnet-1pubc"),
            ("main-private-a", "subnet-1pria"),
            ("main-private-b", "subnet-1prib"),
            ("main-private-c", "subnet-1pric"),
            ("main-public-a-2", "subnet-0dmz"),
            ("main-private-b-2", "subnet-db1"),
            ("main-private-b-3", "subnet-db2"),
        ]
    );
    assert_eq!(spec["subnets"][6]["availabilityZone"], "a");
    assert_eq!(spec["subnets"][6]["public"], true);
    assert_eq!(spec["subnets"][8]["cidr"], "10.9.202.0/24");
    // `<tier>-<zone>` for the first, which every package version reads; the
    // subnet's name for the others.
    assert_eq!(
        spec["routeTables"]["associationExternalNames"],
        json!({
            "public-a": "rtbassoc-1puba", "public-b": "rtbassoc-1pubb", "public-c": "rtbassoc-1pubc",
            "private-a": "rtbassoc-1pria", "private-b": "rtbassoc-1prib", "private-c": "rtbassoc-1pric",
            "main-public-a-2": "rtbassoc-0dmz",
            "main-private-b-2": "rtbassoc-db1",
            "main-private-b-3": "rtbassoc-db2",
        })
    );
    assert_eq!(
        spec["routeTables"]["externalNames"],
        json!({ "public": "rtb-1pub", "private-a": "rtb-1pria", "private-b": "rtb-1prib", "private-c": "rtb-1pric" })
    );
    assert_eq!(spec["nat"]["strategy"], "SingleAz");
    assert_eq!(spec["nat"]["externalNames"], json!({ "a": "nat-x" }));
    assert_eq!(
        adopted_at(&result, "subnet-0dmz"),
        "spec.subnets[main-public-a-2].externalName"
    );
    assert_eq!(
        adopted_at(&result, "rtbassoc-db2"),
        "spec.routeTables.associationExternalNames.main-private-b-3"
    );
    // 1 VPC, 9 subnets, 4 route tables, 9 associations, 1 gateway, NAT, elastic IP.
    assert_eq!(counts(&result), (26, 0, 1));

    // The NAT gateway in the other public subnet of zone a: that one is
    // listed first.
    item(&mut site.nat_gateways, "NatGatewayId", "nat-x")["SubnetId"] = json!("subnet-1puba");
    let moved = scan_site(&site);
    assert_eq!(
        own_network(&moved, "main").document["spec"]["subnets"][0]["externalName"],
        "subnet-1puba"
    );
    item(&mut site.nat_gateways, "NatGatewayId", "nat-x")["SubnetId"] = json!("subnet-0dmz");
    let moved = scan_site(&site);
    clean(&moved);
    let spec = &own_network(&moved, "main").document["spec"];
    assert_eq!(
        shape(&spec["subnets"][0]),
        json!({
            "name": "main-public-a", "externalName": "subnet-0dmz", "managementPolicies": ["Observe"],
            "cidr": "10.9.200.0/24", "availabilityZone": "a", "public": true,
        })
    );
    assert_eq!(spec["subnets"][6]["externalName"], "subnet-1puba");
    assert_eq!(spec["nat"]["externalNames"], json!({ "a": "nat-x" }));
    assert_eq!(counts(&moved), (26, 0, 1));
}

#[test]
fn shapes_only_a_list_of_subnets_can_say_are_written_that_way() {
    type Bend = fn(&mut Site);
    // What is bent, how, and the tier and zone of the subnets then listed.
    let cases: &[(&str, Bend, &[&str])] = &[
        (
            "a zone with no private subnet",
            |site| {
                site.subnets
                    .retain(|subnet| subnet["SubnetId"] != "subnet-1pric");
                site.route_tables
                    .retain(|table| table["RouteTableId"] != "rtb-1pric");
            },
            &["public-a", "public-b", "public-c", "private-a", "private-b"],
        ),
        (
            "no public subnets at all, and a range the layout would not compute",
            |site| {
                site.subnets
                    .retain(|subnet| subnet["MapPublicIpOnLaunch"] == false);
                site.route_tables
                    .retain(|table| table["RouteTableId"] != "rtb-1pub");
                site.internet_gateways.clear();
                item(&mut site.subnets, "SubnetId", "subnet-1pric")["CidrBlock"] =
                    json!("10.9.64.0/20");
            },
            &["private-a", "private-b", "private-c"],
        ),
        (
            "no private subnets at all, and a range the layout would not compute",
            |site| {
                site.subnets
                    .retain(|subnet| subnet["MapPublicIpOnLaunch"] == true);
                site.route_tables.retain(|table| {
                    !table["RouteTableId"]
                        .as_str()
                        .unwrap()
                        .starts_with("rtb-1pri")
                });
                item(&mut site.subnets, "SubnetId", "subnet-1pubb")["CidrBlock"] =
                    json!("10.9.101.0/24");
            },
            &["public-a", "public-b", "public-c"],
        ),
        (
            "subnet ranges the layout would not compute",
            |site| {
                item(&mut site.subnets, "SubnetId", "subnet-1pubb")["CidrBlock"] =
                    json!("10.9.101.0/24")
            },
            &[
                "public-a",
                "public-b",
                "public-c",
                "private-a",
                "private-b",
                "private-c",
            ],
        ),
        (
            "one subnet of a tier with another netmask length",
            |site| {
                item(&mut site.subnets, "SubnetId", "subnet-1pric")["CidrBlock"] =
                    json!("10.9.48.0/21")
            },
            &[
                "public-a",
                "public-b",
                "public-c",
                "private-a",
                "private-b",
                "private-c",
            ],
        ),
    ];

    for (what, bend, wanted) in cases {
        let mut site = tidy(NatGateways::None);
        bend(&mut site);
        let result = scan_site(&site);
        clean(&result);
        assert!(
            networks(&result).is_empty(),
            "{what}: not a Foundation network as well"
        );
        assert_eq!(standalone(&result).len(), 1, "{what}");
        let manifest = own_network(&result, "main");
        // A lone account is filed under its id and reached as the Foundation is.
        assert_eq!(
            manifest.path, "networks/100000000001/us-east-1/main.yaml",
            "{what}"
        );
        let spec = &manifest.document["spec"];
        assert_eq!(
            spec["providerConfigRef"],
            json!({ "name": "default", "kind": "ProviderConfig" }),
            "{what}"
        );
        assert_eq!(spec["vpc"]["cidr"], "10.9.0.0/16", "{what}");
        assert!(spec.get("subnetLayout").is_none(), "{what}");
        let listed: Vec<String> = spec["subnets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|subnet| {
                let tier = if subnet["public"] == true {
                    "public"
                } else {
                    "private"
                };
                let key = format!("{tier}-{}", subnet["availabilityZone"].as_str().unwrap());
                assert_eq!(subnet["name"], format!("main-{key}"), "{what}");
                key
            })
            .collect();
        assert_eq!(&listed, wanted, "{what}");
        // The gateways and route tables follow the tiers that are there.
        let public = wanted.iter().any(|key| key.starts_with("public"));
        assert_eq!(spec.get("internetGateway").is_some(), public, "{what}");
        assert_eq!(
            spec["routeTables"]["externalNames"].get("public").is_some(),
            public,
            "{what}"
        );
        assert_eq!(
            spec["nat"],
            json!({ "enabled": false, "strategy": "None" }),
            "{what}"
        );
        assert_eq!(adopted_by(&result, "vpc-1"), "Network/main", "{what}");
        let (_, misfits, _) = counts(&result);
        assert_eq!(misfits, 0, "{what}");
    }

    // The range each subnet has is the one written.
    let mut site = tidy(NatGateways::None);
    item(&mut site.subnets, "SubnetId", "subnet-1pubb")["CidrBlock"] = json!("10.9.101.0/24");
    let result = scan_site(&site);
    assert_eq!(
        own_network(&result, "main").document["spec"]["subnets"][1]["cidr"],
        "10.9.101.0/24"
    );
}

#[test]
fn a_tier_the_vpc_has_no_subnet_of_is_turned_off_in_the_layout() {
    // Private subnets only, where the layout puts them. The internet gateway
    // and NAT gateway that are still there are reported one by one.
    let mut site = tidy(NatGateways::Single);
    site.subnets
        .retain(|subnet| subnet["MapPublicIpOnLaunch"] == false);
    site.route_tables
        .retain(|table| table["RouteTableId"] != "rtb-1pub");
    let result = scan_site(&site);
    clean(&result);
    assert!(standalone(&result).is_empty());
    assert_eq!(
        shape(&network(&result, "main")),
        json!({
            "name": "main",
            "region": "us-east-1",
            "managementPolicies": ["Observe"],
            "vpc": { "externalName": "vpc-1", "managementPolicies": ["Observe"], "cidr": "10.9.0.0/16" },
            "subnetLayout": {
                "availabilityZones": ["a", "b", "c"],
                "public": { "enabled": false },
                "private": { "enabled": true, "netmaskLength": 20 },
                "externalNames": { "private-a": "subnet-1pria", "private-b": "subnet-1prib", "private-c": "subnet-1pric" },
                "managementPolicies": ["Observe"],
            },
            "routeTables": {
                "externalNames": { "private-a": "rtb-1pria", "private-b": "rtb-1prib", "private-c": "rtb-1pric" },
                "associationExternalNames": {
                    "private-a": "rtbassoc-1pria", "private-b": "rtbassoc-1prib", "private-c": "rtbassoc-1pric",
                },
                "routes": {
                    "private-a": [{ "destination": "0.0.0.0/0", "target": "nat-1a", "externalName": "rtb-1pria_0.0.0.0/0" }],
                    "private-b": [{ "destination": "0.0.0.0/0", "target": "nat-1a", "externalName": "rtb-1prib_0.0.0.0/0" }],
                    "private-c": [{ "destination": "0.0.0.0/0", "target": "nat-1a", "externalName": "rtb-1pric_0.0.0.0/0" }],
                },
                "managementPolicies": ["Observe"],
            },
            "nat": { "enabled": false, "strategy": "None" },
        })
    );
    assert_eq!(
        misfit(&result, "igw-1"),
        "the VPC has no public subnet, and a Network only has an internet gateway when it has one. VPC vpc-1 is adopted without it."
    );
    assert!(misfit(&result, "nat-1a").contains(
        "NAT gateway nat-1a is not in a public subnet, where a Network puts NAT gateways"
    ));
    assert!(misfit(&result, "eipalloc-1a").contains("VPC vpc-1 is adopted without them"));
    // What the private route tables send to it is stated.
    assert_eq!(
        adopted_at(&result, "rtb-1pria/0.0.0.0/0"),
        "spec.networks[main].routeTables.routes.private-a[0.0.0.0/0].externalName"
    );
    // 1 VPC, 3 subnets, 3 route tables, 3 associations, 3 routes.
    assert_eq!(counts(&result), (13, 3, 1));

    // Public subnets only, dual-stack: the public subnets keep the first
    // /64s, and the egress-only gateway has nothing to serve.
    let mut site = tidy(NatGateways::Single);
    site.dual_stack("1", "2600:1f18:abcd:ef", ZONES);
    site.subnets
        .retain(|subnet| subnet["MapPublicIpOnLaunch"] == true);
    site.route_tables.retain(|table| {
        !table["RouteTableId"]
            .as_str()
            .unwrap()
            .starts_with("rtb-1pri")
    });
    let result = scan_site(&site);
    clean(&result);
    assert!(standalone(&result).is_empty());
    let public_only = network(&result, "main");
    assert_eq!(
        public_only["vpc"]["ipv6"],
        json!({ "amazonProvided": { "enabled": true } })
    );
    assert_eq!(
        public_only["subnetLayout"]["public"],
        json!({ "enabled": true, "netmaskLength": 24 })
    );
    assert_eq!(
        public_only["subnetLayout"]["private"],
        json!({ "enabled": false })
    );
    assert_eq!(public_only["internetGateway"]["externalName"], "igw-1");
    assert!(public_only.get("egressOnlyInternetGateway").is_none());
    assert_eq!(
        misfit(&result, "eigw-1"),
        "the VPC has no private subnet, and a Network only has an egress-only internet gateway for private subnets. VPC vpc-1 is adopted without it."
    );
    assert!(misfit(&result, "nat-1a").contains(
        "the VPC has no private subnet, and a Network only has NAT gateways when it has public and private subnets both"
    ));

    // Private subnets only, dual-stack: the layout still counts the private
    // /64s after the public ones that are not there (a is number 3).
    let mut site = tidy(NatGateways::None);
    site.dual_stack("1", "2600:1f18:abcd:ef", ZONES);
    site.subnets
        .retain(|subnet| subnet["MapPublicIpOnLaunch"] == false);
    site.route_tables
        .retain(|table| table["RouteTableId"] != "rtb-1pub");
    site.internet_gateways.clear();
    let result = scan_site(&site);
    clean(&result);
    assert_eq!(
        network(&result, "main")["subnetLayout"]["public"],
        json!({ "enabled": false })
    );
    assert_eq!(
        adopted_at(&result, "eigw-1"),
        "spec.networks[main].egressOnlyInternetGateway.externalName"
    );
    assert_eq!(counts(&result), (11, 0, 1));

    // A tier is on for every zone or off: a zone short of one needs a list.
    let mut site = tidy(NatGateways::None);
    site.subnets
        .retain(|subnet| subnet["SubnetId"] != "subnet-1pubc");
    let result = scan_site(&site);
    assert!(networks(&result).is_empty());
    assert_eq!(
        own_network(&result, "main").document["spec"]["subnets"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
}

#[test]
fn a_vpc_without_subnets_is_a_network_with_both_tiers_off() {
    let mut site = tidy(NatGateways::None);
    site.subnets.clear();
    site.route_tables
        .retain(|table| table["RouteTableId"] == "rtb-1main");
    let result = scan_site(&site);
    clean(&result);
    assert!(standalone(&result).is_empty());
    let network = network(&result, "main");
    assert_eq!(
        shape(&network),
        json!({
            "name": "main",
            "region": "us-east-1",
            "managementPolicies": ["Observe"],
            "vpc": { "externalName": "vpc-1", "managementPolicies": ["Observe"], "cidr": "10.9.0.0/16" },
            "subnetLayout": { "public": { "enabled": false }, "private": { "enabled": false } },
            "nat": { "enabled": false, "strategy": "None" },
        })
    );
    // Only the VPC is there to state anything for.
    assert_eq!(
        network["vpc"]["forProvider"]["tags"],
        json!({ "Name": "main" })
    );
    assert!(network["subnetLayout"].get("forProvider").is_none());
    // The VPC; its internet gateway has no public subnet to serve.
    assert_eq!(counts(&result), (1, 1, 1));
    assert!(misfit(&result, "igw-1").contains("the VPC has no public subnet"));
}

#[test]
fn a_vpc_states_its_dns_settings_and_tenancy_as_they_are() {
    // A VPC made through the API has DNS hostnames off unless someone turns
    // them on.
    let mut site = tidy(NatGateways::Single);
    site.dns.insert("vpc-1".to_string(), (true, false));
    let result = scan_site(&site);
    clean(&result);
    assert_eq!(
        network(&result, "main")["vpc"],
        json!({
            "externalName": "vpc-1",
            "managementPolicies": ["Observe"],
            "forProvider": {
                "enableDnsSupport": true,
                "enableDnsHostnames": false,
                "instanceTenancy": "default",
                "tags": { "Name": "main" },
            },
            "cidr": "10.9.0.0/16",
        })
    );
    assert_eq!(counts(&result), (20, 0, 1));

    // On dedicated hardware, which a Network only has when told.
    site.dns.insert("vpc-1".to_string(), (false, false));
    item(&mut site.vpcs, "VpcId", "vpc-1")["InstanceTenancy"] = json!("dedicated");
    let stated = network(&scan_site(&site), "main")["vpc"]["forProvider"].clone();
    assert_eq!(stated["enableDnsSupport"], false);
    assert_eq!(stated["enableDnsHostnames"], false);
    assert_eq!(stated["instanceTenancy"], "dedicated");

    // An answer without a tenancy states none.
    item(&mut site.vpcs, "VpcId", "vpc-1")
        .as_object_mut()
        .unwrap()
        .remove("InstanceTenancy");
    assert!(network(&scan_site(&site), "main")["vpc"]["forProvider"]
        .get("instanceTenancy")
        .is_none());

    // The same in a Network of its own.
    let mut site = uneven(ACCOUNT);
    site.dns.insert("vpc-7".to_string(), (true, false));
    let result = scan_site(&site);
    clean(&result);
    assert_eq!(
        own_network(&result, "apps").document["spec"]["vpc"]["forProvider"],
        json!({
            "enableDnsSupport": true,
            "enableDnsHostnames": false,
            "instanceTenancy": "default",
            "tags": { "Name": "apps" },
        })
    );
}

/// Whether a subnet gives instances a public IP is its own setting: a subnet's
/// tier is where its route table sends 0.0.0.0/0, whatever the setting says.
#[test]
fn every_subnet_says_whether_it_gives_public_ips() {
    let mut site = tidy(NatGateways::Single);
    item(&mut site.subnets, "SubnetId", "subnet-1puba")["MapPublicIpOnLaunch"] = json!(false);
    item(&mut site.subnets, "SubnetId", "subnet-1pric")["MapPublicIpOnLaunch"] = json!(true);
    let result = scan_site(&site);
    clean(&result);
    assert!(standalone(&result).is_empty());
    assert_eq!(counts(&result), (20, 0, 1));
    let stated = network(&result, "main")["subnetLayout"]["forProvider"].clone();
    assert_eq!(stated["public-a"], subnet("main-public-a", false));
    assert_eq!(stated["public-b"], subnet("main-public-b", true));
    assert_eq!(stated["private-b"], subnet("main-private-b", false));
    assert_eq!(stated["private-c"], subnet("main-private-c", true));
    assert_eq!(
        adopted_at(&result, "subnet-1puba"),
        "spec.networks[main].subnetLayout.externalNames.public-a"
    );

    // On each item of a list.
    let mut site = uneven(ACCOUNT);
    item(&mut site.subnets, "SubnetId", "subnet-7puba")["MapPublicIpOnLaunch"] = json!(false);
    let spec = own_network(&scan_site(&site), "apps").document["spec"].clone();
    assert_eq!(
        spec["subnets"][0]["forProvider"],
        subnet("apps-public-a", false)
    );
    assert_eq!(
        spec["subnets"][1]["forProvider"],
        subnet("apps-private-a", false)
    );
}

#[test]
fn nat_in_a_listed_network_follows_the_public_subnets() {
    let nat = |site: &Site| own_network(&scan_site(site), "apps").document["spec"]["nat"].clone();
    let subnets = |public: &[&str], private: &[&str]| -> Vec<(bool, String, String)> {
        let public = public
            .iter()
            .enumerate()
            .map(|(index, zone)| (true, zone.to_string(), format!("10.7.{index}.0/24")));
        let private = private.iter().enumerate().map(|(index, zone)| {
            (
                false,
                zone.to_string(),
                format!("10.7.{}.0/24", 100 + index),
            )
        });
        public.chain(private).collect()
    };
    let listed = |public: &[&str], private: &[&str]| {
        let owned = subnets(public, private);
        let borrowed: Vec<(bool, &str, &str)> = owned
            .iter()
            .map(|(public, zone, range)| (*public, zone.as_str(), range.as_str()))
            .collect();
        let mut site = site();
        site.listed("7", "apps", "10.7.0.0/16", &borrowed, false);
        site
    };
    let send = |site: &mut Site, zone: &str, gateway: &str| {
        site.add_route(
            &format!("rtb-7pri{zone}"),
            "DestinationCidrBlock",
            "0.0.0.0/0",
            "NatGatewayId",
            gateway,
        );
    };

    // One gateway, not in the first of all zones (which has no public subnet).
    let mut site = listed(&["b"], &["a", "b"]);
    let gateway = site.nat_gateway("vpc-7", "7b", "apps-nat-b", "subnet-7pubb");
    send(&mut site, "a", &gateway);
    send(&mut site, "b", &gateway);
    assert_eq!(
        nat(&site),
        json!({
            "enabled": true,
            "strategy": "SingleAz",
            "singleAzSuffix": "b",
            "externalNames": { "b": "nat-7b" },
            "eipExternalNames": { "b": "eipalloc-7b" },
            "forProvider": { "b": { "connectivityType": "public", "tags": { "Name": "apps-nat-b" } } },
            "eipForProvider": { "b": { "domain": "vpc", "tags": { "Name": "apps-nat-b-eip" } } },
            "managementPolicies": ["Observe"],
        })
    );

    // One per zone that has a public subnet; zone c has none, and its private
    // route table then has no NAT route.
    let per_zone = || {
        let mut site = listed(&["a", "b"], &["a", "b", "c"]);
        for zone in ["a", "b"] {
            let gateway = site.nat_gateway(
                "vpc-7",
                &format!("7{zone}"),
                "",
                &format!("subnet-7pub{zone}"),
            );
            send(&mut site, zone, &gateway);
        }
        site
    };
    assert_eq!(
        shape(&nat(&per_zone())),
        json!({
            "enabled": true,
            "strategy": "HighlyAvailable",
            "externalNames": { "a": "nat-7a", "b": "nat-7b" },
            "eipExternalNames": { "a": "eipalloc-7a", "b": "eipalloc-7b" },
            "managementPolicies": ["Observe"],
        })
    );

    // Zone c borrowing zone a's gateway: one gateway for all, and the table of
    // zone b states that it uses the one beside it.
    let mut site = per_zone();
    send(&mut site, "c", "nat-7a");
    let result = scan_site(&site);
    clean(&result);
    let spec = &own_network(&result, "apps").document["spec"];
    assert_eq!(spec["nat"]["strategy"], "SingleAz");
    assert_eq!(spec["nat"]["additionalAzSuffixes"], json!(["b"]));
    assert_eq!(
        spec["routeTables"]["routes"],
        json!({ "private-b": [{ "destination": "0.0.0.0/0", "target": "nat-7b", "externalName": "rtb-7prib_0.0.0.0/0" }] })
    );
    assert_eq!(counts(&result).1, 0);
}

/// The pieces of `outpost`, below, whose settings no template mentions.
fn settings_of(spec: &Value) -> [Value; 5] {
    let subnet = |id: &str| -> Value {
        match spec["subnets"].as_array() {
            Some(subnets) => subnets
                .iter()
                .find(|subnet| subnet["externalName"] == id)
                .unwrap()["forProvider"]
                .clone(),
            None => {
                let names = spec["subnetLayout"]["externalNames"].as_object().unwrap();
                let (key, _) = names.iter().find(|(_, name)| *name == id).unwrap();
                spec["subnetLayout"]["forProvider"][key].clone()
            }
        }
    };
    [
        subnet("subnet-1pria"),
        subnet("subnet-1prib"),
        spec["nat"]["eipForProvider"]["a"].clone(),
        spec["transitGateway"]["forProvider"].clone(),
        spec["flowLogs"]["forProvider"].clone(),
    ]
}

/// What a spec leaves out the provider turns off or resets, so a setting that
/// is not at that value is stated, and one that is goes unsaid: the network of
/// a VPC at its defaults is the one written before the scan read any of this.
#[test]
fn settings_no_template_mentions_are_stated_unless_silence_means_the_same() {
    let outpost = |listed: bool, answers: &dyn Fn(&mut Site)| -> ScanResult {
        with(&|site| {
            site.attachments.push(json!({
                "TransitGatewayAttachmentId": "tgw-attach-1", "TransitGatewayId": "tgw-1", "VpcId": "vpc-1", "VpcOwnerId": ACCOUNT,
                "State": "available", "SubnetIds": ["subnet-1pria"], "Tags": [],
            }));
            site.flow_logs.push(json!({
                "FlowLogId": "fl-1", "ResourceId": "vpc-1", "TrafficType": "ALL", "LogDestinationType": "s3",
                "LogDestination": "arn:aws:s3:::logs", "Tags": [],
            }));
            if listed {
                site.set_subnet("subnet-1pria", json!({ "CidrBlock": "10.9.200.0/24" }));
            }
            answers(site);
        })
    };
    let spec = |result: &ScanResult, listed: bool| match listed {
        true => own_network(result, "main").document["spec"].clone(),
        false => network(result, "main"),
    };
    // Answers of an `aws` that knows none of the settings.
    let untold = |site: &mut Site| {
        for subnet in &mut site.subnets {
            for key in [
                "EnableDns64",
                "Ipv6Native",
                "PrivateDnsNameOptionsOnLaunch",
                "MapCustomerOwnedIpOnLaunch",
            ] {
                subnet.as_object_mut().unwrap().remove(key);
            }
        }
    };
    let at_defaults = |site: &mut Site| {
        item(
            &mut site.attachments,
            "TransitGatewayAttachmentId",
            "tgw-attach-1",
        )["Options"] = json!({ "ApplianceModeSupport": "disable", "DnsSupport": "enable", "Ipv6Support": "disable" });
        let flow_log = item(&mut site.flow_logs, "FlowLogId", "fl-1");
        flow_log["DestinationOptions"] = json!({ "FileFormat": "plain-text", "HiveCompatiblePartitions": false, "PerHourPartition": false });
        flow_log["TagFieldSpecifications"] = json!([]);
    };
    let changed = |site: &mut Site| {
        site.set_subnet(
            "subnet-1pria",
            json!({
                "CustomerOwnedIpv4Pool": "ipv4pool-coip-1", "MapCustomerOwnedIpOnLaunch": true,
                "OutpostArn": "arn:aws:outposts:us-east-1:100000000001:outpost/op-1",
            }),
        );
        site.set_subnet(
            "subnet-1prib",
            json!({
                "EnableDns64": true, "EnableLniAtDeviceIndex": 1, "Ipv6Native": true,
                "PrivateDnsNameOptionsOnLaunch": { "EnableResourceNameDnsARecord": true, "EnableResourceNameDnsAAAARecord": true },
            }),
        );
        item(&mut site.addresses, "AllocationId", "eipalloc-1a")["CustomerOwnedIpv4Pool"] =
            json!("ipv4pool-coip-1");
        item(
            &mut site.attachments,
            "TransitGatewayAttachmentId",
            "tgw-attach-1",
        )["Options"] = json!({ "ApplianceModeSupport": "enable", "DnsSupport": "disable", "Ipv6Support": "enable" });
        let flow_log = item(&mut site.flow_logs, "FlowLogId", "fl-1");
        flow_log["DestinationOptions"] = json!({ "FileFormat": "parquet", "HiveCompatiblePartitions": false, "PerHourPartition": true });
        flow_log["TagFieldSpecifications"] =
            json!([{ "ResourceType": "instance", "TagKeys": ["team"] }]);
    };
    for listed in [false, true] {
        let before = outpost(listed, &untold);
        clean(&before);
        assert_eq!(outcome(&outpost(listed, &at_defaults)), outcome(&before));

        let result = outpost(listed, &changed);
        clean(&result);
        assert_eq!(counts(&result), counts(&before));
        // Each states what it stated before, and the settings with it.
        let mut wanted = settings_of(&spec(&before, listed));
        for (settings, more) in wanted.iter_mut().zip([
            json!({
                "customerOwnedIpv4Pool": "ipv4pool-coip-1", "mapCustomerOwnedIpOnLaunch": true,
                "outpostArn": "arn:aws:outposts:us-east-1:100000000001:outpost/op-1",
            }),
            json!({
                "enableDns64": true, "enableLniAtDeviceIndex": 1, "ipv6Native": true,
                "enableResourceNameDnsARecordOnLaunch": true, "enableResourceNameDnsAaaaRecordOnLaunch": true,
            }),
            json!({ "customerOwnedIpv4Pool": "ipv4pool-coip-1" }),
            json!({ "applianceModeSupport": "enable", "dnsSupport": "disable", "ipv6Support": "enable" }),
            json!({
                "destinationOptions": { "fileFormat": "parquet", "hiveCompatiblePartitions": false, "perHourPartition": true },
                "tagFieldSpecification": [{ "resourceType": "instance", "tagKeys": ["team"] }],
            }),
        ]) {
            settings.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        }
        assert_eq!(settings_of(&spec(&result, listed)), wanted);
    }
}

#[test]
fn a_network_of_its_own_never_takes_the_name_of_one_the_foundation_renders() {
    let mut site = site();
    // The Foundation `acme` renders this one as the XR `acme-core`.
    site.layout("0abc0001", "core", "10.1.0.0/16", &["a"], NatGateways::None);
    let private_only = |site: &mut Site, tag: &str, name: &str| {
        site.listed(
            tag,
            name,
            "10.2.0.0/16",
            &[(false, "a", "10.2.0.0/24")],
            false,
        );
    };
    private_only(&mut site, "0abc0002", "acme-core");
    private_only(&mut site, "0abc0003", "Apps (EU)");
    private_only(&mut site, "0abc0004", "apps-eu");
    let nameless = site.listed(
        "0abc0005",
        "",
        "10.2.0.0/16",
        &[(false, "a", "10.2.0.0/24")],
        false,
    );
    item(&mut site.vpcs, "VpcId", &nameless)["Tags"] = json!([]);
    let result = scan_site(&site);
    clean(&result);

    assert_eq!(networks(&result).len(), 1);
    assert_eq!(
        network(&result, "core")["vpc"]["externalName"],
        "vpc-0abc0001"
    );
    let written: Vec<(&str, &str, &str)> = standalone(&result)
        .into_iter()
        .map(|manifest| {
            (
                manifest.document["metadata"]["name"].as_str().unwrap(),
                manifest.document["spec"]["vpc"]["externalName"]
                    .as_str()
                    .unwrap(),
                // The subnet is named after the XR, so two XRs never render the same one.
                manifest.document["spec"]["subnets"][0]["name"]
                    .as_str()
                    .unwrap(),
            )
        })
        .collect();
    assert_eq!(
        written,
        [
            (
                "acme-core-bc0002",
                "vpc-0abc0002",
                "acme-core-bc0002-private-a"
            ),
            ("apps-eu", "vpc-0abc0003", "apps-eu-private-a"),
            ("apps-eu-bc0004", "vpc-0abc0004", "apps-eu-bc0004-private-a"),
            ("vpc-bc0005", "vpc-0abc0005", "vpc-bc0005-private-a"),
        ]
    );
    assert_eq!(
        own_network(&result, "apps-eu-bc0004").path,
        "networks/100000000001/us-east-1/apps-eu-bc0004.yaml"
    );
    assert_eq!(adopted_by(&result, "vpc-0abc0001"), "Foundation/acme");
    assert_eq!(
        adopted_by(&result, "subnet-0abc0004pria"),
        "Network/apps-eu-bc0004"
    );
    assert_eq!(
        adopted_at(&result, "subnet-0abc0004pria"),
        "spec.subnets[apps-eu-bc0004-private-a].externalName"
    );
}

#[test]
fn a_network_of_its_own_in_the_management_account_uses_the_foundations_provider_config() {
    let mut aws = small_org();
    uneven(ACCOUNT).install(&mut aws);
    let result = scan(&aws, &options(&[REGION])).unwrap();
    clean(&result);
    let manifest = own_network(&result, "apps");
    assert_eq!(manifest.path, "networks/management/us-east-1/apps.yaml");
    assert_eq!(
        manifest.document["spec"]["providerConfigRef"],
        json!({ "name": "default", "kind": "ProviderConfig" })
    );

    // An account outside the Foundation has no ProviderConfig to be reached through.
    let mut aws = small_org();
    uneven("400000000004").install(&mut aws);
    let result = scan(&aws, &options(&[REGION])).unwrap();
    assert!(standalone(&result).is_empty());
    assert_eq!(
        misfit(&result, "vpc-7"),
        "is in account 400000000004, which is not one of the Foundation's accounts, so no generated Network can reach it"
    );
}

#[test]
fn a_listed_network_writes_out_ipv4_ranges_and_names_an_ipv6_pool_by_its_id() {
    let pooled = |range: &str| {
        let mut site = uneven(NETWORK);
        site.listed_ipv6("7", range, &[]);
        let block = &mut item(&mut site.vpcs, "VpcId", "vpc-7")["Ipv6CidrBlockAssociationSet"][0];
        block["Ipv6Pool"] = json!("IPAM Managed");
        site
    };
    let ipv4 = (
        USE1,
        vec![
            given("vpc", "vpc-7", "10.7.0.0/16"),
            given("subnet", "subnet-7pria", "10.7.16.0/20"),
        ],
    );

    // A private range from a pool the Foundation's own IPAM holds. A Network
    // has no reference by name, and with listed subnets no pool for IPv4.
    let result = scan_pooled(
        &pooled("fd7a:c3e0:1210:12"),
        &[
            ipv4.clone(),
            (
                ULA_USE1,
                vec![given("vpc", "vpc-7", "fd7a:c3e0:1210:1200::/56")],
            ),
        ],
    );
    clean(&result);
    assert!(networks(&result).is_empty());
    let manifest = own_network(&result, "apps");
    assert_eq!(manifest.path, "networks/network/us-east-1/apps.yaml");
    let spec = &manifest.document["spec"];
    assert_eq!(spec["providerConfigRef"]["name"], "network");
    assert_eq!(
        shape(&spec["vpc"]),
        json!({ "externalName": "vpc-7", "managementPolicies": ["Observe"], "cidr": "10.7.0.0/16" })
    );
    assert_eq!(
        spec["ipam"],
        json!({ "ipv6Ula": { "enabled": true, "poolId": ULA_USE1, "netmaskLength": 56 } })
    );
    assert_eq!(spec["subnets"][1]["cidr"], "10.7.16.0/20");

    // A public range from a pool, which only a Network of its own can say.
    let result = scan_pooled(
        &pooled("2600:1f28:3d:c1"),
        &[
            ipv4.clone(),
            (
                PUBLIC_V6,
                vec![given("vpc", "vpc-7", "2600:1f28:3d:c100::/56")],
            ),
        ],
    );
    clean(&result);
    assert_eq!(
        own_network(&result, "apps").document["spec"]["ipam"],
        json!({ "ipv6Gua": { "enabled": true, "poolId": PUBLIC_V6, "netmaskLength": 56 } })
    );

    // A pool the scan cannot name stops this form as it stops the layout.
    let result = scan_pooled(&pooled("fd7a:c3e0:1210:12"), &[ipv4]);
    assert!(standalone(&result).is_empty());
    assert!(misfit(&result, "vpc-7").contains("no IPAM pool this scan read lists it"));
}

// ---------------------------------------------------------------------------
// The demo organization
// ---------------------------------------------------------------------------

/// The demo organization, scanned for IPAM and networks.
fn demo_scan() -> ScanResult {
    scan(
        &synth::acme(),
        &only(&["ipam", "network"], synth::DEMO_REGIONS),
    )
    .unwrap()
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
        (
            name.to_string(),
            account.map(str::to_string),
            region.to_string(),
            nat.to_string(),
        )
    };
    let mut wanted = vec![
        row("tools", None, "us-east-1", "SingleAz"),
        row("log-archive", Some("log-archive"), "us-east-1", "None"),
        row("audit-private", Some("audit"), "eu-west-1", "None"),
        row("platform", Some("network"), "us-east-1", "SingleAz"),
        row("core", Some("network"), "us-east-1", "None"),
        row("core-440001", Some("network"), "eu-west-1", "SingleAz"),
        row("checkout", Some("storefront-staging"), "us-east-1", "None"),
        row("edge", Some("network"), "us-east-1", "None"),
        row("billing", Some("network"), "us-east-1", "None"),
        row(
            "storefront-prod",
            Some("storefront-prod"),
            "us-east-1",
            "HighlyAvailable",
        ),
        row(
            "storefront-staging-eu",
            Some("storefront-staging"),
            "eu-west-1",
            "SingleAz",
        ),
        row("legacy-app", Some("legacy-app"), "us-east-1", "SingleAz"),
        row("legacy-app-eu", Some("legacy-app"), "eu-west-1", "SingleAz"),
        row("data-prod", Some("data-prod"), "us-east-1", "SingleAz"),
    ];
    let mut found = summary.clone();
    found.sort();
    wanted.sort();
    assert_eq!(found, wanted);

    assert_eq!(
        shape(&network(&result, "storefront-prod")),
        json!({
            "name": "storefront-prod",
            "account": "storefront-prod",
            "region": "us-east-1",
            "managementPolicies": ["Observe"],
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

    // Both ranges of "platform" came from pools the Foundation's IPAM holds:
    // they are named, and no range is written out.
    let platform = network(&result, "platform");
    assert_eq!(
        platform["ipam"],
        json!({
            "ipv4": { "poolRef": "use1", "netmaskLength": 16 },
            "ipv6Ula": { "poolRef": "ula-use1", "netmaskLength": 56 },
        })
    );
    assert_eq!(
        shape(&platform["vpc"]),
        json!({ "externalName": "vpc-0a440002", "managementPolicies": ["Observe"] })
    );
    assert_eq!(
        platform["egressOnlyInternetGateway"]["externalName"],
        "eigw-0a440002"
    );
    assert!(platform["subnetLayout"].get("ipv4PoolId").is_none());
    // Its one NAT gateway is in the second zone.
    assert_eq!(
        network(&result, "storefront-staging-eu")["nat"]["singleAzSuffix"],
        "b"
    );
    assert_eq!(
        adopted_at(&result, "nat-0e880001b"),
        "spec.networks[storefront-staging-eu].nat.externalNames.b"
    );

    // DNS hostnames were never turned on, and the network says so.
    assert_eq!(
        network(&result, "log-archive")["vpc"],
        json!({
            "externalName": "vpc-0a220001",
            "managementPolicies": ["Observe"],
            "forProvider": {
                "enableDnsSupport": true,
                "enableDnsHostnames": false,
                "instanceTenancy": "default",
                "tags": { "Name": "log-archive" },
            },
            "cidr": "10.2.0.0/16",
        })
    );
    // Private subnets only, where the layout puts them: the public tier is
    // off, so there are no gateways, no public route table, and NAT is off.
    let audit = network(&result, "audit-private");
    assert_eq!(
        shape(&audit["subnetLayout"]),
        json!({
            "availabilityZones": ["a", "b"],
            "public": { "enabled": false },
            "private": { "enabled": true, "netmaskLength": 20 },
            "externalNames": { "private-a": "subnet-0e330001pria", "private-b": "subnet-0e330001prib" },
            "managementPolicies": ["Observe"],
        })
    );
    assert!(audit.get("internetGateway").is_none());
    assert_eq!(
        audit["routeTables"]["externalNames"],
        json!({ "private-a": "rtb-0e330001pria", "private-b": "rtb-0e330001prib" })
    );
    assert_eq!(
        audit["nat"],
        json!({ "enabled": false, "strategy": "None" })
    );
    // On dedicated hardware, with a flow log to a bucket that carries no tags.
    assert_eq!(audit["vpc"]["forProvider"]["instanceTenancy"], "dedicated");
    assert_eq!(
        audit["flowLogs"],
        json!({
            "enabled": true,
            "externalName": "fl-0e330001",
            "managementPolicies": ["Observe"],
            "config": { "destination": "s3", "logDestinationArn": "arn:aws:s3:::acme-flow-logs", "trafficType": "ALL" },
            // Its files are not the plain text ones of the default.
            "forProvider": {
                "destinationOptions": { "fileFormat": "parquet", "hiveCompatiblePartitions": true, "perHourPartition": true },
                "maxAggregationInterval": 600,
                "tags": {},
            },
        })
    );

    // What each resource states for itself. Tags of AWS's own and the ones a
    // provider left are not anyone's to state.
    let tools = network(&result, "tools");
    assert_eq!(
        tools["vpc"]["forProvider"]["tags"],
        json!({ "Name": "tools" })
    );
    assert_eq!(
        tools["nat"]["eipForProvider"],
        json!({ "a": { "domain": "vpc", "tags": { "Name": "tools-nat-a-eip" } } })
    );
    assert_eq!(
        platform["vpc"]["forProvider"]["tags"],
        json!({ "Name": "platform", "ipam": "acme" })
    );
    let storefront = network(&result, "storefront-prod");
    assert_eq!(
        storefront["subnetLayout"]["forProvider"]["private-b"],
        json!({
            "mapPublicIpOnLaunch": false,
            "tags": { "Name": "storefront-prod-private-b", "env": "prod", "team": "storefront" },
        })
    );
    assert!(storefront.get("tags").is_none());
    // Public subnets that give no public IPs, and one that does not assign
    // from its IPv6 range: both stay where the layout puts them.
    let log_archive = network(&result, "log-archive");
    assert_eq!(
        log_archive["subnetLayout"]["forProvider"]["public-a"]["mapPublicIpOnLaunch"],
        false
    );
    let data = network(&result, "data-prod");
    assert_eq!(
        data["subnetLayout"]["forProvider"]["public-a"]["assignIpv6AddressOnCreation"],
        false
    );
    assert_eq!(
        data["subnetLayout"]["forProvider"]["public-b"]["assignIpv6AddressOnCreation"],
        true
    );
    // Its first flow log was made by log group name.
    assert_eq!(
        data["flowLogs"]["config"],
        json!({
            "destination": "cloudwatch",
            "logDestinationArn": "arn:aws:logs:us-east-1:777777777777:log-group:/vpc/data-prod",
            "iamRoleArn": "arn:aws:iam::777777777777:role/flow-logs",
            "trafficType": "ALL",
        })
    );
    assert_eq!(
        data["flowLogs"]["forProvider"],
        json!({
            "maxAggregationInterval": 600,
            "tagFieldSpecification": [{ "resourceType": "instance", "tagKeys": ["team", "service"] }],
            "tags": { "Name": "data-prod-flow-logs" },
        })
    );
    // The second goes to a delivery stream, and there are VPC endpoints for S3
    // on the private route tables and for ECR in two private subnets, with
    // the VPC's default security group next to its own. It is one of the
    // Foundation's networks for all that.
    assert_eq!(
        data["additionalFlowLogs"],
        json!([{
            "name": "fl-0a770001stream",
            "externalName": "fl-0a770001stream",
            "managementPolicies": ["Observe"],
            "config": {
                "destination": "kinesis-data-firehose",
                "logDestinationArn": "arn:aws:firehose:us-east-1:777777777777:deliverystream/rejected-traffic",
                "trafficType": "REJECT",
            },
            "forProvider": { "maxAggregationInterval": 600, "tags": {} },
        }])
    );
    assert_eq!(
        data["vpcEndpoints"],
        json!([{
            "name": "ecr-api",
            "type": "Interface",
            "serviceName": "com.amazonaws.us-east-1.ecr.api",
            "externalName": "vpce-0a770001ecr",
            "managementPolicies": ["Observe"],
            "subnets": ["private-a", "private-b"],
            "securityGroupIds": ["sg-0a770001def", "sg-0a770001ecr"],
            "privateDnsEnabled": true,
            "forProvider": { "tags": { "Name": "data-prod-ecr" } },
        }, {
            "name": "s3",
            "type": "Gateway",
            "serviceName": "com.amazonaws.us-east-1.s3",
            "externalName": "vpce-0a770001s3",
            "managementPolicies": ["Observe"],
            "routeTables": ["private-a", "private-b", "private-c"],
            "forProvider": { "tags": {} },
        }])
    );
    assert!(out_of_scope(&result, "vpce-0a770001db")
        .contains("com.amazonaws.us-east-1.rds that an AWS service made"));
    assert!(data["routeTables"].get("routes").is_none());
    // One to a delivery stream in the Log Archive account.
    assert_eq!(
        network(&result, "core-440001")["flowLogs"],
        json!({
            "enabled": true,
            "externalName": "fl-0e440001",
            "managementPolicies": ["Observe"],
            "config": {
                "logDestinationArn": "arn:aws:firehose:eu-west-1:222222222222:deliverystream/flow-logs",
                "trafficType": "ALL",
            },
            "forProvider": {
                "logDestinationType": "kinesis-data-firehose",
                "iamRoleArn": "arn:aws:iam::444444444444:role/flow-logs-out",
                "deliverCrossAccountRole": "arn:aws:iam::222222222222:role/flow-logs-in",
                "maxAggregationInterval": 60,
                "tags": { "Name": "core-to-log-archive" },
            },
        })
    );
    // The attachment to the transit gateway, in the three private subnets.
    assert_eq!(
        network(&result, "core")["transitGateway"],
        json!({
            "enabled": true,
            "externalName": "tgw-attach-0a440001",
            "managementPolicies": ["Observe"],
            "config": { "tgwId": "tgw-0a440001" },
            "forProvider": {
                "applianceModeSupport": "enable",
                "subnetIdRefs": [
                    { "name": "acme-core-private-a" },
                    { "name": "acme-core-private-b" },
                    { "name": "acme-core-private-c" },
                ],
                "tags": {},
            },
        })
    );
    for id in [
        "tgw-attach-0a440001",
        "fl-0e330001",
        "fl-0e440001",
        "vpc-0a770001",
        "fl-0a770001",
        "fl-0a770001stream",
        "vpce-0a770001s3",
        "tgw-attach-0e130001",
        "vpce-0e130001ecr",
    ] {
        assert_eq!(adopted_by(&result, id), "Foundation/acme", "{id}");
    }
    // The layout but for one route table the private subnets of both zones
    // share: one of the Foundation's networks, with its subnets listed.
    let legacy_eu = network(&result, "legacy-app-eu");
    assert!(legacy_eu.get("subnetLayout").is_none());
    let listed: Vec<(&str, Option<&str>)> = legacy_eu["subnets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|subnet| {
            (
                subnet["name"].as_str().unwrap(),
                subnet["routeTable"].as_str(),
            )
        })
        .collect();
    assert_eq!(
        listed,
        [
            ("acme-legacy-app-eu-public-a", None),
            ("acme-legacy-app-eu-public-b", None),
            ("acme-legacy-app-eu-private-a", None),
            ("acme-legacy-app-eu-private-b", Some("a")),
        ]
    );
    assert_eq!(
        legacy_eu["vpcEndpoints"][0]["subnets"],
        json!(["acme-legacy-app-eu-private-b"])
    );
    // Its second IPv4 range, and the route to that transit gateway.
    let core = network(&result, "core");
    assert_eq!(
        core["vpc"]["secondaryCidrs"],
        json!([{ "name": "100-64-0-0-16", "cidr": "100.64.0.0/16", "externalName": "vpc-cidr-assoc-0a440001second" }])
    );
    assert_eq!(
        core["routeTables"]["routes"]["private-b"],
        json!([{ "destination": "10.0.0.0/8", "target": "tgw-0a440001", "externalName": "rtb-0a440001prib_10.0.0.0/8" }])
    );

    // What only a list of subnets says is a Network of its own.
    let mut own: Vec<(&str, &str)> = standalone(&result)
        .into_iter()
        .map(|manifest| {
            (
                manifest.path.as_str(),
                manifest.document["spec"]["providerConfigRef"]["name"]
                    .as_str()
                    .unwrap(),
            )
        })
        .collect();
    own.sort();
    assert_eq!(
        own,
        [
            ("networks/data-prod/eu-west-1/analytics.yaml", "data-prod"),
            ("networks/dev/eu-west-1/dev-eu.yaml", "dev"),
            ("networks/dev/us-east-1/dev.yaml", "dev"),
            ("networks/sandbox/eu-west-1/v6-mixed.yaml", "sandbox"),
            ("networks/sandbox/eu-west-1/v6-only.yaml", "sandbox"),
            (
                "networks/shared-services/us-east-1/shared.yaml",
                "shared-services"
            ),
        ]
    );
    // A public subnet in one zone only, and on every subnet a /64 of the
    // VPC's Amazon-provided range, which only the one in zone b assigns from.
    assert_eq!(
        shape(&own_network(&result, "analytics").document["spec"]),
        json!({
            "region": "eu-west-1",
            "providerConfigRef": { "name": "data-prod", "kind": "ProviderConfig" },
            "managementPolicies": ["Observe"],
            "vpc": {
                "externalName": "vpc-0e770001",
                "managementPolicies": ["Observe"],
                "cidr": "10.21.0.0/16",
                "ipv6": { "amazonProvided": { "enabled": true } },
            },
            "subnets": [
                {
                    "name": "analytics-public-a", "externalName": "subnet-0e770001puba",
                    "managementPolicies": ["Observe"], "cidr": "10.21.0.0/24", "availabilityZone": "a", "public": true,
                    "ipv6": { "amazonProvidedCidr": "2a05:d018:abc:de00::/64", "assignAddressOnCreation": false },
                },
                {
                    "name": "analytics-private-a", "externalName": "subnet-0e770001pria",
                    "managementPolicies": ["Observe"], "cidr": "10.21.16.0/20", "availabilityZone": "a", "public": false,
                    "ipv6": { "amazonProvidedCidr": "2a05:d018:abc:de01::/64", "assignAddressOnCreation": false },
                },
                {
                    "name": "analytics-private-b", "externalName": "subnet-0e770001prib",
                    "managementPolicies": ["Observe"], "cidr": "10.21.32.0/20", "availabilityZone": "b", "public": false,
                    "ipv6": { "amazonProvidedCidr": "2a05:d018:abc:de02::/64", "assignAddressOnCreation": true },
                },
            ],
            "internetGateway": { "externalName": "igw-0e770001", "managementPolicies": ["Observe"] },
            "egressOnlyInternetGateway": { "externalName": "eigw-0e770001", "managementPolicies": ["Observe"] },
            "routeTables": {
                "externalNames": {
                    "public": "rtb-0e770001pub", "private-a": "rtb-0e770001pria", "private-b": "rtb-0e770001prib",
                },
                "associationExternalNames": {
                    "public-a": "rtbassoc-0e770001puba",
                    "private-a": "rtbassoc-0e770001pria", "private-b": "rtbassoc-0e770001prib",
                },
                "managementPolicies": ["Observe"],
            },
            "nat": {
                "enabled": true,
                "strategy": "SingleAz",
                "externalNames": { "a": "nat-0e770001a" },
                "eipExternalNames": { "a": "eipalloc-0e770001a" },
                "managementPolicies": ["Observe"],
            },
        })
    );
    // Every piece of it is adopted, under that Network.
    let analytics: Vec<&Entry> = result
        .ledger
        .entries
        .iter()
        .filter(|entry| {
            KINDS.contains(&entry.resource.kind.as_str()) && entry.resource.id.contains("0e770001")
        })
        .collect();
    assert_eq!(analytics.len(), 15);
    for entry in analytics {
        match &entry.disposition {
            Disposition::Adopted { xr, .. } => {
                assert_eq!(xr, "Network/analytics", "{}", entry.resource.id)
            }
            Disposition::OutOfScope { .. } => assert_eq!(entry.resource.id, "rtb-0e770001main"),
            other => panic!("{} is {other:?}", entry.resource.id),
        }
    }
    // The layout, with an IPv6 range from a public pool.
    let edge = network(&result, "edge");
    assert_eq!(
        edge["ipam"],
        json!({ "ipv6Gua": { "enabled": true, "poolId": "ipam-pool-0a1b2c3d4e5f6a7b4", "netmaskLength": 56 } })
    );
    assert_eq!(
        shape(&edge["vpc"]),
        json!({ "externalName": "vpc-0a440003", "managementPolicies": ["Observe"], "cidr": "10.44.0.0/16" })
    );
    assert_eq!(edge["subnetLayout"]["availabilityZones"], json!(["a", "b"]));
    assert_eq!(
        edge["subnetLayout"]["externalNames"]["private-b"],
        "subnet-0a440003prib"
    );
    assert_eq!(
        edge["subnetLayout"]["forProvider"]["private-b"]["enableDns64"],
        true
    );
    assert!(edge["subnetLayout"]["forProvider"]["public-b"]
        .get("enableDns64")
        .is_none());
    assert!(edge.get("subnets").is_none());
    assert_eq!(
        adopted_at(&result, "eigw-0a440003"),
        "spec.networks[edge].egressOnlyInternetGateway.externalName"
    );
    // A second public subnet in zone a, which the attachment is in: named as
    // the list names it.
    let dev = &own_network(&result, "dev").document["spec"];
    assert_eq!(
        dev["transitGateway"],
        json!({
            "enabled": true,
            "externalName": "tgw-attach-0a990001",
            "managementPolicies": ["Observe"],
            "config": { "tgwId": "tgw-0a440001" },
            "forProvider": {
                "subnetIdRefs": [{ "name": "dev-private-b" }, { "name": "dev-private-c" }, { "name": "dev-public-a-2" }],
                "tags": { "Name": "dev-to-core" },
            },
        })
    );
    assert_eq!(adopted_by(&result, "tgw-attach-0a990001"), "Network/dev");
    assert_eq!(dev["subnets"].as_array().unwrap().len(), 7);
    assert_eq!(dev["subnets"][6]["name"], "dev-public-a-2");
    assert_eq!(dev["subnets"][6]["externalName"], "subnet-0a990001dmz");
    assert_eq!(
        dev["routeTables"]["associationExternalNames"]["dev-public-a-2"],
        "rtbassoc-0a990001dmz"
    );
    assert_eq!(
        dev["routeTables"]["associationExternalNames"]["public-a"],
        "rtbassoc-0a990001puba"
    );
    // Two zones on one private route table: the subnet in zone b names it. A
    // second table in zone a leads to a peered VPC and nowhere else.
    let dev_eu = &own_network(&result, "dev-eu").document["spec"];
    assert_eq!(
        dev_eu["routeTables"]["externalNames"],
        json!({ "public": "rtb-0e990001pub", "private-a": "rtb-0e990001pria", "private-a-2": "rtb-0e990001db" })
    );
    assert_eq!(
        dev_eu["routeTables"]["defaultRoutes"],
        json!({ "private-a-2": false })
    );
    assert_eq!(
        dev_eu["routeTables"]["routes"],
        json!({ "private-a-2": [{ "destination": "10.90.0.0/16", "target": "pcx-0e990001", "externalName": "rtb-0e990001db_10.90.0.0/16" }] })
    );
    let tables: Vec<(&str, Option<&str>)> = dev_eu["subnets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|subnet| {
            (
                subnet["name"].as_str().unwrap(),
                subnet["routeTable"].as_str(),
            )
        })
        .collect();
    assert_eq!(
        tables,
        [
            ("dev-eu-public-a", None),
            ("dev-eu-public-b", None),
            ("dev-eu-private-a", None),
            ("dev-eu-private-b", Some("a")),
            ("dev-eu-private-a-2", Some("a-2")),
        ]
    );
    // IPv6-only subnets next to others. Each says so where the others have
    // their IPv4 range, and the settings that are not what silence means.
    let mixed = &own_network(&result, "v6-mixed").document["spec"];
    let listed: Vec<Value> = mixed["subnets"].as_array().unwrap().to_vec();
    let ends: Vec<(&str, Option<&str>, bool, Option<bool>)> = listed
        .iter()
        .map(|subnet| {
            let end = subnet["name"]
                .as_str()
                .unwrap()
                .trim_start_matches("v6-mixed-");
            (
                end,
                subnet["routeTable"].as_str(),
                subnet.get("cidr").is_some(),
                subnet["ipv6"]["native"].as_bool(),
            )
        })
        .collect();
    assert_eq!(
        ends,
        [
            ("public-a", None, true, None),
            ("public-b", Some("b"), false, Some(true)),
            ("private-a", None, true, None),
            ("private-b", None, false, Some(true)),
            ("private-c", None, false, Some(true)),
            ("private-a-2", None, false, Some(true)),
        ]
    );
    assert_eq!(
        listed[3],
        json!({
            "name": "v6-mixed-private-b", "externalName": "subnet-0e1c0002prib", "managementPolicies": ["Observe"],
            "availabilityZone": "b", "public": false,
            "ipv6": { "native": true, "amazonProvidedCidr": "2a05:d018:abc:fd03::/64", "assignAddressOnCreation": true },
            "forProvider": {
                "enableDns64": true, "enableResourceNameDnsAaaaRecordOnLaunch": true, "mapPublicIpOnLaunch": false,
                "tags": { "Name": "v6-mixed-prib" },
            },
        })
    );
    assert_eq!(listed[4]["ipv6"]["assignAddressOnCreation"], false);
    assert!(listed
        .iter()
        .all(|subnet| subnet["forProvider"].get("ipv6Native").is_none()));
    // The table only IPv6-only subnets use has no `0.0.0.0/0` and need not say
    // so. NAT64 is a route it states, and so is the IPv4 one of the table that
    // has no `::/0`, which does say so.
    let tables = &mixed["routeTables"];
    assert_eq!(
        tables["externalNames"],
        json!({
            "public": "rtb-0e1c0002pub", "public-b": "rtb-0e1c0002pub6", "private-a": "rtb-0e1c0002pria",
            "private-b": "rtb-0e1c0002prib", "private-c": "rtb-0e1c0002db",
        })
    );
    assert_eq!(tables["defaultRoutes"], json!({ "private-c": false }));
    assert_eq!(
        tables["routes"],
        json!({
            "private-b": [{ "destination": "64:ff9b::/96", "target": "nat-0e1c0002a", "externalName": "rtb-0e1c0002prib_64:ff9b::/96" }],
            "private-c": [{ "destination": "0.0.0.0/0", "target": "nat-0e1c0002a", "externalName": "rtb-0e1c0002db_0.0.0.0/0" }],
        })
    );
    // The attachment is in the one private subnet with an IPv4 range.
    assert_eq!(
        mixed["transitGateway"]["forProvider"]["subnetIdRefs"],
        json!([{ "name": "v6-mixed-private-a" }])
    );
    // Nothing but such a subnet.
    let only = &own_network(&result, "v6-only").document["spec"];
    assert_eq!(only["subnets"][0]["ipv6"]["native"], true);
    assert!(
        only["routeTables"].get("defaultRoutes").is_none()
            && only["routeTables"].get("routes").is_none()
    );

    // Ranges of its own choosing, written as they are.
    let shared = &own_network(&result, "shared").document["spec"];
    assert_eq!(shared["subnets"][0]["cidr"], "10.50.101.0/24");
    assert_eq!(shared["subnets"][3]["cidr"], "10.50.1.0/24");
    assert_eq!(
        shared["nat"]["externalNames"],
        json!({ "a": "nat-0a550001a" })
    );
    assert_eq!(
        shared["flowLogs"],
        json!({
            "enabled": true,
            "externalName": "fl-0a550001",
            "managementPolicies": ["Observe"],
            "config": {
                "destination": "s3",
                "logDestinationArn": "arn:aws:s3:::acme-flow-logs/shared/",
                "trafficType": "REJECT",
            },
            // Its file options are the defaults, and go without saying.
            "forProvider": { "maxAggregationInterval": 600, "tags": { "Name": "shared-rejected" } },
        })
    );

    // No VPC is written twice.
    let mut written: Vec<String> = networks(&result)
        .iter()
        .map(|network| network["vpc"]["externalName"].as_str().unwrap().to_string())
        .chain(standalone(&result).into_iter().map(|manifest| {
            manifest.document["spec"]["vpc"]["externalName"]
                .as_str()
                .unwrap()
                .to_string()
        }))
        .collect();
    assert_eq!(written.len(), 20);
    written.sort();
    written.dedup();
    assert_eq!(written.len(), 20);

    let reason = misfit(&result, "vpc-0a150001");
    assert!(
        reason
            .contains("is in account 151515151515, which is not one of the Foundation's accounts"),
        "{reason}"
    );
    // Route tables nothing uses, with the routes they have. The three of
    // "platform" look like duplicates of two in use.
    assert_eq!(
        network(&result, "storefront-staging-eu")["routeTables"]["additionalKeys"],
        json!(["private-0e880001old"])
    );
    assert_eq!(
        platform["routeTables"]["additionalKeys"],
        json!([
            "private-0a440002dead1",
            "private-0a440002dead2",
            "public-0a440002dead3"
        ])
    );
    assert_eq!(
        platform["routeTables"]["forProvider"]["public-0a440002dead3"],
        json!({ "tags": { "hops.ops.com.ai/network": "platform", "hops.ops.com.ai/tier": "public" } })
    );
    assert_eq!(
        platform["routeTables"]["routes"].as_object().unwrap().len(),
        3
    );
    assert_eq!(
        platform["routeTables"]["routes"]["private-0a440002dead1"],
        json!([{ "destination": "::/0", "target": "eigw-0a440002", "externalName": "rtb-0a440002dead1_::/0" }])
    );
    let noted: Vec<(&str, bool)> = result
        .ledger
        .entries
        .iter()
        .filter_map(|entry| {
            Some((
                entry.resource.id.as_str(),
                entry.note.as_ref()?.contains("looks like a duplicate"),
            ))
        })
        .collect();
    assert_eq!(
        noted,
        [
            ("rtb-0a440002dead1", true),
            ("rtb-0a440002dead2", true),
            ("rtb-0a440002dead3", true),
            ("rtb-0e880001old", false)
        ]
    );
    for vpc in [
        "vpc-0a1d0001",
        "vpc-0a3d0001",
        "vpc-0a6d0001",
        "vpc-0a1c0001",
    ] {
        assert!(out_of_scope(&result, vpc).contains("default VPC"), "{vpc}");
    }
    // Shared into Storefront Prod, counted in the Network account.
    assert_eq!(
        entry(&result, "subnet-0a440001pria")
            .resource
            .account
            .as_deref(),
        Some("444444444444")
    );

    // Adopted: tools 20, log-archive 18, audit-private 8, platform 28, core 23,
    // core (eu) 16, storefront-prod 24, staging 16, edge 14, legacy-app 20,
    // checkout 8, billing 5, data-prod 25, legacy-app (eu) 16; and on their
    // own analytics 14, dev 23, dev-eu 18, shared 21, v6-only 5, v6-mixed 25.
    // Planning pools are the IPAM domain's to count. Left: Partner Lab's VPC
    // with the route in it, and two elastic IPs that no NAT gateway uses.
    assert_eq!(counts(&result), (347, 4, 37));
    assert!(misfit(&result, "rtb-0a150001main/10.0.0.0/8")
        .contains("its VPC vpc-0a150001 does not fit"));
    assert!(misfit(&result, "eipalloc-0a3d0001").contains("nothing uses this elastic IP"));
    assert!(misfit(&result, "eipalloc-0a660001ssh").contains("is on i-0a660001ssh"));
    assert!(out_of_scope(&result, "eipalloc-0a660001alb").contains("(`alb`)"));
}

#[test]
fn the_demo_scanned_without_ipam_does_not_guess_at_pools() {
    let result = scan(&synth::acme(), &options(synth::DEMO_REGIONS)).unwrap();
    clean(&result);
    assert!(!result.inventory.network.ipam_scanned);
    assert!(result.inventory.network.pool_allocations.is_empty());
    for vpc in [
        "vpc-0a440002",
        "vpc-0a440003",
        "vpc-0a880001",
        "vpc-0a440004",
    ] {
        let reason = misfit(&result, vpc);
        assert!(
            reason.contains("which pool is unknown because IPAM was not scanned"),
            "{vpc}: {reason}"
        );
    }
    assert!(networks(&result)
        .iter()
        .all(|network| network.get("ipam").is_none()));
    assert!(standalone(&result)
        .iter()
        .all(|manifest| manifest.document["spec"].get("ipam").is_none()));
    // "platform" with its 23 pieces, "edge" with its 13, "checkout" with its
    // 7 and "billing" with its 4 are misfits now.
    assert_eq!(counts(&result), (292, 55, 37));
}

#[test]
fn a_recorded_demo_scan_replays_to_the_same_networks() {
    let aws = synth::acme();
    let options = only(&["ipam", "network"], synth::DEMO_REGIONS);
    let dir = std::env::temp_dir().join(format!("hops-scan-network-test-{}", uuid::Uuid::new_v4()));
    aws.dump(&dir).unwrap();
    let live = scan(&aws, &options).unwrap();
    let replayed = scan(&ReplayAws::new(dir.clone()), &options).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    clean(&live);
    clean(&replayed);
    assert_eq!(outcome(&live), outcome(&replayed));
    assert_eq!(counts(&replayed), (347, 4, 37));
    assert_eq!(standalone(&replayed).len(), 6);
    // The inventory is what gets written next to the report.
    let inventory = serde_json::to_value(&live.inventory).unwrap();
    assert!(inventory["network"]["regions"].is_array());
    assert_eq!(inventory["network"]["ipam_scanned"], true);
}

/// The regions are read in the order `--region` gives, or in AWS's own when
/// none is given. Two VPCs of the demo's network account, one in each region,
/// are both called `core`; which of them keeps the name, and everything else
/// that is written, must be the same whichever region is read first.
#[test]
fn nothing_written_depends_on_the_order_the_regions_are_read_in() {
    let aws = synth::acme();
    let backwards: Vec<&str> = synth::DEMO_REGIONS.iter().rev().copied().collect();
    assert_ne!(backwards, synth::DEMO_REGIONS);
    let forwards = scan(&aws, &only(&["ipam", "network"], synth::DEMO_REGIONS)).unwrap();
    let backwards = scan(&aws, &only(&["ipam", "network"], &backwards)).unwrap();
    // The regions really were read the other way round.
    let first = |result: &ScanResult| result.inventory.network.regions[0].region.clone();
    assert_ne!(first(&forwards), first(&backwards));

    assert_eq!(outcome(&forwards), outcome(&backwards));
    for result in [&forwards, &backwards] {
        // The lower VPC id keeps the name.
        assert_eq!(
            network(result, "core")["vpc"]["externalName"],
            "vpc-0a440001"
        );
        assert_eq!(network(result, "core")["region"], "us-east-1");
        assert_eq!(
            network(result, "core-440001")["vpc"]["externalName"],
            "vpc-0e440001"
        );
        assert_eq!(network(result, "core-440001")["region"], "eu-west-1");
    }
}

/// The same for the order AWS lists VPCs in within one region.
#[test]
fn a_name_two_vpcs_want_goes_to_the_lower_id_whatever_order_aws_answers_in() {
    let names = |tags: [&str; 2]| {
        let mut site = site();
        for tag in tags {
            site.layout(tag, "twin", "10.9.0.0/16", &["a"], NatGateways::None);
        }
        let result = scan_site(&site);
        clean(&result);
        let mut named: Vec<(String, String)> = networks(&result)
            .iter()
            .map(|network| {
                let text = |value: &Value| value.as_str().unwrap().to_string();
                (
                    text(&network["vpc"]["externalName"]),
                    text(&network["name"]),
                )
            })
            .collect();
        named.sort();
        named
    };
    let wanted = vec![
        ("vpc-0abc0001".to_string(), "twin".to_string()),
        ("vpc-0abc0002".to_string(), "twin-bc0002".to_string()),
    ];
    assert_eq!(names(["0abc0001", "0abc0002"]), wanted);
    assert_eq!(names(["0abc0002", "0abc0001"]), wanted);
}
