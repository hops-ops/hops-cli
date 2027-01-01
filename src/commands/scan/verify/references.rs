//! Resolves the references a rendered managed resource sets (`vpcIdRef`,
//! `subnetIdSelector`, `subnetIdRefs`) to values, within the set of managed
//! resources the plan rendered, the way the provider would in a cluster.
//!
//! # Source
//! Which kind a reference points at and what it copies from it is read from
//! the provider's generated resolvers,
//! `apis/namespaced/<service>/v1beta1/zz_generated.resolvers.go` of
//! `crossplane-contrib/provider-upjet-aws` at tag **v2.11.0**, for the kinds
//! the Hops packages render. Each entry carries the line of its service's
//! file. Not confirmed against a cluster.
//!
//! # What is resolved
//! - `<field>Ref: { name }`: the rendered managed resource of the target
//!   kind with that object name.
//! - `<field>Refs: [{ name }, ...]`: each of them, into the list field.
//! - `<field>Selector: { matchLabels, matchControllerRef }`: the one
//!   rendered managed resource of the target kind whose labels include
//!   `matchLabels` (and, with `matchControllerRef`, that the same XR
//!   composes). Crossplane takes the first match when there are several;
//!   which is first is not knowable here, so several matches are left
//!   unresolved.
//! - A field that is already set keeps its value: Crossplane resolves a
//!   reference only into an empty field.
//!
//! What is copied from the target, per the resolver:
//! - its external name (`reference.ExternalName()`): what `identity` says
//!   the provider identifies it by;
//! - an observed field (`resource.ExtractResourceID()`, `ARNExtractor()`,
//!   `ExtractParamPath(x, true)`): that field of the target's live
//!   resource, from its `live/` synthesizer. Where the target's kind has no
//!   synthesizer yet, `id` is still known for kinds whose identifier AWS
//!   assigns (it is the external name); any other field is unresolved;
//! - a parameter (`ExtractParamPath(x, false)`): the target's own
//!   `spec.forProvider` field.
//!
//! # Assumptions
//! - Every rendered managed resource is in one namespace (the scan writes
//!   all its manifests into one), so a name finds its target across XRs. A
//!   name that two rendered resources of the target kind share is resolved
//!   to the one the same XR composes, else left unresolved.
//! - Crossplane labels every composed resource `crossplane.io/composite`
//!   with the name of the outermost XR; a selector on that label is matched
//!   against the outermost generated XR. No other label is added.
//! - A reference that is not in the table (a secret reference, a reference
//!   of a kind the packages did not render when the table was made) is left
//!   as it is and reported as unresolved.

use super::identity::{identify, rule_of, Identity, Rule};
use super::live::kind_of;
use super::packages::group_of;
use crate::commands::scan::domains::Inventory;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

pub const SOURCE: &str = "provider-upjet-aws v2.11.0 zz_generated.resolvers.go";

/// What a reference copies from its target.
pub enum Extract {
    ExternalName,
    /// A field of the target's `status.atProvider`.
    Observed(&'static str),
    /// A field of the target's `spec.forProvider`.
    Param(&'static str),
}

pub struct Reference {
    pub service: &'static str,
    pub kind: &'static str,
    /// The reference field without `Ref`/`Refs`/`Selector`, lower-cased.
    pub reference: &'static str,
    /// The field it fills, lower-cased.
    pub field: &'static str,
    pub to_group: &'static str,
    pub to_kind: &'static str,
    pub extract: Extract,
    /// Line of the service's resolvers file.
    pub line: u32,
}

pub const TABLE: &[Reference] = &[
    Reference {
        service: "athena",
        kind: "Workgroup",
        reference: "kmskeyarn",
        field: "kmskeyarn",
        to_group: "kms.aws.m.upbound.io",
        to_kind: "Key",
        extract: Extract::Observed("arn"),
        line: 181,
    },
    Reference {
        service: "cloudwatchevents",
        kind: "Rule",
        reference: "eventbusname",
        field: "eventbusname",
        to_group: "cloudwatchevents.aws.m.upbound.io",
        to_kind: "Bus",
        extract: Extract::ExternalName,
        line: 378,
    },
    Reference {
        service: "cloudwatchevents",
        kind: "Rule",
        reference: "rolearn",
        field: "rolearn",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "Role",
        extract: Extract::Observed("arn"),
        line: 398,
    },
    Reference {
        service: "cloudwatchevents",
        kind: "Target",
        reference: "taskdefinitionarn",
        field: "taskdefinitionarn",
        to_group: "ecs.aws.m.upbound.io",
        to_kind: "TaskDefinition",
        extract: Extract::Observed("arn"),
        line: 471,
    },
    Reference {
        service: "cloudwatchevents",
        kind: "Target",
        reference: "eventbusname",
        field: "eventbusname",
        to_group: "cloudwatchevents.aws.m.upbound.io",
        to_kind: "Bus",
        extract: Extract::ExternalName,
        line: 492,
    },
    Reference {
        service: "cloudwatchevents",
        kind: "Target",
        reference: "rolearn",
        field: "rolearn",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "Role",
        extract: Extract::Observed("arn"),
        line: 512,
    },
    Reference {
        service: "cloudwatchevents",
        kind: "Target",
        reference: "rule",
        field: "rule",
        to_group: "cloudwatchevents.aws.m.upbound.io",
        to_kind: "Rule",
        extract: Extract::ExternalName,
        line: 532,
    },
    Reference {
        service: "cur",
        kind: "ReportDefinition",
        reference: "s3bucket",
        field: "s3bucket",
        to_group: "s3.aws.m.upbound.io",
        to_kind: "Bucket",
        extract: Extract::ExternalName,
        line: 32,
    },
    Reference {
        service: "ec2",
        kind: "EIP",
        reference: "instance",
        field: "instance",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "Instance",
        extract: Extract::ExternalName,
        line: 918,
    },
    Reference {
        service: "ec2",
        kind: "EIP",
        reference: "networkinterface",
        field: "networkinterface",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "NetworkInterface",
        extract: Extract::ExternalName,
        line: 938,
    },
    Reference {
        service: "ec2",
        kind: "EgressOnlyInternetGateway",
        reference: "vpcid",
        field: "vpcid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "VPC",
        extract: Extract::ExternalName,
        line: 1102,
    },
    Reference {
        service: "ec2",
        kind: "FlowLog",
        reference: "delivercrossaccountrole",
        field: "delivercrossaccountrole",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "Role",
        extract: Extract::Observed("arn"),
        line: 1263,
    },
    Reference {
        service: "ec2",
        kind: "FlowLog",
        reference: "iamrolearn",
        field: "iamrolearn",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "Role",
        extract: Extract::Observed("arn"),
        line: 1283,
    },
    Reference {
        service: "ec2",
        kind: "FlowLog",
        reference: "logdestination",
        field: "logdestination",
        to_group: "cloudwatchlogs.aws.m.upbound.io",
        to_kind: "Group",
        extract: Extract::Observed("arn"),
        line: 1303,
    },
    Reference {
        service: "ec2",
        kind: "FlowLog",
        reference: "subnetid",
        field: "subnetid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "Subnet",
        extract: Extract::ExternalName,
        line: 1323,
    },
    Reference {
        service: "ec2",
        kind: "FlowLog",
        reference: "vpcid",
        field: "vpcid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "VPC",
        extract: Extract::ExternalName,
        line: 1343,
    },
    Reference {
        service: "ec2",
        kind: "InternetGateway",
        reference: "vpcid",
        field: "vpcid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "VPC",
        extract: Extract::ExternalName,
        line: 1796,
    },
    Reference {
        service: "ec2",
        kind: "LaunchTemplate",
        reference: "kmskeyid",
        field: "kmskeyid",
        to_group: "kms.aws.m.upbound.io",
        to_kind: "Key",
        extract: Extract::Observed("arn"),
        line: 1851,
    },
    Reference {
        service: "ec2",
        kind: "LaunchTemplate",
        reference: "arn",
        field: "arn",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "InstanceProfile",
        extract: Extract::Observed("arn"),
        line: 1874,
    },
    Reference {
        service: "ec2",
        kind: "LaunchTemplate",
        reference: "name",
        field: "name",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "InstanceProfile",
        extract: Extract::ExternalName,
        line: 1896,
    },
    Reference {
        service: "ec2",
        kind: "LaunchTemplate",
        reference: "networkinterfaceid",
        field: "networkinterfaceid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "NetworkInterface",
        extract: Extract::ExternalName,
        line: 1918,
    },
    Reference {
        service: "ec2",
        kind: "LaunchTemplate",
        reference: "securitygroup",
        field: "securitygroups",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "SecurityGroup",
        extract: Extract::ExternalName,
        line: 1940,
    },
    Reference {
        service: "ec2",
        kind: "LaunchTemplate",
        reference: "subnetid",
        field: "subnetid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "Subnet",
        extract: Extract::ExternalName,
        line: 1962,
    },
    Reference {
        service: "ec2",
        kind: "LaunchTemplate",
        reference: "securitygroupname",
        field: "securitygroupnames",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "SecurityGroup",
        extract: Extract::ExternalName,
        line: 1983,
    },
    Reference {
        service: "ec2",
        kind: "LaunchTemplate",
        reference: "vpcsecuritygroupid",
        field: "vpcsecuritygroupids",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "SecurityGroup",
        extract: Extract::ExternalName,
        line: 2003,
    },
    Reference {
        service: "ec2",
        kind: "NATGateway",
        reference: "allocationid",
        field: "allocationid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "EIP",
        extract: Extract::Observed("id"),
        line: 2451,
    },
    Reference {
        service: "ec2",
        kind: "NATGateway",
        reference: "allocationids",
        field: "allocationids",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "EIP",
        extract: Extract::Observed("id"),
        line: 2472,
    },
    Reference {
        service: "ec2",
        kind: "NATGateway",
        reference: "secondaryallocationids",
        field: "secondaryallocationids",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "EIP",
        extract: Extract::Observed("id"),
        line: 2493,
    },
    Reference {
        service: "ec2",
        kind: "NATGateway",
        reference: "subnetid",
        field: "subnetid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "Subnet",
        extract: Extract::ExternalName,
        line: 2513,
    },
    Reference {
        service: "ec2",
        kind: "NATGateway",
        reference: "vpcid",
        field: "vpcid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "VPC",
        extract: Extract::ExternalName,
        line: 2533,
    },
    Reference {
        service: "ec2",
        kind: "Route",
        reference: "destinationprefixlistid",
        field: "destinationprefixlistid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "ManagedPrefixList",
        extract: Extract::ExternalName,
        line: 3233,
    },
    Reference {
        service: "ec2",
        kind: "Route",
        reference: "egressonlygatewayid",
        field: "egressonlygatewayid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "EgressOnlyInternetGateway",
        extract: Extract::Observed("id"),
        line: 3253,
    },
    Reference {
        service: "ec2",
        kind: "Route",
        reference: "gatewayid",
        field: "gatewayid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "InternetGateway",
        extract: Extract::ExternalName,
        line: 3273,
    },
    Reference {
        service: "ec2",
        kind: "Route",
        reference: "natgatewayid",
        field: "natgatewayid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "NATGateway",
        extract: Extract::ExternalName,
        line: 3293,
    },
    Reference {
        service: "ec2",
        kind: "Route",
        reference: "networkinterfaceid",
        field: "networkinterfaceid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "NetworkInterface",
        extract: Extract::ExternalName,
        line: 3313,
    },
    Reference {
        service: "ec2",
        kind: "Route",
        reference: "routetableid",
        field: "routetableid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "RouteTable",
        extract: Extract::ExternalName,
        line: 3333,
    },
    Reference {
        service: "ec2",
        kind: "Route",
        reference: "transitgatewayid",
        field: "transitgatewayid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "TransitGateway",
        extract: Extract::ExternalName,
        line: 3353,
    },
    Reference {
        service: "ec2",
        kind: "Route",
        reference: "vpcendpointid",
        field: "vpcendpointid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "VPCEndpoint",
        extract: Extract::ExternalName,
        line: 3373,
    },
    Reference {
        service: "ec2",
        kind: "Route",
        reference: "vpcpeeringconnectionid",
        field: "vpcpeeringconnectionid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "VPCPeeringConnection",
        extract: Extract::ExternalName,
        line: 3393,
    },
    Reference {
        service: "ec2",
        kind: "RouteTable",
        reference: "vpcid",
        field: "vpcid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "VPC",
        extract: Extract::ExternalName,
        line: 3605,
    },
    Reference {
        service: "ec2",
        kind: "RouteTableAssociation",
        reference: "gatewayid",
        field: "gatewayid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "InternetGateway",
        extract: Extract::Observed("id"),
        line: 3657,
    },
    Reference {
        service: "ec2",
        kind: "RouteTableAssociation",
        reference: "routetableid",
        field: "routetableid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "RouteTable",
        extract: Extract::ExternalName,
        line: 3677,
    },
    Reference {
        service: "ec2",
        kind: "RouteTableAssociation",
        reference: "subnetid",
        field: "subnetid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "Subnet",
        extract: Extract::ExternalName,
        line: 3697,
    },
    Reference {
        service: "ec2",
        kind: "SecurityGroupIngressRule",
        reference: "prefixlistid",
        field: "prefixlistid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "ManagedPrefixList",
        extract: Extract::ExternalName,
        line: 3973,
    },
    Reference {
        service: "ec2",
        kind: "SecurityGroupIngressRule",
        reference: "referencedsecuritygroupid",
        field: "referencedsecuritygroupid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "SecurityGroup",
        extract: Extract::ExternalName,
        line: 3993,
    },
    Reference {
        service: "ec2",
        kind: "SecurityGroupIngressRule",
        reference: "securitygroupid",
        field: "securitygroupid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "SecurityGroup",
        extract: Extract::ExternalName,
        line: 4013,
    },
    Reference {
        service: "ec2",
        kind: "Subnet",
        reference: "ipv4ipampoolid",
        field: "ipv4ipampoolid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "VPCIpamPool",
        extract: Extract::Observed("id"),
        line: 4616,
    },
    Reference {
        service: "ec2",
        kind: "Subnet",
        reference: "vpcid",
        field: "vpcid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "VPC",
        extract: Extract::ExternalName,
        line: 4636,
    },
    Reference {
        service: "ec2",
        kind: "TransitGatewayVPCAttachment",
        reference: "subnetid",
        field: "subnetids",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "Subnet",
        extract: Extract::ExternalName,
        line: 5981,
    },
    Reference {
        service: "ec2",
        kind: "TransitGatewayVPCAttachment",
        reference: "transitgatewayid",
        field: "transitgatewayid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "TransitGateway",
        extract: Extract::ExternalName,
        line: 6001,
    },
    Reference {
        service: "ec2",
        kind: "TransitGatewayVPCAttachment",
        reference: "vpcid",
        field: "vpcid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "VPC",
        extract: Extract::ExternalName,
        line: 6021,
    },
    Reference {
        service: "ec2",
        kind: "VPC",
        reference: "ipv4ipampoolid",
        field: "ipv4ipampoolid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "VPCIpamPool",
        extract: Extract::Observed("id"),
        line: 6165,
    },
    Reference {
        service: "ec2",
        kind: "VPCEndpoint",
        reference: "vpcid",
        field: "vpcid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "VPC",
        extract: Extract::ExternalName,
        line: 6391,
    },
    Reference {
        service: "ec2",
        kind: "VPCEndpointRouteTableAssociation",
        reference: "routetableid",
        field: "routetableid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "RouteTable",
        extract: Extract::Observed("id"),
        line: 6669,
    },
    Reference {
        service: "ec2",
        kind: "VPCEndpointRouteTableAssociation",
        reference: "vpcendpointid",
        field: "vpcendpointid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "VPCEndpoint",
        extract: Extract::Observed("id"),
        line: 6689,
    },
    Reference {
        service: "ec2",
        kind: "VPCEndpointSecurityGroupAssociation",
        reference: "securitygroupid",
        field: "securitygroupid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "SecurityGroup",
        extract: Extract::ExternalName,
        line: 6761,
    },
    Reference {
        service: "ec2",
        kind: "VPCEndpointSecurityGroupAssociation",
        reference: "vpcendpointid",
        field: "vpcendpointid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "VPCEndpoint",
        extract: Extract::Observed("id"),
        line: 6781,
    },
    Reference {
        service: "ec2",
        kind: "VPCEndpointSubnetAssociation",
        reference: "subnetid",
        field: "subnetid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "Subnet",
        extract: Extract::ExternalName,
        line: 6997,
    },
    Reference {
        service: "ec2",
        kind: "VPCEndpointSubnetAssociation",
        reference: "vpcendpointid",
        field: "vpcendpointid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "VPCEndpoint",
        extract: Extract::Observed("id"),
        line: 7017,
    },
    Reference {
        service: "ec2",
        kind: "VPCIPv4CidrBlockAssociation",
        reference: "vpcid",
        field: "vpcid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "VPC",
        extract: Extract::ExternalName,
        line: 7089,
    },
    Reference {
        service: "ec2",
        kind: "VPCIpamPool",
        reference: "ipamscopeid",
        field: "ipamscopeid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "VPCIpamScope",
        extract: Extract::ExternalName,
        line: 7233,
    },
    Reference {
        service: "ec2",
        kind: "VPCIpamPool",
        reference: "sourceipampoolid",
        field: "sourceipampoolid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "VPCIpamPool",
        extract: Extract::Observed("id"),
        line: 7253,
    },
    Reference {
        service: "ec2",
        kind: "VPCIpamPool",
        reference: "resourceid",
        field: "resourceid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "VPC",
        extract: Extract::Observed("id"),
        line: 7274,
    },
    Reference {
        service: "ec2",
        kind: "VPCIpamPoolCidr",
        reference: "ipampoolid",
        field: "ipampoolid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "VPCIpamPool",
        extract: Extract::Observed("id"),
        line: 7370,
    },
    Reference {
        service: "ec2",
        kind: "VPCIpamScope",
        reference: "ipamid",
        field: "ipamid",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "VPCIpam",
        extract: Extract::ExternalName,
        line: 7474,
    },
    Reference {
        service: "ecr",
        kind: "PullThroughCacheRule",
        reference: "customrolearn",
        field: "customrolearn",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "Role",
        extract: Extract::Observed("arn"),
        line: 86,
    },
    Reference {
        service: "ecr",
        kind: "RepositoryCreationTemplate",
        reference: "kmskey",
        field: "kmskey",
        to_group: "kms.aws.m.upbound.io",
        to_kind: "Key",
        extract: Extract::Observed("arn"),
        line: 196,
    },
    Reference {
        service: "eks",
        kind: "AccessEntry",
        reference: "clustername",
        field: "clustername",
        to_group: "eks.aws.m.upbound.io",
        to_kind: "Cluster",
        extract: Extract::Observed("id"),
        line: 35,
    },
    Reference {
        service: "eks",
        kind: "AccessEntry",
        reference: "principalarnfromrole",
        field: "principalarn",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "Role",
        extract: Extract::Observed("arn"),
        line: 55,
    },
    Reference {
        service: "eks",
        kind: "AccessPolicyAssociation",
        reference: "clustername",
        field: "clustername",
        to_group: "eks.aws.m.upbound.io",
        to_kind: "Cluster",
        extract: Extract::Observed("id"),
        line: 87,
    },
    Reference {
        service: "eks",
        kind: "AccessPolicyAssociation",
        reference: "principalarn",
        field: "principalarn",
        to_group: "eks.aws.m.upbound.io",
        to_kind: "AccessEntry",
        extract: Extract::Observed("principalArn"),
        line: 107,
    },
    Reference {
        service: "eks",
        kind: "Addon",
        reference: "clustername",
        field: "clustername",
        to_group: "eks.aws.m.upbound.io",
        to_kind: "Cluster",
        extract: Extract::ExternalName,
        line: 139,
    },
    Reference {
        service: "eks",
        kind: "Addon",
        reference: "serviceaccountrolearn",
        field: "serviceaccountrolearn",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "Role",
        extract: Extract::Observed("arn"),
        line: 159,
    },
    Reference {
        service: "eks",
        kind: "Cluster",
        reference: "rolearn",
        field: "rolearn",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "Role",
        extract: Extract::Observed("arn"),
        line: 324,
    },
    Reference {
        service: "eks",
        kind: "Cluster",
        reference: "securitygroupid",
        field: "securitygroupids",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "SecurityGroup",
        extract: Extract::ExternalName,
        line: 345,
    },
    Reference {
        service: "eks",
        kind: "Cluster",
        reference: "subnetid",
        field: "subnetids",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "Subnet",
        extract: Extract::ExternalName,
        line: 367,
    },
    Reference {
        service: "eks",
        kind: "FargateProfile",
        reference: "clustername",
        field: "clustername",
        to_group: "eks.aws.m.upbound.io",
        to_kind: "Cluster",
        extract: Extract::ExternalName,
        line: 498,
    },
    Reference {
        service: "eks",
        kind: "FargateProfile",
        reference: "podexecutionrolearn",
        field: "podexecutionrolearn",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "Role",
        extract: Extract::Observed("arn"),
        line: 518,
    },
    Reference {
        service: "eks",
        kind: "FargateProfile",
        reference: "subnetid",
        field: "subnetids",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "Subnet",
        extract: Extract::ExternalName,
        line: 538,
    },
    Reference {
        service: "eks",
        kind: "NodeGroup",
        reference: "clustername",
        field: "clustername",
        to_group: "eks.aws.m.upbound.io",
        to_kind: "Cluster",
        extract: Extract::ExternalName,
        line: 683,
    },
    Reference {
        service: "eks",
        kind: "NodeGroup",
        reference: "noderolearn",
        field: "noderolearn",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "Role",
        extract: Extract::Observed("arn"),
        line: 703,
    },
    Reference {
        service: "eks",
        kind: "NodeGroup",
        reference: "sourcesecuritygroupid",
        field: "sourcesecuritygroupids",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "SecurityGroup",
        extract: Extract::ExternalName,
        line: 724,
    },
    Reference {
        service: "eks",
        kind: "NodeGroup",
        reference: "subnetid",
        field: "subnetids",
        to_group: "ec2.aws.m.upbound.io",
        to_kind: "Subnet",
        extract: Extract::ExternalName,
        line: 745,
    },
    Reference {
        service: "eks",
        kind: "NodeGroup",
        reference: "version",
        field: "version",
        to_group: "eks.aws.m.upbound.io",
        to_kind: "Cluster",
        extract: Extract::Param("version"),
        line: 765,
    },
    Reference {
        service: "eks",
        kind: "PodIdentityAssociation",
        reference: "clustername",
        field: "clustername",
        to_group: "eks.aws.m.upbound.io",
        to_kind: "Cluster",
        extract: Extract::ExternalName,
        line: 879,
    },
    Reference {
        service: "eks",
        kind: "PodIdentityAssociation",
        reference: "rolearn",
        field: "rolearn",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "Role",
        extract: Extract::Observed("arn"),
        line: 899,
    },
    Reference {
        service: "eks",
        kind: "PodIdentityAssociation",
        reference: "targetrolearn",
        field: "targetrolearn",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "Role",
        extract: Extract::Observed("arn"),
        line: 919,
    },
    Reference {
        service: "glue",
        kind: "Crawler",
        reference: "databasename",
        field: "databasename",
        to_group: "glue.aws.m.upbound.io",
        to_kind: "CatalogDatabase",
        extract: Extract::ExternalName,
        line: 340,
    },
    Reference {
        service: "glue",
        kind: "Crawler",
        reference: "tables",
        field: "tables",
        to_group: "glue.aws.m.upbound.io",
        to_kind: "CatalogTable",
        extract: Extract::ExternalName,
        line: 362,
    },
    Reference {
        service: "glue",
        kind: "Crawler",
        reference: "connectionname",
        field: "connectionname",
        to_group: "glue.aws.m.upbound.io",
        to_kind: "Connection",
        extract: Extract::ExternalName,
        line: 404,
    },
    Reference {
        service: "glue",
        kind: "Crawler",
        reference: "role",
        field: "role",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "Role",
        extract: Extract::Observed("arn"),
        line: 447,
    },
    Reference {
        service: "iam",
        kind: "AccessKey",
        reference: "user",
        field: "user",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "User",
        extract: Extract::ExternalName,
        line: 34,
    },
    Reference {
        service: "iam",
        kind: "Role",
        reference: "managedpolicyarns",
        field: "managedpolicyarns",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "Policy",
        extract: Extract::Observed("arn"),
        line: 323,
    },
    Reference {
        service: "iam",
        kind: "RolePolicyAttachment",
        reference: "policyarn",
        field: "policyarn",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "Policy",
        extract: Extract::Observed("arn"),
        line: 407,
    },
    Reference {
        service: "iam",
        kind: "RolePolicyAttachment",
        reference: "role",
        field: "role",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "Role",
        extract: Extract::ExternalName,
        line: 427,
    },
    Reference {
        service: "iam",
        kind: "UserPolicyAttachment",
        reference: "policyarn",
        field: "policyarn",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "Policy",
        extract: Extract::Observed("arn"),
        line: 696,
    },
    Reference {
        service: "iam",
        kind: "UserPolicyAttachment",
        reference: "user",
        field: "user",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "User",
        extract: Extract::ExternalName,
        line: 716,
    },
    Reference {
        service: "identitystore",
        kind: "GroupMembership",
        reference: "groupid",
        field: "groupid",
        to_group: "identitystore.aws.m.upbound.io",
        to_kind: "Group",
        extract: Extract::Observed("groupId"),
        line: 33,
    },
    Reference {
        service: "identitystore",
        kind: "GroupMembership",
        reference: "memberid",
        field: "memberid",
        to_group: "identitystore.aws.m.upbound.io",
        to_kind: "User",
        extract: Extract::Observed("userId"),
        line: 53,
    },
    Reference {
        service: "kms",
        kind: "Alias",
        reference: "targetkeyid",
        field: "targetkeyid",
        to_group: "kms.aws.m.upbound.io",
        to_kind: "Key",
        extract: Extract::ExternalName,
        line: 34,
    },
    Reference {
        service: "organizations",
        kind: "DelegatedAdministrator",
        reference: "accountid",
        field: "accountid",
        to_group: "organizations.aws.m.upbound.io",
        to_kind: "Account",
        extract: Extract::ExternalName,
        line: 33,
    },
    Reference {
        service: "organizations",
        kind: "PolicyAttachment",
        reference: "policyid",
        field: "policyid",
        to_group: "organizations.aws.m.upbound.io",
        to_kind: "Policy",
        extract: Extract::Observed("id"),
        line: 85,
    },
    Reference {
        service: "ram",
        kind: "PrincipalAssociation",
        reference: "principal",
        field: "principal",
        to_group: "organizations.aws.m.upbound.io",
        to_kind: "Organization",
        extract: Extract::Observed("arn"),
        line: 33,
    },
    Reference {
        service: "ram",
        kind: "PrincipalAssociation",
        reference: "resourcesharearn",
        field: "resourcesharearn",
        to_group: "ram.aws.m.upbound.io",
        to_kind: "ResourceShare",
        extract: Extract::Observed("arn"),
        line: 53,
    },
    Reference {
        service: "ram",
        kind: "ResourceAssociation",
        reference: "resourcesharearn",
        field: "resourcesharearn",
        to_group: "ram.aws.m.upbound.io",
        to_kind: "ResourceShare",
        extract: Extract::Observed("arn"),
        line: 125,
    },
    Reference {
        service: "s3",
        kind: "BucketOwnershipControls",
        reference: "bucket",
        field: "bucket",
        to_group: "s3.aws.m.upbound.io",
        to_kind: "Bucket",
        extract: Extract::Observed("id"),
        line: 1029,
    },
    Reference {
        service: "s3",
        kind: "BucketPolicy",
        reference: "bucket",
        field: "bucket",
        to_group: "s3.aws.m.upbound.io",
        to_kind: "Bucket",
        extract: Extract::Observed("id"),
        line: 1081,
    },
    Reference {
        service: "s3",
        kind: "BucketPublicAccessBlock",
        reference: "bucket",
        field: "bucket",
        to_group: "s3.aws.m.upbound.io",
        to_kind: "Bucket",
        extract: Extract::Observed("id"),
        line: 1133,
    },
    Reference {
        service: "secretsmanager",
        kind: "Secret",
        reference: "kmskeyid",
        field: "kmskeyid",
        to_group: "kms.aws.m.upbound.io",
        to_kind: "Key",
        extract: Extract::ExternalName,
        line: 34,
    },
    Reference {
        service: "secretsmanager",
        kind: "SecretVersion",
        reference: "secretid",
        field: "secretid",
        to_group: "secretsmanager.aws.m.upbound.io",
        to_kind: "Secret",
        extract: Extract::Observed("id"),
        line: 314,
    },
    Reference {
        service: "sesv2",
        kind: "EmailIdentity",
        reference: "configurationsetname",
        field: "configurationsetname",
        to_group: "sesv2.aws.m.upbound.io",
        to_kind: "ConfigurationSet",
        extract: Extract::ExternalName,
        line: 278,
    },
    Reference {
        service: "sqs",
        kind: "QueuePolicy",
        reference: "queueurl",
        field: "queueurl",
        to_group: "sqs.aws.m.upbound.io",
        to_kind: "Queue",
        extract: Extract::Observed("id"),
        line: 33,
    },
    Reference {
        service: "ssoadmin",
        kind: "AccountAssignment",
        reference: "permissionsetarn",
        field: "permissionsetarn",
        to_group: "ssoadmin.aws.m.upbound.io",
        to_kind: "PermissionSet",
        extract: Extract::Observed("arn"),
        line: 34,
    },
    Reference {
        service: "ssoadmin",
        kind: "AccountAssignment",
        reference: "principalidfromgroup",
        field: "principalid",
        to_group: "identitystore.aws.m.upbound.io",
        to_kind: "Group",
        extract: Extract::ExternalName,
        line: 54,
    },
    Reference {
        service: "ssoadmin",
        kind: "CustomerManagedPolicyAttachment",
        reference: "policyname",
        field: "name",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "Policy",
        extract: Extract::ExternalName,
        line: 87,
    },
    Reference {
        service: "ssoadmin",
        kind: "CustomerManagedPolicyAttachment",
        reference: "permissionsetarn",
        field: "permissionsetarn",
        to_group: "ssoadmin.aws.m.upbound.io",
        to_kind: "PermissionSet",
        extract: Extract::Observed("arn"),
        line: 108,
    },
    Reference {
        service: "ssoadmin",
        kind: "ManagedPolicyAttachment",
        reference: "permissionsetarn",
        field: "permissionsetarn",
        to_group: "ssoadmin.aws.m.upbound.io",
        to_kind: "PermissionSet",
        extract: Extract::Observed("arn"),
        line: 163,
    },
    Reference {
        service: "ssoadmin",
        kind: "PermissionSetInlinePolicy",
        reference: "permissionsetarn",
        field: "permissionsetarn",
        to_group: "ssoadmin.aws.m.upbound.io",
        to_kind: "PermissionSet",
        extract: Extract::Observed("arn"),
        line: 195,
    },
    Reference {
        service: "ssoadmin",
        kind: "PermissionsBoundaryAttachment",
        reference: "permissionsetarn",
        field: "permissionsetarn",
        to_group: "ssoadmin.aws.m.upbound.io",
        to_kind: "PermissionSet",
        extract: Extract::Observed("arn"),
        line: 227,
    },
    Reference {
        service: "ssoadmin",
        kind: "PermissionsBoundaryAttachment",
        reference: "name",
        field: "name",
        to_group: "iam.aws.m.upbound.io",
        to_kind: "Policy",
        extract: Extract::ExternalName,
        line: 249,
    },
];

/// References chain (a route's table, the table's VPC); this is far deeper
/// than any package goes and stops a cycle.
const MAX_DEPTH: usize = 6;

/// A managed resource the plan rendered, and the XRs that compose it
/// (`Foundation/acme > Network/core`; empty when not known).
#[derive(Clone, Copy)]
pub struct Rendered<'a> {
    pub owner: &'a str,
    pub resource: &'a Value,
}

pub struct Resolver<'a> {
    pub inventory: &'a Inventory,
    pub pool: &'a [Rendered<'a>],
}

/// A managed resource with the references that could be resolved replaced
/// by their values.
pub struct Resolved {
    pub resource: Value,
    /// Path of each reference left in place, and why.
    pub unresolved: BTreeMap<String, String>,
}

fn suffix_of(key: &str) -> Option<(&str, &str)> {
    ["Selector", "Refs", "Ref"].iter().find_map(|suffix| {
        key.strip_suffix(suffix)
            .filter(|base| !base.is_empty())
            .map(|base| (base, *suffix))
    })
}

/// The JSON name of the field a reference fills: `vpcIdRef` fills `vpcId`,
/// `subnetIdRefs` fills `subnetIds`, `principalIdFromGroupRef` fills
/// `principalId`. Checked against the resolver's own field name.
fn field_name(base: &str, entry: &Reference) -> Option<String> {
    let without_from = base
        .rfind("From")
        .map(|at| &base[..at])
        .filter(|name| !name.is_empty());
    [Some(base), without_from]
        .into_iter()
        .flatten()
        .flat_map(|name| [name.to_string(), format!("{name}s")])
        .find(|name| name.to_lowercase() == entry.field)
}

fn is_set(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(_) => true,
    }
}

pub fn child_path(path: &str, key: &str) -> String {
    if key
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
    {
        format!("{path}.{key}")
    } else {
        format!("{path}[{key}]")
    }
}

fn name_of(resource: &Value) -> &str {
    resource["metadata"]["name"].as_str().unwrap_or_default()
}

impl Resolver<'_> {
    pub fn resolve(&self, resource: &Value, owner: &str) -> Resolved {
        self.resolve_at(resource, owner, 0)
    }

    fn resolve_at(&self, resource: &Value, owner: &str, depth: usize) -> Resolved {
        let mut resolved = Resolved {
            resource: resource.clone(),
            unresolved: BTreeMap::new(),
        };
        let group = group_of(resource["apiVersion"].as_str().unwrap_or_default());
        let service = group.split('.').next().unwrap_or_default();
        let kind = resource["kind"].as_str().unwrap_or_default();
        for section in ["forProvider", "initProvider"] {
            let mut parameters = resolved.resource["spec"][section].take();
            if parameters.is_object() {
                let from = From {
                    service,
                    kind,
                    owner,
                    depth,
                };
                self.walk(
                    &mut parameters,
                    &format!("spec.{section}"),
                    &from,
                    &mut resolved.unresolved,
                );
                resolved.resource["spec"][section] = parameters;
            }
        }
        resolved
    }

    fn walk(
        &self,
        value: &mut Value,
        path: &str,
        from: &From,
        unresolved: &mut BTreeMap<String, String>,
    ) {
        match value {
            Value::Array(items) => {
                for (index, item) in items.iter_mut().enumerate() {
                    self.walk(item, &format!("{path}[{index}]"), from, unresolved);
                }
            }
            Value::Object(fields) => {
                // `Selector` sorts after `Ref`, so a reference by name is tried first.
                let mut keys: Vec<String> = fields
                    .keys()
                    .filter(|key| suffix_of(key).is_some())
                    .cloned()
                    .collect();
                keys.sort_by_key(|key| {
                    suffix_of(key).map(|(_, suffix)| suffix != "Ref" && suffix != "Refs")
                });
                for key in keys {
                    if !fields.contains_key(&key) {
                        continue;
                    }
                    if let Err(why) = self.reference(fields, &key, from) {
                        unresolved.insert(child_path(path, &key), why);
                    }
                }
                for (key, child) in fields.iter_mut() {
                    if suffix_of(key).is_none() {
                        self.walk(child, &child_path(path, key), from, unresolved);
                    }
                }
            }
            _ => {}
        }
    }

    /// Resolves the reference under `key` into its field, or says why not.
    fn reference(
        &self,
        fields: &mut Map<String, Value>,
        key: &str,
        from: &From,
    ) -> Result<(), String> {
        let (base, suffix) = suffix_of(key).unwrap_or((key, ""));
        let lower = base.to_lowercase();
        let entry = TABLE
            .iter()
            .find(|entry| entry.service == from.service && entry.kind == from.kind && entry.reference == lower)
            .ok_or_else(|| format!("no resolver for it is known ({SOURCE} was read for the kinds the packages rendered)"))?;
        let field = field_name(base, entry)
            .ok_or_else(|| "which field it fills could not be told".to_string())?;
        let done = |fields: &mut Map<String, Value>| {
            for suffix in ["Ref", "Refs", "Selector"] {
                fields.remove(&format!("{base}{suffix}"));
            }
        };
        if is_set(fields.get(&field)) {
            done(fields);
            return Ok(());
        }
        let reference = fields[key].clone();
        let value = match suffix {
            "Refs" => {
                let items = reference
                    .as_array()
                    .ok_or("it is not a list of references")?;
                let values: Result<Vec<Value>, String> = items
                    .iter()
                    .map(|item| self.by_name(item, entry, from))
                    .collect();
                Value::Array(values?)
            }
            "Ref" => self.by_name(&reference, entry, from)?,
            _ => self.by_selector(&reference, entry, from)?,
        };
        done(fields);
        fields.insert(field, value);
        Ok(())
    }

    fn targets<'s>(&'s self, entry: &'s Reference) -> impl Iterator<Item = &'s Rendered<'s>> + 's {
        self.pool.iter().filter(move |rendered| {
            rendered.resource["kind"] == entry.to_kind
                && group_of(rendered.resource["apiVersion"].as_str().unwrap_or_default())
                    == entry.to_group
        })
    }

    fn by_name(&self, reference: &Value, entry: &Reference, from: &From) -> Result<Value, String> {
        let name = reference["name"]
            .as_str()
            .filter(|name| !name.is_empty())
            .ok_or("it names no object")?;
        let named: Vec<&Rendered> = self
            .targets(entry)
            .filter(|rendered| name_of(rendered.resource) == name)
            .collect();
        let target = match named.as_slice() {
            [] => return Err(format!("no {} named `{name}` was rendered", entry.to_kind)),
            [only] => *only,
            several => {
                let mine: Vec<&&Rendered> = several
                    .iter()
                    .filter(|rendered| rendered.owner == from.owner)
                    .collect();
                match mine.as_slice() {
                    [only] => **only,
                    _ => {
                        return Err(format!(
                            "{} rendered {} are named `{name}`",
                            several.len(),
                            entry.to_kind
                        ))
                    }
                }
            }
        };
        self.extract(target, entry, from)
    }

    fn by_selector(
        &self,
        selector: &Value,
        entry: &Reference,
        from: &From,
    ) -> Result<Value, String> {
        let wanted = selector["matchLabels"].as_object();
        let same_controller = selector["matchControllerRef"].as_bool().unwrap_or(false);
        if wanted.is_none_or(|labels| labels.is_empty()) && !same_controller {
            return Err("the selector selects nothing in particular".to_string());
        }
        let root = |owner: &str| -> Option<String> {
            let first = owner.split(" > ").next()?;
            first.split_once('/').map(|(_, name)| name.to_string())
        };
        let matched: Vec<&Rendered> = self
            .targets(entry)
            .filter(|rendered| !same_controller || rendered.owner == from.owner)
            .filter(|rendered| {
                wanted.is_none_or(|labels| {
                    labels.iter().all(|(label, value)| {
                        if label == "crossplane.io/composite" {
                            return root(rendered.owner)
                                .is_some_and(|root| value.as_str() == Some(root.as_str()));
                        }
                        &rendered.resource["metadata"]["labels"][label] == value
                    })
                })
            })
            .collect();
        match matched.as_slice() {
            [only] => self.extract(only, entry, from),
            [] => Err(format!("the selector matches no rendered {}", entry.to_kind)),
            several => Err(format!(
                "the selector matches {} rendered {}; which one Crossplane would take is not knowable",
                several.len(),
                entry.to_kind
            )),
        }
    }

    fn extract(&self, target: &Rendered, entry: &Reference, from: &From) -> Result<Value, String> {
        let label = format!("{}/{}", entry.to_kind, name_of(target.resource));
        if from.depth >= MAX_DEPTH {
            return Err(format!(
                "the chain of references through {label} is too deep to follow"
            ));
        }
        let resolved = self.resolve_at(target.resource, target.owner, from.depth + 1);
        let identity = identify(&resolved.resource);
        let external_name = |identity: &Identity| match identity {
            Identity::Found(name) => Ok(name.clone()),
            Identity::Unfindable => Err(format!(
                "{label} renders no external name, and AWS assigns its identifier"
            )),
            Identity::Unknown(why) => Err(format!("the identifier of {label} is not known: {why}")),
        };
        match entry.extract {
            Extract::ExternalName => external_name(&identity).map(Value::String),
            Extract::Param(field) => match &resolved.resource["spec"]["forProvider"][field] {
                Value::Null => Err(format!("{label} does not set `{field}`")),
                value => Ok(value.clone()),
            },
            Extract::Observed(field) => {
                let name = external_name(&identity)?;
                let assigned = rule_of(entry.to_group, entry.to_kind)
                    .is_some_and(|rule| matches!(rule.rule, Rule::Assigned));
                let Some(known) = kind_of(entry.to_group, entry.to_kind) else {
                    // The id of such a kind is its external name.
                    return if field == "id" && assigned {
                        Ok(Value::String(name))
                    } else {
                        Err(format!(
                            "it copies `{field}` from the live {label} ({} resolvers line {}), and the plan check has no entry for {} yet",
                            entry.service, entry.line, entry.to_kind
                        ))
                    };
                };
                let live =
                    (known.live)(self.inventory, &name, &resolved.resource).ok_or_else(|| {
                        format!(
                            "the scan saw no live {} with the id `{name}`",
                            entry.to_kind
                        )
                    })?;
                match &live.at_provider[field] {
                    Value::Null => Err(format!(
                        "the scan does not know `{field}` of the live {label}"
                    )),
                    value => Ok(value.clone()),
                }
            }
        }
    }
}

struct From<'a> {
    service: &'a str,
    kind: &'a str,
    owner: &'a str,
    depth: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scan::verify::testing::{demo, demo_organization};
    use serde_json::json;

    const EC2: &str = "ec2.aws.m.upbound.io/v1beta1";

    fn managed(
        api_version: &str,
        kind: &str,
        name: &str,
        external_name: Option<&str>,
        for_provider: Value,
    ) -> Value {
        let mut resource = json!({
            "apiVersion": api_version,
            "kind": kind,
            "metadata": { "name": name, "labels": { "tier": name } },
            "spec": { "forProvider": for_provider },
        });
        if let Some(external_name) = external_name {
            resource["metadata"]["annotations"]["crossplane.io/external-name"] =
                json!(external_name);
        }
        resource
    }

    fn network() -> Vec<Value> {
        vec![
            managed(EC2, "VPC", "core", Some("vpc-1"), json!({})),
            managed(
                EC2,
                "InternetGateway",
                "core",
                Some("igw-1"),
                json!({ "vpcIdRef": { "name": "core" } }),
            ),
            managed(
                EC2,
                "RouteTable",
                "public",
                Some("rtb-1"),
                json!({ "vpcIdRef": { "name": "core" } }),
            ),
            managed(
                EC2,
                "RouteTable",
                "private",
                None,
                json!({ "vpcIdSelector": { "matchLabels": { "tier": "core" } } }),
            ),
            managed(
                EC2,
                "Subnet",
                "a",
                Some("subnet-a"),
                json!({ "vpcIdSelector": { "matchControllerRef": true } }),
            ),
            managed(EC2, "Subnet", "b", Some("subnet-b"), json!({})),
        ]
    }

    fn resolve(pool: &[Value], resource: &Value) -> Resolved {
        let scan = demo_organization();
        let rendered: Vec<Rendered> = pool
            .iter()
            .map(|resource| Rendered {
                owner: "Network/core",
                resource,
            })
            .collect();
        Resolver {
            inventory: &scan.inventory,
            pool: &rendered,
        }
        .resolve(resource, "Network/core")
    }

    #[test]
    fn a_reference_by_name_becomes_the_value_the_provider_would_copy() {
        let pool = network();
        // Same object name, two kinds: the reference says which.
        let route = managed(
            EC2,
            "Route",
            "default",
            None,
            json!({
                "routeTableIdRef": { "name": "public" },
                "gatewayIdRef": { "name": "core" },
                "destinationCidrBlock": "0.0.0.0/0",
            }),
        );
        let resolved = resolve(&pool, &route);
        assert_eq!(resolved.unresolved, BTreeMap::new());
        assert_eq!(
            resolved.resource["spec"]["forProvider"],
            json!({ "routeTableId": "rtb-1", "gatewayId": "igw-1", "destinationCidrBlock": "0.0.0.0/0" })
        );
        // Which makes the route's own identifier derivable.
        assert_eq!(
            identify(&resolved.resource),
            Identity::Found("rtb-1_0.0.0.0/0".to_string())
        );
    }

    #[test]
    fn what_a_vpc_endpoint_is_attached_to_is_known_by_two_references() {
        // The provider copies the observed ids of the two, so both have to be live.
        let scan = demo();
        let region = json!({ "region": "us-east-1" });
        let pool = [
            managed(
                EC2,
                "VPCEndpoint",
                "s3",
                Some("vpce-0a770001s3"),
                region.clone(),
            ),
            managed(
                EC2,
                "RouteTable",
                "private",
                Some("rtb-0a770001pria"),
                region.clone(),
            ),
            managed(EC2, "Subnet", "a", Some("subnet-0a770001pria"), region),
        ];
        for (kind, field, target, external_name) in [
            (
                "VPCEndpointRouteTableAssociation",
                "routeTableId",
                "private",
                "vpce-0a770001s3/rtb-0a770001pria",
            ),
            (
                "VPCEndpointSubnetAssociation",
                "subnetId",
                "a",
                "vpce-0a770001s3/subnet-0a770001pria",
            ),
        ] {
            let mut fields = json!({ "vpcEndpointIdRef": { "name": "s3" } });
            fields[format!("{field}Ref")] = json!({ "name": target });
            let rendered: Vec<Rendered> = pool
                .iter()
                .map(|resource| Rendered {
                    owner: "Network/core",
                    resource,
                })
                .collect();
            let association = managed(EC2, kind, "s3.a", None, fields);
            let resolved = Resolver {
                inventory: &scan.inventory,
                pool: &rendered,
            }
            .resolve(&association, "Network/core");
            assert_eq!(resolved.unresolved, BTreeMap::new(), "{kind}");
            assert_eq!(
                identify(&resolved.resource),
                Identity::Found(external_name.to_string()),
                "{kind}"
            );
        }
    }

    #[test]
    fn a_set_field_keeps_its_value_and_drops_the_reference() {
        let resolved = resolve(
            &network(),
            &managed(
                EC2,
                "RouteTable",
                "x",
                None,
                json!({
                    "vpcId": "vpc-explicit", "vpcIdRef": { "name": "core" }, "vpcIdSelector": { "matchLabels": { "tier": "core" } },
                }),
            ),
        );
        assert_eq!(
            resolved.resource["spec"]["forProvider"],
            json!({ "vpcId": "vpc-explicit" })
        );
        assert!(resolved.unresolved.is_empty());
    }

    #[test]
    fn selectors_resolve_only_to_exactly_one_rendered_resource() {
        let pool = network();
        let by_label = resolve(&pool, &pool[3]);
        assert_eq!(
            by_label.resource["spec"]["forProvider"],
            json!({ "vpcId": "vpc-1" })
        );
        let by_controller = resolve(&pool, &pool[4]);
        assert_eq!(
            by_controller.resource["spec"]["forProvider"],
            json!({ "vpcId": "vpc-1" })
        );

        let association = |selector: Value| {
            managed(
                EC2,
                "RouteTableAssociation",
                "x",
                None,
                json!({ "subnetIdSelector": selector }),
            )
        };
        let two = resolve(&pool, &association(json!({ "matchControllerRef": true })));
        assert!(two.unresolved["spec.forProvider.subnetIdSelector"]
            .contains("matches 2 rendered Subnet"));
        assert_eq!(
            two.resource["spec"]["forProvider"]["subnetIdSelector"],
            json!({ "matchControllerRef": true })
        );
        let none = resolve(
            &pool,
            &association(json!({ "matchLabels": { "tier": "nowhere" } })),
        );
        assert!(none.unresolved["spec.forProvider.subnetIdSelector"]
            .contains("matches no rendered Subnet"));
        let vague = resolve(&pool, &association(json!({})));
        assert!(
            vague.unresolved["spec.forProvider.subnetIdSelector"].contains("nothing in particular")
        );
        // The label Crossplane adds names the outermost XR.
        let composite = resolve(
            &pool,
            &association(
                json!({ "matchLabels": { "crossplane.io/composite": "core", "tier": "a" } }),
            ),
        );
        assert_eq!(
            composite.resource["spec"]["forProvider"],
            json!({ "subnetId": "subnet-a" })
        );
    }

    #[test]
    fn what_cannot_be_resolved_stays_and_says_why() {
        let pool = network();
        let cases = [
            (
                json!({ "routeTableIdRef": { "name": "missing" } }),
                "routeTableIdRef",
                "no RouteTable named `missing` was rendered",
            ),
            // The private route table renders no external name, and AWS assigns it.
            (
                json!({ "routeTableIdRef": { "name": "private" } }),
                "routeTableIdRef",
                "renders no external name",
            ),
            (
                json!({ "passwordSecretRef": { "name": "s" } }),
                "passwordSecretRef",
                "no resolver for it is known",
            ),
            (
                json!({ "routeTableIdRef": {} }),
                "routeTableIdRef",
                "names no object",
            ),
        ];
        for (for_provider, key, why) in cases {
            let resolved = resolve(
                &pool,
                &managed(EC2, "Route", "r", None, for_provider.clone()),
            );
            let found = &resolved.unresolved[&format!("spec.forProvider.{key}")];
            assert!(found.contains(why), "{key}: {found}");
            assert_eq!(resolved.resource["spec"]["forProvider"], for_provider);
        }
    }

    #[test]
    fn two_targets_of_one_name_resolve_to_the_one_the_same_xr_composes() {
        let scan = demo_organization();
        let here = managed(EC2, "VPC", "core", Some("vpc-here"), json!({}));
        let there = managed(EC2, "VPC", "core", Some("vpc-there"), json!({}));
        let table = managed(
            EC2,
            "RouteTable",
            "t",
            None,
            json!({ "vpcIdRef": { "name": "core" } }),
        );
        let pool = [
            Rendered {
                owner: "Network/a",
                resource: &here,
            },
            Rendered {
                owner: "Network/b",
                resource: &there,
            },
        ];
        let resolver = Resolver {
            inventory: &scan.inventory,
            pool: &pool,
        };
        assert_eq!(
            resolver.resolve(&table, "Network/b").resource["spec"]["forProvider"]["vpcId"],
            "vpc-there"
        );
        let elsewhere = resolver.resolve(&table, "Network/c");
        assert!(elsewhere.unresolved["spec.forProvider.vpcIdRef"]
            .contains("2 rendered VPC are named `core`"));
    }

    #[test]
    fn lists_nested_blocks_init_provider_and_chains_are_followed() {
        let mut pool = network();
        pool.push(managed(
            "iam.aws.m.upbound.io/v1beta1",
            "Role",
            "node",
            None,
            json!({}),
        ));
        let mut group = managed(
            "eks.aws.m.upbound.io/v1beta1",
            "NodeGroup",
            "workers",
            None,
            json!({
                "subnetIdRefs": [{ "name": "a" }, { "name": "b" }],
            }),
        );
        group["spec"]["initProvider"] = json!({ "subnetIdRefs": [{ "name": "b" }] });
        let resolved = resolve(&pool, &group);
        assert_eq!(
            resolved.resource["spec"]["forProvider"],
            json!({ "subnetIds": ["subnet-a", "subnet-b"] })
        );
        assert_eq!(
            resolved.resource["spec"]["initProvider"],
            json!({ "subnetIds": ["subnet-b"] })
        );

        // An ARN is only known from the live resource, and this scan saw no
        // role `node` (whether or not the plan check has an entry for roles).
        let unknown = resolve(
            &pool,
            &managed(
                "eks.aws.m.upbound.io/v1beta1",
                "NodeGroup",
                "w",
                None,
                json!({
                    "nodeRoleArnRef": { "name": "node" },
                }),
            ),
        );
        assert!(unknown
            .unresolved
            .contains_key("spec.forProvider.nodeRoleArnRef"));
        assert_eq!(
            unknown.resource["spec"]["forProvider"],
            json!({ "nodeRoleArnRef": { "name": "node" } })
        );

        // A cycle ends instead of recursing forever.
        let looped = [
            managed(
                EC2,
                "Route",
                "one",
                None,
                json!({ "routeTableIdRef": { "name": "loop" } }),
            ),
            managed(
                EC2,
                "RouteTable",
                "loop",
                Some("rtb-loop"),
                json!({ "vpcIdRef": { "name": "core" } }),
            ),
        ];
        assert_eq!(
            resolve(&looped, &looped[0]).resource["spec"]["forProvider"]["routeTableId"],
            "rtb-loop"
        );
    }

    #[test]
    fn the_table_fills_fields_whose_names_can_be_told() {
        // A reference is named after the field it fills, plain, plural, or
        // with a `From<Kind>` suffix. The ones that are not are left
        // unresolved at run time, and listed here so a new one is noticed.
        let untold: Vec<(&str, &str)> = TABLE
            .iter()
            .filter(|entry| {
                let base = entry.reference;
                !(base == entry.field
                    || format!("{base}s") == entry.field
                    || base.starts_with(&format!("{}from", entry.field)))
            })
            .map(|entry| (entry.kind, entry.reference))
            .collect();
        assert_eq!(untold, [("CustomerManagedPolicyAttachment", "policyname")]);

        let assignment = TABLE
            .iter()
            .find(|entry| {
                entry.kind == "AccountAssignment" && entry.reference == "principalidfromgroup"
            })
            .unwrap();
        assert_eq!(
            field_name("principalIdFromGroup", assignment).as_deref(),
            Some("principalId")
        );
        let subnets = TABLE
            .iter()
            .find(|entry| entry.kind == "NodeGroup" && entry.reference == "subnetid")
            .unwrap();
        assert_eq!(
            field_name("subnetId", subnets).as_deref(),
            Some("subnetIds")
        );
    }
}
