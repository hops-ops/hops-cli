//! How the AWS provider identifies each managed resource kind the Hops
//! packages render: from the external-name annotation, from the object's
//! name, or from its own fields.
//!
//! # Source
//! `config/externalname.go` of `crossplane-contrib/provider-upjet-aws` at tag
//! **v2.11.0** (the newest v2 release when this was written; the packages
//! pin `^v2`), read from
//! `https://raw.githubusercontent.com/crossplane-contrib/provider-upjet-aws/v2.11.0/config/externalname.go`.
//! Each entry carries the line of that file it was read from and the
//! configuration found there. The meaning of the upjet building blocks
//! (`config.IdentifierFromProvider`, `NameAsIdentifier`,
//! `ParameterAsIdentifier`, `TemplatedStringAsIdentifier`) is from upjet's
//! `pkg/config/externalname.go` as the author knows it; that file was not
//! re-read for this table, and none of this was confirmed against a cluster.
//!
//! # The rules
//! - [`Rule::Assigned`]: AWS assigns the identifier and the provider knows
//!   it only from the `crossplane.io/external-name` annotation
//!   (`config.IdentifierFromProvider` and the variants that keep its
//!   `GetIDFn`). Rendered without the annotation, the provider looks up
//!   nothing: an observe-only resource never finds its live counterpart.
//!   Read at the pinned versions: with no external name the Terraform id
//!   is empty, `Resource.RefreshWithoutUpgrade` returns no state for an
//!   empty id (terraform-plugin-sdk v2.40.1
//!   `helper/schema/resource.go:1111-1114`), and upjet takes that as "does
//!   not exist" (upjet at 4f0ed97a93f0
//!   `pkg/controller/external_tfpluginsdk.go:583`).
//! - [`Rule::AssignedAs`]: assigned in the same way, so equally unfindable
//!   without the annotation, but the identifier is a function of the
//!   resource's fields, so the check can say which live resource the
//!   import is missing ([`needed`]). `RolePolicyAttachment.iam` is one:
//!   `<role>/<policy ARN>` (the comment above its line, 1772-1773). The other
//!   is `VPCEndpointSecurityGroupAssociation.ec2`, which the Network package
//!   names `<endpoint id>/<security group id>`; that is a name of its own
//!   choosing, since the provider reads such an association by its two
//!   fields and not by its id
//!   (`internal/service/ec2/vpc_endpoint_security_group_association.go:120-142`
//!   of upbound/terraform-provider-aws at 582d6d5ef287), and would name one it
//!   makes itself otherwise.
//! - [`Rule::Named`]: the annotation is a name the user chooses, and without
//!   one Crossplane's name initializer uses the object's `metadata.name`
//!   (`config.NameAsIdentifier`, `ParameterAsIdentifier`, a
//!   `TemplatedStringAsIdentifier` with a name field, and the wrappers
//!   around them). The name is not always the whole identifier:
//!   `Policy.iam` is found at the ARN the provider builds from the account,
//!   `forProvider.path` (`/` when unset) and the name (`iamPolicy()`), so a
//!   policy rendered under another path is another resource; the kind's
//!   synthesizer is given the name and reads the path from the rendered
//!   resource.
//! - [`Rule::NamedIn`]: named, inside a parent the identifier also needs
//!   (`NodeGroup.eks` and `FargateProfile.eks` are
//!   `<clusterName>:<name>`). Without the parent's parameter the resource
//!   cannot be located, and that is reported; with it, the synthesizer is
//!   given the name and reads the parent from the rendered resource.
//! - [`Rule::Derived`]: the provider computes the identifier from the
//!   resource's parameters and ignores the annotation
//!   (`FormattedIdentifierFromProvider`, a `TemplatedStringAsIdentifier`
//!   whose template uses only `.parameters`). So does
//!   `vpcEndpointAssociationIdentifier` (3852-3872), for the route table and
//!   the subnet of a VPC endpoint: the Terraform id is a hash of the two
//!   fields, and the external name it keeps is `<endpoint id>/<child id>`,
//!   which is what a synthesizer is given.
//! - [`Rule::AnnotationOr`]: the annotation when there is one, else computed
//!   from the parameters (`route()`, `ecrRepositoryCreationTemplate()`,
//!   `PermissionSetIdAsExternalName()`).
//!
//! What [`identify`] returns is the string a synthesizer in `live/` is
//! given as `external_name`. For a derived kind that is the provider's
//! Terraform id (`<route table id>_<destination>` for a route), which is
//! what the provider looks the resource up by.
//!
//! A kind that is not in the table and renders an annotation is taken at
//! its annotation, as before this table existed; without an annotation it
//! is reported as not established. `ClusterAuth.eks` is such a kind: it
//! is not a Terraform resource.
//!
//! # Assumptions
//! - Parameters are read from `spec.forProvider` after references are
//!   resolved (`references.rs`). A parameter set only in
//!   `spec.initProvider` is not used: an import never applies it.
//! - A derived identifier needs every part as a string, as the provider
//!   requires; a missing part is reported by name.

use super::packages::group_of;
use serde_json::Value;

pub const SOURCE: &str = "provider-upjet-aws v2.11.0 config/externalname.go";

type Derive = fn(&Value) -> Result<String, String>;

pub enum Rule {
    Assigned,
    AssignedAs(Derive),
    Named,
    NamedIn(&'static [&'static str]),
    Derived(Derive),
    AnnotationOr(Derive),
}

pub struct Entry {
    /// The API group's first label: `ec2` of `ec2.aws.m.upbound.io`.
    pub service: &'static str,
    pub kind: &'static str,
    pub terraform: &'static str,
    /// Line of [`SOURCE`] the configuration was read from.
    pub line: u32,
    /// The configuration found there.
    pub how: &'static str,
    pub rule: Rule,
}

fn field(parameters: &Value, name: &str) -> Result<String, String> {
    match &parameters[name] {
        Value::String(text) if !text.is_empty() => Ok(text.clone()),
        Value::Null => Err(format!("`{name}` is not set")),
        _ => Err(format!("`{name}` is not a non-empty string")),
    }
}

fn join(parameters: &Value, separator: &str, names: &[&str]) -> Result<String, String> {
    let parts: Result<Vec<String>, String> =
        names.iter().map(|name| field(parameters, name)).collect();
    Ok(parts?.join(separator))
}

/// `<route table id>_<destination>`, the first destination of the three
/// the provider tries, in its order.
fn route(parameters: &Value) -> Result<String, String> {
    let table = field(parameters, "routeTableId")?;
    [
        "destinationCidrBlock",
        "destinationIpv6CidrBlock",
        "destinationPrefixListId",
    ]
    .iter()
    .find_map(|name| field(parameters, name).ok())
    .map(|destination| format!("{table}_{destination}"))
    .ok_or_else(|| "no destination is set".to_string())
}

/// The permission set id: the third `/`-separated part of its ARN.
fn permission_set_id(parameters: &Value) -> Result<String, String> {
    let arn = field(parameters, "permissionSetArn")?;
    arn.split('/')
        .nth(2)
        .filter(|id| !id.is_empty())
        .map(str::to_string)
        .ok_or_else(|| format!("`permissionSetArn` {arn} has no permission set id"))
}

/// `<name>,<path or />,<permission set ARN>,<instance ARN>`. The policy
/// reference is one nested block: an object, or a list of one in older API
/// versions.
fn customer_managed_policy_attachment(parameters: &Value) -> Result<String, String> {
    let reference = match &parameters["customerManagedPolicyReference"] {
        Value::Array(items) => items.first().unwrap_or(&Value::Null),
        other => other,
    };
    let name =
        field(reference, "name").map_err(|why| format!("customerManagedPolicyReference: {why}"))?;
    let path = field(reference, "path").unwrap_or_else(|_| "/".to_string());
    Ok(format!(
        "{name},{path},{}",
        join(parameters, ",", &["permissionSetArn", "instanceArn"])?
    ))
}

pub const TABLE: &[Entry] = &[
    Entry { service: "athena", kind: "Workgroup", terraform: "aws_athena_workgroup", line: 703, how: "config.NameAsIdentifier", rule: Rule::Named },
    Entry { service: "cloudwatchevents", kind: "Rule", terraform: "aws_cloudwatch_event_rule", line: 883, how: "FormattedIdentifierUserDefinedNameLast(\"name\", \"/\", \"event_bus_name\")", rule: Rule::Named },
    Entry { service: "cloudwatchevents", kind: "Target", terraform: "aws_cloudwatch_event_target", line: 885, how: "FormattedIdentifierFromProvider(\"/\", \"event_bus_name\", \"rule\", \"target_id\")", rule: Rule::Derived(|p| join(p, "/", &["eventBusName", "rule", "targetId"])) },
    Entry { service: "cur", kind: "ReportDefinition", terraform: "aws_cur_report_definition", line: 1054, how: "config.ParameterAsIdentifier(\"report_name\")", rule: Rule::Named },
    Entry { service: "ec2", kind: "EIP", terraform: "aws_eip", line: 1325, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ec2", kind: "EgressOnlyInternetGateway", terraform: "aws_egress_only_internet_gateway", line: 1323, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ec2", kind: "FlowLog", terraform: "aws_flow_log", line: 1329, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ec2", kind: "InternetGateway", terraform: "aws_internet_gateway", line: 1335, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ec2", kind: "LaunchTemplate", terraform: "aws_launch_template", line: 1341, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ec2", kind: "NATGateway", terraform: "aws_nat_gateway", line: 1345, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ec2", kind: "Route", terraform: "aws_route", line: 1359, how: "route()", rule: Rule::AnnotationOr(route) },
    Entry { service: "ec2", kind: "RouteTable", terraform: "aws_route_table", line: 1361, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ec2", kind: "RouteTableAssociation", terraform: "aws_route_table_association", line: 1364, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ec2", kind: "SecurityGroupIngressRule", terraform: "aws_vpc_security_group_ingress_rule", line: 204, how: "identifierFromProviderWithDefaultStub(\"sgr-stub\")", rule: Rule::Assigned },
    Entry { service: "ec2", kind: "SpotDatafeedSubscription", terraform: "aws_spot_datafeed_subscription", line: 1371, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ec2", kind: "Subnet", terraform: "aws_subnet", line: 1379, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ec2", kind: "TransitGatewayVPCAttachment", terraform: "aws_ec2_transit_gateway_vpc_attachment", line: 1319, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ec2", kind: "VPC", terraform: "aws_vpc", line: 1381, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ec2", kind: "VPCEndpoint", terraform: "aws_vpc_endpoint", line: 1388, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ec2", kind: "VPCEndpointRouteTableAssociation", terraform: "aws_vpc_endpoint_route_table_association", line: 1398, how: "vpcEndpointAssociationIdentifier(\"route_table_id\")", rule: Rule::Derived(|p| join(p, "/", &["vpcEndpointId", "routeTableId"])) },
    Entry { service: "ec2", kind: "VPCEndpointSecurityGroupAssociation", terraform: "aws_vpc_endpoint_security_group_association", line: 1402, how: "config.IdentifierFromProvider", rule: Rule::AssignedAs(|p| join(p, "/", &["vpcEndpointId", "securityGroupId"])) },
    Entry { service: "ec2", kind: "VPCEndpointSubnetAssociation", terraform: "aws_vpc_endpoint_subnet_association", line: 1400, how: "vpcEndpointAssociationIdentifier(\"subnet_id\")", rule: Rule::Derived(|p| join(p, "/", &["vpcEndpointId", "subnetId"])) },
    Entry { service: "ec2", kind: "VPCIPv4CidrBlockAssociation", terraform: "aws_vpc_ipv4_cidr_block_association", line: 1414, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ec2", kind: "VPCIpam", terraform: "aws_vpc_ipam", line: 1404, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ec2", kind: "VPCIpamPool", terraform: "aws_vpc_ipam_pool", line: 1406, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ec2", kind: "VPCIpamPoolCidr", terraform: "aws_vpc_ipam_pool_cidr", line: 1408, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ec2", kind: "VPCIpamScope", terraform: "aws_vpc_ipam_scope", line: 1412, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ecr", kind: "PullThroughCacheRule", terraform: "aws_ecr_pull_through_cache_rule", line: 1455, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ecr", kind: "RegistryScanningConfiguration", terraform: "aws_ecr_registry_scanning_configuration", line: 1459, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ecr", kind: "RepositoryCreationTemplate", terraform: "aws_ecr_repository_creation_template", line: 1468, how: "ecrRepositoryCreationTemplate()", rule: Rule::AnnotationOr(|p| field(p, "prefix")) },
    Entry { service: "eks", kind: "AccessEntry", terraform: "aws_eks_access_entry", line: 1510, how: "TemplatedStringAsIdentifierWithNoName(\"{{ .parameters.cluster_name }}:{{ .parameters.principal_arn }}\")", rule: Rule::Derived(|p| join(p, ":", &["clusterName", "principalArn"])) },
    Entry { service: "eks", kind: "AccessPolicyAssociation", terraform: "aws_eks_access_policy_association", line: 1512, how: "TemplatedStringAsIdentifierWithNoName(\"{{ .parameters.cluster_name }}#{{ .parameters.principal_arn }}#{{ ....", rule: Rule::Derived(|p| join(p, "#", &["clusterName", "principalArn", "policyArn"])) },
    Entry { service: "eks", kind: "Addon", terraform: "aws_eks_addon", line: 1515, how: "FormattedIdentifierFromProvider(\":\", \"cluster_name\", \"addon_name\")", rule: Rule::Derived(|p| join(p, ":", &["clusterName", "addonName"])) },
    Entry { service: "eks", kind: "Cluster", terraform: "aws_eks_cluster", line: 1518, how: "config.NameAsIdentifier", rule: Rule::Named },
    Entry { service: "eks", kind: "FargateProfile", terraform: "aws_eks_fargate_profile", line: 1520, how: "FormattedIdentifierUserDefinedNameLast(\"fargate_profile_name\", \":\", \"cluster_name\")", rule: Rule::NamedIn(&["clusterName"]) },
    Entry { service: "eks", kind: "NodeGroup", terraform: "aws_eks_node_group", line: 1525, how: "config.TemplatedStringAsIdentifier(\"node_group_name\", \"{{ .parameters.cluster_name }}:{{ .external_name ...", rule: Rule::NamedIn(&["clusterName"]) },
    Entry { service: "eks", kind: "PodIdentityAssociation", terraform: "aws_eks_pod_identity_association", line: 216, how: "eksPodIdentityAssociation()", rule: Rule::Assigned },
    Entry { service: "glue", kind: "CatalogDatabase", terraform: "aws_glue_catalog_database", line: 1693, how: "config.TemplatedStringAsIdentifier(\"name\", \"{{ .parameters.catalog_id }}:{{ .external_name }}\")", rule: Rule::Named },
    Entry { service: "glue", kind: "Crawler", terraform: "aws_glue_crawler", line: 1701, how: "config.NameAsIdentifier", rule: Rule::Named },
    Entry { service: "iam", kind: "AccessKey", terraform: "aws_iam_access_key", line: 1750, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "iam", kind: "OpenIDConnectProvider", terraform: "aws_iam_openid_connect_provider", line: 1765, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "iam", kind: "Policy", terraform: "aws_iam_policy", line: 1767, how: "iamPolicy()", rule: Rule::Named },
    Entry { service: "iam", kind: "Role", terraform: "aws_iam_role", line: 1769, how: "config.NameAsIdentifier", rule: Rule::Named },
    Entry { service: "iam", kind: "RolePolicyAttachment", terraform: "aws_iam_role_policy_attachment", line: 1774, how: "config.IdentifierFromProvider", rule: Rule::AssignedAs(|p| join(p, "/", &["role", "policyArn"])) },
    Entry { service: "iam", kind: "ServiceLinkedRole", terraform: "aws_iam_service_linked_role", line: 1781, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "iam", kind: "User", terraform: "aws_iam_user", line: 1787, how: "config.NameAsIdentifier", rule: Rule::Named },
    Entry { service: "iam", kind: "UserPolicyAttachment", terraform: "aws_iam_user_policy_attachment", line: 1795, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "identitystore", kind: "Group", terraform: "aws_identitystore_group", line: 1804, how: "TemplatedStringAsProviderDefinedIdentifier(\"{{ .parameters.identity_store_id }}/{{ .external_name }}\")", rule: Rule::Assigned },
    Entry { service: "identitystore", kind: "GroupMembership", terraform: "aws_identitystore_group_membership", line: 1806, how: "TemplatedStringAsProviderDefinedIdentifier(\"{{ .parameters.identity_store_id }}/{{ .external_name }}\")", rule: Rule::Assigned },
    Entry { service: "identitystore", kind: "User", terraform: "aws_identitystore_user", line: 1808, how: "TemplatedStringAsProviderDefinedIdentifier(\"{{ .parameters.identity_store_id }}/{{ .external_name }}\")", rule: Rule::Assigned },
    Entry { service: "kms", kind: "Alias", terraform: "aws_kms_alias", line: 1997, how: "kmsAlias()", rule: Rule::Named },
    Entry { service: "kms", kind: "Key", terraform: "aws_kms_key", line: 2005, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "organizations", kind: "Account", terraform: "aws_organizations_account", line: 2301, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "organizations", kind: "DelegatedAdministrator", terraform: "aws_organizations_delegated_administrator", line: 2304, how: "FormattedIdentifierFromProvider(\"/\", \"account_id\", \"service_principal\")", rule: Rule::Derived(|p| join(p, "/", &["accountId", "servicePrincipal"])) },
    Entry { service: "organizations", kind: "Organization", terraform: "aws_organizations_organization", line: 2307, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "organizations", kind: "OrganizationalUnit", terraform: "aws_organizations_organizational_unit", line: 2310, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "organizations", kind: "Policy", terraform: "aws_organizations_policy", line: 2314, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "organizations", kind: "PolicyAttachment", terraform: "aws_organizations_policy_attachment", line: 2317, how: "FormattedIdentifierFromProvider(\":\", \"target_id\", \"policy_id\")", rule: Rule::Derived(|p| join(p, ":", &["targetId", "policyId"])) },
    Entry { service: "ram", kind: "PrincipalAssociation", terraform: "aws_ram_principal_association", line: 2352, how: "FormattedIdentifierFromProvider(\",\", \"resource_share_arn\", \"principal\")", rule: Rule::Derived(|p| join(p, ",", &["resourceShareArn", "principal"])) },
    Entry { service: "ram", kind: "ResourceAssociation", terraform: "aws_ram_resource_association", line: 2355, how: "FormattedIdentifierFromProvider(\",\", \"resource_share_arn\", \"resource_arn\")", rule: Rule::Derived(|p| join(p, ",", &["resourceShareArn", "resourceArn"])) },
    Entry { service: "ram", kind: "ResourceShare", terraform: "aws_ram_resource_share", line: 2357, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "s3", kind: "Bucket", terraform: "aws_s3_bucket", line: 2548, how: "config.ParameterAsIdentifier(\"bucket\")", rule: Rule::Named },
    Entry { service: "s3", kind: "BucketOwnershipControls", terraform: "aws_s3_bucket_ownership_controls", line: 2574, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "s3", kind: "BucketPolicy", terraform: "aws_s3_bucket_policy", line: 2576, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "s3", kind: "BucketPublicAccessBlock", terraform: "aws_s3_bucket_public_access_block", line: 2578, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "secretsmanager", kind: "Secret", terraform: "aws_secretsmanager_secret", line: 2697, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "secretsmanager", kind: "SecretVersion", terraform: "aws_secretsmanager_secret_version", line: 2703, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "sesv2", kind: "ConfigurationSet", terraform: "aws_sesv2_configuration_set", line: 2866, how: "config.ParameterAsIdentifier(\"configuration_set_name\")", rule: Rule::Named },
    Entry { service: "sesv2", kind: "DedicatedIPPool", terraform: "aws_sesv2_dedicated_ip_pool", line: 2870, how: "config.ParameterAsIdentifier(\"pool_name\")", rule: Rule::Named },
    Entry { service: "sesv2", kind: "EmailIdentity", terraform: "aws_sesv2_email_identity", line: 2872, how: "config.ParameterAsIdentifier(\"email_identity\")", rule: Rule::Named },
    Entry { service: "sqs", kind: "Queue", terraform: "aws_sqs_queue", line: 2922, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "sqs", kind: "QueuePolicy", terraform: "aws_sqs_queue_policy", line: 2925, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ssoadmin", kind: "AccountAssignment", terraform: "aws_ssoadmin_account_assignment", line: 2964, how: "config.TemplatedStringAsIdentifier(\"\", \"{{ .parameters.principal_id }},{{ .parameters.principal_type }},...", rule: Rule::Derived(|p| join(p, ",", &["principalId", "principalType", "targetId", "targetType", "permissionSetArn", "instanceArn"])) },
    Entry { service: "ssoadmin", kind: "CustomerManagedPolicyAttachment", terraform: "aws_ssoadmin_customer_managed_policy_attachment", line: 2970, how: "config.TemplatedStringAsIdentifier(\"\", `{{  (index .parameters.customer_managed_policy_reference 0).name ...", rule: Rule::Derived(customer_managed_policy_attachment) },
    Entry { service: "ssoadmin", kind: "ManagedPolicyAttachment", terraform: "aws_ssoadmin_managed_policy_attachment", line: 2976, how: "config.TemplatedStringAsIdentifier(\"\", \"{{ .parameters.managed_policy_arn }},{{ .parameters.permission_s...", rule: Rule::Derived(|p| join(p, ",", &["managedPolicyArn", "permissionSetArn", "instanceArn"])) },
    Entry { service: "ssoadmin", kind: "PermissionSet", terraform: "aws_ssoadmin_permission_set", line: 2980, how: "config.IdentifierFromProvider", rule: Rule::Assigned },
    Entry { service: "ssoadmin", kind: "PermissionSetInlinePolicy", terraform: "aws_ssoadmin_permission_set_inline_policy", line: 2985, how: "config.TemplatedStringAsIdentifier(\"\", \"{{ .parameters.permission_set_arn }},{{ .parameters.instance_arn...", rule: Rule::Derived(|p| join(p, ",", &["permissionSetArn", "instanceArn"])) },
    Entry { service: "ssoadmin", kind: "PermissionsBoundaryAttachment", terraform: "aws_ssoadmin_permissions_boundary_attachment", line: 2989, how: "PermissionSetIdAsExternalName()", rule: Rule::AnnotationOr(permission_set_id) },
];

pub fn rule_of(group: &str, kind: &str) -> Option<&'static Entry> {
    let service = group
        .strip_suffix(".aws.m.upbound.io")
        .or_else(|| group.strip_suffix(".aws.upbound.io"))?;
    TABLE
        .iter()
        .find(|entry| entry.service == service && entry.kind == kind)
}

/// What the provider would look a managed resource up by.
#[derive(Clone, Debug, PartialEq)]
pub enum Identity {
    /// The identifier, and where it came from when not from the annotation.
    Found(String),
    /// The kind's identifier is assigned by AWS and the resource renders no
    /// external name: the provider cannot find the live resource.
    Unfindable,
    /// Not established, and why.
    Unknown(String),
}

pub fn annotation(resource: &Value) -> Option<&str> {
    resource["metadata"]["annotations"]["crossplane.io/external-name"]
        .as_str()
        .filter(|name| !name.is_empty())
}

/// `resource` with its references already resolved.
pub fn identify(resource: &Value) -> Identity {
    let group = group_of(resource["apiVersion"].as_str().unwrap_or_default());
    let kind = resource["kind"].as_str().unwrap_or_default();
    let annotation = annotation(resource);
    let parameters = &resource["spec"]["forProvider"];
    let derived = |derive: Derive| match derive(parameters) {
        Ok(id) => Identity::Found(id),
        Err(why) => Identity::Unknown(format!(
            "the provider derives the identifier of a {kind} from its fields, and {why}"
        )),
    };
    match (rule_of(group, kind).map(|entry| &entry.rule), annotation) {
        (None, Some(name)) => Identity::Found(name.to_string()),
        (None, None) => Identity::Unknown(format!(
            "it renders no external name, and how the provider identifies a {kind}.{group} is not established"
        )),
        (Some(Rule::Derived(derive)), _) => derived(*derive),
        (Some(Rule::NamedIn(parents)), _) if parents.iter().any(|parent| field(parameters, parent).is_err()) => {
            let missing: Vec<String> = parents
                .iter()
                .filter(|parent| field(parameters, parent).is_err())
                .map(|parent| format!("`{parent}`"))
                .collect();
            Identity::Unknown(format!(
                "the provider finds a {kind} by {} and its name, and {} is not set",
                parents.iter().map(|parent| format!("`{parent}`")).collect::<Vec<_>>().join(", "),
                missing.join(", ")
            ))
        }
        (Some(_), Some(name)) => Identity::Found(name.to_string()),
        (Some(Rule::AnnotationOr(derive)), None) => derived(*derive),
        (Some(Rule::Assigned | Rule::AssignedAs(_)), None) => Identity::Unfindable,
        (Some(Rule::Named | Rule::NamedIn(_)), None) => match resource["metadata"]["name"].as_str().filter(|name| !name.is_empty()) {
            Some(name) => Identity::Found(name.to_string()),
            None => Identity::Unknown(
                "it renders neither an external name nor an object name, so Crossplane would generate its name".to_string(),
            ),
        },
    }
}

/// For a kind whose identifier AWS assigns as a function of its fields
/// ([`Rule::AssignedAs`]): the identifier the external name would have to
/// be. `None` for every other kind, and when a field it needs is not set.
pub fn needed(resource: &Value) -> Option<String> {
    let group = group_of(resource["apiVersion"].as_str().unwrap_or_default());
    match &rule_of(group, resource["kind"].as_str().unwrap_or_default())?.rule {
        Rule::AssignedAs(derive) => derive(&resource["spec"]["forProvider"]).ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeSet;

    fn managed(group: &str, kind: &str, external_name: Option<&str>, for_provider: Value) -> Value {
        let mut resource = json!({
            "apiVersion": format!("{group}/v1beta1"),
            "kind": kind,
            "metadata": { "name": "object-name" },
            "spec": { "forProvider": for_provider },
        });
        if let Some(name) = external_name {
            resource["metadata"]["annotations"]["crossplane.io/external-name"] = json!(name);
        }
        resource
    }

    const EC2: &str = "ec2.aws.m.upbound.io";
    const SSO: &str = "ssoadmin.aws.m.upbound.io";

    #[test]
    fn every_kind_is_listed_once_with_its_source_line() {
        let mut seen = BTreeSet::new();
        for entry in TABLE {
            assert!(
                seen.insert((entry.service, entry.kind)),
                "{}.{} twice",
                entry.kind,
                entry.service
            );
            assert!(entry.line > 0 && !entry.how.is_empty() && entry.terraform.starts_with("aws_"));
        }
        assert!(rule_of(EC2, "VPC").is_some());
        // The cluster-scoped group of the same provider is configured alike.
        assert!(rule_of("ec2.aws.upbound.io", "VPC").is_some());
        assert!(rule_of("eks.aws.m.upbound.io", "ClusterAuth").is_none());
        assert!(rule_of("kubernetes.m.crossplane.io", "Object").is_none());
    }

    #[test]
    fn an_assigned_identifier_is_the_annotation_or_nothing() {
        assert_eq!(
            identify(&managed(EC2, "VPC", Some("vpc-1"), json!({}))),
            Identity::Found("vpc-1".into())
        );
        assert_eq!(
            identify(&managed(EC2, "VPC", None, json!({}))),
            Identity::Unfindable
        );
        assert_eq!(
            identify(&managed(EC2, "VPC", Some(""), json!({}))),
            Identity::Unfindable
        );
        // A route table association is assigned too, whatever its import format.
        assert_eq!(
            identify(&managed(
                EC2,
                "RouteTableAssociation",
                None,
                json!({ "subnetId": "subnet-1", "routeTableId": "rtb-1" })
            )),
            Identity::Unfindable
        );
    }

    #[test]
    fn an_identifier_assigned_from_the_fields_is_unfindable_but_known() {
        let attachment = |name: Option<&str>| {
            managed(
                "iam.aws.m.upbound.io",
                "RolePolicyAttachment",
                name,
                json!({
                    "role": "node",
                    "policyArn": "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy",
                }),
            )
        };
        assert_eq!(identify(&attachment(None)), Identity::Unfindable);
        assert_eq!(
            needed(&attachment(None)).as_deref(),
            Some("node/arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy")
        );
        assert_eq!(
            identify(&attachment(Some("node/x"))),
            Identity::Found("node/x".into())
        );
        // A field it is made of is missing, or the kind is not one of these.
        assert_eq!(
            needed(&managed(
                "iam.aws.m.upbound.io",
                "RolePolicyAttachment",
                None,
                json!({ "role": "node" })
            )),
            None
        );
        assert_eq!(needed(&managed(EC2, "VPC", None, json!({}))), None);
    }

    #[test]
    fn what_a_vpc_endpoint_is_attached_to_is_found_by_the_two_ids() {
        let table = json!({ "vpcEndpointId": "vpce-1", "routeTableId": "rtb-1" });
        for name in [None, Some("vpce-1/rtb-other")] {
            assert_eq!(
                identify(&managed(
                    EC2,
                    "VPCEndpointRouteTableAssociation",
                    name,
                    table.clone()
                )),
                Identity::Found("vpce-1/rtb-1".into())
            );
        }
        assert_eq!(
            identify(&managed(
                EC2,
                "VPCEndpointSubnetAssociation",
                None,
                json!({ "vpcEndpointId": "vpce-1", "subnetId": "subnet-1" })
            )),
            Identity::Found("vpce-1/subnet-1".into())
        );
        assert!(matches!(
            identify(&managed(EC2, "VPCEndpointSubnetAssociation", None, json!({ "subnetId": "subnet-1" }))),
            Identity::Unknown(why) if why.contains("`vpcEndpointId` is not set")
        ));
        // A security group's is assigned: without a name nothing is looked for.
        let group = json!({ "vpcEndpointId": "vpce-1", "securityGroupId": "sg-1" });
        let unnamed = managed(
            EC2,
            "VPCEndpointSecurityGroupAssociation",
            None,
            group.clone(),
        );
        assert_eq!(identify(&unnamed), Identity::Unfindable);
        assert_eq!(needed(&unnamed).as_deref(), Some("vpce-1/sg-1"));
        assert_eq!(
            identify(&managed(
                EC2,
                "VPCEndpointSecurityGroupAssociation",
                Some("vpce-1/sg-1"),
                group
            )),
            Identity::Found("vpce-1/sg-1".into())
        );
    }

    #[test]
    fn a_kind_named_inside_a_parent_needs_the_parent() {
        let group = |name: Option<&str>, for_provider: Value| {
            managed("eks.aws.m.upbound.io", "NodeGroup", name, for_provider)
        };
        assert_eq!(
            identify(&group(Some("workers"), json!({ "clusterName": "data" }))),
            Identity::Found("workers".into())
        );
        assert_eq!(
            identify(&group(None, json!({ "clusterName": "data" }))),
            Identity::Found("object-name".into())
        );
        let lost = identify(&group(
            Some("workers"),
            json!({ "clusterNameRef": { "name": "data" } }),
        ));
        assert!(
            matches!(&lost, Identity::Unknown(why) if why.contains("`clusterName` is not set")),
            "{lost:?}"
        );
    }

    #[test]
    fn a_named_kind_falls_back_to_the_object_name() {
        let role = |name: Option<&str>| managed("iam.aws.m.upbound.io", "Role", name, json!({}));
        assert_eq!(
            identify(&role(Some("live-role"))),
            Identity::Found("live-role".into())
        );
        assert_eq!(identify(&role(None)), Identity::Found("object-name".into()));
        let mut unnamed = role(None);
        unnamed["metadata"]["name"] = Value::Null;
        assert!(
            matches!(identify(&unnamed), Identity::Unknown(why) if why.contains("generate its name"))
        );
    }

    #[test]
    fn a_derived_identifier_comes_from_the_fields_whatever_the_annotation_says() {
        let assignment = json!({
            "principalId": "g-1", "principalType": "GROUP", "targetId": "111111111111", "targetType": "AWS_ACCOUNT",
            "permissionSetArn": "arn:aws:sso:::permissionSet/ssoins-1/ps-1", "instanceArn": "arn:aws:sso:::instance/ssoins-1",
        });
        let expected = "g-1,GROUP,111111111111,AWS_ACCOUNT,arn:aws:sso:::permissionSet/ssoins-1/ps-1,arn:aws:sso:::instance/ssoins-1";
        assert_eq!(
            identify(&managed(SSO, "AccountAssignment", None, assignment.clone())),
            Identity::Found(expected.into())
        );
        assert_eq!(
            identify(&managed(
                SSO,
                "AccountAssignment",
                Some("something-else"),
                assignment.clone()
            )),
            Identity::Found(expected.into())
        );
        let mut partial = assignment;
        partial["principalId"] = Value::Null;
        assert!(matches!(
            identify(&managed(SSO, "AccountAssignment", Some("x"), partial)),
            Identity::Unknown(why) if why.contains("`principalId` is not set")
        ));
        assert_eq!(
            identify(&managed(
                "organizations.aws.m.upbound.io",
                "DelegatedAdministrator",
                None,
                json!({
                    "accountId": "444444444444", "servicePrincipal": "ipam.amazonaws.com",
                })
            )),
            Identity::Found("444444444444/ipam.amazonaws.com".into())
        );
    }

    #[test]
    fn a_route_is_its_annotation_or_its_table_and_first_destination() {
        let route = json!({ "routeTableId": "rtb-1", "destinationIpv6CidrBlock": "::/0", "destinationPrefixListId": "pl-1" });
        assert_eq!(
            identify(&managed(EC2, "Route", None, route.clone())),
            Identity::Found("rtb-1_::/0".into())
        );
        assert_eq!(
            identify(&managed(EC2, "Route", Some("r-rtb-1123"), route)),
            Identity::Found("r-rtb-1123".into())
        );
        assert!(matches!(
            identify(&managed(EC2, "Route", None, json!({ "routeTableIdRef": { "name": "public" }, "destinationCidrBlock": "0.0.0.0/0" }))),
            Identity::Unknown(why) if why.contains("`routeTableId` is not set")
        ));
        assert!(matches!(
            identify(&managed(EC2, "Route", None, json!({ "routeTableId": "rtb-1" }))),
            Identity::Unknown(why) if why.contains("no destination")
        ));
    }

    #[test]
    fn the_other_derivations_follow_the_provider() {
        let arns = json!({
            "permissionSetArn": "arn:aws:sso:::permissionSet/ssoins-1/ps-1", "instanceArn": "arn:aws:sso:::instance/ssoins-1",
            "customerManagedPolicyReference": { "name": "Guardrails" },
        });
        assert_eq!(
            identify(&managed(
                SSO,
                "PermissionsBoundaryAttachment",
                None,
                arns.clone()
            )),
            Identity::Found("ps-1".into())
        );
        assert_eq!(
            identify(&managed(SSO, "CustomerManagedPolicyAttachment", None, arns.clone())),
            Identity::Found("Guardrails,/,arn:aws:sso:::permissionSet/ssoins-1/ps-1,arn:aws:sso:::instance/ssoins-1".into())
        );
        let mut listed = arns;
        listed["customerManagedPolicyReference"] =
            json!([{ "name": "Guardrails", "path": "/team/" }]);
        assert_eq!(
            identify(&managed(SSO, "CustomerManagedPolicyAttachment", None, listed)),
            Identity::Found("Guardrails,/team/,arn:aws:sso:::permissionSet/ssoins-1/ps-1,arn:aws:sso:::instance/ssoins-1".into())
        );
        assert_eq!(
            identify(&managed(
                "ecr.aws.m.upbound.io",
                "RepositoryCreationTemplate",
                None,
                json!({ "prefix": "ghcr" })
            )),
            Identity::Found("ghcr".into())
        );
    }

    #[test]
    fn a_kind_outside_the_table_is_its_annotation_or_not_established() {
        let auth =
            |name: Option<&str>| managed("eks.aws.m.upbound.io", "ClusterAuth", name, json!({}));
        assert_eq!(
            identify(&auth(Some("data"))),
            Identity::Found("data".into())
        );
        assert!(
            matches!(identify(&auth(None)), Identity::Unknown(why) if why.contains("not established"))
        );
    }
}
