//! Terraform state, read so a team can leave Terraform without rebuilding:
//! which Terraform address manages each live AWS resource the scan saw, and
//! the steps that hand the adopted ones to Hops without destroying anything.
//!
//! Assumptions, and what happens outside them:
//! - Input is state format version 4 (Terraform 0.12+, OpenTofu), as a local
//!   file or as downloaded with `terraform state pull`, or the output of
//!   `terraform show -json`. Older formats, plans, encrypted OpenTofu state
//!   and anything else are refused with an error that names the file. Nothing
//!   here talks to a backend or runs Terraform.
//! - **State holds secrets in plain text.** The only attribute values that
//!   leave the parsed file are the ones [`TABLE`] and [`SCOPED`] name. The
//!   parsed document is dropped before `load` returns, errors describe where
//!   in the file something is wrong and never quote a value, and JSON syntax
//!   errors carry a line and column only.
//! - A resource is the AWS provider's when its provider source ends in
//!   `/aws`. Resources of other providers (`awscc` included) are counted,
//!   never identified.
//! - [`TABLE`] follows the ledger: a test scans the demo organization and
//!   fails when a ledger kind has neither a Terraform type here nor a reason
//!   in [`NO_TERRAFORM`], or when the plan check's registry imports a kind
//!   through a Terraform type this table does not tie to it.
//! - Ledger ids are globally unique (AWS ids and ARNs), except the kinds in
//!   [`SCOPED`], whose ids repeat per account and region.
//! - A ledger resource that more than one address claims to be (a resource
//!   imported into two states, a copy of a state under another lineage, a
//!   scoped id whose region the state does not record) is never guessed: it
//!   is not handed over, and the plan lists the candidates.
//! - Some Terraform resources are pieces of one ledger resource: a route of
//!   a route table, a policy attachment of a role. A piece goes where its
//!   owner goes, unless the ledger accounts for the piece itself (a route
//!   the scan reported as not fitting stays, with that reason). A piece that
//!   names its owner only by name (`aws_iam_role_policy_attachment.role`)
//!   finds it through the owner's resource in the same state and the same
//!   provider configuration; with the owner in another state, or the name
//!   used twice, the piece counts as not seen by the scan.
//! - With a plan check, an adopted resource is handed over only when the
//!   check proved it exact. There is no way to override that here.
//! - `removed` blocks cannot name one instance of a `count`/`for_each`
//!   resource (checked against Terraform 1.17), so a resource whose instances
//!   are only partly handed over gets `terraform state rm` alone.
//! - Not handled: `attributes_flat` (state last written by Terraform 0.11 and
//!   never refreshed) gives a resource without identifier, which is listed as
//!   not seen by the scan. Routes written inline in an `aws_route_table` are
//!   part of that resource and have no address of their own.

use super::core::{Disposition, Ledger, Resource};
use super::verify::{PlanReport, Status};
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::fs;
use std::path::PathBuf;

/// How a Terraform resource type relates to the ledger kind of its row.
#[derive(Clone, Copy, Debug)]
enum Tie {
    /// It is that ledger resource.
    Is,
    /// It is a piece of that ledger resource, whose id it spells.
    PartOf,
    /// A piece that names its owner by something else than the ledger id.
    /// `(the owner's Terraform type, how the owner spells that name)`: the
    /// owner is the one resource of that type, in the same state and
    /// provider configuration, whose spelling equals this row's.
    PartVia(&'static str, &'static str),
}

struct Row {
    tf_type: &'static str,
    kind: &'static str,
    tie: Tie,
    /// Spellings from the resource's state attributes (`{attribute}`); a
    /// later one is another spelling of the same thing.
    forms: &'static [&'static str],
}

const fn is(tf_type: &'static str, kind: &'static str, forms: &'static [&'static str]) -> Row {
    Row {
        tf_type,
        kind,
        tie: Tie::Is,
        forms,
    }
}

const fn part(tf_type: &'static str, kind: &'static str, forms: &'static [&'static str]) -> Row {
    Row {
        tf_type,
        kind,
        tie: Tie::PartOf,
        forms,
    }
}

/// Terraform resource type -> ledger kind -> how the ledger id of that kind
/// is spelled from the resource's state attributes. The ledger ids are the
/// ones the scan domains record; most are the provider's own `id`. Nothing
/// else is ever read from a resource's attributes.
///
/// Attribute names are checked against the provider's schema
/// (`upbound/terraform-provider-aws` at 70894c6370d2, a fork that tracks
/// `hashicorp/terraform-provider-aws`).
const TABLE: &[Row] = &[
    is(
        "aws_organizations_organization",
        "organizations:organization",
        &["{id}"],
    ),
    is(
        "aws_organizations_organizational_unit",
        "organizations:organizational-unit",
        &["{id}"],
    ),
    is(
        "aws_organizations_account",
        "organizations:account",
        &["{id}"],
    ),
    // `<account id>/<service principal>`.
    is(
        "aws_organizations_delegated_administrator",
        "organizations:delegated-administrator",
        &["{id}"],
    ),
    is(
        "aws_organizations_policy",
        "organizations:policy",
        &["{id}"],
    ),
    // `<target id>:<policy id>`.
    is(
        "aws_organizations_policy_attachment",
        "organizations:policy-attachment",
        &["{target_id}:{policy_id}"],
    ),
    is("aws_vpc", "ec2:vpc", &["{id}"]),
    is("aws_default_vpc", "ec2:vpc", &["{id}"]),
    is(
        "aws_vpc_ipv4_cidr_block_association",
        "ec2:vpc-cidr-block-association",
        &["{id}"],
    ),
    is(
        "aws_vpc_ipv6_cidr_block_association",
        "ec2:vpc-cidr-block-association",
        &["{id}"],
    ),
    is("aws_subnet", "ec2:subnet", &["{id}"]),
    is("aws_default_subnet", "ec2:subnet", &["{id}"]),
    is("aws_route_table", "ec2:route-table", &["{id}"]),
    is("aws_default_route_table", "ec2:route-table", &["{id}"]),
    is(
        "aws_route_table_association",
        "ec2:route-table-association",
        &["{id}"],
    ),
    is(
        "aws_main_route_table_association",
        "ec2:route-table-association",
        &["{id}"],
    ),
    // The ledger has a route of its own when a Network states it or it does
    // not fit; the default routes a Network renders by itself are lines of
    // their table. Exactly one destination is set.
    is(
        "aws_route",
        "ec2:route",
        &[
            "{route_table_id}/{destination_cidr_block}",
            "{route_table_id}/{destination_ipv6_cidr_block}",
            "{route_table_id}/{destination_prefix_list_id}",
        ],
    ),
    part("aws_route", "ec2:route-table", &["{route_table_id}"]),
    is("aws_internet_gateway", "ec2:internet-gateway", &["{id}"]),
    is(
        "aws_egress_only_internet_gateway",
        "ec2:egress-only-internet-gateway",
        &["{id}"],
    ),
    is("aws_nat_gateway", "ec2:nat-gateway", &["{id}"]),
    is("aws_eip", "ec2:elastic-ip", &["{allocation_id}", "{id}"]),
    is("aws_vpc_endpoint", "ec2:vpc-endpoint", &["{id}"]),
    part(
        "aws_vpc_endpoint_route_table_association",
        "ec2:vpc-endpoint",
        &["{vpc_endpoint_id}"],
    ),
    part(
        "aws_vpc_endpoint_subnet_association",
        "ec2:vpc-endpoint",
        &["{vpc_endpoint_id}"],
    ),
    part(
        "aws_vpc_endpoint_security_group_association",
        "ec2:vpc-endpoint",
        &["{vpc_endpoint_id}"],
    ),
    is(
        "aws_ec2_transit_gateway_vpc_attachment",
        "ec2:transit-gateway-vpc-attachment",
        &["{id}"],
    ),
    is("aws_flow_log", "ec2:flow-log", &["{id}"]),
    is("aws_launch_template", "ec2:launch-template", &["{id}"]),
    is("aws_vpc_ipam", "ec2:ipam", &["{id}"]),
    is("aws_vpc_ipam_scope", "ec2:ipam-scope", &["{id}"]),
    is("aws_vpc_ipam_pool", "ec2:ipam-pool", &["{id}"]),
    // `<cidr>_<pool id>`.
    is("aws_vpc_ipam_pool_cidr", "ec2:ipam-pool-cidr", &["{id}"]),
    is(
        "aws_ram_resource_share",
        "ram:resource-share",
        &["{arn}", "{id}"],
    ),
    // `<share ARN>,<resource ARN>` and `<share ARN>,<principal>`.
    is(
        "aws_ram_resource_association",
        "ram:resource-association",
        &["{id}"],
    ),
    is(
        "aws_ram_principal_association",
        "ram:principal-association",
        &["{id}"],
    ),
    is("aws_eks_cluster", "eks:cluster", &["{arn}"]),
    is("aws_eks_node_group", "eks:nodegroup", &["{arn}"]),
    is("aws_eks_addon", "eks:addon", &["{arn}"]),
    is(
        "aws_eks_access_entry",
        "eks:access-entry",
        &["{access_entry_arn}"],
    ),
    // The association has its entry's cluster and principal, not its ARN.
    Row {
        tf_type: "aws_eks_access_policy_association",
        kind: "eks:access-entry",
        tie: Tie::PartVia("aws_eks_access_entry", "{cluster_name}:{principal_arn}"),
        forms: &["{cluster_name}:{principal_arn}"],
    },
    is(
        "aws_eks_pod_identity_association",
        "eks:pod-identity-association",
        &["{association_arn}"],
    ),
    is("aws_eks_fargate_profile", "eks:fargate-profile", &["{arn}"]),
    is(
        "aws_vpc_security_group_ingress_rule",
        "ec2:security-group-rule",
        &["{id}"],
    ),
    is("aws_iam_role", "iam:role", &["{arn}"]),
    is("aws_iam_service_linked_role", "iam:role", &["{arn}"]),
    // The attachment has its role's name, not its ARN.
    Row {
        tf_type: "aws_iam_role_policy_attachment",
        kind: "iam:role",
        tie: Tie::PartVia("aws_iam_role", "{name}"),
        forms: &["{role}"],
    },
    is("aws_iam_policy", "iam:policy", &["{arn}"]),
    is(
        "aws_iam_openid_connect_provider",
        "iam:oidc-provider",
        &["{arn}"],
    ),
    is("aws_kms_key", "kms:key", &["{arn}"]),
    // The ledger has an alias of its own when no manifest imports it; the one
    // that is imported with its key is part of the key.
    is("aws_kms_alias", "kms:alias", &["{arn}"]),
    part("aws_kms_alias", "kms:key", &["{target_key_arn}"]),
    is("aws_sqs_queue", "sqs:queue", &["{arn}"]),
    // The policy has its queue's URL, which is the queue's `id`.
    Row {
        tf_type: "aws_sqs_queue_policy",
        kind: "sqs:queue",
        tie: Tie::PartVia("aws_sqs_queue", "{id}"),
        forms: &["{queue_url}"],
    },
    is("aws_cloudwatch_event_rule", "events:rule", &["{arn}"]),
    // As with a route and an alias. The target has its rule's name and event
    // bus.
    is(
        "aws_cloudwatch_event_target",
        "events:target",
        &["{event_bus_name}/{rule}/{target_id}"],
    ),
    Row {
        tf_type: "aws_cloudwatch_event_target",
        kind: "events:rule",
        tie: Tie::PartVia("aws_cloudwatch_event_rule", "{event_bus_name}/{name}"),
        forms: &["{event_bus_name}/{rule}"],
    },
    is(
        "aws_ecr_pull_through_cache_rule",
        "ecr:pull-through-cache-rule",
        &["{ecr_repository_prefix}"],
    ),
    is(
        "aws_ecr_repository_creation_template",
        "ecr:repository-creation-template",
        &["{prefix}"],
    ),
    is(
        "aws_ecr_registry_scanning_configuration",
        "ecr:registry-scanning-configuration",
        &["{registry_id}"],
    ),
    is(
        "aws_ssoadmin_permission_set",
        "sso:permission-set",
        &["{arn}"],
    ),
    // `<principal id>,<principal type>,<target id>,<target type>,<permission set ARN>,<instance ARN>`.
    is(
        "aws_ssoadmin_account_assignment",
        "sso:account-assignment",
        &["{id}"],
    ),
    // `<policy ARN>,<permission set ARN>,<instance ARN>`.
    is(
        "aws_ssoadmin_managed_policy_attachment",
        "sso:managed-policy-attachment",
        &["{id}"],
    ),
    // `<policy name>,<policy path>,<permission set ARN>,<instance ARN>`.
    is(
        "aws_ssoadmin_customer_managed_policy_attachment",
        "sso:customer-managed-policy-attachment",
        &["{id}"],
    ),
    // `<permission set ARN>,<instance ARN>`, both.
    is(
        "aws_ssoadmin_permission_set_inline_policy",
        "sso:permission-set-inline-policy",
        &["{id}"],
    ),
    is(
        "aws_ssoadmin_permissions_boundary_attachment",
        "sso:permissions-boundary-attachment",
        &["{id}"],
    ),
    is(
        "aws_identitystore_group",
        "identitystore:group",
        &["{group_id}"],
    ),
    is(
        "aws_identitystore_user",
        "identitystore:user",
        &["{user_id}"],
    ),
    is(
        "aws_identitystore_group_membership",
        "identitystore:group-membership",
        &["{membership_id}"],
    ),
];

/// Ledger kinds no Terraform resource type manages, and why. Only the test
/// that holds [`TABLE`] to the ledger reads it.
#[cfg(test)]
const NO_TERRAFORM: &[(&str, &str)] = &[(
    "sso:instance",
    "an organization's Identity Center instance is enabled in the console; Terraform only reads it (`aws_ssoadmin_instances` is a data source)",
)];

/// Kinds whose ledger id repeats per account and region (an ECR prefix, a
/// registry's account id, the names of a rule and its target). For these the account and region of the resource
/// are read from state too, to tell the repeats apart.
const SCOPED: &[&str] = &[
    "ecr:pull-through-cache-rule",
    "ecr:repository-creation-template",
    "ecr:registry-scanning-configuration",
    "events:target",
];
/// Where a [`SCOPED`] resource's account and region are in its state
/// attributes. A target's state does not say its account, and `region` exists
/// from AWS provider 6; before that the state does not say which region a
/// resource is in.
const SCOPE_ACCOUNT: &str = "registry_id";
const SCOPE_REGION: &str = "region";

/// A file that could not be read as Terraform state.
#[derive(Debug)]
pub struct TfStateError {
    pub path: PathBuf,
    pub problem: String,
}

impl fmt::Display for TfStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path.display(), self.problem)
    }
}

impl std::error::Error for TfStateError {}

/// A ledger resource a Terraform object is, or is a piece of.
#[derive(Clone, Debug, PartialEq)]
struct Key {
    kind: &'static str,
    id: String,
    part: bool,
}

/// One object Terraform manages. Holds identifiers only, never attributes.
#[derive(Clone, Debug)]
struct Instance {
    /// Full address, instance keys included: what `terraform state rm` takes.
    address: String,
    /// Address without any instance key: what a `removed` block can name.
    resource: String,
    /// Enclosing modules without instance keys, outermost first.
    modules: Vec<String>,
    tf_type: String,
    aws: bool,
    /// Every spelling [`TABLE`] gives for what this object is, then for what
    /// it is a piece of.
    keys: Vec<Key>,
    account: Option<String>,
    region: Option<String>,
    /// A leftover of an interrupted replace that Terraform still means to destroy.
    deposed: bool,
}

#[derive(Debug)]
struct StateFile {
    path: PathBuf,
    instances: Vec<Instance>,
}

/// (file, instance) position in [`TfState::files`].
type At = (usize, usize);

/// The resources one or more Terraform states manage, by address.
#[derive(Debug)]
pub struct TfState {
    files: Vec<StateFile>,
    /// kind -> ledger id -> where, and whether as a piece.
    index: BTreeMap<&'static str, BTreeMap<String, Vec<(At, bool)>>>,
}

pub fn load(paths: &[PathBuf]) -> Result<TfState, TfStateError> {
    let mut files = Vec::new();
    let mut lineages: BTreeMap<String, PathBuf> = BTreeMap::new();
    for path in paths {
        let fail = |problem: String| TfStateError {
            path: path.clone(),
            problem,
        };
        // An I/O error describes the file system, not the file's content.
        let text = fs::read_to_string(path)
            .map_err(|error| fail(format!("could not be read: {error}")))?;
        // serde_json's message for a syntax error does not quote the input,
        // but line and column are all anyone needs, so nothing else is passed on.
        let document: Value = serde_json::from_str(&text).map_err(|error| {
            fail(format!(
                "is not a Terraform state file: not valid JSON at line {}, column {}",
                error.line(),
                error.column()
            ))
        })?;
        if let Some(lineage) = document
            .get("lineage")
            .and_then(Value::as_str)
            .filter(|lineage| !lineage.is_empty())
        {
            if let Some(first) = lineages.insert(lineage.to_string(), path.clone()) {
                return Err(fail(format!(
                    "is the same Terraform state as {} (same lineage); give each state once",
                    first.display()
                )));
            }
        }
        let instances = read_document(&document).map_err(fail)?;
        files.push(StateFile {
            path: path.clone(),
            instances,
        });
    }

    let mut index: BTreeMap<&'static str, BTreeMap<String, Vec<(At, bool)>>> = BTreeMap::new();
    for (file, state) in files.iter().enumerate() {
        for (position, instance) in state.instances.iter().enumerate() {
            for key in &instance.keys {
                let found = index
                    .entry(key.kind)
                    .or_default()
                    .entry(key.id.clone())
                    .or_default();
                found.push(((file, position), key.part));
            }
        }
    }
    Ok(TfState { files, index })
}

fn read_document(document: &Value) -> Result<Vec<Instance>, String> {
    let Some(top) = document.as_object() else {
        return Err(
            "is not a Terraform state file: the top level is not a JSON object".to_string(),
        );
    };
    if top.contains_key("encrypted_data") {
        return Err(
            "is encrypted OpenTofu state; give the decrypted state (`tofu state pull`)".to_string(),
        );
    }
    let mut reader = Reader::default();
    if let Some(version) = top.get("version") {
        match version.as_u64() {
            Some(4) if top.contains_key("lineage") => read_v4(top, &mut reader)?,
            Some(4) | None => {
                return Err("is not a Terraform state file: `version` is not a number, or there is no `lineage`".to_string())
            }
            Some(other) => {
                return Err(format!(
                    "is Terraform state format version {other}; only version 4 (Terraform 0.12 and later, OpenTofu) is read"
                ))
            }
        }
    } else if top.contains_key("format_version") {
        if top.contains_key("planned_values") || top.contains_key("resource_changes") {
            return Err(
                "is a Terraform plan, not a state; give `terraform show -json` without a plan file"
                    .to_string(),
            );
        }
        // An empty state is shown as `{"format_version":"1.0"}`, with no values.
        if let Some(root) = top
            .get("values")
            .and_then(|values| values.get("root_module"))
        {
            read_show_module(root, "", &mut reader)?;
        }
    } else {
        return Err(
            "is not a Terraform state file: it has neither `version` nor `format_version`"
                .to_string(),
        );
    }
    Ok(reader.finish())
}

/// `resources` of a module or state: absent and `null` both mean none.
fn list<'v>(holder: &'v Map<String, Value>, key: &str, place: &str) -> Result<&'v [Value], String> {
    match holder.get(key) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(items)) => Ok(items),
        Some(_) => Err(format!(
            "is not a Terraform state file: {place}`{key}` is not a list"
        )),
    }
}

fn name_of<'v>(value: &'v Value, key: &str, place: &str) -> Result<&'v str, String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| format!("is not a Terraform state file: {place} has no `{key}`"))
}

/// State format version 4, as Terraform and OpenTofu write it.
fn read_v4(top: &Map<String, Value>, reader: &mut Reader) -> Result<(), String> {
    for (number, resource) in list(top, "resources", "")?.iter().enumerate() {
        let place = format!("resources[{number}]");
        // Data sources are read, not managed; so is anything that is not `managed`.
        if resource.get("mode").and_then(Value::as_str) != Some("managed") {
            continue;
        }
        let tf_type = name_of(resource, "type", &place)?;
        let name = name_of(resource, "name", &place)?;
        let module = resource
            .get("module")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let provider = resource
            .get("provider")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let prefix = if module.is_empty() {
            String::new()
        } else {
            format!("{module}.")
        };
        let Some(resource) = resource.as_object() else {
            continue;
        };
        for (position, instance) in list(resource, "instances", &format!("{place}."))?
            .iter()
            .enumerate()
        {
            let key = match instance.get("index_key") {
                None | Some(Value::Null) => String::new(),
                Some(Value::Number(index)) => format!("[{index}]"),
                Some(Value::String(key)) => format!("[{}]", quoted(key)),
                Some(_) => {
                    return Err(format!(
                        "is not a Terraform state file: {place}.instances[{position}] has an `index_key` that is neither a number nor a string"
                    ))
                }
            };
            reader.add(
                format!("{prefix}{tf_type}.{name}{key}"),
                module,
                tf_type,
                name,
                provider,
                instance.get("attributes").and_then(Value::as_object),
                instance.get("deposed").is_some_and(Value::is_string),
            );
        }
    }
    Ok(())
}

/// One module of `terraform show -json`, and the modules inside it. The depth
/// of nesting is bounded by serde_json's own limit on parsing.
fn read_show_module(
    module: &Value,
    module_address: &str,
    reader: &mut Reader,
) -> Result<(), String> {
    let place = if module_address.is_empty() {
        "the root module".to_string()
    } else {
        strip_keys(module_address)
    };
    let Some(module) = module.as_object() else {
        return Err(format!(
            "is not a Terraform state file: {place} is not an object"
        ));
    };
    for (number, resource) in list(module, "resources", "")?.iter().enumerate() {
        let place = format!("resource {number} of {place}");
        if resource.get("mode").and_then(Value::as_str) != Some("managed") {
            continue;
        }
        reader.add(
            name_of(resource, "address", &place)?.to_string(),
            module_address,
            name_of(resource, "type", &place)?,
            name_of(resource, "name", &place)?,
            resource
                .get("provider_name")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            resource.get("values").and_then(Value::as_object),
            resource.get("deposed_key").is_some_and(Value::is_string),
        );
    }
    for (number, child) in list(module, "child_modules", "")?.iter().enumerate() {
        let address = name_of(
            child,
            "address",
            &format!("child module {number} of {place}"),
        )?;
        read_show_module(child, address, reader)?;
    }
    Ok(())
}

/// The objects of one state file, and what is needed to tie a piece to its
/// owner once the whole file is read.
#[derive(Default)]
struct Reader {
    instances: Vec<Instance>,
    /// (Terraform type, provider configuration, what the owner is named by, the owner).
    owners: Vec<(&'static str, String, String, usize)>,
    /// (the piece, its owner's Terraform type, provider configuration, the owner's name).
    pieces: Vec<(usize, &'static str, String, String)>,
}

impl Reader {
    /// The one place attribute values are read. Takes what [`TABLE`] and
    /// [`SCOPED`] name for this resource type and nothing else.
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        address: String,
        module: &str,
        tf_type: &str,
        name: &str,
        provider: &str,
        attributes: Option<&Map<String, Value>>,
        deposed: bool,
    ) {
        let module = strip_keys(module);
        let mut modules = Vec::new();
        // `module.a.module.b`: names hold no dots, so every second dot ends a module.
        for (position, _) in module.match_indices('.').skip(1).step_by(2) {
            modules.push(module[..position].to_string());
        }
        if !module.is_empty() {
            modules.push(module.clone());
        }
        let resource = if module.is_empty() {
            format!("{tf_type}.{name}")
        } else {
            format!("{module}.{tf_type}.{name}")
        };

        let at = self.instances.len();
        let aws = is_aws(provider, tf_type);
        let mut keys: Vec<Key> = Vec::new();
        let (mut account, mut region) = (None, None);
        if let (true, Some(attributes)) = (aws, attributes) {
            for row in TABLE.iter().filter(|row| row.tf_type == tf_type) {
                for id in row.forms.iter().filter_map(|form| spell(form, attributes)) {
                    match row.tie {
                        Tie::Is | Tie::PartOf => {
                            let key = Key {
                                kind: row.kind,
                                id,
                                part: matches!(row.tie, Tie::PartOf),
                            };
                            if !keys.contains(&key) {
                                keys.push(key);
                            }
                        }
                        Tie::PartVia(owner, _) => {
                            self.pieces.push((at, owner, provider.to_string(), id))
                        }
                    }
                }
                if SCOPED.contains(&row.kind) {
                    let text = |key: &str| {
                        attributes
                            .get(key)
                            .and_then(Value::as_str)
                            .filter(|text| !text.is_empty())
                    };
                    account = text(SCOPE_ACCOUNT).map(str::to_string);
                    region = text(SCOPE_REGION).map(str::to_string);
                }
            }
            for row in TABLE {
                if let Tie::PartVia(owner, form) = row.tie {
                    if let Some(named) = spell(form, attributes).filter(|_| owner == tf_type) {
                        self.owners.push((owner, provider.to_string(), named, at));
                    }
                }
            }
        }
        self.instances.push(Instance {
            address,
            resource,
            modules,
            tf_type: tf_type.to_string(),
            aws,
            keys,
            account,
            region,
            deposed,
        });
    }

    /// Gives every piece the ledger ids of its owner, when exactly one
    /// resource in this state can be that owner.
    fn finish(mut self) -> Vec<Instance> {
        for (piece, owner_type, provider, named) in &self.pieces {
            let mut found = self
                .owners
                .iter()
                .filter(|(tf_type, config, name, _)| {
                    tf_type == owner_type && config == provider && name == named
                })
                .map(|(.., owner)| *owner);
            let (Some(owner), None) = (found.next(), found.next()) else {
                continue;
            };
            let inherited: Vec<Key> = self.instances[owner]
                .keys
                .iter()
                .filter(|key| !key.part)
                .map(|key| Key {
                    part: true,
                    ..key.clone()
                })
                .collect();
            self.instances[*piece].keys.extend(inherited);
        }
        self.instances
    }
}

/// Fills `{attribute}` places of `form` from string attributes. `None` when
/// an attribute is absent, empty or not a string.
fn spell(form: &str, attributes: &Map<String, Value>) -> Option<String> {
    let mut id = String::new();
    let mut rest = form;
    while let Some(open) = rest.find('{') {
        let close = open + rest[open..].find('}')?;
        id.push_str(&rest[..open]);
        id.push_str(
            attributes
                .get(&rest[open + 1..close])?
                .as_str()
                .filter(|text| !text.is_empty())?,
        );
        rest = &rest[close + 1..];
    }
    id.push_str(rest);
    Some(id)
}

/// Whether a resource belongs to the AWS provider. State writes the provider
/// as `provider["registry.terraform.io/hashicorp/aws"].alias` (OpenTofu:
/// `registry.opentofu.org`), Terraform 0.12 as `provider.aws.alias`, both
/// possibly behind a module path; `terraform show -json` gives the bare source.
fn is_aws(provider: &str, tf_type: &str) -> bool {
    if provider.is_empty() {
        return tf_type.starts_with("aws_");
    }
    let source = match provider.split('"').nth(1) {
        Some(source) => source,
        None => match provider.rfind("provider.") {
            Some(at) => provider[at + "provider.".len()..]
                .split('.')
                .next()
                .unwrap_or_default(),
            None => provider,
        },
    };
    source.rsplit('/').next() == Some("aws")
}

/// A `for_each` key as Terraform writes it in an address (checked against
/// `terraform state list` of Terraform 1.17).
fn quoted(key: &str) -> String {
    let mut out = String::from("\"");
    let mut chars = key.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '$' | '%' if chars.peek() == Some(&'{') => {
                out.push(ch);
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// A module path or address without its instance keys.
fn strip_keys(address: &str) -> String {
    let mut out = String::new();
    let mut chars = address.chars();
    while let Some(ch) = chars.next() {
        if ch != '[' {
            out.push(ch);
            continue;
        }
        let mut in_string = false;
        while let Some(ch) = chars.next() {
            match ch {
                '\\' if in_string => {
                    chars.next();
                }
                '"' => in_string = !in_string,
                ']' if !in_string => break,
                _ => {}
            }
        }
    }
    out
}

/// Why the plan check does not prove `resource` exact, if it does not: the
/// rule of the check's own headline. A resource and an import are the same
/// when account and region agree wherever both state them.
fn not_exact(check: &PlanReport, resource: &Resource) -> Option<String> {
    let agree = |a: &Option<String>, b: &Option<String>| a.is_none() || b.is_none() || a == b;
    let statuses: Vec<Status> = check
        .xrs
        .iter()
        .flat_map(|xr| &xr.resources)
        .filter(|rendered| {
            // Also one that would import it but cannot be found, as the headline counts.
            rendered.stands_for().is_some_and(|live| {
                live.kind == resource.kind
                    && live.id == resource.id
                    && agree(&live.account, &resource.account)
                    && agree(&live.region, &resource.region)
            })
        })
        .map(|rendered| rendered.status)
        .collect();
    let off = statuses
        .iter()
        .filter(|status| **status != Status::AdoptedExact)
        .count();
    match (statuses.len(), off) {
        (0, _) => Some("nothing the generated manifests render is known to import it".to_string()),
        (_, 0) => None,
        (all, off) => Some(format!(
            "{off} of the {all} managed resources that import it differ from it"
        )),
    }
}

impl TfState {
    fn instance(&self, (file, position): At) -> &Instance {
        &self.files[file].instances[position]
    }

    /// Every object in the state that is the ledger resource (`part` false)
    /// or is a piece of it (`part` true). Account and region only narrow the
    /// kinds in [`SCOPED`], and only rule out an object whose own account or
    /// region the state records as different.
    fn find(&self, resource: &Resource, part: bool) -> Vec<At> {
        let kind = resource.kind.as_str();
        let mut found: Vec<At> = self
            .index
            .get(kind)
            .and_then(|ids| ids.get(&resource.id))
            .into_iter()
            .flatten()
            .filter(|(_, as_part)| *as_part == part)
            .map(|(at, _)| *at)
            .collect();
        if SCOPED.contains(&kind) {
            let differs = |wanted: &Option<String>, has: &Option<String>| match (wanted, has) {
                (Some(wanted), Some(has)) => wanted != has,
                _ => false,
            };
            found.retain(|at| {
                let instance = self.instance(*at);
                !differs(&resource.account, &instance.account)
                    && !differs(&resource.region, &instance.region)
            });
        }
        found.dedup();
        found
    }

    /// The Terraform address that manages the live resource, when exactly one does.
    #[cfg(test)]
    pub fn address_of(&self, resource: &Resource) -> Option<&str> {
        match self.find(resource, false).as_slice() {
            [one] => Some(self.instance(*one).address.as_str()),
            _ => None,
        }
    }

    /// What becomes of everything these states manage, given what the scan
    /// did with every live resource (`ledger`) and, when it ran, whether the
    /// plan check proved each import exact (`check`).
    pub fn leave_plan(&self, ledger: &Ledger, check: Option<&PlanReport>) -> LeavePlan {
        let mut plan = LeavePlan {
            plan_checked: check.is_some(),
            ..LeavePlan::default()
        };
        // What the ledger says of each entry: `None` hands it over.
        let mut verdicts: Vec<Option<Why>> = Vec::new();
        // The ledger entry an object follows, and whether as a piece of it.
        let mut fates: BTreeMap<At, (usize, bool)> = BTreeMap::new();
        for (number, entry) in ledger.entries.iter().enumerate() {
            let owners = self.find(&entry.resource, false);
            verdicts.push(match &entry.disposition {
                Disposition::Adopted { .. } if owners.len() > 1 => {
                    plan.ambiguous.push(Ambiguous {
                        kind: entry.resource.kind.clone(),
                        id: entry.resource.id.clone(),
                        candidates: owners
                            .iter()
                            .map(|at| {
                                format!(
                                    "{} in {}",
                                    self.instance(*at).address,
                                    self.files[at.0].path.display()
                                )
                            })
                            .collect(),
                    });
                    Some(Why::Ambiguous)
                }
                Disposition::Adopted { .. } => {
                    plan.not_in_state += usize::from(owners.is_empty());
                    check
                        .and_then(|check| not_exact(check, &entry.resource))
                        .map(Why::Differs)
                }
                Disposition::Misfit { reason } => Some(Why::DidNotFit(reason.clone())),
                Disposition::OutOfScope { reason } => Some(Why::OutOfScope(reason.clone())),
            });
            for at in owners {
                fates.entry(at).or_insert((number, false));
            }
        }
        // A piece follows its owner only when the ledger has no entry for the piece itself.
        for (number, entry) in ledger.entries.iter().enumerate() {
            for at in self.find(&entry.resource, true) {
                fates.entry(at).or_insert((number, true));
            }
        }
        let handed = |at: At| {
            fates
                .get(&at)
                .is_some_and(|(entry, _)| verdicts[*entry].is_none())
        };

        for (file, state) in self.files.iter().enumerate() {
            // (objects, objects handed over) per resource and per module.
            let mut tally: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
            for (position, instance) in state.instances.iter().enumerate() {
                let groups = instance
                    .modules
                    .iter()
                    .map(String::as_str)
                    .chain([instance.resource.as_str()]);
                for group in groups {
                    let count = tally.entry(group).or_default();
                    count.0 += 1;
                    count.1 += usize::from(handed((file, position)));
                }
            }
            let whole = |group: &str| tally.get(group).is_some_and(|(all, handed)| all == handed);

            let mut out = FilePlan {
                path: state.path.clone(),
                ..FilePlan::default()
            };
            for (position, instance) in state.instances.iter().enumerate() {
                if !instance.aws {
                    out.other_providers += 1;
                    continue;
                }
                out.managed += 1;
                if !handed((file, position)) {
                    out.kept.push(self.kept(
                        instance,
                        fates.get(&(file, position)),
                        ledger,
                        &verdicts,
                    ));
                    continue;
                }
                out.handed += 1;
                // Outermost module first, so a module handed over whole covers what is in it.
                let block = instance
                    .modules
                    .iter()
                    .find(|module| whole(module))
                    .or_else(|| whole(&instance.resource).then_some(&instance.resource));
                match block {
                    Some(block) => push_once(&mut out.removed, block),
                    None => push_once(&mut out.state_rm_only, &instance.address),
                }
                push_once(&mut out.state_rm, &instance.address);
                if state
                    .instances
                    .iter()
                    .any(|other| other.deposed && other.address == instance.address)
                {
                    push_once(&mut out.deposed, &instance.address);
                }
            }
            plan.files.push(out);
        }
        plan
    }

    /// An object that stays in Terraform, and why.
    fn kept(
        &self,
        instance: &Instance,
        fate: Option<&(usize, bool)>,
        ledger: &Ledger,
        verdicts: &[Option<Why>],
    ) -> Kept {
        let kept = |kind: Option<&str>, id: Option<&str>, part: bool, why: Why| Kept {
            address: instance.address.clone(),
            kind: kind.map(str::to_string),
            id: id.map(str::to_string),
            part,
            why,
        };
        if let Some((entry, part)) = fate {
            let resource = &ledger.entries[*entry].resource;
            let why = verdicts[*entry].clone().unwrap_or(Why::NotSeen);
            return kept(Some(&resource.kind), Some(&resource.id), *part, why);
        }
        // What the state says it is, for a kind the scan reads; else the
        // kind alone, when the state does not give its id.
        match instance.keys.first() {
            Some(key) => kept(Some(key.kind), Some(&key.id), key.part, Why::NotSeen),
            None => {
                let row = TABLE.iter().find(|row| row.tf_type == instance.tf_type);
                kept(
                    row.map(|row| row.kind),
                    None,
                    row.is_some_and(|row| !matches!(row.tie, Tie::Is)),
                    Why::NotSeen,
                )
            }
        }
    }
}

/// How to hand adopted resources from Terraform to Hops, per state file.
#[derive(Clone, Debug, Default)]
pub struct LeavePlan {
    pub files: Vec<FilePlan>,
    /// Adopted resources that none of the given states manage.
    pub not_in_state: usize,
    /// Adopted resources that more than one address claims to be. Not handed over.
    pub ambiguous: Vec<Ambiguous>,
    /// Whether the plan check ran, so that only proven imports are handed over.
    pub plan_checked: bool,
}

#[derive(Clone, Debug, Default)]
pub struct FilePlan {
    pub path: PathBuf,
    /// AWS resources this state manages.
    pub managed: usize,
    /// Of `managed`: taken over by the generated manifests.
    pub handed: usize,
    /// Addresses for `removed` blocks: whole resources and whole modules.
    pub removed: Vec<String>,
    /// Handed-over instances of resources handed over only in part. A
    /// `removed` block cannot name them; `terraform state rm` can.
    pub state_rm_only: Vec<String>,
    /// Every handed-over instance address, for `terraform state rm`.
    pub state_rm: Vec<String>,
    /// Handed-over addresses that also hold an object Terraform means to destroy.
    pub deposed: Vec<String>,
    /// Of `managed`: what stays in Terraform, each with the reason.
    pub kept: Vec<Kept>,
    /// Resources of other providers, which a scan of AWS never adopts.
    pub other_providers: usize,
}

#[derive(Clone, Debug)]
pub struct Kept {
    pub address: String,
    /// The ledger resource it is or is a piece of, as far as known.
    pub kind: Option<String>,
    pub id: Option<String>,
    /// It is a piece of that resource (a route of a route table).
    pub part: bool,
    pub why: Why,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Why {
    /// Adopted, but the plan check did not prove the import exact.
    Differs(String),
    /// Adopted, but more than one address claims to be it.
    Ambiguous,
    /// The scan saw it and it does not fit a Hops package: the scan's reason.
    DidNotFit(String),
    /// The scan saw it and left it out of scope: the scan's reason.
    OutOfScope(String),
    /// Not in the scan's ledger: a type the scan does not read, or a
    /// resource in an account or region it did not read.
    NotSeen,
}

#[derive(Clone, Debug)]
pub struct Ambiguous {
    pub kind: String,
    pub id: String,
    pub candidates: Vec<String>,
}

/// The figures of a [`LeavePlan`], for the report.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub files: usize,
    /// AWS resources the given states manage.
    pub managed: usize,
    /// Of `managed`: the generated manifests take them over.
    pub taken_over: usize,
    /// Of `managed`: everything else. The five figures below add up to it.
    pub stay: usize,
    pub adopted_with_differences: usize,
    pub adopted_at_several_addresses: usize,
    pub did_not_fit: usize,
    pub out_of_scope: usize,
    pub not_seen: usize,
    pub other_providers: usize,
    /// Adopted resources that none of the given states manage.
    pub adopted_in_no_state: usize,
    pub plan_checked: bool,
}

/// "1 file", "3 files".
pub fn files(count: usize) -> String {
    format!("{count} file{}", if count == 1 { "" } else { "s" })
}

fn push_once(list: &mut Vec<String>, address: &str) {
    if !list.iter().any(|listed| listed == address) {
        list.push(address.to_string());
    }
}

fn shell_quoted(address: &str) -> String {
    format!("'{}'", address.replace('\'', "'\\''"))
}

fn state_rm(out: &mut String, addresses: &[String]) {
    out.push_str("```sh\nterraform state rm -dry-run");
    for pass in ["", "\nterraform state rm"] {
        out.push_str(pass);
        for address in addresses {
            let _ = write!(out, " \\\n  {}", shell_quoted(address));
        }
    }
    out.push_str("\n```\n\n");
}

impl Kept {
    /// One line: the address, and the ledger resource it is, as far as known.
    fn line(&self) -> String {
        let of = if self.part { "part of " } else { "" };
        match (&self.kind, &self.id) {
            (Some(kind), Some(id)) => format!("{}  # {of}{kind} {id}", self.address),
            (Some(kind), None) if self.part => {
                format!(
                    "{}  # part of a resource of kind {kind} that this state does not identify",
                    self.address
                )
            }
            (Some(kind), None) => format!("{}  # {kind}, no identifier in the state", self.address),
            _ => self.address.clone(),
        }
    }
}

impl LeavePlan {
    pub fn summary(&self) -> Summary {
        let mut summary = Summary {
            files: self.files.len(),
            adopted_in_no_state: self.not_in_state,
            plan_checked: self.plan_checked,
            ..Summary::default()
        };
        for file in &self.files {
            summary.managed += file.managed;
            summary.taken_over += file.handed;
            summary.stay += file.kept.len();
            summary.other_providers += file.other_providers;
            for kept in &file.kept {
                let count = match kept.why {
                    Why::Differs(_) => &mut summary.adopted_with_differences,
                    Why::Ambiguous => &mut summary.adopted_at_several_addresses,
                    Why::DidNotFit(_) => &mut summary.did_not_fit,
                    Why::OutOfScope(_) => &mut summary.out_of_scope,
                    Why::NotSeen => &mut summary.not_seen,
                };
                *count += 1;
            }
        }
        summary
    }

    /// The section of `report.md`: the figures, and where the steps are.
    pub fn summary_markdown(&self) -> String {
        let summary = self.summary();
        let mut out = String::from("## Terraform state\n\n");
        let _ = writeln!(
            out,
            "The given Terraform state ({}) manages {} AWS resources.\n",
            files(summary.files),
            summary.managed
        );
        let _ = writeln!(
            out,
            "- {} are taken over by the generated files. `report/leave-terraform.md` has the steps that make Terraform forget them without destroying them.",
            summary.taken_over
        );
        let _ = writeln!(out, "- {} stay in Terraform:", summary.stay);
        let reasons = [
            (summary.adopted_with_differences, "are adopted, but the plan check shows differences: hand over after they are resolved"),
            (summary.adopted_at_several_addresses, "are adopted, but more than one Terraform address claims each: decide by hand"),
            (summary.did_not_fit, "were seen by the scan and did not fit"),
            (summary.out_of_scope, "were seen by the scan and left out of scope"),
            (summary.not_seen, "were not seen by the scan (types it does not read, other accounts or regions)"),
        ];
        for (count, what) in reasons {
            if count > 0 {
                let _ = writeln!(out, "  - {count} {what}");
            }
        }
        let _ = writeln!(
            out,
            "- {} adopted resources are in none of the given state files.",
            summary.adopted_in_no_state
        );
        if summary.other_providers > 0 {
            let _ = writeln!(
                out,
                "- {} resources of other providers are in the state too.",
                summary.other_providers
            );
        }
        if !summary.plan_checked {
            let _ = writeln!(
                out,
                "\nThe plan check did not run, so \"taken over\" means an import was written, not that it is exact. Run with `--plan` before handing anything over."
            );
        }
        out
    }

    pub fn markdown(&self) -> String {
        let summary = self.summary();
        let mut out = String::from("# Leaving Terraform\n\n");
        let _ = writeln!(
            out,
            "The generated files take over {} of the {} AWS resources the given Terraform state manages. \
             The steps below make Terraform forget those without destroying them. \
             Nothing here has been run.\n",
            summary.taken_over, summary.managed
        );
        if self.plan_checked {
            out.push_str(
                "Only resources the plan check proved exact are handed over. An adopted resource whose import \
                 shows differences is listed under its state file and left in Terraform until they are resolved.\n\n",
            );
        } else {
            out.push_str(
                "The plan check did not run: an adopted resource is one the scan wrote an import for, not one \
                 whose import is known to be exact. Run the scan with `--plan` before using these steps.\n\n",
            );
        }
        if self.not_in_state > 0 {
            let _ = writeln!(
                out,
                "{} adopted resources are in none of the given state files; Terraform (as given) does not manage them.\n",
                self.not_in_state
            );
        }
        out.push_str(
            "For each state file, in the Terraform directory that state belongs to:\n\n\
             1. Apply the generated Hops manifests first and wait until they are ready. They only observe.\n\
             2. Keep a copy of the state: `terraform state pull > before-leaving.tfstate`.\n\
             3. Hand the resources over, one of two ways:\n\
             \x20  - Terraform or OpenTofu 1.7 and later: delete the listed resources (or module calls) from the \
             configuration, add the `removed` blocks to the root module, and run `terraform plan`. It must say \
             `0 to destroy` and list each resource as \"will no longer be managed by Terraform, but will not be \
             destroyed\". Then `terraform apply`.\n\
             \x20  - Older versions: run the `terraform state rm` commands, then delete the same resources from \
             the configuration. If they stay in the configuration, the next apply creates them a second time.\n\
             4. Run `terraform plan` again. It must not want to create or destroy any resource handed over.\n\n",
        );

        if !self.ambiguous.is_empty() {
            out.push_str(
                "## Not handed over: more than one Terraform address\n\n\
                 More than one address in the given state claims to be each of these adopted resources, so no \
                 step was written for it or for its parts. Decide by hand which address manages it.\n\n```text\n",
            );
            for item in &self.ambiguous {
                let _ = writeln!(out, "{} {}", item.kind, item.id);
                for candidate in &item.candidates {
                    let _ = writeln!(out, "  {candidate}");
                }
            }
            out.push_str("```\n\n");
        }

        for file in &self.files {
            let _ = writeln!(out, "## {}\n", file.path.display());
            let _ = writeln!(
                out,
                "{} handed to Hops, {} AWS resources stay in Terraform, {} resources of other providers.\n",
                file.handed,
                file.kept.len(),
                file.other_providers
            );
            if !file.removed.is_empty() {
                out.push_str(
                    "### `removed` blocks (Terraform and OpenTofu 1.7 and later)\n\n```hcl\n",
                );
                for address in &file.removed {
                    let _ = writeln!(out, "removed {{\n  from = {address}\n\n  lifecycle {{\n    destroy = false\n  }}\n}}\n");
                }
                out.truncate(out.trim_end().len());
                out.push_str("\n```\n\n");
            }
            if !file.state_rm_only.is_empty() {
                out.push_str(
                    "### Instances a `removed` block cannot name\n\n\
                     Only some instances of these `count` / `for_each` resources (or modules) are handed over. \
                     A `removed` block takes a whole resource, so whichever way you chose above, remove these \
                     with `terraform state rm`, and take them out of the resource's `count` or `for_each`:\n\n",
                );
                state_rm(&mut out, &file.state_rm_only);
            }
            if !file.state_rm.is_empty() {
                out.push_str(
                    "### `terraform state rm` (any version, instead of the `removed` blocks)\n\n",
                );
                state_rm(&mut out, &file.state_rm);
            }
            if !file.deposed.is_empty() {
                out.push_str(
                    "### Finish a pending replace first\n\n\
                     These addresses also hold an older object that Terraform still means to destroy. Run \
                     `terraform apply` before handing them over, or that older object is left behind in AWS:\n\n```text\n",
                );
                for address in &file.deposed {
                    let _ = writeln!(out, "{address}");
                }
                out.push_str("```\n\n");
            }

            let section = |out: &mut String,
                           title: &str,
                           intro: &str,
                           wanted: &dyn Fn(&Why) -> Option<String>| {
                let listed: Vec<(&Kept, String)> = file
                    .kept
                    .iter()
                    .filter_map(|kept| Some((kept, wanted(&kept.why)?)))
                    .collect();
                if listed.is_empty() {
                    return;
                }
                let _ = write!(out, "### {title}\n\n{intro}\n\n```text\n");
                for (kept, reason) in listed {
                    let _ = writeln!(out, "{}", kept.line());
                    if !reason.is_empty() {
                        // One line each, so nothing a reason holds can end the block.
                        let _ = writeln!(out, "    {}", reason.replace(['\n', '\r'], " "));
                    }
                }
                out.push_str("```\n\n");
            };
            section(
                &mut out,
                "Adopted, but not handed over yet",
                "Adopted, but the plan check shows differences: hand over after they are resolved. \
                 `report/plan.md` has the differences. These are in no `removed` block and no `terraform state rm` above.",
                &|why| match why {
                    Why::Differs(detail) => Some(detail.clone()),
                    _ => None,
                },
            );
            section(
                &mut out,
                "Adopted, at more than one address",
                "See \"Not handed over: more than one Terraform address\" above. These are the addresses in this state, and the parts that go with them.",
                &|why| matches!(why, Why::Ambiguous).then(String::new),
            );
            section(
                &mut out,
                "Stays in Terraform: the scan saw it and did not adopt it",
                "What keeps these in Terraform is the reason the scan gave for each.",
                &|why| match why {
                    Why::DidNotFit(reason) => Some(format!("did not fit: {reason}")),
                    Why::OutOfScope(reason) => Some(format!("out of scope: {reason}")),
                    _ => None,
                },
            );
            section(
                &mut out,
                "Stays in Terraform: the scan did not see it",
                "A line with a kind is a resource of a kind the scan reads that was not among what it read: \
                 it is in an account or region outside the scan, or a read failed (see \"Could not read\" in the report). \
                 A line without one is a type of resource the scan does not read.",
                &|why| matches!(why, Why::NotSeen).then(String::new),
            );
        }
        out.truncate(out.trim_end().len());
        out.push('\n');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const AWS: &str = r#"provider["registry.terraform.io/hashicorp/aws"]"#;

    fn file(text: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hops-scan-tfstate-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("terraform.tfstate");
        fs::write(&path, text).unwrap();
        path
    }

    /// A version 4 state with the keys Terraform 1.17 writes.
    fn state(resources: Value) -> PathBuf {
        file(
            &json!({
                "version": 4,
                "terraform_version": "1.17.3",
                "serial": 7,
                "lineage": uuid::Uuid::new_v4().to_string(),
                "outputs": { "db_password": { "value": "out-s3cr3t", "type": "string", "sensitive": true } },
                "resources": resources,
                "check_results": [{
                    "object_kind": "check",
                    "config_addr": "check.health",
                    "status": "pass",
                    "objects": [{ "object_addr": "check.health", "status": "pass" }]
                }]
            })
            .to_string(),
        )
    }

    fn resource(module: &str, tf_type: &str, name: &str, instances: Value) -> Value {
        let mut resource = json!({ "mode": "managed", "type": tf_type, "name": name, "provider": AWS, "instances": instances });
        if !module.is_empty() {
            resource["module"] = json!(module);
        }
        resource
    }

    fn one(attributes: Value) -> Value {
        json!([{ "schema_version": 1, "attributes": attributes, "sensitive_attributes": [], "identity_schema_version": 0 }])
    }

    fn vpc(module: &str, name: &str, id: &str) -> Value {
        resource(
            module,
            "aws_vpc",
            name,
            one(json!({ "id": id, "cidr_block": "10.0.0.0/16" })),
        )
    }

    fn at(kind: &str, id: &str) -> Resource {
        Resource::new(kind, id)
    }

    /// A ledger in which the scan adopted exactly these.
    fn ledger(resources: Vec<Resource>) -> Ledger {
        let mut ledger = Ledger::default();
        for resource in resources {
            ledger.adopted(resource, "Foundation/acme", "spec");
        }
        ledger
    }

    fn adopted(resources: &[(&str, &str)]) -> Ledger {
        ledger(resources.iter().map(|(kind, id)| at(kind, id)).collect())
    }

    fn problem(text: &str) -> String {
        let path = file(text);
        let error = load(&[path.clone()])
            .expect_err("should be refused")
            .to_string();
        assert!(
            error.starts_with(&path.display().to_string()),
            "the error names the file: {error}"
        );
        error
    }

    #[test]
    fn addresses_cover_modules_count_and_for_each() {
        let subnets = json!([
            { "index_key": 0, "attributes": { "id": "subnet-0" } },
            { "index_key": 1, "attributes": { "id": "subnet-1" } },
        ]);
        let keyed = json!([
            { "index_key": "a b", "attributes": { "id": "subnet-ab" } },
            { "index_key": "quo\"te", "attributes": { "id": "subnet-quote" } },
            { "index_key": "back\\slash", "attributes": { "id": "subnet-slash" } },
            { "index_key": "dollar${x}", "attributes": { "id": "subnet-dollar" } },
            { "index_key": "pct%{y}", "attributes": { "id": "subnet-pct" } },
            { "index_key": "new\nline", "attributes": { "id": "subnet-newline" } },
        ]);
        let state = load(&[state(json!([
            vpc("", "main", "vpc-root"),
            resource("module.net", "aws_subnet", "counted", subnets),
            resource(
                r#"module.many["eu-west-1"].module.inner[0]"#,
                "aws_subnet",
                "each",
                keyed
            ),
        ]))])
        .unwrap();

        // The spellings below are what `terraform state list` of 1.17 prints for these keys.
        for (id, address) in [
            ("vpc-root", "aws_vpc.main"),
            ("subnet-0", "module.net.aws_subnet.counted[0]"),
            ("subnet-1", "module.net.aws_subnet.counted[1]"),
            (
                "subnet-ab",
                r#"module.many["eu-west-1"].module.inner[0].aws_subnet.each["a b"]"#,
            ),
            (
                "subnet-quote",
                r#"module.many["eu-west-1"].module.inner[0].aws_subnet.each["quo\"te"]"#,
            ),
            (
                "subnet-slash",
                r#"module.many["eu-west-1"].module.inner[0].aws_subnet.each["back\\slash"]"#,
            ),
            (
                "subnet-dollar",
                r#"module.many["eu-west-1"].module.inner[0].aws_subnet.each["dollar$${x}"]"#,
            ),
            (
                "subnet-pct",
                r#"module.many["eu-west-1"].module.inner[0].aws_subnet.each["pct%%{y}"]"#,
            ),
            (
                "subnet-newline",
                r#"module.many["eu-west-1"].module.inner[0].aws_subnet.each["new\nline"]"#,
            ),
        ] {
            let kind = if id.starts_with("vpc") {
                "ec2:vpc"
            } else {
                "ec2:subnet"
            };
            assert_eq!(state.address_of(&at(kind, id)), Some(address));
        }
        assert_eq!(
            state.address_of(&at("ec2:subnet", "vpc-root")),
            None,
            "the kind is part of the key"
        );
        assert_eq!(state.address_of(&at("ec2:vpc", "vpc-absent")), None);
    }

    #[test]
    fn strip_keys_leaves_what_a_removed_block_can_name() {
        assert_eq!(
            strip_keys(r#"module.many["a]b\"c.d"].module.inner[0]"#),
            "module.many.module.inner"
        );
        assert_eq!(strip_keys("module.net"), "module.net");
        assert_eq!(strip_keys(""), "");
        // Never a panic on something that is not an address.
        assert_eq!(strip_keys(r#"module.x["unterminated"#), "module.x");
    }

    #[test]
    fn data_sources_and_other_providers_are_not_managed_aws_resources() {
        let mut data = vpc("", "lookup", "vpc-data");
        data["mode"] = json!("data");
        let mut random = resource(
            "",
            "random_id",
            "suffix",
            one(json!({ "id": "vpc-random", "hex": "abcd" })),
        );
        random["provider"] = json!(r#"provider["registry.terraform.io/hashicorp/random"]"#);
        // A type that looks like AWS but belongs to another provider.
        let mut cloud_control = vpc("", "cc", "vpc-awscc");
        cloud_control["provider"] = json!(r#"provider["registry.terraform.io/hashicorp/awscc"]"#);
        let state = load(&[state(json!([
            data,
            random,
            cloud_control,
            vpc("", "main", "vpc-main")
        ]))])
        .unwrap();

        assert_eq!(state.address_of(&at("ec2:vpc", "vpc-data")), None);
        assert_eq!(state.address_of(&at("ec2:vpc", "vpc-random")), None);
        assert_eq!(state.address_of(&at("ec2:vpc", "vpc-awscc")), None);
        assert_eq!(
            state.address_of(&at("ec2:vpc", "vpc-main")),
            Some("aws_vpc.main")
        );

        let plan = state.leave_plan(&Ledger::default(), None);
        assert_eq!(
            plan.files[0].other_providers, 2,
            "counted, and the data source is not"
        );
        assert_eq!(plan.files[0].kept.len(), 1);
    }

    #[test]
    fn every_provider_spelling_of_aws_is_recognised() {
        let providers = [
            ("plain", AWS),
            (
                "alias",
                r#"provider["registry.terraform.io/hashicorp/aws"].west"#,
            ),
            ("tofu", r#"provider["registry.opentofu.org/hashicorp/aws"]"#),
            (
                "in_module",
                r#"module.net.provider["registry.terraform.io/hashicorp/aws"].west"#,
            ),
            (
                "mirror",
                r#"provider["terraform.example.com/platform/aws"]"#,
            ),
            ("legacy", "provider.aws"),
            ("legacy_alias", "module.net.provider.aws.west"),
        ];
        let resources: Vec<Value> = providers
            .iter()
            .map(|(name, provider)| {
                let mut resource = vpc("", name, &format!("vpc-{name}"));
                resource["provider"] = json!(provider);
                resource
            })
            .collect();
        let state = load(&[state(json!(resources))]).unwrap();
        for (name, _) in providers {
            assert_eq!(
                state.address_of(&at("ec2:vpc", &format!("vpc-{name}"))),
                Some(format!("aws_vpc.{name}").as_str())
            );
        }
        assert!(!is_aws("provider.awscc", "awscc_ec2_vpc"));
        assert!(!is_aws(
            r#"provider["registry.terraform.io/hashicorp/google"]"#,
            "aws_vpc"
        ));
    }

    #[test]
    fn empty_states_load_and_plan_nothing() {
        let lineage = |n: u8| format!("00000000-0000-0000-0000-00000000000{n}");
        let paths = [
            file(&json!({ "version": 4, "lineage": lineage(1), "resources": [] }).to_string()),
            file(&json!({ "version": 4, "lineage": lineage(2), "resources": null, "check_results": null }).to_string()),
            file(&json!({ "version": 4, "lineage": lineage(3), "serial": 1, "outputs": {} }).to_string()),
            // What `terraform show -json` prints for an empty state.
            file(r#"{"format_version":"1.0"}"#),
            state(json!([resource("", "aws_vpc", "none", json!([]))])),
        ];
        let state = load(&paths).unwrap();
        let plan = state.leave_plan(&adopted(&[("ec2:vpc", "vpc-1")]), None);
        assert_eq!(plan.files.len(), 5);
        assert_eq!(plan.not_in_state, 1);
        assert!(plan
            .files
            .iter()
            .all(|file| file.handed == 0 && file.kept.is_empty() && file.state_rm.is_empty()));
        assert!(!plan.markdown().contains("```"), "nothing to run");

        let none = load(&[]).unwrap();
        assert_eq!(none.address_of(&at("ec2:vpc", "vpc-1")), None);
        assert!(none.leave_plan(&Ledger::default(), None).files.is_empty());
    }

    #[test]
    fn files_that_are_not_state_are_refused_by_name() {
        assert!(problem("").contains("not valid JSON at line 1, column 0"));
        assert!(problem("resource \"aws_vpc\" \"main\" {}").contains("not valid JSON"));
        assert!(problem("[1, 2]").contains("top level is not a JSON object"));
        assert!(problem("\"version\"").contains("top level is not a JSON object"));
        assert!(problem(r#"{"name": "package", "dependencies": {}}"#)
            .contains("neither `version` nor `format_version`"));
        assert!(problem(r#"{"version": 4, "name": "something else"}"#).contains("no `lineage`"));
        assert!(
            problem(r#"{"version": "4", "lineage": "x"}"#).contains("not a Terraform state file")
        );
        assert!(problem(r#"{"version": 3, "lineage": "x", "modules": []}"#)
            .contains("format version 3"));
        assert!(problem(
            r#"{"format_version": "1.2", "planned_values": {}, "resource_changes": []}"#
        )
        .contains("is a Terraform plan"));
        assert!(problem(r#"{"serial": 1, "lineage": "x", "meta": {}, "encrypted_data": "AAAA", "encryption_version": "v0"}"#)
            .contains("encrypted"));
        assert!(
            problem(r#"{"version": 4, "lineage": "x", "resources": {"a": 1}}"#)
                .contains("`resources` is not a list")
        );
        assert!(problem(
            r#"{"version": 4, "lineage": "x", "resources": [{"mode": "managed", "name": "main"}]}"#
        )
        .contains("resources[0] has no `type`"));
        assert!(problem(r#"{"version": 4, "lineage": "x", "resources": [{"mode": "managed", "type": "aws_vpc", "name": "main", "instances": 3}]}"#)
            .contains("resources[0].`instances` is not a list"));
        assert!(problem(
            r#"{"version": 4, "lineage": "x", "resources": [{"mode": "managed", "type": "aws_vpc", "name": "main", "instances": [{"index_key": true}]}]}"#
        )
        .contains("resources[0].instances[0] has an `index_key`"));
        assert!(
            problem(r#"{"format_version": "1.0", "values": {"root_module": []}}"#)
                .contains("the root module is not an object")
        );

        let missing = std::env::temp_dir().join(format!(
            "hops-scan-tfstate-missing-{}",
            uuid::Uuid::new_v4()
        ));
        let error = load(&[missing.clone()]).unwrap_err().to_string();
        assert!(
            error.starts_with(&missing.display().to_string())
                && error.contains("could not be read"),
            "{error}"
        );

        // Shapes that are odd but harmless are skipped, never a panic.
        let odd = state(json!([
            "not an object",
            { "mode": "managed", "type": "aws_vpc", "name": "bare" },
            { "mode": "managed", "type": "aws_vpc", "name": "odd", "provider": 7, "instances": ["x", { "attributes": "x" }, { "attributes": { "id": 5 } }] },
        ]));
        let state = load(&[odd]).unwrap();
        assert_eq!(
            state.leave_plan(&Ledger::default(), None).files[0]
                .kept
                .len(),
            3,
            "three objects without identifier"
        );
    }

    #[test]
    fn the_same_state_given_twice_is_refused() {
        let text =
            json!({ "version": 4, "lineage": "5f0e", "resources": [vpc("", "main", "vpc-1")] })
                .to_string();
        let (first, backup) = (file(&text), file(&text));
        let error = load(&[first.clone(), backup.clone()])
            .unwrap_err()
            .to_string();
        assert!(error.starts_with(&backup.display().to_string()), "{error}");
        assert!(
            error.contains(&first.display().to_string()) && error.contains("same lineage"),
            "{error}"
        );
    }

    #[test]
    fn show_json_gives_the_same_addresses() {
        let leaf = |address: &str, index: Value, id: &str| {
            json!({
                "address": address, "mode": "managed", "type": "aws_subnet", "name": "each", "index": index,
                "provider_name": "registry.terraform.io/hashicorp/aws", "schema_version": 1,
                "values": { "id": id }, "sensitive_values": {}
            })
        };
        let shown = file(
            &json!({
                "format_version": "1.0",
                "terraform_version": "1.17.3",
                "values": {
                    "outputs": { "secret": { "sensitive": true, "value": "out-s3cr3t", "type": "string" } },
                    "root_module": {
                        "resources": [
                            { "address": "aws_vpc.main", "mode": "managed", "type": "aws_vpc", "name": "main",
                              "provider_name": "registry.terraform.io/hashicorp/aws", "values": { "id": "vpc-root" } },
                            { "address": "data.aws_vpc.lookup", "mode": "data", "type": "aws_vpc", "name": "lookup",
                              "provider_name": "registry.terraform.io/hashicorp/aws", "values": { "id": "vpc-data" } },
                            { "address": "terraform_data.x", "mode": "managed", "type": "terraform_data", "name": "x",
                              "provider_name": "terraform.io/builtin/terraform", "values": { "id": "vpc-builtin" } },
                        ],
                        "child_modules": [{
                            "address": "module.many[\"eu-west-1\"]",
                            "child_modules": [{
                                "address": "module.many[\"eu-west-1\"].module.inner[0]",
                                "resources": [
                                    leaf("module.many[\"eu-west-1\"].module.inner[0].aws_subnet.each[\"k\"]", json!("k"), "subnet-k"),
                                    leaf("module.many[\"eu-west-1\"].module.inner[0].aws_subnet.each[\"l\"]", json!("l"), "subnet-l"),
                                ]
                            }]
                        }]
                    }
                },
                "checks": []
            })
            .to_string(),
        );
        let state = load(&[shown]).unwrap();
        assert_eq!(
            state.address_of(&at("ec2:vpc", "vpc-root")),
            Some("aws_vpc.main")
        );
        assert_eq!(state.address_of(&at("ec2:vpc", "vpc-data")), None);
        assert_eq!(
            state.address_of(&at("ec2:subnet", "subnet-k")),
            Some(r#"module.many["eu-west-1"].module.inner[0].aws_subnet.each["k"]"#)
        );
        // Module keys are stripped for the `removed` block, as for version 4 state.
        let plan = state.leave_plan(
            &adopted(&[("ec2:subnet", "subnet-k"), ("ec2:subnet", "subnet-l")]),
            None,
        );
        assert_eq!(plan.files[0].removed, ["module.many"]);
        assert_eq!(plan.files[0].other_providers, 1);
    }

    /// One fixture per Terraform type in the table, with the attribute names
    /// the AWS provider documents, and the id the scan's ledger uses.
    #[test]
    fn every_type_in_the_table_gives_the_ledger_id() {
        let share = "arn:aws:ram:us-east-1:111111111111:resource-share/7ab73972-b505-7e2a-420d-6f8d3d5f2a0c";
        let pool_arn = "arn:aws:ec2::111111111111:ipam-pool/ipam-pool-0aa";
        let set = "arn:aws:sso:::permissionSet/ssoins-7223a1/ps-1f2e3d";
        let instance = "arn:aws:sso:::instance/ssoins-7223a1";
        let cluster = "arn:aws:eks:us-east-1:222222222222:cluster/prod";
        let role = "arn:aws:iam::222222222222:role/prod-cluster";
        let cases: Vec<(&str, Value, &str, String)> = vec![
            ("aws_organizations_organization", json!({ "id": "o-abc123", "arn": "arn:aws:organizations::111111111111:organization/o-abc123" }), "organizations:organization", "o-abc123".into()),
            ("aws_organizations_organizational_unit", json!({ "id": "ou-ab12-cdefgh34", "name": "Workloads", "parent_id": "r-ab12" }), "organizations:organizational-unit", "ou-ab12-cdefgh34".into()),
            ("aws_organizations_account", json!({ "id": "222222222222", "name": "prod", "email": "prod@example.com" }), "organizations:account", "222222222222".into()),
            ("aws_organizations_delegated_administrator", json!({ "id": "333333333333/guardduty.amazonaws.com", "account_id": "333333333333", "service_principal": "guardduty.amazonaws.com" }), "organizations:delegated-administrator", "333333333333/guardduty.amazonaws.com".into()),
            ("aws_organizations_policy", json!({ "id": "p-0a1b2c3d", "arn": "arn:aws:organizations::111111111111:policy/o-abc123/service_control_policy/p-0a1b2c3d", "name": "guardrails", "type": "SERVICE_CONTROL_POLICY" }), "organizations:policy", "p-0a1b2c3d".into()),
            ("aws_organizations_policy_attachment", json!({ "id": "r-ab12:p-0a1b2c3d", "policy_id": "p-0a1b2c3d", "target_id": "r-ab12" }), "organizations:policy-attachment", "r-ab12:p-0a1b2c3d".into()),
            ("aws_vpc", json!({ "id": "vpc-0a1", "owner_id": "222222222222" }), "ec2:vpc", "vpc-0a1".into()),
            ("aws_default_vpc", json!({ "id": "vpc-0default" }), "ec2:vpc", "vpc-0default".into()),
            ("aws_vpc_ipv4_cidr_block_association", json!({ "id": "vpc-cidr-assoc-0a1", "vpc_id": "vpc-0a1", "cidr_block": "100.64.0.0/16" }), "ec2:vpc-cidr-block-association", "vpc-cidr-assoc-0a1".into()),
            ("aws_vpc_ipv6_cidr_block_association", json!({ "id": "vpc-cidr-assoc-0a6", "vpc_id": "vpc-0a1" }), "ec2:vpc-cidr-block-association", "vpc-cidr-assoc-0a6".into()),
            ("aws_subnet", json!({ "id": "subnet-0a1", "vpc_id": "vpc-0a1" }), "ec2:subnet", "subnet-0a1".into()),
            ("aws_default_subnet", json!({ "id": "subnet-0default" }), "ec2:subnet", "subnet-0default".into()),
            ("aws_route_table", json!({ "id": "rtb-0a1", "route": [] }), "ec2:route-table", "rtb-0a1".into()),
            ("aws_default_route_table", json!({ "id": "rtb-0default", "default_route_table_id": "rtb-0default" }), "ec2:route-table", "rtb-0default".into()),
            ("aws_route_table_association", json!({ "id": "rtbassoc-0a1", "subnet_id": "subnet-0a1", "route_table_id": "rtb-0a1" }), "ec2:route-table-association", "rtbassoc-0a1".into()),
            ("aws_main_route_table_association", json!({ "id": "rtbassoc-0main", "vpc_id": "vpc-0a1", "route_table_id": "rtb-0a1" }), "ec2:route-table-association", "rtbassoc-0main".into()),
            ("aws_route", json!({ "id": "r-rtb-0a11080289494", "route_table_id": "rtb-0a1", "destination_cidr_block": "0.0.0.0/0", "destination_ipv6_cidr_block": "", "destination_prefix_list_id": "", "nat_gateway_id": "nat-0a1" }), "ec2:route", "rtb-0a1/0.0.0.0/0".into()),
            ("aws_internet_gateway", json!({ "id": "igw-0a1" }), "ec2:internet-gateway", "igw-0a1".into()),
            ("aws_egress_only_internet_gateway", json!({ "id": "eigw-0a1" }), "ec2:egress-only-internet-gateway", "eigw-0a1".into()),
            ("aws_nat_gateway", json!({ "id": "nat-0a1", "allocation_id": "eipalloc-0a1" }), "ec2:nat-gateway", "nat-0a1".into()),
            ("aws_eip", json!({ "id": "eipalloc-0a1", "allocation_id": "eipalloc-0a1", "public_ip": "198.51.100.7" }), "ec2:elastic-ip", "eipalloc-0a1".into()),
            ("aws_vpc_endpoint", json!({ "id": "vpce-0a1" }), "ec2:vpc-endpoint", "vpce-0a1".into()),
            ("aws_ec2_transit_gateway_vpc_attachment", json!({ "id": "tgw-attach-0a1" }), "ec2:transit-gateway-vpc-attachment", "tgw-attach-0a1".into()),
            ("aws_flow_log", json!({ "id": "fl-0a1" }), "ec2:flow-log", "fl-0a1".into()),
            ("aws_launch_template", json!({ "id": "lt-0a1", "name": "workers", "latest_version": 4 }), "ec2:launch-template", "lt-0a1".into()),
            ("aws_vpc_ipam", json!({ "id": "ipam-0a1", "arn": "arn:aws:ec2::111111111111:ipam/ipam-0a1" }), "ec2:ipam", "ipam-0a1".into()),
            ("aws_vpc_ipam_scope", json!({ "id": "ipam-scope-0a1" }), "ec2:ipam-scope", "ipam-scope-0a1".into()),
            ("aws_vpc_ipam_pool", json!({ "id": "ipam-pool-0aa", "arn": pool_arn }), "ec2:ipam-pool", "ipam-pool-0aa".into()),
            ("aws_vpc_ipam_pool_cidr", json!({ "id": "10.0.0.0/8_ipam-pool-0aa", "cidr": "10.0.0.0/8", "ipam_pool_id": "ipam-pool-0aa", "ipam_pool_cidr_id": "ipam-pool-cidr-0a1" }), "ec2:ipam-pool-cidr", "10.0.0.0/8_ipam-pool-0aa".into()),
            ("aws_ram_resource_share", json!({ "id": share, "arn": share, "name": "ipam" }), "ram:resource-share", share.into()),
            ("aws_ram_resource_association", json!({ "id": format!("{share},{pool_arn}"), "resource_share_arn": share, "resource_arn": pool_arn }), "ram:resource-association", format!("{share},{pool_arn}")),
            ("aws_ram_principal_association", json!({ "id": format!("{share},222222222222"), "resource_share_arn": share, "principal": "222222222222" }), "ram:principal-association", format!("{share},222222222222")),
            ("aws_eks_cluster", json!({ "id": "prod", "name": "prod", "arn": cluster }), "eks:cluster", cluster.into()),
            ("aws_eks_node_group", json!({ "id": "prod:general", "cluster_name": "prod", "node_group_name": "general", "arn": "arn:aws:eks:us-east-1:222222222222:nodegroup/prod/general/9ec1" }), "eks:nodegroup", "arn:aws:eks:us-east-1:222222222222:nodegroup/prod/general/9ec1".into()),
            ("aws_eks_addon", json!({ "id": "prod:coredns", "cluster_name": "prod", "addon_name": "coredns", "arn": "arn:aws:eks:us-east-1:222222222222:addon/prod/coredns/4ab2" }), "eks:addon", "arn:aws:eks:us-east-1:222222222222:addon/prod/coredns/4ab2".into()),
            ("aws_eks_access_entry", json!({ "id": format!("prod:{role}"), "cluster_name": "prod", "principal_arn": role, "access_entry_arn": "arn:aws:eks:us-east-1:222222222222:access-entry/prod/role/222222222222/prod-cluster/5cb3" }), "eks:access-entry", "arn:aws:eks:us-east-1:222222222222:access-entry/prod/role/222222222222/prod-cluster/5cb3".into()),
            ("aws_eks_pod_identity_association", json!({ "id": "a-9njhzpnpnekxo1kxx", "association_id": "a-9njhzpnpnekxo1kxx", "association_arn": "arn:aws:eks:us-east-1:222222222222:podidentityassociation/prod/a-9njhzpnpnekxo1kxx" }), "eks:pod-identity-association", "arn:aws:eks:us-east-1:222222222222:podidentityassociation/prod/a-9njhzpnpnekxo1kxx".into()),
            ("aws_eks_fargate_profile", json!({ "id": "prod:jobs", "cluster_name": "prod", "fargate_profile_name": "jobs", "arn": "arn:aws:eks:us-east-1:222222222222:fargateprofile/prod/jobs/7ec9" }), "eks:fargate-profile", "arn:aws:eks:us-east-1:222222222222:fargateprofile/prod/jobs/7ec9".into()),
            ("aws_iam_service_linked_role", json!({ "id": "arn:aws:iam::222222222222:role/aws-service-role/spot.amazonaws.com/AWSServiceRoleForEC2Spot", "arn": "arn:aws:iam::222222222222:role/aws-service-role/spot.amazonaws.com/AWSServiceRoleForEC2Spot", "name": "AWSServiceRoleForEC2Spot", "aws_service_name": "spot.amazonaws.com" }), "iam:role", "arn:aws:iam::222222222222:role/aws-service-role/spot.amazonaws.com/AWSServiceRoleForEC2Spot".into()),
            ("aws_sqs_queue", json!({ "id": "https://sqs.us-east-1.amazonaws.com/222222222222/prod", "url": "https://sqs.us-east-1.amazonaws.com/222222222222/prod", "name": "prod", "arn": "arn:aws:sqs:us-east-1:222222222222:prod" }), "sqs:queue", "arn:aws:sqs:us-east-1:222222222222:prod".into()),
            ("aws_cloudwatch_event_rule", json!({ "id": "prod-spot", "name": "prod-spot", "event_bus_name": "default", "arn": "arn:aws:events:us-east-1:222222222222:rule/prod-spot" }), "events:rule", "arn:aws:events:us-east-1:222222222222:rule/prod-spot".into()),
            ("aws_vpc_security_group_ingress_rule", json!({ "id": "sgr-0a1", "security_group_rule_id": "sgr-0a1", "security_group_id": "sg-0a1", "ip_protocol": "tcp" }), "ec2:security-group-rule", "sgr-0a1".into()),
            ("aws_iam_role", json!({ "id": "prod-cluster", "name": "prod-cluster", "arn": role, "unique_id": "AROAEXAMPLE" }), "iam:role", role.into()),
            ("aws_iam_policy", json!({ "id": "arn:aws:iam::222222222222:policy/prod-ebs-csi", "arn": "arn:aws:iam::222222222222:policy/prod-ebs-csi", "name": "prod-ebs-csi", "policy": "{}" }), "iam:policy", "arn:aws:iam::222222222222:policy/prod-ebs-csi".into()),
            ("aws_iam_openid_connect_provider", json!({ "id": "arn:aws:iam::222222222222:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABCD", "arn": "arn:aws:iam::222222222222:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABCD" }), "iam:oidc-provider", "arn:aws:iam::222222222222:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABCD".into()),
            ("aws_kms_key", json!({ "id": "1234abcd-12ab", "key_id": "1234abcd-12ab", "arn": "arn:aws:kms:us-east-1:222222222222:key/1234abcd-12ab" }), "kms:key", "arn:aws:kms:us-east-1:222222222222:key/1234abcd-12ab".into()),
            ("aws_kms_alias", json!({ "id": "alias/prod", "name": "alias/prod", "arn": "arn:aws:kms:us-east-1:222222222222:alias/prod" }), "kms:alias", "arn:aws:kms:us-east-1:222222222222:alias/prod".into()),
            ("aws_cloudwatch_event_target", json!({ "id": "prod-spot-log", "rule": "prod-spot", "event_bus_name": "default", "target_id": "log", "region": "us-east-1" }), "events:target", "default/prod-spot/log".into()),
            ("aws_ecr_pull_through_cache_rule", json!({ "id": "ecr-public", "ecr_repository_prefix": "ecr-public", "registry_id": "222222222222", "upstream_registry_url": "public.ecr.aws" }), "ecr:pull-through-cache-rule", "ecr-public".into()),
            ("aws_ecr_repository_creation_template", json!({ "id": "ecr-public", "prefix": "ecr-public", "registry_id": "222222222222" }), "ecr:repository-creation-template", "ecr-public".into()),
            ("aws_ecr_registry_scanning_configuration", json!({ "id": "222222222222", "registry_id": "222222222222", "scan_type": "ENHANCED" }), "ecr:registry-scanning-configuration", "222222222222".into()),
            ("aws_ssoadmin_permission_set", json!({ "id": format!("{set},{instance}"), "arn": set, "instance_arn": instance, "name": "Admin" }), "sso:permission-set", set.into()),
            ("aws_ssoadmin_account_assignment", json!({ "id": format!("g-1,GROUP,222222222222,AWS_ACCOUNT,{set},{instance}"), "instance_arn": instance, "permission_set_arn": set, "principal_id": "g-1", "principal_type": "GROUP", "target_id": "222222222222", "target_type": "AWS_ACCOUNT" }), "sso:account-assignment", format!("g-1,GROUP,222222222222,AWS_ACCOUNT,{set},{instance}")),
            ("aws_ssoadmin_managed_policy_attachment", json!({ "id": format!("arn:aws:iam::aws:policy/ReadOnlyAccess,{set},{instance}"), "managed_policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess", "managed_policy_name": "ReadOnlyAccess", "permission_set_arn": set, "instance_arn": instance }), "sso:managed-policy-attachment", format!("arn:aws:iam::aws:policy/ReadOnlyAccess,{set},{instance}")),
            ("aws_ssoadmin_customer_managed_policy_attachment", json!({ "id": format!("Guardrails,/team/,{set},{instance}"), "customer_managed_policy_reference": [{ "name": "Guardrails", "path": "/team/" }], "permission_set_arn": set, "instance_arn": instance }), "sso:customer-managed-policy-attachment", format!("Guardrails,/team/,{set},{instance}")),
            ("aws_ssoadmin_permission_set_inline_policy", json!({ "id": format!("{set},{instance}"), "inline_policy": "{}", "permission_set_arn": set, "instance_arn": instance }), "sso:permission-set-inline-policy", format!("{set},{instance}")),
            ("aws_ssoadmin_permissions_boundary_attachment", json!({ "id": format!("{set},{instance}"), "permissions_boundary": [{ "managed_policy_arn": "arn:aws:iam::aws:policy/PowerUserAccess" }], "permission_set_arn": set, "instance_arn": instance }), "sso:permissions-boundary-attachment", format!("{set},{instance}")),
            ("aws_identitystore_group", json!({ "id": "d-9067/g-1", "group_id": "g-1", "identity_store_id": "d-9067", "display_name": "Admins" }), "identitystore:group", "g-1".into()),
            ("aws_identitystore_user", json!({ "id": "d-9067/u-1", "user_id": "u-1", "identity_store_id": "d-9067", "user_name": "ana" }), "identitystore:user", "u-1".into()),
            ("aws_identitystore_group_membership", json!({ "id": "d-9067/m-1", "membership_id": "m-1", "group_id": "g-1", "member_id": "u-1", "identity_store_id": "d-9067" }), "identitystore:group-membership", "m-1".into()),
        ];
        // Every Terraform type that is a ledger resource has a fixture here;
        // the ones that are pieces of one are in `pieces_go_where_their_owner_goes`.
        let own: Vec<&Row> = TABLE
            .iter()
            .filter(|row| matches!(row.tie, Tie::Is))
            .collect();
        for row in &own {
            assert!(
                cases
                    .iter()
                    .any(|(case, _, kind, _)| *case == row.tf_type && *kind == row.kind),
                "no fixture for {}",
                row.tf_type
            );
        }
        assert_eq!(cases.len(), own.len());

        let resources: Vec<Value> = cases
            .iter()
            .map(|(tf_type, attributes, _, _)| {
                resource("", tf_type, "this", one(attributes.clone()))
            })
            .collect();
        let state = load(&[state(json!(resources))]).unwrap();
        for (tf_type, _, kind, id) in &cases {
            assert_eq!(
                state.address_of(&at(kind, id)),
                Some(format!("{tf_type}.this").as_str()),
                "{kind} {id}"
            );
        }
        // The other spellings: an IPv6 route, a prefix-list route, the provider's own id.
        assert_eq!(
            state.address_of(&at("ec2:route", "rtb-0a1/")),
            None,
            "an empty destination is no id"
        );
        let routes = load(&[self::state(json!([
            resource("", "aws_route", "v6", one(json!({ "route_table_id": "rtb-1", "destination_cidr_block": "", "destination_ipv6_cidr_block": "::/0" }))),
            resource("", "aws_route", "pl", one(json!({ "route_table_id": "rtb-1", "destination_prefix_list_id": "pl-0a1" }))),
        ]))])
        .unwrap();
        assert_eq!(
            routes.address_of(&at("ec2:route", "rtb-1/::/0")),
            Some("aws_route.v6")
        );
        assert_eq!(
            routes.address_of(&at("ec2:route", "rtb-1/pl-0a1")),
            Some("aws_route.pl")
        );
    }

    #[test]
    fn unmapped_aws_types_are_listed_without_identifier() {
        let state = load(&[state(json!([
            resource(
                "",
                "aws_db_instance",
                "main",
                one(json!({ "id": "db-ABC", "arn": "arn:aws:rds:us-east-1:1:db:main" }))
            ),
            vpc("", "main", "vpc-1"),
            resource(
                "",
                "aws_subnet",
                "broken",
                one(json!({ "cidr_block": "10.0.0.0/24" }))
            ),
        ]))])
        .unwrap();
        let plan = state.leave_plan(&Ledger::default(), None);
        let staying: Vec<_> = plan.files[0]
            .kept
            .iter()
            .map(|kept| {
                (
                    kept.address.as_str(),
                    kept.kind.as_deref(),
                    kept.id.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            staying,
            [
                ("aws_db_instance.main", None, None),
                ("aws_vpc.main", Some("ec2:vpc"), Some("vpc-1")),
                ("aws_subnet.broken", Some("ec2:subnet"), None),
            ]
        );
        let text = plan.markdown();
        assert!(text.contains("aws_db_instance.main\n"), "{text}");
        assert!(text.contains("aws_vpc.main  # ec2:vpc vpc-1\n"), "{text}");
        assert!(
            text.contains("aws_subnet.broken  # ec2:subnet, no identifier in the state\n"),
            "{text}"
        );
        assert!(
            !text.contains("db-ABC") && !text.contains("arn:aws:rds"),
            "{text}"
        );
    }

    #[test]
    fn leave_plan_removes_whole_resources_and_whole_modules() {
        let subnets = |ids: [&str; 2]| {
            json!([
                { "index_key": "a", "attributes": { "id": ids[0] } },
                { "index_key": "b", "attributes": { "id": ids[1] } },
            ])
        };
        let mut random = resource(
            "module.mixed",
            "random_id",
            "suffix",
            one(json!({ "id": "x" })),
        );
        random["provider"] = json!(r#"provider["registry.terraform.io/hashicorp/random"]"#);
        let path = state(json!([
            vpc("", "main", "vpc-root"),
            resource(
                "",
                "aws_subnet",
                "whole",
                subnets(["subnet-w1", "subnet-w2"])
            ),
            resource(
                "",
                "aws_subnet",
                "partial",
                subnets(["subnet-p1", "subnet-p2"])
            ),
            // module.net: every instance of the module and of the module inside it is adopted.
            vpc(r#"module.net["use1"]"#, "this", "vpc-net-1"),
            vpc(r#"module.net["euw1"]"#, "this", "vpc-net-2"),
            resource(
                r#"module.net["use1"].module.subnets"#,
                "aws_subnet",
                "this",
                subnets(["subnet-n1", "subnet-n2"])
            ),
            // module.outer is not wholly adopted, the module inside it is.
            vpc("module.outer", "kept", "vpc-outer"),
            vpc("module.outer.module.inner", "this", "vpc-inner"),
            // module.mixed: its only AWS resource is adopted, its random_id cannot be.
            vpc("module.mixed", "this", "vpc-mixed"),
            random,
            resource("", "aws_db_instance", "main", one(json!({ "id": "db-1" }))),
        ]));
        let state = load(&[path.clone()]).unwrap();
        let plan = state.leave_plan(
            &adopted(&[
                ("ec2:vpc", "vpc-root"),
                ("ec2:subnet", "subnet-w1"),
                ("ec2:subnet", "subnet-w2"),
                ("ec2:subnet", "subnet-p2"),
                ("ec2:vpc", "vpc-net-1"),
                ("ec2:vpc", "vpc-net-2"),
                ("ec2:subnet", "subnet-n1"),
                ("ec2:subnet", "subnet-n2"),
                ("ec2:vpc", "vpc-inner"),
                ("ec2:vpc", "vpc-mixed"),
                ("ec2:vpc", "vpc-root"), // named twice: counted once
                ("ec2:vpc", "vpc-somewhere-else"), // not in this state
            ]),
            None,
        );
        let file = &plan.files[0];
        assert_eq!(plan.not_in_state, 1);
        assert!(plan.ambiguous.is_empty());
        assert_eq!(file.handed, 10);
        assert_eq!(
            file.removed,
            [
                "aws_vpc.main",
                "aws_subnet.whole",
                "module.net",
                "module.outer.module.inner",
                "module.mixed.aws_vpc.this"
            ]
        );
        assert_eq!(file.state_rm_only, [r#"aws_subnet.partial["b"]"#]);
        assert_eq!(
            file.state_rm,
            [
                "aws_vpc.main",
                r#"aws_subnet.whole["a"]"#,
                r#"aws_subnet.whole["b"]"#,
                r#"aws_subnet.partial["b"]"#,
                r#"module.net["use1"].aws_vpc.this"#,
                r#"module.net["euw1"].aws_vpc.this"#,
                r#"module.net["use1"].module.subnets.aws_subnet.this["a"]"#,
                r#"module.net["use1"].module.subnets.aws_subnet.this["b"]"#,
                "module.outer.module.inner.aws_vpc.this",
                "module.mixed.aws_vpc.this",
            ]
        );
        let staying: Vec<&str> = file.kept.iter().map(|kept| kept.address.as_str()).collect();
        assert_eq!(
            staying,
            [
                r#"aws_subnet.partial["a"]"#,
                "module.outer.aws_vpc.kept",
                "aws_db_instance.main"
            ]
        );
        assert_eq!(file.other_providers, 1);

        let text = plan.markdown();
        assert!(text.contains(&format!("## {}\n", path.display())), "{text}");
        assert!(text.contains("10 handed to Hops, 3 AWS resources stay in Terraform, 1 resources of other providers."), "{text}");
        assert!(
            text.contains(
                "removed {\n  from = module.net\n\n  lifecycle {\n    destroy = false\n  }\n}\n"
            ),
            "{text}"
        );
        assert_eq!(text.matches("removed {").count(), 5);
        assert!(!text.contains("from = aws_subnet.partial"), "{text}");
        assert!(text.contains("terraform state rm -dry-run \\\n  'aws_subnet.partial[\"b\"]'\nterraform state rm \\\n  'aws_subnet.partial[\"b\"]'\n"), "{text}");
        assert!(
            text.contains("  'aws_vpc.main' \\\n  'aws_subnet.whole[\"a\"]' \\\n"),
            "{text}"
        );
        assert!(
            text.contains("1 adopted resources are in none of the given state files"),
            "{text}"
        );
        assert!(text.contains("aws_db_instance.main\n"), "{text}");
    }

    #[test]
    fn state_rm_arguments_survive_a_shell() {
        assert_eq!(
            shell_quoted(r#"aws_subnet.each["it's"]"#),
            r#"'aws_subnet.each["it'\''s"]'"#
        );
        assert_eq!(
            shell_quoted(r#"aws_subnet.each["$HOME `id`"]"#),
            r#"'aws_subnet.each["$HOME `id`"]'"#
        );
    }

    #[test]
    fn an_id_in_two_states_is_reported_not_guessed() {
        let (first, second) = (
            state(json!([vpc("", "main", "vpc-1")])),
            state(json!([vpc("module.copy", "this", "vpc-1")])),
        );
        let state = load(&[first.clone(), second.clone()]).unwrap();
        assert_eq!(state.address_of(&at("ec2:vpc", "vpc-1")), None);

        let plan = state.leave_plan(&adopted(&[("ec2:vpc", "vpc-1")]), None);
        assert_eq!(plan.ambiguous.len(), 1);
        assert_eq!(
            plan.ambiguous[0].candidates,
            [
                format!("aws_vpc.main in {}", first.display()),
                format!("module.copy.aws_vpc.this in {}", second.display())
            ]
        );
        assert!(plan
            .files
            .iter()
            .all(|file| file.handed == 0 && file.removed.is_empty() && file.state_rm.is_empty()));
        assert!(
            plan.files.iter().all(|file| file.kept.len() == 1),
            "still listed as staying"
        );
        let text = plan.markdown();
        assert!(
            text.contains("## Not handed over: more than one Terraform address"),
            "{text}"
        );
        assert!(
            !text.contains("removed {") && !text.contains("terraform state rm \\"),
            "{text}"
        );
    }

    #[test]
    fn ids_that_repeat_per_region_need_the_account_and_region() {
        let rule = |name: &str, account: &str, region: Option<&str>| {
            let mut attributes = json!({ "id": "ecr-public", "ecr_repository_prefix": "ecr-public", "registry_id": account });
            if let Some(region) = region {
                attributes["region"] = json!(region);
            }
            resource("", "aws_ecr_pull_through_cache_rule", name, one(attributes))
        };
        let state = load(&[state(json!([
            rule("use1", "222222222222", Some("us-east-1")),
            rule("euw1", "222222222222", Some("eu-west-1")),
            rule("other", "333333333333", Some("us-east-1")),
        ]))])
        .unwrap();
        let live = |account: &str, region: &str| {
            Resource::new("ecr:pull-through-cache-rule", "ecr-public")
                .in_account(account)
                .in_region(region)
        };
        assert_eq!(
            state.address_of(&at("ecr:pull-through-cache-rule", "ecr-public")),
            None,
            "three rules share the prefix"
        );
        assert_eq!(
            state.address_of(&live("222222222222", "eu-west-1")),
            Some("aws_ecr_pull_through_cache_rule.euw1")
        );
        assert_eq!(
            state.address_of(&live("333333333333", "us-east-1")),
            Some("aws_ecr_pull_through_cache_rule.other")
        );
        assert_eq!(
            state.address_of(&live("444444444444", "us-east-1")),
            None,
            "another account's rule"
        );

        let plan = state.leave_plan(
            &ledger(vec![
                live("222222222222", "us-east-1"),
                live("222222222222", "eu-west-1"),
            ]),
            None,
        );
        assert_eq!(
            plan.files[0].removed,
            [
                "aws_ecr_pull_through_cache_rule.use1",
                "aws_ecr_pull_through_cache_rule.euw1"
            ]
        );
        assert_eq!(plan.files[0].kept.len(), 1);

        // AWS provider before 6: the state does not say which region.
        let old = load(&[self::state(json!([
            rule("a", "222222222222", None),
            rule("b", "222222222222", None)
        ]))])
        .unwrap();
        assert_eq!(old.address_of(&live("222222222222", "us-east-1")), None);
        assert_eq!(
            old.leave_plan(&ledger(vec![live("222222222222", "us-east-1")]), None)
                .ambiguous
                .len(),
            1
        );

        // Account and region never rule out a globally unique id.
        let vpcs = load(&[self::state(json!([vpc("", "main", "vpc-1")]))]).unwrap();
        let shared = Resource::new("ec2:vpc", "vpc-1")
            .in_account("999999999999")
            .in_region("ap-south-1");
        assert_eq!(vpcs.address_of(&shared), Some("aws_vpc.main"));
    }

    #[test]
    fn a_deposed_object_is_called_out() {
        let state = load(&[state(json!([resource(
            "",
            "aws_nat_gateway",
            "this",
            json!([
                { "attributes": { "id": "nat-new" } },
                { "deposed": "a1b2c3d4", "attributes": { "id": "nat-old" } },
            ])
        )]))])
        .unwrap();
        assert_eq!(
            state.address_of(&at("ec2:nat-gateway", "nat-old")),
            Some("aws_nat_gateway.this")
        );
        let plan = state.leave_plan(&adopted(&[("ec2:nat-gateway", "nat-new")]), None);
        let file = &plan.files[0];
        // The older object was not adopted, so the resource is not handed over whole.
        assert!(file.removed.is_empty());
        assert_eq!(file.state_rm, ["aws_nat_gateway.this"]);
        assert_eq!(file.deposed, ["aws_nat_gateway.this"]);
        assert!(plan
            .markdown()
            .contains("### Finish a pending replace first"));
    }

    /// State holds secrets in plain text. None may leave the file: not in the
    /// index, not in the plan, not in an error.
    #[test]
    fn secrets_in_state_never_leave_it() {
        const SECRETS: [&str; 6] = [
            "hunter2-db-password",
            "-----BEGIN RSA PRIVATE KEY-----",
            "ghp_s3cr3tT0ken",
            "out-s3cr3t",
            "user-data-s3cr3t",
            "tag-s3cr3t",
        ];
        let clean = |what: &str, text: &str| {
            for secret in SECRETS {
                assert!(!text.contains(secret), "{what} leaks {secret}: {text}");
            }
        };
        let resources = json!([
            // Not in the table: nothing of it is kept but its address.
            resource("", "aws_db_instance", "main", one(json!({
                "id": "db-1", "password": SECRETS[0], "username": "admin",
                "tags": { "owner": SECRETS[5] }
            }))),
            resource("", "aws_secretsmanager_secret_version", "token", one(json!({
                "id": "arn:aws:secretsmanager:us-east-1:1:secret:t|v1", "secret_string": SECRETS[2]
            }))),
            // In the table: only its identifier is kept, not what sits beside it.
            resource("", "aws_vpc", "main", one(json!({
                "id": "vpc-1", "tags": { "note": SECRETS[5] }, "user_data": SECRETS[4]
            }))),
            resource("", "aws_iam_role", "ci", one(json!({
                "id": "ci", "name": "ci", "arn": "arn:aws:iam::222222222222:role/ci",
                "assume_role_policy": SECRETS[2], "inline_policy": [{ "policy": SECRETS[0] }]
            }))),
            // Another provider, and a data source.
            {
                "mode": "managed", "type": "tls_private_key", "name": "ssh",
                "provider": "provider[\"registry.terraform.io/hashicorp/tls\"]",
                "instances": [{ "attributes": { "id": "abc", "private_key_pem": SECRETS[1] } }]
            },
            {
                "mode": "data", "type": "aws_secretsmanager_secret_version", "name": "read", "provider": AWS,
                "instances": [{ "attributes": { "id": "x", "secret_string": SECRETS[0] } }]
            },
        ]);
        let state = load(&[state(resources.clone())]).unwrap();
        clean("Debug of TfState", &format!("{state:?}"));

        for ledger in [
            adopted(&[]),
            adopted(&[
                ("ec2:vpc", "vpc-1"),
                ("iam:role", "arn:aws:iam::222222222222:role/ci"),
            ]),
        ] {
            let plan = state.leave_plan(&ledger, None);
            clean("Debug of LeavePlan", &format!("{plan:?}"));
            clean("the leave plan", &plan.markdown());
        }
        // What is kept is what the table names.
        assert_eq!(
            state.address_of(&at("ec2:vpc", "vpc-1")),
            Some("aws_vpc.main")
        );
        assert_eq!(
            state.address_of(&at("iam:role", "arn:aws:iam::222222222222:role/ci")),
            Some("aws_iam_role.ci")
        );

        // Errors: a state that is broken in the middle, cut short, of the
        // wrong version, or holding a secret where a name belongs.
        let whole = json!({ "version": 4, "lineage": "l", "outputs": { "p": { "value": SECRETS[3] } }, "resources": resources }).to_string();
        let cut = &whole[..whole.find(SECRETS[1]).unwrap() + 12];
        let broken = whole.replacen("\"password\":", "\"password\" oops", 1);
        let old = whole.replacen("\"version\":4", "\"version\":2", 1);
        let misplaced = json!({ "version": 4, "lineage": "l", "resources": [
            { "mode": "managed", "type": SECRETS[0], "name": { "v": SECRETS[2] }, "instances": [] },
        ]})
        .to_string();
        let wrong_key = json!({ "version": 4, "lineage": "l", "resources": [
            { "mode": "managed", "type": "aws_vpc", "name": "v", "instances": [{ "index_key": [SECRETS[0]], "attributes": { "id": SECRETS[2] } }] },
        ]})
        .to_string();
        let shown = json!({ "format_version": "1.0", "values": { "root_module": { "resources": [
            { "mode": "managed", "type": "aws_vpc", "name": "v", "address": 5, "values": { "id": SECRETS[0] } },
        ]}}})
        .to_string();
        let not_state = json!({ "password": SECRETS[0] }).to_string();
        for text in [
            cut, &broken, &old, &misplaced, &wrong_key, &shown, &not_state, SECRETS[1],
        ] {
            let error = load(&[file(text)]).expect_err("should be refused");
            clean("an error", &error.to_string());
            clean("Debug of an error", &format!("{error:?}"));
        }
    }

    // ------------------------------------------------------------------
    // The table against the scan: what follows is generated from the demo
    // organization's ledger, so it moves when a domain changes its ids.
    // ------------------------------------------------------------------

    use crate::commands::scan::core::Entry;
    use crate::commands::scan::verify::testing::{demo, ResourcePlan};
    use crate::commands::scan::verify::{identity, live};
    use crate::commands::scan::{run, ScanArgs};
    use std::collections::BTreeSet;

    fn own_row(kind: &str) -> Option<&'static Row> {
        TABLE
            .iter()
            .find(|row| row.kind == kind && matches!(row.tie, Tie::Is))
    }

    /// The attributes that `form` spells `id` from: `spell` backwards. Each
    /// place but the last ends where the text after it in `form` first shows.
    fn unspell(form: &str, id: &str) -> Map<String, Value> {
        let mut attributes = Map::new();
        let (mut form, mut id) = (form, id);
        while let Some(open) = form.find('{') {
            let close = form.find('}').unwrap();
            id = id.strip_prefix(&form[..open]).unwrap();
            let name = &form[open + 1..close];
            form = &form[close + 1..];
            let literal = &form[..form.find('{').unwrap_or(form.len())];
            let end = if literal.is_empty() {
                id.len()
            } else {
                id.find(literal).unwrap()
            };
            attributes.insert(name.to_string(), json!(id[..end]));
            id = &id[end..];
        }
        assert_eq!(form, id);
        attributes
    }

    /// The `resources` of a state that manages each of these ledger
    /// resources with the first Terraform type the table has for its kind.
    /// A resource of a kind without one is left out.
    fn resources_managing<'a>(live: impl Iterator<Item = &'a Resource>) -> Vec<Value> {
        let mut resources = Vec::new();
        for (number, live) in live.enumerate() {
            let Some(row) = own_row(&live.kind) else {
                continue;
            };
            let mut attributes = unspell(row.forms[0], &live.id);
            if SCOPED.contains(&row.kind) {
                attributes.insert(SCOPE_ACCOUNT.to_string(), json!(live.account));
                attributes.insert(SCOPE_REGION.to_string(), json!(live.region));
            }
            // What sits next to an identifier in real state.
            attributes.insert("tags".to_string(), json!({ "Name": live.name }));
            resources.push(resource(
                "",
                row.tf_type,
                &format!("r{number}"),
                one(Value::Object(attributes)),
            ));
        }
        resources
    }

    /// The demo organization under Terraform: every resource in the scan's
    /// ledger that Terraform can manage, and four resources the scan never
    /// sees (two types it does not read, another provider's, and a VPC in an
    /// account outside the organization).
    fn demo_state(ledger: &Ledger) -> Vec<Value> {
        let mut resources = resources_managing(ledger.entries.iter().map(|entry| &entry.resource));
        let mut random = resource(
            "",
            "random_pet",
            "suffix",
            one(json!({ "id": "calm-otter" })),
        );
        random["provider"] = json!(r#"provider["registry.terraform.io/hashicorp/random"]"#);
        resources.extend([
            resource(
                "",
                "aws_db_instance",
                "orders",
                one(json!({ "id": "db-ORDERS", "password": "hunter2" })),
            ),
            resource(
                "",
                "aws_s3_bucket",
                "logs",
                one(json!({ "id": "acme-logs", "bucket": "acme-logs" })),
            ),
            resource(
                "",
                "aws_vpc",
                "elsewhere",
                one(json!({ "id": "vpc-0elsewhere", "owner_id": "000000000000" })),
            ),
            random,
        ]);
        resources
    }

    fn count(entries: &[Entry], wanted: fn(&Disposition) -> bool) -> usize {
        entries
            .iter()
            .filter(|entry| wanted(&entry.disposition) && own_row(&entry.resource.kind).is_some())
            .count()
    }

    #[test]
    fn the_table_follows_the_ledger_and_the_plan_checks_registry() {
        let result = demo();
        let ledger_kinds: BTreeSet<&str> = result
            .ledger
            .entries
            .iter()
            .map(|entry| entry.resource.kind.as_str())
            .collect();
        assert!(
            ledger_kinds.len() > 40,
            "the demo has every kind a domain records: {}",
            ledger_kinds.len()
        );

        // Every kind the scan records is one Terraform can manage, or is
        // named as one it cannot, with the reason.
        for kind in &ledger_kinds {
            let none = NO_TERRAFORM.iter().find(|(none, _)| none == kind);
            match own_row(kind) {
                Some(row) => assert!(none.is_none(), "{kind} is in the table as {} and in NO_TERRAFORM", row.tf_type),
                None => assert!(
                    none.is_some_and(|(_, why)| !why.is_empty()),
                    "the ledger has {kind}; give it a Terraform type in TABLE, or a reason in NO_TERRAFORM"
                ),
            }
        }
        // Nothing in the table names a kind no domain records.
        for row in TABLE {
            assert!(
                ledger_kinds.contains(row.kind),
                "{} is tied to {}, which no domain records",
                row.tf_type,
                row.kind
            );
            assert!(row.tf_type.starts_with("aws_") && !row.forms.is_empty());
            if let Tie::PartVia(owner, _) = row.tie {
                assert!(
                    TABLE.iter().any(|other| other.tf_type == owner
                        && other.kind == row.kind
                        && matches!(other.tie, Tie::Is)),
                    "{} finds its owner through {owner}, which is not a {} in the table",
                    row.tf_type,
                    row.kind
                );
            }
        }
        for (kind, _) in NO_TERRAFORM {
            assert!(
                ledger_kinds.contains(kind),
                "{kind} in NO_TERRAFORM is not a kind any domain records"
            );
        }

        // Every managed resource kind the plan check registers imports a
        // ledger kind; the Terraform type behind it (the provider's own
        // name for the kind) is tied to that ledger kind here.
        for known in live::kinds() {
            let terraform = identity::rule_of(known.group, known.kind)
                .unwrap_or_else(|| {
                    panic!(
                        "{}.{} has no Terraform type in verify/identity.rs",
                        known.kind, known.group
                    )
                })
                .terraform;
            assert!(
                TABLE
                    .iter()
                    .any(|row| row.tf_type == terraform && row.kind == known.ledger),
                "{}.{} imports {}; TABLE does not tie {terraform} to it",
                known.kind,
                known.group,
                known.ledger
            );
        }
    }

    #[test]
    fn every_resource_of_the_demo_resolves_to_exactly_one_address() {
        let result = demo();
        let entries = &result.ledger.entries;
        let state = load(&[self::state(json!(demo_state(&result.ledger)))]).unwrap();

        let mut addresses = BTreeSet::new();
        for entry in entries {
            let address = state.address_of(&entry.resource);
            match own_row(&entry.resource.kind) {
                Some(_) => {
                    let address = address.unwrap_or_else(|| {
                        panic!("{:?} resolves to no single address", entry.resource)
                    });
                    assert!(
                        addresses.insert(address),
                        "{address} is two ledger resources"
                    );
                }
                None => assert_eq!(address, None),
            }
        }

        let plan = state.leave_plan(&result.ledger, None);
        let (adopted, misfit, out_of_scope) = result.ledger.counts();
        let summary = plan.summary();
        assert!(plan.ambiguous.is_empty(), "{:?}", plan.ambiguous);
        // Every adopted kind is one Terraform can manage, so all of them are here.
        assert_eq!(
            count(entries, |disposition| matches!(
                disposition,
                Disposition::Adopted { .. }
            )),
            adopted
        );
        assert_eq!(
            summary,
            Summary {
                files: 1,
                managed: summary.taken_over + summary.stay,
                taken_over: adopted,
                stay: summary.did_not_fit + summary.out_of_scope + 3,
                adopted_with_differences: 0,
                adopted_at_several_addresses: 0,
                did_not_fit: misfit,
                out_of_scope: count(entries, |disposition| matches!(
                    disposition,
                    Disposition::OutOfScope { .. }
                )),
                not_seen: 3,
                other_providers: 1,
                adopted_in_no_state: 0,
                plan_checked: false,
            }
        );
        // Only the Identity Center instance is something Terraform cannot manage.
        assert_eq!(summary.out_of_scope, out_of_scope - 1);
        let file = &plan.files[0];
        assert_eq!(
            file.removed.len(),
            adopted,
            "one resource each, so each is a whole resource"
        );
        assert_eq!(file.state_rm.len(), adopted);
        assert!(file.state_rm_only.is_empty());

        // Each resource that stays says why, in the scan's words.
        let mut said: Vec<(&str, &str, String)> = file
            .kept
            .iter()
            .filter_map(|kept| {
                let why = match &kept.why {
                    Why::DidNotFit(reason) => format!("did not fit: {reason}"),
                    Why::OutOfScope(reason) => format!("out of scope: {reason}"),
                    Why::NotSeen => return None,
                    other => panic!("{}: {other:?}", kept.address),
                };
                Some((
                    kept.kind.as_deref().unwrap(),
                    kept.id.as_deref().unwrap(),
                    why,
                ))
            })
            .collect();
        let mut scan_said: Vec<(&str, &str, String)> = entries
            .iter()
            .filter(|entry| own_row(&entry.resource.kind).is_some())
            .filter_map(|entry| {
                let why = match &entry.disposition {
                    Disposition::Misfit { reason } => format!("did not fit: {reason}"),
                    Disposition::OutOfScope { reason } => format!("out of scope: {reason}"),
                    Disposition::Adopted { .. } => return None,
                };
                Some((
                    entry.resource.kind.as_str(),
                    entry.resource.id.as_str(),
                    why,
                ))
            })
            .collect();
        said.sort();
        scan_said.sort();
        assert_eq!(said, scan_said);
        let text = plan.markdown();
        assert!(
            text.contains("### Stays in Terraform: the scan saw it and did not adopt it"),
            "{text}"
        );
        assert!(
            text.contains("### Stays in Terraform: the scan did not see it"),
            "{text}"
        );
        assert!(
            text.contains("aws_vpc.elsewhere  # ec2:vpc vpc-0elsewhere\n"),
            "{text}"
        );
        assert!(
            text.contains("aws_db_instance.orders\naws_s3_bucket.logs\n"),
            "{text}"
        );
        assert!(
            !text.contains("hunter2") && !text.contains("calm-otter"),
            "{text}"
        );
    }

    /// Writes the state `hops scan --demo --terraform-state` can be tried with.
    #[test]
    #[ignore = "writes the demo organization's Terraform state to $HOPS_SCAN_DEMO_TFSTATE"]
    fn write_the_demo_state() {
        let path = std::env::var("HOPS_SCAN_DEMO_TFSTATE")
            .expect("HOPS_SCAN_DEMO_TFSTATE names the file to write");
        fs::copy(state(json!(demo_state(&demo().ledger))), path).unwrap();
    }

    #[test]
    fn pieces_go_where_their_owner_goes() {
        let role = |name: &str, account: &str| json!({ "id": name, "name": name, "arn": format!("arn:aws:iam::{account}:role/{name}") });
        let attachment = |role: &str| json!({ "id": format!("{role}/arn:aws:iam::aws:policy/X"), "role": role, "policy_arn": "arn:aws:iam::aws:policy/X" });
        let aliased = |mut resource: Value| {
            resource["provider"] =
                json!(r#"provider["registry.terraform.io/hashicorp/aws"].other"#);
            resource
        };
        let route = |table: &str, destination: &str| json!({ "id": "r-1", "route_table_id": table, "destination_cidr_block": destination });
        let key = "arn:aws:kms:us-east-1:222222222222:key/1234";
        let alias = |name: &str| format!("arn:aws:kms:us-east-1:222222222222:alias/{name}");
        let entry =
            "arn:aws:eks:us-east-1:222222222222:access-entry/prod/role/222222222222/admin/5cb3";
        let principal = "arn:aws:iam::222222222222:role/admin";
        let (queue, url) = (
            "arn:aws:sqs:us-east-1:222222222222:prod",
            "https://sqs.us-east-1.amazonaws.com/222222222222/prod",
        );
        let rule = |bus: &str, arn: &str| json!({ "id": "spot", "name": "spot", "event_bus_name": bus, "arn": format!("arn:aws:events:us-east-1:222222222222:rule/{arn}") });
        let target = |bus: &str| json!({ "id": "spot-queue", "rule": "spot", "event_bus_name": bus, "target_id": "queue", "arn": queue });
        let log = json!({ "id": "spot-log", "rule": "spot", "event_bus_name": "default", "target_id": "log", "arn": "arn:aws:logs:us-east-1:222222222222:log-group:x" });
        let state = load(&[state(json!([
            resource("", "aws_route_table", "adopted", one(json!({ "id": "rtb-adopted" }))),
            resource("", "aws_route", "default", one(route("rtb-adopted", "0.0.0.0/0"))),
            resource("", "aws_route", "stray", one(route("rtb-adopted", "10.0.0.0/8"))),
            resource("", "aws_route_table", "misfit", one(json!({ "id": "rtb-misfit" }))),
            resource("", "aws_route", "of_misfit", one(route("rtb-misfit", "0.0.0.0/0"))),
            resource("", "aws_route", "of_unseen", one(route("rtb-unseen", "0.0.0.0/0"))),
            resource("", "aws_vpc_endpoint", "s3", one(json!({ "id": "vpce-1" }))),
            resource("", "aws_vpc_endpoint_route_table_association", "s3", one(json!({ "id": "a-vpce-11080289494", "vpc_endpoint_id": "vpce-1", "route_table_id": "rtb-adopted" }))),
            resource("", "aws_vpc_endpoint_subnet_association", "s3", one(json!({ "id": "a-vpce-12750132062", "vpc_endpoint_id": "vpce-1", "subnet_id": "subnet-1" }))),
            resource("", "aws_vpc_endpoint_security_group_association", "s3", one(json!({ "id": "a-vpce-1395834", "vpc_endpoint_id": "vpce-1", "security_group_id": "sg-1" }))),
            resource("", "aws_kms_key", "this", one(json!({ "id": "1234", "arn": key }))),
            resource("", "aws_kms_alias", "this", one(json!({ "id": "alias/prod", "name": "alias/prod", "arn": alias("prod"), "target_key_id": "1234", "target_key_arn": key }))),
            resource("", "aws_kms_alias", "further", one(json!({ "id": "alias/old", "name": "alias/old", "arn": alias("old"), "target_key_id": "1234", "target_key_arn": key }))),
            // The same role name in two accounts, each through its own provider configuration.
            resource("", "aws_iam_role", "node", one(role("node", "222222222222"))),
            resource("", "aws_iam_role_policy_attachment", "node", one(attachment("node"))),
            aliased(resource("", "aws_iam_role", "other_node", one(role("node", "333333333333")))),
            aliased(resource("", "aws_iam_role_policy_attachment", "other_node", one(attachment("node")))),
            // An attachment to a role this state does not hold.
            resource("", "aws_iam_role_policy_attachment", "foreign", one(attachment("someone-elses"))),
            resource("", "aws_eks_access_entry", "admin", one(json!({ "id": format!("prod:{principal}"), "cluster_name": "prod", "principal_arn": principal, "access_entry_arn": entry }))),
            resource("", "aws_eks_access_policy_association", "admin", one(json!({ "id": format!("prod#{principal}#arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy"), "cluster_name": "prod", "principal_arn": principal, "policy_arn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy" }))),
            resource("", "aws_sqs_queue", "prod", one(json!({ "id": url, "name": "prod", "arn": queue }))),
            resource("", "aws_sqs_queue_policy", "prod", one(json!({ "id": url, "queue_url": url, "policy": "{}" }))),
            resource("", "aws_sqs_queue_policy", "foreign", one(json!({ "id": format!("{url}-2"), "queue_url": format!("{url}-2"), "policy": "{}" }))),
            // Two rules with one name, on two event buses.
            resource("", "aws_cloudwatch_event_rule", "spot", one(rule("default", "spot"))),
            resource("", "aws_cloudwatch_event_target", "spot", one(target("default"))),
            resource("", "aws_cloudwatch_event_target", "log", one(log)),
            resource("", "aws_cloudwatch_event_rule", "on_a_bus", one(rule("orders", "orders/spot"))),
            resource("", "aws_cloudwatch_event_target", "on_a_bus", one(target("orders"))),
        ]))])
        .unwrap();

        // A piece is not the resource: only the owner answers for the id.
        assert_eq!(
            state.address_of(&at("ec2:route-table", "rtb-adopted")),
            Some("aws_route_table.adopted")
        );
        assert_eq!(
            state.address_of(&at("iam:role", "arn:aws:iam::222222222222:role/node")),
            Some("aws_iam_role.node")
        );
        assert_eq!(
            state.address_of(&at("kms:key", key)),
            Some("aws_kms_key.this")
        );

        let mut ledger = adopted(&[
            ("ec2:route-table", "rtb-adopted"),
            ("ec2:vpc-endpoint", "vpce-1"),
            ("kms:key", key),
            ("iam:role", "arn:aws:iam::222222222222:role/node"),
            ("eks:access-entry", entry),
            ("sqs:queue", queue),
            (
                "events:rule",
                "arn:aws:events:us-east-1:222222222222:rule/spot",
            ),
        ]);
        ledger.misfit(
            at("ec2:route", "rtb-adopted/10.0.0.0/8"),
            "sends 10.0.0.0/8 to a peering connection",
        );
        ledger.misfit(
            at("ec2:route-table", "rtb-misfit"),
            "has a route to a virtual private gateway",
        );
        ledger.misfit(at("kms:alias", &alias("old")), "a second alias");
        ledger.misfit(at("events:target", "default/spot/log"), "a second target");
        let plan = state.leave_plan(&ledger, None);
        let file = &plan.files[0];
        assert_eq!(plan.not_in_state, 0);
        assert_eq!(
            file.removed,
            [
                "aws_route_table.adopted",
                "aws_route.default",
                "aws_vpc_endpoint.s3",
                "aws_vpc_endpoint_route_table_association.s3",
                "aws_vpc_endpoint_subnet_association.s3",
                "aws_vpc_endpoint_security_group_association.s3",
                "aws_kms_key.this",
                "aws_kms_alias.this",
                "aws_iam_role.node",
                "aws_iam_role_policy_attachment.node",
                "aws_eks_access_entry.admin",
                "aws_eks_access_policy_association.admin",
                "aws_sqs_queue.prod",
                "aws_sqs_queue_policy.prod",
                "aws_cloudwatch_event_rule.spot",
                "aws_cloudwatch_event_target.spot",
            ]
        );
        let kept: Vec<(&str, Option<&str>, bool, &Why)> = file
            .kept
            .iter()
            .map(|kept| {
                (
                    kept.address.as_str(),
                    kept.id.as_deref(),
                    kept.part,
                    &kept.why,
                )
            })
            .collect();
        let stray = Why::DidNotFit("sends 10.0.0.0/8 to a peering connection".into());
        let misfit = Why::DidNotFit("has a route to a virtual private gateway".into());
        let (old, second) = (
            Why::DidNotFit("a second alias".into()),
            Why::DidNotFit("a second target".into()),
        );
        assert_eq!(
            kept,
            [
                // The ledger accounts for this route itself, so it does not follow its table.
                (
                    "aws_route.stray",
                    Some("rtb-adopted/10.0.0.0/8"),
                    false,
                    &stray
                ),
                ("aws_route_table.misfit", Some("rtb-misfit"), false, &misfit),
                ("aws_route.of_misfit", Some("rtb-misfit"), true, &misfit),
                (
                    "aws_route.of_unseen",
                    Some("rtb-unseen/0.0.0.0/0"),
                    false,
                    &Why::NotSeen
                ),
                // Nor does an alias or a target.
                (
                    "aws_kms_alias.further",
                    Some("arn:aws:kms:us-east-1:222222222222:alias/old"),
                    false,
                    &old
                ),
                (
                    "aws_iam_role.other_node",
                    Some("arn:aws:iam::333333333333:role/node"),
                    false,
                    &Why::NotSeen
                ),
                // Its own role was not adopted; the adopted role of the same name is another account's.
                (
                    "aws_iam_role_policy_attachment.other_node",
                    Some("arn:aws:iam::333333333333:role/node"),
                    true,
                    &Why::NotSeen
                ),
                (
                    "aws_iam_role_policy_attachment.foreign",
                    None,
                    true,
                    &Why::NotSeen
                ),
                ("aws_sqs_queue_policy.foreign", None, true, &Why::NotSeen),
                (
                    "aws_cloudwatch_event_target.log",
                    Some("default/spot/log"),
                    false,
                    &second
                ),
                (
                    "aws_cloudwatch_event_rule.on_a_bus",
                    Some("arn:aws:events:us-east-1:222222222222:rule/orders/spot"),
                    false,
                    &Why::NotSeen
                ),
                (
                    "aws_cloudwatch_event_target.on_a_bus",
                    Some("orders/spot/queue"),
                    false,
                    &Why::NotSeen
                ),
            ]
        );
        let text = plan.markdown();
        assert!(text.contains("aws_route.of_misfit  # part of ec2:route-table rtb-misfit\n    did not fit: has a route to a virtual private gateway\n"), "{text}");
        assert!(text.contains("aws_iam_role_policy_attachment.foreign  # part of a resource of kind iam:role that this state does not identify\n"), "{text}");

        // Adopted pieces whose owner is in another state are still handed over.
        let lone = load(&[self::state(json!([resource(
            "",
            "aws_route",
            "default",
            one(route("rtb-adopted", "0.0.0.0/0"))
        )]))])
        .unwrap();
        let plan = lone.leave_plan(&ledger, None);
        assert_eq!(plan.files[0].removed, ["aws_route.default"]);
        assert_eq!(
            plan.not_in_state, 7,
            "none of the seven adopted resources themselves"
        );

        // A role name used twice under one provider configuration names no one role.
        let twice = load(&[self::state(json!([
            resource("", "aws_iam_role", "a", one(role("node", "222222222222"))),
            resource("", "aws_iam_role", "b", one(role("node", "333333333333"))),
            resource(
                "",
                "aws_iam_role_policy_attachment",
                "node",
                one(attachment("node"))
            ),
        ]))])
        .unwrap();
        let plan = twice.leave_plan(&ledger, None);
        assert_eq!(plan.files[0].removed, ["aws_iam_role.a"]);
        assert_eq!(plan.files[0].kept.len(), 2);
    }

    fn rendered(live: &Resource, status: Status) -> ResourcePlan {
        ResourcePlan {
            owner: "Foundation/acme".to_string(),
            api_version: "ec2.aws.m.upbound.io/v1beta1".to_string(),
            kind: "VPC".to_string(),
            name: "x".to_string(),
            resource_name: "x".to_string(),
            external_name: None,
            template: Vec::new(),
            management_policies: vec!["Observe".to_string()],
            status,
            detail: String::new(),
            live: Some(live.clone()),
            differences: Vec::new(),
            blocks: None,
            write_only: Vec::new(),
            provider_tags: Vec::new(),
        }
    }

    #[test]
    fn with_a_plan_check_only_proven_imports_are_handed_over() {
        let role = "arn:aws:iam::222222222222:role/node";
        let state = load(&[state(json!([
            vpc("", "exact", "vpc-exact"),
            vpc("", "differs", "vpc-differs"),
            vpc("", "unimported", "vpc-unimported"),
            vpc("module.net", "this", "vpc-module"),
            resource(
                "module.net",
                "aws_subnet",
                "this",
                one(json!({ "id": "subnet-module" }))
            ),
            resource(
                "",
                "aws_iam_role",
                "node",
                one(json!({ "id": "node", "name": "node", "arn": role }))
            ),
            resource(
                "",
                "aws_iam_role_policy_attachment",
                "node",
                one(json!({ "role": "node", "policy_arn": "arn:aws:iam::aws:policy/X" }))
            ),
        ]))])
        .unwrap();
        let ledger = adopted(&[
            ("ec2:vpc", "vpc-exact"),
            ("ec2:vpc", "vpc-differs"),
            ("ec2:vpc", "vpc-unimported"),
            ("ec2:vpc", "vpc-module"),
            ("ec2:subnet", "subnet-module"),
            ("iam:role", role),
        ]);

        // Without a plan check every adopted resource is handed over, and the plan says so.
        let unchecked = state.leave_plan(&ledger, None);
        assert_eq!(unchecked.files[0].handed, 7);
        assert_eq!(
            unchecked.files[0].removed.len(),
            6,
            "module.net whole, and five resources"
        );
        assert!(unchecked.markdown().contains("The plan check did not run"));
        assert!(unchecked
            .summary_markdown()
            .contains("Run with `--plan` before handing anything over"));

        let mut check = PlanReport::default();
        check.xrs.push(Default::default());
        check.xrs[0].resources = vec![
            rendered(&at("ec2:vpc", "vpc-exact"), Status::AdoptedExact),
            rendered(
                &at("ec2:vpc", "vpc-differs"),
                Status::AdoptedWithDifferences,
            ),
            rendered(&at("ec2:vpc", "vpc-module"), Status::AdoptedExact),
            rendered(&at("ec2:subnet", "subnet-module"), Status::NotObserveOnly),
            // The role itself is exact; one of its policy attachments is not.
            rendered(&at("iam:role", role), Status::AdoptedExact),
            rendered(&at("iam:role", role), Status::WouldCreate),
            // An import of the same id in another region is not this resource.
            rendered(
                &at("ec2:vpc", "vpc-exact").in_region("eu-west-1"),
                Status::AdoptedExact,
            ),
        ];
        let mut ledger = Ledger::default();
        for (kind, id) in [
            ("ec2:vpc", "vpc-exact"),
            ("ec2:vpc", "vpc-differs"),
            ("ec2:vpc", "vpc-unimported"),
            ("ec2:vpc", "vpc-module"),
            ("ec2:subnet", "subnet-module"),
            ("iam:role", role),
        ] {
            ledger.adopted(
                at(kind, id).in_region("us-east-1"),
                "Foundation/acme",
                "spec",
            );
        }
        // The vpc-exact import in eu-west-1 is another resource; the one without a region is this one.
        let plan = state.leave_plan(&ledger, Some(&check));
        let file = &plan.files[0];
        assert!(plan.plan_checked);
        // module.net is no longer whole: its subnet is held back.
        assert_eq!(file.removed, ["aws_vpc.exact", "module.net.aws_vpc.this"]);
        assert_eq!(file.state_rm, ["aws_vpc.exact", "module.net.aws_vpc.this"]);
        let held: Vec<(&str, bool, &Why)> = file
            .kept
            .iter()
            .map(|kept| (kept.address.as_str(), kept.part, &kept.why))
            .collect();
        assert_eq!(
            held,
            [
                (
                    "aws_vpc.differs",
                    false,
                    &Why::Differs(
                        "1 of the 1 managed resources that import it differ from it".into()
                    )
                ),
                (
                    "aws_vpc.unimported",
                    false,
                    &Why::Differs(
                        "nothing the generated manifests render is known to import it".into()
                    )
                ),
                (
                    "module.net.aws_subnet.this",
                    false,
                    &Why::Differs(
                        "1 of the 1 managed resources that import it differ from it".into()
                    )
                ),
                (
                    "aws_iam_role.node",
                    false,
                    &Why::Differs(
                        "1 of the 2 managed resources that import it differ from it".into()
                    )
                ),
                (
                    "aws_iam_role_policy_attachment.node",
                    true,
                    &Why::Differs(
                        "1 of the 2 managed resources that import it differ from it".into()
                    )
                ),
            ]
        );
        assert_eq!(
            plan.summary(),
            Summary {
                files: 1,
                managed: 7,
                taken_over: 2,
                stay: 5,
                adopted_with_differences: 5,
                plan_checked: true,
                ..Summary::default()
            }
        );
        let text = plan.markdown();
        assert!(text.contains("### Adopted, but not handed over yet\n\nAdopted, but the plan check shows differences: hand over after they are resolved."), "{text}");
        assert!(text.contains("aws_vpc.differs  # ec2:vpc vpc-differs\n    1 of the 1 managed resources that import it differ from it\n"), "{text}");
        assert!(
            !text.contains("from = aws_vpc.differs") && !text.contains("'aws_vpc.differs'"),
            "{text}"
        );
        assert!(!text.contains("from = module.net\n"), "{text}");
        let section = plan.summary_markdown();
        assert!(
            section.contains("- 2 are taken over by the generated files."),
            "{section}"
        );
        assert!(section.contains("  - 5 are adopted, but the plan check shows differences: hand over after they are resolved"), "{section}");
        assert!(!section.contains("--plan"), "{section}");
    }

    #[test]
    fn the_report_section_gives_each_figure_once() {
        let state = load(&[state(json!([
            vpc("", "adopted", "vpc-adopted"),
            vpc("", "misfit", "vpc-misfit"),
            vpc("", "default", "vpc-default"),
            vpc("", "elsewhere", "vpc-elsewhere"),
            resource("", "aws_db_instance", "main", one(json!({ "id": "db-1" }))),
        ]))])
        .unwrap();
        let mut ledger = adopted(&[
            ("ec2:vpc", "vpc-adopted"),
            ("ec2:vpc", "vpc-not-in-terraform"),
        ]);
        ledger.misfit(
            at("ec2:vpc", "vpc-misfit"),
            "has dedicated tenancy,\nwhich a Network cannot state",
        );
        ledger.out_of_scope(at("ec2:vpc", "vpc-default"), "is the account's default VPC");
        let plan = state.leave_plan(&ledger, None);
        assert_eq!(
            plan.summary(),
            Summary {
                files: 1,
                managed: 5,
                taken_over: 1,
                stay: 4,
                did_not_fit: 1,
                out_of_scope: 1,
                not_seen: 2,
                adopted_in_no_state: 1,
                ..Summary::default()
            }
        );
        let section = plan.summary_markdown();
        for line in [
            "## Terraform state\n\nThe given Terraform state (1 file) manages 5 AWS resources.\n",
            "- 1 are taken over by the generated files. `report/leave-terraform.md` has the steps",
            "- 4 stay in Terraform:\n  - 1 were seen by the scan and did not fit\n  - 1 were seen by the scan and left out of scope\n  - 2 were not seen by the scan",
            "- 1 adopted resources are in none of the given state files.",
        ] {
            assert!(section.contains(line), "{line}\n---\n{section}");
        }
        let text = plan.markdown();
        // A reason is one line, whatever it holds.
        assert!(
            text.contains("aws_vpc.misfit  # ec2:vpc vpc-misfit\n    did not fit: has dedicated tenancy, which a Network cannot state\naws_vpc.default  # ec2:vpc vpc-default\n    out of scope: is the account's default VPC\n"),
            "{text}"
        );
        assert!(
            text.contains("aws_vpc.elsewhere  # ec2:vpc vpc-elsewhere\naws_db_instance.main\n"),
            "{text}"
        );
        assert_eq!(
            serde_json::to_value(plan.summary()).unwrap()["adoptedInNoState"],
            1
        );
    }

    fn args(output: PathBuf, terraform_state: Vec<PathBuf>) -> ScanArgs {
        ScanArgs {
            output,
            profile: None,
            regions: Vec::new(),
            member_role: None,
            account_profiles: Vec::new(),
            record: None,
            replay: None,
            demo: true,
            only: Vec::new(),
            concurrency: 4,
            name: Some("acme".to_string()),
            namespace: Some("default".to_string()),
            provider_config: Some("default".to_string()),
            plan: false,
            packages_dir: None,
            packages: Vec::new(),
            terraform_state,
            pricing: None,
        }
    }

    #[test]
    fn terraform_state_given_to_a_scan_adds_the_leave_plan_to_its_report() {
        let result = demo();
        let (adopted, ..) = result.ledger.counts();
        let fixture = state(json!(demo_state(&result.ledger)));
        let dir = fixture.parent().unwrap().to_path_buf();

        // A file that is not state fails before anything is scanned or written.
        let bad = file("not state");
        let error = run(&args(dir.join("bad"), vec![fixture.clone(), bad.clone()]))
            .unwrap_err()
            .to_string();
        assert!(error.starts_with(&bad.display().to_string()), "{error}");
        assert!(!dir.join("bad").exists());

        run(&args(dir.join("with"), vec![fixture.clone()])).unwrap();
        let read = |path: &str| fs::read_to_string(dir.join(path)).unwrap();
        let steps = read("with/report/leave-terraform.md");
        assert!(steps.starts_with("# Leaving Terraform\n"), "{steps}");
        assert!(
            steps.contains(&format!("## {}\n", fixture.display())),
            "{steps}"
        );
        assert_eq!(steps.matches("removed {").count(), adopted);
        let report = read("with/report/report.md");
        assert!(
            report.contains("- Terraform state: 1 file read\n"),
            "{report}"
        );
        assert!(
            report.contains("## Terraform state\n\nThe given Terraform state (1 file) manages"),
            "{report}"
        );
        assert!(
            report.contains(&format!(
                "- {adopted} are taken over by the generated files."
            )),
            "{report}"
        );
        assert!(
            report.contains("- 0 adopted resources are in none of the given state files."),
            "{report}"
        );
        let json: Value = serde_json::from_str(&read("with/report/report.json")).unwrap();
        let figures = &json["terraformState"];
        assert_eq!(figures["takenOver"], adopted);
        assert_eq!(figures["notSeen"], 3);
        assert_eq!(figures["adoptedInNoState"], 0);
        assert_eq!(figures["planChecked"], false);
        assert_eq!(
            figures["managed"].as_u64().unwrap(),
            figures["takenOver"].as_u64().unwrap() + figures["stay"].as_u64().unwrap()
        );
        for text in [&steps, &report, &read("with/report/report.json")] {
            assert!(
                !text.contains("hunter2"),
                "a state attribute reached the report"
            );
        }

        // Without the flag the report is what it was.
        run(&args(dir.join("without"), Vec::new())).unwrap();
        assert!(!dir.join("without/report/leave-terraform.md").exists());
        let report = read("without/report/report.md");
        assert!(report.contains("- Terraform state: none read, no state file was given (`--terraform-state <FILE>`)\n") && !report.contains("## Terraform state"), "{report}");
        let json: Value = serde_json::from_str(&read("without/report/report.json")).unwrap();
        assert!(json.get("terraformState").is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    fn snake(camel: &str) -> String {
        let mut out = String::new();
        for ch in camel.chars() {
            if ch.is_ascii_uppercase() {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        }
        out
    }

    /// The demo fixture above is spelled backwards from the table, so it
    /// cannot tell a wrong spelling from a right one. This can: the plan
    /// check's registry says, per live resource, what the provider observes
    /// (`atProvider`, the camelCase of the Terraform attributes). Spelling
    /// the ledger id from that must give the ledger's own id.
    #[test]
    fn every_spelling_gives_the_ledger_id_from_what_the_provider_observes() {
        let result = demo();
        let mut vouched: BTreeMap<&str, usize> = BTreeMap::new();
        for entry in &result.ledger.entries {
            let wanted = &entry.resource;
            let Some(row) = own_row(&wanted.kind) else {
                continue;
            };
            *vouched.entry(row.kind).or_default() += 0;
            // The registry finds a resource by the provider's external name,
            // which for some kinds is not the ledger id. These are the ways
            // one is made from the other; a wrong guess finds nothing, and a
            // find counts only when it is this very ledger resource.
            let segment =
                |text: &str, n: usize| text.split('/').nth(n).unwrap_or_default().to_string();
            let name = wanted.name.clone().unwrap_or_default();
            let names = [
                wanted.id.clone(),
                name.clone(),
                wanted.id.rsplit('/').next().unwrap_or_default().to_string(),
                name.rsplit('/').next().unwrap_or_default().to_string(),
                name.replace('/', ":"),
                format!("{}:{name}", segment(&wanted.id, 1)),
                format!(
                    "{},arn:aws:sso:::instance/{}",
                    wanted.id,
                    segment(&wanted.id, 1)
                ),
                wanted
                    .id
                    .split(',')
                    .next()
                    .unwrap_or_default()
                    .rsplit('/')
                    .next()
                    .unwrap_or_default()
                    .to_string(),
                wanted.id.replacen('/', "_", 1),
                format!(
                    "https://sqs.{}.amazonaws.com/{}/{name}",
                    wanted.region.as_deref().unwrap_or_default(),
                    wanted.account.as_deref().unwrap_or_default()
                ),
            ];
            let rendered = json!({
                // Rendered with a name of its own, as what a network states is.
                "metadata": { "annotations": { "crossplane.io/external-name": "stated" } },
                "spec": { "forProvider": { "region": wanted.region, "clusterName": segment(&wanted.id, 1) } },
            });
            // An alias and a target are observed as the key and the rule they
            // are part of once imported; the spelling below says which it was.
            let observed = live::kinds()
                .filter(|known| {
                    identity::rule_of(known.group, known.kind).is_some_and(|rule| {
                        TABLE.iter().any(|own| {
                            own.tf_type == rule.terraform
                                && own.kind == row.kind
                                && matches!(own.tie, Tie::Is)
                        })
                    })
                })
                .find_map(|known| {
                    names
                        .iter()
                        .filter_map(|name| (known.live)(&result.inventory, name, &rendered))
                        .find(|found| {
                            known.ledger != row.kind
                                || (found.resource.kind == wanted.kind
                                    && found.resource.id == wanted.id)
                        })
                });
            let Some(observed) = observed else { continue };
            let attributes: Map<String, Value> = observed
                .at_provider
                .as_object()
                .unwrap()
                .iter()
                .map(|(key, value)| (snake(key), value.clone()))
                .collect();
            let spelled: Vec<String> = row
                .forms
                .iter()
                .filter_map(|form| spell(form, &attributes))
                .collect();
            assert!(
                spelled.contains(&wanted.id),
                "{} {}: {:?} spell {spelled:?} from what the provider observes",
                row.kind,
                wanted.id,
                row.forms
            );
            *vouched.entry(row.kind).or_default() += 1;
        }
        // The scan knows a launch template only by the id a node group names,
        // so there is nothing observed to spell it from.
        assert_eq!(vouched.remove("ec2:launch-template"), Some(0));
        for (kind, count) in vouched {
            assert!(
                count > 0,
                "{kind}: none of its demo resources vouches for its spelling"
            );
        }
    }
}
