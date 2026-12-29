//! Terraform state, read so a team can leave Terraform without rebuilding:
//! which Terraform address manages each live AWS resource, and the steps that
//! hand the adopted ones to Hops without destroying anything.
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
//! - Ledger ids in [`TABLE`] are globally unique (AWS ids and ARNs), except
//!   the kinds in [`SCOPED`], whose ids repeat per account and region.
//! - An id that matches more than one address in the state (a resource
//!   imported into two states, a copy of a state under another lineage, a
//!   scoped id whose region the state does not record) is never guessed:
//!   `address_of` answers `None` and the plan lists the candidates.
//! - `removed` blocks cannot name one instance of a `count`/`for_each`
//!   resource (checked against Terraform 1.17), so a resource whose instances
//!   were only partly adopted is handed over with `terraform state rm` alone.
//! - Not handled: `attributes_flat` (state last written by Terraform 0.11 and
//!   never refreshed) gives a resource without identifier, which is listed as
//!   staying in Terraform. Routes written inline in an `aws_route_table` are
//!   part of that resource and have no address of their own.

// Wired into the scan pipeline and the command line by the lead on merge.
#![allow(dead_code)]

use super::core::Resource;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs;
use std::path::PathBuf;

/// Terraform resource type -> ledger kind -> how the ledger id of that kind
/// is spelled from the resource's state attributes (`{attribute}`). The first
/// form is the id the scan domains use; a second form is another spelling of
/// the same resource. Nothing else is ever read from a resource's attributes.
const TABLE: &[(&str, &str, &[&str])] = &[
    ("aws_organizations_organization", "organizations:organization", &["{id}"]),
    ("aws_organizations_organizational_unit", "organizations:organizational-unit", &["{id}"]),
    ("aws_organizations_account", "organizations:account", &["{id}"]),
    (
        "aws_organizations_delegated_administrator",
        "organizations:delegated-administrator",
        &["{account_id}/{service_principal}"],
    ),
    ("aws_vpc", "ec2:vpc", &["{id}"]),
    ("aws_default_vpc", "ec2:vpc", &["{id}"]),
    ("aws_vpc_ipv4_cidr_block_association", "ec2:vpc-cidr-block-association", &["{id}"]),
    ("aws_vpc_ipv6_cidr_block_association", "ec2:vpc-cidr-block-association", &["{id}"]),
    ("aws_subnet", "ec2:subnet", &["{id}"]),
    ("aws_default_subnet", "ec2:subnet", &["{id}"]),
    ("aws_route_table", "ec2:route-table", &["{id}"]),
    ("aws_default_route_table", "ec2:route-table", &["{id}"]),
    ("aws_route_table_association", "ec2:route-table-association", &["{id}"]),
    ("aws_main_route_table_association", "ec2:route-table-association", &["{id}"]),
    // Exactly one of the three destinations is set on a route.
    (
        "aws_route",
        "ec2:route",
        &[
            "{route_table_id}/{destination_cidr_block}",
            "{route_table_id}/{destination_ipv6_cidr_block}",
            "{route_table_id}/{destination_prefix_list_id}",
        ],
    ),
    ("aws_internet_gateway", "ec2:internet-gateway", &["{id}"]),
    ("aws_egress_only_internet_gateway", "ec2:egress-only-internet-gateway", &["{id}"]),
    ("aws_nat_gateway", "ec2:nat-gateway", &["{id}"]),
    ("aws_eip", "ec2:elastic-ip", &["{allocation_id}", "{id}"]),
    ("aws_vpc_endpoint", "ec2:vpc-endpoint", &["{id}"]),
    ("aws_ec2_transit_gateway_vpc_attachment", "ec2:transit-gateway-vpc-attachment", &["{id}"]),
    ("aws_flow_log", "ec2:flow-log", &["{id}"]),
    ("aws_vpc_ipam", "ec2:ipam", &["{id}"]),
    ("aws_vpc_ipam_scope", "ec2:ipam-scope", &["{id}"]),
    ("aws_vpc_ipam_pool", "ec2:ipam-pool", &["{id}"]),
    ("aws_vpc_ipam_pool_cidr", "ec2:ipam-pool-cidr", &["{cidr}_{ipam_pool_id}", "{id}"]),
    ("aws_ram_resource_share", "ram:resource-share", &["{arn}", "{id}"]),
    ("aws_ram_resource_association", "ram:resource-association", &["{resource_share_arn},{resource_arn}"]),
    ("aws_ram_principal_association", "ram:principal-association", &["{resource_share_arn},{principal}"]),
    ("aws_eks_cluster", "eks:cluster", &["{arn}"]),
    ("aws_eks_node_group", "eks:nodegroup", &["{arn}"]),
    ("aws_eks_addon", "eks:addon", &["{arn}"]),
    ("aws_eks_access_entry", "eks:access-entry", &["{access_entry_arn}"]),
    ("aws_eks_pod_identity_association", "eks:pod-identity-association", &["{association_arn}"]),
    ("aws_iam_role", "iam:role", &["{arn}"]),
    ("aws_iam_openid_connect_provider", "iam:oidc-provider", &["{arn}"]),
    ("aws_kms_key", "kms:key", &["{arn}"]),
    ("aws_ecr_pull_through_cache_rule", "ecr:pull-through-cache-rule", &["{ecr_repository_prefix}"]),
    ("aws_ecr_repository_creation_template", "ecr:repository-creation-template", &["{prefix}"]),
    ("aws_ecr_registry_scanning_configuration", "ecr:registry-scanning-configuration", &["{registry_id}"]),
    ("aws_ssoadmin_permission_set", "sso:permission-set", &["{arn}"]),
    (
        "aws_ssoadmin_account_assignment",
        "sso:account-assignment",
        &["{permission_set_arn}/{target_id}/{principal_type}/{principal_id}"],
    ),
    ("aws_identitystore_group", "identitystore:group", &["{group_id}"]),
    ("aws_identitystore_user", "identitystore:user", &["{user_id}"]),
    ("aws_identitystore_group_membership", "identitystore:group-membership", &["{membership_id}"]),
];

/// Kinds whose ledger id repeats per account and region (an ECR prefix, a
/// registry's account id). For these the account and region of the resource
/// are read from state too, to tell the repeats apart.
const SCOPED: &[&str] = &[
    "ecr:pull-through-cache-rule",
    "ecr:repository-creation-template",
    "ecr:registry-scanning-configuration",
];
/// Where a [`SCOPED`] resource's account and region are in its state
/// attributes. `region` exists from AWS provider 6; before that the state
/// does not say which region a resource is in.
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
    kind: Option<&'static str>,
    /// Every spelling of the ledger id from [`TABLE`] the state could give.
    ids: Vec<String>,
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
    /// kind -> ledger id -> where.
    index: BTreeMap<&'static str, BTreeMap<String, Vec<At>>>,
}

pub fn load(paths: &[PathBuf]) -> Result<TfState, TfStateError> {
    let mut files = Vec::new();
    let mut lineages: BTreeMap<String, PathBuf> = BTreeMap::new();
    for path in paths {
        let fail = |problem: String| TfStateError { path: path.clone(), problem };
        // An I/O error describes the file system, not the file's content.
        let text = fs::read_to_string(path).map_err(|error| fail(format!("could not be read: {error}")))?;
        // serde_json's message for a syntax error does not quote the input,
        // but line and column are all anyone needs, so nothing else is passed on.
        let document: Value = serde_json::from_str(&text).map_err(|error| {
            fail(format!(
                "is not a Terraform state file: not valid JSON at line {}, column {}",
                error.line(),
                error.column()
            ))
        })?;
        if let Some(lineage) = document.get("lineage").and_then(Value::as_str).filter(|lineage| !lineage.is_empty()) {
            if let Some(first) = lineages.insert(lineage.to_string(), path.clone()) {
                return Err(fail(format!(
                    "is the same Terraform state as {} (same lineage); give each state once",
                    first.display()
                )));
            }
        }
        let instances = read_document(&document).map_err(fail)?;
        files.push(StateFile { path: path.clone(), instances });
    }

    let mut index: BTreeMap<&'static str, BTreeMap<String, Vec<At>>> = BTreeMap::new();
    for (file, state) in files.iter().enumerate() {
        for (position, instance) in state.instances.iter().enumerate() {
            let Some(kind) = instance.kind else { continue };
            for id in &instance.ids {
                index.entry(kind).or_default().entry(id.clone()).or_default().push((file, position));
            }
        }
    }
    Ok(TfState { files, index })
}

fn read_document(document: &Value) -> Result<Vec<Instance>, String> {
    let Some(top) = document.as_object() else {
        return Err("is not a Terraform state file: the top level is not a JSON object".to_string());
    };
    if top.contains_key("encrypted_data") {
        return Err("is encrypted OpenTofu state; give the decrypted state (`tofu state pull`)".to_string());
    }
    if let Some(version) = top.get("version") {
        return match version.as_u64() {
            Some(4) if top.contains_key("lineage") => read_v4(top),
            Some(4) | None => Err("is not a Terraform state file: `version` is not a number, or there is no `lineage`".to_string()),
            Some(other) => Err(format!(
                "is Terraform state format version {other}; only version 4 (Terraform 0.12 and later, OpenTofu) is read"
            )),
        };
    }
    if top.contains_key("format_version") {
        if top.contains_key("planned_values") || top.contains_key("resource_changes") {
            return Err("is a Terraform plan, not a state; give `terraform show -json` without a plan file".to_string());
        }
        let mut instances = Vec::new();
        // An empty state is shown as `{"format_version":"1.0"}`, with no values.
        if let Some(root) = top.get("values").and_then(|values| values.get("root_module")) {
            read_show_module(root, "", &mut instances)?;
        }
        return Ok(instances);
    }
    Err("is not a Terraform state file: it has neither `version` nor `format_version`".to_string())
}

/// `resources` of a module or state: absent and `null` both mean none.
fn list<'v>(holder: &'v Map<String, Value>, key: &str, place: &str) -> Result<&'v [Value], String> {
    match holder.get(key) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(items)) => Ok(items),
        Some(_) => Err(format!("is not a Terraform state file: {place}`{key}` is not a list")),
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
fn read_v4(top: &Map<String, Value>) -> Result<Vec<Instance>, String> {
    let mut instances = Vec::new();
    for (number, resource) in list(top, "resources", "")?.iter().enumerate() {
        let place = format!("resources[{number}]");
        // Data sources are read, not managed; so is anything that is not `managed`.
        if resource.get("mode").and_then(Value::as_str) != Some("managed") {
            continue;
        }
        let tf_type = name_of(resource, "type", &place)?;
        let name = name_of(resource, "name", &place)?;
        let module = resource.get("module").and_then(Value::as_str).unwrap_or_default();
        let provider = resource.get("provider").and_then(Value::as_str).unwrap_or_default();
        let prefix = if module.is_empty() { String::new() } else { format!("{module}.") };
        let Some(resource) = resource.as_object() else { continue };
        for (position, instance) in list(resource, "instances", &format!("{place}."))?.iter().enumerate() {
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
            instances.push(instance_of(
                format!("{prefix}{tf_type}.{name}{key}"),
                module,
                tf_type,
                name,
                provider,
                instance.get("attributes").and_then(Value::as_object),
                instance.get("deposed").is_some_and(Value::is_string),
            ));
        }
    }
    Ok(instances)
}

/// One module of `terraform show -json`, and the modules inside it. The depth
/// of nesting is bounded by serde_json's own limit on parsing.
fn read_show_module(module: &Value, module_address: &str, instances: &mut Vec<Instance>) -> Result<(), String> {
    let place = if module_address.is_empty() { "the root module".to_string() } else { strip_keys(module_address) };
    let Some(module) = module.as_object() else {
        return Err(format!("is not a Terraform state file: {place} is not an object"));
    };
    for (number, resource) in list(module, "resources", "")?.iter().enumerate() {
        let place = format!("resource {number} of {place}");
        if resource.get("mode").and_then(Value::as_str) != Some("managed") {
            continue;
        }
        instances.push(instance_of(
            name_of(resource, "address", &place)?.to_string(),
            module_address,
            name_of(resource, "type", &place)?,
            name_of(resource, "name", &place)?,
            resource.get("provider_name").and_then(Value::as_str).unwrap_or_default(),
            resource.get("values").and_then(Value::as_object),
            resource.get("deposed_key").is_some_and(Value::is_string),
        ));
    }
    for (number, child) in list(module, "child_modules", "")?.iter().enumerate() {
        let address = name_of(child, "address", &format!("child module {number} of {place}"))?;
        read_show_module(child, address, instances)?;
    }
    Ok(())
}

/// The one place attribute values are read. Takes what [`TABLE`] and
/// [`SCOPED`] name for this resource type and nothing else.
fn instance_of(
    address: String,
    module: &str,
    tf_type: &str,
    name: &str,
    provider: &str,
    attributes: Option<&Map<String, Value>>,
    deposed: bool,
) -> Instance {
    let module = strip_keys(module);
    let mut modules = Vec::new();
    // `module.a.module.b`: names hold no dots, so every second dot ends a module.
    for (position, _) in module.match_indices('.').skip(1).step_by(2) {
        modules.push(module[..position].to_string());
    }
    if !module.is_empty() {
        modules.push(module.clone());
    }
    let resource = if module.is_empty() { format!("{tf_type}.{name}") } else { format!("{module}.{tf_type}.{name}") };

    let aws = is_aws(provider, tf_type);
    let mapping = TABLE.iter().find(|(mapped, _, _)| aws && *mapped == tf_type);
    let mut ids: Vec<String> = Vec::new();
    let (mut account, mut region) = (None, None);
    if let (Some((_, kind, forms)), Some(attributes)) = (mapping, attributes) {
        for form in forms.iter() {
            if let Some(id) = spell(form, attributes).filter(|id| !ids.contains(id)) {
                ids.push(id);
            }
        }
        if SCOPED.contains(kind) {
            let text = |key: &str| attributes.get(key).and_then(Value::as_str).filter(|text| !text.is_empty());
            account = text(SCOPE_ACCOUNT).map(str::to_string);
            region = text(SCOPE_REGION).map(str::to_string);
        }
    }
    Instance {
        address,
        resource,
        modules,
        tf_type: tf_type.to_string(),
        aws,
        kind: mapping.map(|(_, kind, _)| *kind),
        ids,
        account,
        region,
        deposed,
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
        id.push_str(attributes.get(&rest[open + 1..close])?.as_str().filter(|text| !text.is_empty())?);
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
            Some(at) => provider[at + "provider.".len()..].split('.').next().unwrap_or_default(),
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

impl TfState {
    fn instance(&self, (file, position): At) -> &Instance {
        &self.files[file].instances[position]
    }

    /// Every object in the state that `kind` + `id` could be. Account and
    /// region only narrow the kinds in [`SCOPED`], and only rule out an
    /// object whose own account or region the state records as different.
    fn find(&self, kind: &str, id: &str, account: Option<&str>, region: Option<&str>) -> Vec<At> {
        let mut found: Vec<At> = self
            .index
            .get(kind)
            .and_then(|ids| ids.get(id))
            .cloned()
            .unwrap_or_default();
        if SCOPED.contains(&kind) {
            let differs = |wanted: Option<&str>, has: &Option<String>| match (wanted, has) {
                (Some(wanted), Some(has)) => wanted != has,
                _ => false,
            };
            found.retain(|at| {
                let instance = self.instance(*at);
                !differs(account, &instance.account) && !differs(region, &instance.region)
            });
        }
        found.dedup();
        found
    }

    fn only(&self, found: Vec<At>) -> Option<&str> {
        match found.as_slice() {
            [one] => Some(self.instance(*one).address.as_str()),
            _ => None,
        }
    }

    /// The Terraform address that manages the live resource, when exactly one does.
    pub fn address_of(&self, kind: &str, id: &str) -> Option<&str> {
        self.only(self.find(kind, id, None, None))
    }

    /// As [`TfState::address_of`], telling apart ids that repeat per account
    /// and region (see [`SCOPED`]) by the resource's own account and region.
    pub fn address_of_resource(&self, resource: &Resource) -> Option<&str> {
        self.only(self.find(
            &resource.kind,
            &resource.id,
            resource.account.as_deref(),
            resource.region.as_deref(),
        ))
    }

    /// The steps that hand the adopted resources from Terraform to Hops.
    pub fn leave_plan(&self, adopted: &[(String, String)]) -> LeavePlan {
        self.plan(adopted.iter().map(|(kind, id)| (kind.as_str(), id.as_str(), None, None)))
    }

    /// As [`TfState::leave_plan`], from ledger resources (see [`TfState::address_of_resource`]).
    pub fn leave_plan_for(&self, adopted: &[Resource]) -> LeavePlan {
        self.plan(adopted.iter().map(|resource| {
            (
                resource.kind.as_str(),
                resource.id.as_str(),
                resource.account.as_deref(),
                resource.region.as_deref(),
            )
        }))
    }

    fn plan<'a>(
        &self,
        adopted: impl Iterator<Item = (&'a str, &'a str, Option<&'a str>, Option<&'a str>)>,
    ) -> LeavePlan {
        let mut handed: BTreeSet<At> = BTreeSet::new();
        let mut plan = LeavePlan::default();
        for (kind, id, account, region) in adopted {
            let found = self.find(kind, id, account, region);
            match found.as_slice() {
                [] => plan.not_in_state += 1,
                [one] => {
                    handed.insert(*one);
                }
                several => plan.ambiguous.push(Ambiguous {
                    kind: kind.to_string(),
                    id: id.to_string(),
                    candidates: several
                        .iter()
                        .map(|at| format!("{} in {}", self.instance(*at).address, self.files[at.0].path.display()))
                        .collect(),
                }),
            }
        }

        for (file, state) in self.files.iter().enumerate() {
            let is_handed = |position: usize| handed.contains(&(file, position));
            // (objects, objects handed over) per resource and per module.
            let mut tally: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
            for (position, instance) in state.instances.iter().enumerate() {
                let groups = instance.modules.iter().map(String::as_str).chain([instance.resource.as_str()]);
                for group in groups {
                    let count = tally.entry(group).or_default();
                    count.0 += 1;
                    count.1 += usize::from(is_handed(position));
                }
            }
            let whole = |group: &str| tally.get(group).is_some_and(|(all, handed)| all == handed);

            let mut out = FilePlan { path: state.path.clone(), ..FilePlan::default() };
            for (position, instance) in state.instances.iter().enumerate() {
                if !is_handed(position) {
                    if !instance.aws {
                        out.other_providers += 1;
                    } else {
                        out.staying.push(Staying {
                            address: instance.address.clone(),
                            tf_type: instance.tf_type.clone(),
                            kind: instance.kind.map(str::to_string),
                            id: instance.ids.first().cloned(),
                        });
                    }
                    continue;
                }
                out.handed += 1;
                // Outermost module first, so a wholly adopted module covers what is in it.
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
                if state.instances.iter().any(|other| other.deposed && other.address == instance.address) {
                    push_once(&mut out.deposed, &instance.address);
                }
            }
            plan.files.push(out);
        }
        plan
    }
}

/// How to hand adopted resources from Terraform to Hops, per state file.
#[derive(Clone, Debug, Default)]
pub struct LeavePlan {
    pub files: Vec<FilePlan>,
    /// Adopted resources that none of the given states manage.
    pub not_in_state: usize,
    /// Adopted resources that more than one address could be. Not handed over.
    pub ambiguous: Vec<Ambiguous>,
}

#[derive(Clone, Debug, Default)]
pub struct FilePlan {
    pub path: PathBuf,
    /// Objects of this state the scan adopted.
    pub handed: usize,
    /// Addresses for `removed` blocks: whole resources and whole modules.
    pub removed: Vec<String>,
    /// Adopted instances of resources adopted only in part. A `removed` block
    /// cannot name them; `terraform state rm` can.
    pub state_rm_only: Vec<String>,
    /// Every adopted instance address, for `terraform state rm`.
    pub state_rm: Vec<String>,
    /// Handed-over addresses that also hold an object Terraform means to destroy.
    pub deposed: Vec<String>,
    /// AWS resources the scan did not adopt: these stay in Terraform.
    pub staying: Vec<Staying>,
    /// Resources of other providers, which a scan of AWS never adopts.
    pub other_providers: usize,
}

#[derive(Clone, Debug)]
pub struct Staying {
    pub address: String,
    pub tf_type: String,
    /// The ledger kind and id, for types the scan knows.
    pub kind: Option<String>,
    pub id: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Ambiguous {
    pub kind: String,
    pub id: String,
    pub candidates: Vec<String>,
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

impl LeavePlan {
    pub fn markdown(&self) -> String {
        let mut out = String::from("# Leaving Terraform\n\n");
        let handed: usize = self.files.iter().map(|file| file.handed).sum();
        let _ = writeln!(
            out,
            "The scan adopted {handed} resources that the given Terraform state manages. \
             The steps below make Terraform forget them without destroying them. \
             Nothing here has been run.\n"
        );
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
                 Each of these adopted resources matches more than one address in the given state, so no step \
                 was written for it. Decide by hand which address manages it.\n\n```text\n",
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
                file.staying.len(),
                file.other_providers
            );
            if !file.removed.is_empty() {
                out.push_str("### `removed` blocks (Terraform and OpenTofu 1.7 and later)\n\n```hcl\n");
                for address in &file.removed {
                    let _ = writeln!(out, "removed {{\n  from = {address}\n\n  lifecycle {{\n    destroy = false\n  }}\n}}\n");
                }
                out.truncate(out.trim_end().len());
                out.push_str("\n```\n\n");
            }
            if !file.state_rm_only.is_empty() {
                out.push_str(
                    "### Instances a `removed` block cannot name\n\n\
                     Only some instances of these `count` / `for_each` resources (or modules) were adopted. \
                     A `removed` block takes a whole resource, so whichever way you chose above, remove these \
                     with `terraform state rm`, and take them out of the resource's `count` or `for_each`:\n\n",
                );
                state_rm(&mut out, &file.state_rm_only);
            }
            if !file.state_rm.is_empty() {
                out.push_str("### `terraform state rm` (any version, instead of the `removed` blocks)\n\n");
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
            if !file.staying.is_empty() {
                out.push_str("### Stays in Terraform\n\nAWS resources in this state that the scan did not adopt:\n\n```text\n");
                for staying in &file.staying {
                    match (&staying.kind, &staying.id) {
                        (Some(kind), Some(id)) => {
                            let _ = writeln!(out, "{}  # {kind} {id}", staying.address);
                        }
                        (Some(kind), None) => {
                            let _ = writeln!(out, "{}  # {kind}, no identifier in the state", staying.address);
                        }
                        _ => {
                            let _ = writeln!(out, "{}", staying.address);
                        }
                    }
                }
                out.push_str("```\n\n");
            }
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
        resource(module, "aws_vpc", name, one(json!({ "id": id, "cidr_block": "10.0.0.0/16" })))
    }

    fn pairs(adopted: &[(&str, &str)]) -> Vec<(String, String)> {
        adopted.iter().map(|(kind, id)| (kind.to_string(), id.to_string())).collect()
    }

    fn problem(text: &str) -> String {
        let path = file(text);
        let error = load(&[path.clone()]).expect_err("should be refused").to_string();
        assert!(error.starts_with(&path.display().to_string()), "the error names the file: {error}");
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
            resource(r#"module.many["eu-west-1"].module.inner[0]"#, "aws_subnet", "each", keyed),
        ]))])
        .unwrap();

        // The spellings below are what `terraform state list` of 1.17 prints for these keys.
        for (id, address) in [
            ("vpc-root", "aws_vpc.main"),
            ("subnet-0", "module.net.aws_subnet.counted[0]"),
            ("subnet-1", "module.net.aws_subnet.counted[1]"),
            ("subnet-ab", r#"module.many["eu-west-1"].module.inner[0].aws_subnet.each["a b"]"#),
            ("subnet-quote", r#"module.many["eu-west-1"].module.inner[0].aws_subnet.each["quo\"te"]"#),
            ("subnet-slash", r#"module.many["eu-west-1"].module.inner[0].aws_subnet.each["back\\slash"]"#),
            ("subnet-dollar", r#"module.many["eu-west-1"].module.inner[0].aws_subnet.each["dollar$${x}"]"#),
            ("subnet-pct", r#"module.many["eu-west-1"].module.inner[0].aws_subnet.each["pct%%{y}"]"#),
            ("subnet-newline", r#"module.many["eu-west-1"].module.inner[0].aws_subnet.each["new\nline"]"#),
        ] {
            let kind = if id.starts_with("vpc") { "ec2:vpc" } else { "ec2:subnet" };
            assert_eq!(state.address_of(kind, id), Some(address));
        }
        assert_eq!(state.address_of("ec2:subnet", "vpc-root"), None, "the kind is part of the key");
        assert_eq!(state.address_of("ec2:vpc", "vpc-absent"), None);
    }

    #[test]
    fn strip_keys_leaves_what_a_removed_block_can_name() {
        assert_eq!(strip_keys(r#"module.many["a]b\"c.d"].module.inner[0]"#), "module.many.module.inner");
        assert_eq!(strip_keys("module.net"), "module.net");
        assert_eq!(strip_keys(""), "");
        // Never a panic on something that is not an address.
        assert_eq!(strip_keys(r#"module.x["unterminated"#), "module.x");
    }

    #[test]
    fn data_sources_and_other_providers_are_not_managed_aws_resources() {
        let mut data = vpc("", "lookup", "vpc-data");
        data["mode"] = json!("data");
        let mut random = resource("", "random_id", "suffix", one(json!({ "id": "vpc-random", "hex": "abcd" })));
        random["provider"] = json!(r#"provider["registry.terraform.io/hashicorp/random"]"#);
        // A type that looks like AWS but belongs to another provider.
        let mut cloud_control = vpc("", "cc", "vpc-awscc");
        cloud_control["provider"] = json!(r#"provider["registry.terraform.io/hashicorp/awscc"]"#);
        let state = load(&[state(json!([data, random, cloud_control, vpc("", "main", "vpc-main")]))]).unwrap();

        assert_eq!(state.address_of("ec2:vpc", "vpc-data"), None);
        assert_eq!(state.address_of("ec2:vpc", "vpc-random"), None);
        assert_eq!(state.address_of("ec2:vpc", "vpc-awscc"), None);
        assert_eq!(state.address_of("ec2:vpc", "vpc-main"), Some("aws_vpc.main"));

        let plan = state.leave_plan(&[]);
        assert_eq!(plan.files[0].other_providers, 2, "counted, and the data source is not");
        assert_eq!(plan.files[0].staying.len(), 1);
    }

    #[test]
    fn every_provider_spelling_of_aws_is_recognised() {
        let providers = [
            ("plain", AWS),
            ("alias", r#"provider["registry.terraform.io/hashicorp/aws"].west"#),
            ("tofu", r#"provider["registry.opentofu.org/hashicorp/aws"]"#),
            ("in_module", r#"module.net.provider["registry.terraform.io/hashicorp/aws"].west"#),
            ("mirror", r#"provider["terraform.example.com/platform/aws"]"#),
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
            assert_eq!(state.address_of("ec2:vpc", &format!("vpc-{name}")), Some(format!("aws_vpc.{name}").as_str()));
        }
        assert!(!is_aws("provider.awscc", "awscc_ec2_vpc"));
        assert!(!is_aws(r#"provider["registry.terraform.io/hashicorp/google"]"#, "aws_vpc"));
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
        let plan = state.leave_plan(&pairs(&[("ec2:vpc", "vpc-1")]));
        assert_eq!(plan.files.len(), 5);
        assert_eq!(plan.not_in_state, 1);
        assert!(plan.files.iter().all(|file| file.handed == 0 && file.staying.is_empty() && file.state_rm.is_empty()));
        assert!(!plan.markdown().contains("```"), "nothing to run");

        let none = load(&[]).unwrap();
        assert_eq!(none.address_of("ec2:vpc", "vpc-1"), None);
        assert!(none.leave_plan(&[]).files.is_empty());
    }

    #[test]
    fn files_that_are_not_state_are_refused_by_name() {
        assert!(problem("").contains("not valid JSON at line 1, column 0"));
        assert!(problem("resource \"aws_vpc\" \"main\" {}").contains("not valid JSON"));
        assert!(problem("[1, 2]").contains("top level is not a JSON object"));
        assert!(problem("\"version\"").contains("top level is not a JSON object"));
        assert!(problem(r#"{"name": "package", "dependencies": {}}"#).contains("neither `version` nor `format_version`"));
        assert!(problem(r#"{"version": 4, "name": "something else"}"#).contains("no `lineage`"));
        assert!(problem(r#"{"version": "4", "lineage": "x"}"#).contains("not a Terraform state file"));
        assert!(problem(r#"{"version": 3, "lineage": "x", "modules": []}"#).contains("format version 3"));
        assert!(problem(r#"{"format_version": "1.2", "planned_values": {}, "resource_changes": []}"#).contains("is a Terraform plan"));
        assert!(problem(r#"{"serial": 1, "lineage": "x", "meta": {}, "encrypted_data": "AAAA", "encryption_version": "v0"}"#)
            .contains("encrypted"));
        assert!(problem(r#"{"version": 4, "lineage": "x", "resources": {"a": 1}}"#).contains("`resources` is not a list"));
        assert!(problem(r#"{"version": 4, "lineage": "x", "resources": [{"mode": "managed", "name": "main"}]}"#)
            .contains("resources[0] has no `type`"));
        assert!(problem(r#"{"version": 4, "lineage": "x", "resources": [{"mode": "managed", "type": "aws_vpc", "name": "main", "instances": 3}]}"#)
            .contains("resources[0].`instances` is not a list"));
        assert!(problem(
            r#"{"version": 4, "lineage": "x", "resources": [{"mode": "managed", "type": "aws_vpc", "name": "main", "instances": [{"index_key": true}]}]}"#
        )
        .contains("resources[0].instances[0] has an `index_key`"));
        assert!(problem(r#"{"format_version": "1.0", "values": {"root_module": []}}"#).contains("the root module is not an object"));

        let missing = std::env::temp_dir().join(format!("hops-scan-tfstate-missing-{}", uuid::Uuid::new_v4()));
        let error = load(&[missing.clone()]).unwrap_err().to_string();
        assert!(error.starts_with(&missing.display().to_string()) && error.contains("could not be read"), "{error}");

        // Shapes that are odd but harmless are skipped, never a panic.
        let odd = state(json!([
            "not an object",
            { "mode": "managed", "type": "aws_vpc", "name": "bare" },
            { "mode": "managed", "type": "aws_vpc", "name": "odd", "provider": 7, "instances": ["x", { "attributes": "x" }, { "attributes": { "id": 5 } }] },
        ]));
        let state = load(&[odd]).unwrap();
        assert_eq!(state.leave_plan(&[]).files[0].staying.len(), 3, "three objects without identifier");
    }

    #[test]
    fn the_same_state_given_twice_is_refused() {
        let text = json!({ "version": 4, "lineage": "5f0e", "resources": [vpc("", "main", "vpc-1")] }).to_string();
        let (first, backup) = (file(&text), file(&text));
        let error = load(&[first.clone(), backup.clone()]).unwrap_err().to_string();
        assert!(error.starts_with(&backup.display().to_string()), "{error}");
        assert!(error.contains(&first.display().to_string()) && error.contains("same lineage"), "{error}");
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
        assert_eq!(state.address_of("ec2:vpc", "vpc-root"), Some("aws_vpc.main"));
        assert_eq!(state.address_of("ec2:vpc", "vpc-data"), None);
        assert_eq!(
            state.address_of("ec2:subnet", "subnet-k"),
            Some(r#"module.many["eu-west-1"].module.inner[0].aws_subnet.each["k"]"#)
        );
        // Module keys are stripped for the `removed` block, as for version 4 state.
        let plan = state.leave_plan(&pairs(&[("ec2:subnet", "subnet-k"), ("ec2:subnet", "subnet-l")]));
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
            ("aws_iam_role", json!({ "id": "prod-cluster", "name": "prod-cluster", "arn": role, "unique_id": "AROAEXAMPLE" }), "iam:role", role.into()),
            ("aws_iam_openid_connect_provider", json!({ "id": "arn:aws:iam::222222222222:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABCD", "arn": "arn:aws:iam::222222222222:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABCD" }), "iam:oidc-provider", "arn:aws:iam::222222222222:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABCD".into()),
            ("aws_kms_key", json!({ "id": "1234abcd-12ab", "key_id": "1234abcd-12ab", "arn": "arn:aws:kms:us-east-1:222222222222:key/1234abcd-12ab" }), "kms:key", "arn:aws:kms:us-east-1:222222222222:key/1234abcd-12ab".into()),
            ("aws_ecr_pull_through_cache_rule", json!({ "id": "ecr-public", "ecr_repository_prefix": "ecr-public", "registry_id": "222222222222", "upstream_registry_url": "public.ecr.aws" }), "ecr:pull-through-cache-rule", "ecr-public".into()),
            ("aws_ecr_repository_creation_template", json!({ "id": "ecr-public", "prefix": "ecr-public", "registry_id": "222222222222" }), "ecr:repository-creation-template", "ecr-public".into()),
            ("aws_ecr_registry_scanning_configuration", json!({ "id": "222222222222", "registry_id": "222222222222", "scan_type": "ENHANCED" }), "ecr:registry-scanning-configuration", "222222222222".into()),
            ("aws_ssoadmin_permission_set", json!({ "id": format!("{set},{instance}"), "arn": set, "instance_arn": instance, "name": "Admin" }), "sso:permission-set", set.into()),
            ("aws_ssoadmin_account_assignment", json!({ "id": format!("g-1,GROUP,222222222222,AWS_ACCOUNT,{set},{instance}"), "instance_arn": instance, "permission_set_arn": set, "principal_id": "g-1", "principal_type": "GROUP", "target_id": "222222222222", "target_type": "AWS_ACCOUNT" }), "sso:account-assignment", format!("{set}/222222222222/GROUP/g-1")),
            ("aws_identitystore_group", json!({ "id": "d-9067/g-1", "group_id": "g-1", "identity_store_id": "d-9067", "display_name": "Admins" }), "identitystore:group", "g-1".into()),
            ("aws_identitystore_user", json!({ "id": "d-9067/u-1", "user_id": "u-1", "identity_store_id": "d-9067", "user_name": "ana" }), "identitystore:user", "u-1".into()),
            ("aws_identitystore_group_membership", json!({ "id": "d-9067/m-1", "membership_id": "m-1", "group_id": "g-1", "member_id": "u-1", "identity_store_id": "d-9067" }), "identitystore:group-membership", "m-1".into()),
        ];
        for (tf_type, _, _) in TABLE {
            assert!(cases.iter().any(|(case, ..)| case == tf_type), "no fixture for {tf_type}");
        }
        assert_eq!(cases.len(), TABLE.len());

        let resources: Vec<Value> = cases
            .iter()
            .map(|(tf_type, attributes, _, _)| resource("", tf_type, "this", one(attributes.clone())))
            .collect();
        let state = load(&[state(json!(resources))]).unwrap();
        for (tf_type, _, kind, id) in &cases {
            assert_eq!(state.address_of(kind, id), Some(format!("{tf_type}.this").as_str()), "{kind} {id}");
        }
        // The other spellings: an IPv6 route, a prefix-list route, the provider's own id.
        assert_eq!(state.address_of("ec2:route", "rtb-0a1/"), None, "an empty destination is no id");
        let routes = load(&[self::state(json!([
            resource("", "aws_route", "v6", one(json!({ "route_table_id": "rtb-1", "destination_cidr_block": "", "destination_ipv6_cidr_block": "::/0" }))),
            resource("", "aws_route", "pl", one(json!({ "route_table_id": "rtb-1", "destination_prefix_list_id": "pl-0a1" }))),
        ]))])
        .unwrap();
        assert_eq!(routes.address_of("ec2:route", "rtb-1/::/0"), Some("aws_route.v6"));
        assert_eq!(routes.address_of("ec2:route", "rtb-1/pl-0a1"), Some("aws_route.pl"));
    }

    #[test]
    fn unmapped_aws_types_are_listed_without_identifier() {
        let state = load(&[state(json!([
            resource("", "aws_db_instance", "main", one(json!({ "id": "db-ABC", "arn": "arn:aws:rds:us-east-1:1:db:main" }))),
            vpc("", "main", "vpc-1"),
            resource("", "aws_subnet", "broken", one(json!({ "cidr_block": "10.0.0.0/24" }))),
        ]))])
        .unwrap();
        let plan = state.leave_plan(&[]);
        let staying: Vec<_> = plan.files[0]
            .staying
            .iter()
            .map(|staying| (staying.address.as_str(), staying.kind.as_deref(), staying.id.as_deref()))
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
        assert!(text.contains("aws_subnet.broken  # ec2:subnet, no identifier in the state\n"), "{text}");
        assert!(!text.contains("db-ABC") && !text.contains("arn:aws:rds"), "{text}");
    }

    #[test]
    fn leave_plan_removes_whole_resources_and_whole_modules() {
        let subnets = |ids: [&str; 2]| {
            json!([
                { "index_key": "a", "attributes": { "id": ids[0] } },
                { "index_key": "b", "attributes": { "id": ids[1] } },
            ])
        };
        let mut random = resource("module.mixed", "random_id", "suffix", one(json!({ "id": "x" })));
        random["provider"] = json!(r#"provider["registry.terraform.io/hashicorp/random"]"#);
        let path = state(json!([
            vpc("", "main", "vpc-root"),
            resource("", "aws_subnet", "whole", subnets(["subnet-w1", "subnet-w2"])),
            resource("", "aws_subnet", "partial", subnets(["subnet-p1", "subnet-p2"])),
            // module.net: every instance of the module and of the module inside it is adopted.
            vpc(r#"module.net["use1"]"#, "this", "vpc-net-1"),
            vpc(r#"module.net["euw1"]"#, "this", "vpc-net-2"),
            resource(r#"module.net["use1"].module.subnets"#, "aws_subnet", "this", subnets(["subnet-n1", "subnet-n2"])),
            // module.outer is not wholly adopted, the module inside it is.
            vpc("module.outer", "kept", "vpc-outer"),
            vpc("module.outer.module.inner", "this", "vpc-inner"),
            // module.mixed: its only AWS resource is adopted, its random_id cannot be.
            vpc("module.mixed", "this", "vpc-mixed"),
            random,
            resource("", "aws_db_instance", "main", one(json!({ "id": "db-1" }))),
        ]));
        let state = load(&[path.clone()]).unwrap();
        let plan = state.leave_plan(&pairs(&[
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
            ("ec2:vpc", "vpc-root"),          // named twice: counted once
            ("ec2:vpc", "vpc-somewhere-else"), // not in this state
        ]));
        let file = &plan.files[0];
        assert_eq!(plan.not_in_state, 1);
        assert!(plan.ambiguous.is_empty());
        assert_eq!(file.handed, 10);
        assert_eq!(
            file.removed,
            ["aws_vpc.main", "aws_subnet.whole", "module.net", "module.outer.module.inner", "module.mixed.aws_vpc.this"]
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
        let staying: Vec<&str> = file.staying.iter().map(|staying| staying.address.as_str()).collect();
        assert_eq!(staying, [r#"aws_subnet.partial["a"]"#, "module.outer.aws_vpc.kept", "aws_db_instance.main"]);
        assert_eq!(file.other_providers, 1);

        let text = plan.markdown();
        assert!(text.contains(&format!("## {}\n", path.display())), "{text}");
        assert!(text.contains("10 handed to Hops, 3 AWS resources stay in Terraform, 1 resources of other providers."), "{text}");
        assert!(
            text.contains("removed {\n  from = module.net\n\n  lifecycle {\n    destroy = false\n  }\n}\n"),
            "{text}"
        );
        assert_eq!(text.matches("removed {").count(), 5);
        assert!(!text.contains("from = aws_subnet.partial"), "{text}");
        assert!(text.contains("terraform state rm -dry-run \\\n  'aws_subnet.partial[\"b\"]'\nterraform state rm \\\n  'aws_subnet.partial[\"b\"]'\n"), "{text}");
        assert!(text.contains("  'aws_vpc.main' \\\n  'aws_subnet.whole[\"a\"]' \\\n"), "{text}");
        assert!(text.contains("1 adopted resources are in none of the given state files"), "{text}");
        assert!(text.contains("aws_db_instance.main\n"), "{text}");
    }

    #[test]
    fn state_rm_arguments_survive_a_shell() {
        assert_eq!(shell_quoted(r#"aws_subnet.each["it's"]"#), r#"'aws_subnet.each["it'\''s"]'"#);
        assert_eq!(shell_quoted(r#"aws_subnet.each["$HOME `id`"]"#), r#"'aws_subnet.each["$HOME `id`"]'"#);
    }

    #[test]
    fn an_id_in_two_states_is_reported_not_guessed() {
        let (first, second) = (state(json!([vpc("", "main", "vpc-1")])), state(json!([vpc("module.copy", "this", "vpc-1")])));
        let state = load(&[first.clone(), second.clone()]).unwrap();
        assert_eq!(state.address_of("ec2:vpc", "vpc-1"), None);

        let plan = state.leave_plan(&pairs(&[("ec2:vpc", "vpc-1")]));
        assert_eq!(plan.ambiguous.len(), 1);
        assert_eq!(
            plan.ambiguous[0].candidates,
            [
                format!("aws_vpc.main in {}", first.display()),
                format!("module.copy.aws_vpc.this in {}", second.display())
            ]
        );
        assert!(plan.files.iter().all(|file| file.handed == 0 && file.removed.is_empty() && file.state_rm.is_empty()));
        assert!(plan.files.iter().all(|file| file.staying.len() == 1), "still listed as staying");
        let text = plan.markdown();
        assert!(text.contains("## Not handed over: more than one Terraform address"), "{text}");
        assert!(!text.contains("removed {") && !text.contains("terraform state rm \\"), "{text}");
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
            Resource::new("ecr:pull-through-cache-rule", "ecr-public").in_account(account).in_region(region)
        };
        assert_eq!(state.address_of("ecr:pull-through-cache-rule", "ecr-public"), None, "three rules share the prefix");
        assert_eq!(
            state.address_of_resource(&live("222222222222", "eu-west-1")),
            Some("aws_ecr_pull_through_cache_rule.euw1")
        );
        assert_eq!(
            state.address_of_resource(&live("333333333333", "us-east-1")),
            Some("aws_ecr_pull_through_cache_rule.other")
        );
        assert_eq!(state.address_of_resource(&live("444444444444", "us-east-1")), None, "another account's rule");

        let plan = state.leave_plan_for(&[live("222222222222", "us-east-1"), live("222222222222", "eu-west-1")]);
        assert_eq!(
            plan.files[0].removed,
            ["aws_ecr_pull_through_cache_rule.use1", "aws_ecr_pull_through_cache_rule.euw1"]
        );
        assert_eq!(plan.files[0].staying.len(), 1);

        // AWS provider before 6: the state does not say which region.
        let old = load(&[self::state(json!([rule("a", "222222222222", None), rule("b", "222222222222", None)]))]).unwrap();
        assert_eq!(old.address_of_resource(&live("222222222222", "us-east-1")), None);
        assert_eq!(old.leave_plan_for(&[live("222222222222", "us-east-1")]).ambiguous.len(), 1);

        // Account and region never rule out a globally unique id.
        let vpcs = load(&[self::state(json!([vpc("", "main", "vpc-1")]))]).unwrap();
        let shared = Resource::new("ec2:vpc", "vpc-1").in_account("999999999999").in_region("ap-south-1");
        assert_eq!(vpcs.address_of_resource(&shared), Some("aws_vpc.main"));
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
        assert_eq!(state.address_of("ec2:nat-gateway", "nat-old"), Some("aws_nat_gateway.this"));
        let plan = state.leave_plan(&pairs(&[("ec2:nat-gateway", "nat-new")]));
        let file = &plan.files[0];
        // The older object was not adopted, so the resource is not handed over whole.
        assert!(file.removed.is_empty());
        assert_eq!(file.state_rm, ["aws_nat_gateway.this"]);
        assert_eq!(file.deposed, ["aws_nat_gateway.this"]);
        assert!(plan.markdown().contains("### Finish a pending replace first"));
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

        for adopted in [
            pairs(&[]),
            pairs(&[("ec2:vpc", "vpc-1"), ("iam:role", "arn:aws:iam::222222222222:role/ci")]),
        ] {
            let plan = state.leave_plan(&adopted);
            clean("Debug of LeavePlan", &format!("{plan:?}"));
            clean("the leave plan", &plan.markdown());
        }
        // What is kept is what the table names.
        assert_eq!(state.address_of("ec2:vpc", "vpc-1"), Some("aws_vpc.main"));
        assert_eq!(state.address_of("iam:role", "arn:aws:iam::222222222222:role/ci"), Some("aws_iam_role.ci"));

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
        for text in [cut, &broken, &old, &misplaced, &wrong_key, &shown, &not_state, SECRETS[1]] {
            let error = load(&[file(text)]).expect_err("should be refused");
            clean("an error", &error.to_string());
            clean("Debug of an error", &format!("{error:?}"));
        }
    }
}
