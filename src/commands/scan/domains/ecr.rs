//! ECR pull-through caches, mapped onto `ECRRegistryCache` XRs
//! (`xrs/aws/ecr-registry-cache`).
//!
//! **Needs the unreleased package**: branch `feat/scan-import-shapes` of
//! `xrs/aws/ecr-registry-cache` (commit b6d1ce1). Every XR written here depends
//! on it: only that package puts the external name on rules and on the
//! scanning configuration, which is how an observe-only resource finds the
//! live one. The XRs also use what it adds to the XRD
//! (`enhancedScanning.rules` and `.defaultRule`,
//! `repositoryCreationTemplate.appliedFor`, `repositoryCreationTemplates`) and
//! rely on it quoting every value it writes into YAML, so a prefix of `2024`
//! or a scan filter of `*` arrives as that text.
//!
//! How one `ECRRegistryCache` relates to live ECR, from that package's
//! templates:
//! - One XR is one private registry: one account and region. It holds every
//!   pull-through cache rule of that registry in `spec.rules`.
//! - Each rule renders one `PullThroughCacheRule`: `region`, the prefix, the
//!   upstream URL and, when set, `credentialArn`, `customRoleArn` and
//!   `upstreamRepositoryPrefix`. The live prefix goes into
//!   `ecrRepositoryPrefix` as it is (the XRD puts no pattern on it) and from
//!   there into `forProvider`, the external name and the template's `prefix`.
//!   Only the rule's `name` has to be a lowercase label of at most 40
//!   characters; it is a key for the composed resources and never reaches
//!   AWS. So `team/cache` and `ROOT` are named `team-cache` and `root`, and
//!   the `forProvider.ecrRepositoryPrefix` override is not needed (it would
//!   write the key a second time into the rendered rule).
//! - A rule with `repositoryCreationTemplate.enabled` also renders one
//!   `RepositoryCreationTemplate` for the rule's own prefix, with `appliedFor`
//!   and `resourceTags` always set and the other fields only when given.
//! - A template whose prefix no rule has (the catch-all `ROOT`, one for a
//!   namespace below a rule's prefix, one for repositories made by a push or
//!   by replication) is an entry of `repositoryCreationTemplates`, which
//!   renders the same way. Its `name` is a key like a rule's.
//! - `enhancedScanning.enabled` renders the registry's
//!   `RegistryScanningConfiguration` as `ENHANCED`, with one scanning rule per
//!   entry of `enhancedScanning.rules`. That form is always the one written
//!   here: left empty, the package makes a rule of its own from the prefixes,
//!   unless `defaultRule` is false. That is how a registry with no scanning
//!   rule is written.
//! - Nothing else is rendered: no registry policy, no replication, no
//!   repositories, no secrets. So none of those are read here.
//! - Tags: the templates put no AWS tags on anything. `spec.tags` and the
//!   package's own default tags are computed and then not used (rules and the
//!   scanning configuration cannot be tagged), and a template's `resourceTags`
//!   are exactly what the spec says, `{}` when it says nothing. The
//!   `hops.ops.com.ai/*` pairs are Kubernetes labels. So a registry Hops never
//!   touched imports without a tag change.
//! - Credential secrets: a rule carries only the ARN of its Secrets Manager
//!   secret (`credentialArn`). The composition neither creates nor manages the
//!   secret, so the import does nothing about it: the ARN is copied into the
//!   spec, and the secret itself is never read, described or written.
//! - External names are set by the package, not by the spec: a rule's is its
//!   prefix, the scanning configuration's is the account id. A template has
//!   none: the provider takes its `prefix` for the id (see
//!   `verify/live/ecr.rs`).
//!
//! What still does not fit:
//! - A template or scanning configuration of a registry without a rule, or
//!   none of whose rules fits: an XR needs one. The XRD has `rules` among its
//!   required fields, with at least one (`definition.yaml:329` and `:144`);
//!   without those two lines an empty list would do, for what is stated here
//!   for the other two takes nothing from a rule.
//! - Enhanced scanning with a rule that has no repository filter: the XRD
//!   wants at least one filter in each.
//! - Values outside the XRD's enums (a scan frequency, tag mutability, filter
//!   type or `appliedFor` scenario it does not list).
//! - Basic scanning is out of scope, as before: the package renders a scanning
//!   configuration only for `enhancedScanning.enabled` and always as
//!   `ENHANCED`. An XR without it renders none and leaves the registry's
//!   configuration alone. A registry that has nothing but basic scanning
//!   without a rule is as AWS gives it to every account, and has no entry.
//!
//! Assumptions:
//! - The AWS CLI returns complete lists (it pages by itself).
//! - An answer of `{}` (what a reader gives that has nothing recorded for a
//!   call) is read as "no rules" and "no templates", the same as an empty
//!   list. For the scanning configuration it is not an answer: every registry
//!   has one, so that read is reported as unread.
//! - When the templates or the scanning configuration cannot be read, the XR
//!   leaves them out and so renders neither. The rules are still imported and
//!   the failed read is reported as unread.

use super::Scope;
use crate::commands::scan::aws::{AwsCall, AwsError, MemoryAws};
use crate::commands::scan::core::{
    dns_label, observe_only, Ctx, Manifest, MapCtx, Names, Resource,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

pub const SCANNED: bool = true;

pub const OPERATIONS: &[(&str, &str)] = &[
    ("ecr", "describe-pull-through-cache-rules"),
    ("ecr", "describe-repository-creation-templates"),
    ("ecr", "get-registry-scanning-configuration"),
];

const RULE: &str = "ecr:pull-through-cache-rule";
const TEMPLATE: &str = "ecr:repository-creation-template";
const SCANNING: &str = "ecr:registry-scanning-configuration";
const FOR_CACHE: &str = "PULL_THROUGH_CACHE";
/// What the XRD lets a repository creation template apply to.
const SCENARIOS: [&str; 3] = [FOR_CACHE, "REPLICATION", "CREATE_ON_PUSH"];

/// Registries (one account and region) that anything was ever set up in.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Inventory {
    pub registries: Vec<Registry>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Registry {
    pub account: String,
    pub region: String,
    /// Sorted by prefix.
    pub rules: Vec<Rule>,
    /// Every repository creation template of the registry.
    pub templates: Vec<Template>,
    /// `None` when it could not be read.
    pub scanning: Option<Scanning>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Rule {
    pub prefix: String,
    /// AWS's own name for the upstream (`docker-hub`, `ecr`, ...). Not part of
    /// the XR: the provider takes only the URL.
    pub upstream_registry: String,
    pub upstream_registry_url: String,
    /// The ARN only. The secret is never read.
    pub credential_arn: Option<String>,
    pub custom_role_arn: Option<String>,
    pub upstream_repository_prefix: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Template {
    pub prefix: String,
    pub applied_for: Vec<String>,
    pub description: Option<String>,
    pub custom_role_arn: Option<String>,
    pub encryption_type: Option<String>,
    pub kms_key: Option<String>,
    pub image_tag_mutability: Option<String>,
    pub exclusion_filters: Vec<Filter>,
    pub lifecycle_policy: Option<String>,
    pub repository_policy: Option<String>,
    pub resource_tags: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Scanning {
    pub scan_type: String,
    pub rules: Vec<ScanRule>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ScanRule {
    pub frequency: String,
    pub filters: Vec<Filter>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Filter {
    pub filter: String,
    pub filter_type: String,
}

fn text(value: &Value, key: &str) -> String {
    value[key].as_str().unwrap_or_default().to_string()
}

/// A string that is there and not empty. The templates leave out empty values.
fn optional(value: &Value, key: &str) -> Option<String> {
    value[key]
        .as_str()
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

fn items<'v>(value: &'v Value, key: &str) -> &'v [Value] {
    value[key].as_array().map(Vec::as_slice).unwrap_or(&[])
}

fn filters(value: &Value, key: &str) -> Vec<Filter> {
    items(value, key)
        .iter()
        .map(|filter| Filter {
            filter: text(filter, "filter"),
            filter_type: text(filter, "filterType"),
        })
        .collect()
}

pub fn collect(ctx: &Ctx, scope: &Scope) -> Inventory {
    let registries = ctx.for_each_region(scope.accounts(), registry);
    Inventory {
        registries: registries.into_iter().flatten().collect(),
    }
}

/// The registry of one account in one region. `None` when there is nothing in
/// it but what AWS puts there, or its rules could not be read (noted as
/// unread).
fn registry(ctx: &Ctx, account: &str, region: &str) -> Option<Registry> {
    let call = |operation: &str| {
        AwsCall::new("ecr", operation)
            .account(account)
            .region(region)
    };

    let answer = ctx.read(call("describe-pull-through-cache-rules"))?;
    let mut rules: Vec<Rule> = items(&answer, "pullThroughCacheRules")
        .iter()
        .map(|rule| Rule {
            prefix: text(rule, "ecrRepositoryPrefix"),
            upstream_registry: text(rule, "upstreamRegistry"),
            upstream_registry_url: text(rule, "upstreamRegistryUrl"),
            credential_arn: optional(rule, "credentialArn"),
            custom_role_arn: optional(rule, "customRoleArn"),
            upstream_repository_prefix: optional(rule, "upstreamRepositoryPrefix"),
        })
        .collect();
    rules.sort_by(|a, b| a.prefix.cmp(&b.prefix));

    let answer = ctx.read(call("describe-repository-creation-templates"));
    let templates: Vec<Template> = answer
        .iter()
        .flat_map(|answer| items(answer, "repositoryCreationTemplates"))
        .map(|template| Template {
            prefix: text(template, "prefix"),
            applied_for: items(template, "appliedFor")
                .iter()
                .filter_map(|feature| feature.as_str().map(str::to_string))
                .collect(),
            description: optional(template, "description"),
            custom_role_arn: optional(template, "customRoleArn"),
            encryption_type: optional(&template["encryptionConfiguration"], "encryptionType"),
            kms_key: optional(&template["encryptionConfiguration"], "kmsKey"),
            image_tag_mutability: optional(template, "imageTagMutability"),
            exclusion_filters: filters(template, "imageTagMutabilityExclusionFilters"),
            lifecycle_policy: optional(template, "lifecyclePolicy"),
            repository_policy: optional(template, "repositoryPolicy"),
            resource_tags: items(template, "resourceTags")
                .iter()
                .map(|tag| (text(tag, "Key"), text(tag, "Value")))
                .collect(),
        })
        .collect();

    let scanning_call = call("get-registry-scanning-configuration");
    let scanning = ctx.read(scanning_call.clone()).and_then(|answer| {
        let configuration = &answer["scanningConfiguration"];
        let Some(scan_type) = optional(configuration, "scanType") else {
            // Not an answer this code understands: unread, not "basic".
            ctx.note_unread(
                &scanning_call,
                &AwsError::new(
                    "UnexpectedAnswer",
                    "the answer has no scanningConfiguration.scanType",
                ),
            );
            return None;
        };
        Some(Scanning {
            scan_type,
            rules: items(configuration, "rules")
                .iter()
                .map(|rule| ScanRule {
                    frequency: text(rule, "scanFrequency"),
                    filters: filters(rule, "repositoryFilters"),
                })
                .collect(),
        })
    });

    // `registry_scanning_configuration.go:144-147` of the provider writes the
    // same two values to delete a configuration.
    let as_aws_gives_it =
        |scanning: &Scanning| scanning.scan_type == "BASIC" && scanning.rules.is_empty();
    if rules.is_empty() && templates.is_empty() && scanning.as_ref().is_none_or(as_aws_gives_it) {
        return None;
    }
    Some(Registry {
        account: account.to_string(),
        region: region.to_string(),
        rules,
        templates,
        scanning,
    })
}

/// Whether a rule or template (`kind`) can be named after its prefix. Not a
/// shape ECR has when it cannot, but one an answer could hold.
fn namable(prefix: &str, kind: &str) -> Result<(), String> {
    match dns_label(prefix) {
        Some(_) => Ok(()),
        None => Err(format!("AWS reports its prefix as \"{prefix}\", which has no letter or digit to name the {kind} by")),
    }
}

/// The `name` of a rule or template. It only keys the composed resources; the
/// prefix is what reaches AWS. The XRD allows a name 40 characters: 30 of the
/// prefix leave room for the 7 a clash adds.
fn key(names: &mut Names, prefix: &str, kind: &str) -> String {
    let preferred: String = prefix.chars().take(30).collect();
    names.assign(prefix, &preferred, kind)
}

/// The `spec.rules` entry that renders to exactly this rule.
fn rule_spec(rule: &Rule, names: &mut Names) -> Result<Map<String, Value>, String> {
    namable(&rule.prefix, "rule")?;
    // As odd an answer: the XRD wants this too.
    if rule.upstream_registry_url.is_empty() {
        return Err("AWS reports no upstream registry URL for it".to_string());
    }
    let mut spec = Map::new();
    spec.insert("name".to_string(), json!(key(names, &rule.prefix, "rule")));
    spec.insert("ecrRepositoryPrefix".to_string(), json!(rule.prefix));
    spec.insert(
        "upstreamRegistryUrl".to_string(),
        json!(rule.upstream_registry_url),
    );
    for (key, value) in [
        ("credentialArn", &rule.credential_arn),
        ("customRoleArn", &rule.custom_role_arn),
        ("upstreamRepositoryPrefix", &rule.upstream_repository_prefix),
    ] {
        if let Some(value) = value {
            spec.insert(key.to_string(), json!(value));
        }
    }
    Ok(spec)
}

/// What renders to exactly this template, in a rule's
/// `repositoryCreationTemplate` (besides `enabled`) or in an entry of
/// `repositoryCreationTemplates` (besides its name and prefix). Every value
/// AWS reports is set, so no default applies.
fn template_spec(template: &Template) -> Result<Map<String, Value>, String> {
    if template.applied_for.is_empty() {
        return Err(
            "AWS reports nothing it applies to; an ECRRegistryCache would make it apply to pull-through caches"
                .to_string(),
        );
    }
    if let Some(other) = template
        .applied_for
        .iter()
        .find(|scenario| !SCENARIOS.contains(&scenario.as_str()))
    {
        return Err(format!(
            "it applies to {other}, which is not one of the scenarios an ECRRegistryCache offers ({})",
            SCENARIOS.join(", ")
        ));
    }
    let mut spec = Map::new();
    spec.insert("appliedFor".to_string(), json!(template.applied_for));
    if let Some(mutability) = &template.image_tag_mutability {
        const KNOWN: [&str; 4] = [
            "MUTABLE",
            "IMMUTABLE",
            "IMMUTABLE_WITH_EXCLUSION",
            "MUTABLE_WITH_EXCLUSION",
        ];
        if !KNOWN.contains(&mutability.as_str()) {
            return Err(format!(
                "image tag mutability {mutability} is not one an ECRRegistryCache offers"
            ));
        }
        spec.insert("imageTagMutability".to_string(), json!(mutability));
    }
    if let Some(filter) = template
        .exclusion_filters
        .iter()
        .find(|filter| filter.filter_type != "WILDCARD")
    {
        return Err(format!(
            "its tag mutability exclusion filter \"{}\" is of type {}; an ECRRegistryCache only has WILDCARD filters",
            filter.filter, filter.filter_type
        ));
    }
    if !template.exclusion_filters.is_empty() {
        spec.insert(
            "imageTagMutabilityExclusionFilter".to_string(),
            template.exclusion_filters.iter().map(filter_spec).collect(),
        );
    }
    if let Some(encryption_type) = &template.encryption_type {
        let mut encryption = Map::new();
        encryption.insert("encryptionType".to_string(), json!(encryption_type));
        if let Some(key) = &template.kms_key {
            encryption.insert("kmsKey".to_string(), json!(key));
        }
        spec.insert("encryptionConfiguration".to_string(), json!([encryption]));
    }
    for (key, value) in [
        ("customRoleArn", &template.custom_role_arn),
        ("description", &template.description),
        ("lifecyclePolicy", &template.lifecycle_policy),
        ("repositoryPolicy", &template.repository_policy),
    ] {
        if let Some(value) = value {
            spec.insert(key.to_string(), json!(value));
        }
    }
    if !template.resource_tags.is_empty() {
        spec.insert("resourceTags".to_string(), json!(template.resource_tags));
    }
    Ok(spec)
}

fn filter_spec(filter: &Filter) -> Value {
    json!({ "filter": filter.filter, "filterType": filter.filter_type })
}

/// The `spec.enhancedScanning` that renders to exactly this configuration:
/// one entry of `rules` per live scanning rule, in the live order, or that
/// there is none. Only called for scan type `ENHANCED`.
fn scanning_spec(scanning: &Scanning) -> Result<Value, String> {
    // Empty `rules` alone would make one that scans every pull-through cache prefix.
    if scanning.rules.is_empty() {
        return Ok(json!({ "enabled": true, "defaultRule": false }));
    }
    let mut rules = Vec::new();
    for rule in &scanning.rules {
        if !["CONTINUOUS_SCAN", "SCAN_ON_PUSH"].contains(&rule.frequency.as_str()) {
            return Err(format!(
                "scan frequency {} is not one an ECRRegistryCache offers (CONTINUOUS_SCAN or SCAN_ON_PUSH)",
                rule.frequency
            ));
        }
        if rule.filters.is_empty() {
            return Err(format!(
                "its {} scanning rule has no repository filter; an ECRRegistryCache needs at least one in every scanning rule",
                rule.frequency
            ));
        }
        if let Some(filter) = rule
            .filters
            .iter()
            .find(|filter| filter.filter_type != "WILDCARD")
        {
            return Err(format!(
                "its repository filter \"{}\" is of type {}; an ECRRegistryCache only has WILDCARD filters",
                filter.filter, filter.filter_type
            ));
        }
        rules.push(json!({
            "scanFrequency": rule.frequency,
            "repositoryFilters": rule.filters.iter().map(filter_spec).collect::<Vec<_>>(),
        }));
    }
    Ok(json!({ "enabled": true, "rules": rules }))
}

pub fn map(inventory: &super::Inventory, out: &mut MapCtx) {
    let mut xr_names = Names::default();
    for registry in &inventory.ecr.registries {
        map_registry(registry, &mut xr_names, out);
    }
}

fn map_registry(registry: &Registry, xr_names: &mut Names, out: &mut MapCtx) {
    let at = |kind: &str, id: &str| {
        Resource::new(kind, id)
            .in_account(&registry.account)
            .in_region(&registry.region)
    };
    let provider_config = out.provider_config_for(&registry.account);

    // The management account has no Foundation account name, and neither has
    // a lone account outside any organization.
    let account_name = match out.accounts.get(&registry.account) {
        Some(name) => name.to_string(),
        None if out.management_account.as_deref() == Some(registry.account.as_str()) => {
            "management".to_string()
        }
        None => registry.account.clone(),
    };
    // The package puts the XR name into a label value: 63 characters at most.
    let room = 63usize.saturating_sub(registry.region.len() + 1);
    let shortened: String = account_name.chars().take(room).collect();
    let name = xr_names.assign(
        &format!("{}/{}", registry.account, registry.region),
        &format!("{}-{}", shortened.trim_end_matches('-'), registry.region),
        "registry-cache",
    );
    let xr = format!("ECRRegistryCache/{name}");

    // (prefix, spec) of the rules that fit.
    let mut rules: Vec<(&str, Map<String, Value>)> = Vec::new();
    let mut rule_names = Names::default();
    for rule in &registry.rules {
        let resource = at(RULE, &rule.prefix).named(&rule.upstream_registry_url);
        if provider_config.is_none() {
            out.ledger.misfit(
                resource,
                "its account is not one of the Foundation's accounts, so nothing generated can reach it",
            );
            continue;
        }
        match rule_spec(rule, &mut rule_names) {
            Ok(spec) => {
                out.ledger.adopted(resource, &xr, "spec.rules");
                rules.push((&rule.prefix, spec));
            }
            Err(reason) => out.ledger.misfit(resource, reason),
        }
    }

    let no_xr = if registry.rules.is_empty() {
        "this registry has no pull-through cache rule, and an ECRRegistryCache needs one (its XRD requires `rules`, with at least one)"
    } else {
        "none of this registry's pull-through cache rules fit, so there is no ECRRegistryCache to hold it"
    };
    // Templates of prefixes that have no rule.
    let mut templates = Vec::new();
    let mut template_names = Names::default();
    for template in &registry.templates {
        let resource = at(TEMPLATE, &template.prefix);
        if let Some((_, rule)) = rules
            .iter_mut()
            .find(|(prefix, _)| *prefix == template.prefix)
        {
            match template_spec(template) {
                Ok(fields) => {
                    let mut spec = Map::from_iter([("enabled".to_string(), json!(true))]);
                    spec.extend(fields);
                    rule.insert(
                        "repositoryCreationTemplate".to_string(),
                        Value::Object(spec),
                    );
                    out.ledger
                        .adopted(resource, &xr, "spec.rules.repositoryCreationTemplate");
                }
                Err(reason) => out.ledger.misfit(resource, reason),
            }
        } else if registry
            .rules
            .iter()
            .any(|rule| rule.prefix == template.prefix)
        {
            out.ledger
                .misfit(resource, "its pull-through cache rule does not fit");
        } else if rules.is_empty() {
            out.ledger.misfit(resource, no_xr);
        } else {
            match namable(&template.prefix, "template").and_then(|()| template_spec(template)) {
                Ok(fields) => {
                    let mut spec = Map::from_iter([
                        (
                            "name".to_string(),
                            json!(key(&mut template_names, &template.prefix, "template")),
                        ),
                        ("prefix".to_string(), json!(template.prefix)),
                    ]);
                    spec.extend(fields);
                    templates.push(Value::Object(spec));
                    out.ledger
                        .adopted(resource, &xr, "spec.repositoryCreationTemplates");
                }
                Err(reason) => out.ledger.misfit(resource, reason),
            }
        }
    }

    let mut enhanced_scanning = None;
    if let Some(scanning) = &registry.scanning {
        let resource = at(SCANNING, &registry.account);
        if scanning.scan_type != "ENHANCED" {
            out.ledger.out_of_scope(
                resource,
                format!(
                    "scan type is {}; an ECRRegistryCache only manages enhanced scanning and leaves this configuration alone",
                    scanning.scan_type
                ),
            );
        } else if rules.is_empty() {
            out.ledger.misfit(resource, no_xr);
        } else {
            match scanning_spec(scanning) {
                Ok(spec) => {
                    out.ledger.adopted(resource, &xr, "spec.enhancedScanning");
                    enhanced_scanning = Some(spec);
                }
                Err(reason) => out.ledger.misfit(resource, reason),
            }
        }
    }

    let Some(provider_config) = provider_config else {
        return;
    };
    if rules.is_empty() {
        return;
    }
    let mut spec = Map::new();
    spec.insert("accountId".to_string(), json!(registry.account));
    spec.insert("region".to_string(), json!(registry.region));
    spec.insert(
        "providerConfigRef".to_string(),
        json!({ "name": provider_config, "kind": "ProviderConfig" }),
    );
    spec.insert("managementPolicies".to_string(), observe_only());
    spec.insert(
        "rules".to_string(),
        rules
            .into_iter()
            .map(|(_, rule)| Value::Object(rule))
            .collect(),
    );
    if !templates.is_empty() {
        spec.insert(
            "repositoryCreationTemplates".to_string(),
            Value::Array(templates),
        );
    }
    if let Some(enhanced_scanning) = enhanced_scanning {
        spec.insert("enhancedScanning".to_string(), enhanced_scanning);
    }
    out.manifests.push(Manifest {
        path: format!(
            "registry-caches/{account_name}/{}/{name}.yaml",
            registry.region
        ),
        document: json!({
            "apiVersion": "aws.hops.ops.com.ai/v1alpha1",
            "kind": "ECRRegistryCache",
            "metadata": { "name": name, "namespace": out.namespace },
            "spec": Value::Object(spec),
        }),
    });
}

/// Accounts of `synth::acme()` a scan looks inside (every active one).
const DEMO_ACCOUNTS: &[&str] = &[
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

fn answer(aws: &mut MemoryAws, account: &str, region: &str, operation: &str, response: Value) {
    aws.answer(
        AwsCall::new("ecr", operation)
            .account(account)
            .region(region),
        response,
    );
}

/// One registry's three answers.
fn demo_registry(
    aws: &mut MemoryAws,
    account: &str,
    region: &str,
    rules: Value,
    templates: Value,
    scanning: Value,
) {
    answer(
        aws,
        account,
        region,
        "describe-pull-through-cache-rules",
        json!({ "pullThroughCacheRules": rules }),
    );
    answer(
        aws,
        account,
        region,
        "describe-repository-creation-templates",
        json!({ "registryId": account, "repositoryCreationTemplates": templates }),
    );
    answer(
        aws,
        account,
        region,
        "get-registry-scanning-configuration",
        json!({ "registryId": account, "scanningConfiguration": scanning }),
    );
}

/// Made-up pull-through caches for `synth::acme()`. In Shared Services: a
/// registry with a prefix that reads as a number, a template shared with
/// replication, two for prefixes without a rule (the catch-all `ROOT` one of
/// them) and two scanning rules (one filtering on `*`), and a second region
/// with an ECR-to-ECR rule, a prefix that is not a Kubernetes name, whose
/// template sets every field a template has, and enhanced scanning with no
/// rule. What does not fit: a rule in an account outside the Foundation, and a
/// template and enhanced scanning in a registry of Data Prod without a rule.
pub fn demo(aws: &mut MemoryAws) {
    for account in DEMO_ACCOUNTS {
        for region in crate::commands::scan::synth::DEMO_REGIONS {
            demo_registry(
                aws,
                account,
                region,
                json!([]),
                json!([]),
                json!({ "scanType": "BASIC", "rules": [] }),
            );
        }
    }
    demo_registry(
        aws,
        "777777777777",
        "us-east-1",
        json!([]),
        json!([{
            "prefix": "data",
            "encryptionConfiguration": { "encryptionType": "AES256" },
            "resourceTags": [],
            "imageTagMutability": "IMMUTABLE",
            "appliedFor": ["CREATE_ON_PUSH"],
            "createdAt": "2025-03-09T16:00:00+00:00",
            "updatedAt": "2025-03-09T16:00:00+00:00",
        }]),
        json!({
            "scanType": "ENHANCED",
            "rules": [{ "scanFrequency": "SCAN_ON_PUSH", "repositoryFilters": [{ "filter": "*", "filterType": "WILDCARD" }] }],
        }),
    );

    let shared = "555555555555";
    let secret = |name: &str| {
        format!("arn:aws:secretsmanager:us-east-1:{shared}:secret:ecr-pullthroughcache/{name}")
    };
    demo_registry(
        aws,
        shared,
        "us-east-1",
        json!([
            {
                "ecrRepositoryPrefix": "ghcr",
                "upstreamRegistryUrl": "ghcr.io",
                "upstreamRegistry": "github-container-registry",
                "credentialArn": secret("ghcr-AbCdEf"),
                "registryId": shared,
                "createdAt": "2024-02-01T10:00:00+00:00",
                "updatedAt": "2024-02-01T10:00:00+00:00",
            },
            {
                "ecrRepositoryPrefix": "docker-hub",
                "upstreamRegistryUrl": "registry-1.docker.io",
                "upstreamRegistry": "docker-hub",
                "credentialArn": secret("docker-hub-GhIjKl"),
                "registryId": shared,
                "createdAt": "2024-02-01T10:05:00+00:00",
                "updatedAt": "2024-06-12T08:30:00+00:00",
            },
            {
                "ecrRepositoryPrefix": "ecr-public",
                "upstreamRegistryUrl": "public.ecr.aws",
                "upstreamRegistry": "ecr-public",
                "registryId": shared,
                "createdAt": "2023-11-20T09:00:00+00:00",
                "updatedAt": "2023-11-20T09:00:00+00:00",
            },
            {
                // Unquoted, YAML would read this prefix as a number.
                "ecrRepositoryPrefix": "2024",
                "upstreamRegistryUrl": "quay.io",
                "upstreamRegistry": "quay",
                "registryId": shared,
                "createdAt": "2024-01-03T14:00:00+00:00",
                "updatedAt": "2024-01-03T14:00:00+00:00",
            },
        ]),
        json!([
            {
                "prefix": "ghcr",
                "description": "Images cached from ghcr.io",
                "encryptionConfiguration": { "encryptionType": "AES256" },
                "resourceTags": [],
                "imageTagMutability": "MUTABLE",
                "lifecyclePolicy": "{\"rules\":[{\"rulePriority\":1,\"selection\":{\"tagStatus\":\"untagged\",\"countType\":\"sinceImagePushed\",\"countUnit\":\"days\",\"countNumber\":14},\"action\":{\"type\":\"expire\"}}]}",
                "appliedFor": ["PULL_THROUGH_CACHE"],
                "createdAt": "2024-02-01T10:10:00+00:00",
                "updatedAt": "2024-02-01T10:10:00+00:00",
            },
            {
                // Shared with replication.
                "prefix": "docker-hub",
                "encryptionConfiguration": { "encryptionType": "AES256" },
                "resourceTags": [],
                "imageTagMutability": "MUTABLE",
                "appliedFor": ["PULL_THROUGH_CACHE", "REPLICATION"],
                "createdAt": "2024-02-01T10:12:00+00:00",
                "updatedAt": "2024-02-01T10:12:00+00:00",
            },
            {
                // Nothing to do with pull-through caches.
                "prefix": "apps",
                "encryptionConfiguration": { "encryptionType": "AES256" },
                "resourceTags": [{ "Key": "team", "Value": "platform" }],
                "imageTagMutability": "IMMUTABLE",
                "appliedFor": ["CREATE_ON_PUSH"],
                "createdAt": "2025-03-09T16:00:00+00:00",
                "updatedAt": "2025-03-09T16:00:00+00:00",
            },
            {
                // The catch-all for every prefix without a template of its
                // own. No rule has the prefix ROOT.
                "prefix": "ROOT",
                "encryptionConfiguration": { "encryptionType": "AES256" },
                "resourceTags": [],
                "imageTagMutability": "MUTABLE",
                "appliedFor": ["PULL_THROUGH_CACHE"],
                "createdAt": "2024-02-01T10:15:00+00:00",
                "updatedAt": "2024-02-01T10:15:00+00:00",
            },
        ]),
        json!({
            "scanType": "ENHANCED",
            "rules": [
                {
                    "scanFrequency": "CONTINUOUS_SCAN",
                    "repositoryFilters": [
                        { "filter": "ghcr/*", "filterType": "WILDCARD" },
                        { "filter": "docker-hub/*", "filterType": "WILDCARD" },
                    ],
                },
                {
                    "scanFrequency": "SCAN_ON_PUSH",
                    "repositoryFilters": [{ "filter": "*", "filterType": "WILDCARD" }],
                },
            ],
        }),
    );

    // A second region of the same account: an ECR-to-ECR rule, a prefix that
    // needs another name in the XR, and enhanced scanning with no rule.
    demo_registry(
        aws,
        shared,
        "eu-west-1",
        json!([
            {
                "ecrRepositoryPrefix": "mirror",
                "upstreamRegistryUrl": format!("{shared}.dkr.ecr.us-east-1.amazonaws.com"),
                "upstreamRegistry": "ecr",
                "customRoleArn": format!("arn:aws:iam::{shared}:role/ecr-pull-through"),
                "upstreamRepositoryPrefix": "ROOT",
                "registryId": shared,
                "createdAt": "2025-05-02T11:00:00+00:00",
                "updatedAt": "2025-05-02T11:00:00+00:00",
            },
            {
                "ecrRepositoryPrefix": "mirrors/k8s.io",
                "upstreamRegistryUrl": "registry.k8s.io",
                "upstreamRegistry": "k8s",
                "registryId": shared,
                "createdAt": "2025-05-02T11:05:00+00:00",
                "updatedAt": "2025-05-02T11:05:00+00:00",
            },
        ]),
        json!([{
            // Every field a template can have, for a prefix whose rule has
            // another name in the XR.
            "prefix": "mirrors/k8s.io",
            "description": "Images cached from registry.k8s.io",
            "encryptionConfiguration": {
                "encryptionType": "KMS",
                "kmsKey": format!("arn:aws:kms:eu-west-1:{shared}:key/1f2e3d4c-0000-4000-8000-5b6a7988aabb"),
            },
            "resourceTags": [{ "Key": "team", "Value": "platform" }, { "Key": "source", "Value": "registry.k8s.io" }],
            "imageTagMutability": "IMMUTABLE_WITH_EXCLUSION",
            "imageTagMutabilityExclusionFilters": [{ "filterType": "WILDCARD", "filter": "latest" }],
            "repositoryPolicy": format!("{{\"Version\":\"2012-10-17\",\"Statement\":[{{\"Sid\":\"Pull\",\"Effect\":\"Allow\",\"Principal\":{{\"AWS\":\"arn:aws:iam::{shared}:root\"}},\"Action\":[\"ecr:BatchGetImage\",\"ecr:GetDownloadUrlForLayer\"]}}]}}"),
            "appliedFor": ["REPLICATION", "PULL_THROUGH_CACHE"],
            "customRoleArn": format!("arn:aws:iam::{shared}:role/ecr-repository-creation"),
            "createdAt": "2025-05-02T11:10:00+00:00",
            "updatedAt": "2025-05-02T11:10:00+00:00",
        }]),
        json!({ "scanType": "ENHANCED", "rules": [] }),
    );

    // Partner Lab is not in the Foundation (see `synth::acme`).
    demo_registry(
        aws,
        "151515151515",
        "us-east-1",
        json!([{
            "ecrRepositoryPrefix": "quay",
            "upstreamRegistryUrl": "quay.io",
            "upstreamRegistry": "quay",
            "registryId": "151515151515",
            "createdAt": "2022-08-15T07:45:00+00:00",
            "updatedAt": "2022-08-15T07:45:00+00:00",
        }]),
        json!([]),
        json!({ "scanType": "BASIC", "rules": [] }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scan::core::{Disposition, Entry};
    use crate::commands::scan::synth::{self, DEMO_REGIONS};
    use crate::commands::scan::{scan, ScanOptions, ScanResult};

    fn options() -> ScanOptions<'static> {
        ScanOptions {
            only: vec!["ecr".to_string()],
            name: "acme",
            namespace: "default",
            provider_config: "default",
            regions: DEMO_REGIONS
                .iter()
                .map(|region| region.to_string())
                .collect(),
        }
    }

    fn scan_demo() -> ScanResult {
        let mut aws = synth::acme();
        demo(&mut aws);
        scan(&aws, &options()).unwrap()
    }

    /// Maps one registry of an account with no organization around it.
    fn map_one(registry: Registry) -> MapCtx {
        let inventory = crate::commands::scan::domains::Inventory {
            ecr: Inventory {
                registries: vec![registry],
            },
            ..Default::default()
        };
        let mut out = MapCtx::new("acme", "default", "default");
        map(&inventory, &mut out);
        assert!(out.ledger.errors.is_empty(), "{:?}", out.ledger.errors);
        out
    }

    fn registry(rules: Vec<Rule>) -> Registry {
        Registry {
            account: "100000000001".to_string(),
            region: "us-east-1".to_string(),
            rules,
            ..Default::default()
        }
    }

    fn rule(prefix: &str, url: &str) -> Rule {
        Rule {
            prefix: prefix.to_string(),
            upstream_registry_url: url.to_string(),
            ..Default::default()
        }
    }

    fn template(prefix: &str, applied_for: &[&str]) -> Template {
        Template {
            prefix: prefix.to_string(),
            applied_for: applied_for
                .iter()
                .map(|feature| feature.to_string())
                .collect(),
            ..Default::default()
        }
    }

    fn enhanced(rules: &[(&str, &[&str])]) -> Option<Scanning> {
        Some(Scanning {
            scan_type: "ENHANCED".to_string(),
            rules: rules
                .iter()
                .map(|(frequency, filters)| ScanRule {
                    frequency: frequency.to_string(),
                    filters: filters
                        .iter()
                        .map(|filter| Filter {
                            filter: filter.to_string(),
                            filter_type: "WILDCARD".to_string(),
                        })
                        .collect(),
                })
                .collect(),
        })
    }

    fn entry<'e>(entries: &'e [Entry], kind: &str, id: &str, region: &str) -> &'e Disposition {
        &entries
            .iter()
            .find(|entry| {
                entry.resource.kind == kind
                    && entry.resource.id == id
                    && entry.resource.region.as_deref() == Some(region)
            })
            .unwrap_or_else(|| panic!("no ledger entry for {kind} {id} in {region}"))
            .disposition
    }

    fn assert_misfit(entries: &[Entry], kind: &str, id: &str, region: &str, fragment: &str) {
        match entry(entries, kind, id, region) {
            Disposition::Misfit { reason } => assert!(reason.contains(fragment), "{id}: {reason}"),
            other => panic!("{kind} {id} should be a misfit, got {other:?}"),
        }
    }

    fn ecr_manifests(result: &ScanResult) -> Vec<&Manifest> {
        result
            .manifests
            .iter()
            .filter(|manifest| manifest.document["kind"] == "ECRRegistryCache")
            .collect()
    }

    #[test]
    fn only_ecr_reads_are_registered() {
        assert!(OPERATIONS.iter().all(|(service, _)| *service == "ecr"));
    }

    #[test]
    fn demo_registry_maps_to_one_observe_only_xr_per_account_and_region() {
        let result = scan_demo();
        assert!(result.unread.is_empty(), "{:?}", result.unread);
        assert!(
            result.ledger.errors.is_empty(),
            "{:?}",
            result.ledger.errors
        );

        let manifests = ecr_manifests(&result);
        let paths: Vec<&str> = manifests
            .iter()
            .map(|manifest| manifest.path.as_str())
            .collect();
        assert_eq!(
            paths,
            [
                "registry-caches/shared-services/us-east-1/shared-services-us-east-1.yaml",
                "registry-caches/shared-services/eu-west-1/shared-services-eu-west-1.yaml",
            ]
        );

        assert_eq!(
            manifests[0].document,
            json!({
                "apiVersion": "aws.hops.ops.com.ai/v1alpha1",
                "kind": "ECRRegistryCache",
                "metadata": { "name": "shared-services-us-east-1", "namespace": "default" },
                "spec": {
                    "accountId": "555555555555",
                    "region": "us-east-1",
                    "providerConfigRef": { "name": "shared-services", "kind": "ProviderConfig" },
                    "managementPolicies": ["Observe"],
                    "enhancedScanning": {
                        "enabled": true,
                        "rules": [
                            {
                                "scanFrequency": "CONTINUOUS_SCAN",
                                "repositoryFilters": [
                                    { "filter": "ghcr/*", "filterType": "WILDCARD" },
                                    { "filter": "docker-hub/*", "filterType": "WILDCARD" },
                                ],
                            },
                            {
                                "scanFrequency": "SCAN_ON_PUSH",
                                "repositoryFilters": [{ "filter": "*", "filterType": "WILDCARD" }],
                            },
                        ],
                    },
                    "rules": [
                        {
                            "name": "2024",
                            "ecrRepositoryPrefix": "2024",
                            "upstreamRegistryUrl": "quay.io",
                        },
                        {
                            "name": "docker-hub",
                            "ecrRepositoryPrefix": "docker-hub",
                            "upstreamRegistryUrl": "registry-1.docker.io",
                            "credentialArn": "arn:aws:secretsmanager:us-east-1:555555555555:secret:ecr-pullthroughcache/docker-hub-GhIjKl",
                            "repositoryCreationTemplate": {
                                "enabled": true,
                                "appliedFor": ["PULL_THROUGH_CACHE", "REPLICATION"],
                                "imageTagMutability": "MUTABLE",
                                "encryptionConfiguration": [{ "encryptionType": "AES256" }],
                            },
                        },
                        {
                            "name": "ecr-public",
                            "ecrRepositoryPrefix": "ecr-public",
                            "upstreamRegistryUrl": "public.ecr.aws",
                        },
                        {
                            "name": "ghcr",
                            "ecrRepositoryPrefix": "ghcr",
                            "upstreamRegistryUrl": "ghcr.io",
                            "credentialArn": "arn:aws:secretsmanager:us-east-1:555555555555:secret:ecr-pullthroughcache/ghcr-AbCdEf",
                            "repositoryCreationTemplate": {
                                "enabled": true,
                                "appliedFor": ["PULL_THROUGH_CACHE"],
                                "description": "Images cached from ghcr.io",
                                "imageTagMutability": "MUTABLE",
                                "encryptionConfiguration": [{ "encryptionType": "AES256" }],
                                "lifecyclePolicy": "{\"rules\":[{\"rulePriority\":1,\"selection\":{\"tagStatus\":\"untagged\",\"countType\":\"sinceImagePushed\",\"countUnit\":\"days\",\"countNumber\":14},\"action\":{\"type\":\"expire\"}}]}",
                            },
                        },
                    ],
                    // The templates of prefixes that have no rule.
                    "repositoryCreationTemplates": [
                        {
                            "name": "apps",
                            "prefix": "apps",
                            "appliedFor": ["CREATE_ON_PUSH"],
                            "imageTagMutability": "IMMUTABLE",
                            "encryptionConfiguration": [{ "encryptionType": "AES256" }],
                            "resourceTags": { "team": "platform" },
                        },
                        {
                            "name": "root",
                            "prefix": "ROOT",
                            "appliedFor": ["PULL_THROUGH_CACHE"],
                            "imageTagMutability": "MUTABLE",
                            "encryptionConfiguration": [{ "encryptionType": "AES256" }],
                        },
                    ],
                },
            })
        );

        // The ECR-to-ECR rule keeps its role and upstream prefix, and the
        // prefix with `/` and `.` gets a name the XRD accepts. Enhanced
        // scanning has no rule, and the XR says not to make one.
        assert_eq!(
            manifests[1].document["spec"],
            json!({
                "accountId": "555555555555",
                "region": "eu-west-1",
                "providerConfigRef": { "name": "shared-services", "kind": "ProviderConfig" },
                "managementPolicies": ["Observe"],
                "enhancedScanning": { "enabled": true, "defaultRule": false },
                "rules": [
                    {
                        "name": "mirror",
                        "ecrRepositoryPrefix": "mirror",
                        "upstreamRegistryUrl": "555555555555.dkr.ecr.us-east-1.amazonaws.com",
                        "customRoleArn": "arn:aws:iam::555555555555:role/ecr-pull-through",
                        "upstreamRepositoryPrefix": "ROOT",
                    },
                    {
                        "name": "mirrors-k8s-io",
                        "ecrRepositoryPrefix": "mirrors/k8s.io",
                        "upstreamRegistryUrl": "registry.k8s.io",
                        "repositoryCreationTemplate": {
                            "enabled": true,
                            "appliedFor": ["REPLICATION", "PULL_THROUGH_CACHE"],
                            "customRoleArn": "arn:aws:iam::555555555555:role/ecr-repository-creation",
                            "description": "Images cached from registry.k8s.io",
                            "encryptionConfiguration": [{
                                "encryptionType": "KMS",
                                "kmsKey": "arn:aws:kms:eu-west-1:555555555555:key/1f2e3d4c-0000-4000-8000-5b6a7988aabb",
                            }],
                            "imageTagMutability": "IMMUTABLE_WITH_EXCLUSION",
                            "imageTagMutabilityExclusionFilter": [{ "filter": "latest", "filterType": "WILDCARD" }],
                            "repositoryPolicy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"Pull\",\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::555555555555:root\"},\"Action\":[\"ecr:BatchGetImage\",\"ecr:GetDownloadUrlForLayer\"]}]}",
                            "resourceTags": { "team": "platform", "source": "registry.k8s.io" },
                        },
                    },
                ],
            })
        );
    }

    #[test]
    fn account_ids_stay_text_in_the_written_yaml() {
        let result = scan_demo();
        let yaml = serde_yaml::to_string(&ecr_manifests(&result)[0].document).unwrap();
        assert!(yaml.contains("accountId: '555555555555'"), "{yaml}");
        // So do a prefix that reads as a number and a filter that reads as an alias.
        assert!(yaml.contains("ecrRepositoryPrefix: '2024'"), "{yaml}");
        assert!(yaml.contains("name: '2024'"), "{yaml}");
        assert!(yaml.contains("filter: '*'"), "{yaml}");
    }

    #[test]
    fn the_demo_scans_cleanly_with_discovered_regions_and_replays() {
        use crate::commands::scan::aws::ReplayAws;
        use crate::commands::scan::report;

        let mut aws = synth::acme();
        demo(&mut aws);
        for account in DEMO_ACCOUNTS {
            aws.answer(
                AwsCall::new("ec2", "describe-regions").account(account).region("us-east-1"),
                json!({ "Regions": DEMO_REGIONS.iter().map(|region| json!({ "RegionName": region })).collect::<Vec<_>>() }),
            );
        }
        let discover = ScanOptions {
            only: vec!["ecr".to_string()],
            regions: Vec::new(),
            ..options()
        };
        let live = scan(&aws, &discover).unwrap();
        assert!(live.unread.is_empty(), "{:?}", live.unread);
        // Same resources as with chosen regions (only the region order differs).
        assert_eq!(live.ledger.counts(), scan_demo().ledger.counts());
        assert_eq!(ecr_manifests(&live).len(), 2);

        let dir = std::env::temp_dir().join(format!("hops-scan-ecr-test-{}", uuid::Uuid::new_v4()));
        aws.dump(&dir).unwrap();
        let replayed = scan(&ReplayAws::new(dir.clone()), &discover).unwrap();
        assert_eq!(report::json(&live), report::json(&replayed));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn every_demo_resource_is_accounted_for_once() {
        let result = scan_demo();
        let entries: Vec<Entry> = result
            .ledger
            .entries
            .iter()
            .filter(|entry| entry.resource.kind.starts_with("ecr:"))
            .cloned()
            .collect();
        // 7 rules + 6 templates + 4 scanning configurations
        assert_eq!(entries.len(), 17);
        // Each of the 17 is checked below: 13 adopted, 3 that do not fit, 1 out of scope.

        let adopted = |kind: &str, id: &str, region: &str, path: &str| {
            assert_eq!(
                entry(&entries, kind, id, region),
                &Disposition::Adopted {
                    xr: format!("ECRRegistryCache/shared-services-{region}"),
                    path: path.to_string(),
                },
                "{kind} {id}"
            );
        };
        for prefix in ["2024", "docker-hub", "ecr-public", "ghcr"] {
            adopted(RULE, prefix, "us-east-1", "spec.rules");
        }
        for prefix in ["mirror", "mirrors/k8s.io"] {
            adopted(RULE, prefix, "eu-west-1", "spec.rules");
        }
        for prefix in ["ghcr", "docker-hub"] {
            adopted(
                TEMPLATE,
                prefix,
                "us-east-1",
                "spec.rules.repositoryCreationTemplate",
            );
        }
        adopted(
            TEMPLATE,
            "mirrors/k8s.io",
            "eu-west-1",
            "spec.rules.repositoryCreationTemplate",
        );
        for prefix in ["ROOT", "apps"] {
            adopted(
                TEMPLATE,
                prefix,
                "us-east-1",
                "spec.repositoryCreationTemplates",
            );
        }
        for region in ["us-east-1", "eu-west-1"] {
            adopted(SCANNING, "555555555555", region, "spec.enhancedScanning");
        }

        assert_misfit(
            &entries,
            RULE,
            "quay",
            "us-east-1",
            "not one of the Foundation's accounts",
        );
        assert_misfit(
            &entries,
            TEMPLATE,
            "data",
            "us-east-1",
            "has no pull-through cache rule",
        );
        assert_misfit(
            &entries,
            SCANNING,
            "777777777777",
            "us-east-1",
            "has no pull-through cache rule",
        );
        match entry(&entries, SCANNING, "151515151515", "us-east-1") {
            Disposition::OutOfScope { reason } => {
                assert!(reason.contains("scan type is BASIC"), "{reason}")
            }
            other => panic!("basic scanning should be out of scope, got {other:?}"),
        }
    }

    #[test]
    fn a_rule_with_only_the_required_keys_maps_without_optional_fields() {
        let out = map_one(registry(vec![rule("quay", "quay.io")]));
        assert_eq!(out.manifests.len(), 1);
        // No organization: the account id names the files, and the
        // Foundation's own provider config reaches the account.
        assert_eq!(
            out.manifests[0].path,
            "registry-caches/100000000001/us-east-1/100000000001-us-east-1.yaml"
        );
        assert_eq!(
            out.manifests[0].document["spec"],
            json!({
                "accountId": "100000000001",
                "region": "us-east-1",
                "providerConfigRef": { "name": "default", "kind": "ProviderConfig" },
                "managementPolicies": ["Observe"],
                "rules": [{ "name": "quay", "ecrRepositoryPrefix": "quay", "upstreamRegistryUrl": "quay.io" }],
            })
        );
        // Unread scanning (None) is not a resource: only the rule is counted.
        assert_eq!(out.ledger.counts(), (1, 0, 0));
    }

    #[test]
    fn the_management_account_uses_the_foundations_provider_config() {
        let inventory = crate::commands::scan::domains::Inventory {
            ecr: Inventory {
                registries: vec![registry(vec![rule("quay", "quay.io")])],
            },
            ..Default::default()
        };
        let mut out = MapCtx::new("acme", "default", "org-root");
        out.management_account = Some("100000000001".to_string());
        map(&inventory, &mut out);
        assert_eq!(
            out.manifests[0].path,
            "registry-caches/management/us-east-1/management-us-east-1.yaml"
        );
        assert_eq!(
            out.manifests[0].document["spec"]["providerConfigRef"]["name"],
            "org-root"
        );
    }

    #[test]
    fn an_account_outside_the_foundation_gets_no_manifest() {
        let mut registry = registry(vec![rule("quay", "quay.io")]);
        registry.templates = vec![
            template("quay", &[FOR_CACHE]),
            template("ROOT", &["CREATE_ON_PUSH"]),
        ];
        registry.scanning = enhanced(&[]);
        let inventory = crate::commands::scan::domains::Inventory {
            ecr: Inventory {
                registries: vec![registry],
            },
            ..Default::default()
        };
        let mut out = MapCtx::new("acme", "default", "default");
        out.management_account = Some("999999999999".to_string());
        map(&inventory, &mut out);

        assert!(out.manifests.is_empty());
        assert_eq!(out.ledger.counts(), (0, 4, 0));
        let entries = &out.ledger.entries;
        assert_misfit(
            entries,
            RULE,
            "quay",
            "us-east-1",
            "not one of the Foundation's accounts",
        );
        assert_misfit(entries, TEMPLATE, "quay", "us-east-1", "rule does not fit");
        assert_misfit(
            entries,
            TEMPLATE,
            "ROOT",
            "us-east-1",
            "none of this registry's",
        );
        assert_misfit(
            entries,
            SCANNING,
            "100000000001",
            "us-east-1",
            "none of this registry's",
        );
    }

    #[test]
    fn values_yaml_reads_as_something_else_are_imported_as_they_are() {
        // The package quotes what it writes, so none of these needs care here.
        let values = ["2024", "1.5", "true", "null", "0x1f", "2024-01-01", "a: b"];
        let mut registry = registry(values.iter().map(|value| rule(value, value)).collect());
        registry.rules[0].credential_arn = Some("~".to_string());
        registry.rules[0].upstream_repository_prefix = Some("2025".to_string());
        registry.scanning = enhanced(&[("SCAN_ON_PUSH", &["*", "*-prod", "2024"])]);
        let out = map_one(registry);

        let spec = &out.manifests[0].document["spec"];
        let rules = spec["rules"].as_array().unwrap();
        for (rule, value) in rules.iter().zip(values) {
            assert_eq!(rule["ecrRepositoryPrefix"], value);
            assert_eq!(rule["upstreamRegistryUrl"], value);
        }
        assert_eq!(rules[0]["credentialArn"], "~");
        assert_eq!(rules[0]["upstreamRepositoryPrefix"], "2025");
        assert_eq!(
            spec["enhancedScanning"]["rules"][0]["repositoryFilters"],
            json!([
                { "filter": "*", "filterType": "WILDCARD" },
                { "filter": "*-prod", "filterType": "WILDCARD" },
                { "filter": "2024", "filterType": "WILDCARD" },
            ])
        );
        assert_eq!(out.ledger.counts(), (values.len() + 1, 0, 0));
    }

    /// The XRD's pattern for a rule name, with its 40 character limit.
    fn is_rule_name(name: &str) -> bool {
        let dashes_inside = !name.starts_with('-') && !name.ends_with('-');
        let characters = name
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-');
        !name.is_empty() && name.len() <= 40 && dashes_inside && characters
    }

    #[test]
    fn rule_names_fit_the_xrd_and_stay_distinct_while_prefixes_stay_as_they_are() {
        let long = format!("{}/{}", "a".repeat(22), "b".repeat(22));
        let prefixes = [
            "ROOT",
            "root",
            "team-a",
            "team.a",
            "team/a",
            "team_a",
            "2024",
            long.as_str(),
        ];
        let out = map_one(registry(
            prefixes
                .iter()
                .map(|prefix| rule(prefix, "quay.io"))
                .collect(),
        ));

        let rules = out.manifests[0].document["spec"]["rules"]
            .as_array()
            .unwrap();
        let written: Vec<&str> = rules
            .iter()
            .map(|rule| rule["ecrRepositoryPrefix"].as_str().unwrap())
            .collect();
        assert_eq!(written, prefixes);
        let names: Vec<&str> = rules
            .iter()
            .map(|rule| rule["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names[..7],
            [
                "root",
                "root-root",
                "team-a",
                "team-a-team-a",
                "team-a-2",
                "team-a-3",
                "2024"
            ]
        );
        assert!(names.iter().all(|name| is_rule_name(name)), "{names:?}");
        let distinct: std::collections::BTreeSet<&str> = names.iter().copied().collect();
        assert_eq!(distinct.len(), names.len(), "{names:?}");
        // The prefix alone carries the rule to AWS: nothing is overridden.
        assert!(rules.iter().all(|rule| rule.get("forProvider").is_none()));
        assert_eq!(out.ledger.counts(), (prefixes.len(), 0, 0));
    }

    #[test]
    fn a_rule_aws_reports_without_a_usable_prefix_or_url_does_not_fit() {
        let mut registry = registry(vec![
            rule("", "quay.io"),
            rule("//", "quay.io"),
            rule("ghcr", ""),
            rule("quay", "quay.io"),
        ]);
        // Its rule does not fit, so neither does the template.
        registry.templates = vec![template("ghcr", &[FOR_CACHE])];
        let out = map_one(registry);

        let entries = &out.ledger.entries;
        assert_misfit(entries, RULE, "", "us-east-1", "no letter or digit");
        assert_misfit(entries, RULE, "//", "us-east-1", "no letter or digit");
        assert_misfit(
            entries,
            RULE,
            "ghcr",
            "us-east-1",
            "no upstream registry URL",
        );
        assert_misfit(entries, TEMPLATE, "ghcr", "us-east-1", "rule does not fit");
        assert_eq!(out.ledger.counts(), (1, 4, 0));
        assert_eq!(
            out.manifests[0].document["spec"]["rules"],
            json!([{ "name": "quay", "ecrRepositoryPrefix": "quay", "upstreamRegistryUrl": "quay.io" }])
        );
    }

    #[test]
    fn the_xr_name_fits_a_label_value() {
        let inventory = crate::commands::scan::domains::Inventory {
            ecr: Inventory {
                registries: vec![Registry {
                    region: "ap-southeast-2".to_string(),
                    ..registry(vec![rule("quay", "quay.io")])
                }],
            },
            ..Default::default()
        };
        let mut out = MapCtx::new("acme", "default", "default");
        out.management_account = Some("999999999999".to_string());
        out.accounts
            .assign("100000000001", &"team-".repeat(12), "account");
        map(&inventory, &mut out);
        let name = out.manifests[0].document["metadata"]["name"]
            .as_str()
            .unwrap();
        assert!(name.len() <= 63, "{name}");
        assert!(
            name.ends_with("-ap-southeast-2") && !name.contains("--"),
            "{name}"
        );
    }

    #[test]
    fn a_template_goes_with_the_rule_of_its_prefix_or_on_its_own() {
        let mut registry = registry(vec![
            rule("ghcr", "ghcr.io"),
            rule("quay", "quay.io"),
            rule("replica", "public.ecr.aws"),
            rule("team/cache", "registry.k8s.io"),
        ]);
        registry.templates = vec![
            Template {
                custom_role_arn: Some("arn:aws:iam::100000000001:role/ecr-template".to_string()),
                encryption_type: Some("KMS".to_string()),
                kms_key: Some("arn:aws:kms:us-east-1:100000000001:key/1234".to_string()),
                image_tag_mutability: Some("IMMUTABLE_WITH_EXCLUSION".to_string()),
                exclusion_filters: vec![Filter {
                    filter: "latest".to_string(),
                    filter_type: "WILDCARD".to_string(),
                }],
                repository_policy: Some(
                    "{\"Version\":\"2012-10-17\",\"Statement\":[]}".to_string(),
                ),
                resource_tags: BTreeMap::from([("team".to_string(), "platform".to_string())]),
                ..template("ghcr", &["CREATE_ON_PUSH", FOR_CACHE, "REPLICATION"])
            },
            Template {
                image_tag_mutability: Some("SOMETHING_NEW".to_string()),
                ..template("quay", &[FOR_CACHE])
            },
            // Not for pull-through caches, but at a rule's prefix: the XR can say it.
            template("replica", &["REPLICATION"]),
            template("team/cache", &[FOR_CACHE]),
            template("ROOT", &[FOR_CACHE]),
            template("team", &["REPLICATION", FOR_CACHE]),
            Template {
                description: Some("Pushed by CI".to_string()),
                resource_tags: BTreeMap::from([("team".to_string(), "platform".to_string())]),
                ..template("apps", &["REPLICATION", "CREATE_ON_PUSH"])
            },
            // Named like the one before it, and too long for a name.
            template("Apps", &["CREATE_ON_PUSH"]),
            template(&"x/".repeat(40), &["CREATE_ON_PUSH"]),
            template("//", &["CREATE_ON_PUSH"]),
            template("empty", &[]),
        ];
        let out = map_one(registry);

        let rules = out.manifests[0].document["spec"]["rules"]
            .as_array()
            .unwrap();
        assert_eq!(
            rules[0]["repositoryCreationTemplate"],
            json!({
                "enabled": true,
                // As AWS lists them.
                "appliedFor": ["CREATE_ON_PUSH", "PULL_THROUGH_CACHE", "REPLICATION"],
                "customRoleArn": "arn:aws:iam::100000000001:role/ecr-template",
                "encryptionConfiguration": [{
                    "encryptionType": "KMS",
                    "kmsKey": "arn:aws:kms:us-east-1:100000000001:key/1234",
                }],
                "imageTagMutability": "IMMUTABLE_WITH_EXCLUSION",
                "imageTagMutabilityExclusionFilter": [{ "filter": "latest", "filterType": "WILDCARD" }],
                "repositoryPolicy": "{\"Version\":\"2012-10-17\",\"Statement\":[]}",
                "resourceTags": { "team": "platform" },
            })
        );
        // A rule whose template did not fit renders no template at all.
        assert!(rules[1].get("repositoryCreationTemplate").is_none());
        assert_eq!(
            rules[2]["repositoryCreationTemplate"],
            json!({ "enabled": true, "appliedFor": ["REPLICATION"] })
        );
        // Found by the live prefix, not by the rule's name.
        assert_eq!(rules[3]["name"], "team-cache");
        assert_eq!(
            rules[3]["repositoryCreationTemplate"],
            json!({ "enabled": true, "appliedFor": ["PULL_THROUGH_CACHE"] })
        );

        let entries = &out.ledger.entries;
        assert_misfit(entries, TEMPLATE, "quay", "us-east-1", "SOMETHING_NEW");
        assert_misfit(
            entries,
            TEMPLATE,
            "//",
            "us-east-1",
            "no letter or digit to name the template by",
        );
        assert_misfit(
            entries,
            TEMPLATE,
            "empty",
            "us-east-1",
            "nothing it applies to",
        );
        // 4 rules, their 3 templates and 5 of their own adopted; 3 templates do not fit.
        assert_eq!(out.ledger.counts(), (12, 3, 0));

        // Those of no rule's prefix, in the order AWS lists them, with no `enabled`.
        let own = &out.manifests[0].document["spec"]["repositoryCreationTemplates"];
        let own = own.as_array().unwrap();
        assert_eq!(
            own[0],
            json!({ "name": "root", "prefix": "ROOT", "appliedFor": ["PULL_THROUGH_CACHE"] })
        );
        assert_eq!(
            own[1],
            json!({ "name": "team", "prefix": "team", "appliedFor": ["REPLICATION", "PULL_THROUGH_CACHE"] })
        );
        assert_eq!(
            own[2],
            json!({
                "name": "apps",
                "prefix": "apps",
                "appliedFor": ["REPLICATION", "CREATE_ON_PUSH"],
                "description": "Pushed by CI",
                "resourceTags": { "team": "platform" },
            })
        );
        let names: std::collections::BTreeSet<&str> = own
            .iter()
            .map(|template| template["name"].as_str().unwrap())
            .collect();
        assert_eq!(names.len(), 5);
        assert!(names.iter().all(|name| is_rule_name(name)), "{names:?}");
    }

    #[test]
    fn a_template_applying_to_something_the_xrd_does_not_list_does_not_fit() {
        for (applied_for, fragment) in [
            (
                &[FOR_CACHE, "SOMETHING_NEW"][..],
                "applies to SOMETHING_NEW",
            ),
            // Left out, the package would say PULL_THROUGH_CACHE.
            (&[][..], "nothing it applies to"),
        ] {
            let mut registry = registry(vec![rule("ghcr", "ghcr.io")]);
            registry.templates = vec![template("ghcr", applied_for)];
            let out = map_one(registry);
            assert_misfit(&out.ledger.entries, TEMPLATE, "ghcr", "us-east-1", fragment);
            assert!(out.manifests[0].document["spec"]["rules"][0]
                .get("repositoryCreationTemplate")
                .is_none());
            assert_eq!(out.ledger.counts(), (1, 1, 0));
        }
    }

    #[test]
    fn enhanced_scanning_is_written_as_one_entry_per_live_rule() {
        let scanned = |scanning: Option<Scanning>| {
            let mut registry = registry(vec![rule("ghcr", "ghcr.io")]);
            registry.scanning = scanning;
            map_one(registry)
        };

        // One rule is written the same way as several: `rules` is what keeps
        // the package from making up filters of its own.
        let out = scanned(enhanced(&[("SCAN_ON_PUSH", &["ghcr/*", "prod-*"])]));
        assert_eq!(
            out.manifests[0].document["spec"]["enhancedScanning"],
            json!({
                "enabled": true,
                "rules": [{
                    "scanFrequency": "SCAN_ON_PUSH",
                    "repositoryFilters": [
                        { "filter": "ghcr/*", "filterType": "WILDCARD" },
                        { "filter": "prod-*", "filterType": "WILDCARD" },
                    ],
                }],
            })
        );
        assert_eq!(out.ledger.counts(), (2, 0, 0));

        // In the live order, also when two rules have the same frequency.
        let out = scanned(enhanced(&[
            ("SCAN_ON_PUSH", &["*"]),
            ("CONTINUOUS_SCAN", &["prod/*"]),
            ("SCAN_ON_PUSH", &["ghcr/*"]),
        ]));
        assert_eq!(
            out.manifests[0].document["spec"]["enhancedScanning"]["rules"],
            json!([
                { "scanFrequency": "SCAN_ON_PUSH", "repositoryFilters": [{ "filter": "*", "filterType": "WILDCARD" }] },
                { "scanFrequency": "CONTINUOUS_SCAN", "repositoryFilters": [{ "filter": "prod/*", "filterType": "WILDCARD" }] },
                { "scanFrequency": "SCAN_ON_PUSH", "repositoryFilters": [{ "filter": "ghcr/*", "filterType": "WILDCARD" }] },
            ])
        );
        assert_eq!(out.ledger.counts(), (2, 0, 0));

        // No rule: said, or the package would make one.
        let out = scanned(enhanced(&[]));
        assert_eq!(
            out.manifests[0].document["spec"]["enhancedScanning"],
            json!({ "enabled": true, "defaultRule": false })
        );
        assert_eq!(out.ledger.counts(), (2, 0, 0));

        let mut regex = enhanced(&[
            ("CONTINUOUS_SCAN", &["ghcr/*"]),
            ("SCAN_ON_PUSH", &["^prod"]),
        ]);
        regex.as_mut().unwrap().rules[1].filters[0].filter_type = "REGEX".to_string();
        for (scanning, fragment) in [
            (
                enhanced(&[("CONTINUOUS_SCAN", &["ghcr/*"]), ("MANUAL", &["quay/*"])]),
                "scan frequency MANUAL",
            ),
            (
                enhanced(&[("CONTINUOUS_SCAN", &["ghcr/*"]), ("SCAN_ON_PUSH", &[])]),
                "SCAN_ON_PUSH scanning rule has no repository filter",
            ),
            (regex, "is of type REGEX"),
        ] {
            let out = scanned(scanning);
            assert_misfit(
                &out.ledger.entries,
                SCANNING,
                "100000000001",
                "us-east-1",
                fragment,
            );
            // The rule is still imported, with scanning left alone.
            assert!(out.manifests[0].document["spec"]
                .get("enhancedScanning")
                .is_none());
            assert_eq!(out.ledger.counts(), (1, 1, 0));
        }
    }

    #[test]
    fn basic_scanning_is_left_alone_whatever_its_rules() {
        let mut registry = registry(vec![rule("ghcr", "ghcr.io")]);
        registry.scanning = enhanced(&[("SCAN_ON_PUSH", &["*"])]).map(|scanning| Scanning {
            scan_type: "BASIC".to_string(),
            ..scanning
        });
        let out = map_one(registry);
        assert!(out.manifests[0].document["spec"]
            .get("enhancedScanning")
            .is_none());
        assert!(matches!(
            entry(&out.ledger.entries, SCANNING, "100000000001", "us-east-1"),
            Disposition::OutOfScope { .. }
        ));
        assert_eq!(out.ledger.counts(), (1, 0, 1));
    }

    /// A lone account (no organization) with answers for one region.
    fn lone_account() -> MemoryAws {
        let mut aws = MemoryAws::default();
        aws.answer(
            AwsCall::new("sts", "get-caller-identity"),
            json!({ "Account": "100000000001", "Arn": "arn:aws:iam::100000000001:user/solo" }),
        );
        aws.fail(
            AwsCall::new("organizations", "describe-organization"),
            "AWSOrganizationsNotInUseException",
            "Your account is not a member of an organization.",
        );
        aws
    }

    fn one_region() -> ScanOptions<'static> {
        ScanOptions {
            only: vec!["ecr".to_string()],
            regions: vec!["us-east-1".to_string()],
            ..options()
        }
    }

    /// What there is in a registry without a rule is counted, and no XR can
    /// hold it. What AWS gives every registry is nothing to count.
    #[test]
    fn a_registry_without_rules_has_an_entry_for_whatever_else_is_set_up_in_it() {
        let scanned = |templates: Value, scanning: Value| {
            let mut aws = lone_account();
            demo_registry(
                &mut aws,
                "100000000001",
                "us-east-1",
                json!([]),
                templates,
                scanning,
            );
            let result = scan(&aws, &one_region()).unwrap();
            assert!(
                !result
                    .unread
                    .iter()
                    .any(|unread| unread.call.starts_with("ecr ")),
                "{:?}",
                result.unread
            );
            assert!(result.manifests.is_empty());
            result
        };
        let basic = json!({ "scanType": "BASIC", "rules": [] });
        let on_push = json!([{ "scanFrequency": "SCAN_ON_PUSH", "repositoryFilters": [{ "filter": "*", "filterType": "WILDCARD" }] }]);
        let result = scanned(json!([]), basic.clone());
        assert!(result.inventory.ecr.registries.is_empty());
        assert!(result.ledger.entries.is_empty());

        let needs_one =
            "this registry has no pull-through cache rule, and an ECRRegistryCache needs one";
        let result = scanned(
            json!([]),
            json!({ "scanType": "ENHANCED", "rules": on_push.clone() }),
        );
        assert_eq!(result.ledger.counts(), (0, 1, 0));
        assert_misfit(
            &result.ledger.entries,
            SCANNING,
            "100000000001",
            "us-east-1",
            needs_one,
        );

        // The template is counted, and basic scanning next to it as anywhere.
        let result = scanned(
            json!([{ "prefix": "apps", "appliedFor": ["CREATE_ON_PUSH"] }]),
            basic,
        );
        assert_eq!(result.ledger.counts(), (0, 1, 1));
        assert_misfit(
            &result.ledger.entries,
            TEMPLATE,
            "apps",
            "us-east-1",
            needs_one,
        );

        let result = scanned(json!([]), json!({ "scanType": "BASIC", "rules": on_push }));
        assert_eq!(result.ledger.counts(), (0, 0, 1));
    }

    #[test]
    fn an_answer_of_nothing_is_no_rules_and_no_templates_but_not_a_scanning_configuration() {
        // A quiet reader answers `{}` for every call nobody recorded.
        let mut aws = lone_account();
        aws.quiet = true;
        let ecr_unread = |result: &ScanResult| -> Vec<String> {
            let unread = result
                .unread
                .iter()
                .filter(|unread| unread.call.starts_with("ecr "));
            unread
                .map(|unread| format!("{} {}", unread.code, unread.call))
                .collect()
        };

        let no_scanning = ["UnexpectedAnswer ecr get-registry-scanning-configuration [account 100000000001] [us-east-1]"];
        let result = scan(&aws, &one_region()).unwrap();
        assert!(result.inventory.ecr.registries.is_empty());
        assert_eq!(ecr_unread(&result), no_scanning);

        answer(
            &mut aws,
            "100000000001",
            "us-east-1",
            "describe-pull-through-cache-rules",
            json!({ "pullThroughCacheRules": [{ "ecrRepositoryPrefix": "quay", "upstreamRegistryUrl": "quay.io" }] }),
        );
        let result = scan(&aws, &one_region()).unwrap();
        assert_eq!(ecr_unread(&result), no_scanning);
        assert!(result.inventory.ecr.registries[0].templates.is_empty());
        assert_eq!(result.ledger.counts(), (1, 0, 0));
    }

    #[test]
    fn denied_reads_are_reported_and_never_read_as_nothing_there() {
        // Rules denied: nothing is known about the registry.
        let mut aws = lone_account();
        aws.fail(
            AwsCall::new("ecr", "describe-pull-through-cache-rules")
                .account("100000000001")
                .region("us-east-1"),
            "AccessDeniedException",
            "not authorized to perform ecr:DescribePullThroughCacheRules",
        );
        let result = scan(&aws, &one_region()).unwrap();
        assert!(result.ledger.entries.is_empty());
        let unread: Vec<_> = result
            .unread
            .iter()
            .filter(|unread| unread.call.starts_with("ecr "))
            .collect();
        assert_eq!(unread.len(), 1);
        assert!(unread[0].call.contains("describe-pull-through-cache-rules"));

        // Rules readable, the rest not (one denied, one in a shape this code
        // does not know): the rule is imported, without template or scanning.
        let mut aws = lone_account();
        answer(
            &mut aws,
            "100000000001",
            "us-east-1",
            "describe-pull-through-cache-rules",
            json!({ "pullThroughCacheRules": [{ "ecrRepositoryPrefix": "quay", "upstreamRegistryUrl": "quay.io" }] }),
        );
        aws.fail(
            AwsCall::new("ecr", "describe-repository-creation-templates")
                .account("100000000001")
                .region("us-east-1"),
            "AccessDeniedException",
            "not authorized to perform ecr:DescribeRepositoryCreationTemplates",
        );
        answer(
            &mut aws,
            "100000000001",
            "us-east-1",
            "get-registry-scanning-configuration",
            json!({ "registryId": "100000000001" }),
        );
        let result = scan(&aws, &one_region()).unwrap();
        let codes: Vec<&str> = result
            .unread
            .iter()
            .filter(|unread| unread.call.starts_with("ecr "))
            .map(|unread| unread.code.as_str())
            .collect();
        assert_eq!(codes, ["AccessDeniedException", "UnexpectedAnswer"]);
        assert_eq!(result.ledger.counts(), (1, 0, 0));
        assert_eq!(
            ecr_manifests(&result)[0].document["spec"]["rules"],
            json!([{ "name": "quay", "ecrRepositoryPrefix": "quay", "upstreamRegistryUrl": "quay.io" }])
        );
    }
}
