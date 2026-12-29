//! ECR pull-through caches, mapped onto `ECRRegistryCache` XRs
//! (`xrs/aws/ecr-registry-cache`).
//!
//! How one `ECRRegistryCache` relates to live ECR, from the package templates:
//! - One XR is one private registry: one account and region. It holds every
//!   pull-through cache rule of that registry in `spec.rules`.
//! - Each rule renders one `PullThroughCacheRule`. A rule with
//!   `repositoryCreationTemplate.enabled` also renders one
//!   `RepositoryCreationTemplate` for the rule's own prefix, applied for
//!   `PULL_THROUGH_CACHE` only. `enhancedScanning.enabled` renders the
//!   registry's `RegistryScanningConfiguration` as `ENHANCED` with exactly one
//!   scanning rule. Nothing else is rendered: no registry policy, no
//!   replication, no repositories, no secrets. So none of those are read here.
//! - Credential secrets: a rule carries only the ARN of its Secrets Manager
//!   secret (`credentialArn`). The composition neither creates nor manages the
//!   secret, so the import does nothing about it: the ARN is copied into the
//!   spec, and the secret itself is never read, described or written.
//! - External names: the XRD has no field for one and the templates set none.
//!   The provider finds a `RepositoryCreationTemplate` by its `prefix`, so that
//!   one imports as rendered. It finds a `PullThroughCacheRule` and a
//!   `RegistryScanningConfiguration` only through the external-name annotation
//!   (the prefix, and the account id), so with the package as it is an
//!   observe-only import of those two cannot find the live resource. The specs
//!   written here render to exactly the live resources; the missing annotation
//!   is a gap in the package that no spec can work around.
//!
//! What does not fit:
//! - The templates print the prefix, upstream URL, ARNs and scan filters into
//!   YAML without quotes. A value YAML does not read back as the same text
//!   (`2024`, `true`, a filter of `*`) would render as something else, or
//!   break the render. See [`plain_yaml_text`].
//! - A template that applies to more than pull-through caches, or whose
//!   prefix is not a rule's prefix.
//! - Enhanced scanning with anything but exactly one rule of wildcard filters.
//!   Basic scanning is out of scope: the XR renders nothing for it and so
//!   leaves it alone.
//!
//! Assumptions:
//! - The AWS CLI returns complete lists (it pages by itself).
//! - Templates and scanning are read only for registries that have a rule:
//!   an `ECRRegistryCache` needs at least one rule, so without one there is
//!   nothing they could be imported into.
//! - When the templates or the scanning configuration cannot be read, the XR
//!   leaves them out and so renders neither. The rules are still imported and
//!   the failed read is reported as unread.

use super::Scope;
use crate::commands::scan::aws::{AwsCall, AwsError, MemoryAws};
use crate::commands::scan::core::{observe_only, Ctx, Manifest, MapCtx, Names, Resource};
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

/// Registries (one account and region) that have at least one pull-through
/// cache rule.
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
    value[key].as_str().filter(|text| !text.is_empty()).map(str::to_string)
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
    let mut inventory = Inventory::default();
    for account in scope.accounts() {
        for region in ctx.regions(&account) {
            let call = |operation: &str| AwsCall::new("ecr", operation).account(&account).region(&region);

            let Some(answer) = ctx.read(call("describe-pull-through-cache-rules")) else {
                continue;
            };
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
            if rules.is_empty() {
                continue;
            }
            rules.sort_by(|a, b| a.prefix.cmp(&b.prefix));

            let answer = ctx.read(call("describe-repository-creation-templates"));
            let templates = answer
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
                        &AwsError::new("UnexpectedAnswer", "the answer has no scanningConfiguration.scanType"),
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

            inventory.registries.push(Registry {
                account: account.clone(),
                region,
                rules,
                templates,
                scanning,
            });
        }
    }
    inventory
}

/// Whether YAML 1.1 (what the composition function parses its rendered
/// templates with) reads an unquoted `value` back as exactly this text.
///
/// Errs on the side of "no": a value made only of digits and `.-+` counts as
/// a number or a date even where YAML would keep it as text.
fn plain_yaml_text(value: &str) -> bool {
    // YAML 1.1 ignores underscores inside numbers: `1_000` is 1000.
    let plain = value.replace('_', "");
    let reads_back = |text: &str| {
        matches!(
            serde_yaml::from_str::<serde_yaml::Value>(&format!("k: {text}")),
            Ok(parsed) if parsed.get("k").and_then(serde_yaml::Value::as_str) == Some(text)
        )
    };
    let number_or_date = plain.chars().all(|ch| ch.is_ascii_digit() || matches!(ch, '.' | '-' | '+'));
    let binary = plain
        .strip_prefix("0b")
        .is_some_and(|bits| !bits.is_empty() && bits.chars().all(|bit| bit == '0' || bit == '1'));
    let boolean = matches!(
        value.to_ascii_lowercase().as_str(),
        "y" | "n" | "yes" | "no" | "on" | "off"
    );
    reads_back(value) && reads_back(&plain) && !number_or_date && !binary && !boolean
}

fn unquoted(what: &str, value: &str) -> Result<(), String> {
    if plain_yaml_text(value) {
        return Ok(());
    }
    Err(format!(
        "the {what} \"{value}\" cannot go through the ECRRegistryCache package unchanged: the package writes it into YAML without quotes, where it does not read back as this text"
    ))
}

/// The `spec.rules` entry that renders to exactly this rule.
fn rule_spec(rule: &Rule, names: &mut Names) -> Result<Map<String, Value>, String> {
    unquoted("prefix", &rule.prefix)?;
    unquoted("upstream registry URL", &rule.upstream_registry_url)?;
    let mut spec = Map::new();
    for (key, what, value) in [
        ("credentialArn", "credential secret ARN", &rule.credential_arn),
        ("customRoleArn", "custom role ARN", &rule.custom_role_arn),
        ("upstreamRepositoryPrefix", "upstream repository prefix", &rule.upstream_repository_prefix),
    ] {
        if let Some(value) = value {
            unquoted(what, value)?;
            spec.insert(key.to_string(), json!(value));
        }
    }
    // The XRD caps a rule name at 40 characters; a clash adds at most 7.
    let preferred: String = rule.prefix.chars().take(30).collect();
    spec.insert("name".to_string(), json!(names.assign(&rule.prefix, &preferred, "rule")));
    spec.insert("ecrRepositoryPrefix".to_string(), json!(rule.prefix));
    spec.insert("upstreamRegistryUrl".to_string(), json!(rule.upstream_registry_url));
    Ok(spec)
}

/// The `repositoryCreationTemplate` of a rule that renders to exactly this
/// template. Every value AWS reports is set, so no provider default applies.
fn template_spec(template: &Template) -> Result<Value, String> {
    let others: Vec<&str> = template
        .applied_for
        .iter()
        .map(String::as_str)
        .filter(|feature| *feature != FOR_CACHE)
        .collect();
    if !others.is_empty() {
        return Err(format!(
            "it also applies to {}; a template of an ECRRegistryCache applies to pull-through caches only",
            others.join(", ")
        ));
    }
    let mut spec = Map::new();
    spec.insert("enabled".to_string(), json!(true));
    if let Some(mutability) = &template.image_tag_mutability {
        const KNOWN: [&str; 4] = ["MUTABLE", "IMMUTABLE", "IMMUTABLE_WITH_EXCLUSION", "MUTABLE_WITH_EXCLUSION"];
        if !KNOWN.contains(&mutability.as_str()) {
            return Err(format!("image tag mutability {mutability} is not one an ECRRegistryCache offers"));
        }
        spec.insert("imageTagMutability".to_string(), json!(mutability));
    }
    if let Some(filter) = template.exclusion_filters.iter().find(|filter| filter.filter_type != "WILDCARD") {
        return Err(format!(
            "its tag mutability exclusion filter \"{}\" is of type {}; an ECRRegistryCache only has WILDCARD filters",
            filter.filter, filter.filter_type
        ));
    }
    if !template.exclusion_filters.is_empty() {
        spec.insert(
            "imageTagMutabilityExclusionFilter".to_string(),
            template
                .exclusion_filters
                .iter()
                .map(|filter| json!({ "filter": filter.filter, "filterType": filter.filter_type }))
                .collect(),
        );
    }
    if let Some(role) = &template.custom_role_arn {
        unquoted("custom role ARN", role)?;
        spec.insert("customRoleArn".to_string(), json!(role));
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
    Ok(Value::Object(spec))
}

/// The `spec.enhancedScanning` that renders to exactly this configuration.
/// Only called for scan type `ENHANCED`.
fn scanning_spec(scanning: &Scanning) -> Result<Value, String> {
    let [rule] = scanning.rules.as_slice() else {
        return Err(format!(
            "it has {} scanning rules; an ECRRegistryCache holds exactly one",
            scanning.rules.len()
        ));
    };
    if !["CONTINUOUS_SCAN", "SCAN_ON_PUSH"].contains(&rule.frequency.as_str()) {
        return Err(format!(
            "scan frequency {} is not one an ECRRegistryCache offers (CONTINUOUS_SCAN or SCAN_ON_PUSH)",
            rule.frequency
        ));
    }
    if rule.filters.is_empty() {
        return Err(
            "its scanning rule has no repository filter; an ECRRegistryCache would add one per pull-through cache prefix"
                .to_string(),
        );
    }
    for filter in &rule.filters {
        if filter.filter_type != "WILDCARD" {
            return Err(format!(
                "its repository filter \"{}\" is of type {}; an ECRRegistryCache only has WILDCARD filters",
                filter.filter, filter.filter_type
            ));
        }
        unquoted("repository filter", &filter.filter)?;
    }
    // Filters are always written out: left empty, the package would make its
    // own from the rule prefixes.
    Ok(json!({
        "enabled": true,
        "scanFrequency": rule.frequency,
        "repositoryFilters": rule
            .filters
            .iter()
            .map(|filter| json!({ "filter": filter.filter, "filterType": filter.filter_type }))
            .collect::<Vec<_>>(),
    }))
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
        None if out.management_account.as_deref() == Some(registry.account.as_str()) => "management".to_string(),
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

    for template in &registry.templates {
        let resource = at(TEMPLATE, &template.prefix);
        if !template.applied_for.iter().any(|feature| feature == FOR_CACHE) {
            out.ledger.out_of_scope(
                resource,
                format!("applies to {}, not to pull-through caches", template.applied_for.join(", ")),
            );
        } else if !registry.rules.iter().any(|rule| rule.prefix == template.prefix) {
            out.ledger.misfit(
                resource,
                "no pull-through cache rule has this prefix; an ECRRegistryCache only has a template per rule, for the rule's own prefix",
            );
        } else if let Some((_, rule)) = rules.iter_mut().find(|(prefix, _)| *prefix == template.prefix) {
            match template_spec(template) {
                Ok(spec) => {
                    rule.insert("repositoryCreationTemplate".to_string(), spec);
                    out.ledger
                        .adopted(resource, &xr, "spec.rules.repositoryCreationTemplate");
                }
                Err(reason) => out.ledger.misfit(resource, reason),
            }
        } else {
            out.ledger
                .misfit(resource, "its pull-through cache rule does not fit");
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
            out.ledger.misfit(
                resource,
                "none of this registry's pull-through cache rules fit, so there is no ECRRegistryCache to hold its scanning configuration",
            );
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
        rules.into_iter().map(|(_, rule)| Value::Object(rule)).collect(),
    );
    if let Some(enhanced_scanning) = enhanced_scanning {
        spec.insert("enhancedScanning".to_string(), enhanced_scanning);
    }
    out.manifests.push(Manifest {
        path: format!("registry-caches/{account_name}/{}/{name}.yaml", registry.region),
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
];

fn answer(aws: &mut MemoryAws, account: &str, region: &str, operation: &str, response: Value) {
    aws.answer(AwsCall::new("ecr", operation).account(account).region(region), response);
}

/// One registry's three answers.
fn demo_registry(aws: &mut MemoryAws, account: &str, region: &str, rules: Value, templates: Value, scanning: Value) {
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

/// Made-up pull-through caches for `synth::acme()`: a tidy registry in Shared
/// Services, and the corners that do not fit (a prefix YAML reads as a
/// number, a template shared with replication, a scan filter of `*`, a rule
/// in an account outside the Foundation).
pub fn demo(aws: &mut MemoryAws) {
    for account in DEMO_ACCOUNTS {
        for region in crate::commands::scan::synth::DEMO_REGIONS {
            answer(
                aws,
                account,
                region,
                "describe-pull-through-cache-rules",
                json!({ "pullThroughCacheRules": [] }),
            );
        }
    }

    let shared = "555555555555";
    let secret = |name: &str| format!("arn:aws:secretsmanager:us-east-1:{shared}:secret:ecr-pullthroughcache/{name}");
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
                // Does not fit: the package would render this prefix as a number.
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
                // Does not fit: shared with replication.
                "prefix": "docker-hub",
                "encryptionConfiguration": { "encryptionType": "AES256" },
                "resourceTags": [],
                "imageTagMutability": "MUTABLE",
                "appliedFor": ["PULL_THROUGH_CACHE", "REPLICATION"],
                "createdAt": "2024-02-01T10:12:00+00:00",
                "updatedAt": "2024-02-01T10:12:00+00:00",
            },
            {
                // Out of scope: nothing to do with pull-through caches.
                "prefix": "apps",
                "encryptionConfiguration": { "encryptionType": "AES256" },
                "resourceTags": [{ "Key": "team", "Value": "platform" }],
                "imageTagMutability": "IMMUTABLE",
                "appliedFor": ["CREATE_ON_PUSH"],
                "createdAt": "2025-03-09T16:00:00+00:00",
                "updatedAt": "2025-03-09T16:00:00+00:00",
            },
        ]),
        json!({
            "scanType": "ENHANCED",
            "rules": [{
                "scanFrequency": "CONTINUOUS_SCAN",
                "repositoryFilters": [
                    { "filter": "ghcr/*", "filterType": "WILDCARD" },
                    { "filter": "docker-hub/*", "filterType": "WILDCARD" },
                ],
            }],
        }),
    );

    // A second region of the same account: an ECR-to-ECR rule, and a scan
    // filter the package cannot render.
    demo_registry(
        aws,
        shared,
        "eu-west-1",
        json!([{
            "ecrRepositoryPrefix": "mirror",
            "upstreamRegistryUrl": format!("{shared}.dkr.ecr.us-east-1.amazonaws.com"),
            "upstreamRegistry": "ecr",
            "customRoleArn": format!("arn:aws:iam::{shared}:role/ecr-pull-through"),
            "upstreamRepositoryPrefix": "ROOT",
            "registryId": shared,
            "createdAt": "2025-05-02T11:00:00+00:00",
            "updatedAt": "2025-05-02T11:00:00+00:00",
        }]),
        json!([]),
        json!({
            "scanType": "ENHANCED",
            "rules": [{
                "scanFrequency": "SCAN_ON_PUSH",
                "repositoryFilters": [{ "filter": "*", "filterType": "WILDCARD" }],
            }],
        }),
    );

    // Legacy App sits directly under the root, so it is not in the Foundation.
    demo_registry(
        aws,
        "131313131313",
        "us-east-1",
        json!([{
            "ecrRepositoryPrefix": "quay",
            "upstreamRegistryUrl": "quay.io",
            "upstreamRegistry": "quay",
            "registryId": "131313131313",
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
            regions: DEMO_REGIONS.iter().map(|region| region.to_string()).collect(),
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
            ecr: Inventory { registries: vec![registry] },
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
            applied_for: applied_for.iter().map(|feature| feature.to_string()).collect(),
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
        assert!(result.ledger.errors.is_empty(), "{:?}", result.ledger.errors);

        let manifests = ecr_manifests(&result);
        let paths: Vec<&str> = manifests.iter().map(|manifest| manifest.path.as_str()).collect();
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
                        "scanFrequency": "CONTINUOUS_SCAN",
                        "repositoryFilters": [
                            { "filter": "ghcr/*", "filterType": "WILDCARD" },
                            { "filter": "docker-hub/*", "filterType": "WILDCARD" },
                        ],
                    },
                    "rules": [
                        {
                            "name": "docker-hub",
                            "ecrRepositoryPrefix": "docker-hub",
                            "upstreamRegistryUrl": "registry-1.docker.io",
                            "credentialArn": "arn:aws:secretsmanager:us-east-1:555555555555:secret:ecr-pullthroughcache/docker-hub-GhIjKl",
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
                                "description": "Images cached from ghcr.io",
                                "imageTagMutability": "MUTABLE",
                                "encryptionConfiguration": [{ "encryptionType": "AES256" }],
                                "lifecyclePolicy": "{\"rules\":[{\"rulePriority\":1,\"selection\":{\"tagStatus\":\"untagged\",\"countType\":\"sinceImagePushed\",\"countUnit\":\"days\",\"countNumber\":14},\"action\":{\"type\":\"expire\"}}]}",
                            },
                        },
                    ],
                },
            })
        );

        // The ECR-to-ECR rule keeps its role and upstream prefix; the scan
        // filter `*` did not fit, so the XR leaves scanning alone.
        assert_eq!(
            manifests[1].document["spec"],
            json!({
                "accountId": "555555555555",
                "region": "eu-west-1",
                "providerConfigRef": { "name": "shared-services", "kind": "ProviderConfig" },
                "managementPolicies": ["Observe"],
                "rules": [{
                    "name": "mirror",
                    "ecrRepositoryPrefix": "mirror",
                    "upstreamRegistryUrl": "555555555555.dkr.ecr.us-east-1.amazonaws.com",
                    "customRoleArn": "arn:aws:iam::555555555555:role/ecr-pull-through",
                    "upstreamRepositoryPrefix": "ROOT",
                }],
            })
        );
    }

    #[test]
    fn account_ids_stay_text_in_the_written_yaml() {
        let result = scan_demo();
        let yaml = serde_yaml::to_string(&ecr_manifests(&result)[0].document).unwrap();
        assert!(yaml.contains("accountId: '555555555555'"), "{yaml}");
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
        // 6 rules + 3 templates + 3 scanning configurations
        assert_eq!(entries.len(), 12);
        let adopted = entries
            .iter()
            .filter(|entry| matches!(entry.disposition, Disposition::Adopted { .. }))
            .count();
        assert_eq!(adopted, 6);

        assert_eq!(
            entry(&entries, RULE, "ghcr", "us-east-1"),
            &Disposition::Adopted {
                xr: "ECRRegistryCache/shared-services-us-east-1".to_string(),
                path: "spec.rules".to_string(),
            }
        );
        assert!(matches!(entry(&entries, TEMPLATE, "ghcr", "us-east-1"), Disposition::Adopted { .. }));
        assert!(matches!(entry(&entries, SCANNING, "555555555555", "us-east-1"), Disposition::Adopted { .. }));

        assert_misfit(&entries, RULE, "2024", "us-east-1", "without quotes");
        assert_misfit(&entries, TEMPLATE, "docker-hub", "us-east-1", "also applies to REPLICATION");
        assert_misfit(&entries, SCANNING, "555555555555", "eu-west-1", "repository filter \"*\"");
        assert_misfit(&entries, RULE, "quay", "us-east-1", "not one of the Foundation's accounts");
        for (kind, id, fragment) in [
            (TEMPLATE, "apps", "applies to CREATE_ON_PUSH"),
            (SCANNING, "131313131313", "scan type is BASIC"),
        ] {
            match entry(&entries, kind, id, "us-east-1") {
                Disposition::OutOfScope { reason } => assert!(reason.contains(fragment), "{reason}"),
                other => panic!("{kind} {id} should be out of scope, got {other:?}"),
            }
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
            ecr: Inventory { registries: vec![registry(vec![rule("quay", "quay.io")])] },
            ..Default::default()
        };
        let mut out = MapCtx::new("acme", "default", "org-root");
        out.management_account = Some("100000000001".to_string());
        map(&inventory, &mut out);
        assert_eq!(
            out.manifests[0].path,
            "registry-caches/management/us-east-1/management-us-east-1.yaml"
        );
        assert_eq!(out.manifests[0].document["spec"]["providerConfigRef"]["name"], "org-root");
    }

    #[test]
    fn an_account_outside_the_foundation_gets_no_manifest() {
        let mut registry = registry(vec![rule("quay", "quay.io")]);
        registry.templates = vec![template("quay", &[FOR_CACHE])];
        registry.scanning = enhanced(&[("CONTINUOUS_SCAN", &["quay/*"])]);
        let inventory = crate::commands::scan::domains::Inventory {
            ecr: Inventory { registries: vec![registry] },
            ..Default::default()
        };
        let mut out = MapCtx::new("acme", "default", "default");
        out.management_account = Some("999999999999".to_string());
        map(&inventory, &mut out);

        assert!(out.manifests.is_empty());
        assert_eq!(out.ledger.counts(), (0, 3, 0));
        let entries = &out.ledger.entries;
        assert_misfit(entries, RULE, "quay", "us-east-1", "not one of the Foundation's accounts");
        assert_misfit(entries, TEMPLATE, "quay", "us-east-1", "rule does not fit");
        assert_misfit(entries, SCANNING, "100000000001", "us-east-1", "none of this registry's");
    }

    #[test]
    fn values_yaml_would_not_read_back_as_text_are_caught() {
        for text in [
            "ghcr",
            "docker-hub",
            "team/cache",
            "ROOT",
            "ghcr/*",
            "prod-*",
            "registry-1.docker.io",
            "123456789012.dkr.ecr.us-east-1.amazonaws.com",
            "arn:aws:iam::123456789012:role/ecr-pull-through",
            "1password",
            "my_prefix",
        ] {
            assert!(plain_yaml_text(text), "{text} is plain text");
        }
        for text in [
            "", "2024", "014", "1.5", "1e5", "1_000", "0x1f", "0o17", "0b101", "2024-01-01", "true", "null", "yes",
            "on", "n", "~", "*", "*-prod", " ghcr", "a: b", "a #b",
        ] {
            assert!(!plain_yaml_text(text), "{text:?} is not plain text");
        }
    }

    #[test]
    fn prefixes_that_differ_only_in_punctuation_get_distinct_rule_names() {
        let long = "a".repeat(45);
        let out = map_one(registry(vec![
            rule("team-a", "quay.io"),
            rule("team.a", "ghcr.io"),
            rule("team/a", "public.ecr.aws"),
            rule(&long, "registry.k8s.io"),
        ]));
        let names: Vec<&str> = out.manifests[0].document["spec"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|rule| rule["name"].as_str().unwrap())
            .collect();
        assert_eq!(names[..3], ["team-a", "team-a-team-a", "team-a-2"]);
        // The XRD allows 40 characters.
        assert!(names.iter().all(|name| name.len() <= 40), "{names:?}");
        assert_eq!(out.ledger.counts(), (4, 0, 0));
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
        out.accounts.assign("100000000001", &"team-".repeat(12), "account");
        map(&inventory, &mut out);
        let name = out.manifests[0].document["metadata"]["name"].as_str().unwrap();
        assert!(name.len() <= 63, "{name}");
        assert!(name.ends_with("-ap-southeast-2") && !name.contains("--"), "{name}");
    }

    #[test]
    fn templates_fit_only_when_they_belong_to_one_fitting_rule() {
        let mut registry = registry(vec![rule("ghcr", "ghcr.io"), rule("quay", "quay.io"), rule("2024", "quay.io")]);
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
                repository_policy: Some("{\"Version\":\"2012-10-17\",\"Statement\":[]}".to_string()),
                resource_tags: BTreeMap::from([("team".to_string(), "platform".to_string())]),
                ..template("ghcr", &[FOR_CACHE])
            },
            Template {
                image_tag_mutability: Some("SOMETHING_NEW".to_string()),
                ..template("quay", &[FOR_CACHE])
            },
            template("2024", &[FOR_CACHE]),
            template("ROOT", &[FOR_CACHE]),
            template("ghcr-replica", &["REPLICATION"]),
        ];
        let out = map_one(registry);

        let rules = out.manifests[0].document["spec"]["rules"].as_array().unwrap();
        assert_eq!(
            rules[0]["repositoryCreationTemplate"],
            json!({
                "enabled": true,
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

        let entries = &out.ledger.entries;
        assert_misfit(entries, TEMPLATE, "quay", "us-east-1", "SOMETHING_NEW");
        assert_misfit(entries, TEMPLATE, "2024", "us-east-1", "rule does not fit");
        assert_misfit(entries, TEMPLATE, "ROOT", "us-east-1", "no pull-through cache rule has this prefix");
        assert!(matches!(
            entry(entries, TEMPLATE, "ghcr-replica", "us-east-1"),
            Disposition::OutOfScope { .. }
        ));
        // 2 rules + 1 template adopted; 1 rule + 3 templates misfit; 1 template out of scope.
        assert_eq!(out.ledger.counts(), (3, 4, 1));
    }

    #[test]
    fn enhanced_scanning_fits_only_as_one_rule_of_plain_wildcards() {
        let scanned = |scanning: Option<Scanning>| {
            let mut registry = registry(vec![rule("ghcr", "ghcr.io")]);
            registry.scanning = scanning;
            map_one(registry)
        };

        let out = scanned(enhanced(&[("SCAN_ON_PUSH", &["ghcr/*", "prod-*"])]));
        assert_eq!(
            out.manifests[0].document["spec"]["enhancedScanning"],
            json!({
                "enabled": true,
                "scanFrequency": "SCAN_ON_PUSH",
                "repositoryFilters": [
                    { "filter": "ghcr/*", "filterType": "WILDCARD" },
                    { "filter": "prod-*", "filterType": "WILDCARD" },
                ],
            })
        );

        for (scanning, fragment) in [
            (enhanced(&[]), "0 scanning rules"),
            (
                enhanced(&[("CONTINUOUS_SCAN", &["ghcr/*"]), ("SCAN_ON_PUSH", &["quay/*"])]),
                "2 scanning rules",
            ),
            (enhanced(&[("MANUAL", &["ghcr/*"])]), "scan frequency MANUAL"),
            (enhanced(&[("CONTINUOUS_SCAN", &[])]), "no repository filter"),
            (enhanced(&[("CONTINUOUS_SCAN", &["*"])]), "without quotes"),
        ] {
            let out = scanned(scanning);
            assert_misfit(&out.ledger.entries, SCANNING, "100000000001", "us-east-1", fragment);
            // The rule is still imported, with scanning left alone.
            assert!(out.manifests[0].document["spec"].get("enhancedScanning").is_none());
            assert_eq!(out.ledger.counts(), (1, 1, 0));
        }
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

    #[test]
    fn a_registry_without_rules_is_not_read_any_further() {
        let mut aws = lone_account();
        answer(
            &mut aws,
            "100000000001",
            "us-east-1",
            "describe-pull-through-cache-rules",
            json!({ "pullThroughCacheRules": [] }),
        );
        let result = scan(&aws, &one_region()).unwrap();
        // Templates and scanning have no answer: asking would show up as unread.
        // (Other domains read too; only ECR reads count here.)
        assert!(!result.unread.iter().any(|unread| unread.call.starts_with("ecr ")), "{:?}", result.unread);
        assert!(result.inventory.ecr.registries.is_empty());
        assert!(result.manifests.is_empty());
        assert!(result.ledger.entries.is_empty());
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
        let unread: Vec<_> = result.unread.iter().filter(|unread| unread.call.starts_with("ecr ")).collect();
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
