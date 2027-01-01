//! ECR pull-through caches: the three managed resource kinds an
//! `ECRRegistryCache` renders, from `domains::ecr::Inventory`.
//!
//! The package renders nothing else (its templates `100`, `200` and `300`):
//! no IAM role or policy and no Secrets Manager secret. A rule's
//! `credentialArn` and `customRoleArn` are ARNs it passes on as text.
//!
//! How the provider names each kind (`config/externalname.go` of
//! provider-upjet-aws, `aws_ecr_*`) and what its Terraform resource reports
//! (`internal/service/ecr` of terraform-provider-aws):
//! - `PullThroughCacheRule`: the identifier from the provider, which is the
//!   rule's `ecr_repository_prefix`. The package renders it as the external
//!   name.
//! - `RegistryScanningConfiguration`: the identifier from the provider, which
//!   is the account id. The package renders it as the external name. `rule`
//!   and `rule.repository_filter` are sets.
//! - `RepositoryCreationTemplate`: `ecrRepositoryCreationTemplate()`, which
//!   takes the external name when there is one and `prefix` from the
//!   parameters otherwise. The package renders none, so the id is
//!   `forProvider.prefix`. `applied_for` is a set; the tag mutability
//!   exclusion filters are a list.
//!
//! Every `forProvider` field the templates set is one the scan reads, so
//! nothing is `unread`. So is every field with an `unstated:` rule below, and
//! `domains::ecr` states each that AWS has a value for. None of the three takes tags: a template's
//! `resourceTags` are tags for repositories it creates. They are a map the
//! provider replaces whole, so they are named in `sets`.
//!
//! Assumptions:
//! - Prefixes repeat across accounts and regions, so a resource is looked up
//!   in the region it renders and in the account its provider config
//!   reaches (`live::account_of`, which says how a provider config's name
//!   decides the account).
//! - A private registry's id is its account id.

use super::{account_of, Kind, Live};
use crate::commands::scan::core::Resource;
use crate::commands::scan::domains::ecr::{Filter, Registry};
use crate::commands::scan::domains::Inventory;
use serde_json::{json, Value};

const GROUP: &str = "ecr.aws.m.upbound.io";
const RULE: &str = "ecr:pull-through-cache-rule";
const TEMPLATE: &str = "ecr:repository-creation-template";
const SCANNING: &str = "ecr:registry-scanning-configuration";

pub(super) const KINDS: &[Kind] = &[
    Kind {
        group: GROUP,
        kind: "PullThroughCacheRule",
        ledger: RULE,
        // `internal/service/ecr/pull_through_cache_rule.go:136-141`.
        sets: &[
            "unstated:credentialArn",
            "unstated:customRoleArn",
            "unstated:upstreamRepositoryPrefix",
        ],
        live: rule,
    },
    Kind {
        group: GROUP,
        kind: "RepositoryCreationTemplate",
        ledger: TEMPLATE,
        // `internal/service/ecr/repository_creation_template.go:227-263`.
        // `encryptionConfiguration` left out passes only with its default: the
        // suppression covers the block's count and not what is in it
        // (`internal/verify/diff.go:16`).
        sets: &[
            "appliedFor",
            "resourceTags",
            "unstated:customRoleArn",
            "unstated:description",
            r#"unstated:encryptionConfiguration={"encryptionType":"AES256"}|"#,
            "unstated:encryptionConfiguration.encryptionType=AES256",
            "unstated:imageTagMutability=MUTABLE",
            "unstated:imageTagMutabilityExclusionFilter",
            "unstated:lifecyclePolicy",
            "unstated:repositoryPolicy",
        ],
        live: template,
    },
    Kind {
        group: GROUP,
        kind: "RegistryScanningConfiguration",
        ledger: SCANNING,
        sets: &["rule", "rule.repositoryFilter", "unstated:rule"],
        live: scanning,
    },
];

/// The registry a rendered resource is in: of the registries in its region
/// that `holds` accepts, the one its provider config reaches.
fn registry<'i>(
    inventory: &'i Inventory,
    rendered: &Value,
    holds: impl Fn(&Registry) -> bool,
) -> Option<&'i Registry> {
    let region = rendered["spec"]["forProvider"]["region"].as_str()?;
    let mut held = inventory
        .ecr
        .registries
        .iter()
        .filter(|registry| registry.region == region && holds(registry));
    if rendered["spec"]["providerConfigRef"]["name"].is_string() {
        let account = account_of(inventory, rendered)?;
        return held.find(|registry| registry.account == account);
    }
    // No account to go by: only an id that one registry has is an answer.
    match (held.next(), held.next()) {
        (Some(only), None) => Some(only),
        _ => None,
    }
}

fn at(kind: &str, id: &str, registry: &Registry) -> Resource {
    Resource::new(kind, id)
        .in_account(&registry.account)
        .in_region(&registry.region)
}

fn filters(filters: &[Filter]) -> Vec<Value> {
    filters
        .iter()
        .map(|filter| json!({ "filter": filter.filter, "filterType": filter.filter_type }))
        .collect()
}

fn rule(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let find = |registry: &Registry| {
        registry
            .rules
            .iter()
            .find(|rule| rule.prefix == external_name)
            .cloned()
    };
    let registry = registry(inventory, rendered, |registry| find(registry).is_some())?;
    let rule = find(registry)?;
    Some(Live {
        resource: at(RULE, &rule.prefix, registry),
        at_provider: json!({
            "id": rule.prefix,
            "region": registry.region,
            "registryId": registry.account,
            "ecrRepositoryPrefix": rule.prefix,
            "upstreamRegistryUrl": rule.upstream_registry_url,
            "credentialArn": rule.credential_arn,
            "customRoleArn": rule.custom_role_arn,
            "upstreamRepositoryPrefix": rule.upstream_repository_prefix,
        }),
        unread: &[],
    })
}

fn template(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let find = |registry: &Registry| {
        let mut templates = registry.templates.iter();
        templates
            .find(|template| template.prefix == external_name)
            .cloned()
    };
    let registry = registry(inventory, rendered, |registry| find(registry).is_some())?;
    let template = find(registry)?;
    // One block, as the provider reports it. No type means AWS reported none.
    let encryption = template
        .encryption_type
        .as_ref()
        .map(|encryption_type| json!([{ "encryptionType": encryption_type, "kmsKey": template.kms_key }]));
    Some(Live {
        resource: at(TEMPLATE, &template.prefix, registry),
        at_provider: json!({
            "id": template.prefix,
            "region": registry.region,
            "registryId": registry.account,
            "prefix": template.prefix,
            "appliedFor": template.applied_for,
            "description": template.description,
            "customRoleArn": template.custom_role_arn,
            "encryptionConfiguration": encryption,
            "imageTagMutability": template.image_tag_mutability,
            "imageTagMutabilityExclusionFilter": filters(&template.exclusion_filters),
            "lifecyclePolicy": template.lifecycle_policy,
            "repositoryPolicy": template.repository_policy,
            "resourceTags": template.resource_tags,
        }),
        unread: &[],
    })
}

fn scanning(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let registry = registry(inventory, rendered, |registry| {
        registry.account == external_name
    })?;
    // `None` is a configuration the scan could not read.
    let scanning = registry.scanning.as_ref()?;
    let rules: Vec<Value> = scanning
        .rules
        .iter()
        .map(|rule| json!({ "scanFrequency": rule.frequency, "repositoryFilter": filters(&rule.filters) }))
        .collect();
    Some(Live {
        resource: at(SCANNING, &registry.account, registry),
        at_provider: json!({
            "id": registry.account,
            "region": registry.region,
            "registryId": registry.account,
            "scanType": scanning.scan_type,
            "rule": rules,
        }),
        unread: &[],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scan::domains::ecr::Rule;
    use crate::commands::scan::verify::compare::{differences, Why};
    use crate::commands::scan::verify::testing::{demo, plan_of, under, Status};
    use std::collections::BTreeSet;

    const SHARED: &str = "555555555555";

    /// What the synthesizers read of a rendered resource.
    fn rendered(region: &str, provider_config: &str) -> Value {
        json!({
            "spec": {
                "forProvider": { "region": region },
                "providerConfigRef": { "name": provider_config, "kind": "ProviderConfig" },
            },
        })
    }

    fn kind(name: &str) -> &'static Kind {
        KINDS.iter().find(|kind| kind.kind == name).unwrap()
    }

    #[test]
    fn ecr_kinds_are_synthesized_from_the_inventory() {
        let result = demo();
        let inventory = &result.inventory;
        let virginia = rendered("us-east-1", "shared-services");
        let ireland = rendered("eu-west-1", "shared-services");

        let ghcr = rule(inventory, "ghcr", &virginia).expect("the ghcr rule");
        assert_eq!(
            ghcr.resource,
            at(RULE, "ghcr", &inventory.ecr.registries[0])
        );
        assert_eq!(
            (
                ghcr.resource.account.as_deref(),
                ghcr.resource.region.as_deref()
            ),
            (Some(SHARED), Some("us-east-1"))
        );
        assert_eq!(
            ghcr.at_provider,
            json!({
                "id": "ghcr",
                "region": "us-east-1",
                "registryId": SHARED,
                "ecrRepositoryPrefix": "ghcr",
                "upstreamRegistryUrl": "ghcr.io",
                "credentialArn": "arn:aws:secretsmanager:us-east-1:555555555555:secret:ecr-pullthroughcache/ghcr-AbCdEf",
                "customRoleArn": null,
                "upstreamRepositoryPrefix": null,
            })
        );
        let mirror = rule(inventory, "mirror", &ireland).expect("the ECR-to-ECR rule");
        assert_eq!(
            mirror.at_provider["customRoleArn"],
            "arn:aws:iam::555555555555:role/ecr-pull-through"
        );
        assert_eq!(mirror.at_provider["upstreamRepositoryPrefix"], "ROOT");
        // By the live prefix, not by the name the rule has in the XR.
        assert!(rule(inventory, "mirrors/k8s.io", &ireland).is_some());
        assert!(rule(inventory, "mirrors-k8s-io", &ireland).is_none());
        // Not in this region, and not a rule at all.
        assert!(rule(inventory, "ghcr", &ireland).is_none());
        assert!(rule(inventory, "ROOT", &virginia).is_none());

        let full =
            template(inventory, "mirrors/k8s.io", &ireland).expect("the template with every field");
        assert_eq!(full.resource.kind, TEMPLATE);
        assert_eq!(
            full.at_provider,
            json!({
                "id": "mirrors/k8s.io",
                "region": "eu-west-1",
                "registryId": SHARED,
                "prefix": "mirrors/k8s.io",
                "appliedFor": ["REPLICATION", "PULL_THROUGH_CACHE"],
                "description": "Images cached from registry.k8s.io",
                "customRoleArn": "arn:aws:iam::555555555555:role/ecr-repository-creation",
                "encryptionConfiguration": [{
                    "encryptionType": "KMS",
                    "kmsKey": "arn:aws:kms:eu-west-1:555555555555:key/1f2e3d4c-0000-4000-8000-5b6a7988aabb",
                }],
                "imageTagMutability": "IMMUTABLE_WITH_EXCLUSION",
                "imageTagMutabilityExclusionFilter": [{ "filter": "latest", "filterType": "WILDCARD" }],
                "lifecyclePolicy": null,
                "repositoryPolicy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"Pull\",\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::555555555555:root\"},\"Action\":[\"ecr:BatchGetImage\",\"ecr:GetDownloadUrlForLayer\"]}]}",
                "resourceTags": { "team": "platform", "source": "registry.k8s.io" },
            })
        );
        // A template of no rule's prefix.
        assert!(template(inventory, "ROOT", &virginia).is_some());
        assert!(template(inventory, "ghcr", &ireland).is_none());

        let scanned = scanning(inventory, SHARED, &virginia).expect("the scanning configuration");
        assert_eq!(
            scanned.resource,
            at(SCANNING, SHARED, &inventory.ecr.registries[0])
        );
        assert_eq!(
            scanned.at_provider,
            json!({
                "id": SHARED,
                "region": "us-east-1",
                "registryId": SHARED,
                "scanType": "ENHANCED",
                "rule": [
                    {
                        "scanFrequency": "CONTINUOUS_SCAN",
                        "repositoryFilter": [
                            { "filter": "ghcr/*", "filterType": "WILDCARD" },
                            { "filter": "docker-hub/*", "filterType": "WILDCARD" },
                        ],
                    },
                    { "scanFrequency": "SCAN_ON_PUSH", "repositoryFilter": [{ "filter": "*", "filterType": "WILDCARD" }] },
                ],
            })
        );
        // Enhanced with no rule is live too.
        assert_eq!(
            scanning(inventory, SHARED, &ireland).unwrap().at_provider["rule"],
            json!([])
        );
        assert!(scanning(inventory, "999999999999", &virginia).is_none());
    }

    #[test]
    fn a_prefix_in_several_accounts_is_found_in_the_one_the_provider_config_reaches() {
        let mut result = demo();
        let registries = &mut result.inventory.ecr.registries;
        let shared = registries[0].clone();
        assert_eq!(
            (shared.account.as_str(), shared.region.as_str()),
            (SHARED, "us-east-1")
        );
        // The same registry again in Dev and in the management account.
        for account in ["999999999999", "111111111111"] {
            let mut copy = shared.clone();
            copy.account = account.to_string();
            copy.rules[0].upstream_registry_url = format!("{account}.example");
            registries.push(copy);
        }
        let inventory = &result.inventory;
        let prefix = shared.rules[0].prefix.as_str();
        let found = |provider_config: &str| {
            let live = rule(inventory, prefix, &rendered("us-east-1", provider_config))?;
            live.resource.account
        };

        assert_eq!(found("shared-services").as_deref(), Some(SHARED));
        assert_eq!(found("dev").as_deref(), Some("999999999999"));
        // Any other name is the Foundation's own, which reaches the management account.
        assert_eq!(found("default").as_deref(), Some("111111111111"));
        assert_eq!(found("org-root").as_deref(), Some("111111111111"));
        // The templates and the scanning configuration go by the same account.
        let dev = rendered("us-east-1", "dev");
        assert_eq!(
            template(inventory, "ghcr", &dev)
                .unwrap()
                .resource
                .account
                .as_deref(),
            Some("999999999999")
        );
        assert!(scanning(inventory, "999999999999", &dev).is_some());
        // A provider config that reaches another account imports nothing.
        assert!(scanning(inventory, SHARED, &dev).is_none());
        // With no provider config an id three registries have names none of them.
        let no_account = json!({ "spec": { "forProvider": { "region": "us-east-1" } } });
        assert!(rule(inventory, prefix, &no_account).is_none());

        // Partner Lab is not in the Foundation: no provider config reaches it.
        assert!(rule(inventory, "quay", &rendered("us-east-1", "partner-lab")).is_none());
        assert!(rule(inventory, "quay", &rendered("us-east-1", "default")).is_none());
    }

    #[test]
    fn a_lone_account_is_reached_by_the_foundations_own_provider_config() {
        let mut inventory = Inventory::default();
        inventory.caller.account = "100000000001".to_string();
        inventory.ecr.registries.push(Registry {
            account: "100000000001".to_string(),
            region: "us-east-1".to_string(),
            rules: vec![Rule {
                prefix: "quay".to_string(),
                upstream_registry_url: "quay.io".to_string(),
                ..Rule::default()
            }],
            ..Registry::default()
        });
        let live = rule(&inventory, "quay", &rendered("us-east-1", "default")).expect("the rule");
        assert_eq!(live.resource.account.as_deref(), Some("100000000001"));
        // Its scanning configuration could not be read, so there is none to import.
        assert!(scanning(
            &inventory,
            "100000000001",
            &rendered("us-east-1", "default")
        )
        .is_none());
    }

    #[test]
    fn order_is_ignored_only_where_the_provider_has_a_set() {
        let result = demo();
        let inventory = &result.inventory;
        // Of what is stated: these state only the fields asked about.
        let paths = |kind: &Kind, live: &Live, for_provider: Value| -> Vec<String> {
            let found = differences(&for_provider, live, kind.sets).into_iter();
            found
                .filter(|difference| difference.why != Why::Unstated)
                .map(|difference| difference.path)
                .collect()
        };

        let live = scanning(inventory, SHARED, &rendered("us-east-1", "shared-services")).unwrap();
        let wildcard = |filter: &str| json!({ "filter": filter, "filterType": "WILDCARD" });
        let rules = |filters: [&str; 2]| {
            json!({
                "region": "us-east-1",
                "scanType": "ENHANCED",
                "rule": [
                    { "scanFrequency": "SCAN_ON_PUSH", "repositoryFilter": [wildcard("*")] },
                    { "scanFrequency": "CONTINUOUS_SCAN", "repositoryFilter": filters.map(wildcard) },
                ],
            })
        };
        // Rules and their filters in another order than live.
        let none: Vec<String> = Vec::new();
        assert_eq!(
            paths(
                kind("RegistryScanningConfiguration"),
                &live,
                rules(["docker-hub/*", "ghcr/*"])
            ),
            none
        );
        assert_eq!(
            paths(
                kind("RegistryScanningConfiguration"),
                &live,
                rules(["docker-hub/*", "quay/*"])
            ),
            ["spec.forProvider.rule"]
        );

        let live = template(
            inventory,
            "mirrors/k8s.io",
            &rendered("eu-west-1", "shared-services"),
        )
        .unwrap();
        let applied_for = json!({ "prefix": "mirrors/k8s.io", "appliedFor": ["PULL_THROUGH_CACHE", "REPLICATION"] });
        assert_eq!(
            paths(kind("RepositoryCreationTemplate"), &live, applied_for),
            none
        );
        // Tags the template does not set would be removed: the map is replaced whole.
        let fewer =
            json!({ "appliedFor": ["PULL_THROUGH_CACHE"], "resourceTags": { "team": "platform" } });
        assert_eq!(
            paths(kind("RepositoryCreationTemplate"), &live, fewer),
            [
                "spec.forProvider.appliedFor",
                "spec.forProvider.resourceTags.source"
            ]
        );
    }

    // Run with the packages the generated specs target (see `testing.rs`):
    //
    //   HOPS_PACKAGES_DIR=<dir> HOPS_PACKAGE_OVERRIDES=<ecr-registry-cache checkout> \
    //     cargo test --bin hops-cli scan::verify::live::ecr -- --ignored --nocapture
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn every_rendered_ecr_resource_imports_what_the_scan_adopted_and_plans_no_change() {
        let result = demo();
        let report = plan_of(&result, &["ECRRegistryCache"]);
        for xr in &report.xrs {
            assert_eq!(xr.problems, Vec::<String>::new(), "{}", xr.xr);
        }
        let resources = under(&report, "ECRRegistryCache");
        let of_kind = |kind: &str| -> Vec<_> {
            resources
                .iter()
                .filter(|resource| resource.kind == kind)
                .collect()
        };
        for resource in &resources {
            println!(
                "{}/{}: {:?} {} {:?}",
                resource.kind,
                resource.name,
                resource.status,
                resource.detail,
                resource.differences
            );
        }
        // Nothing but the three kinds, one per adopted resource: 6 rules,
        // 5 templates (2 of no rule's prefix), 2 scanning (1 with no rule).
        assert_eq!(resources.len(), 13);
        assert_eq!(of_kind("PullThroughCacheRule").len(), 6);
        assert_eq!(of_kind("RepositoryCreationTemplate").len(), 5);
        assert_eq!(of_kind("RegistryScanningConfiguration").len(), 2);

        for resource in of_kind("PullThroughCacheRule")
            .into_iter()
            .chain(of_kind("RegistryScanningConfiguration"))
        {
            assert_eq!(
                resource.status,
                Status::AdoptedExact,
                "{}/{}",
                resource.kind,
                resource.name
            );
            assert!(resource.live.is_some());
        }
        // The package renders no external name for a template: the provider
        // takes `forProvider.prefix`, and so does the check.
        for resource in of_kind("RepositoryCreationTemplate") {
            assert_eq!(
                resource.status,
                Status::AdoptedExact,
                "{}: {:?}",
                resource.name,
                resource.differences
            );
            assert_eq!(
                resource.external_name.as_deref(),
                resource.live.as_ref().map(|live| live.id.as_str())
            );
        }

        let ecr = |kind: &str| kind.starts_with("ecr:");
        // Nothing rendered imports a resource the scan did not adopt.
        let unledgered: Vec<_> = report
            .imported_but_not_adopted
            .iter()
            .filter(|import| ecr(&import.live.kind))
            .collect();
        assert!(unledgered.is_empty(), "{unledgered:?}");
        // And every adopted rule, template and scanning configuration is imported.
        let not_imported: Vec<_> = report
            .adopted_but_not_imported
            .iter()
            .filter(|missing| ecr(&missing.live.kind))
            .collect();
        assert!(not_imported.is_empty(), "{not_imported:?}");
    }

    /// The same files with something wrong in them: each wrong import is
    /// reported, and every other one stays exact.
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn demo_imports_with_something_wrong_are_not_exact() {
        let mut result = demo();
        for manifest in &mut result.manifests {
            // Other XRs name the account the same way.
            if manifest.document["kind"] != "ECRRegistryCache"
                || manifest.document["spec"]["accountId"] != SHARED
            {
                continue;
            }
            let spec = &mut manifest.document["spec"];
            if spec["region"] == "us-east-1" {
                // A template for another scenario, one of a prefix that has
                // none, and no scanning rule where there are two.
                let templates = spec["repositoryCreationTemplates"].as_array_mut().unwrap();
                assert_eq!(
                    (&templates[0]["prefix"], &templates[1]["prefix"]),
                    (&json!("apps"), &json!("ROOT"))
                );
                templates[0]["appliedFor"] = json!(["REPLICATION"]);
                templates[1]["prefix"] = json!("root");
                spec["enhancedScanning"] = json!({ "enabled": true, "defaultRule": false });
            } else {
                // The rule the package makes when it is not told not to.
                spec["enhancedScanning"] = json!({ "enabled": true });
            }
        }
        let report = plan_of(&result, &["ECRRegistryCache"]);
        let found: BTreeSet<(String, String, String)> = under(&report, "ECRRegistryCache")
            .into_iter()
            .filter(|resource| resource.status != Status::AdoptedExact)
            .map(|resource| {
                println!(
                    "{}/{}: {:?} {} {:?}",
                    resource.kind,
                    resource.name,
                    resource.status,
                    resource.detail,
                    resource.differences
                );
                let paths: Vec<&str> = resource
                    .differences
                    .iter()
                    .map(|difference| difference.path.as_str())
                    .collect();
                (
                    resource.name.clone(),
                    format!("{:?}", resource.status),
                    paths.join(" "),
                )
            })
            .collect();
        let differs = |name: &str, path: &str| {
            (
                name.to_string(),
                "AdoptedWithDifferences".to_string(),
                format!("spec.forProvider.{path}"),
            )
        };
        assert_eq!(
            found,
            BTreeSet::from([
                differs("shared-services-us-east-1-template-apps", "appliedFor"),
                (
                    "shared-services-us-east-1-template-root".to_string(),
                    "WouldCreate".to_string(),
                    String::new()
                ),
                differs("shared-services-us-east-1", "rule"),
                differs("shared-services-eu-west-1", "rule"),
            ])
        );
    }
}
