//! AWS Organizations: `Organization`, `OrganizationalUnit`, `Account`,
//! `DelegatedAdministrator`, `Policy` and `PolicyAttachment`, from
//! `domains::organization::Inventory`.
//!
//! What the scan could not read is left out of `at_provider` and named in
//! `unread`: the tags of a unit, an account or a policy whose tags read
//! failed (and of an account no import is written for, whose tags are not
//! read), the organization's policy types or trusted services, a policy's
//! document (never read for one of AWS's own). This file is also the worked
//! example the instructions in `live/mod.rs` point at.
//!
//! The two policy kinds, as the provider's Terraform resources read them
//! (`internal/service/organizations/` of upbound/terraform-provider-aws at
//! 582d6d5ef287, the commit provider-upjet-aws v2.11.0 builds from):
//! - `Policy`: its read sets `arn`, `content`, `description`, `name` and
//!   `type` from `DescribePolicy` (`policy.go:132-136`), and the tags
//!   interceptor its tags by its id (`policy.go:32`). `content` is declared
//!   `json:`: the schema has `DiffSuppressFunc:
//!   verify.SuppressEquivalentJSONDiffs` (`policy.go:59`), which compares
//!   two documents as JSON and not as IAM policies, so `"Action": "x"` and
//!   `"Action": ["x"]` are a difference here. A policy AWS manages is read
//!   like any other (`policy.go:138` only warns; the refusal at `:217` is
//!   in Terraform's import, which the provider does not run: upjet refreshes,
//!   `pkg/controller/external_tfpluginsdk.go:573`), so one is found, and is
//!   then imported but not adopted.
//! - `PolicyAttachment`: identified by `<target id>:<policy id>`, from its
//!   own fields (`identity.rs`). Its read looks the target up among the
//!   policy's targets (`policy_attachment.go:95`, `:158-166`) and sets
//!   `policy_id` and `target_id` (`policy_attachment.go:107-108`), nothing
//!   else: found when the policy is attached to that target.
//!
//! Fields a composition leaves out: every one with an `unstated:` rule below
//! is read and stated. The organization's three always, also when empty (one
//! of them unread, and the organization is not adopted), a policy's `type`
//! always, and its `description` when it has one. So of a resource the scan
//! adopted only tags can be unread, and only when AWS did not answer.

use super::{Kind, Live};
use crate::commands::scan::core::Resource;
use crate::commands::scan::domains::organization::Tags;
use crate::commands::scan::domains::Inventory;
use serde_json::{json, Value};

const GROUP: &str = "organizations.aws.m.upbound.io";

pub(super) const KINDS: &[Kind] = &[
    Kind {
        group: GROUP,
        kind: "Organization",
        ledger: "organizations:organization",
        sets: &[
            "awsServiceAccessPrincipals",
            "enabledPolicyTypes",
            // `internal/service/organizations/organization.go:287-353`.
            "unstated:awsServiceAccessPrincipals",
            "unstated:enabledPolicyTypes",
            "unstated:featureSet=ALL",
        ],
        live: organization,
    },
    Kind {
        group: GROUP,
        kind: "OrganizationalUnit",
        ledger: "organizations:organizational-unit",
        sets: &[],
        live: organizational_unit,
    },
    Kind {
        group: GROUP,
        kind: "Account",
        ledger: "organizations:account",
        sets: &[],
        live: account,
    },
    Kind {
        group: GROUP,
        kind: "DelegatedAdministrator",
        ledger: "organizations:delegated-administrator",
        sets: &[],
        live: delegated_administrator,
    },
    Kind {
        group: GROUP,
        kind: "Policy",
        ledger: "organizations:policy",
        sets: &[
            "json:content",
            "unstated:description",
            "unstated:type=SERVICE_CONTROL_POLICY",
        ],
        live: policy,
    },
    Kind {
        group: GROUP,
        kind: "PolicyAttachment",
        ledger: "organizations:policy-attachment",
        sets: &[],
        live: policy_attachment,
    },
];

fn organization(inventory: &Inventory, external_name: &str, _: &Value) -> Option<Live> {
    let org = &inventory.organization;
    if !org.present || org.id != external_name {
        return None;
    }
    // The provider reports the policy types enabled on the (one) root.
    let enabled_policy_types = org
        .roots
        .first()
        .map(|root| root.policy_types.clone())
        .unwrap_or_default();
    let roots: Vec<Value> = org
        .roots
        .iter()
        .map(|root| {
            json!({
                "id": root.id,
                "name": root.name,
                "policyTypes": root
                    .policy_types
                    .iter()
                    .map(|policy| json!({ "type": policy, "status": "ENABLED" }))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    let mut at_provider = json!({
        "id": org.id,
        "featureSet": org.feature_set,
        "masterAccountId": org.management_account_id,
        "awsServiceAccessPrincipals": org.service_principals,
        "enabledPolicyTypes": enabled_policy_types,
        "roots": roots,
    });
    // An empty list the scan did not read is not "none".
    let unread: &'static [&'static str] =
        match (org.roots.is_empty(), org.service_principals_unread) {
            (false, false) => &[],
            (true, false) => &["enabledPolicyTypes"],
            (false, true) => &["awsServiceAccessPrincipals"],
            (true, true) => &["enabledPolicyTypes", "awsServiceAccessPrincipals"],
        };
    if let Some(fields) = at_provider.as_object_mut() {
        fields.retain(|field, _| !unread.contains(&field.as_str()));
    }
    Some(Live {
        resource: Resource::new("organizations:organization", &org.id),
        at_provider,
        unread,
    })
}

/// `at_provider` with the live tags, or with `tags` named as unread.
fn tagged(mut at_provider: Value, tags: &Option<Tags>) -> (Value, &'static [&'static str]) {
    match tags {
        Some(tags) => {
            at_provider["tags"] = json!(tags);
            (at_provider, &[])
        }
        None => (at_provider, &["tags"]),
    }
}

fn organizational_unit(inventory: &Inventory, external_name: &str, _: &Value) -> Option<Live> {
    let unit = inventory
        .organization
        .units
        .iter()
        .find(|unit| unit.id == external_name)?;
    let at_provider = json!({ "id": unit.id, "name": unit.name, "parentId": unit.parent_id });
    let (at_provider, unread) = tagged(at_provider, &unit.tags);
    Some(Live {
        resource: Resource::new("organizations:organizational-unit", &unit.id),
        at_provider,
        unread,
    })
}

fn account(inventory: &Inventory, external_name: &str, _: &Value) -> Option<Live> {
    let account = inventory
        .organization
        .accounts
        .iter()
        .find(|account| account.id == external_name)?;
    let at_provider = json!({
        "id": account.id,
        "name": account.name,
        "email": account.email,
        "parentId": account.parent_id,
        "status": account.status,
    });
    let (at_provider, unread) = tagged(at_provider, &account.tags);
    Some(Live {
        resource: Resource::new("organizations:account", &account.id),
        at_provider,
        unread,
    })
}

/// The provider derives this identifier from the fields,
/// `<account id>/<service principal>`, which is also the ledger's id.
fn delegated_administrator(inventory: &Inventory, external_name: &str, _: &Value) -> Option<Live> {
    let (account_id, service_principal) = external_name.split_once('/')?;
    let admin = inventory
        .organization
        .delegated_admins
        .iter()
        .find(|admin| {
            admin.account_id == account_id && admin.service_principal == service_principal
        })?;
    Some(Live {
        resource: Resource::new("organizations:delegated-administrator", external_name),
        at_provider: json!({
            "id": external_name,
            "accountId": admin.account_id,
            "servicePrincipal": admin.service_principal,
        }),
        unread: &[],
    })
}

fn policy(inventory: &Inventory, external_name: &str, _: &Value) -> Option<Live> {
    let policy = inventory
        .organization
        .policies
        .iter()
        .find(|policy| policy.id == external_name)?;
    let mut at_provider = json!({
        "id": policy.id,
        "arn": policy.arn,
        "name": policy.name,
        "type": policy.kind,
        "description": policy.description,
    });
    if let Some(content) = &policy.content {
        at_provider["content"] = json!(content);
    }
    let (at_provider, unread) = match (tagged(at_provider, &policy.tags), &policy.content) {
        ((at_provider, _), None) if policy.tags.is_none() => {
            (at_provider, &["content", "tags"][..])
        }
        ((at_provider, _), None) => (at_provider, &["content"][..]),
        (tagged, Some(_)) => tagged,
    };
    Some(Live {
        resource: Resource::new("organizations:policy", &policy.id),
        at_provider,
        unread,
    })
}

/// The provider derives this identifier from the fields,
/// `<target id>:<policy id>`, which is also the ledger's id. Neither id
/// holds a `:`.
fn policy_attachment(inventory: &Inventory, external_name: &str, _: &Value) -> Option<Live> {
    let (target_id, policy_id) = external_name.split_once(':')?;
    let policy = inventory
        .organization
        .policies
        .iter()
        .find(|policy| policy.id == policy_id)?;
    // Not known to be attached there, also when the targets were not read.
    let target = policy
        .targets
        .iter()
        .flatten()
        .find(|target| target.id == target_id)?;
    Some(Live {
        resource: Resource::new("organizations:policy-attachment", external_name),
        at_provider: json!({ "id": external_name, "policyId": policy.id, "targetId": target.id }),
        unread: &[],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scan::core::Disposition;
    use crate::commands::scan::synth::OrgBuilder;
    use crate::commands::scan::verify::packages::Package;
    use crate::commands::scan::verify::render::{Rendered, Renderer};
    use crate::commands::scan::verify::testing::{
        demo, demo_organization, package_overrides, packages_dir, plan_of, under, PlanReport,
        Status,
    };
    use crate::commands::scan::verify::{check_with, Checker};
    use crate::commands::scan::{scan, ScanOptions, ScanResult};
    use std::sync::Mutex;

    // The pure pattern: an inventory in, a `Live` out. No Docker, no packages.
    #[test]
    fn organization_kinds_are_synthesized_from_the_inventory() {
        let result = demo();
        let inventory = &result.inventory;
        let rendered = Value::Null;

        let org = organization(inventory, "o-acme0demo1", &rendered).expect("the organization");
        assert_eq!(
            org.resource,
            Resource::new("organizations:organization", "o-acme0demo1")
        );
        assert_eq!(org.at_provider["masterAccountId"], "111111111111");
        assert_eq!(org.at_provider["roots"][0]["id"], "r-demo");
        assert_eq!(
            org.at_provider["enabledPolicyTypes"],
            json!(["SERVICE_CONTROL_POLICY", "TAG_POLICY"])
        );
        assert!(organization(inventory, "o-other", &rendered).is_none());

        let unit = organizational_unit(inventory, "ou-demo-prod", &rendered).expect("a nested OU");
        assert_eq!(
            unit.at_provider,
            json!({
                "id": "ou-demo-prod", "name": "Prod", "parentId": "ou-demo-workloads",
                "tags": { "Environment": "prod" },
            })
        );
        assert!(unit.unread.is_empty());
        assert!(organizational_unit(inventory, "ou-gone", &rendered).is_none());

        let account = account(inventory, "222222222222", &rendered).expect("an account");
        assert_eq!(account.at_provider["name"], "Log Archive");
        assert_eq!(account.at_provider["parentId"], "ou-demo-security");
        // Read, and there are none: that is a value, not something unread.
        assert_eq!(account.at_provider["tags"], json!({}));
        assert!(account.unread.is_empty());
        assert!(super::account(inventory, "000000000000", &rendered).is_none());
    }

    #[test]
    fn nothing_of_an_adopted_resource_is_unread_when_aws_answered() {
        let result = demo();
        let mut adopted = 0;
        for known in KINDS {
            let of_kind = result
                .ledger
                .entries
                .iter()
                .filter(|entry| entry.resource.kind == known.ledger);
            for entry in
                of_kind.filter(|entry| matches!(entry.disposition, Disposition::Adopted { .. }))
            {
                let live = (known.live)(&result.inventory, &entry.resource.id, &Value::Null)
                    .expect("what the scan adopted");
                assert!(
                    live.unread.is_empty(),
                    "{} {}: {:?}",
                    known.kind,
                    entry.resource.id,
                    live.unread
                );
                adopted += 1;
            }
        }
        // The organization, 11 units, 10 accounts, 3 delegations, 7 policies and their 11 attachments.
        assert_eq!(adopted, 43);
    }

    #[test]
    fn what_the_scan_did_not_read_is_named_not_shown_as_empty() {
        let mut result = demo();
        let rendered = Value::Null;
        // The management account's tags are not read: no import is written for it.
        let management = account(&result.inventory, "111111111111", &rendered).unwrap();
        assert!(management.at_provider.get("tags").is_none());
        assert_eq!(management.unread, ["tags"]);

        let org = &mut result.inventory.organization;
        org.units[0].tags = None;
        org.roots.clear();
        org.service_principals.clear();
        org.service_principals_unread = true;
        let unit = organizational_unit(&result.inventory, "ou-demo-security", &rendered).unwrap();
        assert!(unit.at_provider.get("tags").is_none());
        assert_eq!(unit.unread, ["tags"]);
        let org = organization(&result.inventory, "o-acme0demo1", &rendered).unwrap();
        assert_eq!(
            org.unread,
            ["enabledPolicyTypes", "awsServiceAccessPrincipals"]
        );
        assert!(org.at_provider.get("enabledPolicyTypes").is_none());
        assert!(org.at_provider.get("awsServiceAccessPrincipals").is_none());
        assert_eq!(org.at_provider["featureSet"], "ALL");
    }

    #[test]
    fn a_delegated_administrator_is_found_by_account_and_service() {
        let result = demo();
        let rendered = Value::Null;
        let admin = delegated_administrator(
            &result.inventory,
            "444444444444/ipam.amazonaws.com",
            &rendered,
        )
        .unwrap();
        assert_eq!(
            admin.resource,
            Resource::new(
                "organizations:delegated-administrator",
                "444444444444/ipam.amazonaws.com"
            )
        );
        assert_eq!(admin.at_provider["servicePrincipal"], "ipam.amazonaws.com");
        assert!(delegated_administrator(
            &result.inventory,
            "444444444444/sso.amazonaws.com",
            &rendered
        )
        .is_none());
        assert!(delegated_administrator(&result.inventory, "444444444444", &rendered).is_none());
    }

    #[test]
    fn a_policy_is_what_describe_policy_says_and_an_attachment_is_found_by_target_and_policy() {
        let mut result = demo();
        let rendered = Value::Null;
        let root_user = policy(&result.inventory, "p-demo0003", &rendered).expect("a policy");
        assert_eq!(
            root_user.resource,
            Resource::new("organizations:policy", "p-demo0003")
        );
        assert!(root_user.unread.is_empty());
        let content = root_user.at_provider["content"].as_str().unwrap();
        assert!(content.contains("DenyRoot"), "{content}");
        assert_eq!(
            root_user.at_provider,
            json!({
                "id": "p-demo0003",
                "arn": "arn:aws:organizations::111111111111:policy/o-acme0demo1/service_control_policy/p-demo0003",
                "name": "Deny Root User",
                "type": "SERVICE_CONTROL_POLICY",
                "description": "Nobody signs in as root in a member account",
                "content": content,
                "tags": { "Owner": "Team: Security" },
            })
        );
        assert!(policy(&result.inventory, "p-demo9999", &rendered).is_none());
        // AWS's own is there to be found, and the scan read nothing more of it.
        let aws_own = policy(&result.inventory, "p-FullAWSAccess", &rendered).unwrap();
        assert_eq!(aws_own.unread, ["content", "tags"]);
        assert!(aws_own.at_provider.get("content").is_none());

        let on_root = policy_attachment(&result.inventory, "r-demo:p-demo0003", &rendered).unwrap();
        assert_eq!(
            on_root.resource,
            Resource::new("organizations:policy-attachment", "r-demo:p-demo0003")
        );
        assert_eq!(
            on_root.at_provider,
            json!({ "id": "r-demo:p-demo0003", "policyId": "p-demo0003", "targetId": "r-demo" })
        );
        // Another target, another policy, the two the other way round, and one alone.
        for wrong in [
            "ou-demo-security:p-demo0003",
            "r-demo:p-demo0002",
            "p-demo0003:r-demo",
            "p-demo0003",
        ] {
            assert!(
                policy_attachment(&result.inventory, wrong, &rendered).is_none(),
                "{wrong}"
            );
        }

        // What was not read is named; an attachment that was not read is not found.
        for known in &mut result.inventory.organization.policies {
            known.targets = None;
            if known.id == "p-demo0003" {
                known.tags = None;
            } else {
                known.content = None;
            }
        }
        assert_eq!(
            policy(&result.inventory, "p-demo0003", &rendered)
                .unwrap()
                .unread,
            ["tags"]
        );
        let unread = policy(&result.inventory, "p-demo0002", &rendered).unwrap();
        assert_eq!(
            (unread.unread, unread.at_provider.get("content")),
            (&["content"][..], None)
        );
        assert!(policy_attachment(&result.inventory, "r-demo:p-demo0003", &rendered).is_none());
    }

    #[test]
    fn no_organization_means_no_live_organization() {
        let inventory = Inventory::default();
        assert!(organization(&inventory, "", &Value::Null).is_none());
    }

    // The Docker pattern: render the generated XRs and look at what the
    // check made of this domain's managed resources. Run with:
    //
    //   HOPS_PACKAGES_DIR=<dir> HOPS_PACKAGE_OVERRIDES=<dir>:<dir> \
    //     cargo test --bin hops-cli scan::verify::live::organization -- --ignored --nocapture
    //
    // The Foundation and Organization packages must be ones that take what
    // an import states (`organization.featureSet`, `forProvider` of a unit
    // and of an account, `accountId` of a delegated administrator, and
    // `policies`).
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn every_rendered_organization_resource_is_proven_exact() {
        let report = plan_of(&demo_organization(), &["Foundation"]);
        assert_eq!(report.xrs[0].problems, Vec::<String>::new());
        let resources = under(&report, "Organization");
        // What the scan adopted: the organization, 11 units, 10 accounts, 3
        // delegations, 7 policies and the 11 things they are attached to.
        for (kind, adopted) in [
            ("Organization", 1),
            ("OrganizationalUnit", 11),
            ("Account", 10),
            ("DelegatedAdministrator", 3),
            ("Policy", 7),
            ("PolicyAttachment", 11),
        ] {
            let of_kind: Vec<_> = resources
                .iter()
                .filter(|resource| resource.kind == kind)
                .collect();
            assert_eq!(of_kind.len(), adopted, "{kind}");
            for resource in of_kind {
                println!(
                    "{kind}/{}: {:?} {}",
                    resource.name, resource.status, resource.detail
                );
                // Found live, compared, and nothing would change.
                assert_eq!(
                    resource.status,
                    Status::AdoptedExact,
                    "{kind}/{}: {:?}",
                    resource.name,
                    resource.differences
                );
                assert!(resource.live.is_some());
            }
        }
        for kind in KINDS.iter().map(|kind| kind.ledger) {
            assert!(
                report
                    .adopted_but_not_imported
                    .iter()
                    .all(|missing| missing.live.kind != kind),
                "{kind}"
            );
            assert!(
                report
                    .imported_but_not_adopted
                    .iter()
                    .all(|extra| extra.live.kind != kind),
                "{kind}"
            );
        }
    }

    // The scan counts it as adopted, so the Foundation has to render it.
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn an_organization_with_only_its_management_account_is_proven_exact() {
        let options = ScanOptions {
            name: "acme",
            namespace: "default",
            provider_config: "default",
            regions: Vec::new(),
            only: vec!["organization alone".to_string()],
        };
        let result = scan(&OrgBuilder::new("o-test", "100000000001").build(), &options).unwrap();
        let report = plan_of(&result, &["Foundation"]);
        assert_eq!(report.xrs[0].problems, Vec::<String>::new());
        let found: Vec<_> = under(&report, "Organization")
            .iter()
            .map(|resource| (resource.kind.as_str(), resource.status))
            .collect();
        assert_eq!(found, [("Organization", Status::AdoptedExact)]);
        assert_eq!((report.headline.adopted, report.headline.exact), (1, 1));
    }

    /// Units with names of 100 characters, as deep as AWS nests them, an
    /// account in each of the lower three, and a policy on each of those
    /// units and on the account at the bottom. The first two units are
    /// written under their paths; the third stands alone, the fourth is
    /// written below it, and the fifth stands alone again.
    fn deep_organization() -> ScanResult {
        let mut org = OrgBuilder::new("o-test", "100000000001");
        let mut parent = org.root();
        org.policy(
            "p-ab12cdef",
            "guard",
            "SERVICE_CONTROL_POLICY",
            "",
            r#"{"Version":"2012-10-17","Statement":[]}"#,
        );
        for level in 1..=5 {
            parent = org.unit(
                &parent,
                &format!("ou-ab12-level00{level}"),
                &level.to_string().repeat(100),
            );
            org.tag(&parent, "Level", &level.to_string());
            if level > 2 {
                org.account(
                    &parent,
                    &format!("10000000001{level}"),
                    &format!("App {level}"),
                    &format!("app{level}@example.com"),
                    "ACTIVE",
                );
                org.attach("p-ab12cdef", &parent);
            }
        }
        org.attach("p-ab12cdef", "100000000015");
        let options = ScanOptions {
            name: "acme",
            namespace: "default",
            provider_config: "default",
            regions: Vec::new(),
            only: vec!["organization alone".to_string()],
        };
        let result = scan(&org.build(), &options).unwrap();
        let paths: Vec<&str> = units(&result)
            .iter()
            .map(|unit| unit["path"].as_str().unwrap())
            .collect();
        let name = |level: usize| level.to_string().repeat(100);
        assert_eq!(
            paths,
            [
                name(1),
                format!("{}/ou-ab12-level002", name(1)),
                "ou-ab12-level003".to_string(),
                format!("ou-ab12-level003/{}", name(4)),
                "ou-ab12-level005".to_string(),
            ]
        );
        assert_eq!(result.ledger.counts().1, 0);
        result
    }

    fn units(result: &ScanResult) -> &Vec<Value> {
        result.manifests[0].document["spec"]["organizationalUnits"]
            .as_array()
            .unwrap()
    }

    /// (kind, live id, status), for everything of the organization that
    /// imports something the scan saw.
    fn outcomes(report: &PlanReport) -> Vec<(&str, &str, Status)> {
        let mut found: Vec<_> = under(report, "Organization")
            .into_iter()
            .filter_map(|resource| {
                Some((
                    resource.kind.as_str(),
                    resource.live.as_ref()?.id.as_str(),
                    resource.status,
                ))
            })
            .collect();
        found.sort_by_key(|found| (found.0, found.1));
        found
    }

    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn units_too_deep_for_their_paths_and_all_in_them_are_proven_exact() {
        let (report, rendered) = plan_and_objects(&deep_organization());
        assert_eq!(report.xrs[0].problems, Vec::<String>::new());
        let exact = Status::AdoptedExact;
        assert_eq!(
            outcomes(&report),
            [
                ("Account", "100000000013", exact),
                ("Account", "100000000014", exact),
                ("Account", "100000000015", exact),
                ("Organization", "o-test", exact),
                ("OrganizationalUnit", "ou-ab12-level001", exact),
                ("OrganizationalUnit", "ou-ab12-level002", exact),
                ("OrganizationalUnit", "ou-ab12-level003", exact),
                ("OrganizationalUnit", "ou-ab12-level004", exact),
                ("OrganizationalUnit", "ou-ab12-level005", exact),
                ("Policy", "p-ab12cdef", exact),
                ("PolicyAttachment", "100000000015:p-ab12cdef", exact),
                ("PolicyAttachment", "ou-ab12-level003:p-ab12cdef", exact),
                ("PolicyAttachment", "ou-ab12-level004:p-ab12cdef", exact),
                ("PolicyAttachment", "ou-ab12-level005:p-ab12cdef", exact),
            ]
        );
        assert_eq!((report.headline.adopted, report.headline.exact), (14, 14));
        // And no object of any kind has a name Kubernetes would refuse. The
        // longest are the Usages': one for each unit, account and attachment.
        let names = |kind: &str| -> std::collections::BTreeSet<&str> {
            rendered
                .iter()
                .filter(|object| object["kind"] == kind)
                .map(|object| object["metadata"]["name"].as_str().unwrap())
                .collect()
        };
        assert_eq!(names("Usage").len(), 5 + 3 + 4, "{:?}", names("Usage"));
        assert!(
            names("Usage").contains("delete-ou-ou-ab12-level003-before-acme"),
            "{:?}",
            names("Usage")
        );
        for object in &rendered {
            let name = object["metadata"]["name"].as_str().unwrap();
            assert!(name.len() <= 253, "{name} has {} characters", name.len());
        }
    }

    // The same with imports that are wrong on purpose.
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn a_unit_that_stands_alone_is_exact_only_with_its_own_parent_and_id() {
        let mut result = deep_organization();
        let units = result.manifests[0].document["spec"]["organizationalUnits"]
            .as_array_mut()
            .unwrap();
        // The third is said to be in the first, and the fifth has an id no unit has.
        units[2]["forProvider"]["parentId"] = json!("ou-ab12-level001");
        units[4]["externalName"] = json!("ou-ab12-level999");
        let report = plan_of(&result, &["Foundation"]);
        assert_eq!(report.xrs[0].problems, Vec::<String>::new());
        let resources = under(&report, "Organization");
        let named = |name: &str| {
            resources
                .iter()
                .find(|resource| resource.name == name)
                .unwrap_or_else(|| panic!("no {name}"))
        };

        let other_parent = named("ou-ou-ab12-level003");
        assert_eq!(other_parent.status, Status::AdoptedWithDifferences);
        let differs: Vec<_> = other_parent
            .differences
            .iter()
            .map(|found| (found.path.as_str(), &found.rendered, &found.live))
            .collect();
        assert_eq!(
            differs,
            [(
                "spec.forProvider.parentId",
                &json!("ou-ab12-level001"),
                &Some(json!("ou-ab12-level002"))
            )]
        );
        // What is below it finds it by its path, and is right all the same.
        let below = outcomes(&report);
        for right in [
            ("OrganizationalUnit", "ou-ab12-level004"),
            ("Account", "100000000013"),
            ("Account", "100000000014"),
        ] {
            assert!(
                below.contains(&(right.0, right.1, Status::AdoptedExact)),
                "{right:?}: {below:?}"
            );
        }

        let other_id = named("ou-ou-ab12-level005");
        println!("{:?} {}", other_id.status, other_id.detail);
        assert_eq!(other_id.status, Status::WouldCreate);
        // Neither it nor the account in it counts as imported.
        for id in ["ou-ab12-level005", "100000000015"] {
            assert!(
                report
                    .adopted_but_not_imported
                    .iter()
                    .any(|missing| missing.live.id == id),
                "{id}"
            );
        }
    }

    /// Renders as `0` does, and keeps every composed resource it saw.
    struct Keeping<'r>(&'r dyn Renderer, Mutex<Vec<Value>>);

    impl Renderer for Keeping<'_> {
        fn render(
            &self,
            package: &Package,
            xr: &Value,
            observed: &[Value],
        ) -> Result<Rendered, String> {
            let rendered = self.0.render(package, xr, observed)?;
            self.1
                .lock()
                .unwrap()
                .extend(rendered.resources.iter().cloned());
            Ok(rendered)
        }
    }

    /// The plan of the Foundation, and everything rendered for it at any
    /// depth, whether or not the check judges it.
    fn plan_and_objects(result: &ScanResult) -> (PlanReport, Vec<Value>) {
        let checker = Checker::new(Some(&packages_dir()), &package_overrides()).unwrap();
        let keeping = Keeping(&checker.renderer, Mutex::default());
        let report = check_with(result, &checker.packages, &keeping, &|xr| {
            xr["kind"] == "Foundation"
        });
        (report, keeping.1.into_inner().unwrap())
    }

    // A provider config is no AWS resource, so the check does not judge it.
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn the_provider_config_of_an_account_assumes_the_role_stated_for_it() {
        let (_, rendered) = plan_and_objects(&demo_organization());
        let mut roles = std::collections::BTreeMap::new();
        for object in rendered
            .iter()
            .filter(|resource| resource["kind"] == "Object")
        {
            let manifest = &object["spec"]["forProvider"]["manifest"];
            let name = manifest["metadata"]["name"].as_str().unwrap().to_string();
            roles.insert(
                name,
                manifest["spec"]["assumeRoleChain"][0]["roleARN"].clone(),
            );
        }
        assert_eq!(roles.len(), 10);
        assert_eq!(
            roles["legacy-app"],
            "arn:aws:iam::131313131313:role/LegacyReadOnly"
        );
        assert_eq!(
            roles["dev"],
            "arn:aws:iam::999999999999:role/OrganizationAccountAccessRole"
        );
    }

    // The same render with imports that are wrong on purpose.
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn a_policy_import_that_is_wrong_is_not_proven_exact() {
        let mut result = demo_organization();
        let foundation = result
            .manifests
            .iter_mut()
            .find(|manifest| manifest.document["kind"] == "Foundation")
            .unwrap();
        let policies = foundation.document["spec"]["policies"]
            .as_array_mut()
            .unwrap();
        let mut change = |id: &str, field: &str, value: Value| {
            let policy = policies
                .iter_mut()
                .find(|policy| policy["externalName"] == id)
                .unwrap();
            let key = policy["name"].as_str().unwrap().to_string();
            policy[field] = value;
            key
        };
        // An id no policy has: it and its attachment to the root.
        let no_such = change("p-demo0001", "externalName", json!("p-demo9999"));
        // Another meaning: what is denied to everybody is denied to nobody.
        let content = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#;
        let other_meaning = change("p-demo0003", "content", json!(content));
        // The unit next to the one it is attached to.
        let other_target = change(
            "p-demo0005",
            "attachments",
            json!({ "organizationalUnits": ["Security"] }),
        );
        // One of a type that is not enabled, as one of a type that is.
        let other_type = change("p-demo0007", "type", json!("TAG_POLICY"));

        let report = plan_of(&result, &["Foundation"]);
        assert_eq!(report.xrs[0].problems, Vec::<String>::new());
        let resources = under(&report, "Organization");
        let named = |name: &str| {
            resources
                .iter()
                .find(|resource| resource.name == name)
                .unwrap_or_else(|| panic!("no {name}"))
        };
        for (name, status) in [
            (format!("policy-{no_such}"), Status::WouldCreate),
            (format!("attach-{no_such}-to-root"), Status::WouldCreate),
            (
                format!("policy-{other_meaning}"),
                Status::AdoptedWithDifferences,
            ),
            (
                format!("attach-{other_meaning}-to-root"),
                Status::AdoptedExact,
            ),
            (format!("policy-{other_target}"), Status::AdoptedExact),
            (
                format!("attach-{other_target}-to-ou-security"),
                Status::WouldCreate,
            ),
            (
                format!("policy-{other_type}"),
                Status::AdoptedWithDifferences,
            ),
        ] {
            println!("{name}: {:?} {}", named(&name).status, named(&name).detail);
            assert_eq!(named(&name).status, status, "{name}");
        }
        for (key, path) in [
            (other_meaning, "spec.forProvider.content"),
            (other_type, "spec.forProvider.type"),
        ] {
            let differs: Vec<&str> = named(&format!("policy-{key}"))
                .differences
                .iter()
                .map(|found| found.path.as_str())
                .collect();
            assert_eq!(differs, [path]);
        }
        // What they should have imported is said to be imported by nothing.
        for id in [
            "p-demo0001",
            "r-demo:p-demo0001",
            "ou-demo-sandbox:p-demo0005",
        ] {
            assert!(
                report
                    .adopted_but_not_imported
                    .iter()
                    .any(|missing| missing.live.id == id),
                "{id}"
            );
        }
    }
}
