//! AWS Organizations: `Organization`, `OrganizationalUnit` and `Account`,
//! from `domains::organization::Inventory`.
//!
//! What the scan could not read is left out of `at_provider` and named in
//! `unread`: the tags of a unit or an account whose tags read failed (and of
//! an account no import is written for, whose tags are not read), the
//! organization's policy types or trusted services. This file is also the
//! worked example the instructions in `live/mod.rs` point at.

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
        sets: &["awsServiceAccessPrincipals", "enabledPolicyTypes"],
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
];

fn organization(inventory: &Inventory, external_name: &str, _: &Value) -> Option<Live> {
    let org = &inventory.organization;
    if !org.present || org.id != external_name {
        return None;
    }
    // The provider reports the policy types enabled on the (one) root.
    let enabled_policy_types = org.roots.first().map(|root| root.policy_types.clone()).unwrap_or_default();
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
    let unread: &'static [&'static str] = match (org.roots.is_empty(), org.service_principals_unread) {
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
        .find(|admin| admin.account_id == account_id && admin.service_principal == service_principal)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scan::verify::testing::{demo, demo_organization, plan_of, under, Status};

    // The pure pattern: an inventory in, a `Live` out. No Docker, no packages.
    #[test]
    fn organization_kinds_are_synthesized_from_the_inventory() {
        let result = demo();
        let inventory = &result.inventory;
        let rendered = Value::Null;

        let org = organization(inventory, "o-acme0demo1", &rendered).expect("the organization");
        assert_eq!(org.resource, Resource::new("organizations:organization", "o-acme0demo1"));
        assert_eq!(org.at_provider["masterAccountId"], "111111111111");
        assert_eq!(org.at_provider["roots"][0]["id"], "r-demo");
        assert_eq!(org.at_provider["enabledPolicyTypes"], json!(["SERVICE_CONTROL_POLICY"]));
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
        assert_eq!(org.unread, ["enabledPolicyTypes", "awsServiceAccessPrincipals"]);
        assert!(org.at_provider.get("enabledPolicyTypes").is_none());
        assert!(org.at_provider.get("awsServiceAccessPrincipals").is_none());
        assert_eq!(org.at_provider["featureSet"], "ALL");
    }

    #[test]
    fn a_delegated_administrator_is_found_by_account_and_service() {
        let result = demo();
        let rendered = Value::Null;
        let admin = delegated_administrator(&result.inventory, "444444444444/ipam.amazonaws.com", &rendered).unwrap();
        assert_eq!(admin.resource, Resource::new("organizations:delegated-administrator", "444444444444/ipam.amazonaws.com"));
        assert_eq!(admin.at_provider["servicePrincipal"], "ipam.amazonaws.com");
        assert!(delegated_administrator(&result.inventory, "444444444444/sso.amazonaws.com", &rendered).is_none());
        assert!(delegated_administrator(&result.inventory, "444444444444", &rendered).is_none());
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
    // and of an account, `accountId` of a delegated administrator).
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn every_rendered_organization_resource_is_proven_exact() {
        let report = plan_of(&demo_organization(), &["Foundation"]);
        assert_eq!(report.xrs[0].problems, Vec::<String>::new());
        let resources = under(&report, "Organization");
        // What the scan adopted: the organization, 6 units, 10 accounts, 3 delegations.
        for (kind, adopted) in [("Organization", 1), ("OrganizationalUnit", 6), ("Account", 10), ("DelegatedAdministrator", 3)] {
            let of_kind: Vec<_> = resources.iter().filter(|resource| resource.kind == kind).collect();
            assert_eq!(of_kind.len(), adopted, "{kind}");
            for resource in of_kind {
                println!("{kind}/{}: {:?} {}", resource.name, resource.status, resource.detail);
                // Found live, compared, and nothing would change.
                assert_eq!(resource.status, Status::AdoptedExact, "{kind}/{}: {:?}", resource.name, resource.differences);
                assert!(resource.live.is_some());
            }
        }
        for kind in ["organizations:organization", "organizations:organizational-unit", "organizations:account", "organizations:delegated-administrator"] {
            assert!(report.adopted_but_not_imported.iter().all(|missing| missing.live.kind != kind), "{kind}");
            assert!(report.imported_but_not_adopted.iter().all(|extra| extra.live.kind != kind), "{kind}");
        }
    }
}
