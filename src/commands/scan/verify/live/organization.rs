//! AWS Organizations: `Organization`, `OrganizationalUnit` and `Account`,
//! from `domains::organization::Inventory`.
//!
//! The scan reads no tags of Organizations resources, so `tags` is unread
//! for the unit and the account. This file is also the worked example the
//! instructions in `live/mod.rs` point at.

use super::{Kind, Live};
use crate::commands::scan::core::Resource;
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
    Some(Live {
        resource: Resource::new("organizations:organization", &org.id),
        at_provider: json!({
            "id": org.id,
            "featureSet": org.feature_set,
            "masterAccountId": org.management_account_id,
            "awsServiceAccessPrincipals": org.service_principals,
            "enabledPolicyTypes": enabled_policy_types,
            "roots": roots,
        }),
        unread: &[],
    })
}

fn organizational_unit(inventory: &Inventory, external_name: &str, _: &Value) -> Option<Live> {
    let unit = inventory
        .organization
        .units
        .iter()
        .find(|unit| unit.id == external_name)?;
    Some(Live {
        resource: Resource::new("organizations:organizational-unit", &unit.id),
        at_provider: json!({ "id": unit.id, "name": unit.name, "parentId": unit.parent_id }),
        unread: &["tags"],
    })
}

fn account(inventory: &Inventory, external_name: &str, _: &Value) -> Option<Live> {
    let account = inventory
        .organization
        .accounts
        .iter()
        .find(|account| account.id == external_name)?;
    Some(Live {
        resource: Resource::new("organizations:account", &account.id),
        at_provider: json!({
            "id": account.id,
            "name": account.name,
            "email": account.email,
            "parentId": account.parent_id,
            "status": account.status,
        }),
        unread: &["tags"],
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
            json!({ "id": "ou-demo-prod", "name": "Prod", "parentId": "ou-demo-workloads" })
        );
        assert_eq!(unit.unread, ["tags"]);
        assert!(organizational_unit(inventory, "ou-gone", &rendered).is_none());

        let account = account(inventory, "222222222222", &rendered).expect("an account");
        assert_eq!(account.at_provider["name"], "Log Archive");
        assert_eq!(account.at_provider["parentId"], "ou-demo-security");
        assert!(super::account(inventory, "000000000000", &rendered).is_none());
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
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn every_rendered_organization_resource_reaches_the_comparison() {
        let report = plan_of(&demo_organization(), &["Foundation"]);
        assert_eq!(report.xrs[0].problems, Vec::<String>::new());
        let resources = under(&report, "Organization");
        for kind in ["Organization", "OrganizationalUnit", "Account"] {
            let of_kind: Vec<_> = resources.iter().filter(|resource| resource.kind == kind).collect();
            assert!(!of_kind.is_empty(), "no {kind} rendered");
            for resource in of_kind {
                println!("{kind}/{}: {:?} {}", resource.name, resource.status, resource.detail);
                // Found live and compared, whatever the comparison said.
                assert!(
                    matches!(resource.status, Status::AdoptedExact | Status::AdoptedWithDifferences),
                    "{kind}/{}: {:?}",
                    resource.name,
                    resource.status
                );
                assert!(resource.live.is_some());
            }
        }
    }
}
