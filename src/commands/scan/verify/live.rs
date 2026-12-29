//! The registry of managed resource kinds the plan check can compare with
//! live AWS: for each kind, how to find the live resource a rendered managed
//! resource imports and what the provider would report as its
//! `status.atProvider`.
//!
//! See the module doc of `verify` for how a domain adds a kind.

use crate::commands::scan::core::Resource;
use crate::commands::scan::domains::Inventory;
use serde_json::{json, Value};

/// The live resource a managed resource imports.
#[derive(Clone, Debug, PartialEq)]
pub struct Live {
    /// Its identity in the scan's ledger: the same kind and id (and account
    /// and region, when the domain's ledger entries carry them) the domain's
    /// `map` used.
    pub resource: Resource,
    /// What the provider would observe, in the provider's `atProvider` field
    /// names. Hold only what the inventory really knows.
    pub at_provider: Value,
    /// Top-level `forProvider` fields the scan does not read for this kind.
    /// A rendered value for one of them is reported as "not read by the
    /// scan" rather than as absent from AWS.
    pub unread: &'static [&'static str],
}

pub struct Kind {
    /// API group of the managed resource, without the version.
    pub group: &'static str,
    pub kind: &'static str,
    /// `forProvider` lists whose order AWS ignores, as dotted paths without
    /// list indexes (`awsServiceAccessPrincipals`, `ingress.cidrBlocks`).
    /// Every other list is compared in order.
    pub sets: &'static [&'static str],
    /// The live resource with this external name, if the inventory has it.
    /// The rendered managed resource is passed for kinds whose external name
    /// alone is not an identity (pass over `forProvider.region`, say).
    pub live: fn(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live>,
}

/// One line per kind. Keep the groups together.
pub const KINDS: &[Kind] = &[
    Kind {
        group: "organizations.aws.m.upbound.io",
        kind: "Organization",
        sets: &["awsServiceAccessPrincipals", "enabledPolicyTypes"],
        live: organization,
    },
    Kind {
        group: "organizations.aws.m.upbound.io",
        kind: "OrganizationalUnit",
        sets: &[],
        live: organizational_unit,
    },
    Kind {
        group: "organizations.aws.m.upbound.io",
        kind: "Account",
        sets: &[],
        live: account,
    },
];

pub fn kind_of(group: &str, kind: &str) -> Option<&'static Kind> {
    KINDS.iter().find(|known| known.group == group && known.kind == kind)
}

// AWS Organizations (`domains::organization::Inventory`). The scan reads no
// tags of organizations resources, so `tags` is unread for all three kinds.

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

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::tests::demo_scan;

    #[test]
    fn organization_kinds_are_synthesized_from_the_inventory() {
        let result = demo_scan();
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
    fn no_organization_means_no_live_organization() {
        let inventory = Inventory::default();
        assert!(organization(&inventory, "", &Value::Null).is_none());
    }

    #[test]
    fn kinds_are_looked_up_by_group_and_kind() {
        assert!(kind_of("organizations.aws.m.upbound.io", "Account").is_some());
        // The Hops XR of the same kind is not a managed resource.
        assert!(kind_of("aws.hops.ops.com.ai", "Account").is_none());
        assert!(kind_of("organizations.aws.m.upbound.io", "Policy").is_none());
    }
}
