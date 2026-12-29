//! The registry of managed resource kinds the plan check can compare with
//! live AWS: for each kind, how to find the live resource a rendered managed
//! resource imports and what the provider would report as its
//! `status.atProvider`.
//!
//! One file per domain, edited only by that domain's builder:
//! `organization.rs`, `identity_center.rs`, `ipam.rs`, `network.rs`,
//! `eks.rs`, `ecr.rs`. Each exposes `pub(super) const KINDS: &[Kind]`, which
//! this file chains. Adding a kind never touches this file.
//!
//! # What a kind without an entry costs
//! Every managed resource of that kind is reported as "could not be
//! checked", is never observed ready, and so hides whatever its composition
//! renders only after it. The live resources it would have imported show up
//! under "adopted by the scan, imported by nothing".
//!
//! # How to add a kind
//! Write one synthesizer function and one [`Kind`] line in your domain's
//! file.
//!
//! ```ignore
//! fn subnet(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live>
//! ```
//!
//! ## Finding the live resource
//! `external_name` is the identifier the provider would look the managed
//! resource up by, as `verify/identity.rs` works it out from the provider's
//! own external-name configuration (the table there has every kind the
//! packages render, with its source line):
//! - for most kinds, the `crossplane.io/external-name` annotation the
//!   composition rendered (an id AWS assigned: `vpc-...`, `rtbassoc-...`);
//! - for a kind the user names (`Role.iam`, `Alias.kms`, `Policy.iam`,
//!   `NodeGroup.eks`), the annotation, or without one the object's
//!   `metadata.name`;
//! - for a kind the provider identifies by its fields, those fields joined
//!   in the provider's format, with or without an annotation:
//!   `AccountAssignment.ssoadmin` is `<principal id>,<principal type>,
//!   <target id>,<target type>,<permission set ARN>,<instance ARN>`,
//!   `ManagedPolicyAttachment.ssoadmin` is `<policy ARN>,<permission set
//!   ARN>,<instance ARN>`, `ResourceAssociation.ram` is `<share ARN>,
//!   <resource ARN>`, `PrincipalAssociation.ram` is `<share ARN>,
//!   <principal>`, `Addon.eks` is `<cluster>:<addon>`, `AccessEntry.eks` is
//!   `<cluster>:<principal ARN>`, `Route.ec2` without an annotation is
//!   `<route table id>_<destination>`, `RepositoryCreationTemplate.ecr`
//!   without one is its `prefix`.
//!
//! A resource whose identifier AWS assigns and which renders no annotation
//! never reaches your function: it is reported as a package gap ("would not
//! find the live resource"). One whose identifier cannot be worked out (a
//! field it is derived from is missing or an unresolved reference) is
//! reported as "could not be checked", with the reason.
//!
//! So match your inventory on that one string, in the format above for the
//! kind, and map it to the ledger's id yourself when the two differ. Return
//! `None` when the inventory holds no such resource; the resource is then
//! reported as importing nothing the scan saw.
//!
//! `rendered` is the whole managed resource as the composition rendered it.
//! Use it only to tell apart live resources that share an external name:
//! `rendered["spec"]["forProvider"]["region"]` for a regional kind whose
//! names repeat across regions, `rendered["spec"]["providerConfigRef"]
//! ["name"]` for the account. Do not compare fields here; `compare` does.
//!
//! ## What to return
//! - `resource`: the identity the ledger knows it by. The same
//!   `core::Resource` kind and id your domain's `map` recorded, with account
//!   and region set if your ledger entries set them. It must equal the
//!   `ledger` kind of your [`Kind`] line. This is what ties a rendered import
//!   to "adopted" in the headline; a mismatch shows as the resource being
//!   listed both as "imported, but not adopted" and "adopted, imported by
//!   nothing".
//! - `at_provider`: what the provider would observe as `status.atProvider`,
//!   in the provider's field names (the camelCase of the Terraform
//!   attribute: `cidrBlock`, `vpcId`, `mapPublicIpOnLaunch`, `tags`). It
//!   serves three readers, so include a field for each:
//!   1. the comparison: every `spec.forProvider` field your package's
//!      templates set is looked up here by the same name. A field you leave
//!      out is a difference ("live has no value") unless it is in `unread`;
//!   2. the compositions: templates gate later resources on these and copy
//!      ids out of them (`status.atProvider.id`, `.arn`), so include what
//!      your package's templates read, always `id`, and `arn` when the
//!      inventory knows it;
//!   3. references: another resource's `vpcIdRef` resolves to this
//!      resource's external name or to one of these fields.
//!   Hold only what the inventory really knows. Do not echo the rendered
//!   value back: that would prove nothing.
//! - `unread`: top-level `forProvider` fields your domain does not collect
//!   (`&["tags"]`). A rendered value for one of them is reported as "not
//!   read by the scan" instead of "live has no value". It still counts
//!   against the figure: read the field in `collect` to make it count for.
//!
//! ## The `Kind` line
//! - `group`, `kind`: of the managed resource (`ec2.aws.m.upbound.io`,
//!   `Subnet`), the group without its version.
//! - `ledger`: the ledger kind of the resources it imports (`ec2:subnet`).
//! - `sets`: `forProvider` lists whose order AWS ignores, as dotted paths
//!   without list indexes (`securityGroupIds`, `ingress.cidrBlocks`). Every
//!   other list is compared in order, so a list AWS returns in its own order
//!   must be named here or it will differ.
//!
//! ## References
//! Do nothing for them in a synthesizer. When a composition sets a field
//! through a reference (`vpcIdRef`, `subnetIdSelector`, `subnetIdRefs`)
//! instead of a value, `verify/references.rs` resolves it within the
//! rendered set before your function is called and before the comparison:
//! `rendered` and the compared parameters hold `vpcId`, not `vpcIdRef`.
//! What a reference copies is the target's external name, or a field of the
//! target's `at_provider` (`id`, `arn`, per the provider's resolver). So a
//! kind other resources point at must put `id`, and `arn` when the
//! inventory knows it, in its `at_provider`: until `PermissionSet` does,
//! nothing that takes `permissionSetArnRef` can be identified. A reference
//! that cannot be resolved stays in place and is reported with the reason.
//!
//! ## How the comparison reads your values
//! Rules are in `compare.rs`. In short: only fields the composition sets
//! are compared; scalars must have the same text form (`"10"` is not `10`);
//! `tags` are compared as a map, ignoring live `aws:` keys; empty (`null`,
//! `""`, `[]`, `{}`) equals absent. When in doubt it is a difference.
//!
//! # Worked example
//! `organization.rs`. The organizational unit is the smallest case:
//!
//! ```ignore
//! Kind {
//!     group: "organizations.aws.m.upbound.io",
//!     kind: "OrganizationalUnit",
//!     ledger: "organizations:organizational-unit",
//!     sets: &[],
//!     live: organizational_unit,
//! },
//!
//! fn organizational_unit(inventory: &Inventory, external_name: &str, _: &Value) -> Option<Live> {
//!     let unit = inventory.organization.units.iter().find(|unit| unit.id == external_name)?;
//!     Some(Live {
//!         resource: Resource::new("organizations:organizational-unit", &unit.id),
//!         at_provider: json!({ "id": unit.id, "name": unit.name, "parentId": unit.parent_id }),
//!         unread: &["tags"],
//!     })
//! }
//! ```
//!
//! # Testing a kind
//! Two patterns, both shown in `organization.rs` and `verify/testing.rs`:
//! - without Docker: build a scan result (`testing::demo()`, or your own
//!   `MemoryAws`), call your synthesizer with an external name, and assert
//!   on the `Live` it returns. `the_registry_agrees_with_the_demo_ledger`
//!   below also runs over your kinds once they are registered;
//! - with Docker and the packages (`#[ignore]`): `testing::plan_of(&result,
//!   &["Network"])` runs the whole check on the generated XRs of those kinds
//!   and returns the report; `testing::under(&report, "Network")` picks the
//!   managed resources composed under XRs of a kind, nested ones included.

mod ecr;
mod eks;
mod identity_center;
mod ipam;
mod network;
mod organization;

use crate::commands::scan::core::Resource;
use crate::commands::scan::domains::Inventory;
use serde_json::Value;

/// The live resource a managed resource imports.
#[derive(Clone, Debug, PartialEq)]
pub struct Live {
    /// Its identity in the scan's ledger.
    pub resource: Resource,
    /// What the provider would observe, in the provider's `atProvider` field
    /// names. Hold only what the inventory really knows.
    pub at_provider: Value,
    /// Top-level `forProvider` fields the scan does not read for this kind.
    pub unread: &'static [&'static str],
}

pub struct Kind {
    /// API group of the managed resource, without the version.
    pub group: &'static str,
    pub kind: &'static str,
    /// The ledger kind of the live resources it imports (`ec2:subnet`).
    pub ledger: &'static str,
    /// `forProvider` lists whose order AWS ignores, as dotted paths without
    /// list indexes. Every other list is compared in order.
    pub sets: &'static [&'static str],
    /// The live resource the provider would find under this external name,
    /// if the inventory has it.
    pub live: fn(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live>,
}

/// Every registered kind, domain by domain.
pub fn kinds() -> impl Iterator<Item = &'static Kind> {
    [
        organization::KINDS,
        identity_center::KINDS,
        ipam::KINDS,
        network::KINDS,
        eks::KINDS,
        ecr::KINDS,
    ]
    .into_iter()
    .flatten()
}

pub fn kind_of(group: &str, kind: &str) -> Option<&'static Kind> {
    kinds().find(|known| known.group == group && known.kind == kind)
}

/// The registered managed resource kinds that import ledger resources of
/// `ledger` kind, as `Kind.group`.
pub fn importers_of(ledger: &str) -> Vec<String> {
    kinds()
        .filter(|known| known.ledger == ledger)
        .map(|known| format!("{}.{}", known.kind, known.group))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scan::core::Disposition;
    use crate::commands::scan::verify::testing::demo;
    use std::collections::BTreeSet;

    #[test]
    fn kinds_are_looked_up_by_group_and_kind() {
        assert!(kind_of("organizations.aws.m.upbound.io", "Account").is_some());
        // The Hops XR of the same kind is not a managed resource.
        assert!(kind_of("aws.hops.ops.com.ai", "Account").is_none());
        assert!(kind_of("organizations.aws.m.upbound.io", "Policy").is_none());
        assert_eq!(
            importers_of("organizations:account"),
            ["Account.organizations.aws.m.upbound.io"]
        );
        assert!(importers_of("organizations:policy").is_empty());
    }

    #[test]
    fn no_kind_is_registered_twice() {
        let mut seen = BTreeSet::new();
        for known in kinds() {
            assert!(seen.insert((known.group, known.kind)), "{}.{} twice", known.kind, known.group);
        }
    }

    /// Holds for every domain's kinds, with nothing for the domain to write:
    /// whatever a synthesizer finds in the demo by a ledger id is the ledger's
    /// own resource, of the kind its `Kind` line names.
    ///
    /// It can only try ids that are external names as they stand, so a kind
    /// whose external name is not the ledger id is not exercised here.
    #[test]
    fn the_registry_agrees_with_the_demo_ledger() {
        let result = demo();
        for known in kinds() {
            for entry in &result.ledger.entries {
                if entry.resource.kind != known.ledger {
                    continue;
                }
                let rendered = serde_json::json!({ "spec": { "forProvider": { "region": entry.resource.region } } });
                let Some(live) = (known.live)(&result.inventory, &entry.resource.id, &rendered) else {
                    continue;
                };
                assert_eq!(live.resource.kind, known.ledger, "{}", known.kind);
                assert_eq!(live.resource.id, entry.resource.id, "{}", known.kind);
                assert!(live.at_provider.is_object(), "{} atProvider", known.kind);
                if matches!(entry.disposition, Disposition::Adopted { .. }) {
                    assert_eq!(live.at_provider["id"].is_null(), false, "{} atProvider.id", known.kind);
                }
            }
        }
    }
}
