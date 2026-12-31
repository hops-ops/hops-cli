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
//! # API changes since bfa3d81 (the first version of these instructions)
//! What a domain file written against that version must change:
//! - `Status::NoExternalName` is gone. A resource that renders no external
//!   name is now `Status::AdoptedExact` / `AdoptedWithDifferences` /
//!   `WouldCreate` like any other when the provider derives its identifier
//!   (`Route`, `AccountAssignment`, the RAM associations, `Addon`, ...; see
//!   "Finding the live resource"), `Status::WouldNotFind` when AWS assigns
//!   the identifier (a package gap), and `Status::CouldNotCheck` when the
//!   identifier could not be worked out (`detail` says why). In a test,
//!   replace `Status::AdoptedExact | Status::NoExternalName` with the one
//!   you now expect.
//! - `Totals.no_external_name` is `Totals.would_not_find`.
//! - `external_name` passed to a synthesizer may be a derived identifier
//!   rather than the annotation, in the provider's format for the kind.
//!   A kind identified by its fields ignores the annotation, as the
//!   provider does.
//! - `rendered` and the compared parameters have their references
//!   resolved: `Why::Reference` now only marks one that could not be, with
//!   the reason in `Difference.note` (a new field, `None` otherwise).
//! - `spec.initProvider` is compared too; its paths start `spec.initProvider`.
//! - `Kind.sets` also names map fields (`resourceTags`); see "The `Kind`
//!   line".
//! - New: [`account_of`]`(inventory, rendered)`, the account a provider
//!   config reaches. Use it instead of mapping the organization yourself.
//!
//! Since b312376:
//! - `Kind.sets` takes two prefixed entries, `policy:<path>` and
//!   `write-only:<path>`; see "The `Kind` line". A policy document declared
//!   so no longer differs by its layout, and a write-only parameter is no
//!   longer a `Why::NoLiveValue` difference: it is in
//!   `ResourcePlan.write_only`.
//! - The provider's own tags (`compare::PROVIDER_TAGS`) are ignored on both
//!   sides under `tags`. Keep reporting them in `at_provider["tags"]` when
//!   the live resource has them: `ResourcePlan.provider_tags` is read from
//!   there.
//! - `ClusterAuth.eks` is `Status::OutsideAws`, not `NotObserveOnly`.
//! - `NodeGroup.eks` and `FargateProfile.eks` without `clusterName` are
//!   `Status::CouldNotCheck`: your synthesizer is no longer called for one.
//! - A `Status::WouldNotFind` resource may name the live resource it would
//!   have imported in `ResourcePlan.blocks` (`RolePolicyAttachment`); that
//!   live resource is then not counted as proven.
//!
//! Unchanged: `Kind`, `Live`, the synthesizer signature,
//! `compare::differences(&for_provider, &live, kind.sets)` (it returns the
//! differences only), `testing::{demo, plan_of, under}`.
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
//! names repeat across regions, and [`account_of`]`(inventory, rendered)`
//! for the account its provider config reaches, when ids repeat across
//! accounts. Do not compare fields here; `compare` does.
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
//! - `unread`: `forProvider` fields your domain does not collect
//!   (`&["tags"]`), as dotted paths; one names everything under it. A
//!   rendered value for one of them is reported as "not read by the scan"
//!   instead of "live has no value". It still counts against the figure:
//!   read the field in `collect` to make it count for.
//!   A field declared `unstated:` (below) that is in neither `at_provider`
//!   nor `unread` is taken for one the live resource has no value for. So
//!   name it here whenever a missing value can mean "not read"; the test
//!   `a_silence_rule_has_a_live_value_or_says_it_is_not_read` finds a field
//!   that no demo resource has and nothing names.
//!
//! ## The `Kind` line
//! - `group`, `kind`: of the managed resource (`ec2.aws.m.upbound.io`,
//!   `Subnet`), the group without its version.
//! - `ledger`: the ledger kind of the resources it imports (`ec2:subnet`).
//! - `sets`: `forProvider` lists whose order AWS ignores, as dotted paths
//!   without list indexes (`securityGroupIds`, `ingress.cidrBlocks`). Every
//!   other list is compared in order, so a list AWS returns in its own order
//!   must be named here or it will differ.
//!   Name here too every field that is a map in the provider's schema
//!   rather than a block (`resourceTags`, `labels`): a map is a set of
//!   entries. The provider replaces a map whole, so a live entry the
//!   composition does not set is a difference; an object not named here is
//!   compared as a block, over the rendered keys only, and a rendered `{}`
//!   would pass against anything. `tags` is always a map; do not list it.
//!   Left out altogether it needs no `unstated:` either: every live tag a
//!   resource would lose is reported, for every kind.
//!   `tagsAll` is never compared.
//!   More is declared in the same list, by prefix, with the same dotted
//!   path:
//!   - `policy:<path>` (`policy:assumeRolePolicy`,
//!     `policy:inlinePolicy.policy`): the field holds an IAM policy document
//!     as JSON text, which the provider compares by meaning
//!     (`verify.SuppressEquivalentPolicyDiffs` on the Terraform attribute).
//!     Declare it only for a field whose Terraform schema has that diff
//!     suppression, and say where in your file's documentation. Report the
//!     live document as text, as AWS returned it. Undeclared, the two texts
//!     must be the same character for character.
//!   - `write-only:<path>` (`write-only:deletionWindowInDays`): a parameter
//!     no AWS API returns and the provider's read never sets, so the
//!     provider keeps the spec's value and plans nothing. It is not
//!     compared and is listed in the plan with the value the package sets.
//!     Declare it only after reading the Terraform resource's read function,
//!     and cite it in your file's documentation. If your synthesizer states
//!     a value for it anyway (what AWS holds, known from elsewhere), the
//!     plan shows it beside the package's.
//!   - `openid-url:<path>` (`openid-url:url`): the field holds an IAM OIDC
//!     provider's URL, which the provider stores without `https://` and
//!     compares as if it had it (`suppressOpenIDURL`). Report it as AWS
//!     returned it.
//!   - `json:<path>` (`json:content` of `Policy.organizations`): the field
//!     holds JSON text that is not an IAM policy, or that the provider does
//!     not compare as one: its Terraform schema has `DiffSuppressFunc:
//!     verify.SuppressEquivalentJSONDiffs`. Whitespace and key order make
//!     no difference; everything else does. Report the live text as AWS
//!     returned it.
//!   - `unstated:<path>` (`unstated:permissionsBoundary`): the provider
//!     plans to remove or zero the live value when the spec does not have
//!     the field. `unstated:<path>=<value>` (`unstated:instanceTenancy=default`)
//!     when it plans that value instead; `|` separates further live values it
//!     leaves alone (`unstated:locale=None|`, where the empty one is no
//!     value), and a JSON object is a block with those fields. A composition
//!     that leaves such a field out while live has another value is a
//!     difference. Read the Terraform attribute to decide: `Computed` needs
//!     no entry, a `Default` needs one with that value, neither needs a bare
//!     one, and a field the read function never sets or a map of tags needs
//!     none.
//!     `compare.rs`, "What silence means", has the reasons and the source.
//!   Any other prefix fails the registry's test.
//!
//! # Which fields have a silence rule
//! Every registered kind was gone through against its Terraform schema and
//! read function in upbound/terraform-provider-aws at 582d6d5ef287 (paths
//! below `internal/service/`), as provider-upjet-aws v2.11.0 configures it.
//! A kind with no `unstated:` entry has only required, computed or never-read
//! parameters: `InternetGateway`, `EgressOnlyInternetGateway`, `RouteTable`,
//! `VPCIPv4CidrBlockAssociation`, `VPCEndpointRouteTableAssociation`,
//! `VPCEndpointSubnetAssociation`,
//! `VPCIpamPoolCidr`, the two RAM associations, `OrganizationalUnit`,
//! `Account`, `DelegatedAdministrator`, `PolicyAttachment`,
//! `GroupMembership`, `PermissionSetInlinePolicy`,
//! `ManagedPolicyAttachment`, `AccountAssignment`, `RolePolicyAttachment`,
//! `OpenIDConnectProvider`, `Alias`.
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
//! Rules are in `compare.rs`. In short: the fields the composition sets
//! are compared, and the ones it leaves out that the kind declares
//! `unstated:`; scalars must have the same text form (`"10"` is not `10`);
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

pub(super) use network::part_of;

use crate::commands::scan::core::{MapCtx, Resource};
use crate::commands::scan::domains::{self, Inventory};
use serde_json::Value;

/// The live resource a managed resource imports.
#[derive(Clone, Debug, PartialEq)]
pub struct Live {
    /// Its identity in the scan's ledger.
    pub resource: Resource,
    /// What the provider would observe, in the provider's `atProvider` field
    /// names. Hold only what the inventory really knows.
    pub at_provider: Value,
    /// `forProvider` fields the scan does not read for this kind, as dotted
    /// paths; one names everything under it.
    pub unread: &'static [&'static str],
}

pub struct Kind {
    /// API group of the managed resource, without the version.
    pub group: &'static str,
    pub kind: &'static str,
    /// The ledger kind of the live resources it imports (`ec2:subnet`).
    pub ledger: &'static str,
    /// `forProvider` collections compared as sets, as dotted paths without
    /// list indexes: lists whose order AWS ignores (every other list is
    /// compared in order), and maps (`resourceTags`, `labels`), which the
    /// provider replaces whole (every other object is a block, compared
    /// over the rendered keys only). `tags` is always a map.
    /// Also, by prefix: `policy:<path>`, an IAM policy document compared by
    /// meaning, `write-only:<path>`, a parameter AWS never returns,
    /// `openid-url:<path>`, an IAM OIDC provider's URL, `json:<path>`,
    /// JSON text compared as JSON, and `unstated:<path>[=<value>]`, a field
    /// the provider would change if the composition leaves it out.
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

/// The Foundation name of every member account that has one, by account id,
/// and the account the Foundation's own provider config reaches.
///
/// The names are the organization domain's, which the inventory alone
/// decides, so mapping it again here gives what the scan wrote.
fn foundation_accounts(inventory: &Inventory) -> (MapCtx, Option<String>) {
    let mut foundation = MapCtx::new("", "", "");
    domains::organization::map(inventory, &mut foundation);
    // With no organization there is one account, the one the scan ran in.
    let own = foundation
        .management_account
        .clone()
        .or_else(|| Some(inventory.caller.account.clone()).filter(|account| !account.is_empty()));
    (foundation, own)
}

fn member_named(inventory: &Inventory, foundation: &MapCtx, name: &str) -> Option<String> {
    let accounts = &inventory.organization.accounts;
    accounts
        .iter()
        .find(|account| foundation.accounts.get(&account.id) == Some(name))
        .map(|account| account.id.clone())
}

/// The id of the account a rendered managed resource's provider config
/// reaches: where to look for a live resource whose id repeats across
/// accounts.
///
/// It follows what the scan generates (`MapCtx::provider_config_for`) and
/// what the Foundation composes (`400-account-providerconfigs`): a
/// namespaced `ProviderConfig` named after a member account's Foundation
/// name reaches that account; any other provider config is taken for the
/// Foundation's own, whose name is the user's choice, and reaches the
/// management account, or with no organization the account the scan ran in.
///
/// `None` when the resource names no provider config, and with no
/// organization when the caller's account is unknown. A member account
/// that is not in the Foundation is reached by no provider config.
///
/// A Foundation whose own provider config has a member account's name is
/// ambiguous. This function is never asked about that name: the plan check
/// reports every resource that uses it as "could not be checked" before a
/// synthesizer runs (see [`ambiguous_provider_config`]).
pub fn account_of(inventory: &Inventory, rendered: &Value) -> Option<String> {
    let config = &rendered["spec"]["providerConfigRef"];
    let name = config["name"].as_str()?;
    let (foundation, own) = foundation_accounts(inventory);
    // The Foundation creates no ClusterProviderConfig, so one is not a member's.
    let namespaced = config["kind"]
        .as_str()
        .is_none_or(|kind| kind == "ProviderConfig");
    namespaced
        .then(|| member_named(inventory, &foundation, name))
        .flatten()
        .or(own)
}

/// The member account whose provider config has the same name as the
/// Foundation's own, `own`. The Foundation would then compose a
/// ProviderConfig over the one it runs with, and which account that name
/// reaches is not something a plan can know.
pub fn ambiguous_provider_config(inventory: &Inventory, own: &str) -> Option<String> {
    let (foundation, _) = foundation_accounts(inventory);
    member_named(inventory, &foundation, own)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scan::core::Disposition;
    use crate::commands::scan::verify::compare::{
        differences, differences_observed, Difference, Why, UNSTATED,
    };
    use crate::commands::scan::verify::testing::demo;
    use std::collections::BTreeSet;

    #[test]
    fn kinds_are_looked_up_by_group_and_kind() {
        assert!(kind_of("organizations.aws.m.upbound.io", "Account").is_some());
        // The Hops XR of the same kind is not a managed resource.
        assert!(kind_of("aws.hops.ops.com.ai", "Account").is_none());
        assert!(kind_of("organizations.aws.m.upbound.io", "ResourcePolicy").is_none());
        assert_eq!(
            importers_of("organizations:account"),
            ["Account.organizations.aws.m.upbound.io"]
        );
        assert!(importers_of("organizations:resource-policy").is_empty());
    }

    #[test]
    fn a_provider_config_reaches_the_member_it_is_named_after_or_the_foundations_account() {
        let result = demo();
        let inventory = &result.inventory;
        let resource =
            |config: Value| serde_json::json!({ "spec": { "providerConfigRef": config } });
        let named = |name: &str| {
            account_of(
                inventory,
                &resource(serde_json::json!({ "name": name, "kind": "ProviderConfig" })),
            )
        };

        assert_eq!(named("shared-services").as_deref(), Some("555555555555"));
        assert_eq!(named("network").as_deref(), Some("444444444444"));
        // Any other name is the Foundation's own, which reaches the management account.
        assert_eq!(named("default").as_deref(), Some("111111111111"));
        // An account outside the Foundation has no provider config: its name is just another name.
        assert_eq!(named("partner-lab").as_deref(), Some("111111111111"));
        // Without a kind it is a ProviderConfig; a ClusterProviderConfig is nobody's member config.
        let account = account_of(
            inventory,
            &resource(serde_json::json!({ "name": "network" })),
        );
        assert_eq!(account.as_deref(), Some("444444444444"));
        let cluster = serde_json::json!({ "name": "network", "kind": "ClusterProviderConfig" });
        assert_eq!(
            account_of(inventory, &resource(cluster)).as_deref(),
            Some("111111111111")
        );
        // No provider config, no account.
        assert_eq!(
            account_of(inventory, &serde_json::json!({ "spec": {} })),
            None
        );
        assert_eq!(account_of(inventory, &Value::Null), None);

        // The names are the ones the scan wrote into the Foundation.
        let accounts = result.manifests[0].document["spec"]["accounts"]
            .as_array()
            .unwrap();
        assert!(!accounts.is_empty());
        for account in accounts {
            let (name, id) = (
                account["name"].as_str().unwrap(),
                account["externalName"].as_str().unwrap(),
            );
            assert_eq!(named(name).as_deref(), Some(id), "{name}");
        }

        assert_eq!(
            ambiguous_provider_config(inventory, "network").as_deref(),
            Some("444444444444")
        );
        assert_eq!(ambiguous_provider_config(inventory, "default"), None);
    }

    #[test]
    fn with_no_organization_every_provider_config_reaches_the_callers_account() {
        let mut inventory = Inventory::default();
        let resource =
            serde_json::json!({ "spec": { "providerConfigRef": { "name": "default" } } });
        // The caller is not known: nothing to go by.
        assert_eq!(account_of(&inventory, &resource), None);
        inventory.caller.account = "100000000001".to_string();
        assert_eq!(
            account_of(&inventory, &resource).as_deref(),
            Some("100000000001")
        );
        assert_eq!(ambiguous_provider_config(&inventory, "default"), None);
    }

    #[test]
    fn every_rule_in_sets_is_one_the_comparison_knows() {
        for known in kinds() {
            for entry in known.sets {
                assert!(
                    !crate::commands::scan::verify::compare::is_unknown_rule(entry),
                    "{}.{}: `{entry}`",
                    known.kind,
                    known.group
                );
                // After `=` a silence rule has values, which may hold anything.
                let path = entry.split('=').next().unwrap_or_default();
                let path = path.rsplit(':').next().unwrap_or_default();
                assert!(
                    !path.is_empty() && !path.contains('['),
                    "{}.{}: `{entry}`",
                    known.kind,
                    known.group
                );
            }
        }
    }

    /// `value` at a dotted path, with the block it is in as a list of one
    /// where the kind declares that block a set.
    fn at_path(path: &str, value: Value, sets: &[&str]) -> Value {
        let mut value = value;
        let mut rest = path;
        loop {
            let (block, key) = rest.rsplit_once('.').unwrap_or(("", rest));
            value = serde_json::json!({ key: value });
            if block.is_empty() {
                return value;
            }
            if sets.contains(&block) {
                value = serde_json::json!([value]);
            }
            rest = block;
        }
    }

    /// Every silence rule of every kind does what it says, through the rest
    /// of that kind's rules: left out against another live value it is a
    /// difference, against the value the provider plans it is none, and
    /// stated it is compared as before.
    #[test]
    fn every_silence_rule_works_among_its_kinds_others() {
        let mut rules = 0;
        for known in kinds() {
            for entry in known
                .sets
                .iter()
                .filter_map(|entry| entry.strip_prefix(UNSTATED))
            {
                rules += 1;
                let (path, planned) = entry.split_once('=').unwrap_or((entry, ""));
                let planned = planned.split('|').next().unwrap_or_default();
                let block = path.rsplit_once('.').map(|(block, _)| block);
                // An item of a set matches or not: the set is what differs.
                let set = block.filter(|block| known.sets.contains(block));
                let shown = format!("spec.forProvider.{}", set.unwrap_or(path));
                let at = |rendered: &Value, live: Value| -> Vec<Why> {
                    let live = Live {
                        resource: Resource::new("", ""),
                        at_provider: at_path(path, live, known.sets),
                        unread: &[],
                    };
                    differences(rendered, &live, known.sets)
                        .into_iter()
                        .filter(|difference| difference.path == shown)
                        .map(|difference| difference.why)
                        .collect()
                };
                let silent = match (block, set) {
                    (Some(block), Some(_)) => at_path(block, serde_json::json!([{}]), known.sets),
                    (Some(block), None) => at_path(block, serde_json::json!({}), known.sets),
                    (None, _) => serde_json::json!({}),
                };
                let case = format!("{}.{}: {entry}", known.kind, known.group);
                let changed = if set.is_some() {
                    Why::Differs
                } else {
                    Why::Unstated
                };
                assert_eq!(
                    at(&silent, serde_json::json!("another")),
                    [changed],
                    "{case}"
                );
                let planned = serde_json::from_str(planned)
                    .unwrap_or_else(|_| Value::String(planned.to_string()));
                assert_eq!(at(&silent, planned), [], "{case}");
                let stated = at_path(path, serde_json::json!("another"), known.sets);
                assert_eq!(at(&stated, serde_json::json!("another")), [], "{case}");
                if !known.sets.contains(&format!("write-only:{path}").as_str()) {
                    assert_eq!(
                        at(&stated, serde_json::json!("other")),
                        [Why::Differs],
                        "{case}"
                    );
                }
            }
        }
        assert!(rules > 100, "{rules}");
    }

    /// A silence rule about a field that no live resource of the demo has,
    /// and that the synthesizer does not call unread, is a rule that never
    /// speaks: either the demo lacks the case (name it here, with where the
    /// inventory has it from) or the synthesizer forgot the field.
    #[test]
    fn a_silence_rule_has_a_live_value_or_says_it_is_not_read() {
        // Set by the synthesizer when the inventory has them; no demo resource does.
        const NOT_IN_THE_DEMO: &[&str] = &[
            // Karpenter's rules have an event pattern and no more.
            "cloudwatchevents Rule description",
            "cloudwatchevents Rule roleArn",
            "cloudwatchevents Rule scheduleExpression",
            // The Outpost of the demo has no NAT gateway on it.
            "ec2 EIP customerOwnedIpv4Pool",
            // The resource a flow log is of, by the prefix of its id.
            "ec2 FlowLog eniId",
            "ec2 FlowLog regionalNatGatewayId",
            "ec2 FlowLog subnetId",
            "ec2 FlowLog transitGatewayAttachmentId",
            "ec2 FlowLog transitGatewayId",
            // Unread for a regional gateway, and only that one has any.
            "ec2 NATGateway availabilityZoneAddress",
            "ec2 RouteTableAssociation gatewayId",
            // Only an endpoint of a type no Network has.
            "ec2 VPCEndpoint resourceConfigurationArn",
            "ec2 VPCEndpoint serviceNetworkArn",
            "eks Cluster outpostConfig",
            "eks Cluster outpostConfig.controlPlanePlacement",
            "eks Cluster outpostConfig.controlPlanePlacement.groupName",
            "eks NodeGroup remoteAccess",
            "eks NodeGroup remoteAccess.ec2SshKey",
            "eks NodeGroup remoteAccess.sourceSecurityGroupIds",
            "iam Policy description",
            "iam Role permissionsBoundary",
            "iam ServiceLinkedRole customSuffix",
            "kms Key customKeyStoreId",
            "kms Key xksKeyId",
            // SQS answers none of these for a queue that is neither.
            "sqs Queue contentBasedDeduplication",
            "sqs Queue fifoQueue",
            "sqs Queue kmsMasterKeyId",
        ];
        let result = demo();
        let mut unseen = BTreeSet::new();
        let mut not_looked_at = BTreeSet::new();
        for known in kinds() {
            let group = known.group.split('.').next().unwrap_or_default();
            let mut looked_at = false;
            let mut answered: BTreeSet<String> = BTreeSet::new();
            for entry in result
                .ledger
                .entries
                .iter()
                .filter(|entry| entry.resource.kind == known.ledger)
            {
                let rendered = serde_json::json!({ "spec": { "forProvider": { "region": entry.resource.region } } });
                // The external name: the id, or of an ARN one of its parts,
                // or `<cluster>:<name>` of an add-on, or the URL of a queue.
                let id = entry.resource.id.as_str();
                let mut names: Vec<String> = id.split('/').map(str::to_string).collect();
                names.push(
                    names
                        .get(1..3)
                        .map(|parts| parts.join(":"))
                        .unwrap_or_default(),
                );
                names.push(id.to_string());
                if let ["arn", "aws", "sqs", region, account, queue] =
                    id.split(':').collect::<Vec<_>>()[..]
                {
                    names.push(format!(
                        "https://sqs.{region}.amazonaws.com/{account}/{queue}"
                    ));
                }
                let Some(live) = names
                    .iter()
                    .find_map(|name| (known.live)(&result.inventory, name, &rendered))
                else {
                    continue;
                };
                looked_at = true;
                answered.extend(live.unread.iter().map(|field| (*field).to_string()));
                answered.extend(
                    live.at_provider
                        .as_object()
                        .into_iter()
                        .flatten()
                        .filter(|(_, value)| !value.is_null())
                        .map(|(key, _)| key.clone()),
                );
            }
            for entry in known
                .sets
                .iter()
                .filter_map(|entry| entry.strip_prefix(UNSTATED))
            {
                let path = entry.split('=').next().unwrap_or_default();
                let top = path.split('.').next().unwrap_or_default();
                if !looked_at {
                    not_looked_at.insert(format!("{group} {}", known.kind));
                } else if !answered.contains(path) && !answered.contains(top) {
                    unseen.insert(format!("{group} {} {path}", known.kind));
                }
            }
        }
        assert_eq!(unseen.into_iter().collect::<Vec<_>>(), NOT_IN_THE_DEMO);
        // The ledger's id does not hold what these are imported by.
        assert_eq!(
            not_looked_at.into_iter().collect::<Vec<_>>(),
            [
                "cloudwatchevents Target",
                "ec2 Route",
                "ec2 VPCEndpointSecurityGroupAssociation",
                "eks AccessEntry",
                "eks AccessPolicyAssociation",
                "ssoadmin PermissionSet",
                "ssoadmin PermissionsBoundaryAttachment",
            ]
        );
    }

    /// A provider that observes exactly what the scan read, written as a
    /// provider writes it (no `null`, no empty list, map or block), finds the
    /// same left-out fields as the plan check, for the same reasons, and no
    /// reading to dispute. Over every kind the demo has, with nothing stated.
    #[test]
    fn a_provider_that_observes_what_the_scan_read_agrees_about_silence() {
        fn as_reported(value: &Value) -> Value {
            let kept = |value: &Value| {
                !value.is_null()
                    && value.as_array().is_none_or(|items| !items.is_empty())
                    && value.as_object().is_none_or(|fields| !fields.is_empty())
            };
            match value {
                Value::Object(fields) => fields
                    .iter()
                    .map(|(key, value)| (key.clone(), as_reported(value)))
                    .filter(|(_, value)| kept(value))
                    .collect(),
                Value::Array(items) => items.iter().map(as_reported).collect(),
                other => other.clone(),
            }
        }
        let result = demo();
        let silent = serde_json::json!({ "nothing": null });
        let mut tried = BTreeSet::new();
        for known in kinds() {
            for entry in result
                .ledger
                .entries
                .iter()
                .filter(|entry| entry.resource.kind == known.ledger)
            {
                let rendered = serde_json::json!({ "spec": { "forProvider": { "region": entry.resource.region } } });
                let id = entry.resource.id.as_str();
                let last = id.rsplit(['/', ':']).next().unwrap_or_default();
                let Some(scanned) = [id, last]
                    .into_iter()
                    .find_map(|name| (known.live)(&result.inventory, name, &rendered))
                else {
                    continue;
                };
                tried.insert((known.group, known.kind));
                let observed = Live {
                    at_provider: as_reported(&scanned.at_provider),
                    unread: &[],
                    ..scanned.clone()
                };
                let said = |found: Vec<Difference>| {
                    found
                        .into_iter()
                        .map(|difference| (difference.path, difference.why))
                        .collect::<Vec<_>>()
                };
                let offline = said(differences(&silent, &scanned, known.sets));
                let cluster = differences_observed(
                    "spec.forProvider",
                    &silent,
                    &observed,
                    Some(&scanned),
                    known.sets,
                );
                assert_eq!(cluster.disputed, [], "{} {id}", known.kind);
                assert_eq!(said(cluster.differences), offline, "{} {id}", known.kind);
            }
        }
        assert!(tried.len() > 25, "{}: {tried:?}", tried.len());
    }

    #[test]
    fn no_kind_is_registered_twice() {
        let mut seen = BTreeSet::new();
        for known in kinds() {
            assert!(
                seen.insert((known.group, known.kind)),
                "{}.{} twice",
                known.kind,
                known.group
            );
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
                let Some(live) = (known.live)(&result.inventory, &entry.resource.id, &rendered)
                else {
                    continue;
                };
                assert_eq!(live.resource.kind, known.ledger, "{}", known.kind);
                assert_eq!(live.resource.id, entry.resource.id, "{}", known.kind);
                assert!(live.at_provider.is_object(), "{} atProvider", known.kind);
                if matches!(entry.disposition, Disposition::Adopted { .. }) {
                    assert_eq!(
                        live.at_provider["id"].is_null(),
                        false,
                        "{} atProvider.id",
                        known.kind
                    );
                }
            }
        }
    }
}
