//! Identity Center: the live resource each managed resource of the
//! IdentityCenter package imports.
//!
//! Every kind the package's templates render is registered here. (Its
//! `Usage` objects are not managed resources; the instance has none.)
//!
//! # How the provider identifies each kind
//!
//! From provider-upjet-aws v2.11.0, `config/externalname.go`, and the
//! Terraform resources it wraps (`internal/service/{identitystore,ssoadmin}`).
//! A synthesizer is given the external name; `status.atProvider.id` is the
//! Terraform id, which for half of these kinds is something else.
//!
//! | Kind | External name | Terraform id |
//! |---|---|---|
//! | Group | group id | `<identity store id>/<group id>` |
//! | User | user id | `<identity store id>/<user id>` |
//! | GroupMembership | membership id | `<identity store id>/<membership id>` |
//! | PermissionSet | the Terraform id | `<permission set ARN>,<instance ARN>` |
//! | PermissionSetInlinePolicy | the Terraform id | `<permission set ARN>,<instance ARN>` |
//! | PermissionsBoundaryAttachment | `ps-...`, the last part of the permission set's ARN | `<permission set ARN>,<instance ARN>` |
//! | ManagedPolicyAttachment | the Terraform id | `<policy ARN>,<permission set ARN>,<instance ARN>` |
//! | CustomerManagedPolicyAttachment | the Terraform id | `<name>,<path, or / for none>,<permission set ARN>,<instance ARN>` |
//! | AccountAssignment | the Terraform id | `<principal id>,<USER or GROUP>,<account id>,AWS_ACCOUNT,<permission set ARN>,<instance ARN>` |
//!
//! The package renders an external name for the first four. The provider
//! makes the other five out of the resource's fields, and so does the check
//! (`verify/identity.rs`) before it calls a synthesizer.
//!
//! # Assumptions
//! - One instance: the inventory holds the organization's instance and what
//!   is in it, so an id is looked up in that instance and nowhere else. An
//!   external name that states another instance imports nothing.
//! - `region` is the region the instance was read in, which is what the
//!   provider reports for everything in it.
//! - A permission set some read of which failed is known by its ARN only.
//!   Nothing else is stated for it, and nothing that hangs off it is found.
//! - A live value the scan holds as empty text is the same as no value.
//! - A user in an inventory of a scan that read only names and email
//!   addresses (`User::profile` is `None`; `hops scan check` reads the
//!   inventory of an earlier scan) has the rest of it named as unread.
//!
//! # Fields a composition leaves out
//! The scan reads every field that has an `unstated:` rule here, with the
//! read it already makes for the resource, and states it when AWS has a
//! value for it. So a rule only speaks of an import that is wrong, but for
//! two values the scan cannot make right:
//! - a customer managed policy reference AWS reports without a path. The
//!   package states `/`, which is also what silence plans, and looks the
//!   policy up by it (`customer_managed_policy_attachment.go:213`);
//! - a permission set AWS reports without a session duration. The package
//!   states `PT1H`, which is also what silence plans.
//!
//! `User`'s `name` is required of a spec and has a rule all the same: left
//! out, what AWS holds of the name would be reported by nothing.
//!
//! # Policy documents
//! A `PermissionSetInlinePolicy`'s `inlinePolicy` is declared `policy:` on
//! its `Kind` line and compared by meaning, as the provider does
//! (`DiffSuppressFunc: verify.SuppressEquivalentPolicyDiffs`,
//! `internal/service/ssoadmin/permission_set_inline_policy.go:51` of
//! upbound/terraform-provider-aws at 582d6d5ef287).
//!
//! # References
//! The package sets `permissionSetArn`, `groupId` and `memberId` through
//! references. The provider resolves them to the PermissionSet's
//! `status.atProvider.arn`, the Group's `status.atProvider.groupId` and the
//! User's `status.atProvider.userId` (its generated resolvers,
//! `apis/namespaced/*/v1beta1/zz_generated.resolvers.go`), so those three
//! are stated below, next to the Terraform `id` they differ from.

use super::{Kind, Live};
use crate::commands::scan::core::Resource;
use crate::commands::scan::domains::identity_center::{
    kind, Address, Contact, Instance, PermissionSet,
};
use crate::commands::scan::domains::Inventory;
use serde_json::{json, Map, Value};

const IDENTITY_STORE: &str = "identitystore.aws.m.upbound.io";
const SSO_ADMIN: &str = "ssoadmin.aws.m.upbound.io";

pub(super) const KINDS: &[Kind] = &[
    Kind {
        group: IDENTITY_STORE,
        kind: "Group",
        ledger: kind::GROUP,
        sets: &["unstated:description"],
        live: group,
    },
    Kind {
        group: IDENTITY_STORE,
        kind: "User",
        ledger: kind::USER,
        // `internal/service/identitystore/user.go:347-373`.
        sets: &[
            "unstated:addresses",
            "unstated:addresses.country",
            "unstated:addresses.formatted",
            "unstated:addresses.locality",
            "unstated:addresses.postalCode",
            "unstated:addresses.primary",
            "unstated:addresses.region",
            "unstated:addresses.streetAddress",
            "unstated:addresses.type",
            "unstated:emails",
            "unstated:emails.primary",
            "unstated:emails.type",
            "unstated:emails.value",
            "unstated:locale",
            "unstated:name",
            "unstated:name.formatted",
            "unstated:name.honorificPrefix",
            "unstated:name.honorificSuffix",
            "unstated:name.middleName",
            "unstated:nickname",
            "unstated:phoneNumbers",
            "unstated:phoneNumbers.primary",
            "unstated:phoneNumbers.type",
            "unstated:phoneNumbers.value",
            "unstated:preferredLanguage",
            "unstated:profileUrl",
            "unstated:timezone",
            "unstated:title",
            "unstated:userType",
        ],
        live: user,
    },
    Kind {
        group: IDENTITY_STORE,
        kind: "GroupMembership",
        ledger: kind::MEMBERSHIP,
        sets: &[],
        live: membership,
    },
    Kind {
        group: SSO_ADMIN,
        kind: "PermissionSet",
        ledger: kind::PERMISSION_SET,
        // `internal/service/ssoadmin/permission_set.go:161-167`.
        sets: &[
            "unstated:description",
            "unstated:relayState",
            "unstated:sessionDuration=PT1H",
        ],
        live: permission_set,
    },
    Kind {
        group: SSO_ADMIN,
        kind: "PermissionSetInlinePolicy",
        ledger: kind::INLINE_POLICY,
        sets: &["policy:inlinePolicy"],
        live: inline_policy,
    },
    Kind {
        group: SSO_ADMIN,
        kind: "PermissionsBoundaryAttachment",
        ledger: kind::BOUNDARY,
        sets: &[
            "unstated:permissionsBoundary.customerManagedPolicyReference",
            "unstated:permissionsBoundary.customerManagedPolicyReference.path=/",
            "unstated:permissionsBoundary.managedPolicyArn",
        ],
        live: boundary,
    },
    Kind {
        group: SSO_ADMIN,
        kind: "ManagedPolicyAttachment",
        ledger: kind::MANAGED_POLICY,
        sets: &[],
        live: managed_policy,
    },
    Kind {
        group: SSO_ADMIN,
        kind: "CustomerManagedPolicyAttachment",
        ledger: kind::CUSTOMER_POLICY,
        sets: &["unstated:customerManagedPolicyReference.path=/"],
        live: customer_policy,
    },
    Kind {
        group: SSO_ADMIN,
        kind: "AccountAssignment",
        ledger: kind::ASSIGNMENT,
        sets: &[],
        live: assignment,
    },
];

/// What an inventory without `User::profile` does not hold of a user.
const USER_UNREAD: &[&str] = &[
    "addresses",
    "locale",
    "name.formatted",
    "name.honorificPrefix",
    "name.honorificSuffix",
    "name.middleName",
    "nickname",
    "phoneNumbers",
    "preferredLanguage",
    "profileUrl",
    "timezone",
    "title",
    "userType",
];

/// The organization's instance and the ledger's way of filing what is in it:
/// in the management account, in the instance's region.
struct Found<'a> {
    inventory: &'a Inventory,
    instance: &'a Instance,
}

fn found(inventory: &Inventory) -> Option<Found<'_>> {
    let instance = inventory.identity_center.instance.as_ref()?;
    Some(Found {
        inventory,
        instance,
    })
}

impl Found<'_> {
    fn resource(&self, kind: &str, id: &str) -> Resource {
        Resource::new(kind, id)
            .in_account(&self.inventory.organization.management_account_id)
            .in_region(&self.instance.region)
    }

    /// The Terraform id of something in the identity store.
    fn store_id(&self, id: &str) -> String {
        format!("{}/{id}", self.instance.identity_store_id)
    }

    /// The permission set a `<permission set ARN>,<instance ARN>` names, if
    /// it is one of this instance's and was read whole.
    fn set(&self, pair: &str) -> Option<&PermissionSet> {
        let (arn, instance_arn) = pair.split_once(',')?;
        if instance_arn != self.instance.arn {
            return None;
        }
        self.sets().find(|set| set.arn == arn)
    }

    /// The permission sets every read of which was answered.
    fn sets(&self) -> impl Iterator<Item = &PermissionSet> {
        self.inventory
            .identity_center
            .permission_sets
            .iter()
            .filter(|set| set.complete)
    }
}

/// A block the provider's resource holds one of, as an object. More than
/// one is no value an object could equal.
fn one_block(mut blocks: Vec<Value>) -> Option<Value> {
    match blocks.len() {
        0 => None,
        1 => blocks.pop(),
        _ => Some(Value::Array(blocks)),
    }
}

/// Email addresses or phone numbers, as the provider reports them.
fn contacts(contacts: &[Contact]) -> Option<Value> {
    let blocks = contacts.iter().map(|contact| {
        let mut fields = Map::new();
        put(&mut fields, "value", &contact.value);
        put(&mut fields, "type", &contact.kind);
        fields.insert("primary".to_string(), json!(contact.primary));
        Value::Object(fields)
    });
    one_block(blocks.collect())
}

fn addresses(addresses: &[Address]) -> Option<Value> {
    let blocks = addresses.iter().map(|address| {
        let mut fields = Map::new();
        put(&mut fields, "country", &address.country);
        put(&mut fields, "formatted", &address.formatted);
        put(&mut fields, "locality", &address.locality);
        put(&mut fields, "postalCode", &address.postal_code);
        put(&mut fields, "region", &address.region);
        put(&mut fields, "streetAddress", &address.street_address);
        put(&mut fields, "type", &address.kind);
        fields.insert("primary".to_string(), json!(address.primary));
        Value::Object(fields)
    });
    one_block(blocks.collect())
}

/// `text` under `key`, unless it is empty.
fn put(fields: &mut Map<String, Value>, key: &str, text: &str) {
    if !text.is_empty() {
        fields.insert(key.to_string(), json!(text));
    }
}

fn group(inventory: &Inventory, external_name: &str, _: &Value) -> Option<Live> {
    let found = found(inventory)?;
    let group = inventory
        .identity_center
        .groups
        .iter()
        .find(|group| group.id == external_name)?;
    Some(Live {
        resource: found.resource(kind::GROUP, &group.id),
        at_provider: json!({
            "id": found.store_id(&group.id),
            "groupId": group.id,
            "identityStoreId": found.instance.identity_store_id,
            "displayName": group.display_name,
            "description": group.description,
            "region": found.instance.region,
        }),
        unread: &[],
    })
}

fn user(inventory: &Inventory, external_name: &str, _: &Value) -> Option<Live> {
    let found = found(inventory)?;
    let user = inventory
        .identity_center
        .users
        .iter()
        .find(|user| user.id == external_name)?;
    let mut fields = Map::new();
    let mut name = Map::new();
    put(&mut name, "givenName", &user.given_name);
    put(&mut name, "familyName", &user.family_name);
    if let Some(profile) = &user.profile {
        put(&mut name, "formatted", &profile.formatted_name);
        put(&mut name, "honorificPrefix", &profile.honorific_prefix);
        put(&mut name, "honorificSuffix", &profile.honorific_suffix);
        put(&mut name, "middleName", &profile.middle_name);
        put(&mut fields, "locale", &profile.locale);
        put(&mut fields, "nickname", &profile.nickname);
        put(
            &mut fields,
            "preferredLanguage",
            &profile.preferred_language,
        );
        put(&mut fields, "profileUrl", &profile.profile_url);
        put(&mut fields, "timezone", &profile.timezone);
        put(&mut fields, "title", &profile.title);
        put(&mut fields, "userType", &profile.user_type);
        fields.extend(
            contacts(&profile.phone_numbers).map(|block| ("phoneNumbers".to_string(), block)),
        );
        fields.extend(addresses(&profile.addresses).map(|block| ("addresses".to_string(), block)));
    }
    if !name.is_empty() {
        fields.insert("name".to_string(), Value::Object(name));
    }
    fields.extend(contacts(&user.emails).map(|block| ("emails".to_string(), block)));
    for (key, value) in [
        ("id", &found.store_id(&user.id)),
        ("userId", &user.id),
        ("identityStoreId", &found.instance.identity_store_id),
        ("userName", &user.user_name),
        ("displayName", &user.display_name),
        ("region", &found.instance.region),
    ] {
        fields.insert(key.to_string(), json!(value));
    }
    Some(Live {
        resource: found.resource(kind::USER, &user.id),
        at_provider: Value::Object(fields),
        unread: if user.profile.is_some() {
            &[]
        } else {
            USER_UNREAD
        },
    })
}

fn membership(inventory: &Inventory, external_name: &str, _: &Value) -> Option<Live> {
    let found = found(inventory)?;
    let membership = inventory
        .identity_center
        .memberships
        .iter()
        .find(|membership| membership.id == external_name)?;
    let mut at_provider = json!({
        "id": found.store_id(&membership.id),
        "membershipId": membership.id,
        "identityStoreId": found.instance.identity_store_id,
        "groupId": membership.group_id,
        "region": found.instance.region,
    });
    // Empty when the member is not a user: the provider has no value then.
    if !membership.user_id.is_empty() {
        at_provider["memberId"] = json!(membership.user_id);
    }
    Some(Live {
        resource: found.resource(kind::MEMBERSHIP, &membership.id),
        at_provider,
        unread: &[],
    })
}

fn permission_set(inventory: &Inventory, external_name: &str, _: &Value) -> Option<Live> {
    let found = found(inventory)?;
    let (arn, instance_arn) = external_name.split_once(',')?;
    if instance_arn != found.instance.arn {
        return None;
    }
    let set = inventory
        .identity_center
        .permission_sets
        .iter()
        .find(|set| set.arn == arn)?;
    let mut at_provider = json!({
        "id": external_name,
        "arn": set.arn,
        "instanceArn": found.instance.arn,
        "region": found.instance.region,
    });
    if set.complete {
        at_provider["name"] = json!(set.name);
        at_provider["description"] = json!(set.description);
        at_provider["sessionDuration"] = json!(set.session_duration);
        at_provider["relayState"] = json!(set.relay_state);
        at_provider["tags"] = json!(set.tags);
    }
    Some(Live {
        resource: found.resource(kind::PERMISSION_SET, &set.arn),
        at_provider,
        unread: if set.complete {
            &[]
        } else {
            &[
                "description",
                "name",
                "relayState",
                "sessionDuration",
                "tags",
            ]
        },
    })
}

fn inline_policy(inventory: &Inventory, external_name: &str, _: &Value) -> Option<Live> {
    let found = found(inventory)?;
    let set = found
        .set(external_name)
        .filter(|set| !set.inline_policy.is_empty())?;
    Some(Live {
        resource: found.resource(kind::INLINE_POLICY, external_name),
        at_provider: json!({
            "id": external_name,
            "instanceArn": found.instance.arn,
            "permissionSetArn": set.arn,
            "inlinePolicy": set.inline_policy,
            "region": found.instance.region,
        }),
        unread: &[],
    })
}

fn boundary(inventory: &Inventory, external_name: &str, _: &Value) -> Option<Live> {
    let found = found(inventory)?;
    let (set, boundary) = found.sets().find_map(|set| {
        let (_, id) = set.arn.rsplit_once('/')?;
        (id == external_name).then_some((set, set.permissions_boundary.as_ref()?))
    })?;
    // As the provider reports it: the managed policy when there is one,
    // otherwise the customer managed policy's name and path.
    let mut policy = Map::new();
    if !boundary.managed_policy_arn.is_empty() {
        policy.insert(
            "managedPolicyArn".to_string(),
            json!(boundary.managed_policy_arn),
        );
    } else if let Some(reference) = &boundary.customer_managed_policy {
        let mut fields = Map::new();
        put(&mut fields, "name", &reference.name);
        put(&mut fields, "path", &reference.path);
        policy.insert(
            "customerManagedPolicyReference".to_string(),
            Value::Object(fields),
        );
    }
    let id = found.instance.pair_id(&set.arn);
    Some(Live {
        resource: found.resource(kind::BOUNDARY, &id),
        at_provider: json!({
            "id": id,
            "instanceArn": found.instance.arn,
            "permissionSetArn": set.arn,
            "permissionsBoundary": policy,
            "region": found.instance.region,
        }),
        unread: &[],
    })
}

fn managed_policy(inventory: &Inventory, external_name: &str, _: &Value) -> Option<Live> {
    let found = found(inventory)?;
    let (policy_arn, pair) = external_name.split_once(',')?;
    let set = found.set(pair)?;
    set.managed_policies.iter().find(|arn| *arn == policy_arn)?;
    Some(Live {
        resource: found.resource(kind::MANAGED_POLICY, external_name),
        at_provider: json!({
            "id": external_name,
            "instanceArn": found.instance.arn,
            "permissionSetArn": set.arn,
            "managedPolicyArn": policy_arn,
            "region": found.instance.region,
        }),
        unread: &[],
    })
}

fn customer_policy(inventory: &Inventory, external_name: &str, _: &Value) -> Option<Live> {
    let found = found(inventory)?;
    // A name and a path may hold anything, so the id is not taken apart: it
    // is the one the provider would make for a reference AWS holds.
    let (set, policy) = found.sets().find_map(|set| {
        let policy = set
            .customer_managed_policies
            .iter()
            .find(|policy| found.instance.customer_policy_id(&set.arn, policy) == external_name)?;
        Some((set, policy))
    })?;
    let mut reference = Map::new();
    put(&mut reference, "name", &policy.name);
    put(&mut reference, "path", &policy.path);
    Some(Live {
        resource: found.resource(kind::CUSTOMER_POLICY, external_name),
        at_provider: json!({
            "id": external_name,
            "instanceArn": found.instance.arn,
            "permissionSetArn": set.arn,
            "customerManagedPolicyReference": reference,
            "region": found.instance.region,
        }),
        unread: &[],
    })
}

fn assignment(inventory: &Inventory, external_name: &str, _: &Value) -> Option<Live> {
    let found = found(inventory)?;
    let mut parts = external_name.split(',');
    let (principal_id, principal_type, account_id, target_type, set_arn, instance_arn) = (
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
    );
    // The scan reads assignments to accounts and no others.
    if parts.next().is_some() || target_type != "AWS_ACCOUNT" || instance_arn != found.instance.arn
    {
        return None;
    }
    let assignment = inventory
        .identity_center
        .assignments
        .iter()
        .find(|assignment| {
            assignment.principal_id == principal_id
                && assignment.principal_type == principal_type
                && assignment.account_id == account_id
                && assignment.permission_set_arn == set_arn
        })?;
    Some(Live {
        // Filed in the account it gives access to, as `map` files it.
        resource: Resource::new(kind::ASSIGNMENT, external_name)
            .in_account(&assignment.account_id)
            .in_region(&found.instance.region),
        at_provider: json!({
            "id": external_name,
            "instanceArn": found.instance.arn,
            "permissionSetArn": assignment.permission_set_arn,
            "principalId": assignment.principal_id,
            "principalType": assignment.principal_type,
            "targetId": assignment.account_id,
            "targetType": "AWS_ACCOUNT",
            "region": found.instance.region,
        }),
        unread: &[],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scan::core::Disposition;
    use crate::commands::scan::verify::compare::{differences, Why, UNSTATED};
    use crate::commands::scan::verify::testing::{demo, plan_of, under, ResourcePlan, Status};
    use crate::commands::scan::ScanResult;

    const INSTANCE: &str = "arn:aws:sso:::instance/ssoins-7223a1b2c3d4e5f6";
    const STORE: &str = "d-9067a1b2c3";
    const BOB: &str = "c4d8a4e8-2002-70b3-8c1d-5e7f9a0b1c02";
    const ERIN: &str = "c4d8a4e8-2005-70b3-8c1d-5e7f9a0b1c05";

    fn set_arn(number: u8) -> String {
        format!("arn:aws:sso:::permissionSet/ssoins-7223a1b2c3d4e5f6/ps-{number:016x}")
    }

    /// The external name the provider gives the import of a ledger resource:
    /// its ledger id, except for the two kinds the table above says otherwise.
    fn external_name(resource: &Resource) -> String {
        match resource.kind.as_str() {
            kind::PERMISSION_SET => format!("{},{INSTANCE}", resource.id),
            kind::BOUNDARY => {
                let (set, _) = resource.id.split_once(',').expect("a pair");
                set.rsplit('/').next().expect("an id").to_string()
            }
            _ => resource.id.clone(),
        }
    }

    fn synthesizer(ledger: &str) -> &'static Kind {
        KINDS
            .iter()
            .find(|known| known.ledger == ledger)
            .unwrap_or_else(|| panic!("no kind imports {ledger}"))
    }

    fn live_of(result: &ScanResult, ledger: &str, external_name: &str) -> Option<Live> {
        (synthesizer(ledger).live)(&result.inventory, external_name, &Value::Null)
    }

    #[test]
    fn every_kind_the_package_renders_is_registered_once() {
        let rendered = [
            "Group",
            "User",
            "GroupMembership",
            "PermissionSet",
            "PermissionSetInlinePolicy",
            "PermissionsBoundaryAttachment",
            "ManagedPolicyAttachment",
            "CustomerManagedPolicyAttachment",
            "AccountAssignment",
        ];
        let registered: Vec<&str> = KINDS.iter().map(|known| known.kind).collect();
        assert_eq!(registered, rendered);
        // One ledger kind each: an import is tied to exactly one live resource.
        let mut ledgers: Vec<&str> = KINDS.iter().map(|known| known.ledger).collect();
        ledgers.sort_unstable();
        ledgers.dedup();
        assert_eq!(ledgers.len(), KINDS.len());
    }

    /// The tie between the scan's ledger and the plan check: whatever the
    /// scan says it imported is found under the name the provider would
    /// import it by, as the very resource the ledger recorded.
    #[test]
    fn every_adopted_resource_is_found_by_the_providers_name_for_it() {
        let result = demo();
        let mut found = 0;
        for entry in &result.ledger.entries {
            let ours = entry.resource.kind.starts_with("sso:")
                || entry.resource.kind.starts_with("identitystore:");
            if !ours || !matches!(entry.disposition, Disposition::Adopted { .. }) {
                continue;
            }
            let name = external_name(&entry.resource);
            let live = live_of(&result, &entry.resource.kind, &name)
                .unwrap_or_else(|| panic!("{} `{name}` is not found", entry.resource.kind));
            let ledger = &entry.resource;
            assert_eq!(
                (
                    &live.resource.kind,
                    &live.resource.id,
                    &live.resource.account,
                    &live.resource.region
                ),
                (&ledger.kind, &ledger.id, &ledger.account, &ledger.region),
            );
            assert_eq!(live.at_provider["region"], "us-east-1", "{name}");
            assert!(live.at_provider["id"].is_string(), "{name}");
            assert!(live.unread.is_empty(), "{name}: {:?}", live.unread);
            found += 1;
        }
        // 3 groups, 6 users, 6 memberships, 7 permission sets with 7 managed
        // policies, 1 customer managed policy, 1 inline policy and 2
        // boundaries, 16 assignments.
        assert_eq!(found, 49);
    }

    #[test]
    fn the_identity_store_is_synthesized_from_the_inventory() {
        let result = demo();

        let admins =
            live_of(&result, kind::GROUP, "94a8f4c8-1001-7041-a3b2-6f0d1c2e3a01").expect("a group");
        assert_eq!(
            admins.at_provider,
            json!({
                // The Terraform id; references to a group take `groupId`.
                "id": format!("{STORE}/94a8f4c8-1001-7041-a3b2-6f0d1c2e3a01"),
                "groupId": "94a8f4c8-1001-7041-a3b2-6f0d1c2e3a01",
                "identityStoreId": STORE,
                "displayName": "Platform Admins",
                "description": "Platform team and break-glass access",
                "region": "us-east-1",
            })
        );
        // A group an identity provider owns is live all the same.
        let auditors =
            live_of(&result, kind::GROUP, "94a8f4c8-1003-7041-a3b2-6f0d1c2e3a03").expect("a group");
        assert_eq!(auditors.at_provider["displayName"], "Auditors");
        // The Terraform id is not the external name.
        assert!(live_of(
            &result,
            kind::GROUP,
            &format!("{STORE}/94a8f4c8-1001-7041-a3b2-6f0d1c2e3a01")
        )
        .is_none());

        let alice =
            live_of(&result, kind::USER, "c4d8a4e8-2001-70b3-8c1d-5e7f9a0b1c01").expect("a user");
        assert_eq!(
            alice.at_provider,
            json!({
                "id": format!("{STORE}/c4d8a4e8-2001-70b3-8c1d-5e7f9a0b1c01"),
                "userId": "c4d8a4e8-2001-70b3-8c1d-5e7f9a0b1c01",
                "identityStoreId": STORE,
                "userName": "alice@acme.example",
                "displayName": "Alice Nguyen",
                "name": { "givenName": "Alice", "familyName": "Nguyen" },
                "emails": { "value": "alice@acme.example", "type": "work", "primary": true },
                "region": "us-east-1",
            })
        );
        assert!(alice.unread.is_empty());
        // Every field the provider's User has.
        let bob = live_of(&result, kind::USER, BOB).expect("a user");
        assert_eq!(
            bob.at_provider,
            json!({
                "id": format!("{STORE}/{BOB}"),
                "userId": BOB,
                "identityStoreId": STORE,
                "userName": "bob@acme.example",
                "displayName": "Bob Okafor",
                "name": {
                    "givenName": "Bob",
                    "familyName": "Okafor",
                    "middleName": "Chidi",
                    "formatted": "Dr. Bob Chidi Okafor Jr.",
                    "honorificPrefix": "Dr.",
                    "honorificSuffix": "Jr.",
                },
                "emails": { "value": "bob@acme.example", "type": "work", "primary": true },
                "nickname": "Bobby",
                "title": "Staff Engineer: Platform",
                "userType": "Employee",
                "profileUrl": "https://people.acme.example/bob",
                "locale": "en_GB",
                "preferredLanguage": "en-GB",
                "timezone": "Europe/London",
                "phoneNumbers": { "value": "+44 20 7946 0123", "type": "work", "primary": true },
                "addresses": {
                    "streetAddress": "1 Example Street",
                    "locality": "London",
                    "region": "Greater London",
                    "postalCode": "SW1A 0ZZ",
                    "country": "GB",
                    "formatted": "1 Example Street\nLondon\nSW1A 0ZZ",
                    "type": "work",
                    "primary": true,
                },
                "region": "us-east-1",
            })
        );
        assert!(bob.unread.is_empty());
        // An address without a type, not primary.
        let dave =
            live_of(&result, kind::USER, "c4d8a4e8-2004-70b3-8c1d-5e7f9a0b1c04").expect("a user");
        assert_eq!(
            dave.at_provider["emails"],
            json!({ "value": "dave@acme.example", "primary": false })
        );
        // Two addresses: nothing the provider's one email could equal.
        let frank =
            live_of(&result, kind::USER, "c4d8a4e8-2006-70b3-8c1d-5e7f9a0b1c06").expect("a user");
        assert_eq!(
            frank.at_provider["emails"].as_array().map(Vec::len),
            Some(2)
        );
        // A user name and nothing else.
        let service =
            live_of(&result, kind::USER, "c4d8a4e8-2007-70b3-8c1d-5e7f9a0b1c07").expect("a user");
        assert_eq!(service.at_provider["userName"], "svc-deploy");
        assert_eq!(service.at_provider["displayName"], "");
        assert!(service.at_provider.get("name").is_none());
        assert!(service.at_provider.get("emails").is_none());

        let membership = live_of(
            &result,
            kind::MEMBERSHIP,
            "e4f8b4a8-3001-70c4-9d2e-7a9b1c3d5e01",
        )
        .expect("a membership");
        assert_eq!(
            membership.at_provider,
            json!({
                "id": format!("{STORE}/e4f8b4a8-3001-70c4-9d2e-7a9b1c3d5e01"),
                "membershipId": "e4f8b4a8-3001-70c4-9d2e-7a9b1c3d5e01",
                "identityStoreId": STORE,
                "groupId": "94a8f4c8-1001-7041-a3b2-6f0d1c2e3a01",
                "memberId": "c4d8a4e8-2001-70b3-8c1d-5e7f9a0b1c01",
                "region": "us-east-1",
            })
        );
        assert!(live_of(
            &result,
            kind::MEMBERSHIP,
            "e4f8b4a8-0000-70c4-9d2e-7a9b1c3d5e00"
        )
        .is_none());
    }

    /// Every field of a user, one at a time: left out of the import, or
    /// stated with another value, it is a difference at its own path.
    #[test]
    fn a_user_field_an_import_leaves_out_or_gets_wrong_is_a_difference() {
        let result = demo();
        let bob = live_of(&result, kind::USER, BOB).expect("a user");
        let sets = synthesizer(kind::USER).sets;
        let found = |import: &Value| -> Vec<(String, Why)> {
            differences(import, &bob, sets)
                .into_iter()
                .map(|difference| (difference.path, difference.why))
                .collect()
        };
        assert_eq!(found(&bob.at_provider), []);

        let mut fields = 0;
        for rule in sets.iter().filter_map(|entry| entry.strip_prefix(UNSTATED)) {
            fields += 1;
            let pointer = format!("/{}", rule.replace('.', "/"));
            let (block, key) = pointer.rsplit_once('/').expect("a pointer");
            let mut import = bob.at_provider.clone();
            let block = import.pointer_mut(block).and_then(Value::as_object_mut);
            block
                .expect("a block")
                .remove(key)
                .expect("a field Bob has");
            let path = format!("spec.forProvider.{rule}");
            assert_eq!(
                found(&import),
                [(path.clone(), Why::Unstated)],
                "{rule} left out"
            );

            let mut import = bob.at_provider.clone();
            let field = import.pointer_mut(&pointer).expect("a field Bob has");
            if !field.is_object() {
                *field = json!("another");
                assert_eq!(found(&import), [(path, Why::Differs)], "{rule} wrong");
            }
        }
        assert_eq!(fields, 29);
    }

    /// `hops scan check` reads the inventory an earlier scan wrote.
    #[test]
    fn what_an_older_inventory_does_not_hold_of_a_user_is_not_read() {
        let mut result = demo();
        let mut inventory = json!(result.inventory.identity_center);
        for user in inventory["users"].as_array_mut().expect("users") {
            user.as_object_mut()
                .expect("a user")
                .remove("profile")
                .expect("a profile");
        }
        result.inventory.identity_center =
            serde_json::from_value(inventory).expect("an older inventory");

        let bob = live_of(&result, kind::USER, BOB).expect("a user");
        assert_eq!(
            bob.at_provider["name"],
            json!({ "givenName": "Bob", "familyName": "Okafor" })
        );
        assert!(bob.at_provider.get("title").is_none());
        let stated = json!({ "name": { "givenName": "Bob", "familyName": "Okafor" }, "title": "Staff Engineer: Platform" });
        let found = differences(&stated, &bob, synthesizer(kind::USER).sets);
        assert!(!found.is_empty());
        for difference in found {
            let expected = if difference.path.starts_with("spec.forProvider.emails") {
                Why::Unstated
            } else {
                Why::NotRead
            };
            assert_eq!(difference.why, expected, "{}", difference.path);
        }
    }

    #[test]
    fn a_permission_set_and_what_hangs_off_it_are_synthesized_from_the_inventory() {
        let result = demo();
        let (administrator, read_only, developer, sandbox) =
            (set_arn(1), set_arn(2), set_arn(3), set_arn(5));

        let pair = format!("{administrator},{INSTANCE}");
        let set = live_of(&result, kind::PERMISSION_SET, &pair).expect("a permission set");
        assert_eq!(
            set.at_provider,
            json!({
                "id": pair,
                // What `permissionSetArnRef` resolves to.
                "arn": administrator,
                "instanceArn": INSTANCE,
                "name": "AdministratorAccess",
                "description": "Full administrator access",
                "sessionDuration": "PT4H",
                "relayState": "",
                "tags": { "CostCenter": "1234", "Team": "Platform: SRE" },
                "region": "us-east-1",
            })
        );
        // The provider cannot read a permission set by its ARN alone, nor
        // one it is told to look for in another instance.
        assert!(live_of(&result, kind::PERMISSION_SET, &administrator).is_none());
        assert!(live_of(
            &result,
            kind::PERMISSION_SET,
            &format!("{administrator},arn:aws:sso:::instance/ssoins-other")
        )
        .is_none());
        assert!(live_of(
            &result,
            kind::PERMISSION_SET,
            &format!("{},{INSTANCE}", set_arn(99))
        )
        .is_none());

        let inline = live_of(
            &result,
            kind::INLINE_POLICY,
            &format!("{read_only},{INSTANCE}"),
        )
        .expect("an inline policy");
        assert_eq!(inline.at_provider["permissionSetArn"], read_only);
        assert!(inline.at_provider["inlinePolicy"]
            .as_str()
            .unwrap()
            .contains("\"Sid\": \"NoSecrets\""));
        // A permission set without one has none to import.
        assert!(live_of(&result, kind::INLINE_POLICY, &pair).is_none());

        // The boundary's external name is the permission set's own id.
        let customer_boundary =
            live_of(&result, kind::BOUNDARY, "ps-0000000000000003").expect("a boundary");
        assert_eq!(
            customer_boundary.resource.id,
            format!("{developer},{INSTANCE}")
        );
        assert_eq!(
            customer_boundary.at_provider,
            json!({
                "id": format!("{developer},{INSTANCE}"),
                "instanceArn": INSTANCE,
                "permissionSetArn": developer,
                "permissionsBoundary": {
                    "customerManagedPolicyReference": { "name": "DeveloperBoundary", "path": "/acme/" },
                },
                "region": "us-east-1",
            })
        );
        let managed_boundary =
            live_of(&result, kind::BOUNDARY, "ps-0000000000000005").expect("a boundary");
        assert_eq!(
            managed_boundary.at_provider["permissionsBoundary"],
            json!({ "managedPolicyArn": "arn:aws:iam::aws:policy/PowerUserAccess" })
        );
        assert!(live_of(&result, kind::BOUNDARY, "ps-0000000000000001").is_none());
        assert!(live_of(&result, kind::BOUNDARY, &format!("{sandbox},{INSTANCE}")).is_none());

        let managed = format!("arn:aws:iam::aws:policy/PowerUserAccess,{developer},{INSTANCE}");
        let attachment =
            live_of(&result, kind::MANAGED_POLICY, &managed).expect("a managed policy");
        assert_eq!(
            attachment.at_provider,
            json!({
                "id": managed,
                "instanceArn": INSTANCE,
                "permissionSetArn": developer,
                "managedPolicyArn": "arn:aws:iam::aws:policy/PowerUserAccess",
                "region": "us-east-1",
            })
        );
        // Attached to another permission set, not to this one.
        assert!(live_of(
            &result,
            kind::MANAGED_POLICY,
            &format!("arn:aws:iam::aws:policy/PowerUserAccess,{administrator},{INSTANCE}")
        )
        .is_none());

        let customer = format!("DeveloperGuardrails,/acme/,{developer},{INSTANCE}");
        let attachment =
            live_of(&result, kind::CUSTOMER_POLICY, &customer).expect("a customer managed policy");
        assert_eq!(
            attachment.at_provider["customerManagedPolicyReference"],
            json!({ "name": "DeveloperGuardrails", "path": "/acme/" })
        );
        // The provider looks it up by name and path; another path is another policy.
        assert!(live_of(
            &result,
            kind::CUSTOMER_POLICY,
            &format!("DeveloperGuardrails,/,{developer},{INSTANCE}")
        )
        .is_none());
    }

    #[test]
    fn an_assignment_is_found_by_its_six_parts() {
        let result = demo();
        let set = set_arn(1);
        let group = "94a8f4c8-1001-7041-a3b2-6f0d1c2e3a01";
        let id = format!("{group},GROUP,222222222222,AWS_ACCOUNT,{set},{INSTANCE}");

        let live = live_of(&result, kind::ASSIGNMENT, &id).expect("an assignment");
        // Filed in the account it gives access to.
        assert_eq!(
            live.resource,
            Resource::new(kind::ASSIGNMENT, &id)
                .in_account("222222222222")
                .in_region("us-east-1")
        );
        assert_eq!(
            live.at_provider,
            json!({
                "id": id,
                "instanceArn": INSTANCE,
                "permissionSetArn": set,
                "principalId": group,
                "principalType": "GROUP",
                "targetId": "222222222222",
                "targetType": "AWS_ACCOUNT",
                "region": "us-east-1",
            })
        );
        for other in [
            // The same group as a user, another account, another target
            // type, another instance, a part too few and one too many.
            format!("{group},USER,222222222222,AWS_ACCOUNT,{set},{INSTANCE}"),
            format!("{group},GROUP,000000000000,AWS_ACCOUNT,{set},{INSTANCE}"),
            format!("{group},GROUP,222222222222,AWS_OU,{set},{INSTANCE}"),
            format!(
                "{group},GROUP,222222222222,AWS_ACCOUNT,{set},arn:aws:sso:::instance/ssoins-other"
            ),
            format!("{group},GROUP,222222222222,AWS_ACCOUNT,{set}"),
            format!("{id},more"),
        ] {
            assert!(
                live_of(&result, kind::ASSIGNMENT, &other).is_none(),
                "{other}"
            );
        }
    }

    #[test]
    fn a_permission_set_that_was_not_read_whole_states_only_what_it_is() {
        let mut result = demo();
        let arn = set_arn(2);
        let pair = format!("{arn},{INSTANCE}");
        for set in &mut result.inventory.identity_center.permission_sets {
            set.complete = set.arn != arn;
        }
        let set = live_of(&result, kind::PERMISSION_SET, &pair).expect("the permission set");
        assert_eq!(
            set.at_provider,
            json!({ "id": pair, "arn": arn, "instanceArn": INSTANCE, "region": "us-east-1" })
        );
        // What was read of its policies may not be all of them.
        assert!(live_of(&result, kind::INLINE_POLICY, &pair).is_none());
        assert!(live_of(
            &result,
            kind::MANAGED_POLICY,
            &format!("arn:aws:iam::aws:policy/ReadOnlyAccess,{pair}")
        )
        .is_none());
    }

    #[test]
    fn no_instance_means_nothing_live() {
        let inventory = Inventory::default();
        for known in KINDS {
            assert!(
                (known.live)(&inventory, "anything", &Value::Null).is_none(),
                "{}",
                known.kind
            );
        }
    }

    // Run with:
    //
    //   HOPS_PACKAGES_DIR=<dir> HOPS_PACKAGE_OVERRIDES=<dir>:<dir> \
    //     cargo test --bin hops-cli scan::verify::live::identity_center -- --ignored --nocapture
    //
    // Needs the identity-center package at 48411ab or later (branch
    // `feat/scan-import-identity-center`) among the overrides.
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn the_demo_instance_renders_as_imports_that_plan_no_change() {
        let result = demo();
        let report = plan_of(&result, &["Foundation"]);
        assert_eq!(report.xrs[0].problems, Vec::<String>::new());
        let resources = under(&report, "IdentityCenter");
        for resource in &resources {
            println!(
                "{}/{}: {:?} {}",
                resource.kind, resource.name, resource.status, resource.detail
            );
            for difference in &resource.differences {
                println!(
                    "    {} rendered {} live {:?}",
                    difference.path, difference.rendered, difference.live
                );
            }
        }

        // Every managed resource the package renders for the demo imports a
        // live resource and sets nothing that differs from it. Among them:
        // a user and a permission set whose names are stated through
        // `forProvider` (`_breakglass`, `_Deprecated`), tags stated through
        // it, an email address without a type, every field a user can have
        // (Bob), a postal code YAML could read as a number and a locale it
        // could read as `false` (Erin), and every assignment by id.
        for (kind, count) in [
            ("Group", 3),
            ("User", 6),
            ("GroupMembership", 6),
            ("PermissionSet", 7),
            ("ManagedPolicyAttachment", 7),
            ("CustomerManagedPolicyAttachment", 1),
            ("PermissionSetInlinePolicy", 1),
            ("PermissionsBoundaryAttachment", 2),
            ("AccountAssignment", 16),
        ] {
            let of_kind: Vec<&&ResourcePlan> = resources
                .iter()
                .filter(|resource| resource.kind == kind)
                .collect();
            assert_eq!(of_kind.len(), count, "{kind}");
            for resource in of_kind {
                assert_eq!(
                    resource.status,
                    Status::AdoptedExact,
                    "{kind}/{}: {} {:?}",
                    resource.name,
                    resource.detail,
                    resource.differences
                );
            }
        }
        assert_eq!(resources.len(), 49, "nine kinds, and no others");

        // The ledger and the render agree both ways: nothing rendered
        // imports what the scan did not adopt, and nothing the scan adopted
        // goes without an import.
        let unadopted: Vec<_> = report
            .imported_but_not_adopted
            .iter()
            .filter(|import| import.xr.contains("IdentityCenter/"))
            .collect();
        assert!(unadopted.is_empty(), "{unadopted:?}");
        let ours = |kind: &str| kind.starts_with("sso:") || kind.starts_with("identitystore:");
        let missing: Vec<_> = report
            .adopted_but_not_imported
            .iter()
            .filter(|missing| ours(&missing.live.kind))
            .collect();
        assert!(missing.is_empty(), "{missing:?}");
    }

    /// The same render with a user's import made wrong: one field gone, one
    /// changed. Each is found, and no other user is touched.
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn a_wrong_import_of_a_user_is_reported_by_the_plan_check() {
        let mut result = demo();
        let users = result.manifests[0].document["spec"]["identityCenter"]["users"]
            .as_array_mut()
            .expect("the Foundation's users");
        let mut wronged = 0;
        for user in users {
            match user["externalName"].as_str() {
                Some(BOB) => {
                    user["forProvider"]
                        .as_object_mut()
                        .expect("fields")
                        .remove("title")
                        .expect("a title");
                    user["forProvider"]["name"]
                        .as_object_mut()
                        .expect("a name")
                        .remove("middleName")
                        .expect("a middle name");
                }
                Some(ERIN) => user["forProvider"]["addresses"]["postalCode"] = json!("2139"),
                _ => continue,
            }
            wronged += 1;
        }
        assert_eq!(wronged, 2);
        let report = plan_of(&result, &["Foundation"]);
        let found: Vec<(&str, Vec<(&str, Why)>)> = under(&report, "IdentityCenter")
            .into_iter()
            .filter(|resource| resource.status != Status::AdoptedExact)
            .map(|resource| {
                let differences = resource.differences.iter();
                (
                    resource.kind.as_str(),
                    differences
                        .map(|difference| (difference.path.as_str(), difference.why))
                        .collect(),
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                (
                    "User",
                    vec![
                        ("spec.forProvider.name.middleName", Why::Unstated),
                        ("spec.forProvider.title", Why::Unstated),
                    ]
                ),
                (
                    "User",
                    vec![("spec.forProvider.addresses.postalCode", Why::Differs)]
                ),
            ]
        );
    }
}
