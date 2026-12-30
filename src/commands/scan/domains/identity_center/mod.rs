//! IAM Identity Center: the organization's instance, its identity store
//! groups, users and group memberships, its permission sets and their account
//! assignments, mapped onto `Foundation.spec.identityCenter`.
//!
//! ## What is read
//!
//! - Only the organization's instance. A lone account has no organization
//!   instance, and an organization that neither trusts `sso.amazonaws.com` nor
//!   delegates it has none either: then nothing is read at all.
//! - The instance lives in one region. It is looked for in every region of the
//!   management account; the delegated administrator for `sso.amazonaws.com`
//!   is asked only when the management account could not be read.
//! - Calls: one `list-instances` per region, two for groups and users, one per
//!   group for its members, seven per permission set, and one per (permission
//!   set, account it is provisioned in) for assignments. The last term is the
//!   large one; it is the smallest that still sees assignments whose user or
//!   group has been deleted, which a per-principal listing would miss.
//! - Not read: access control attributes, applications and trusted token
//!   issuers. The package writes none of them.
//! - Of a user, every field the provider's User has, and no other: AWS also
//!   returns a birth date, photos, roles, a website, extensions and a status,
//!   and none of those is kept (`User` in aws-sdk-go-v2 identitystore
//!   v1.49.3 against `UserParameters` of provider-upjet-aws v2.11.0).
//!   `list-users` returns whole users, so nothing is asked per user.
//!   Assumption: the `aws` CLI knows these fields. One too old to know a
//!   field leaves it out, and that reads as a user without it.
//!
//! ## Which packages this is written for
//!
//! `xrs/aws/identity-center` at 48411ab and `xrs/aws/foundation` at 67a2868,
//! both on the unreleased branch `feat/scan-import-identity-center`. A
//! Foundation rendered by an older package ignores or misreads what is
//! emitted here: `assignments`, `forProvider`, `permissionsBoundary`,
//! `relayState`, and the empty `description`, `displayName` and `firstName`
//! that mean "AWS has none".
//!
//! The Foundation passes groups, users and permission sets on as given, and
//! the IdentityCenter templates write every value JSON-encoded, so any text
//! AWS holds can be stated. What the templates write must equal what AWS
//! holds; what they leave out is left alone. So every entry states:
//! - Group: a key the scan chooses (it becomes a Kubernetes name), the live
//!   name in `displayName`, the description when there is one.
//! - User: `displayName` and `firstName` always, `""` for none (left out, the
//!   package would make them up). `email` for one primary work address;
//!   any other single address whole in `forProvider.emails`. All else AWS
//!   holds about the user goes in `forProvider` as it is and only when there
//!   is some: the provider takes a field left out for one to remove
//!   (`verify/compare.rs`, "What silence means"). `forProvider.name`
//!   replaces the package's whole `name`, so it repeats the given and the
//!   family name.
//! - Permission set: `description` always, `""` for none. `forProvider.tags`
//!   always, the live tags whole (left out, the package would add its own).
//!   Relay state and permissions boundary when there is one.
//! - User and permission set are keyed by their live name when that makes a
//!   Kubernetes name no other entry gets. Otherwise by a key the scan
//!   chooses, with the live name in `forProvider.userName` / `forProvider.name`.
//!
//! ## Account assignments
//!
//! Every assignment is written on its own, as `{accountId: <account id>,
//! principal: {type, id}}`. The grid form (`assignToAccounts` with
//! `assignToGroups` / `assignToUsers`) is not used, even when the live
//! assignments are exactly a grid:
//! - By id an assignment renders complete the first time. By name, a group is
//!   resolved through its Group resource, a user only after the composition
//!   has observed that user, and an account name only after the Organization
//!   reports its id (until then the name itself is rendered as the target).
//! - It needs nothing else to be in the Foundation: not the group an identity
//!   provider owns, not a principal that has been deleted, not the account.
//! - Its Kubernetes name is made of ids, which are unique. Names are not,
//!   once the package has reduced them to letters and digits.
//!
//! The cost is size: one list entry per assignment (about 110 bytes as JSON),
//! where a grid would name each account and principal once.
//!
//! ## What the ledger counts
//!
//! One resource for each managed resource the package renders: a group, a
//! user, a membership, a permission set, each policy attached to it, its
//! inline policy, its permissions boundary, and each account assignment. So
//! the plan check (`verify/live/identity_center.rs`) can tie every rendered
//! import to one ledger entry, and every adopted entry to one import.
//! AWS gives the last five no id of their own. The ledger knows each by the
//! id the provider makes out of its parts (`Instance::pair_id` and the ones
//! after it), which is what an import of it is found by.
//!
//! The instance is out of scope, not adopted: AWS makes it, no provider has
//! a resource for it, and the Foundation only names it. Its ARN and identity
//! store id are still checked, on every resource that states them. An
//! instance that is not mapped (another account's, or one not active) is a
//! misfit: it stands for whatever is in it, which is not read.
//!
//! ## What still does not fit
//!
//! - A user with more than one email address, phone number or postal
//!   address: the provider's User holds one of each.
//! - A group without a display name: the package writes its key as the name.
//! - A membership whose user and group keys join to the same name as another
//!   membership's (`a-b` in `c`, `a` in `b-c`).
//! - A permission set with two policies of one kind whose names reduce to the
//!   same letters and digits: the package names each attachment after them.
//! - A permission set with a customer managed policy whose name or path has
//!   a comma: the provider reads an attachment back by splitting its id at
//!   commas.
//! - A permission set, or anything in an instance, that could not be read.
//!   What was read of such a permission set does not fit with it.
//!
//! ## Users and groups an identity provider owns
//!
//! A user or group with `ExternalIds` was provisioned by an external identity
//! provider (SCIM). The provider owns it and the members of its groups, so
//! they are out of scope; assignments to them are imported by id. One
//! exception: such a user that is a member of a local group is listed, as an
//! observe-only import, because the package writes a membership as a
//! reference to its user.
//! Assumption: a provider that sends no external id leaves no trace, and such
//! principals look local.
//!
//! ## What would break this
//!
//! - An instance replicated to more regions shows up in each of them; it is
//!   read once, in its `PrimaryRegion` when AWS reports one.
//! - Slugs are computed for ASCII the way the templates do. A non-ASCII letter
//!   whose lowercase form is ASCII (the Kelvin sign) would slug differently.
//! - `forProvider` relies on the last of two equal keys winning when the
//!   rendered YAML is read. The package's own render tests assert it, and so
//!   does the plan check on the demo (`_breakglass`, `_Deprecated`, tags).
//! - A customer managed policy reference AWS reports without a path is taken
//!   to be at `/`, which is where the provider looks for it.

mod demo;
#[cfg(test)]
mod tests;

pub use demo::demo;

use super::Scope;
use crate::commands::scan::aws::AwsCall;
use crate::commands::scan::core::{observe_only, Ctx, MapCtx, Names, Resource};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const SCANNED: bool = true;

pub const OPERATIONS: &[(&str, &str)] = &[
    ("sso-admin", "list-instances"),
    ("sso-admin", "list-permission-sets"),
    ("sso-admin", "describe-permission-set"),
    ("sso-admin", "list-managed-policies-in-permission-set"),
    (
        "sso-admin",
        "list-customer-managed-policy-references-in-permission-set",
    ),
    ("sso-admin", "get-inline-policy-for-permission-set"),
    ("sso-admin", "get-permissions-boundary-for-permission-set"),
    ("sso-admin", "list-tags-for-resource"),
    ("sso-admin", "list-accounts-for-provisioned-permission-set"),
    ("sso-admin", "list-account-assignments"),
    ("identitystore", "list-groups"),
    ("identitystore", "list-users"),
    ("identitystore", "list-group-memberships"),
];

const SSO: &str = "sso.amazonaws.com";

/// The ledger kinds of this domain. `map` files every live resource under
/// one, and the plan check (`verify/live/identity_center.rs`) names the same
/// ones for the managed resources that import them.
pub(crate) mod kind {
    pub const INSTANCE: &str = "sso:instance";
    pub const GROUP: &str = "identitystore:group";
    pub const USER: &str = "identitystore:user";
    pub const MEMBERSHIP: &str = "identitystore:group-membership";
    pub const PERMISSION_SET: &str = "sso:permission-set";
    pub const MANAGED_POLICY: &str = "sso:managed-policy-attachment";
    pub const CUSTOMER_POLICY: &str = "sso:customer-managed-policy-attachment";
    pub const INLINE_POLICY: &str = "sso:permission-set-inline-policy";
    pub const BOUNDARY: &str = "sso:permissions-boundary-attachment";
    pub const ASSIGNMENT: &str = "sso:account-assignment";
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Inventory {
    /// The organization's instance. Everything below belongs to it.
    pub instance: Option<Instance>,
    /// Instances some other account owns. Seen, not read into.
    pub other_instances: Vec<Instance>,
    pub groups: Vec<Group>,
    pub users: Vec<User>,
    pub memberships: Vec<Membership>,
    pub permission_sets: Vec<PermissionSet>,
    pub assignments: Vec<Assignment>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Instance {
    pub arn: String,
    pub identity_store_id: String,
    pub owner_account_id: String,
    pub name: String,
    pub status: String,
    /// The region its contents are read in.
    pub region: String,
    /// The account whose credentials read it.
    pub read_via: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Group {
    pub id: String,
    pub display_name: String,
    pub description: String,
    /// Provisioned by an external identity provider.
    pub external: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    pub user_name: String,
    pub display_name: String,
    pub given_name: String,
    pub family_name: String,
    pub emails: Vec<Contact>,
    /// Provisioned by an external identity provider.
    pub external: bool,
    /// `None` in an inventory written by a scan that did not read it.
    #[serde(default)]
    pub profile: Option<Profile>,
}

/// An email address or a phone number.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Contact {
    pub value: String,
    pub kind: String,
    pub primary: bool,
}

/// What else AWS holds about a user. Empty for what it does not have.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Profile {
    pub formatted_name: String,
    pub middle_name: String,
    pub honorific_prefix: String,
    pub honorific_suffix: String,
    pub nickname: String,
    pub title: String,
    pub user_type: String,
    pub profile_url: String,
    pub locale: String,
    pub preferred_language: String,
    pub timezone: String,
    pub phone_numbers: Vec<Contact>,
    pub addresses: Vec<Address>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Address {
    pub street_address: String,
    pub locality: String,
    pub region: String,
    pub postal_code: String,
    pub country: String,
    pub formatted: String,
    pub kind: String,
    pub primary: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Membership {
    pub id: String,
    pub group_id: String,
    /// Empty when the member is not a user.
    pub user_id: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PermissionSet {
    pub arn: String,
    pub name: String,
    pub description: String,
    pub session_duration: String,
    pub relay_state: String,
    pub managed_policies: Vec<String>,
    pub customer_managed_policies: Vec<PolicyRef>,
    pub inline_policy: String,
    pub permissions_boundary: Option<Boundary>,
    pub tags: BTreeMap<String, String>,
    /// False when one of the reads above got no answer.
    pub complete: bool,
}

/// A permissions boundary: an AWS managed policy, or a customer managed one
/// by name and path.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Boundary {
    pub managed_policy_arn: String,
    pub customer_managed_policy: Option<PolicyRef>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PolicyRef {
    pub name: String,
    pub path: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Assignment {
    pub permission_set_arn: String,
    pub account_id: String,
    /// `USER` or `GROUP`.
    pub principal_type: String,
    pub principal_id: String,
}

impl Instance {
    fn active(&self) -> bool {
        self.status.is_empty() || self.status == "ACTIVE"
    }

    fn call(&self, service: &str, operation: &str) -> AwsCall {
        AwsCall::new(service, operation)
            .account(&self.read_via)
            .region(&self.region)
    }

    /// An identity store read.
    fn store(&self, operation: &str) -> AwsCall {
        self.call("identitystore", operation)
            .arg("--identity-store-id", &self.identity_store_id)
    }

    /// A read about one permission set.
    fn set(&self, operation: &str, permission_set_arn: &str) -> AwsCall {
        self.call("sso-admin", operation)
            .arg("--instance-arn", &self.arn)
            .arg("--permission-set-arn", permission_set_arn)
    }

    /// The tags of one permission set.
    fn tags(&self, permission_set_arn: &str) -> AwsCall {
        self.call("sso-admin", "list-tags-for-resource")
            .arg("--instance-arn", &self.arn)
            .arg("--resource-arn", permission_set_arn)
    }

    // AWS gives no id to what hangs off a permission set: an attached
    // policy, the inline policy, the boundary, an assignment. The ledger
    // knows each by the id the provider makes for it out of its parts (its
    // Terraform id), which is also what an import of it is found by.

    /// `<permission set ARN>,<instance ARN>`: the provider's id of a
    /// permission set, of its inline policy and of its permissions boundary.
    pub(crate) fn pair_id(&self, permission_set_arn: &str) -> String {
        format!("{permission_set_arn},{}", self.arn)
    }

    /// `<policy ARN>,<permission set ARN>,<instance ARN>`.
    pub(crate) fn managed_policy_id(&self, permission_set_arn: &str, policy_arn: &str) -> String {
        format!("{policy_arn},{}", self.pair_id(permission_set_arn))
    }

    /// `<name>,<path>,<permission set ARN>,<instance ARN>`. The provider
    /// looks the reference up by name and path, with `/` for no path.
    pub(crate) fn customer_policy_id(
        &self,
        permission_set_arn: &str,
        policy: &PolicyRef,
    ) -> String {
        let path = if policy.path.is_empty() {
            "/"
        } else {
            &policy.path
        };
        format!(
            "{},{path},{}",
            policy.name,
            self.pair_id(permission_set_arn)
        )
    }

    /// `<principal id>,<USER|GROUP>,<account id>,AWS_ACCOUNT,<permission set
    /// ARN>,<instance ARN>`.
    pub(crate) fn assignment_id(&self, assignment: &Assignment) -> String {
        format!(
            "{},{},{},AWS_ACCOUNT,{}",
            assignment.principal_id,
            assignment.principal_type,
            assignment.account_id,
            self.pair_id(&assignment.permission_set_arn)
        )
    }
}

fn list_instances(account: &str, region: &str) -> AwsCall {
    AwsCall::new("sso-admin", "list-instances")
        .account(account)
        .region(region)
}

fn text(value: &Value, key: &str) -> String {
    value[key].as_str().unwrap_or_default().to_string()
}

fn items<'v>(value: &'v Option<Value>, key: &str) -> &'v [Value] {
    value
        .as_ref()
        .and_then(|value| value[key].as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

/// A user's `Emails` or `PhoneNumbers`.
fn contacts(user: &Value, key: &str) -> Vec<Contact> {
    let listed = user[key].as_array().into_iter().flatten();
    listed
        .map(|contact| Contact {
            value: text(contact, "Value"),
            kind: text(contact, "Type"),
            primary: contact["Primary"].as_bool().unwrap_or(false),
        })
        .collect()
}

fn profile(user: &Value) -> Profile {
    let name = &user["Name"];
    let addresses = user["Addresses"].as_array().into_iter().flatten();
    Profile {
        formatted_name: text(name, "Formatted"),
        middle_name: text(name, "MiddleName"),
        honorific_prefix: text(name, "HonorificPrefix"),
        honorific_suffix: text(name, "HonorificSuffix"),
        nickname: text(user, "NickName"),
        title: text(user, "Title"),
        user_type: text(user, "UserType"),
        profile_url: text(user, "ProfileUrl"),
        locale: text(user, "Locale"),
        preferred_language: text(user, "PreferredLanguage"),
        timezone: text(user, "Timezone"),
        phone_numbers: contacts(user, "PhoneNumbers"),
        addresses: addresses
            .map(|address| Address {
                street_address: text(address, "StreetAddress"),
                locality: text(address, "Locality"),
                region: text(address, "Region"),
                postal_code: text(address, "PostalCode"),
                country: text(address, "Country"),
                formatted: text(address, "Formatted"),
                kind: text(address, "Type"),
                primary: address["Primary"].as_bool().unwrap_or(false),
            })
            .collect(),
    }
}

fn external(principal: &Value) -> bool {
    principal["ExternalIds"]
        .as_array()
        .is_some_and(|ids| !ids.is_empty())
}

/// Adds the instances `account` can see to `seen`. False when some region
/// could not be read, so an instance may exist that this account did not show.
fn find_instances(ctx: &Ctx, account: &str, seen: &mut Vec<Instance>) -> bool {
    let regions = ctx.regions(account);
    let mut all_read = !regions.is_empty();
    let answers = ctx.for_each_parallel(regions, |ctx, region| {
        let answer = ctx.read(list_instances(account, &region));
        (region, answer)
    });
    for (region, answer) in &answers {
        all_read &= answer.is_some();
        for found in items(answer, "Instances") {
            let arn = text(found, "InstanceArn");
            if arn.is_empty() || seen.iter().any(|known| known.arn == arn) {
                continue;
            }
            let primary = text(found, "PrimaryRegion");
            seen.push(Instance {
                arn,
                identity_store_id: text(found, "IdentityStoreId"),
                owner_account_id: text(found, "OwnerAccountId"),
                name: text(found, "Name"),
                status: text(found, "Status"),
                region: if primary.is_empty() {
                    region.clone()
                } else {
                    primary
                },
                read_via: account.to_string(),
            });
        }
    }
    all_read
}

fn policy_ref(policy: &Value) -> PolicyRef {
    PolicyRef {
        name: text(policy, "Name"),
        path: text(policy, "Path"),
    }
}

fn boundary(answer: &Value) -> Option<Boundary> {
    let managed_policy_arn = text(answer, "ManagedPolicyArn");
    let customer = policy_ref(&answer["CustomerManagedPolicyReference"]);
    let customer_managed_policy = (!customer.name.is_empty()).then_some(customer);
    (!managed_policy_arn.is_empty() || customer_managed_policy.is_some()).then_some(Boundary {
        managed_policy_arn,
        customer_managed_policy,
    })
}

pub fn collect(ctx: &Ctx, scope: &Scope) -> Inventory {
    let mut inventory = Inventory::default();
    let org = scope.organization;
    let mut admins: Vec<&str> = org
        .delegated_admins
        .iter()
        .filter(|admin| admin.service_principal == SSO)
        .map(|admin| admin.account_id.as_str())
        .collect();
    let in_use = org
        .service_principals
        .iter()
        .any(|principal| principal == SSO)
        || !admins.is_empty();
    if !org.present || !in_use {
        return inventory;
    }
    admins.insert(0, &org.management_account_id);

    let mut seen = Vec::new();
    for account in admins {
        let all_read = find_instances(ctx, account, &mut seen);
        // Found, or the management account answered everywhere and has none.
        if !seen.is_empty() || all_read {
            break;
        }
    }
    for instance in seen {
        let owner = &instance.owner_account_id;
        let organizations = owner.is_empty() || *owner == org.management_account_id;
        if organizations && inventory.instance.is_none() {
            inventory.instance = Some(instance);
        } else {
            inventory.other_instances.push(instance);
        }
    }
    let Some(instance) = inventory.instance.clone().filter(Instance::active) else {
        return inventory;
    };

    let groups = ctx.read(instance.store("list-groups"));
    for group in items(&groups, "Groups") {
        inventory.groups.push(Group {
            id: text(group, "GroupId"),
            display_name: text(group, "DisplayName"),
            description: text(group, "Description"),
            external: external(group),
        });
    }
    // Sorted, so the names the mapping hands out do not depend on AWS's order.
    inventory
        .groups
        .sort_by(|a, b| (&a.display_name, &a.id).cmp(&(&b.display_name, &b.id)));

    let users = ctx.read(instance.store("list-users"));
    for user in items(&users, "Users") {
        inventory.users.push(User {
            id: text(user, "UserId"),
            user_name: text(user, "UserName"),
            display_name: text(user, "DisplayName"),
            given_name: text(&user["Name"], "GivenName"),
            family_name: text(&user["Name"], "FamilyName"),
            emails: contacts(user, "Emails"),
            external: external(user),
            profile: Some(profile(user)),
        });
    }
    inventory
        .users
        .sort_by(|a, b| (&a.user_name, &a.id).cmp(&(&b.user_name, &b.id)));

    let memberships = ctx.for_each_parallel(inventory.groups.iter().collect(), |ctx, group| {
        let members = ctx.read(
            instance
                .store("list-group-memberships")
                .arg("--group-id", &group.id),
        );
        items(&members, "GroupMemberships")
            .iter()
            .map(|membership| Membership {
                id: text(membership, "MembershipId"),
                group_id: group.id.clone(),
                user_id: text(&membership["MemberId"], "UserId"),
            })
            .collect::<Vec<_>>()
    });
    inventory.memberships = memberships.into_iter().flatten().collect();

    let sets = ctx.read(
        instance
            .call("sso-admin", "list-permission-sets")
            .arg("--instance-arn", &instance.arn),
    );
    let arns: Vec<&str> = items(&sets, "PermissionSets")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    // Permission sets side by side, and for each the accounts it is in.
    let read = ctx.for_each_parallel(arns, |ctx, arn| {
        let described = ctx.read(instance.set("describe-permission-set", arn));
        let managed = ctx.read(instance.set("list-managed-policies-in-permission-set", arn));
        let customer = ctx.read(instance.set(
            "list-customer-managed-policy-references-in-permission-set",
            arn,
        ));
        let inline = ctx.read(instance.set("get-inline-policy-for-permission-set", arn));
        let boundary_call = instance.set("get-permissions-boundary-for-permission-set", arn);
        let bound = match ctx.try_read(&boundary_call) {
            Ok(answer) => Some(answer["PermissionsBoundary"].clone()),
            // Having no boundary is an answer, not a failed read.
            Err(error) if error.code == "ResourceNotFoundException" => Some(Value::Null),
            Err(error) => {
                ctx.note_unread(&boundary_call, &error);
                None
            }
        };
        let tags = ctx.read(instance.tags(arn));
        let details = described
            .as_ref()
            .map_or(&Value::Null, |answer| &answer["PermissionSet"]);
        let set = PermissionSet {
            arn: arn.to_string(),
            name: text(details, "Name"),
            description: text(details, "Description"),
            session_duration: text(details, "SessionDuration"),
            relay_state: text(details, "RelayState"),
            managed_policies: items(&managed, "AttachedManagedPolicies")
                .iter()
                .map(|policy| text(policy, "Arn"))
                .collect(),
            customer_managed_policies: items(&customer, "CustomerManagedPolicyReferences")
                .iter()
                .map(policy_ref)
                .collect(),
            inline_policy: inline
                .as_ref()
                .map(|answer| text(answer, "InlinePolicy"))
                .unwrap_or_default(),
            permissions_boundary: bound.as_ref().and_then(boundary),
            tags: items(&tags, "Tags")
                .iter()
                .map(|tag| (text(tag, "Key"), text(tag, "Value")))
                .collect(),
            // A listed permission set always has a description to read; an
            // answer without one (an empty `{}`) is not a read of it.
            complete: details.is_object()
                && managed.is_some()
                && customer.is_some()
                && inline.is_some()
                && bound.is_some()
                && tags.is_some(),
        };

        let accounts = ctx.read(instance.set("list-accounts-for-provisioned-permission-set", arn));
        let accounts: Vec<&str> = items(&accounts, "AccountIds")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let assignments = ctx.for_each_parallel(accounts, |ctx, account| {
            let assigned = ctx.read(
                instance
                    .set("list-account-assignments", arn)
                    .arg("--account-id", account),
            );
            items(&assigned, "AccountAssignments")
                .iter()
                .map(|assignment| Assignment {
                    permission_set_arn: arn.to_string(),
                    account_id: account.to_string(),
                    principal_type: text(assignment, "PrincipalType"),
                    principal_id: text(assignment, "PrincipalId"),
                })
                .collect::<Vec<_>>()
        });
        (set, assignments.into_iter().flatten().collect::<Vec<_>>())
    });
    for (set, assignments) in read {
        inventory.permission_sets.push(set);
        inventory.assignments.extend(assignments);
    }
    inventory
        .permission_sets
        .sort_by(|a, b| (&a.name, &a.arn).cmp(&(&b.name, &b.arn)));
    inventory.assignments.sort();
    inventory.assignments.dedup();

    inventory
}

/// What the templates' `regexReplaceAll "[^a-z0-9-]" (lower text) replacement`
/// gives, for ASCII.
fn slug(text: &str, replacement: &str) -> String {
    let mut slug = String::new();
    for ch in text.chars() {
        let ch = ch.to_ascii_lowercase();
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' {
            slug.push(ch);
        } else {
            slug.push_str(replacement);
        }
    }
    slug
}

/// The templates end Kubernetes names with slugs, and a name must end with a
/// letter or digit.
fn ends_clean(text: &str) -> bool {
    text.chars()
        .last()
        .is_some_and(|ch| ch.is_ascii_alphanumeric())
}

/// The key a user or permission set is listed under: `live`, its name in AWS,
/// when the package would make a Kubernetes name of it that no entry before
/// it got. Otherwise a key of the scan's choosing, which the caller writes
/// together with the live name in `forProvider`.
///
/// `names` hands out unique Kubernetes-safe names. Every key's slug is the
/// name `names` gave it, so no two keys of one list slug the same.
fn key(names: &mut Names, id: &str, live: &str, fallback_prefix: &str) -> String {
    let name = names.assign(id, live, fallback_prefix);
    if slug(live, "-") == name {
        live.to_string()
    } else {
        name
    }
}

fn group_fits(group: &Group) -> Result<(), String> {
    if group.display_name.is_empty() {
        return Err(
            "has no display name; the package always writes one (the group's key in its place)"
                .to_string(),
        );
    }
    Ok(())
}

fn user_fits(user: &User) -> Result<(), String> {
    if user.user_name.is_empty() {
        return Err("has no user name".to_string());
    }
    let (phone_numbers, addresses) = user.profile.as_ref().map_or((0, 0), |profile| {
        (profile.phone_numbers.len(), profile.addresses.len())
    });
    for (count, what) in [
        (user.emails.len(), "email addresses"),
        (phone_numbers, "phone numbers"),
        (addresses, "postal addresses"),
    ] {
        if count > 1 {
            return Err(format!(
                "has {count} {what}; the provider's User resource holds one"
            ));
        }
    }
    Ok(())
}

fn set_fits(set: &PermissionSet) -> Result<(), String> {
    if !set.complete {
        return Err(
            "some of its details could not be read, so it cannot be written exactly".to_string(),
        );
    }
    if set.name.is_empty() {
        return Err("has no name".to_string());
    }
    // The package names each attachment after its policy; two that get the
    // same name would be one resource.
    let mut attachments = BTreeSet::new();
    for arn in &set.managed_policies {
        let name = slug(arn.rsplit('/').next().unwrap_or(arn), "").replace('-', "");
        if name.is_empty() || !attachments.insert(format!("managed/{name}")) {
            return Err(format!(
                "its managed policy {arn} gets no name of its own in the package, which names an attachment after the letters and digits of the policy's name"
            ));
        }
    }
    for policy in &set.customer_managed_policies {
        // IAM allows a comma in both; the provider's id for the attachment
        // is its parts joined by commas, and it reads the id back by them.
        if policy.name.contains(',') || policy.path.contains(',') {
            return Err(format!(
                "its customer managed policy {} has a comma in its name or path; the provider tells the parts of an attachment's id apart by commas and cannot read this one",
                policy.name
            ));
        }
        let name = slug(&policy.name, "");
        if !ends_clean(&name) || !attachments.insert(format!("customer/{name}")) {
            return Err(format!(
                "its customer managed policy {} gets no name of its own in the package, which names an attachment after the letters, digits and hyphens of the policy's name",
                policy.name
            ));
        }
    }
    Ok(())
}

fn policy(policy: &PolicyRef) -> Value {
    if policy.path.is_empty() {
        json!({ "name": policy.name })
    } else {
        json!({ "name": policy.name, "path": policy.path })
    }
}

/// The given fields that have a value.
fn stated(fields: &[(&str, &String)]) -> Map<String, Value> {
    fields
        .iter()
        .filter(|(_, text)| !text.is_empty())
        .map(|(key, text)| (key.to_string(), json!(text)))
        .collect()
}

/// `fields`, with `primary` when it is set: left out, the provider takes it
/// for false.
fn with_primary(mut fields: Map<String, Value>, primary: bool) -> Value {
    if primary {
        fields.insert("primary".to_string(), json!(true));
    }
    Value::Object(fields)
}

fn contact(contact: &Contact) -> Value {
    with_primary(
        stated(&[("value", &contact.value), ("type", &contact.kind)]),
        contact.primary,
    )
}

/// The `forProvider` fields that state what else AWS holds about a user.
fn profile_fields(user: &User, profile: &Profile) -> Map<String, Value> {
    let mut fields = stated(&[
        ("nickname", &profile.nickname),
        ("title", &profile.title),
        ("userType", &profile.user_type),
        ("profileUrl", &profile.profile_url),
        ("locale", &profile.locale),
        ("preferredLanguage", &profile.preferred_language),
        ("timezone", &profile.timezone),
    ]);
    let more = stated(&[
        ("formatted", &profile.formatted_name),
        ("middleName", &profile.middle_name),
        ("honorificPrefix", &profile.honorific_prefix),
        ("honorificSuffix", &profile.honorific_suffix),
    ]);
    if !more.is_empty() {
        // Whole: it replaces the `name` the package writes.
        let mut name = stated(&[
            ("givenName", &user.given_name),
            ("familyName", &user.family_name),
        ]);
        name.extend(more);
        fields.insert("name".to_string(), Value::Object(name));
    }
    if let Some(phone_number) = profile.phone_numbers.first() {
        fields.insert("phoneNumbers".to_string(), contact(phone_number));
    }
    if let Some(address) = profile.addresses.first() {
        let parts = stated(&[
            ("streetAddress", &address.street_address),
            ("locality", &address.locality),
            ("region", &address.region),
            ("postalCode", &address.postal_code),
            ("country", &address.country),
            ("formatted", &address.formatted),
            ("type", &address.kind),
        ]);
        fields.insert(
            "addresses".to_string(),
            with_primary(parts, address.primary),
        );
    }
    fields
}

/// A user's entry, without its memberships.
fn user_entry(user: &User, key: &str) -> Value {
    let mut entry = json!({
        "username": key,
        // Always stated: left out, the package makes them up from the other
        // names. Empty means AWS has none.
        "displayName": user.display_name,
        "firstName": user.given_name,
        "externalName": user.id,
        "managementPolicies": observe_only(),
    });
    if !user.family_name.is_empty() {
        entry["lastName"] = json!(user.family_name);
    }
    let mut for_provider = Map::new();
    if key != user.user_name {
        for_provider.insert("userName".to_string(), json!(user.user_name));
    }
    match user.emails.first() {
        None => {}
        // What the package writes for `email`: the primary work address.
        Some(email) if email.kind == "work" && email.primary && !email.value.is_empty() => {
            entry["email"] = json!(email.value);
        }
        Some(email) => {
            for_provider.insert("emails".to_string(), contact(email));
        }
    }
    if let Some(profile) = &user.profile {
        for_provider.extend(profile_fields(user, profile));
    }
    if !for_provider.is_empty() {
        entry["forProvider"] = Value::Object(for_provider);
    }
    entry
}

/// A permission set's entry, without its assignments.
fn set_entry(set: &PermissionSet, key: &str, instance: &Instance) -> Value {
    let mut for_provider = Map::new();
    // Always stated, empty for none: left out, the package writes tags of its own.
    for_provider.insert("tags".to_string(), json!(set.tags));
    if key != set.name {
        for_provider.insert("name".to_string(), json!(set.name));
    }
    let mut entry = json!({
        "name": key,
        // Always stated: left out, the package writes a description of its
        // own. Empty means AWS has none.
        "description": set.description,
        // The provider imports a permission set by its ARN and its instance's.
        "externalName": format!("{},{}", set.arn, instance.arn),
        "managementPolicies": observe_only(),
        "assignmentManagementPolicies": observe_only(),
        "forProvider": for_provider,
    });
    if !set.session_duration.is_empty() {
        entry["sessionDuration"] = json!(set.session_duration);
    }
    if !set.relay_state.is_empty() {
        entry["relayState"] = json!(set.relay_state);
    }
    if !set.managed_policies.is_empty() {
        entry["managedPolicies"] = json!(set.managed_policies);
    }
    if !set.customer_managed_policies.is_empty() {
        entry["customerManagedPolicies"] =
            set.customer_managed_policies.iter().map(policy).collect();
    }
    if !set.inline_policy.is_empty() {
        entry["inlinePolicy"] = json!(set.inline_policy);
    }
    if let Some(boundary) = &set.permissions_boundary {
        let mut written = Map::new();
        if !boundary.managed_policy_arn.is_empty() {
            written.insert(
                "managedPolicyArn".to_string(),
                json!(boundary.managed_policy_arn),
            );
        }
        if let Some(reference) = &boundary.customer_managed_policy {
            written.insert(
                "customerManagedPolicyReference".to_string(),
                policy(reference),
            );
        }
        entry["permissionsBoundary"] = Value::Object(written);
    }
    entry
}

const IDP_OWNED_GROUP: &str = "is provisioned by an external identity provider (SCIM), which owns it and its members; account assignments to it are imported by its id";
const IDP_OWNED_USER: &str = "is provisioned by an external identity provider (SCIM), which owns it; no local group has it as a member, and account assignments to it are imported by its id";

pub fn map(inventory: &super::Inventory, out: &mut MapCtx) {
    let idc = &inventory.identity_center;
    let foundation = out.foundation_ref();
    let management = &inventory.organization.management_account_id;
    let instance_resource = |instance: &Instance| {
        let owner = if instance.owner_account_id.is_empty() {
            management
        } else {
            &instance.owner_account_id
        };
        Resource::new(kind::INSTANCE, &instance.arn)
            .named(&instance.name)
            .in_account(owner)
            .in_region(&instance.region)
    };

    for other in &idc.other_instances {
        out.ledger.misfit(
            instance_resource(other),
            format!(
                "is not the organization's instance (account {} owns it); a Foundation holds the organization's instance only, so nothing in it was read",
                other.owner_account_id
            ),
        );
    }
    let Some(instance) = &idc.instance else {
        return;
    };
    if !instance.active() {
        out.ledger.misfit(
            instance_resource(instance),
            format!(
                "is not active (status {}), so nothing in it was read",
                instance.status
            ),
        );
        return;
    }
    // Not an import: AWS makes the instance, no provider has a resource for
    // it, and so nothing a package renders could adopt it.
    out.ledger.out_of_scope(
        instance_resource(instance),
        "the Foundation names it (instanceArn, identityStoreId, region) and imports what is in it; the instance itself is made by AWS and no package has a resource for it",
    );
    let at = |kind: &str, id: &str| {
        Resource::new(kind, id)
            .in_account(management)
            .in_region(&instance.region)
    };

    let groups_by_id: BTreeMap<&str, &Group> = idc
        .groups
        .iter()
        .map(|group| (group.id.as_str(), group))
        .collect();
    let users_by_id: BTreeMap<&str, &User> = idc
        .users
        .iter()
        .map(|user| (user.id.as_str(), user))
        .collect();
    let is_external_group = |id: &str| groups_by_id.get(id).is_some_and(|group| group.external);
    // A membership is written as a reference to its user, so a member of a
    // local group has to be listed whoever provisioned it.
    let local_members: BTreeSet<&str> = idc
        .memberships
        .iter()
        .filter(|membership| !is_external_group(&membership.group_id))
        .map(|membership| membership.user_id.as_str())
        .collect();

    // Groups. Group id -> the key it is listed under.
    let mut names = Names::default();
    let mut group_keys: BTreeMap<&str, String> = BTreeMap::new();
    let mut groups = Vec::new();
    for group in &idc.groups {
        let resource = at(kind::GROUP, &group.id).named(&group.display_name);
        if group.external {
            out.ledger.out_of_scope(resource, IDP_OWNED_GROUP);
        } else if let Err(reason) = group_fits(group) {
            out.ledger.misfit(resource, reason);
        } else {
            let key = names.assign(&group.id, &group.display_name, "group");
            let mut entry = json!({
                "name": key,
                "displayName": group.display_name,
                "externalName": group.id,
                "managementPolicies": observe_only(),
            });
            if !group.description.is_empty() {
                entry["description"] = json!(group.description);
            }
            groups.push(entry);
            group_keys.insert(&group.id, key);
            out.ledger
                .adopted(resource, &foundation, "spec.identityCenter.groups");
        }
    }

    // Users. User id -> the key it is listed under.
    let mut names = Names::default();
    let mut user_keys: BTreeMap<&str, String> = BTreeMap::new();
    for user in &idc.users {
        let resource = at(kind::USER, &user.id).named(&user.user_name);
        if user.external && !local_members.contains(user.id.as_str()) {
            out.ledger.out_of_scope(resource, IDP_OWNED_USER);
        } else if let Err(reason) = user_fits(user) {
            out.ledger.misfit(resource, reason);
        } else {
            user_keys.insert(&user.id, key(&mut names, &user.id, &user.user_name, "user"));
            out.ledger
                .adopted(resource, &foundation, "spec.identityCenter.users");
        }
    }

    // Memberships are written on the user. User id -> (group key, membership id).
    let mut joined: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    let mut membership_names = BTreeSet::new();
    for membership in &idc.memberships {
        let user = users_by_id.get(membership.user_id.as_str());
        let group = groups_by_id.get(membership.group_id.as_str());
        let resource = at(kind::MEMBERSHIP, &membership.id).named(&format!(
            "{} in {}",
            user.map_or(membership.user_id.as_str(), |user| &user.user_name),
            group.map_or(membership.group_id.as_str(), |group| &group.display_name),
        ));
        if is_external_group(&membership.group_id) {
            out.ledger.out_of_scope(
                resource,
                "its group is provisioned by an external identity provider (SCIM), which owns the group's members",
            );
            continue;
        }
        let listed = (
            user_keys.get(membership.user_id.as_str()),
            group_keys.get(membership.group_id.as_str()),
        );
        match listed {
            (None, _) => out.ledger.misfit(
                resource,
                "its member is not a user in the Foundation, and the package writes a membership as a reference to its user",
            ),
            (_, None) => out.ledger.misfit(
                resource,
                "its group is not in the Foundation, and the package writes a membership as a reference to its group",
            ),
            (Some(user), Some(group)) => {
                // The package names a membership "<user key>-<group key>".
                if membership_names.insert(slug(&format!("{user}-{group}"), "-")) {
                    joined
                        .entry(&membership.user_id)
                        .or_default()
                        .push((group.as_str(), &membership.id));
                    out.ledger
                        .adopted(resource, &foundation, "spec.identityCenter.users[].groups");
                } else {
                    out.ledger.misfit(
                        resource,
                        "the package names a membership after its user's and group's keys joined by a hyphen, and that gives this one the same Kubernetes name as another membership",
                    );
                }
            }
        }
    }

    let users: Vec<Value> = idc
        .users
        .iter()
        .filter_map(|user| Some((user, user_keys.get(user.id.as_str())?)))
        .map(|(user, key)| {
            let mut entry = user_entry(user, key);
            if let Some(memberships) = joined.get(user.id.as_str()) {
                entry["groups"] = memberships.iter().map(|(group, _)| *group).collect();
                entry["groupMembershipExternalNames"] = memberships
                    .iter()
                    .map(|(group, id)| (group.to_string(), json!(id)))
                    .collect::<Map<String, Value>>()
                    .into();
            }
            entry
        })
        .collect();

    // Permission sets, each with its assignments.
    let mut assignments_of: BTreeMap<&str, Vec<&Assignment>> = BTreeMap::new();
    for assignment in &idc.assignments {
        assignments_of
            .entry(&assignment.permission_set_arn)
            .or_default()
            .push(assignment);
    }
    let mut names = Names::default();
    let mut sets = Vec::new();
    for set in &idc.permission_sets {
        let assignments = assignments_of.remove(set.arn.as_str()).unwrap_or_default();
        let assignment_resource = |assignment: &Assignment| {
            let id = assignment.principal_id.as_str();
            let principal = match assignment.principal_type.as_str() {
                "GROUP" => groups_by_id
                    .get(id)
                    .map(|group| group.display_name.as_str()),
                _ => users_by_id.get(id).map(|user| user.user_name.as_str()),
            };
            Resource::new(kind::ASSIGNMENT, &instance.assignment_id(assignment))
                .named(&format!("{} for {}", set.name, principal.unwrap_or(id)))
                .in_account(&assignment.account_id)
                .in_region(&instance.region)
        };
        // What hangs off the set, each with where the Foundation states it.
        let pair = instance.pair_id(&set.arn);
        let mut parts: Vec<(Resource, &str)> = Vec::new();
        for arn in &set.managed_policies {
            let policy = arn.rsplit('/').next().unwrap_or(arn);
            parts.push((
                at(
                    kind::MANAGED_POLICY,
                    &instance.managed_policy_id(&set.arn, arn),
                )
                .named(&format!("{policy} on {}", set.name)),
                "spec.identityCenter.permissionSets[].managedPolicies",
            ));
        }
        for policy in &set.customer_managed_policies {
            parts.push((
                at(
                    kind::CUSTOMER_POLICY,
                    &instance.customer_policy_id(&set.arn, policy),
                )
                .named(&format!("{} on {}", policy.name, set.name)),
                "spec.identityCenter.permissionSets[].customerManagedPolicies",
            ));
        }
        if !set.inline_policy.is_empty() {
            parts.push((
                at(kind::INLINE_POLICY, &pair).named(&format!("inline policy of {}", set.name)),
                "spec.identityCenter.permissionSets[].inlinePolicy",
            ));
        }
        if set.permissions_boundary.is_some() {
            parts.push((
                at(kind::BOUNDARY, &pair).named(&format!("permissions boundary of {}", set.name)),
                "spec.identityCenter.permissionSets[].permissionsBoundary",
            ));
        }

        if let Err(reason) = set_fits(set) {
            out.ledger
                .misfit(at(kind::PERMISSION_SET, &set.arn).named(&set.name), reason);
            for (part, _) in parts {
                out.ledger
                    .misfit(part, "its permission set does not fit the Foundation");
            }
            for assignment in assignments {
                out.ledger.misfit(
                    assignment_resource(assignment),
                    "its permission set does not fit the Foundation",
                );
            }
            continue;
        }
        out.ledger.adopted(
            at(kind::PERMISSION_SET, &set.arn).named(&set.name),
            &foundation,
            "spec.identityCenter.permissionSets",
        );
        for (part, path) in parts {
            out.ledger.adopted(part, &foundation, path);
        }
        // Named by the last part of its ARN (`ps-...`): a made-up key ends
        // with the end of the id, and a whole ARN is cut off before its end.
        let id = set.arn.rsplit('/').next().unwrap_or(&set.arn);
        let mut entry = set_entry(set, &key(&mut names, id, &set.name, "set"), instance);

        let mut written = Vec::new();
        for assignment in assignments {
            let kind = assignment.principal_type.as_str();
            // The package ends the assignment's Kubernetes name with the
            // letters, digits and hyphens of the principal's id.
            let nameable = ends_clean(&slug(&assignment.principal_id, ""));
            if !matches!(kind, "GROUP" | "USER") || !nameable {
                out.ledger.misfit(
                    assignment_resource(assignment),
                    format!(
                        "its principal ({kind} \"{}\") is not a user or group id the package can name an assignment after",
                        assignment.principal_id
                    ),
                );
                continue;
            }
            written.push(json!({
                "accountId": assignment.account_id,
                "principal": { "type": kind, "id": assignment.principal_id },
            }));
            out.ledger.adopted(
                assignment_resource(assignment),
                &foundation,
                "spec.identityCenter.permissionSets[].assignments",
            );
        }
        if !written.is_empty() {
            entry["assignments"] = Value::Array(written);
        }
        sets.push(entry);
    }

    let mut spec = Map::new();
    spec.insert("region".to_string(), json!(instance.region));
    spec.insert(
        "identityStoreId".to_string(),
        json!(instance.identity_store_id),
    );
    spec.insert("instanceArn".to_string(), json!(instance.arn));
    for (key, list) in [
        ("groups", groups),
        ("users", users),
        ("permissionSets", sets),
    ] {
        if !list.is_empty() {
            spec.insert(key.to_string(), Value::Array(list));
        }
    }
    out.foundation
        .insert("identityCenter".to_string(), Value::Object(spec));
}
