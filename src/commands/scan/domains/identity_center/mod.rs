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
//!   group for its members, six per permission set, and one per (permission
//!   set, account it is provisioned in) for assignments. The last term is the
//!   large one; it is the smallest that still sees assignments whose user or
//!   group has been deleted, which a per-principal listing would miss.
//! - Not read: tags, access control attributes, applications, trusted token
//!   issuers. The package models none of them.
//!
//! ## What the Foundation can hold
//!
//! From `xrs/aws/foundation` (`200-identity-center`) and
//! `xrs/aws/identity-center`:
//! - A group is listed under a name the scan chooses (Kubernetes-safe and
//!   unique); the live name goes in `displayName`. A user is keyed by its user
//!   name, a permission set by its name, so those must make usable Kubernetes
//!   names themselves.
//! - A permission set always gets a description, never a relay state (the
//!   Foundation does not pass one on) and never a permissions boundary (the
//!   package has none).
//! - A user always gets a display name, a given name and one primary work
//!   email address.
//! - Assignments of a permission set are a grid: every listed group and user
//!   in every listed account. The Foundation does not pass on the package's
//!   per-assignment list, so live assignments outside the largest grid do not
//!   fit. An account outside the Foundation is listed by its id, which the
//!   Foundation passes through unchanged.
//! - A membership or assignment needs its user or group to be listed.
//! - The templates write most strings unquoted, twice (Foundation, then
//!   IdentityCenter). A value that YAML would read as anything but the same
//!   string cannot be written; see [`renders_unquoted`].
//!
//! ## Users and groups an identity provider owns
//!
//! A user or group with `ExternalIds` was provisioned by an external identity
//! provider (SCIM). The provider owns it and the members of its groups, so
//! they are out of scope, with one exception: when an account assignment or a
//! local group refers to such a user or group, the only way the package can
//! refer to it is to list it, so it is listed as an observe-only import.
//! Assumption: a provider that sends no external id leaves no trace, and such
//! principals look local.
//!
//! ## What would break this
//!
//! - An instance replicated to more regions shows up in each of them; it is
//!   read once, in its `PrimaryRegion` when AWS reports one.
//! - Slugs are computed for ASCII the way the templates do. A non-ASCII letter
//!   whose lowercase form is ASCII (the Kelvin sign) would slug differently.

mod demo;
#[cfg(test)]
mod tests;

pub use demo::demo;

use super::Scope;
use crate::commands::scan::aws::AwsCall;
use crate::commands::scan::core::{dns_label, observe_only, Ctx, MapCtx, Names, Resource};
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
    ("sso-admin", "list-accounts-for-provisioned-permission-set"),
    ("sso-admin", "list-account-assignments"),
    ("identitystore", "list-groups"),
    ("identitystore", "list-users"),
    ("identitystore", "list-group-memberships"),
];

const SSO: &str = "sso.amazonaws.com";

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
    pub emails: Vec<Email>,
    /// Provisioned by an external identity provider.
    pub external: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Email {
    pub value: String,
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
    /// The boundary policy: an AWS managed policy ARN, or path and name of a
    /// customer managed one.
    pub permissions_boundary: Option<String>,
    /// False when one of the reads above got no answer.
    pub complete: bool,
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

fn boundary_policy(boundary: &Value) -> Option<String> {
    let managed = text(boundary, "ManagedPolicyArn");
    if !managed.is_empty() {
        return Some(managed);
    }
    let reference = &boundary["CustomerManagedPolicyReference"];
    let name = text(reference, "Name");
    (!name.is_empty()).then(|| format!("{}{name}", text(reference, "Path")))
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
            emails: user["Emails"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|email| Email {
                    value: text(email, "Value"),
                    kind: text(email, "Type"),
                    primary: email["Primary"].as_bool().unwrap_or(false),
                })
                .collect(),
            external: external(user),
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
        let boundary = match ctx.try_read(&boundary_call) {
            Ok(answer) => Some(answer["PermissionsBoundary"].clone()),
            // Having no boundary is an answer, not a failed read.
            Err(error) if error.code == "ResourceNotFoundException" => Some(Value::Null),
            Err(error) => {
                ctx.note_unread(&boundary_call, &error);
                None
            }
        };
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
                .map(|policy| PolicyRef {
                    name: text(policy, "Name"),
                    path: text(policy, "Path"),
                })
                .collect(),
            inline_policy: inline
                .as_ref()
                .map(|answer| text(answer, "InlinePolicy"))
                .unwrap_or_default(),
            permissions_boundary: boundary.as_ref().and_then(boundary_policy),
            // A listed permission set always has a description to read; an
            // answer without one (an empty `{}`) is not a read of it.
            complete: details.is_object()
                && managed.is_some()
                && customer.is_some()
                && inline.is_some()
                && boundary.is_some(),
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

fn ends_clean(text: &str) -> bool {
    text.chars()
        .last()
        .is_some_and(|ch| ch.is_ascii_alphanumeric())
}

/// The templates put slugs into Kubernetes label values and object names.
fn label(slug: &str) -> bool {
    slug.len() <= 63 && slug.starts_with(|ch: char| ch.is_ascii_alphanumeric()) && ends_clean(slug)
}

/// Whether `key: {{ value }}`, written without quotes, is read back as the
/// same string. Checked with a YAML 1.2 parser, plus the YAML 1.1 words and
/// number-like forms (`yes`, `1_000`, `12:30`, `2024-01-01`) that the Go
/// parser behind the templates also turns into something else. Errs on the
/// side of "no".
fn renders_unquoted(value: &str) -> bool {
    let parsed = serde_yaml::from_str::<BTreeMap<String, Value>>(&format!("k: {value}\n"));
    let same = matches!(
        &parsed,
        Ok(map) if map.len() == 1 && map.get("k").and_then(Value::as_str) == Some(value)
    );
    let word = ["y", "n", "yes", "no", "on", "off"].contains(&value.to_ascii_lowercase().as_str());
    let number = value.starts_with(|ch: char| ch.is_ascii_digit() || "+-.".contains(ch))
        && value
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() || "xXoO_.:+-".contains(ch));
    same && !word && !number
}

fn plain(what: &str, value: &str) -> Result<(), String> {
    if renders_unquoted(value) {
        Ok(())
    } else {
        Err(format!(
            "its {what} \"{value}\" would not survive the package templates, which write it without quotes"
        ))
    }
}

fn group_fits(group: &Group) -> Result<(), String> {
    if group.display_name.is_empty() {
        return Err("has no display name; the package always writes one".to_string());
    }
    plain("display name", &group.display_name)?;
    if !group.description.is_empty() {
        plain("description", &group.description)?;
    }
    Ok(())
}

fn user_fits(user: &User) -> Result<(), String> {
    if user.user_name.is_empty() {
        return Err("has no user name".to_string());
    }
    plain("user name", &user.user_name)?;
    if !label(&slug(&user.user_name, "-")) {
        return Err(format!(
            "its user name \"{}\" does not make a Kubernetes name (at most 63 characters, starting and ending with a letter or digit)",
            user.user_name
        ));
    }
    if user.display_name.is_empty() {
        return Err("has no display name; the package always writes one".to_string());
    }
    plain("display name", &user.display_name)?;
    if user.given_name.is_empty() {
        return Err(
            "has no given name; the package would write the display name in its place".to_string(),
        );
    }
    plain("given name", &user.given_name)?;
    if !user.family_name.is_empty() {
        plain("family name", &user.family_name)?;
    }
    match user.emails.as_slice() {
        [] => Err("has no email address; a Foundation user must have one".to_string()),
        [email] if email.kind == "work" && email.primary => plain("email address", &email.value),
        [email] => Err(format!(
            "its email address is not marked as the primary work address (type {}, primary {}); the package always writes it that way",
            if email.kind.is_empty() { "missing".to_string() } else { format!("\"{}\"", email.kind) },
            email.primary
        )),
        _ => Err("has more than one email address; a Foundation user has one".to_string()),
    }
}

fn set_fits(set: &PermissionSet) -> Result<(), String> {
    if !set.complete {
        return Err(
            "some of its details could not be read, so it cannot be written exactly".to_string(),
        );
    }
    plain("name", &set.name)?;
    if !label(&slug(&set.name, "-")) {
        return Err(format!(
            "its name \"{}\" does not make a Kubernetes name (it must start and end with a letter or digit)",
            set.name
        ));
    }
    if set.description.is_empty() {
        return Err("has no description; the package always writes one".to_string());
    }
    plain("description", &set.description)?;
    plain("session duration", &set.session_duration)?;
    if !set.relay_state.is_empty() {
        return Err(
            "has a relay state, which the Foundation does not pass on to the permission set"
                .to_string(),
        );
    }
    if let Some(boundary) = &set.permissions_boundary {
        return Err(format!(
            "has a permissions boundary ({boundary}); the package has no permissions boundary"
        ));
    }
    // The package names each attachment after its policy; two that get the
    // same name would be one resource.
    let mut attachments = BTreeSet::new();
    for arn in &set.managed_policies {
        let key = slug(arn.rsplit('/').next().unwrap_or(arn), "").replace('-', "");
        if key.is_empty() || !attachments.insert(format!("managed/{key}")) {
            return Err(format!(
                "its managed policy {arn} gets no name of its own in the package"
            ));
        }
    }
    for policy in &set.customer_managed_policies {
        plain("customer managed policy name", &policy.name)?;
        if !policy.path.is_empty() {
            plain("customer managed policy path", &policy.path)?;
        }
        let key = slug(&policy.name, "");
        if !ends_clean(&key) || !attachments.insert(format!("customer/{key}")) {
            return Err(format!(
                "its customer managed policy {} gets no name of its own in the package",
                policy.name
            ));
        }
    }
    Ok(())
}

/// The largest grid of accounts and principals in which every principal is
/// assigned in every account: the only shape the Foundation can write.
///
/// A heuristic, not the optimum (which is NP-hard): it tries the account set
/// of each principal, together with every principal assigned in all of those
/// accounts. Exact whenever the assignments already are one grid.
fn largest_grid<'a, P: Ord + Clone>(
    accounts_of: &BTreeMap<P, BTreeSet<&'a str>>,
) -> (BTreeSet<&'a str>, BTreeSet<P>) {
    let mut best = (BTreeSet::new(), BTreeSet::new());
    for accounts in accounts_of.values() {
        let principals: BTreeSet<P> = accounts_of
            .iter()
            .filter(|(_, theirs)| theirs.is_superset(accounts))
            .map(|(principal, _)| principal.clone())
            .collect();
        if accounts.len() * principals.len() > best.0.len() * best.1.len() {
            best = (accounts.clone(), principals);
        }
    }
    best
}

const IDP_OWNED: &str = "is provisioned by an external identity provider (SCIM), which owns it; no account assignment or local group refers to it";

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
        Resource::new("sso:instance", &instance.arn)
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
    out.ledger.adopted(
        instance_resource(instance),
        &foundation,
        "spec.identityCenter",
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

    // What AWS-side access refers to: the principals of account assignments
    // and the members of local groups.
    let referred: BTreeSet<&str> = idc
        .assignments
        .iter()
        .map(|assignment| assignment.principal_id.as_str())
        .chain(
            idc.memberships
                .iter()
                .filter(|membership| !is_external_group(&membership.group_id))
                .map(|membership| membership.user_id.as_str()),
        )
        .collect();

    // Groups. Group id -> the name it is listed under.
    let mut names = Names::default();
    let mut group_names: BTreeMap<&str, String> = BTreeMap::new();
    let mut groups = Vec::new();
    for group in &idc.groups {
        let resource = at("identitystore:group", &group.id).named(&group.display_name);
        if group.external && !referred.contains(group.id.as_str()) {
            out.ledger.out_of_scope(resource, IDP_OWNED);
        } else if let Err(reason) = group_fits(group) {
            out.ledger.misfit(resource, reason);
        } else {
            // The Foundation writes this name without quotes too, and `on`
            // or `2024` would not stay text.
            let preferred = match dns_label(&group.display_name) {
                Some(label) if !renders_unquoted(&label) => format!("group-{label}"),
                _ => group.display_name.clone(),
            };
            let name = names.assign(&group.id, &preferred, "group");
            let mut entry = json!({
                "name": name,
                "displayName": group.display_name,
                "externalName": group.id,
                "managementPolicies": observe_only(),
            });
            if !group.description.is_empty() {
                entry["description"] = json!(group.description);
            }
            groups.push(entry);
            group_names.insert(&group.id, name);
            out.ledger
                .adopted(resource, &foundation, "spec.identityCenter.groups");
        }
    }

    // Users. The package derives Kubernetes names from the user name in two
    // ways (other characters become `-`, or are dropped); both must be unique.
    let mut listed_users: BTreeMap<&str, &User> = BTreeMap::new();
    let mut user_slugs = BTreeSet::new();
    for user in &idc.users {
        let resource = at("identitystore:user", &user.id).named(&user.user_name);
        let slugs = [
            slug(&user.user_name, "-"),
            format!("/{}", slug(&user.user_name, "")),
        ];
        if user.external && !referred.contains(user.id.as_str()) {
            out.ledger.out_of_scope(resource, IDP_OWNED);
        } else if let Err(reason) = user_fits(user) {
            out.ledger.misfit(resource, reason);
        } else if slugs.iter().any(|slug| user_slugs.contains(slug)) {
            out.ledger.misfit(
                resource,
                "its user name becomes the same Kubernetes name as another user's",
            );
        } else {
            user_slugs.extend(slugs);
            listed_users.insert(&user.id, user);
            out.ledger
                .adopted(resource, &foundation, "spec.identityCenter.users");
        }
    }

    // Memberships are written on the user. User id -> (group name, membership id).
    let mut joined: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    let mut membership_slugs = BTreeSet::new();
    for membership in &idc.memberships {
        let user = users_by_id.get(membership.user_id.as_str());
        let group = groups_by_id.get(membership.group_id.as_str());
        let resource = at("identitystore:group-membership", &membership.id).named(&format!(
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
            listed_users.get(membership.user_id.as_str()),
            group_names.get(membership.group_id.as_str()),
        );
        match listed {
            (None, _) => out
                .ledger
                .misfit(resource, "its member is not a user in the Foundation"),
            (_, None) => out
                .ledger
                .misfit(resource, "its group is not in the Foundation"),
            (Some(user), Some(group)) => {
                if membership_slugs.insert(slug(&format!("{}-{group}", user.user_name), "-")) {
                    joined
                        .entry(&membership.user_id)
                        .or_default()
                        .push((group.as_str(), &membership.id));
                    out.ledger
                        .adopted(resource, &foundation, "spec.identityCenter.users[].groups");
                } else {
                    out.ledger.misfit(
                        resource,
                        "its user and group names together become the same Kubernetes name as another membership's",
                    );
                }
            }
        }
    }

    let users: Vec<Value> = idc
        .users
        .iter()
        .filter(|user| listed_users.contains_key(user.id.as_str()))
        .map(|user| {
            let mut entry = json!({
                "username": user.user_name,
                "email": user.emails.first().map(|email| email.value.as_str()),
                "displayName": user.display_name,
                "firstName": user.given_name,
                "externalName": user.id,
                "managementPolicies": observe_only(),
            });
            if !user.family_name.is_empty() {
                entry["lastName"] = json!(user.family_name);
            }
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
    let mut set_slugs = BTreeSet::new();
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
            Resource::new(
                "sso:account-assignment",
                &format!(
                    "{}/{}/{}/{id}",
                    set.arn, assignment.account_id, assignment.principal_type
                ),
            )
            .named(&format!("{} for {}", set.name, principal.unwrap_or(id)))
            .in_account(&assignment.account_id)
            .in_region(&instance.region)
        };

        let fits = set_fits(set).and_then(|()| {
            if set_slugs.insert(slug(&set.name, "-")) {
                Ok(())
            } else {
                Err(
                    "its name becomes the same Kubernetes name as another permission set's"
                        .to_string(),
                )
            }
        });
        if let Err(reason) = fits {
            out.ledger
                .misfit(at("sso:permission-set", &set.arn).named(&set.name), reason);
            for assignment in assignments {
                out.ledger.misfit(
                    assignment_resource(assignment),
                    "its permission set does not fit the Foundation",
                );
            }
            continue;
        }
        out.ledger.adopted(
            at("sso:permission-set", &set.arn).named(&set.name),
            &foundation,
            "spec.identityCenter.permissionSets",
        );
        let mut entry = json!({
            "name": set.name,
            "description": set.description,
            "sessionDuration": set.session_duration,
            // The provider imports a permission set by its ARN and its instance's.
            "externalName": format!("{},{}", set.arn, instance.arn),
            "managementPolicies": observe_only(),
            "assignmentManagementPolicies": observe_only(),
        });
        if !set.managed_policies.is_empty() {
            entry["managedPolicies"] = json!(set.managed_policies);
        }
        if !set.customer_managed_policies.is_empty() {
            entry["customerManagedPolicies"] = set
                .customer_managed_policies
                .iter()
                .map(|policy| {
                    if policy.path.is_empty() {
                        json!({ "name": policy.name })
                    } else {
                        json!({ "name": policy.name, "path": policy.path })
                    }
                })
                .collect();
        }
        // Trimmed, because the templates indent the policy into a YAML block
        // whose indentation is taken from its first line.
        let inline_policy = set.inline_policy.trim();
        if !inline_policy.is_empty() {
            entry["inlinePolicy"] = json!(inline_policy);
        }

        // (GROUP or USER, the name it is listed under) -> accounts.
        let mut accounts_of: BTreeMap<(&str, &str), BTreeSet<&str>> = BTreeMap::new();
        let mut placed = Vec::new();
        for assignment in assignments {
            let id = assignment.principal_id.as_str();
            let kind = assignment.principal_type.as_str();
            let (listed, known) = match kind {
                "GROUP" => (
                    group_names.get(id).map(String::as_str),
                    groups_by_id.contains_key(id),
                ),
                "USER" => (
                    listed_users.get(id).map(|user| user.user_name.as_str()),
                    users_by_id.contains_key(id),
                ),
                _ => (None, false),
            };
            match listed {
                Some(name) => {
                    accounts_of
                        .entry((kind, name))
                        .or_default()
                        .insert(&assignment.account_id);
                    placed.push((assignment, (kind, name)));
                }
                None => out.ledger.misfit(
                    assignment_resource(assignment),
                    if known {
                        format!("its {} is not in the Foundation", kind.to_lowercase())
                    } else {
                        format!(
                            "its {} was not found in the identity store (deleted, or not readable)",
                            kind.to_lowercase()
                        )
                    },
                ),
            }
        }
        let (accounts, principals) = largest_grid(&accounts_of);
        for (assignment, principal) in placed {
            if accounts.contains(assignment.account_id.as_str()) && principals.contains(&principal)
            {
                out.ledger.adopted(
                    assignment_resource(assignment),
                    &foundation,
                    "spec.identityCenter.permissionSets[].assignTo*",
                );
            } else {
                out.ledger.misfit(
                    assignment_resource(assignment),
                    "the Foundation assigns a permission set to every listed group and user in every listed account, and this assignment is outside the largest such grid",
                );
            }
        }
        if !accounts.is_empty() {
            // By Foundation account name; any other account by its id, which
            // the Foundation passes through as it is.
            entry["assignToAccounts"] = accounts
                .iter()
                .map(|id| out.accounts.get(id).unwrap_or(*id))
                .collect();
            let listed = |kind: &str| -> Vec<&str> {
                principals
                    .iter()
                    .filter(|(theirs, _)| *theirs == kind)
                    .map(|(_, name)| *name)
                    .collect()
            };
            if !listed("GROUP").is_empty() {
                entry["assignToGroups"] = json!(listed("GROUP"));
            }
            if !listed("USER").is_empty() {
                entry["assignToUsers"] = json!(listed("USER"));
            }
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
