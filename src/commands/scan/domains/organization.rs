//! AWS Organizations: the organization, its organizational units, accounts
//! and delegated administrators, mapped onto `Foundation.spec.organization`,
//! `.organizationalUnits`, `.accounts` and `.delegatedAdministrators`.
//!
//! What the Foundation model can and cannot hold (from
//! `xrs/aws/foundation` and `xrs/aws/organization`):
//! - An OU is addressed by a path of its names; each name must match
//!   `[a-zA-Z0-9-]+`. An OU whose name has a space or underscore does not fit,
//!   and neither does anything below it.
//! - An account sits inside an OU (`ou: <path>`) or, with no `ou`, directly
//!   under the root. The latter needs the `aws-organization` and
//!   `aws-foundation` packages from their `feat/root-level-accounts` branches
//!   or a release that includes them; older releases drop such an account.
//! - The management account is not an `Account`: the Foundation reaches it
//!   through its own provider config.

use crate::commands::scan::aws::AwsCall;
use crate::commands::scan::core::{observe_only, Ctx, MapCtx, Resource};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub const SCANNED: bool = true;

pub const OPERATIONS: &[(&str, &str)] = &[
    ("organizations", "describe-organization"),
    ("organizations", "list-roots"),
    ("organizations", "list-organizational-units-for-parent"),
    ("organizations", "list-accounts-for-parent"),
    ("organizations", "list-aws-service-access-for-organization"),
    ("organizations", "list-delegated-administrators"),
    ("organizations", "list-delegated-services-for-account"),
];

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Inventory {
    /// False when the caller is not in an organization, or could not read it.
    pub present: bool,
    pub id: String,
    pub feature_set: String,
    pub management_account_id: String,
    pub roots: Vec<Root>,
    /// Parent-first: a unit always comes after its parent.
    pub units: Vec<Unit>,
    pub accounts: Vec<Account>,
    pub service_principals: Vec<String>,
    pub delegated_admins: Vec<DelegatedAdmin>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Root {
    pub id: String,
    pub name: String,
    /// Policy types with status ENABLED on this root.
    pub policy_types: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Unit {
    pub id: String,
    pub name: String,
    pub parent_id: String,
    /// Names from the root down, joined with `/`.
    pub path: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    pub name: String,
    pub email: String,
    pub status: String,
    pub parent_id: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DelegatedAdmin {
    pub account_id: String,
    pub service_principal: String,
}

impl Inventory {
    /// Accounts a scan should look inside: active ones, management included.
    pub fn active_accounts(&self) -> impl Iterator<Item = &Account> {
        self.accounts.iter().filter(|account| account.status == "ACTIVE")
    }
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

pub fn collect(ctx: &Ctx) -> Inventory {
    let mut inventory = Inventory::default();

    let describe = AwsCall::new("organizations", "describe-organization");
    let organization = match ctx.try_read(&describe) {
        Ok(answer) => answer["Organization"].clone(),
        // Not being in an organization is an answer, not a failed read.
        Err(error) if error.code == "AWSOrganizationsNotInUseException" => return inventory,
        Err(error) => {
            ctx.note_unread(&describe, &error);
            return inventory;
        }
    };
    inventory.present = true;
    inventory.id = text(&organization, "Id");
    inventory.feature_set = text(&organization, "FeatureSet");
    inventory.management_account_id = text(&organization, "MasterAccountId");

    let roots = ctx.read(AwsCall::new("organizations", "list-roots"));
    // (parent id, path of the parent; empty for a root)
    let mut queue: Vec<(String, String)> = Vec::new();
    for root in items(&roots, "Roots") {
        let id = text(root, "Id");
        let mut policy_types: Vec<String> = root["PolicyTypes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|policy| policy["Status"] == "ENABLED")
            .map(|policy| text(policy, "Type"))
            .collect();
        policy_types.sort();
        queue.push((id.clone(), String::new()));
        inventory.roots.push(Root {
            id,
            name: text(root, "Name"),
            policy_types,
        });
    }

    // Breadth-first, so parents are always pushed before their children.
    // Level by level: the parents of one level are read side by side.
    let mut next = 0;
    while next < queue.len() {
        let level = queue[next..].to_vec();
        next = queue.len();
        let read = ctx.for_each_parallel(level, |ctx, (parent_id, parent_path)| {
            let accounts = ctx.read(
                AwsCall::new("organizations", "list-accounts-for-parent").arg("--parent-id", &parent_id),
            );
            let units = ctx.read(
                AwsCall::new("organizations", "list-organizational-units-for-parent")
                    .arg("--parent-id", &parent_id),
            );
            (parent_id, parent_path, accounts, units)
        });
        for (parent_id, parent_path, accounts, units) in read {
            for account in items(&accounts, "Accounts") {
                inventory.accounts.push(Account {
                    id: text(account, "Id"),
                    name: text(account, "Name"),
                    email: text(account, "Email"),
                    status: text(account, "Status"),
                    parent_id: parent_id.clone(),
                });
            }
            for unit in items(&units, "OrganizationalUnits") {
                let id = text(unit, "Id");
                let name = text(unit, "Name");
                let path = if parent_path.is_empty() {
                    name.clone()
                } else {
                    format!("{parent_path}/{name}")
                };
                queue.push((id.clone(), path.clone()));
                inventory.units.push(Unit {
                    id,
                    name,
                    parent_id: parent_id.clone(),
                    path,
                });
            }
        }
    }

    let access = ctx.read(AwsCall::new(
        "organizations",
        "list-aws-service-access-for-organization",
    ));
    inventory.service_principals = items(&access, "EnabledServicePrincipals")
        .iter()
        .map(|principal| text(principal, "ServicePrincipal"))
        .collect();
    inventory.service_principals.sort();

    let admins = ctx.read(AwsCall::new("organizations", "list-delegated-administrators"));
    let admins: Vec<String> = items(&admins, "DelegatedAdministrators")
        .iter()
        .map(|admin| text(admin, "Id"))
        .collect();
    let delegated = ctx.for_each_parallel(admins, |ctx, account_id| {
        let services = ctx.read(
            AwsCall::new("organizations", "list-delegated-services-for-account")
                .arg("--account-id", &account_id),
        );
        (account_id, services)
    });
    for (account_id, services) in delegated {
        for service in items(&services, "DelegatedServices") {
            inventory.delegated_admins.push(DelegatedAdmin {
                account_id: account_id.clone(),
                service_principal: text(service, "ServicePrincipal"),
            });
        }
    }
    inventory
        .delegated_admins
        .sort_by(|a, b| (&a.service_principal, &a.account_id).cmp(&(&b.service_principal, &b.account_id)));

    inventory
}

fn segment_fits(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
}

pub fn map(inventory: &super::Inventory, out: &mut MapCtx) {
    let org = &inventory.organization;
    if !org.present {
        return;
    }
    let foundation = out.foundation_ref();
    out.management_account = Some(org.management_account_id.clone());

    out.ledger.adopted(
        Resource::new("organizations:organization", &org.id),
        &foundation,
        "spec.organization",
    );
    out.foundation.insert(
        "organization".to_string(),
        json!({
            "externalName": org.id,
            "managementPolicies": observe_only(),
            "awsServiceAccessPrincipals": org.service_principals,
        }),
    );

    // Unit id -> Some(path) when it fits, None when it (or an ancestor) does not.
    let mut unit_paths: BTreeMap<&str, Option<&str>> = BTreeMap::new();
    let root_ids: Vec<&str> = org.roots.iter().map(|root| root.id.as_str()).collect();
    let mut units = Vec::new();
    for unit in &org.units {
        let resource = Resource::new("organizations:organizational-unit", &unit.id).named(&unit.path);
        let parent_fits = root_ids.contains(&unit.parent_id.as_str())
            || matches!(unit_paths.get(unit.parent_id.as_str()), Some(Some(_)));
        if !segment_fits(&unit.name) {
            unit_paths.insert(&unit.id, None);
            out.ledger.misfit(
                resource,
                format!(
                    "the name \"{}\" has characters a Foundation OU path cannot hold (letters, digits and hyphens only)",
                    unit.name
                ),
            );
        } else if !parent_fits {
            unit_paths.insert(&unit.id, None);
            out.ledger
                .misfit(resource, "its parent organizational unit does not fit");
        } else {
            unit_paths.insert(&unit.id, Some(&unit.path));
            out.ledger.adopted(resource, &foundation, "spec.organizationalUnits");
            units.push(json!({ "path": unit.path, "externalName": unit.id }));
        }
    }
    if !units.is_empty() {
        out.foundation
            .insert("organizationalUnits".to_string(), Value::Array(units));
    }

    let mut accounts = Vec::new();
    for account in &org.accounts {
        let resource = Resource::new("organizations:account", &account.id).named(&account.name);
        if account.id == org.management_account_id {
            out.ledger.out_of_scope(
                resource,
                "management account: the Foundation reaches it through its own provider config",
            );
        } else if account.status != "ACTIVE" {
            out.ledger
                .out_of_scope(resource, format!("account status is {}", account.status));
        } else if root_ids.contains(&account.parent_id.as_str()) {
            // An account with no `ou` is placed directly under the root.
            let name = out.accounts.assign(&account.id, &account.name, "account");
            out.ledger.adopted(resource, &foundation, "spec.accounts");
            accounts.push(json!({
                "name": name,
                "email": account.email,
                "externalName": account.id,
            }));
        } else if let Some(Some(path)) = unit_paths.get(account.parent_id.as_str()) {
            let name = out.accounts.assign(&account.id, &account.name, "account");
            out.ledger.adopted(resource, &foundation, "spec.accounts");
            accounts.push(json!({
                "name": name,
                "email": account.email,
                "ou": path,
                "externalName": account.id,
            }));
        } else {
            out.ledger
                .misfit(resource, "its organizational unit does not fit");
        }
    }
    if !accounts.is_empty() {
        out.foundation
            .insert("accounts".to_string(), Value::Array(accounts));
    }

    let mut admins = Vec::new();
    for admin in &org.delegated_admins {
        let resource = Resource::new(
            "organizations:delegated-administrator",
            &format!("{}/{}", admin.account_id, admin.service_principal),
        );
        match out.accounts.get(&admin.account_id) {
            Some(name) => {
                admins.push(json!({
                    "servicePrincipal": admin.service_principal,
                    "account": name,
                }));
                out.ledger
                    .adopted(resource, &foundation, "spec.delegatedAdministrators");
            }
            None => out.ledger.misfit(
                resource,
                "the delegated account is not one of the Foundation's accounts",
            ),
        }
    }
    if !admins.is_empty() {
        out.foundation
            .insert("delegatedAdministrators".to_string(), Value::Array(admins));
    }
}
