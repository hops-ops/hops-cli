//! AWS Organizations: the organization, its organizational units, accounts,
//! delegated administrators and policies, mapped onto
//! `Foundation.spec.organization`, `.organizationalUnits`, `.accounts`,
//! `.delegatedAdministrators` and `.policies`.
//!
//! An import states what AWS has, so that the packages render exactly that
//! (`xrs/aws/foundation`, `xrs/aws/organization`, `xrs/aws/account`; the
//! `forProvider` fields written here need their scan-import branches or a
//! release that includes them):
//! - the organization: its feature set, the policy types enabled on its
//!   root and the services with trusted access, each stated even when empty,
//!   because the packages' defaults are not "none";
//! - an organizational unit: `path` is a key, `forProvider.tags` its tags,
//!   and `forProvider.name` its name in AWS when that cannot be the key
//!   ("Sandbox Area" is `Sandbox-Area`);
//! - an account: `name` is a key (a Kubernetes name), `forProvider.name` its
//!   name in AWS, `forProvider.tags` its tags. With no `ou` it sits directly
//!   under the root. `roleName` only where it has a role of its own (below);
//! - a delegated administrator: `account` names an account of the
//!   Foundation, `accountId` any other;
//! - a policy the organization's owner wrote, of any type enabled on the
//!   root: `name` is a key, `forProvider.name` its name in AWS, `type` its
//!   type, `content` its document as AWS returned it (the provider compares
//!   it as JSON, so nothing is gained by rewriting it), `forProvider.
//!   description` when it has one, `forProvider.tags` its tags. Under
//!   `attachments`, each thing it is attached to, once: the root, a unit of
//!   the Foundation by its path, an account of the Foundation by its key,
//!   and anything else by its id (`targetIds`: the management account, an
//!   account or unit the Foundation does not hold). The Organization
//!   package fails as a whole on an attachment that names a unit or an
//!   account it does not declare, so only declared ones are named, and an
//!   id is written only in the form the package takes. Nothing is written
//!   under an account's `policyAttachments` (the Account package's own way
//!   to attach a policy, which the Foundation does not pass on): a pair is
//!   never stated twice.
//!
//! A unit nested too deep to be written under its path. The Organization
//! package names a unit `ou-<path, lowercased, "/" as "-">`, and the Usage
//! that orders its deletion `delete-<unit>-before-<parent>`; a Kubernetes
//! name holds 253 characters. A unit for which even its id as the last key
//! gives a longer name is written as if it sat directly under the root:
//! - its `path` is its id alone, and `forProvider.name` and
//!   `forProvider.parentId` state what the package would read from a path.
//!   It lets `forProvider` overwrite both
//!   (`organization/functions/render/200-organizational-units.yaml.gotmpl:33-36`);
//! - all else that refers to a unit does so by its path, so by this one: the
//!   units below it (`<id>/<name>`; the package looks their parent up by
//!   path and takes the id it observed), `accounts[].ou`,
//!   `policies[].attachments.organizationalUnits`, and the package's own
//!   `status.organizationalUnits`. Delegated administrators name accounts,
//!   never units;
//! - only such a unit. One that fits under its parent's path stays there;
//! - the key is the same in every scan: AWS never changes a unit's id.
//!   Whether it is needed depends on the names above the unit and on the
//!   Foundation's, so renaming one of those can move the unit to or from its
//!   own key, as it changes the path of every unit below the renamed one;
//! - no two units get one path: AWS gives an id once. Should another unit be
//!   *named* like this one's id, that one keeps the path, and this one is
//!   written with its name in front of its id;
//! - to the package the unit is under the root. So its Usage holds back the
//!   deletion of the Organization, and nothing in the cluster holds back that
//!   of the unit it is really in. AWS does: it deletes no unit that still
//!   has one in it.
//!
//! What is never written:
//! - a value the scan did not read. Tags that could not be read are left
//!   out, never written as `{}`; the package then renders its own tags, and
//!   the plan check reports them as not read. An organization whose policy
//!   types or trusted services could not be read is not counted as adopted:
//!   the package would render "none" for them;
//! - a tag nobody can state: `aws:` tags belong to AWS, and
//!   [`PROVIDER_TAGS`] to the provider.
//!
//! What does not fit:
//! - an account AWS lists without an e-mail address, which the package
//!   requires;
//! - a unit, when the Foundation's own name is so long that no Usage can be
//!   named after both, and the accounts in it;
//! - a policy whose content could not be read (a policy cannot be written
//!   without it), and with it what it is attached to;
//! - an attachment the Organization package could not name: it names each
//!   `attach-<policy key>-to-<target>` and a Usage after both, and two may
//!   not share a name nor one be longer than 253 characters.
//!
//! What is out of scope:
//! - a policy AWS manages (`FullAWSAccess`): AWS makes it with the policy
//!   type and attaches it to everything by default, nobody can change it,
//!   and Terraform refuses to import it
//!   (`internal/service/organizations/policy.go:217-219`). Where it is
//!   attached is not read.
//!
//! A policy of a type that is not enabled on the root is attached to nothing
//! (AWS detaches them all when the type is disabled), and is written like any
//! other: the package makes a `Policy` of whatever `policies[].type` says, and
//! wants the type enabled only to attach it.
//!
//! The management account is not an `Account`: the Foundation reaches it
//! through its own provider config.
//!
//! For each member account the Foundation makes a provider config named
//! after the account's key (`foundation/functions/render/
//! 400-account-providerconfigs.yaml.gotmpl`), and every generated file that
//! is in a member account names it. A namespaced resource finds a provider
//! config only in its own namespace, so `memberAccountsProviderConfigs`
//! states the namespace of the generated files (the package's own choice is
//! `default`), and `kubernetesProviderConfigRef` the provider config they
//! are made through. `memberAccountsProviderConfigs.roleName` states the
//! role each of them assumes in its account, always: a stated value cannot
//! drift from a default that changes. It is the role the scan itself read
//! the member accounts through (`--member-role`), because that is the only
//! evidence there is: nothing in AWS says which role a control plane is
//! meant to use, and that this one could be assumed and could read shows
//! neither that it trusts the control plane nor that it can change
//! anything. A scan that was given no role states [`ACCESS_ROLE`]. The scan
//! asks each member account whether it has the role, and the report notes
//! the ones that do not.
//!
//! An account can be read another way: through a profile of its own
//! (`--account-profile`). A profile's name says nothing of a role, but AWS
//! says who it signs in as (`sts get-caller-identity` in that account). Where
//! that is a session of a role, the account does not have the role stated for
//! all, and the role is one a provider config could assume, the scan states
//! it in `accounts[].roleName`, with its path, which only IAM knows. That is
//! the same evidence as above, and as weak. In every other case nothing is
//! stated for the account, and its provider config tries the role stated for
//! all: when that role is there too, when the scan signed in as a user or
//! through IAM Identity Center (whose roles let in nobody else), and when IAM
//! could not be asked. The README names each account for which no role is
//! known.
//!
//! Not stated:
//! - `memberAccountsProviderConfigs.managementPolicies`, which the package
//!   sets to `["*"]`: the Foundation has to create these provider configs,
//!   and that writes to the cluster, not to AWS;
//! - `memberAccountsProviderConfigs.credentials`, which the package sets to
//!   `{source: PodIdentity}`: where the control plane will run, and so
//!   where its credentials come from, is nothing a scan of AWS can see. The
//!   README says so.
//!
//! Assumptions:
//! - an organization has one root (AWS allows no more);
//! - the `aws` CLI returns whole lists (it follows pages itself);
//! - keys depend on what is live and on nothing else: an account's key is
//!   settled in account id order, a unit's path in (depth, id) order, never
//!   in the order AWS happened to list them. The one other input is the
//!   name of the Foundation's own provider config, which no account's key
//!   may be: the Foundation names each member account's ProviderConfig
//!   after the account's key.

use crate::commands::scan::aws::{AwsCall, AwsError};
use crate::commands::scan::core::{dns_label, observe_only, Ctx, MapCtx, Names, Resource};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const SCANNED: bool = true;

pub const OPERATIONS: &[(&str, &str)] = &[
    ("organizations", "describe-organization"),
    ("organizations", "list-roots"),
    ("organizations", "list-organizational-units-for-parent"),
    ("organizations", "list-accounts-for-parent"),
    ("organizations", "list-tags-for-resource"),
    ("organizations", "list-aws-service-access-for-organization"),
    ("organizations", "list-delegated-administrators"),
    ("organizations", "list-delegated-services-for-account"),
    ("organizations", "list-policies"),
    ("organizations", "describe-policy"),
    ("organizations", "list-targets-for-policy"),
    ("iam", "get-role"),
];

/// The policy types the provider takes: `PolicyType` of the SDK it is built
/// with (`organizations` v1.62.2, `types/enums.go:646-659`).
pub const POLICY_TYPES: [&str; 14] = [
    "SERVICE_CONTROL_POLICY",
    "RESOURCE_CONTROL_POLICY",
    "TAG_POLICY",
    "BACKUP_POLICY",
    "AISERVICES_OPT_OUT_POLICY",
    "CHATBOT_POLICY",
    "DECLARATIVE_POLICY_EC2",
    "SECURITYHUB_POLICY",
    "INSPECTOR_POLICY",
    "UPGRADE_ROLLOUT_POLICY",
    "BEDROCK_POLICY",
    "S3_POLICY",
    "NETWORK_SECURITY_DIRECTOR_POLICY",
    "GUARDDUTY_POLICY",
];

/// The role the Foundation's provider config for a member account assumes
/// unless `memberAccountsProviderConfigs.roleName` names another
/// (`foundation/functions/render/000-state-init.yaml.gotmpl:145`): the one
/// AWS makes in an account it creates.
pub const ACCESS_ROLE: &str = "OrganizationAccountAccessRole";

/// The Kubernetes provider config the Foundation makes the member accounts'
/// provider configs through. The scan has no flag for it; this is the name
/// the Foundation package takes when none is stated, stated.
pub const KUBERNETES_PROVIDER_CONFIG: &str = "default";

/// Tags the provider writes on every resource it manages, from the managed
/// resource's own kind, name, namespace and provider config. No spec can
/// state them, and the plan check ignores them on both sides.
const PROVIDER_TAGS: [&str; 5] = [
    "crossplane-kind",
    "crossplane-name",
    "crossplane-namespace",
    "crossplane-providerconfig",
    "crossplane-providerconfig-kind",
];

/// A Kubernetes object's name holds 253 characters.
const LONGEST_NAME: usize = 253;

/// An account's key is a DNS label: 63 characters at most.
const LONGEST_ACCOUNT_KEY: usize = 63;

pub type Tags = BTreeMap<String, String>;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Inventory {
    /// False when the caller is not in an organization, or could not read it.
    pub present: bool,
    pub id: String,
    pub feature_set: String,
    pub management_account_id: String,
    /// Empty when the roots could not be read: then the enabled policy
    /// types are not known either, and nothing below a root was read.
    pub roots: Vec<Root>,
    /// Parent-first: a unit always comes after its parent.
    pub units: Vec<Unit>,
    pub accounts: Vec<Account>,
    /// Services with trusted access, sorted.
    pub service_principals: Vec<String>,
    /// True when they could not be read: the list above is then empty
    /// without meaning "none".
    pub service_principals_unread: bool,
    pub delegated_admins: Vec<DelegatedAdmin>,
    /// Policies of every type enabled on the root, sorted by type and id.
    pub policies: Vec<Policy>,
    /// The role the scan read the member accounts through, when it was
    /// given one (`--member-role`).
    #[serde(default)]
    pub member_role: Option<String>,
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
    /// Names from the root down, joined with `/`. For people: a name may
    /// hold anything, a `/` included.
    pub path: String,
    /// Every tag, as AWS has them. `None` when they could not be read.
    pub tags: Option<Tags>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    pub name: String,
    pub email: String,
    pub status: String,
    pub parent_id: String,
    /// Every tag, as AWS has them. `None` when they could not be read, and
    /// for an account no import is written for (they are not read).
    pub tags: Option<Tags>,
    /// Whether the account has the role its provider config will assume
    /// ([`Inventory::assumed_role`]). `None` when that could not be read,
    /// and for an account no import is written for.
    pub access_role: Option<bool>,
    /// The role to state for this account alone, with its path: the one the
    /// scan read it through, where it does not have the role stated for all.
    /// `None` for every other account, and when no such role is known.
    #[serde(default)]
    pub own_role: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DelegatedAdmin {
    pub account_id: String,
    pub service_principal: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Policy {
    pub id: String,
    pub name: String,
    /// `SERVICE_CONTROL_POLICY`, `TAG_POLICY`, ...
    pub kind: String,
    pub aws_managed: bool,
    #[serde(default)]
    pub arn: String,
    /// Empty when it has none.
    #[serde(default)]
    pub description: String,
    /// The document, as AWS returned it. `None` when it could not be read,
    /// and for an AWS-managed policy, which the scan does not ask about.
    #[serde(default)]
    pub content: Option<String>,
    /// Every tag, as AWS has them. `None` like `content`.
    #[serde(default)]
    pub tags: Option<Tags>,
    /// What it is attached to, sorted by id. `None` when that could not be
    /// read, and for an AWS-managed policy: AWS attaches `FullAWSAccess` to
    /// the root, every unit and every account, and the scan does not ask.
    pub targets: Option<Vec<Target>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Target {
    pub id: String,
    pub name: String,
    /// `ROOT`, `ORGANIZATIONAL_UNIT` or `ACCOUNT`.
    pub kind: String,
}

impl Inventory {
    /// Accounts a scan should look inside: active ones, management included.
    pub fn active_accounts(&self) -> impl Iterator<Item = &Account> {
        self.accounts
            .iter()
            .filter(|account| account.status == "ACTIVE")
    }

    /// An account an import can be written for: active, and not the
    /// management account.
    fn is_member(&self, account: &Account) -> bool {
        account.status == "ACTIVE" && account.id != self.management_account_id
    }

    /// The role the generated provider config of a member account assumes:
    /// the one the scan read the member accounts through, or the one AWS
    /// makes in an account it creates.
    pub fn assumed_role(&self) -> &str {
        self.member_role.as_deref().unwrap_or(ACCESS_ROLE)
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

/// The tags of a root, unit or account. An answer that is not a list of
/// tags counts as unread: "no tags" is only what AWS said in so many words.
fn read_tags(ctx: &Ctx, resource_id: &str) -> Option<Tags> {
    let call =
        AwsCall::new("organizations", "list-tags-for-resource").arg("--resource-id", resource_id);
    let answer = ctx.read(call.clone())?;
    let tags = answer["Tags"].as_array().and_then(|tags| {
        tags.iter()
            .map(|tag| {
                Some((
                    tag["Key"].as_str()?.to_string(),
                    tag["Value"].as_str()?.to_string(),
                ))
            })
            .collect::<Option<Tags>>()
    });
    if tags.is_none() {
        let error = AwsError::new(
            "UnexpectedAnswer",
            "the answer has no Tags list of Key and Value",
        );
        ctx.note_unread(&call, &error);
    }
    tags
}

/// The role called `name` in `account`, as its ARN ends: with its path, if
/// it has one. `Some(None)` when there is no such role, `None` when that
/// could not be read.
fn read_role(ctx: &Ctx, account: &str, name: &str) -> Option<Option<String>> {
    let call = AwsCall::new("iam", "get-role")
        .account(account)
        .arg("--role-name", name);
    match ctx.try_read(&call) {
        // An answer without a role is no answer AWS gives: not known.
        Ok(answer) => {
            let role = &answer["Role"];
            let (path, name) = (
                role["Path"].as_str().unwrap_or_default(),
                role["RoleName"].as_str()?,
            );
            Some(Some(
                format!("{path}{name}").trim_start_matches('/').to_string(),
            ))
        }
        // "There is no such role" is an answer, not a failed read.
        Err(error) if error.code == "NoSuchEntity" => Some(None),
        Err(error) => {
            ctx.note_unread(&call, &error);
            None
        }
    }
}

/// Whether `account` has the role `stated` (given as its ARN ends, with its
/// path if it has one), and the role to state for this account instead:
/// `Account::access_role` and `Account::own_role`.
fn read_way_in(ctx: &Ctx, account: &str, stated: &str) -> (Option<bool>, Option<String>) {
    let stated = stated.rsplit('/').next().unwrap_or(stated);
    // Who the scan is in the account: a session of the member role, or
    // whatever the account's own profile signs in as. Not noted when it
    // fails: that the account cannot be read, every other read there says.
    let call = AwsCall::new("sts", "get-caller-identity").account(account);
    let identity = ctx.try_read(&call).unwrap_or_default();
    if let Some(other) = identity["Account"]
        .as_str()
        .filter(|other| *other != account)
    {
        let error = AwsError::new(
            "UnexpectedAnswer",
            format!("the credentials given for account {account} are for account {other}: all that was read as {account}'s is {other}'s"),
        );
        ctx.note_unread(&call, &error);
        return (None, None);
    }
    // arn:aws:sts::<account>:assumed-role/<name, without the path>/<session>
    let session_of = identity["Arn"]
        .as_str()
        .and_then(|arn| arn.split_once(":assumed-role/"))
        .and_then(|(_, session)| session.split('/').next());
    if session_of == Some(stated) {
        return (Some(true), None);
    }
    let Some(found) = read_role(ctx, account, stated) else {
        return (None, None);
    };
    let own = match session_of {
        // A role IAM Identity Center made lets in only the people it signs in.
        Some(name) if found.is_none() => read_role(ctx, account, name)
            .flatten()
            .filter(|role| !role.starts_with("aws-reserved/")),
        _ => None,
    };
    (Some(found.is_some()), own)
}

/// The policies of one type. Each one that is not AWS's own with its
/// document, its tags and what it is attached to.
fn read_policies(ctx: &Ctx, kind: String, enabled: bool) -> Vec<Policy> {
    let call = AwsCall::new("organizations", "list-policies").arg("--filter", &kind);
    let listed = match ctx.try_read(&call) {
        Ok(answer) => Some(answer),
        // Not a type AWS has here (`INVALID_ENUM_POLICY_TYPE`), so there is
        // no policy of it.
        Err(error) if !enabled && error.code == "InvalidInputException" => None,
        Err(error) => {
            ctx.note_unread(&call, &error);
            None
        }
    };
    let listed: Vec<Policy> = items(&listed, "Policies")
        .iter()
        .map(|policy| Policy {
            id: text(policy, "Id"),
            name: text(policy, "Name"),
            kind: kind.clone(),
            aws_managed: policy["AwsManaged"].as_bool().unwrap_or(false),
            arn: text(policy, "Arn"),
            description: text(policy, "Description"),
            content: None,
            tags: None,
            targets: None,
        })
        .collect();
    ctx.for_each_parallel(listed, |ctx, mut policy| {
        if !policy.aws_managed {
            let describe =
                AwsCall::new("organizations", "describe-policy").arg("--policy-id", &policy.id);
            if let Some(answer) = ctx.read(describe.clone()) {
                policy.content = answer["Policy"]["Content"].as_str().map(str::to_string);
                if policy.content.is_none() {
                    let error = AwsError::new(
                        "UnexpectedAnswer",
                        "the answer has no Policy with its Content",
                    );
                    ctx.note_unread(&describe, &error);
                }
            }
            policy.tags = read_tags(ctx, &policy.id);
            let call = AwsCall::new("organizations", "list-targets-for-policy")
                .arg("--policy-id", &policy.id);
            policy.targets = ctx.read(call).map(|answer| {
                let mut targets: Vec<Target> = items(&Some(answer), "Targets")
                    .iter()
                    .map(|target| Target {
                        id: text(target, "TargetId"),
                        name: text(target, "Name"),
                        kind: text(target, "Type"),
                    })
                    .collect();
                targets.sort_by(|a, b| a.id.cmp(&b.id));
                targets
            });
        }
        policy
    })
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
    inventory.member_role = ctx.member_role().map(str::to_string);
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
                AwsCall::new("organizations", "list-accounts-for-parent")
                    .arg("--parent-id", &parent_id),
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
                    // `State` replaces `Status`, which AWS retires on
                    // December 9, 2027 (API reference, `Account`).
                    status: account["State"]
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| text(account, "Status")),
                    parent_id: parent_id.clone(),
                    tags: None,
                    access_role: None,
                    own_role: None,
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
                    tags: None,
                });
            }
        }
    }

    // Tags: of every unit, and of every account an import is written for.
    let unit_ids: Vec<String> = inventory.units.iter().map(|unit| unit.id.clone()).collect();
    let unit_tags = ctx.for_each_parallel(unit_ids, |ctx, id| read_tags(ctx, &id));
    for (unit, tags) in inventory.units.iter_mut().zip(unit_tags) {
        unit.tags = tags;
    }
    let members: Vec<usize> = (0..inventory.accounts.len())
        .filter(|&index| inventory.is_member(&inventory.accounts[index]))
        .collect();
    let member_ids: Vec<String> = members
        .iter()
        .map(|&index| inventory.accounts[index].id.clone())
        .collect();
    let role = inventory.assumed_role().to_string();
    let read = ctx.for_each_parallel(member_ids, |ctx, id| {
        (read_tags(ctx, &id), read_way_in(ctx, &id, &role))
    });
    for (index, (tags, (access_role, own_role))) in members.into_iter().zip(read) {
        let account = &mut inventory.accounts[index];
        (account.tags, account.access_role, account.own_role) = (tags, access_role, own_role);
    }

    let access = ctx.read(AwsCall::new(
        "organizations",
        "list-aws-service-access-for-organization",
    ));
    inventory.service_principals_unread = access.is_none();
    inventory.service_principals = items(&access, "EnabledServicePrincipals")
        .iter()
        .map(|principal| text(principal, "ServicePrincipal"))
        .collect();
    inventory.service_principals.sort();

    let admins = ctx.read(AwsCall::new(
        "organizations",
        "list-delegated-administrators",
    ));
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
    inventory.delegated_admins.sort_by(|a, b| {
        (&a.service_principal, &a.account_id).cmp(&(&b.service_principal, &b.account_id))
    });

    let enabled = inventory
        .roots
        .first()
        .map(|root| root.policy_types.clone())
        .unwrap_or_default();
    // The enabled ones too, for AWS may have one this list does not know yet.
    let types: BTreeSet<String> = POLICY_TYPES
        .map(String::from)
        .into_iter()
        .chain(enabled.iter().cloned())
        .collect();
    let policies = ctx.for_each_parallel(types.into_iter().collect::<Vec<_>>(), |ctx, kind| {
        let enabled = enabled.contains(&kind);
        read_policies(ctx, kind, enabled)
    });
    inventory.policies = policies.into_iter().flatten().collect();
    inventory
        .policies
        .sort_by(|a, b| (&a.kind, &a.id).cmp(&(&b.kind, &b.id)));

    inventory
}

/// What to tell the owner when the scan read the member accounts through
/// another role (`--member-role`) than the one AWS makes: the generated
/// provider configs assume it too. For the report's Notes.
pub fn member_role_note(org: &Inventory) -> Option<String> {
    let role = org
        .member_role
        .as_deref()
        .filter(|role| *role != ACCESS_ROLE)?;
    org.accounts.iter().any(|account| org.is_member(account)).then(|| {
        format!(
            "The scan read the member accounts through the role `{role}`, so the Foundation names it in `spec.memberAccountsProviderConfigs.roleName`: the ProviderConfig it creates for each member account assumes that role. That the scan could read through it does not show that it trusts the control plane, or that it can change anything. If the control plane should use another role, name that one there, or for one account in `accounts[].roleName`."
        )
    })
}

/// What to tell the owner about the accounts whose provider config assumes
/// a role of its own. For the report's Notes.
pub fn own_role_note(org: &Inventory) -> Option<String> {
    let own: Vec<String> = org
        .accounts
        .iter()
        .filter_map(|account| {
            Some(format!(
                "{} ({}) through `{}`",
                account.id,
                account.name,
                account.own_role.as_ref()?
            ))
        })
        .collect();
    (!own.is_empty()).then(|| {
        format!(
            "The scan read {} of the member accounts through a role of the account's own, and found no role named `{}` there: {}. The Foundation names that role in `accounts[].roleName`, so the ProviderConfig it creates for the account assumes it. That the scan could read through it does not show that it trusts the control plane, or that it can change anything.",
            own.len(),
            org.assumed_role(),
            own.join(", ")
        )
    })
}

/// What to tell the owner about the role the generated provider configs
/// assume, when the scan saw accounts without it and knows of no other
/// there. For the report's Notes.
pub fn access_role_note(org: &Inventory) -> Option<String> {
    let without: Vec<String> = org
        .accounts
        .iter()
        .filter(|account| account.access_role == Some(false) && account.own_role.is_none())
        .map(|account| format!("{} ({})", account.id, account.name))
        .collect();
    (!without.is_empty()).then(|| {
        format!(
            "{} of the member accounts {} no role named `{}`: {}. The ProviderConfig the Foundation creates for a member account assumes that role (`spec.memberAccountsProviderConfigs.roleName`), so the ones for these accounts cannot work until the role exists there and trusts the management account, or `accounts[].roleName` names a role that does.",
            without.len(),
            if without.len() == 1 { "has" } else { "have" },
            org.assumed_role(),
            without.join(", ")
        )
    })
}

/// The tags an import states: all but the ones nobody can state.
fn stated_tags(tags: &Tags) -> Value {
    let stated: Map<String, Value> = tags
        .iter()
        .filter(|(key, _)| !key.starts_with("aws:") && !PROVIDER_TAGS.contains(&key.as_str()))
        .map(|(key, value)| (key.clone(), json!(value)))
        .collect();
    Value::Object(stated)
}

/// The resource name the Organization package gives the unit at `path`.
fn unit_resource_name(path: &str) -> String {
    format!("ou-{}", path.replace('/', "-").to_lowercase())
}

/// The longest name the Organization package gives an object for the unit
/// with this resource name. It names two Usages after the unit
/// (`organization/functions/render/200-organizational-units.yaml.gotmpl`):
/// the one that orders its deletion before `before` (its parent unit, or
/// for a unit under the root the organization), and one for each account
/// in it, whose key may be as long as a key gets.
fn longest_object_name(resource_name: &str, before: &str) -> usize {
    let own = format!("delete-{resource_name}-before-{before}").len();
    let account = "delete--before-".len() + LONGEST_ACCOUNT_KEY + resource_name.len();
    own.max(account)
}

/// Whether `name` can be a unit's key in a Foundation path as it stands:
/// letters, digits and hyphens, and the resource name must not end in one.
fn can_be_key(name: &str) -> bool {
    !name.is_empty()
        && !name.ends_with('-')
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
}

/// `text` as a key: its letters and digits, with one hyphen for every run
/// of anything else between them. Empty when it has no letter or digit.
fn as_key(text: &str) -> String {
    let mut key = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() {
            key.push(ch);
        } else if !key.is_empty() && !key.ends_with('-') {
            key.push('-');
        }
    }
    key.trim_end_matches('-').to_string()
}

/// The Foundation path of every unit, by unit id, or why it has none.
/// `organization` is the name the Foundation gives the Organization.
///
/// A unit's key is its name as a key ([`as_key`]: "Sandbox Area" is
/// `Sandbox-Area`, and most names are their own key), or that with the
/// unit's id after it, or the id alone: the first that gives a resource
/// name no other unit has, and object names Kubernetes can hold
/// ([`longest_object_name`]). Where the key is not the name, the name is
/// stated in `forProvider.name`.
///
/// A unit with no such key under its parent's path is written as if it sat
/// directly under the root: its path is its id as a key, alone (or with the
/// name in front, should that be another unit's). The map then states its
/// parent. What is below it is written below that path.
///
/// Keys are given out to units whose whole path is plain names first, then
/// nearer the root first, then in id order. So which of two units keeps a
/// contested key depends on the units alone, and a unit with a plain path
/// keeps it whatever its neighbours are called.
fn unit_paths<'o>(
    org: &'o Inventory,
    organization: &str,
) -> BTreeMap<&'o str, Result<String, String>> {
    let is_root = |id: &str| org.roots.iter().any(|root| root.id == id);
    let by_id: BTreeMap<&str, &Unit> = org
        .units
        .iter()
        .map(|unit| (unit.id.as_str(), unit))
        .collect();
    // (some name on the way down is not a key, depth). `None` for a unit
    // that does not lead up to a root, which AWS never lists.
    let place = |unit: &Unit| {
        let (mut at, mut depth, mut renamed) = (unit, 1, !can_be_key(&unit.name));
        while !is_root(&at.parent_id) {
            at = by_id.get(at.parent_id.as_str())?;
            depth += 1;
            renamed |= !can_be_key(&at.name);
            if depth > org.units.len() {
                return None;
            }
        }
        Some((renamed, depth))
    };
    let mut order: Vec<((bool, usize), &Unit)> = org
        .units
        .iter()
        .filter_map(|unit| Some((place(unit)?, unit)))
        .collect();
    order.sort_by(|a, b| (a.0, &a.1.id).cmp(&(b.0, &b.1.id)));

    let mut taken = BTreeSet::new();
    let mut paths: BTreeMap<&str, Result<String, String>> = BTreeMap::new();
    for (_, unit) in order {
        let (name, id) = (as_key(&unit.name), as_key(&unit.id));
        let both = if name.is_empty() || id.is_empty() {
            String::new()
        } else {
            format!("{name}-{id}")
        };
        // (path, what the package deletes the unit before), best first.
        let mut candidates: Vec<(String, String)> = Vec::new();
        if let Some(Ok(parent)) = paths.get(unit.parent_id.as_str()) {
            let before = unit_resource_name(parent);
            candidates
                .extend([&name, &both, &id].map(|key| (format!("{parent}/{key}"), before.clone())));
        } else if is_root(&unit.parent_id) {
            candidates.push((name.clone(), organization.to_string()));
            candidates.push((both.clone(), organization.to_string()));
        }
        candidates.extend([id, both].map(|key| (key, organization.to_string())));
        candidates.retain(|(path, _)| !path.is_empty() && !path.ends_with('/'));

        let length = |(path, before): &(String, String)| {
            longest_object_name(&unit_resource_name(path), before)
        };
        let found = candidates.iter().find(|one| {
            length(one) <= LONGEST_NAME && !taken.contains(&unit_resource_name(&one.0))
        });
        let found = match (found, candidates.iter().map(length).min()) {
            (Some((path, _)), _) => {
                taken.insert(unit_resource_name(path));
                Ok(path.clone())
            }
            (None, Some(shortest)) if shortest > LONGEST_NAME => Err(format!(
                "the Foundation's name is too long for it: even with its id for a path, the Organization package would give a Kubernetes object for it a name of {shortest} characters, and a name holds {LONGEST_NAME}"
            )),
            (None, _) => Err("every key there is for it gives a resource name another organizational unit already has".to_string()),
        };
        paths.insert(&unit.id, found);
    }
    paths
}

/// Words YAML reads as something other than text when they stand unquoted.
const NOT_TEXT_IN_YAML: [&str; 9] = ["true", "false", "null", "yes", "no", "on", "off", "y", "n"];

/// The text an account's key is made from. The packages write the key into
/// templates unquoted (`organization/.../200-organizational-units.yaml.gotmpl:101`),
/// where `123456789012` would be read as a number and `no` as false, so
/// such a key gets a word in front.
fn account_key_text(name: &str) -> String {
    match dns_label(name) {
        Some(label)
            if !label.starts_with(|ch: char| ch.is_ascii_lowercase())
                || NOT_TEXT_IN_YAML.contains(&label.as_str()) =>
        {
            format!("account-{label}")
        }
        _ => name.to_string(),
    }
}

fn is_account_id(id: &str) -> bool {
    id.len() == 12 && id.chars().all(|ch| ch.is_ascii_digit())
}

/// Whether the Organization package takes `id` for a target it does not
/// declare: `policies[].attachments.targetIds[]` of its XRD, which is
/// `^(r-[0-9a-z]{4,32}|ou-[0-9a-z]{4,32}-[0-9a-z]{8,32}|[0-9]{12})$`.
fn can_be_target_id(id: &str) -> bool {
    let plain = |text: &str, least: usize| {
        (least..=32).contains(&text.len())
            && text
                .chars()
                .all(|ch| ch.is_ascii_digit() || ch.is_ascii_lowercase())
    };
    if let Some(root) = id.strip_prefix("r-") {
        plain(root, 4)
    } else if let Some(unit) = id.strip_prefix("ou-") {
        unit.split_once('-')
            .is_some_and(|(root, own)| plain(root, 4) && plain(own, 8))
    } else {
        is_account_id(id)
    }
}

/// The resource name the Organization package gives the attachment of the
/// policy with this key to a target: `root`, a unit's resource name,
/// `account-<key>`, or the id of a target it does not declare, lowercased
/// (`organization/functions/render/009-state-organization-policies.yaml.gotmpl:62-86`).
fn attachment_resource_name(policy_key: &str, target_key: &str) -> String {
    format!("attach-{policy_key}-to-{target_key}")
}

/// The longest name the package gives an object for that attachment: the
/// Usage that orders its deletion before its policy's
/// (`organization/functions/render/350-policies.yaml.gotmpl:68`).
fn longest_attachment_name(policy_key: &str, attachment: &str) -> usize {
    format!("delete-{attachment}-before-policy-{policy_key}").len()
}

/// Where an account goes.
enum Fate<'a> {
    OutOfScope(String),
    Misfit(String),
    /// Into `spec.accounts`, in this unit, or with `None` under the root.
    Adopted(Option<&'a str>),
}

pub fn map(inventory: &super::Inventory, out: &mut MapCtx) {
    let org = &inventory.organization;
    if !org.present {
        return;
    }
    let foundation = out.foundation_ref();
    out.management_account = Some(org.management_account_id.clone());

    // Everything that is in a member account names the provider config the
    // Foundation makes for that account, and looks for it in its own
    // namespace, which is the Foundation's. Each assumes the role the scan
    // read the member accounts through. Stated even where it is the
    // package's default: a stated value does not move when a default does.
    out.foundation.insert(
        "memberAccountsProviderConfigs".to_string(),
        json!({ "enabled": true, "namespace": out.namespace, "roleName": org.assumed_role() }),
    );
    // The Foundation makes those provider configs through this one.
    out.foundation.insert(
        "kubernetesProviderConfigRef".to_string(),
        json!({ "name": KUBERNETES_PROVIDER_CONFIG, "kind": "ProviderConfig" }),
    );

    let paths = unit_paths(org, &out.name);
    let is_root = |id: &str| org.roots.iter().any(|root| root.id == id);
    let fates: Vec<(&Account, Fate)> = org
        .accounts
        .iter()
        .map(|account| {
            let fate = if account.id == org.management_account_id {
                Fate::OutOfScope(
                    "management account: the Foundation reaches it through its own provider config"
                        .to_string(),
                )
            } else if account.status != "ACTIVE" {
                Fate::OutOfScope(format!("account status is {}", account.status))
            } else if account.email.is_empty() {
                Fate::Misfit(
                    "AWS listed it without an email address, which a Foundation account must have"
                        .to_string(),
                )
            } else if is_root(&account.parent_id) {
                Fate::Adopted(None)
            } else if let Some(Ok(path)) = paths.get(account.parent_id.as_str()) {
                Fate::Adopted(Some(path.as_str()))
            } else {
                Fate::Misfit("its organizational unit does not fit".to_string())
            };
            (account, fate)
        })
        .collect();

    // The Foundation names the ProviderConfig it creates for a member
    // account after the account's key. A key that is also the name of the
    // Foundation's own provider config would name two provider configs at
    // once, so that name is taken before any account can have it.
    let own_provider_config = out.provider_config.clone();
    out.accounts.reserve(&own_provider_config);
    // Keys in account id order: two accounts that want the same key then
    // get the same keys whatever order AWS listed them in.
    let mut keyed: Vec<&Account> = fates
        .iter()
        .filter(|(_, fate)| matches!(fate, Fate::Adopted(_)))
        .map(|(account, _)| *account)
        .collect();
    keyed.sort_by(|a, b| a.id.cmp(&b.id));
    for account in keyed {
        out.accounts
            .assign(&account.id, &account_key_text(&account.name), "account");
    }

    // The organization. What could not be read is left out, and then the
    // import is not exact: the package renders "none" for it.
    let mut organization = json!({ "externalName": org.id, "managementPolicies": observe_only() });
    let mut unread = Vec::new();
    if org.feature_set.is_empty() {
        unread.push("feature set");
    } else {
        organization["featureSet"] = json!(org.feature_set);
    }
    match org.roots.first() {
        Some(root) => organization["enabledPolicyTypes"] = json!(root.policy_types),
        None => unread.push("enabled policy types"),
    }
    if org.service_principals_unread {
        unread.push("services with trusted access");
    } else {
        organization["awsServiceAccessPrincipals"] = json!(org.service_principals);
    }
    let resource = Resource::new("organizations:organization", &org.id);
    if !unread.is_empty() {
        out.ledger.misfit(
            resource,
            format!(
                "the scan could not read its {}, so the import cannot state them, and the Organization package would render its own",
                unread.join(" and ")
            ),
        );
    } else {
        // Also when it holds nothing but its management account: the
        // Foundation renders the Organization its `externalName` states
        // (`foundation/functions/render/000-state-init.yaml.gotmpl:94`).
        out.ledger
            .adopted(resource, &foundation, "spec.organization");
    }
    out.foundation
        .insert("organization".to_string(), organization);

    let mut units = Vec::new();
    for unit in &org.units {
        let resource =
            Resource::new("organizations:organizational-unit", &unit.id).named(&unit.path);
        match paths.get(unit.id.as_str()) {
            Some(Ok(path)) => {
                let mut entry = json!({ "path": path, "externalName": unit.id });
                let mut for_provider = Map::new();
                // The package takes the last part of the path for the name.
                if path.rsplit('/').next() != Some(unit.name.as_str()) {
                    for_provider.insert("name".to_string(), json!(unit.name));
                }
                // And the root for the parent of a unit with one key for a path.
                if !path.contains('/') && !is_root(&unit.parent_id) {
                    for_provider.insert("parentId".to_string(), json!(unit.parent_id));
                }
                if let Some(tags) = &unit.tags {
                    for_provider.insert("tags".to_string(), stated_tags(tags));
                }
                if !for_provider.is_empty() {
                    entry["forProvider"] = Value::Object(for_provider);
                }
                units.push(entry);
                out.ledger
                    .adopted(resource, &foundation, "spec.organizationalUnits");
            }
            Some(Err(reason)) => out.ledger.misfit(resource, reason.clone()),
            None => out
                .ledger
                .misfit(resource, "its parent organizational unit is not known"),
        }
    }
    if !units.is_empty() {
        out.foundation
            .insert("organizationalUnits".to_string(), Value::Array(units));
    }

    let mut accounts = Vec::new();
    for (account, fate) in fates {
        let resource = Resource::new("organizations:account", &account.id).named(&account.name);
        match fate {
            Fate::OutOfScope(reason) => out.ledger.out_of_scope(resource, reason),
            Fate::Misfit(reason) => out.ledger.misfit(resource, reason),
            Fate::Adopted(unit) => {
                let mut for_provider = json!({ "name": account.name });
                if let Some(tags) = &account.tags {
                    for_provider["tags"] = stated_tags(tags);
                }
                let mut entry = json!({
                    "name": out.accounts.get(&account.id),
                    "email": account.email,
                    "externalName": account.id,
                    "forProvider": for_provider,
                });
                if let Some(path) = unit {
                    entry["ou"] = json!(path);
                }
                if let Some(role) = &account.own_role {
                    entry["roleName"] = json!(role);
                }
                accounts.push(entry);
                out.ledger.adopted(resource, &foundation, "spec.accounts");
            }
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
        // An account of the Foundation by its key, any other by its id.
        let account = match out.accounts.get(&admin.account_id) {
            Some(name) => ("account", name.to_string()),
            None if is_account_id(&admin.account_id) => ("accountId", admin.account_id.clone()),
            None => {
                out.ledger.misfit(
                    resource,
                    "AWS listed it with something that is not an account id",
                );
                continue;
            }
        };
        let mut entry = json!({ "servicePrincipal": admin.service_principal });
        entry[account.0] = json!(account.1);
        admins.push(entry);
        out.ledger
            .adopted(resource, &foundation, "spec.delegatedAdministrators");
    }
    if !admins.is_empty() {
        out.foundation
            .insert("delegatedAdministrators".to_string(), Value::Array(admins));
    }

    // Policies. Keys in policy id order, like the accounts'.
    let mut keys = Names::default();
    let mut written: Vec<&Policy> = org
        .policies
        .iter()
        .filter(|policy| !policy.aws_managed && policy.content.is_some())
        .collect();
    written.sort_by(|a, b| a.id.cmp(&b.id));
    for policy in written {
        keys.assign(&policy.id, &policy.name, "policy");
    }
    let root_id = org.roots.first().map(|root| root.id.as_str());
    // The attachment names given out, over all policies: the package
    // refuses a name twice (`009-state-organization-policies.yaml.gotmpl:87`).
    let mut named = BTreeSet::new();
    let mut policies = Vec::new();
    for policy in &org.policies {
        let resource = Resource::new("organizations:policy", &policy.id).named(&policy.name);
        // The provider's identifier of a PolicyAttachment.
        let attachment = |target: &Target| {
            Resource::new(
                "organizations:policy-attachment",
                &format!("{}:{}", target.id, policy.id),
            )
            .named(&format!("{} on {}", policy.name, target.name))
        };
        if policy.aws_managed {
            out.ledger.out_of_scope(
                resource,
                "AWS's own policy: AWS makes it with the policy type and attaches it by default, and nobody can change it",
            );
            continue;
        }
        let (Some(key), Some(content)) = (keys.get(&policy.id), &policy.content) else {
            out.ledger.misfit(
                resource,
                "the scan could not read its content, and a policy cannot be written without it",
            );
            for target in policy.targets.iter().flatten() {
                out.ledger
                    .misfit(attachment(target), "its policy does not fit");
            }
            continue;
        };
        let mut for_provider = json!({ "name": policy.name });
        if !policy.description.is_empty() {
            for_provider["description"] = json!(policy.description);
        }
        if let Some(tags) = &policy.tags {
            for_provider["tags"] = stated_tags(tags);
        }
        let mut entry = json!({
            "name": key,
            "externalName": policy.id,
            "type": policy.kind,
            "content": content,
            "forProvider": for_provider,
        });

        let mut attachments = Map::new();
        for target in policy.targets.iter().flatten() {
            // By what the Foundation declares, where it declares the
            // target, and else (or where that name will not do) by its id.
            let declared = if root_id == Some(target.id.as_str()) {
                Some(("root".to_string(), "root", json!(true)))
            } else if let Some(Ok(path)) = paths.get(target.id.as_str()) {
                Some((unit_resource_name(path), "organizationalUnits", json!(path)))
            } else {
                out.accounts
                    .get(&target.id)
                    .map(|account| (format!("account-{account}"), "accounts", json!(account)))
            };
            let by_id = can_be_target_id(&target.id)
                .then(|| (target.id.to_lowercase(), "targetIds", json!(target.id)));
            let stated =
                declared
                    .into_iter()
                    .chain(by_id)
                    .find_map(|(target_key, field, value)| {
                        let name = attachment_resource_name(key, &target_key);
                        (longest_attachment_name(key, &name) <= LONGEST_NAME && named.insert(name))
                            .then_some((field, value))
                    });
            match stated {
                Some(("root", value)) => {
                    attachments.insert("root".to_string(), value);
                    out.ledger.adopted(attachment(target), &foundation, "spec.policies");
                }
                Some((field, value)) => {
                    if let Value::Array(list) = attachments.entry(field).or_insert_with(|| json!([])) {
                        list.push(value);
                    }
                    out.ledger.adopted(attachment(target), &foundation, "spec.policies");
                }
                None => out.ledger.misfit(
                    attachment(target),
                    format!(
                        "the Organization package could not name it: it names an attachment after its policy and its target, and for this one that is a name another attachment has or one of more than {LONGEST_NAME} characters, or its target is not one of the Foundation's and has an id (`{}`) the package does not take",
                        target.id
                    ),
                ),
            }
        }
        if !attachments.is_empty() {
            entry["attachments"] = Value::Object(attachments);
        }
        policies.push(entry);
        out.ledger.adopted(resource, &foundation, "spec.policies");
    }
    if !policies.is_empty() {
        out.foundation
            .insert("policies".to_string(), Value::Array(policies));
    }
}
