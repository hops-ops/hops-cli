//! Amazon VPC IPAM (IPAMs, scopes, pools, pool CIDRs) and RAM resource
//! shares, mapped onto `Foundation.spec.ipam` and `Foundation.spec.ramShares`,
//! and onto `IPAM` XRs of their own.
//!
//! What the packages can and cannot hold (from `xrs/aws/ipam` at 4201133,
//! `xrs/aws/ram-share` at 0f09d73 and how `xrs/aws/foundation` at b40322f
//! passes both down; provider files are those of upbound/
//! terraform-provider-aws at 582d6d5ef287, `internal/service/ec2` or `ram`):
//! - The Foundation holds one IPAM. With several, the one in the delegated
//!   IPAM administrator account wins, then the one with the most pools, then
//!   the lowest id. Every other IPAM is written as an `IPAM` XR of its own at
//!   `ipams/<account>/<region>/<name>.yaml`, named after its `Name` tag,
//!   which is what the package tags an IPAM with (`100-ipam.yaml.gotmpl:34`).
//! - An IPAM is reached through the ProviderConfig of the account that owns
//!   it (`providerConfigRef`). One in an account outside the Foundation is a
//!   misfit with all that is in it.
//! - An IPAM's tier is always stated: the provider's default is `advanced`
//!   (`vpc_ipam.go:111-116`), so a free one that says nothing is one to
//!   upgrade. Neither package has a field for it; `forProvider` does.
//! - An IPAM may hold any pools, or none. With none, `enabled: true` is what
//!   makes the Foundation render it.
//! - A custom scope goes in `ipam.scopes`, and a top-level IPv4 or private
//!   IPv6 pool in it names it (`scopeRef`). The two default scopes come with
//!   the IPAM. A pool in a scope that cannot be named (an IPv4 pool in the
//!   public scope, a scope that is on its way out or was not listed) is
//!   pointed at its scope by id instead.
//! - A pool belongs to one of three lists: IPv4, IPv6 in a private scope (ULA)
//!   or IPv6 in the public scope (GUA). Pool names are shared by all three
//!   and are what networks refer to (`poolRef`), see [`pool_refs`].
//! - A pool's CIDRs are stated by value whatever the family: the first, in
//!   the order of their text, as its `cidr`, any other in `additionalCidrs`,
//!   named after itself. A pool without a CIDR says nothing, but for a
//!   top-level public IPv6 one: the package gives such a pool a CIDR unless
//!   `provisionCidr` is false.
//! - The package fills in a public IP source and an AWS service on a public
//!   IPv6 pool. Where the pool has none (one for addresses of one's own often
//!   has no service), `forProvider` states an empty one in its place, which
//!   is the provider's way of saying unset; a source other than `amazon` and
//!   `byoip`, the two the field takes, is stated there too.
//! - The external name of a pool's CIDR is `<cidr>_<pool id>`, the id the
//!   provider gives it (`vpc_ipam_pool_cidr.go:230-237`; `network/planning.rs`
//!   says how it is read back).
//! - A resource planning pool holds the range of one VPC for its subnets
//!   (`SourceResource`). It is written with that VPC's network when the
//!   Network package renders it as it is (`network/planning.rs`), and
//!   accounted for there. Any other is a child pool here, with its
//!   `sourceResource` stated: the provider reads it, and replaces a pool that
//!   does not say it (`vpc_ipam_pool.go:145-149`, `:325-335`).
//! - The templates always set a description and their own tags. Both are set
//!   through the `forProvider` override of the IPAM, a scope, a pool or a
//!   share, which replaces what the template wrote: live tags and
//!   description, exactly.
//! - A RAM share goes in `ramShares` with its ARN as external name, its live
//!   name (`shareName`) and the resources and principals associated now. An
//!   association needs no external name: the provider finds it by share ARN
//!   plus resource ARN or principal (`<share ARN>,<entity>`, which is also
//!   its id in the ledger).
//! - Any ARN can be a shared resource. A pool of the Foundation's IPAM is
//!   named by its spec name (`ipamPoolRef`), which the Foundation turns into
//!   the pool's ARN.
//! - A principal is an organization, an organizational unit, an account, an
//!   IAM role or user, or a service (`type` in both packages'
//!   `definition.yaml`). One that is none of these is a misfit, and so is one
//!   with a comma in it, which IAM allows in names: the provider splits the id
//!   of an association at its commas (`flex.go:255-281`) and wants two parts.
//!   The share is still adopted, without it, and only that association is a
//!   misfit: associations are resources of their own, nothing stated about the
//!   share is wrong, and observing a share never touches an association that
//!   is not stated. Leaving the whole share out would say less and be no more
//!   exact.
//! - A share's permissions are not stated: the provider keeps the ones the
//!   share has when none is given (`permission_arns` is optional and
//!   computed in the Terraform provider), so they are not read either.
//! - The Foundation writes the names of pools, shares, and a share's
//!   resources and principals without quotes in places (its status, the
//!   share it renders). A name such as `10` or `no` would be read back as a
//!   number or a boolean, so every name made here starts with a letter.
//! - The name of a rendered share, `<foundation>-<name>`, is also a label
//!   value, so the two together must fit in 63 characters.
//! - The Foundation's IPAM XR is `<foundation>-ipam`
//!   (`300-ipam.yaml.gotmpl:21`); no other IPAM takes that name. What an IPAM
//!   XR renders is named `<name>-<pool>`, `<name>-scope-<scope>`: two IPAMs
//!   called `a` and `a-b`, with pools `b-c` and `c`, would still clash. That
//!   is not looked for.
//!
//! Assumptions about AWS:
//! - `describe-ipams` lists an IPAM in its home region, and its scopes and
//!   pools are listed there too. Anything listed elsewhere is skipped by
//!   `IpamRegion`, and every id is taken once.
//! - A pool shared through RAM is also listed in the accounts it is shared
//!   with, with the owner's `OwnerId`. Only what the listing account owns is
//!   kept, so a pool is counted once, in its owner account. Pools are only
//!   read where an IPAM is owned, so a pool shared from an account outside
//!   the scan is not seen at all.
//! - A pool without a locale has `Locale` "None".
//! - `get-ipam-pool-cidrs` also lists CIDRs that are no longer provisioned.
//! - Tags AWS sets itself (`aws:` keys) are not part of what a provider
//!   compares or may write, so they are left out of the stated tags.
//! - `get-resource-shares --resource-owner SELF` lists a share in the region
//!   it was made in, with its tags (`key`/`value`, lowercase). A share with a
//!   `featureSet` other than `STANDARD` was made by AWS from a resource
//!   policy and cannot be managed as a share.
//! - Associations that were removed stay listed for a while with a status
//!   other than `ASSOCIATED`; only `ASSOCIATED` ones are live. So is a
//!   principal in `ASSOCIATING`, an account outside the organization that has
//!   not accepted yet: the provider finds it too (`principal_association.go:
//!   204-224` takes only `DISASSOCIATED` for gone).
//! - `describe-ipams` gives `Tier` and `EnablePrivateGua`, and
//!   `describe-ipam-pools` gives `SourceResource` (`ResourceId`,
//!   `ResourceType`, `ResourceRegion`, `ResourceOwner`) for a planning pool
//!   and `PubliclyAdvertisable` for a public IPv6 one (CLI reference). A tier
//!   the answer does not give is not stated.
//! - A principal that is an account is its 12-digit id; an organization or
//!   an organizational unit is an `organizations` ARN, a role or a user an
//!   `iam` one, and a service its name under `amazonaws.com`. The account and
//!   region a share limits a service to (`sources`) are not read: the
//!   provider's association does not have them.
//!
//! What would break this: an IPAM whose pools are listed in a region other
//! than its home region (they would not be read, and the IPAM would look
//! empty). A listed scope or pool that names no IPAM of the listing account
//! is reported under "Could not read" rather than guessed at.

use super::Scope;
use crate::commands::scan::aws::{AwsCall, AwsError, MemoryAws};
use crate::commands::scan::core::{
    dns_label, observe_only, Ctx, Manifest, MapCtx, Names, Resource,
};
use crate::commands::scan::synth::DEMO_REGIONS;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

pub const SCANNED: bool = true;

pub const OPERATIONS: &[(&str, &str)] = &[
    ("ec2", "describe-ipams"),
    ("ec2", "describe-ipam-scopes"),
    ("ec2", "describe-ipam-pools"),
    ("ec2", "get-ipam-pool-cidrs"),
    ("ram", "get-resource-shares"),
    ("ram", "get-resource-share-associations"),
];

const IPAM_SERVICE_PRINCIPAL: &str = "ipam.amazonaws.com";

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Inventory {
    /// Each IPAM once, as its owner account sees it in its home region.
    pub ipams: Vec<Ipam>,
    /// RAM resource shares owned by the scanned accounts.
    pub shares: Vec<Share>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Ipam {
    pub id: String,
    pub arn: String,
    pub account: String,
    /// Home region.
    pub region: String,
    pub description: String,
    pub state: String,
    /// Sorted.
    pub operating_regions: Vec<String>,
    pub private_default_scope_id: String,
    pub public_default_scope_id: String,
    /// "free" or "advanced"; empty when the answer did not say.
    #[serde(default)]
    pub tier: String,
    /// `None` when the answer did not say, as for the pools' flag below.
    #[serde(default)]
    pub enable_private_gua: Option<bool>,
    pub tags: BTreeMap<String, String>,
    /// Every scope, the two default ones included.
    pub scopes: Vec<IpamScope>,
    /// `None` when the pools could not be read.
    pub pools: Option<Vec<Pool>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IpamScope {
    pub id: String,
    /// `arn:aws:ec2::<account>:ipam-scope/<id>`, as AWS gave it.
    #[serde(default)]
    pub arn: String,
    pub description: String,
    pub state: String,
    pub tags: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Pool {
    pub id: String,
    /// `arn:aws:ec2::<account>:ipam-pool/<id>`, as AWS gave it.
    #[serde(default)]
    pub arn: String,
    pub scope_id: String,
    /// "public" or "private".
    pub scope_type: String,
    pub source_pool_id: Option<String>,
    /// "ipv4" or "ipv6".
    pub address_family: String,
    pub locale: Option<String>,
    pub description: String,
    pub state: String,
    pub auto_import: bool,
    pub public_ip_source: Option<String>,
    pub aws_service: Option<String>,
    #[serde(default)]
    pub publicly_advertisable: Option<bool>,
    /// Set for a resource planning pool: the VPC whose range it holds, for
    /// the subnets of that VPC to take theirs from.
    #[serde(default)]
    pub source_resource: Option<SourceResource>,
    pub allocation_default_netmask_length: Option<u64>,
    pub allocation_min_netmask_length: Option<u64>,
    pub allocation_max_netmask_length: Option<u64>,
    pub allocation_resource_tags: BTreeMap<String, String>,
    pub tags: BTreeMap<String, String>,
    /// Sorted, each CIDR once. `None` when they could not be read.
    pub cidrs: Option<Vec<PoolCidr>>,
}

impl Pool {
    /// The CIDRs in the pool now. Empty also when they could not be read.
    pub fn provisioned(&self) -> Vec<&str> {
        let cidrs = self.cidrs.iter().flatten();
        cidrs
            .filter(|cidr| cidr.state == "provisioned")
            .map(|cidr| cidr.cidr.as_str())
            .collect()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SourceResource {
    pub id: String,
    /// "vpc", the only kind there is.
    pub kind: String,
    pub region: String,
    /// The account it is in.
    pub owner: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PoolCidr {
    pub cidr: String,
    /// "provisioned" when the CIDR is in the pool now.
    pub state: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Share {
    pub arn: String,
    pub name: String,
    pub account: String,
    pub region: String,
    pub status: String,
    /// "STANDARD" for a share someone made; empty when the answer did not say.
    pub feature_set: String,
    pub allow_external_principals: bool,
    pub tags: BTreeMap<String, String>,
    /// ARNs of the resources associated now, sorted. `None` when they could
    /// not be read.
    pub resources: Option<Vec<String>>,
    /// What the share is shared with now, sorted: account ids (one that was
    /// invited and has not answered yet too), and ARNs of organizations,
    /// organizational units, IAM roles and users, and service principals.
    /// `None` when they could not be read.
    pub principals: Option<Vec<String>>,
}

fn text(value: &Value, key: &str) -> String {
    value[key].as_str().unwrap_or_default().to_string()
}

fn optional(value: &Value, key: &str) -> Option<String> {
    value[key]
        .as_str()
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

fn items<'v>(answer: &'v Option<Value>, key: &str) -> &'v [Value] {
    answer
        .as_ref()
        .and_then(|answer| answer[key].as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

/// Tag lists, `[{ "Key": .., "Value": .. }]` from EC2 and
/// `[{ "key": .., "value": .. }]` from RAM, without the tags AWS sets itself
/// (`aws:cloudformation:...`), which no provider compares or writes.
fn tags(value: &Value, list: &str) -> BTreeMap<String, String> {
    let field = |tag: &Value, upper: &str, lower: &str| {
        tag[upper]
            .as_str()
            .or(tag[lower].as_str())
            .unwrap_or_default()
            .to_string()
    };
    value[list]
        .as_array()
        .into_iter()
        .flatten()
        .map(|tag| (field(tag, "Key", "key"), field(tag, "Value", "value")))
        .filter(|(key, _)| !key.starts_with("aws:"))
        .collect()
}

/// True for what `account` owns and manages from `region`. A missing key
/// counts as a match: the answer came from that account and region.
fn owned_here(item: &Value, account: &str, region: &str) -> bool {
    item["OwnerId"]
        .as_str()
        .is_none_or(|owner| owner == account)
        && item["IpamRegion"]
            .as_str()
            .is_none_or(|home| home == region)
}

/// An answer the scan could not make sense of is reported like a failed read.
fn odd(ctx: &Ctx, call: &AwsCall, what: &str) {
    ctx.note_unread(call, &AwsError::new("UnexpectedAnswer", what));
}

fn describe_ipams(account: &str, region: &str) -> AwsCall {
    AwsCall::new("ec2", "describe-ipams")
        .account(account)
        .region(region)
}

pub fn collect(ctx: &Ctx, scope: &Scope) -> Inventory {
    // Side by side for every account and region: which IPAMs are listed
    // there, and the shares. What an IPAM holds is read afterwards, one
    // account and region after the other, because an id that was seen once
    // is not taken again. `rest` keeps the place of those reads in the unread
    // list: after the IPAMs, before the shares.
    let read = ctx.for_each_region(scope.accounts(), |ctx, account, region| {
        let ipams = ctx.read(describe_ipams(account, region));
        let rest = ctx.fork();
        let mut shares = Vec::new();
        collect_shares(ctx, account, region, &mut shares);
        (account.to_string(), region.to_string(), ipams, rest, shares)
    });
    let mut inventory = Inventory::default();
    let mut seen = BTreeSet::new();
    for (account, region, ipams, rest, shares) in read {
        collect_ipams(
            &rest,
            &account,
            &region,
            ipams,
            &mut seen,
            &mut inventory.ipams,
        );
        inventory.shares.extend(shares);
    }
    inventory
}

/// `answer` is what `describe-ipams` said in `account` and `region`.
fn collect_ipams(
    ctx: &Ctx,
    account: &str,
    region: &str,
    answer: Option<Value>,
    seen: &mut BTreeSet<String>,
    into: &mut Vec<Ipam>,
) {
    let at = |operation: &str| {
        AwsCall::new("ec2", operation)
            .account(account)
            .region(region)
    };

    let call = describe_ipams(account, region);
    let mut ipams = Vec::new();
    for item in items(&answer, "Ipams") {
        if !owned_here(item, account, region) {
            continue;
        }
        let (id, arn) = (text(item, "IpamId"), text(item, "IpamArn"));
        if id.is_empty() || arn.is_empty() {
            odd(ctx, &call, "an IPAM without an id or ARN");
        } else if seen.insert(id.clone()) {
            let mut operating_regions: Vec<String> = item["OperatingRegions"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|region| text(region, "RegionName"))
                .collect();
            operating_regions.sort();
            ipams.push(Ipam {
                id,
                arn,
                account: account.to_string(),
                region: region.to_string(),
                description: text(item, "Description"),
                state: text(item, "State"),
                operating_regions,
                private_default_scope_id: text(item, "PrivateDefaultScopeId"),
                public_default_scope_id: text(item, "PublicDefaultScopeId"),
                tier: text(item, "Tier"),
                enable_private_gua: item["EnablePrivateGua"].as_bool(),
                tags: tags(item, "Tags"),
                scopes: Vec::new(),
                pools: None,
            });
        }
    }
    // Scopes and pools are only read where an IPAM is owned.
    if ipams.is_empty() {
        return;
    }

    let call = at("describe-ipam-scopes");
    let answer = ctx.read(call.clone());
    for item in items(&answer, "IpamScopes") {
        if !owned_here(item, account, region) {
            continue;
        }
        let id = text(item, "IpamScopeId");
        match ipams
            .iter_mut()
            .find(|ipam| ipam.arn == text(item, "IpamArn"))
        {
            Some(ipam) if !id.is_empty() => {
                if seen.insert(id.clone()) {
                    ipam.scopes.push(IpamScope {
                        id,
                        arn: text(item, "IpamScopeArn"),
                        description: text(item, "Description"),
                        state: text(item, "State"),
                        tags: tags(item, "Tags"),
                    });
                }
            }
            _ => odd(
                ctx,
                &call,
                "a scope without an id, or of an IPAM that was not listed",
            ),
        }
    }

    let call = at("describe-ipam-pools");
    let answer = ctx.read(call.clone());
    if answer.is_some() {
        for ipam in &mut ipams {
            ipam.pools = Some(Vec::new());
        }
    }
    // Pool id -> the place of the read of its CIDRs in the unread list. The
    // CIDRs are read below, for all the pools side by side.
    let mut cidrs_asked: BTreeMap<String, Ctx> = BTreeMap::new();
    for item in items(&answer, "IpamPools") {
        if !owned_here(item, account, region) {
            continue;
        }
        let id = text(item, "IpamPoolId");
        let pools = ipams
            .iter_mut()
            .find(|ipam| ipam.arn == text(item, "IpamArn"))
            .and_then(|ipam| ipam.pools.as_mut());
        let Some(pools) = pools.filter(|_| !id.is_empty()) else {
            odd(
                ctx,
                &call,
                "a pool without an id, or of an IPAM that was not listed",
            );
            continue;
        };
        if !seen.insert(id.clone()) {
            continue;
        }
        cidrs_asked.insert(id.clone(), ctx.fork());
        pools.push(Pool {
            arn: text(item, "IpamPoolArn"),
            // arn:aws:ec2::<account>:ipam-scope/<scope id>
            scope_id: text(item, "IpamScopeArn")
                .rsplit_once('/')
                .map(|(_, id)| id.to_string())
                .unwrap_or_default(),
            scope_type: text(item, "IpamScopeType"),
            source_pool_id: optional(item, "SourceIpamPoolId"),
            address_family: text(item, "AddressFamily"),
            locale: optional(item, "Locale").filter(|locale| locale != "None"),
            description: text(item, "Description"),
            state: text(item, "State"),
            auto_import: item["AutoImport"].as_bool().unwrap_or(false),
            public_ip_source: optional(item, "PublicIpSource"),
            aws_service: optional(item, "AwsService"),
            publicly_advertisable: item["PubliclyAdvertisable"].as_bool(),
            source_resource: item["SourceResource"].is_object().then(|| {
                let source = &item["SourceResource"];
                SourceResource {
                    id: text(source, "ResourceId"),
                    kind: text(source, "ResourceType"),
                    region: text(source, "ResourceRegion"),
                    owner: text(source, "ResourceOwner"),
                }
            }),
            allocation_default_netmask_length: item["AllocationDefaultNetmaskLength"].as_u64(),
            allocation_min_netmask_length: item["AllocationMinNetmaskLength"].as_u64(),
            allocation_max_netmask_length: item["AllocationMaxNetmaskLength"].as_u64(),
            allocation_resource_tags: tags(item, "AllocationResourceTags"),
            tags: tags(item, "Tags"),
            cidrs: None,
            id,
        });
    }
    let pools = ipams
        .iter_mut()
        .flat_map(|ipam| ipam.pools.iter_mut().flatten())
        .filter_map(|pool| Some((cidrs_asked.remove(&pool.id)?, pool)))
        .collect();
    ctx.for_each_placed(pools, |ctx, pool| {
        // A CIDR that was removed and added again is listed twice. Keep each
        // once, and the entry that is in the pool now over an older one.
        pool.cidrs = ctx
            .read(at("get-ipam-pool-cidrs").arg("--ipam-pool-id", &pool.id))
            .map(|answer| {
                let mut cidrs: BTreeMap<String, String> = BTreeMap::new();
                for cidr in items(&Some(answer), "IpamPoolCidrs") {
                    let (cidr, state) = (text(cidr, "Cidr"), text(cidr, "State"));
                    // A CIDR still being picked by length has no value yet.
                    if cidr.is_empty() {
                        continue;
                    }
                    if state == "provisioned" || !cidrs.contains_key(&cidr) {
                        cidrs.insert(cidr, state);
                    }
                }
                cidrs
                    .into_iter()
                    .map(|(cidr, state)| PoolCidr { cidr, state })
                    .collect()
            });
    });

    into.extend(ipams);
}

fn collect_shares(ctx: &Ctx, account: &str, region: &str, into: &mut Vec<Share>) {
    let at = |operation: &str| {
        AwsCall::new("ram", operation)
            .account(account)
            .region(region)
    };

    let call = at("get-resource-shares").arg("--resource-owner", "SELF");
    let answer = ctx.read(call.clone());
    let mut shares = Vec::new();
    for item in items(&answer, "resourceShares") {
        let arn = text(item, "resourceShareArn");
        if arn.is_empty() {
            odd(ctx, &call, "a resource share without an ARN");
            continue;
        }
        shares.push(Share {
            arn,
            name: text(item, "name"),
            account: account.to_string(),
            region: region.to_string(),
            status: text(item, "status"),
            feature_set: text(item, "featureSet"),
            allow_external_principals: item["allowExternalPrincipals"].as_bool().unwrap_or(false),
            tags: tags(item, "tags"),
            resources: None,
            principals: None,
        });
    }
    if shares.is_empty() {
        return;
    }

    for kind in ["RESOURCE", "PRINCIPAL"] {
        fn list<'s>(share: &'s mut Share, kind: &str) -> &'s mut Option<Vec<String>> {
            if kind == "RESOURCE" {
                &mut share.resources
            } else {
                &mut share.principals
            }
        }
        let call = at("get-resource-share-associations").arg("--association-type", kind);
        let answer = ctx.read(call.clone());
        if answer.is_none() {
            continue;
        }
        for share in &mut shares {
            *list(share, kind) = Some(Vec::new());
        }
        for item in items(&answer, "resourceShareAssociations") {
            // Associations that were removed stay listed for a while. An
            // invited account is a principal before it accepts.
            let pending = kind == "PRINCIPAL" && item["status"] == "ASSOCIATING";
            if item["status"] != "ASSOCIATED" && !pending {
                continue;
            }
            let entity = text(item, "associatedEntity");
            if entity.is_empty() {
                odd(
                    ctx,
                    &call,
                    "an association that does not say what it associates",
                );
                continue;
            }
            if let Some(share) = shares
                .iter_mut()
                .find(|share| share.arn == text(item, "resourceShareArn"))
            {
                list(share, kind).get_or_insert_default().push(entity);
            }
        }
        for share in &mut shares {
            if let Some(entities) = list(share, kind) {
                entities.sort();
                entities.dedup();
            }
        }
    }
    into.extend(shares);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    Ipv4,
    Ula,
    Gua,
}

impl Family {
    /// Where the family's pools live under `spec.ipam.pools`.
    fn path(self) -> &'static str {
        match self {
            Family::Ipv4 => "ipv4",
            Family::Ula => "ipv6.ula",
            Family::Gua => "ipv6.gua",
        }
    }
}

/// A pool that fits: its entry for the spec, still without a name. It states
/// every CIDR provisioned in the pool.
struct Fit {
    family: Family,
    entry: Map<String, Value>,
}

/// Words YAML reads as a boolean or as nothing when they stand unquoted.
const YAML_WORDS: &[&str] = &["y", "yes", "n", "no", "on", "off", "true", "false", "null"];

/// Names `id` after `text`, or after `kind` and its id when `text` holds
/// nothing usable. The name starts with a letter and is not a YAML word, so
/// it stays text where a template writes it without quotes.
fn name(names: &mut Names, id: &str, text: &str, kind: &str) -> String {
    let preferred = match dns_label(text) {
        Some(label)
            if label.starts_with(|ch: char| ch.is_ascii_lowercase())
                && !YAML_WORDS.contains(&label.as_str()) =>
        {
            label
        }
        Some(label) => format!("{kind}-{label}"),
        None => String::new(),
    };
    names.assign(id, &preferred, kind)
}

fn name_tag(tags: &BTreeMap<String, String>) -> &str {
    tags.get("Name").map_or("", String::as_str)
}

/// A resource of `ipam`'s account and home region, named after its Name tag.
fn tagged(kind: &str, id: &str, ipam: &Ipam, tags: &BTreeMap<String, String>) -> Resource {
    let resource = Resource::new(kind, id)
        .in_account(&ipam.account)
        .in_region(&ipam.region);
    match tags.get("Name") {
        Some(name) => resource.named(name),
        None => resource,
    }
}

// The identities below are the ledger's, and the plan check's too
// (`verify/live/ipam.rs`): a rendered import is tied to a ledger entry by
// naming the same resource.

pub(crate) fn ipam_resource(ipam: &Ipam) -> Resource {
    tagged("ec2:ipam", &ipam.id, ipam, &ipam.tags)
}

pub(crate) fn scope_resource(ipam: &Ipam, scope: &IpamScope) -> Resource {
    tagged("ec2:ipam-scope", &scope.id, ipam, &scope.tags)
}

pub(crate) fn pool_resource(ipam: &Ipam, pool: &Pool) -> Resource {
    tagged("ec2:ipam-pool", &pool.id, ipam, &pool.tags)
}

pub(crate) fn cidr_resource(ipam: &Ipam, pool: &Pool, cidr: &str) -> Resource {
    Resource::new("ec2:ipam-pool-cidr", &cidr_id(cidr, pool))
        .in_account(&ipam.account)
        .in_region(&ipam.region)
}

pub(crate) fn share_resource(share: &Share) -> Resource {
    Resource::new("ram:resource-share", &share.arn)
        .named(&share.name)
        .in_account(&share.account)
        .in_region(&share.region)
}

/// A resource or principal associated with `share`; `kind` is
/// `ram:resource-association` or `ram:principal-association`. The id is the
/// provider's: `<share ARN>,<resource ARN or principal>`.
pub(crate) fn association_resource(share: &Share, kind: &str, entity: &str) -> Resource {
    Resource::new(kind, &format!("{},{entity}", share.arn))
        .in_account(&share.account)
        .in_region(&share.region)
}

const DEFAULT_SCOPE: &str =
    "built-in default scope: it comes with its IPAM and is not a resource of its own";

fn is_default_scope(ipam: &Ipam, scope: &IpamScope) -> bool {
    scope.id == ipam.private_default_scope_id || scope.id == ipam.public_default_scope_id
}

/// The allocation rules a pool has: short name in a spec's
/// `allocations.netmaskLength`, provider field, length.
fn allocation_rules(pool: &Pool) -> Vec<(&'static str, &'static str, u64)> {
    [
        (
            "default",
            "allocationDefaultNetmaskLength",
            pool.allocation_default_netmask_length,
        ),
        (
            "min",
            "allocationMinNetmaskLength",
            pool.allocation_min_netmask_length,
        ),
        (
            "max",
            "allocationMaxNetmaskLength",
            pool.allocation_max_netmask_length,
        ),
    ]
    .into_iter()
    .filter_map(|(short, long, length)| Some((short, long, length?)))
    .collect()
}

/// What a pool states through `forProvider` whichever package renders it:
/// its live tags and description in place of the template's, and what the
/// provider would plan to undo, or to replace the pool for, if it went
/// unsaid. None of these is computed (`vpc_ipam_pool.go:75-90`, `:122-139`).
fn own_settings(pool: &Pool) -> Map<String, Value> {
    let mut settings = Map::new();
    settings.insert("description".to_string(), json!(pool.description));
    settings.insert("tags".to_string(), json!(pool.tags));
    if pool.auto_import {
        settings.insert("autoImport".to_string(), json!(true));
    }
    if !pool.allocation_resource_tags.is_empty() {
        settings.insert(
            "allocationResourceTags".to_string(),
            json!(pool.allocation_resource_tags),
        );
    }
    if pool.publicly_advertisable == Some(true) {
        settings.insert("publiclyAdvertisable".to_string(), json!(true));
    }
    if let Some(source) = &pool.public_ip_source {
        settings.insert("publicIpSource".to_string(), json!(source));
    }
    if let Some(service) = &pool.aws_service {
        settings.insert("awsService".to_string(), json!(service));
    }
    settings
}

/// The provider's id of a CIDR in a pool, `<cidr>_<pool id>`.
fn cidr_id(cidr: &str, pool: &Pool) -> String {
    format!("{cidr}_{}", pool.id)
}

/// What a Network says of a resource planning pool it holds itself, under
/// `ipam.resourcePlanning.<family>`; `cidr` is the VPC's range in it.
/// `network/planning.rs` decides which pools those are, and what the package
/// fills in for them.
pub(crate) fn planning_entry(pool: &Pool, cidr: &str) -> Value {
    let mut settings = own_settings(pool);
    settings.extend(
        allocation_rules(pool)
            .into_iter()
            .map(|(_, long, length)| (long.to_string(), json!(length))),
    );
    let mut entry = json!({
        "enabled": true,
        "scopeId": pool.scope_id,
        "externalName": pool.id,
        "cidrExternalName": cidr_id(cidr, pool),
    });
    // The package has a field for it in IPv6 planning only.
    if pool.address_family == "ipv6" {
        if let Some(source) = settings.remove("publicIpSource") {
            entry["publicIpSource"] = source;
        }
    }
    entry["forProvider"] = Value::Object(settings);
    entry
}

/// The spec entry of `pool`, or why the IPAM package cannot hold it.
/// `parent` is the spec name of its source pool, `scopes` the spec names of
/// the custom scopes in the spec, by scope id.
fn fit(
    ipam: &Ipam,
    pool: &Pool,
    parent: Option<&str>,
    scopes: &BTreeMap<String, String>,
) -> Result<Fit, String> {
    if pool.state.starts_with("delete") {
        return Err(format!("is being deleted (state {})", pool.state));
    }
    if pool.cidrs.is_none() {
        return Err("its CIDRs could not be read (see \"Could not read\")".to_string());
    }
    // An IPAM has exactly one public scope; every other scope is private.
    let public = pool.scope_type == "public" || pool.scope_id == ipam.public_default_scope_id;
    let family = match (pool.address_family.as_str(), public) {
        ("ipv4", _) => Family::Ipv4,
        ("ipv6", false) => Family::Ula,
        ("ipv6", true) => Family::Gua,
        (other, _) => {
            return Err(format!(
                "its address family is \"{other}\", which the IPAM package does not know"
            ))
        }
    };

    let mut entry = Map::new();
    // Replaces what the template would write into forProvider.
    let mut overrides = Map::new();
    entry.insert("externalName".to_string(), json!(pool.id));
    entry.insert("managementPolicies".to_string(), observe_only());
    match parent {
        // A child pool takes its scope from its parent.
        Some(parent) => {
            entry.insert("sourcePoolRef".to_string(), json!(parent));
        }
        None => {
            let default_scope = match family {
                Family::Gua => &ipam.public_default_scope_id,
                Family::Ipv4 | Family::Ula => &ipam.private_default_scope_id,
            };
            if pool.scope_id.is_empty() {
                return Err("its scope could not be read".to_string());
            }
            match scopes.get(&pool.scope_id) {
                _ if &pool.scope_id == default_scope => {}
                // Public IPv6 pools take no `scopeRef`: they are in the public scope.
                Some(scope) if family != Family::Gua => {
                    entry.insert("scopeRef".to_string(), json!(scope));
                }
                _ => {
                    overrides.insert("ipamScopeId".to_string(), json!(pool.scope_id));
                }
            }
        }
    }
    if let Some(locale) = &pool.locale {
        entry.insert("locale".to_string(), json!(locale));
    }

    match pool.provisioned().split_first() {
        Some((first, further)) => {
            entry.insert("cidr".to_string(), json!(first));
            entry.insert("cidrExternalName".to_string(), json!(cidr_id(first, pool)));
            if !further.is_empty() {
                let mut names = Names::default();
                let further = further
                    .iter()
                    .map(|cidr| json!({ "name": names.assign(cidr, cidr, "cidr"), "cidr": cidr, "externalName": cidr_id(cidr, pool) }));
                entry.insert("additionalCidrs".to_string(), further.collect());
            }
        }
        // The package gives this kind of pool, and no other, a CIDR unasked.
        None if family == Family::Gua && parent.is_none() => {
            entry.insert("provisionCidr".to_string(), json!(false));
        }
        None => {}
    }

    if family == Family::Gua {
        // The package sets both on such a pool, whatever the spec says. What
        // their fields cannot say goes over that: "" is unset.
        match pool.public_ip_source.as_deref() {
            Some(source @ ("amazon" | "byoip")) => {
                entry.insert("publicIpSource".to_string(), json!(source))
            }
            other => overrides.insert(
                "publicIpSource".to_string(),
                json!(other.unwrap_or_default()),
            ),
        };
        match &pool.aws_service {
            Some(service) => entry.insert("awsService".to_string(), json!(service)),
            None => overrides.insert("awsService".to_string(), json!("")),
        };
    }

    // Allocation rules go in the typed field when it can state exactly them.
    // The typed field has a range per family, and for public IPv6 it fills in
    // a default length of 56 as soon as any rule is given.
    let range = match family {
        Family::Ipv4 => 8..=32,
        Family::Ula => 9..=128,
        Family::Gua => 44..=60,
    };
    let rules = allocation_rules(pool);
    let typed = rules.iter().all(|(_, _, length)| range.contains(length))
        && (family != Family::Gua || pool.allocation_default_netmask_length.is_some());
    if typed && !rules.is_empty() {
        let lengths: Map<String, Value> = rules
            .iter()
            .map(|(short, _, length)| (short.to_string(), json!(length)))
            .collect();
        entry.insert(
            "allocations".to_string(),
            json!({ "netmaskLength": lengths }),
        );
    } else {
        overrides.extend(
            rules
                .iter()
                .map(|(_, long, length)| (long.to_string(), json!(length))),
        );
    }

    let mut settings = own_settings(pool);
    if family == Family::Gua {
        // Said above.
        settings.remove("publicIpSource");
        settings.remove("awsService");
    }
    overrides.extend(settings);
    // A planning pool its Network does not hold: a child pool like any other,
    // that says which VPC it was made from.
    if let Some(source) = &pool.source_resource {
        overrides.insert(
            "sourceResource".to_string(),
            json!({
                "resourceId": source.id,
                "resourceOwner": source.owner,
                "resourceRegion": source.region,
                "resourceType": source.kind,
            }),
        );
    }
    entry.insert("forProvider".to_string(), Value::Object(overrides));

    Ok(Fit { family, entry })
}

/// Accounts for the CIDRs of `pool`. `adopted` is the CIDRs a spec states, the
/// XR it is in and where in it; every other provisioned CIDR is a misfit for
/// `reason`.
fn cidr_entries(
    out: &mut MapCtx,
    ipam: &Ipam,
    pool: &Pool,
    adopted: Option<(&[&str], &str, &str)>,
    reason: &str,
) {
    for cidr in pool.cidrs.iter().flatten() {
        let resource = cidr_resource(ipam, pool, &cidr.cidr);
        match adopted {
            _ if cidr.state != "provisioned" => out.ledger.out_of_scope(
                resource,
                format!("not in the pool now (state {})", cidr.state),
            ),
            Some((stated, xr, path)) if stated.contains(&cidr.cidr.as_str()) => {
                out.ledger.adopted(resource, xr, path)
            }
            _ => out.ledger.misfit(resource, reason),
        }
    }
}

/// Accounts for a resource planning pool a Network holds, and for its CIDR
/// (`cidr`, the only one in it): `xr` is that Network or the Foundation it is
/// in, `path` where in its spec.
pub(crate) fn enter_planning(
    out: &mut MapCtx,
    ipam: &Ipam,
    pool: &Pool,
    cidr: &str,
    xr: &str,
    path: &str,
) {
    out.ledger.adopted(
        pool_resource(ipam, pool),
        xr,
        &format!("{path}.externalName"),
    );
    cidr_entries(
        out,
        ipam,
        pool,
        Some((&[cidr], xr, &format!("{path}.cidrExternalName"))),
        "",
    );
}

/// Accounts for an IPAM that is left out, and for everything in it. The
/// planning pools among `planned` are not in it: a Network holds them.
fn reject(out: &mut MapCtx, ipam: &Ipam, planned: &BTreeSet<String>, reason: &str) {
    out.ledger.misfit(ipam_resource(ipam), reason);
    let inherited = format!("its IPAM {} is not adopted", ipam.id);
    for scope in &ipam.scopes {
        if is_default_scope(ipam, scope) {
            out.ledger
                .out_of_scope(scope_resource(ipam, scope), DEFAULT_SCOPE);
        } else {
            out.ledger
                .misfit(scope_resource(ipam, scope), inherited.as_str());
        }
    }
    for pool in ipam
        .pools
        .iter()
        .flatten()
        .filter(|pool| !planned.contains(&pool.id))
    {
        out.ledger
            .misfit(pool_resource(ipam, pool), inherited.as_str());
        cidr_entries(out, ipam, pool, None, &inherited);
    }
}

/// Appends the pools below `parent`, each followed by its own children.
/// Starts from the top-level pools, so a pool whose parent is missing (or
/// that is its own ancestor) is never reached, and nothing loops.
fn descend<'p>(parent: Option<&str>, pools: &[&'p Pool], ordered: &mut Vec<&'p Pool>) {
    for pool in pools
        .iter()
        .filter(|pool| pool.source_pool_id.as_deref() == parent)
    {
        ordered.push(pool);
        descend(Some(&pool.id), pools, ordered);
    }
}

/// Accounts for the scopes of an IPAM written into `xr` under `root`. Returns
/// the entries for its `scopes`, and the spec name of each scope in them by
/// scope id.
fn adopt_scopes(
    out: &mut MapCtx,
    ipam: &Ipam,
    xr: &str,
    root: &str,
) -> (Vec<Value>, BTreeMap<String, String>) {
    // By name, then id, so the same scopes always get the same names.
    let mut sorted: Vec<&IpamScope> = ipam.scopes.iter().collect();
    sorted.sort_by_key(|scope| (dns_label(name_tag(&scope.tags)), scope.id.clone()));
    let mut names = Names::default();
    let (mut entries, mut refs) = (Vec::new(), BTreeMap::new());
    for scope in sorted {
        let resource = scope_resource(ipam, scope);
        if is_default_scope(ipam, scope) {
            out.ledger.out_of_scope(resource, DEFAULT_SCOPE);
        } else if scope.state.starts_with("delete") {
            out.ledger.misfit(
                resource,
                format!("is being deleted (state {})", scope.state),
            );
        } else {
            let name = name(&mut names, &scope.id, name_tag(&scope.tags), "scope");
            out.ledger.adopted(resource, xr, &format!("{root}.scopes"));
            entries.push(json!({
                "name": name,
                "externalName": scope.id,
                "forProvider": { "description": scope.description, "tags": scope.tags },
            }));
            refs.insert(scope.id.clone(), name);
        }
    }
    (entries, refs)
}

/// The spec of `ipam`, all of it but how to reach its account, and the
/// accounts of everything in it: adopted by `xr`, at or under `root`
/// (`spec.ipam` of the Foundation, `spec` of an IPAM of its own). `None` when
/// it is left out. The pools among `planned` a Network holds, and enters.
fn adopt(
    out: &mut MapCtx,
    ipam: &Ipam,
    planned: &BTreeSet<String>,
    xr: &str,
    root: &str,
) -> Option<Value> {
    let Some(pools) = &ipam.pools else {
        reject(
            out,
            ipam,
            planned,
            "its pools could not be read (see \"Could not read\")",
        );
        return None;
    };
    out.ledger.adopted(ipam_resource(ipam), xr, root);
    let (scopes, scope_refs) = adopt_scopes(out, ipam, xr, root);

    // Parents before children; siblings by name, then id. Names are given in
    // this order, so the same pools always get the same names.
    let mut sorted: Vec<&Pool> = pools
        .iter()
        .filter(|pool| !planned.contains(&pool.id))
        .collect();
    sorted.sort_by_key(|pool| (dns_label(name_tag(&pool.tags)), pool.id.clone()));
    let mut ordered = Vec::new();
    descend(None, &sorted, &mut ordered);

    let mut names = Names::default();
    // One list per family, in the order the families are declared.
    let mut lists: [Vec<Value>; 3] = Default::default();
    for pool in &ordered {
        let parent = match &pool.source_pool_id {
            None => Ok(None),
            Some(parent) => names
                .get(parent)
                .map(|name| Some(name.to_string()))
                .ok_or("its parent pool does not fit".to_string()),
        };
        match parent.and_then(|parent| fit(ipam, pool, parent.as_deref(), &scope_refs)) {
            Ok(fit) => {
                let path = format!("{root}.pools.{}", fit.family.path());
                out.ledger.adopted(pool_resource(ipam, pool), xr, &path);
                cidr_entries(out, ipam, pool, Some((&pool.provisioned(), xr, &path)), "");
                let mut entry = Map::new();
                entry.insert(
                    "name".to_string(),
                    json!(name(&mut names, &pool.id, name_tag(&pool.tags), "pool")),
                );
                entry.extend(fit.entry);
                lists[fit.family as usize].push(Value::Object(entry));
            }
            Err(reason) => {
                out.ledger.misfit(pool_resource(ipam, pool), reason);
                cidr_entries(out, ipam, pool, None, "its pool does not fit");
            }
        }
    }
    for pool in sorted {
        if !ordered.iter().any(|reached| reached.id == pool.id) {
            out.ledger.misfit(
                pool_resource(ipam, pool),
                "its parent pool was not found in this IPAM",
            );
            cidr_entries(out, ipam, pool, None, "its pool does not fit");
        }
    }

    let [ipv4, ula, gua] = lists;
    let mut settings = json!({ "description": ipam.description, "tags": ipam.tags });
    // The provider has a default of its own for both, so what is not said is
    // a change planned: `advanced` (vpc_ipam.go:111-116), and `false` (:73-77).
    if !ipam.tier.is_empty() {
        settings["tier"] = json!(ipam.tier);
    }
    if ipam.enable_private_gua == Some(true) {
        settings["enablePrivateGua"] = json!(true);
    }
    let mut spec = json!({
        "externalName": ipam.id,
        "managementPolicies": observe_only(),
        "region": ipam.region,
        "operatingRegions": ipam.operating_regions,
        "forProvider": settings,
    });
    if !scopes.is_empty() {
        spec["scopes"] = Value::Array(scopes);
    }
    if !ipv4.is_empty() {
        spec["pools"]["ipv4"] = Value::Array(ipv4);
    }
    if !ula.is_empty() {
        spec["pools"]["ipv6"]["ula"] = Value::Array(ula);
    }
    if !gua.is_empty() {
        spec["pools"]["ipv6"]["gua"] = Value::Array(gua);
    }
    Some(spec)
}

/// Writes `spec.ipam`, the one IPAM the Foundation holds.
fn write_in_foundation(out: &mut MapCtx, ipam: &Ipam, planned: &BTreeSet<String>) {
    let foundation = out.foundation_ref();
    let Some(mut spec) = adopt(out, ipam, planned, &foundation, "spec.ipam") else {
        return;
    };
    // The Foundation turns its IPAM on when it has pools; one without needs saying.
    if spec.get("pools").is_none() {
        spec["enabled"] = json!(true);
    }
    // A member account is reached through the ProviderConfig the Foundation
    // makes for it; the management account through the Foundation's own.
    if let Some(account) = out.accounts.get(&ipam.account) {
        spec["providerConfigRef"] = json!({ "name": account, "kind": "ProviderConfig" });
    }
    out.foundation.insert("ipam".to_string(), spec);
}

/// Writes an `IPAM` XR of its own, reached through `provider_config`. `names`
/// holds the names of the IPAM XRs in the namespace.
fn write_on_its_own(
    out: &mut MapCtx,
    ipam: &Ipam,
    planned: &BTreeSet<String>,
    names: &mut Names,
    provider_config: &str,
) {
    // Never over 63 characters: it is also a label value.
    let name = name(names, &ipam.id, name_tag(&ipam.tags), "ipam");
    let Some(mut spec) = adopt(out, ipam, planned, &format!("IPAM/{name}"), "spec") else {
        return;
    };
    spec["providerConfigRef"] = json!({ "name": provider_config, "kind": "ProviderConfig" });
    // Filed like the other XRs outside the Foundation: under the account's
    // Foundation name, `management`, or the id of an account that has neither.
    let account = match out.accounts.get(&ipam.account) {
        Some(account) => account.to_string(),
        None if out.management_account.as_deref() == Some(ipam.account.as_str()) => {
            "management".to_string()
        }
        None => ipam.account.clone(),
    };
    out.manifests.push(Manifest {
        path: format!("ipams/{account}/{}/{name}.yaml", ipam.region),
        document: json!({
            "apiVersion": "aws.hops.ops.com.ai/v1alpha1",
            "kind": "IPAM",
            "metadata": { "name": name, "namespace": out.namespace },
            "spec": spec,
        }),
    });
}

/// Pool id -> the name the pool has in `Foundation.spec.ipam.pools`, for every
/// adopted pool. A network allocated from one of these pools refers to it by
/// this name (`poolRef`); a pool that is not here has no name to refer to.
/// Only meaningful after [`map`] has run.
pub fn pool_refs(out: &MapCtx) -> BTreeMap<String, String> {
    let Some(pools) = out.foundation.get("ipam").map(|ipam| &ipam["pools"]) else {
        return BTreeMap::new();
    };
    [&pools["ipv4"], &pools["ipv6"]["ula"], &pools["ipv6"]["gua"]]
        .into_iter()
        .flat_map(|list| list.as_array().into_iter().flatten())
        .filter_map(|pool| {
            Some((
                pool["externalName"].as_str()?.to_string(),
                pool["name"].as_str()?.to_string(),
            ))
        })
        .collect()
}

/// A share's ARNs are written into the Foundation's templates as they are,
/// without quotes: one with white space in it, or a colon at its end, would
/// not be read back as the same text.
fn writable(arn: &str) -> bool {
    !arn.is_empty() && !arn.contains(char::is_whitespace) && !arn.ends_with(':')
}

const UNWRITABLE: &str = "its ARN has white space in it or ends in a colon, and the Foundation cannot write such an ARN into a share";

/// How a shared resource is listed in a share: the name to give it and its
/// entry, still without that name. `None` when it cannot be listed.
fn shared_resource(arn: &str, pools: &BTreeMap<String, String>) -> Option<(String, Value)> {
    if !writable(arn) {
        return None;
    }
    // arn:aws:ec2::<account>:ipam-pool/<pool id>
    Some(
        match arn
            .split_once(":ipam-pool/")
            .and_then(|(_, id)| pools.get(id))
        {
            Some(pool) => (pool.clone(), json!({ "ipamPoolRef": pool })),
            None => (
                arn.rsplit(['/', ':'])
                    .next()
                    .unwrap_or_default()
                    .to_string(),
                json!({ "arn": arn }),
            ),
        },
    )
}

/// How a principal is listed in a share, as [`shared_resource`] does, or why
/// it cannot be.
fn shared_with(out: &MapCtx, principal: &str) -> Result<(String, Value), &'static str> {
    if principal.contains(',') {
        return Err("has a comma in it, and the provider cannot read back an association whose id, `<share ARN>,<principal>`, has a second one. Its share is adopted without it");
    }
    if principal.len() == 12 && principal.bytes().all(|byte| byte.is_ascii_digit()) {
        return Ok(match out.accounts.get(principal) {
            Some(account) => (
                account.to_string(),
                json!({ "type": "account", "accountRef": account }),
            ),
            None => (
                format!("account-{principal}"),
                json!({ "type": "account", "id": principal }),
            ),
        });
    }
    if let Some(service) = service_name(principal) {
        return Ok((
            service.to_string(),
            json!({ "type": "service", "id": principal }),
        ));
    }
    // arn:aws:organizations::<management account>:organization/o-...
    // arn:aws:organizations::<management account>:ou/o-.../ou-...
    // arn:aws:iam::<account>:role/<path/><name>, and the same for a user
    let fields: Vec<&str> = principal.splitn(6, ':').collect();
    let kind = match fields[..] {
        ["arn", _, service, _, _, resource] => {
            match (service, resource.split_once('/').map(|(kind, _)| kind)) {
                ("organizations", Some("organization")) => Some("organization"),
                ("organizations", Some("ou")) => Some("organizationalUnit"),
                ("iam", Some("role")) => Some("iamRole"),
                ("iam", Some("user")) => Some("iamUser"),
                _ => None,
            }
        }
        _ => None,
    };
    let Some(kind) = kind.filter(|_| writable(principal)) else {
        return Err("is not an organization, an organizational unit, an account, an IAM role or user, or a service, and the RAM share package shares with those only. Its share is adopted without it");
    };
    let name = if kind == "organization" {
        kind
    } else {
        principal.rsplit('/').next().unwrap_or_default()
    };
    Ok((name.to_string(), json!({ "type": kind, "arn": principal })))
}

/// `pca-connector-ad` of `pca-connector-ad.amazonaws.com`: what comes before
/// the domain of a service principal. `None` for anything else.
fn service_name(principal: &str) -> Option<&str> {
    let service = principal
        .strip_suffix(".amazonaws.com")
        .or(principal.strip_suffix(".amazonaws.com.cn"))?;
    let plain = |byte: u8| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'.'
    };
    (!service.is_empty() && service.bytes().all(plain)).then_some(service)
}

/// Why `share` is left out of the Foundation: whether that makes it a misfit
/// (rather than out of scope), and the reason. `None` when it can be adopted.
fn left_out(out: &MapCtx, share: &Share) -> Option<(bool, String)> {
    if matches!(share.status.as_str(), "DELETING" | "DELETED") {
        Some((false, format!("share status is {}", share.status)))
    } else if !share.feature_set.is_empty() && share.feature_set != "STANDARD" {
        Some((
            false,
            format!(
                "AWS made it from a resource policy (feature set {}); it is not a share that can be managed on its own",
                share.feature_set
            ),
        ))
    } else if share.status != "ACTIVE" {
        let status = if share.status.is_empty() {
            "not known"
        } else {
            &share.status
        };
        Some((
            true,
            format!("share status is {status}, and only an active share is adopted"),
        ))
    } else if share.resources.is_none() || share.principals.is_none() {
        Some((
            true,
            "what it shares, or with whom, could not be read (see \"Could not read\")".to_string(),
        ))
    } else if out.provider_config_for(&share.account).is_none() {
        Some((
            true,
            "its account is not one of the Foundation's accounts, so the Foundation cannot reach it".to_string(),
        ))
    } else {
        None
    }
}

/// Accounts for the RAM shares and what is associated with each, and writes
/// `spec.ramShares`.
fn map_shares(shares: &[Share], out: &mut MapCtx) {
    const ASSOCIATIONS: [(&str, &str); 2] = [
        ("ram:resource-association", "resources"),
        ("ram:principal-association", "principals"),
    ];
    let foundation = out.foundation_ref();
    let pools = pool_refs(out);
    // The rendered share is named `<foundation>-<name>`, in 63 characters.
    let room = 63usize.saturating_sub(out.name.len() + 1);
    let mut names = Names::default();
    let mut entries = Vec::new();
    for share in shares {
        let resource = share_resource(share);
        let association = |kind: &str, entity: &str| association_resource(share, kind, entity);
        let associated = [
            share.resources.as_deref().unwrap_or_default(),
            share.principals.as_deref().unwrap_or_default(),
        ];

        let mut reason = left_out(out, share);
        let mut share_name = String::new();
        if reason.is_none() {
            let short: String = dns_label(&share.name)
                .unwrap_or_default()
                .chars()
                .take(room)
                .collect();
            share_name = name(&mut names, &share.arn, &short, "share");
            if share_name.len() > room {
                reason = Some((
                    true,
                    format!(
                        "its name is too long: the Foundation's name ({}), a hyphen and the share's name must fit in 63 characters",
                        out.name
                    ),
                ));
            }
        }
        if let Some((misfit, reason)) = reason {
            let inherited = format!("its share {} is not adopted", share.name);
            let entities = ASSOCIATIONS
                .iter()
                .zip(associated)
                .flat_map(|((kind, _), entities)| {
                    entities.iter().map(|entity| association(kind, entity))
                });
            for (resource, reason) in [(resource, reason)]
                .into_iter()
                .chain(entities.map(|entity| (entity, inherited.clone())))
            {
                if misfit {
                    out.ledger.misfit(resource, reason);
                } else {
                    out.ledger.out_of_scope(resource, reason);
                }
            }
            continue;
        }

        out.ledger.adopted(resource, &foundation, "spec.ramShares");
        let mut entry = json!({
            "name": share_name,
            "shareName": share.name,
            "externalName": share.arn,
            "managementPolicies": observe_only(),
            "region": share.region,
            "allowExternalPrincipals": share.allow_external_principals,
            "forProvider": { "tags": share.tags },
        });
        // As for the IPAM: a member account's own ProviderConfig, or the Foundation's.
        if let Some(account) = out.accounts.get(&share.account) {
            entry["providerConfigRef"] = json!({ "name": account, "kind": "ProviderConfig" });
        }
        for ((kind, key), entities) in ASSOCIATIONS.into_iter().zip(associated) {
            // Resources and principals are named apart from each other.
            let mut names = Names::default();
            let mut listed = Vec::new();
            for entity in entities {
                let (fallback, fit) = match key {
                    "resources" => (
                        "resource",
                        shared_resource(entity, &pools).ok_or(UNWRITABLE),
                    ),
                    _ => ("principal", shared_with(out, entity)),
                };
                match fit {
                    Ok((preferred, mut item)) => {
                        item["name"] = json!(name(&mut names, entity, &preferred, fallback));
                        out.ledger.adopted(
                            association(kind, entity),
                            &foundation,
                            &format!("spec.ramShares[{share_name}].{key}"),
                        );
                        listed.push(item);
                    }
                    Err(reason) => out.ledger.misfit(association(kind, entity), reason),
                }
            }
            if !listed.is_empty() {
                entry[key] = Value::Array(listed);
            }
        }
        entries.push(entry);
    }
    if !entries.is_empty() {
        out.foundation
            .insert("ramShares".to_string(), Value::Array(entries));
    }
}

pub fn map(inventory: &super::Inventory, out: &mut MapCtx) {
    let is_admin = |ipam: &Ipam| {
        inventory.organization.delegated_admins.iter().any(|admin| {
            admin.service_principal == IPAM_SERVICE_PRINCIPAL && admin.account_id == ipam.account
        })
    };
    let planned = super::network::planning_pools(inventory, out);
    let mut candidates: Vec<(&Ipam, String)> = Vec::new();
    for ipam in &inventory.ipam.ipams {
        if ipam.state.starts_with("delete") {
            reject(
                out,
                ipam,
                &planned,
                &format!("is being deleted (state {})", ipam.state),
            );
        } else if let Some(provider_config) = out.provider_config_for(&ipam.account) {
            candidates.push((ipam, provider_config));
        } else {
            reject(
                out,
                ipam,
                &planned,
                "its account is not one of the Foundation's accounts, so nothing generated can reach it",
            );
        }
    }
    candidates.sort_by_key(|(ipam, _)| {
        (
            !is_admin(ipam),
            Reverse(ipam.pools.iter().flatten().count()),
            ipam.id.clone(),
        )
    });
    let mut names = Names::default();
    // The IPAM XR the Foundation renders is in the same namespace
    // (`300-ipam.yaml.gotmpl:21` of the Foundation package).
    names.reserve(&format!("{}-ipam", out.name));
    for (index, (ipam, provider_config)) in candidates.into_iter().enumerate() {
        match index {
            0 => write_in_foundation(out, ipam, &planned),
            _ => write_on_its_own(out, ipam, &planned, &mut names, &provider_config),
        }
    }

    map_shares(&inventory.ipam.shares, out);
}

// ---------------------------------------------------------------------------
// Made-up AWS answers, for `--demo` and tests.
// ---------------------------------------------------------------------------

/// Answers "nothing here" to the two reads every account and region gets.
fn quiet(aws: &mut MemoryAws, account: &str, region: &str) {
    aws.answer(
        AwsCall::new("ec2", "describe-ipams")
            .account(account)
            .region(region),
        json!({ "Ipams": [] }),
    );
    aws.answer(
        AwsCall::new("ram", "get-resource-shares")
            .account(account)
            .region(region)
            .arg("--resource-owner", "SELF"),
        json!({ "resourceShares": [] }),
    );
}

/// Copies the keys of `extra` over `base`.
fn with(mut base: Value, extra: Value) -> Value {
    if let (Some(base), Value::Object(extra)) = (base.as_object_mut(), extra) {
        base.extend(extra);
    }
    base
}

fn demo_tags(name: Option<&str>) -> Value {
    Value::Array(
        name.map(|name| json!({ "Key": "Name", "Value": name }))
            .into_iter()
            .collect(),
    )
}

/// An IPAM as `describe-ipams` lists it. Ids are derived from `stem` (16 hex
/// digits): the IPAM ends in 0, its private default scope in 1, its public
/// default scope in 2.
fn demo_ipam(account: &str, region: &str, stem: &str, operating: &[&str]) -> Value {
    json!({
        "OwnerId": account,
        "IpamId": format!("ipam-{stem}0"),
        "IpamArn": format!("arn:aws:ec2::{account}:ipam/ipam-{stem}0"),
        "IpamRegion": region,
        "PublicDefaultScopeId": format!("ipam-scope-{stem}2"),
        "PrivateDefaultScopeId": format!("ipam-scope-{stem}1"),
        "ScopeCount": 2,
        "Description": "",
        "OperatingRegions": operating.iter().map(|region| json!({ "RegionName": region })).collect::<Vec<_>>(),
        "State": "create-complete",
        "Tags": [],
        "DefaultResourceDiscoveryId": format!("ipam-res-disco-{stem}0"),
        "DefaultResourceDiscoveryAssociationId": format!("ipam-res-disco-assoc-{stem}0"),
        "ResourceDiscoveryAssociationCount": 1,
        "Tier": "advanced",
        "EnablePrivateGua": false,
    })
}

/// A scope of `ipam` as `describe-ipam-scopes` lists it.
fn demo_scope(ipam: &Value, id: &str, kind: &str) -> Value {
    let owner = text(ipam, "OwnerId");
    json!({
        "OwnerId": owner,
        "IpamScopeId": id,
        "IpamScopeArn": format!("arn:aws:ec2::{owner}:ipam-scope/{id}"),
        "IpamArn": ipam["IpamArn"],
        "IpamRegion": ipam["IpamRegion"],
        "IpamScopeType": kind,
        "IsDefault": ipam["PrivateDefaultScopeId"] == id || ipam["PublicDefaultScopeId"] == id,
        "PoolCount": 0,
        "State": "create-complete",
        "Tags": [],
    })
}

/// A top-level IPv4 pool in the private default scope of `ipam`, as
/// `describe-ipam-pools` lists it. `extra` replaces or adds keys.
fn demo_pool(ipam: &Value, id: &str, name: Option<&str>, extra: Value) -> Value {
    let owner = text(ipam, "OwnerId");
    with(
        json!({
            "OwnerId": owner,
            "IpamPoolId": id,
            "IpamPoolArn": format!("arn:aws:ec2::{owner}:ipam-pool/{id}"),
            "IpamScopeArn": format!("arn:aws:ec2::{owner}:ipam-scope/{}", text(ipam, "PrivateDefaultScopeId")),
            "IpamScopeType": "private",
            "IpamArn": ipam["IpamArn"],
            "IpamRegion": ipam["IpamRegion"],
            "Locale": "None",
            "PoolDepth": 1,
            "State": "create-complete",
            "AutoImport": false,
            "AddressFamily": "ipv4",
            "Tags": demo_tags(name),
        }),
        extra,
    )
}

fn demo_cidr(cidr: &str, state: &str) -> Value {
    let digest = cidr.bytes().fold(0u128, |digest, byte| {
        digest.wrapping_mul(31).wrapping_add(byte.into())
    });
    json!({ "Cidr": cidr, "State": state, "IpamPoolCidrId": format!("ipam-pool-cidr-{digest:032x}") })
}

/// Answers the reads for one IPAM: itself, its default scopes plus `scopes`,
/// and `pools` with the CIDRs of each. A pool that names another owner is
/// listed (as a shared pool is) but gets no CIDR answer.
fn install(aws: &mut MemoryAws, ipam: &Value, scopes: &[Value], pools: &[(Value, Vec<Value>)]) {
    let (account, region) = (text(ipam, "OwnerId"), text(ipam, "IpamRegion"));
    let at = |operation: &str| {
        AwsCall::new("ec2", operation)
            .account(&account)
            .region(&region)
    };
    aws.answer(at("describe-ipams"), json!({ "Ipams": [ipam] }));
    let mut all_scopes = vec![
        demo_scope(ipam, &text(ipam, "PrivateDefaultScopeId"), "private"),
        demo_scope(ipam, &text(ipam, "PublicDefaultScopeId"), "public"),
    ];
    all_scopes.extend(scopes.iter().cloned());
    aws.answer(
        at("describe-ipam-scopes"),
        json!({ "IpamScopes": all_scopes }),
    );
    aws.answer(
        at("describe-ipam-pools"),
        json!({ "IpamPools": pools.iter().map(|(pool, _)| pool).collect::<Vec<_>>() }),
    );
    for (pool, cidrs) in pools {
        if pool["OwnerId"] == ipam["OwnerId"] {
            aws.answer(
                at("get-ipam-pool-cidrs").arg("--ipam-pool-id", &text(pool, "IpamPoolId")),
                json!({ "IpamPoolCidrs": cidrs }),
            );
            // What a pool gave out is read by the network domain, in the
            // pool's locale; its demo says which of its VPCs hold a range.
            if let Some(locale) = pool["Locale"].as_str().filter(|locale| *locale != "None") {
                let id = text(pool, "IpamPoolId");
                aws.answer(
                    AwsCall::new("ec2", "get-ipam-pool-allocations")
                        .account(&account)
                        .region(locale)
                        .arg("--ipam-pool-id", &id),
                    json!({ "IpamPoolAllocations": super::network::demo_allocations(&id) }),
                );
            }
        }
    }
}

/// A made-up RAM share. A resource or principal that starts with "!" is an
/// association that was removed, one that starts with "?" an account that has
/// not accepted yet.
#[derive(Default)]
struct DemoShare<'a> {
    name: &'a str,
    id: &'a str,
    status: &'a str,
    /// Whether it may be shared outside the organization.
    external: bool,
    /// Empty for a share someone made ("STANDARD").
    feature_set: &'a str,
    tags: &'a [(&'a str, &'a str)],
    resources: &'a [&'a str],
    principals: &'a [&'a str],
}

/// Answers the reads for the RAM shares one account owns in one region.
fn install_shares(aws: &mut MemoryAws, account: &str, region: &str, shares: &[DemoShare]) {
    let at = |operation: &str| {
        AwsCall::new("ram", operation)
            .account(account)
            .region(region)
    };
    let arn = |id: &str| format!("arn:aws:ram:{region}:{account}:resource-share/{id}");
    aws.answer(
        at("get-resource-shares").arg("--resource-owner", "SELF"),
        json!({ "resourceShares": shares.iter().map(|share| json!({
            "resourceShareArn": arn(share.id),
            "name": share.name,
            "owningAccountId": account,
            "allowExternalPrincipals": share.external,
            "status": share.status,
            "tags": share.tags.iter().map(|(key, value)| json!({ "key": key, "value": value })).collect::<Vec<_>>(),
            "creationTime": "2024-02-01T09:00:00+00:00",
            "lastUpdatedTime": "2024-02-01T09:00:00+00:00",
            "featureSet": if share.feature_set.is_empty() { "STANDARD" } else { share.feature_set },
        })).collect::<Vec<_>>() }),
    );
    for kind in ["RESOURCE", "PRINCIPAL"] {
        let associations: Vec<Value> = shares
            .iter()
            .flat_map(|share| {
                let entities = if kind == "RESOURCE" {
                    share.resources
                } else {
                    share.principals
                };
                entities.iter().map(|entity| {
                    let (entity, status) = match entity.split_at(1) {
                        ("!", entity) => (entity, "DISASSOCIATED"),
                        ("?", entity) => (entity, "ASSOCIATING"),
                        _ => (*entity, "ASSOCIATED"),
                    };
                    json!({
                        "resourceShareArn": arn(share.id),
                        "resourceShareName": share.name,
                        "associatedEntity": entity,
                        "associationType": kind,
                        "status": status,
                        "creationTime": "2024-02-01T09:00:00+00:00",
                        "lastUpdatedTime": "2024-02-01T09:00:00+00:00",
                        "external": share.external,
                    })
                })
            })
            .collect();
        aws.answer(
            at("get-resource-share-associations").arg("--association-type", kind),
            json!({ "resourceShareAssociations": associations }),
        );
    }
}

/// The demo organization's IPAM: one tidy IPAM in the Network account (the
/// delegated IPAM administrator) with regional pools shared to the whole
/// organization, and the untidy corners: a custom scope, a pool with two
/// CIDRs, a pool without a name, a pool of public IPv4 addresses, a public
/// IPv6 pool that has neither a CIDR yet nor a service and is shared all the
/// same, resource planning pools of three VPCs (`network::demo_allocations`
/// has what they gave out), a second IPAM a team made for itself, with pools
/// three deep, and RAM shares of other things, one of them with an IAM role,
/// a user and a service.
pub fn demo(aws: &mut MemoryAws) {
    const NETWORK: &str = "444444444444";
    const SHARED: &str = "555555555555";
    const DEV: &str = "999999999999";
    const LEGACY: &str = "131313131313";
    const PARTNER: &str = "151515151515";
    for account in [
        "111111111111",
        "222222222222",
        "333333333333",
        NETWORK,
        SHARED,
        "666666666666",
        "777777777777",
        "888888888888",
        DEV,
        "121212121212",
        LEGACY,
        PARTNER,
    ] {
        for region in DEMO_REGIONS {
            quiet(aws, account, region);
        }
    }

    let stem = "0a1b2c3d4e5f6a7b";
    let pool = |tail: &str| format!("ipam-pool-{stem}{tail}");
    let ipam = with(
        demo_ipam(
            NETWORK,
            "us-east-1",
            stem,
            &["us-east-1", "eu-west-1", "us-west-2"],
        ),
        json!({ "Description": "Acme address plan", "ScopeCount": 3, "Tags": [
            { "Key": "Name", "Value": "acme" },
            { "Key": "CostCenter", "Value": "platform" },
        ]}),
    );
    let lab_scope = format!("ipam-scope-{stem}3");
    let lab_scope_arn = format!("arn:aws:ec2::{NETWORK}:ipam-scope/{lab_scope}");
    let public_scope_arn = format!("arn:aws:ec2::{NETWORK}:ipam-scope/ipam-scope-{stem}2");
    let euw1 = demo_pool(
        &ipam,
        &pool("c"),
        Some("euw1"),
        json!({ "SourceIpamPoolId": pool("a"), "Locale": "eu-west-1", "PoolDepth": 2, "Description": "Europe (Ireland)" }),
    );
    // A planning pool: a child of `source` holding the range of one VPC,
    // given as (the end of its id, its account, its region).
    let planning = |tail: &str, source: &str, vpc: (&str, &str, &str), cidr: &str, extra: Value| {
        let (vpc, owner, region) = vpc;
        let base = json!({
            "SourceIpamPoolId": pool(source),
            "Locale": region,
            "PoolDepth": 3,
            "SourceResource": {
                "ResourceId": format!("vpc-{vpc}"),
                "ResourceType": "vpc",
                "ResourceRegion": region,
                "ResourceOwner": owner,
            },
        });
        (
            demo_pool(&ipam, &pool(tail), None, with(base, extra)),
            vec![demo_cidr(cidr, "provisioned")],
        )
    };
    install(
        aws,
        &ipam,
        &[with(
            demo_scope(&ipam, &lab_scope, "private"),
            json!({ "Description": "Lab networks, overlapping on purpose", "Tags": demo_tags(Some("lab")) }),
        )],
        &[
            (
                demo_pool(
                    &ipam,
                    &pool("a"),
                    Some("global"),
                    json!({ "Description": "All of Acme: 10/8" }),
                ),
                vec![demo_cidr("10.0.0.0/8", "provisioned")],
            ),
            (
                demo_pool(
                    &ipam,
                    &pool("b"),
                    Some("use1"),
                    json!({
                        "SourceIpamPoolId": pool("a"),
                        "Locale": "us-east-1",
                        "PoolDepth": 2,
                        "Description": "US East (N. Virginia)",
                        "AutoImport": true,
                        "AllocationDefaultNetmaskLength": 16,
                        "AllocationMinNetmaskLength": 16,
                        "AllocationMaxNetmaskLength": 24,
                        "AllocationResourceTags": [{ "Key": "ipam", "Value": "acme" }],
                    }),
                ),
                vec![demo_cidr("10.0.0.0/12", "provisioned")],
            ),
            (
                euw1.clone(),
                // Two CIDRs in one pool, and one that was taken out again.
                vec![
                    demo_cidr("10.16.0.0/12", "provisioned"),
                    demo_cidr("10.32.0.0/12", "provisioned"),
                    demo_cidr("10.48.0.0/12", "deprovisioned"),
                ],
            ),
            (
                // No Name tag and no description.
                demo_pool(
                    &ipam,
                    &pool("d"),
                    None,
                    json!({ "SourceIpamPoolId": pool("b"), "Locale": "us-east-1", "PoolDepth": 3 }),
                ),
                vec![demo_cidr("10.0.0.0/16", "provisioned")],
            ),
            (
                demo_pool(
                    &ipam,
                    &pool("e"),
                    Some("ula"),
                    json!({ "AddressFamily": "ipv6", "Description": "Private IPv6", "AllocationDefaultNetmaskLength": 56 }),
                ),
                vec![demo_cidr("fd7a:c3e0:1200::/40", "provisioned")],
            ),
            (
                demo_pool(
                    &ipam,
                    &pool("f"),
                    Some("ula-use1"),
                    json!({
                        "AddressFamily": "ipv6",
                        "SourceIpamPoolId": pool("e"),
                        "Locale": "us-east-1",
                        "PoolDepth": 2,
                        "Description": "Private IPv6, US East",
                        "AllocationDefaultNetmaskLength": 56,
                    }),
                ),
                vec![demo_cidr("fd7a:c3e0:1210::/44", "provisioned")],
            ),
            (
                demo_pool(
                    &ipam,
                    &pool("4"),
                    Some("public-v6"),
                    json!({
                        "AddressFamily": "ipv6",
                        "IpamScopeArn": public_scope_arn,
                        "IpamScopeType": "public",
                        "Locale": "us-east-1",
                        "Description": "Amazon-provided IPv6",
                        "PublicIpSource": "amazon",
                        "AwsService": "ec2",
                        "PubliclyAdvertisable": true,
                        "AllocationDefaultNetmaskLength": 56,
                    }),
                ),
                vec![demo_cidr("2600:1f28:3d:c000::/52", "provisioned")],
            ),
            (
                demo_pool(
                    &ipam,
                    &pool("5"),
                    Some("lab"),
                    json!({ "IpamScopeArn": lab_scope_arn, "Description": "Lab: reuses 172.20/16" }),
                ),
                vec![demo_cidr("172.20.0.0/16", "provisioned")],
            ),
            (
                // Public IPv4 addresses: an IPv4 pool, but in the public scope.
                demo_pool(
                    &ipam,
                    &pool("1"),
                    Some("public-v4"),
                    json!({
                        "IpamScopeArn": public_scope_arn,
                        "IpamScopeType": "public",
                        "Locale": "us-west-2",
                        "PublicIpSource": "amazon",
                        "AwsService": "ec2",
                    }),
                ),
                vec![demo_cidr("198.51.100.0/28", "provisioned")],
            ),
            (
                // Acme's own IPv6 range, not brought to AWS yet.
                demo_pool(
                    &ipam,
                    &pool("0"),
                    Some("byoip-v6"),
                    json!({
                        "AddressFamily": "ipv6",
                        "IpamScopeArn": public_scope_arn,
                        "IpamScopeType": "public",
                        "Locale": "us-west-2",
                        "PublicIpSource": "byoip",
                        "PubliclyAdvertisable": true,
                    }),
                ),
                Vec::new(),
            ),
            // Planning pools of a VPC in another account (checkout), of one
            // whose IPv6 range is public (billing), and of one outside the
            // IPAM's home region, whose subnets are not from it (core).
            planning(
                "6",
                "b",
                ("0a880001", "888888888888", "us-east-1"),
                "10.5.0.0/16",
                json!({ "Description": "Subnets of checkout", "Tags": demo_tags(Some("checkout-ipv4")), "AllocationDefaultNetmaskLength": 20 }),
            ),
            planning(
                "7",
                "f",
                ("0a880001", "888888888888", "us-east-1"),
                "fd7a:c3e0:1210:1300::/56",
                json!({ "AddressFamily": "ipv6" }),
            ),
            planning(
                "8",
                "b",
                ("0a440004", NETWORK, "us-east-1"),
                "10.6.0.0/16",
                json!({ "AutoImport": true }),
            ),
            planning(
                "9",
                "4",
                ("0a440004", NETWORK, "us-east-1"),
                "2600:1f28:3d:c200::/56",
                json!({
                    "AddressFamily": "ipv6",
                    "IpamScopeArn": public_scope_arn,
                    "IpamScopeType": "public",
                    "PublicIpSource": "amazon",
                    "AwsService": "ec2",
                    "PubliclyAdvertisable": true,
                }),
            ),
            planning(
                "3",
                "c",
                ("0e440001", NETWORK, "eu-west-1"),
                "10.41.0.0/16",
                json!({ "Tags": demo_tags(Some("core-eu-ipv4")) }),
            ),
        ],
    );

    // A team's own IPAM. Its account also sees the shared Ireland pool.
    let team = with(
        demo_ipam(DEV, "eu-west-1", "0d0e0f0a0b0c0d0e", &["eu-west-1"]),
        json!({ "Description": "dev team experiment", "Tier": "free" }),
    );
    install(
        aws,
        &team,
        &[],
        &[
            (
                demo_pool(
                    &team,
                    "ipam-pool-0d0e0f0a0b0c0d0ea",
                    Some("dev"),
                    json!({ "Locale": "eu-west-1" }),
                ),
                vec![demo_cidr("192.168.0.0/16", "provisioned")],
            ),
            (
                demo_pool(
                    &team,
                    "ipam-pool-0d0e0f0a0b0c0d0eb",
                    Some("ci"),
                    json!({ "SourceIpamPoolId": "ipam-pool-0d0e0f0a0b0c0d0ea", "Locale": "eu-west-1", "PoolDepth": 2 }),
                ),
                vec![demo_cidr("192.168.0.0/18", "provisioned")],
            ),
            (
                demo_pool(
                    &team,
                    "ipam-pool-0d0e0f0a0b0c0d0ec",
                    Some("ci-runners"),
                    json!({ "SourceIpamPoolId": "ipam-pool-0d0e0f0a0b0c0d0eb", "Locale": "eu-west-1", "PoolDepth": 3 }),
                ),
                vec![demo_cidr("192.168.0.0/20", "provisioned")],
            ),
            (with(euw1, json!({ "Tags": [] })), Vec::new()),
        ],
    );

    let pool_arn = |tail: &str| format!("arn:aws:ec2::{NETWORK}:ipam-pool/{}", pool(tail));
    install_shares(
        aws,
        NETWORK,
        "us-east-1",
        &[
            DemoShare {
                name: "ipam-pools",
                id: "7ab63972-b505-4e2a-920d-6f5d3a1c0e11",
                status: "ACTIVE",
                resources: &[
                    &pool_arn("b"),
                    &pool_arn("c"),
                    &pool_arn("f"),
                    &format!("!{}", pool_arn("a")),
                ],
                principals: &["arn:aws:organizations::111111111111:organization/o-acme0demo1"],
                ..Default::default()
            },
            // Shares the pool without a CIDR, with a unit, an account, and an
            // account of somebody else's that was only asked.
            DemoShare {
                name: "byoip",
                id: "5c6d7e8f-9a0b-4c1d-8e2f-3a4b5c6d7e8f",
                status: "ACTIVE",
                external: true,
                resources: &[&pool_arn("0")],
                principals: &[
                    "arn:aws:organizations::111111111111:ou/o-acme0demo1/ou-demo-prod",
                    "888888888888",
                    "?210987654321",
                ],
                ..Default::default()
            },
        ],
    );
    // Not an IPAM share: a private certificate authority, shared with a unit,
    // an account, and a role, a user and a service (which only some kinds of
    // resource allow).
    install_shares(
        aws,
        SHARED,
        "us-east-1",
        &[DemoShare {
            name: "Private CA",
            id: "3e4f5a6b-7c8d-4e9f-a0b1-c2d3e4f5a6b7",
            status: "ACTIVE",
            tags: &[("team", "security")],
            resources: &["arn:aws:acm-pca:us-east-1:555555555555:certificate-authority/0f1e2d3c-4b5a-4978-8a6b-5c4d3e2f1a0b"],
            principals: &[
                "arn:aws:organizations::111111111111:ou/o-acme0demo1/ou-demo-prod",
                "888888888888",
                "arn:aws:iam::777777777777:role/cert-issuer",
                "arn:aws:iam::777777777777:user/pki/alice",
                "pca-connector-ad.amazonaws.com",
            ],
            ..Default::default()
        }],
    );
    install_shares(
        aws,
        NETWORK,
        "eu-west-1",
        &[DemoShare {
            name: "old-ipam-pools",
            id: "1c2d3e4f-0a1b-4c2d-8e3f-4a5b6c7d8e9f",
            status: "DELETED",
            ..Default::default()
        }],
    );
    install_shares(
        aws,
        PARTNER,
        "us-east-1",
        &[DemoShare {
            name: "partner-subnets",
            id: "9f8e7d6c-5b4a-4f3e-9d2c-1b0a9f8e7d6c",
            status: "ACTIVE",
            resources: &["arn:aws:ec2:us-east-1:151515151515:subnet/subnet-0f1e2d3c4b5a69788"],
            principals: &["666666666666"],
            ..Default::default()
        }],
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scan::core::Disposition;
    use crate::commands::scan::synth::{self, OrgBuilder};
    use crate::commands::scan::{scan, ScanOptions, ScanResult};

    const MANAGEMENT: &str = "100000000001";
    const NETWORK: &str = "100000000002";
    const STEM: &str = "00000000000000aa";

    fn options(regions: &[&str]) -> ScanOptions<'static> {
        ScanOptions {
            only: vec!["ipam".to_string()],
            name: "acme",
            namespace: "default",
            provider_config: "default",
            regions: regions.iter().map(|region| region.to_string()).collect(),
        }
    }

    /// With its networks, which hold the planning pools of their VPCs.
    fn demo_scan() -> ScanResult {
        let mut options = options(DEMO_REGIONS);
        options.only.push("network".to_string());
        scan(&synth::acme(), &options).unwrap()
    }

    /// A management account and one member, "Network", the delegated IPAM
    /// administrator. Nothing in either account yet. Scanned in us-east-1.
    fn small_org() -> MemoryAws {
        let mut org = OrgBuilder::new("o-test", MANAGEMENT);
        let root = org.root();
        let infra = org.unit(&root, "ou-infra", "Infra");
        org.account(&infra, NETWORK, "Network", "network@example.com", "ACTIVE");
        org.delegate(NETWORK, IPAM_SERVICE_PRINCIPAL);
        let mut aws = org.build();
        quiet(&mut aws, MANAGEMENT, "us-east-1");
        quiet(&mut aws, NETWORK, "us-east-1");
        aws
    }

    fn small_scan(aws: &MemoryAws) -> ScanResult {
        scan(aws, &options(&["us-east-1"])).unwrap()
    }

    fn network_ipam() -> Value {
        demo_ipam(NETWORK, "us-east-1", STEM, &["us-east-1"])
    }

    fn pool_id(tail: &str) -> String {
        format!("ipam-pool-{STEM}{tail}")
    }

    /// A provisioned IPv4 pool of the Network IPAM.
    fn ipv4(tail: &str, name: Option<&str>, cidr: &str, extra: Value) -> (Value, Vec<Value>) {
        (
            demo_pool(&network_ipam(), &pool_id(tail), name, extra),
            vec![demo_cidr(cidr, "provisioned")],
        )
    }

    fn spec(result: &ScanResult) -> &Value {
        &result
            .manifests
            .iter()
            .find(|manifest| manifest.document["kind"] == "Foundation")
            .expect("a Foundation manifest")
            .document["spec"]
    }

    fn disposition<'r>(result: &'r ScanResult, id: &str) -> &'r Disposition {
        let entries: Vec<_> = result
            .ledger
            .entries
            .iter()
            .filter(|entry| entry.resource.id == id)
            .collect();
        assert_eq!(entries.len(), 1, "ledger entries for {id}");
        &entries[0].disposition
    }

    /// `<kind>/<name>` and path of the XR that imports a resource.
    fn adopted_by<'r>(result: &'r ScanResult, id: &str) -> (&'r str, &'r str) {
        match disposition(result, id) {
            Disposition::Adopted { xr, path } => (xr, path),
            other => panic!("{id} should be adopted, got {other:?}"),
        }
    }

    /// The `IPAM` XRs written on their own.
    fn own_ipams(result: &ScanResult) -> Vec<&Manifest> {
        result
            .manifests
            .iter()
            .filter(|manifest| manifest.document["kind"] == "IPAM")
            .collect()
    }

    fn assert_adopted(result: &ScanResult, id: &str, expected_path: &str) {
        match disposition(result, id) {
            Disposition::Adopted { xr, path } => {
                assert_eq!(xr, "Foundation/acme");
                assert_eq!(path, expected_path, "{id}");
            }
            other => panic!("{id} should be adopted, got {other:?}"),
        }
    }

    fn assert_misfit(result: &ScanResult, id: &str, fragment: &str) {
        match disposition(result, id) {
            Disposition::Misfit { reason } => assert!(reason.contains(fragment), "{id}: {reason}"),
            other => panic!("{id} should be a misfit, got {other:?}"),
        }
    }

    fn assert_out_of_scope(result: &ScanResult, id: &str, fragment: &str) {
        match disposition(result, id) {
            Disposition::OutOfScope { reason } => {
                assert!(reason.contains(fragment), "{id}: {reason}")
            }
            other => panic!("{id} should be out of scope, got {other:?}"),
        }
    }

    /// Other domains read too, and a small test organization does not answer
    /// them; only this domain's own reads count here.
    fn clean(result: &ScanResult) {
        let unread: Vec<_> = result
            .unread
            .iter()
            .filter(|unread| {
                unread.call.starts_with("ec2 describe-ipam")
                    || unread.call.starts_with("ec2 get-ipam")
                    || unread.call.starts_with("ram ")
            })
            .collect();
        assert!(unread.is_empty(), "{unread:?}");
        assert!(
            result.ledger.errors.is_empty(),
            "{:?}",
            result.ledger.errors
        );
    }

    #[test]
    fn demo_ipam_maps_to_an_observe_only_import() {
        let result = demo_scan();
        clean(&result);
        let ipam = &spec(&result)["ipam"];

        assert_eq!(ipam["externalName"], "ipam-0a1b2c3d4e5f6a7b0");
        assert_eq!(ipam["managementPolicies"], json!(["Observe"]));
        // Owned by the delegated administrator account, not the management account.
        assert_eq!(
            ipam["providerConfigRef"],
            json!({ "name": "network", "kind": "ProviderConfig" })
        );
        assert_eq!(ipam["region"], "us-east-1");
        // us-west-2 has no pool, so it must be stated; all three are, sorted.
        assert_eq!(
            ipam["operatingRegions"],
            json!(["eu-west-1", "us-east-1", "us-west-2"])
        );
        assert_eq!(
            ipam["forProvider"],
            json!({ "description": "Acme address plan", "tags": { "Name": "acme", "CostCenter": "platform" }, "tier": "advanced" })
        );

        assert_eq!(
            ipam["pools"]["ipv4"],
            json!([
                {
                    "name": "global",
                    "externalName": "ipam-pool-0a1b2c3d4e5f6a7ba",
                    "managementPolicies": ["Observe"],
                    "cidr": "10.0.0.0/8",
                    "cidrExternalName": "10.0.0.0/8_ipam-pool-0a1b2c3d4e5f6a7ba",
                    "forProvider": { "description": "All of Acme: 10/8", "tags": { "Name": "global" } },
                },
                {
                    "name": "euw1",
                    "externalName": "ipam-pool-0a1b2c3d4e5f6a7bc",
                    "managementPolicies": ["Observe"],
                    "sourcePoolRef": "global",
                    "locale": "eu-west-1",
                    "cidr": "10.16.0.0/12",
                    "cidrExternalName": "10.16.0.0/12_ipam-pool-0a1b2c3d4e5f6a7bc",
                    // Its second CIDR. The one taken out again is not stated.
                    "additionalCidrs": [{
                        "name": "10-32-0-0-12",
                        "cidr": "10.32.0.0/12",
                        "externalName": "10.32.0.0/12_ipam-pool-0a1b2c3d4e5f6a7bc",
                    }],
                    "forProvider": { "description": "Europe (Ireland)", "tags": { "Name": "euw1" } },
                },
                {
                    // The planning pool of a VPC whose Network cannot hold it.
                    "name": "core-eu-ipv4",
                    "externalName": "ipam-pool-0a1b2c3d4e5f6a7b3",
                    "managementPolicies": ["Observe"],
                    "sourcePoolRef": "euw1",
                    "locale": "eu-west-1",
                    "cidr": "10.41.0.0/16",
                    "cidrExternalName": "10.41.0.0/16_ipam-pool-0a1b2c3d4e5f6a7b3",
                    "forProvider": {
                        "description": "",
                        "tags": { "Name": "core-eu-ipv4" },
                        "sourceResource": {
                            "resourceId": "vpc-0e440001",
                            "resourceOwner": "444444444444",
                            "resourceRegion": "eu-west-1",
                            "resourceType": "vpc",
                        },
                    },
                },
                {
                    "name": "use1",
                    "externalName": "ipam-pool-0a1b2c3d4e5f6a7bb",
                    "managementPolicies": ["Observe"],
                    "sourcePoolRef": "global",
                    "locale": "us-east-1",
                    "cidr": "10.0.0.0/12",
                    "cidrExternalName": "10.0.0.0/12_ipam-pool-0a1b2c3d4e5f6a7bb",
                    "allocations": { "netmaskLength": { "default": 16, "min": 16, "max": 24 } },
                    "forProvider": {
                        "description": "US East (N. Virginia)",
                        "tags": { "Name": "use1" },
                        "autoImport": true,
                        "allocationResourceTags": { "ipam": "acme" },
                    },
                },
                {
                    // No Name tag: named after its id. No description: stated as empty.
                    "name": "pool-f6a7bd",
                    "externalName": "ipam-pool-0a1b2c3d4e5f6a7bd",
                    "managementPolicies": ["Observe"],
                    "sourcePoolRef": "use1",
                    "locale": "us-east-1",
                    "cidr": "10.0.0.0/16",
                    "cidrExternalName": "10.0.0.0/16_ipam-pool-0a1b2c3d4e5f6a7bd",
                    "forProvider": { "description": "", "tags": {} },
                },
                {
                    // In the custom scope, by the scope's name.
                    "name": "lab",
                    "externalName": "ipam-pool-0a1b2c3d4e5f6a7b5",
                    "managementPolicies": ["Observe"],
                    "scopeRef": "lab",
                    "cidr": "172.20.0.0/16",
                    "cidrExternalName": "172.20.0.0/16_ipam-pool-0a1b2c3d4e5f6a7b5",
                    "forProvider": { "description": "Lab: reuses 172.20/16", "tags": { "Name": "lab" } },
                },
                {
                    // IPv4, but of public addresses: the package has no field
                    // for its scope, nor for who the addresses are from.
                    "name": "public-v4",
                    "externalName": "ipam-pool-0a1b2c3d4e5f6a7b1",
                    "managementPolicies": ["Observe"],
                    "locale": "us-west-2",
                    "cidr": "198.51.100.0/28",
                    "cidrExternalName": "198.51.100.0/28_ipam-pool-0a1b2c3d4e5f6a7b1",
                    "forProvider": {
                        "description": "",
                        "tags": { "Name": "public-v4" },
                        "ipamScopeId": "ipam-scope-0a1b2c3d4e5f6a7b2",
                        "publicIpSource": "amazon",
                        "awsService": "ec2",
                    },
                },
            ])
        );
        assert_eq!(
            ipam["scopes"],
            json!([{
                "name": "lab",
                "externalName": "ipam-scope-0a1b2c3d4e5f6a7b3",
                "forProvider": { "description": "Lab networks, overlapping on purpose", "tags": { "Name": "lab" } },
            }])
        );
        // An IPAM with pools is on without saying so.
        assert!(ipam.get("enabled").is_none());
        assert_eq!(
            ipam["pools"]["ipv6"]["ula"],
            json!([
                {
                    "name": "ula",
                    "externalName": "ipam-pool-0a1b2c3d4e5f6a7be",
                    "managementPolicies": ["Observe"],
                    "cidr": "fd7a:c3e0:1200::/40",
                    "cidrExternalName": "fd7a:c3e0:1200::/40_ipam-pool-0a1b2c3d4e5f6a7be",
                    "allocations": { "netmaskLength": { "default": 56 } },
                    "forProvider": { "description": "Private IPv6", "tags": { "Name": "ula" } },
                },
                {
                    "name": "ula-use1",
                    "externalName": "ipam-pool-0a1b2c3d4e5f6a7bf",
                    "managementPolicies": ["Observe"],
                    "sourcePoolRef": "ula",
                    "locale": "us-east-1",
                    "cidr": "fd7a:c3e0:1210::/44",
                    "cidrExternalName": "fd7a:c3e0:1210::/44_ipam-pool-0a1b2c3d4e5f6a7bf",
                    "allocations": { "netmaskLength": { "default": 56 } },
                    "forProvider": { "description": "Private IPv6, US East", "tags": { "Name": "ula-use1" } },
                },
            ])
        );
        assert_eq!(
            ipam["pools"]["ipv6"]["gua"],
            json!([
                {
                    // No CIDR in it, and no service: both said, as the package
                    // would fill them in.
                    "name": "byoip-v6",
                    "externalName": "ipam-pool-0a1b2c3d4e5f6a7b0",
                    "managementPolicies": ["Observe"],
                    "locale": "us-west-2",
                    "provisionCidr": false,
                    "publicIpSource": "byoip",
                    "forProvider": {
                        "description": "",
                        "tags": { "Name": "byoip-v6" },
                        "publiclyAdvertisable": true,
                        "awsService": "",
                    },
                },
                {
                    "name": "public-v6",
                    "externalName": "ipam-pool-0a1b2c3d4e5f6a7b4",
                    "managementPolicies": ["Observe"],
                    "locale": "us-east-1",
                    "cidr": "2600:1f28:3d:c000::/52",
                    "cidrExternalName": "2600:1f28:3d:c000::/52_ipam-pool-0a1b2c3d4e5f6a7b4",
                    "publicIpSource": "amazon",
                    "awsService": "ec2",
                    "allocations": { "netmaskLength": { "default": 56 } },
                    "forProvider": {
                        "description": "Amazon-provided IPv6",
                        "tags": { "Name": "public-v6" },
                        "publiclyAdvertisable": true,
                    },
                },
            ])
        );
    }

    #[test]
    fn demo_shares_map_to_observe_only_imports() {
        let result = demo_scan();
        clean(&result);
        assert_eq!(
            spec(&result)["ramShares"],
            json!([
                {
                    "name": "ipam-pools",
                    "shareName": "ipam-pools",
                    "externalName": "arn:aws:ram:us-east-1:444444444444:resource-share/7ab63972-b505-4e2a-920d-6f5d3a1c0e11",
                    "managementPolicies": ["Observe"],
                    "region": "us-east-1",
                    // Owned by the Network account, as the pools are.
                    "providerConfigRef": { "name": "network", "kind": "ProviderConfig" },
                    "allowExternalPrincipals": false,
                    // No tags: stated as none, not left to the template.
                    "forProvider": { "tags": {} },
                    // Pools of the Foundation's IPAM, by their names in it.
                    // The pool that was taken out of the share is not listed.
                    "resources": [
                        { "name": "use1", "ipamPoolRef": "use1" },
                        { "name": "euw1", "ipamPoolRef": "euw1" },
                        { "name": "ula-use1", "ipamPoolRef": "ula-use1" },
                    ],
                    "principals": [{
                        "name": "organization",
                        "type": "organization",
                        "arn": "arn:aws:organizations::111111111111:organization/o-acme0demo1",
                    }],
                },
                {
                    "name": "byoip",
                    "shareName": "byoip",
                    "externalName": "arn:aws:ram:us-east-1:444444444444:resource-share/5c6d7e8f-9a0b-4c1d-8e2f-3a4b5c6d7e8f",
                    "managementPolicies": ["Observe"],
                    "region": "us-east-1",
                    "providerConfigRef": { "name": "network", "kind": "ProviderConfig" },
                    "allowExternalPrincipals": true,
                    "forProvider": { "tags": {} },
                    "resources": [{ "name": "byoip-v6", "ipamPoolRef": "byoip-v6" }],
                    "principals": [
                        // Not of the organization, and has not accepted yet.
                        { "name": "account-210987654321", "type": "account", "id": "210987654321" },
                        { "name": "storefront-staging", "type": "account", "accountRef": "storefront-staging" },
                        {
                            "name": "ou-demo-prod",
                            "type": "organizationalUnit",
                            "arn": "arn:aws:organizations::111111111111:ou/o-acme0demo1/ou-demo-prod",
                        },
                    ],
                },
                {
                    "name": "private-ca",
                    "shareName": "Private CA",
                    "externalName": "arn:aws:ram:us-east-1:555555555555:resource-share/3e4f5a6b-7c8d-4e9f-a0b1-c2d3e4f5a6b7",
                    "managementPolicies": ["Observe"],
                    "region": "us-east-1",
                    "providerConfigRef": { "name": "shared-services", "kind": "ProviderConfig" },
                    "allowExternalPrincipals": false,
                    "forProvider": { "tags": { "team": "security" } },
                    // Not an IPAM pool: by ARN, named after its id.
                    "resources": [{
                        "name": "resource-0f1e2d3c-4b5a-4978-8a6b-5c4d3e2f1a0b",
                        "arn": "arn:aws:acm-pca:us-east-1:555555555555:certificate-authority/0f1e2d3c-4b5a-4978-8a6b-5c4d3e2f1a0b",
                    }],
                    "principals": [
                        { "name": "storefront-staging", "type": "account", "accountRef": "storefront-staging" },
                        { "name": "cert-issuer", "type": "iamRole", "arn": "arn:aws:iam::777777777777:role/cert-issuer" },
                        { "name": "alice", "type": "iamUser", "arn": "arn:aws:iam::777777777777:user/pki/alice" },
                        {
                            "name": "ou-demo-prod",
                            "type": "organizationalUnit",
                            "arn": "arn:aws:organizations::111111111111:ou/o-acme0demo1/ou-demo-prod",
                        },
                        { "name": "pca-connector-ad", "type": "service", "id": "pca-connector-ad.amazonaws.com" },
                    ],
                },
            ])
        );
    }

    #[test]
    fn every_demo_resource_is_accounted_for_once() {
        let result = demo_scan();
        clean(&result);
        let mine: Vec<_> = result
            .ledger
            .entries
            .iter()
            .filter(|entry| {
                entry.resource.kind.starts_with("ec2:ipam")
                    || entry.resource.kind.starts_with("ram:")
            })
            .collect();
        let count = |kind: &str, state: fn(&Disposition) -> bool| {
            mine.iter()
                .filter(|entry| entry.resource.kind == kind && state(&entry.disposition))
                .count()
        };
        let adopted =
            |disposition: &Disposition| matches!(disposition, Disposition::Adopted { .. });
        let misfit = |disposition: &Disposition| matches!(disposition, Disposition::Misfit { .. });
        let out_of_scope =
            |disposition: &Disposition| matches!(disposition, Disposition::OutOfScope { .. });
        assert_eq!(mine.len(), 65);
        assert_eq!(
            (count("ec2:ipam", adopted), count("ec2:ipam", misfit)),
            (2, 0)
        );
        assert_eq!(
            (
                count("ec2:ipam-scope", adopted),
                count("ec2:ipam-scope", out_of_scope)
            ),
            (1, 4)
        );
        assert_eq!(
            (
                count("ec2:ipam-pool", adopted),
                count("ec2:ipam-pool", misfit)
            ),
            (18, 0)
        );
        assert_eq!(
            (
                count("ec2:ipam-pool-cidr", adopted),
                count("ec2:ipam-pool-cidr", misfit),
                count("ec2:ipam-pool-cidr", out_of_scope)
            ),
            (18, 0, 1)
        );
        assert_eq!(
            (
                count("ram:resource-share", adopted),
                count("ram:resource-share", misfit),
                count("ram:resource-share", out_of_scope)
            ),
            (3, 1, 1)
        );
        assert_eq!(
            (
                count("ram:resource-association", adopted),
                count("ram:resource-association", misfit)
            ),
            (5, 1)
        );
        assert_eq!(
            (
                count("ram:principal-association", adopted),
                count("ram:principal-association", misfit)
            ),
            (9, 1)
        );

        assert_adopted(&result, "ipam-0a1b2c3d4e5f6a7b0", "spec.ipam");
        assert_adopted(
            &result,
            "ipam-pool-0a1b2c3d4e5f6a7bb",
            "spec.ipam.pools.ipv4",
        );
        assert_adopted(
            &result,
            "ipam-pool-0a1b2c3d4e5f6a7be",
            "spec.ipam.pools.ipv6.ula",
        );
        assert_adopted(
            &result,
            "ipam-pool-0a1b2c3d4e5f6a7b4",
            "spec.ipam.pools.ipv6.gua",
        );
        assert_adopted(
            &result,
            "10.16.0.0/12_ipam-pool-0a1b2c3d4e5f6a7bc",
            "spec.ipam.pools.ipv4",
        );
        assert_adopted(
            &result,
            "fd7a:c3e0:1200::/40_ipam-pool-0a1b2c3d4e5f6a7be",
            "spec.ipam.pools.ipv6.ula",
        );

        assert_out_of_scope(
            &result,
            "ipam-scope-0a1b2c3d4e5f6a7b1",
            "built-in default scope",
        );
        assert_out_of_scope(
            &result,
            "ipam-scope-0a1b2c3d4e5f6a7b2",
            "built-in default scope",
        );
        assert_adopted(&result, "ipam-scope-0a1b2c3d4e5f6a7b3", "spec.ipam.scopes");
        assert_adopted(
            &result,
            "10.32.0.0/12_ipam-pool-0a1b2c3d4e5f6a7bc",
            "spec.ipam.pools.ipv4",
        );
        assert_out_of_scope(
            &result,
            "10.48.0.0/12_ipam-pool-0a1b2c3d4e5f6a7bc",
            "state deprovisioned",
        );

        // The team's own IPAM, and all that is in it: a file of its own.
        assert_eq!(
            adopted_by(&result, "ipam-0d0e0f0a0b0c0d0e0"),
            ("IPAM/ipam-c0d0e0", "spec")
        );
        assert_out_of_scope(
            &result,
            "ipam-scope-0d0e0f0a0b0c0d0e1",
            "built-in default scope",
        );
        for (cidr, pool) in [
            ("192.168.0.0/16", "a"),
            ("192.168.0.0/18", "b"),
            ("192.168.0.0/20", "c"),
        ] {
            let pool = format!("ipam-pool-0d0e0f0a0b0c0d0e{pool}");
            assert_eq!(
                adopted_by(&result, &pool),
                ("IPAM/ipam-c0d0e0", "spec.pools.ipv4")
            );
            assert_eq!(
                adopted_by(&result, &format!("{cidr}_{pool}")),
                ("IPAM/ipam-c0d0e0", "spec.pools.ipv4")
            );
        }

        // Planning pools are where the network of their VPC is.
        assert_adopted(
            &result,
            "ipam-pool-0a1b2c3d4e5f6a7b6",
            "spec.networks[checkout].ipam.resourcePlanning.ipv4.externalName",
        );
        assert_adopted(
            &result,
            "fd7a:c3e0:1210:1300::/56_ipam-pool-0a1b2c3d4e5f6a7b7",
            "spec.networks[checkout].ipam.resourcePlanning.ipv6.cidrExternalName",
        );
        assert_eq!(
            adopted_by(&result, "ipam-pool-0a1b2c3d4e5f6a7b9"),
            (
                "Foundation/acme",
                "spec.networks[billing].ipam.resourcePlanning.ipv6.externalName"
            )
        );

        // The pool without a CIDR, and the share of it.
        assert_adopted(
            &result,
            "ipam-pool-0a1b2c3d4e5f6a7b0",
            "spec.ipam.pools.ipv6.gua",
        );
        let byoip = "arn:aws:ram:us-east-1:444444444444:resource-share/5c6d7e8f-9a0b-4c1d-8e2f-3a4b5c6d7e8f";
        assert_adopted(
            &result,
            &format!("{byoip},arn:aws:ec2::444444444444:ipam-pool/ipam-pool-0a1b2c3d4e5f6a7b0"),
            "spec.ramShares[byoip].resources",
        );
        assert_adopted(
            &result,
            &format!("{byoip},210987654321"),
            "spec.ramShares[byoip].principals",
        );

        let pools = "arn:aws:ram:us-east-1:444444444444:resource-share/7ab63972-b505-4e2a-920d-6f5d3a1c0e11";
        assert_adopted(&result, pools, "spec.ramShares");
        assert_adopted(
            &result,
            &format!("{pools},arn:aws:ec2::444444444444:ipam-pool/ipam-pool-0a1b2c3d4e5f6a7bb"),
            "spec.ramShares[ipam-pools].resources",
        );
        assert_adopted(
            &result,
            &format!("{pools},arn:aws:organizations::111111111111:organization/o-acme0demo1"),
            "spec.ramShares[ipam-pools].principals",
        );
        // The pool that was taken out of the share is not an association any more.
        assert!(!result.ledger.entries.iter().any(|entry| entry
            .resource
            .id
            .ends_with("ipam-pool-0a1b2c3d4e5f6a7ba")
            && entry.resource.kind == "ram:resource-association"));

        let ca = "arn:aws:ram:us-east-1:555555555555:resource-share/3e4f5a6b-7c8d-4e9f-a0b1-c2d3e4f5a6b7";
        assert_adopted(&result, ca, "spec.ramShares");
        assert_adopted(
            &result,
            &format!("{ca},888888888888"),
            "spec.ramShares[private-ca].principals",
        );
        for principal in [
            "arn:aws:iam::777777777777:role/cert-issuer",
            "arn:aws:iam::777777777777:user/pki/alice",
            "pca-connector-ad.amazonaws.com",
        ] {
            assert_adopted(
                &result,
                &format!("{ca},{principal}"),
                "spec.ramShares[private-ca].principals",
            );
        }

        // In an account the Foundation does not hold, with what is in it.
        let partner = "arn:aws:ram:us-east-1:151515151515:resource-share/9f8e7d6c-5b4a-4f3e-9d2c-1b0a9f8e7d6c";
        assert_misfit(&result, partner, "not one of the Foundation's accounts");
        assert_misfit(
            &result,
            &format!(
                "{partner},arn:aws:ec2:us-east-1:151515151515:subnet/subnet-0f1e2d3c4b5a69788"
            ),
            "its share partner-subnets is not adopted",
        );
        assert_misfit(
            &result,
            &format!("{partner},666666666666"),
            "its share partner-subnets is not adopted",
        );
        assert_out_of_scope(
            &result,
            "arn:aws:ram:eu-west-1:444444444444:resource-share/1c2d3e4f-0a1b-4c2d-8e3f-4a5b6c7d8e9f",
            "DELETED",
        );
    }

    #[test]
    fn a_shared_pool_is_counted_in_its_owner_account_only() {
        let result = demo_scan();
        // The Dev account lists the shared Ireland pool too. `disposition`
        // fails on a second entry, and a read of its CIDRs from the Dev
        // account would have shown up as unread.
        clean(&result);
        assert_adopted(
            &result,
            "ipam-pool-0a1b2c3d4e5f6a7bc",
            "spec.ipam.pools.ipv4",
        );
        let pool = result
            .ledger
            .entries
            .iter()
            .find(|entry| entry.resource.id == "ipam-pool-0a1b2c3d4e5f6a7bc")
            .unwrap();
        assert_eq!(pool.resource.account.as_deref(), Some("444444444444"));
        let team = result
            .inventory
            .ipam
            .ipams
            .iter()
            .find(|ipam| ipam.account == "999999999999")
            .unwrap();
        assert_eq!(team.pools.as_ref().unwrap().len(), 3);
    }

    #[test]
    fn pool_names_are_unique_stable_and_looked_up_by_id() {
        let mut aws = small_org();
        install(
            &mut aws,
            &network_ipam(),
            &[],
            &[
                // Listed out of order: children before their parent.
                ipv4(
                    "d",
                    Some("Prod / East"),
                    "10.2.0.0/16",
                    json!({ "SourceIpamPoolId": pool_id("a") }),
                ),
                ipv4(
                    "c",
                    Some("prod-east"),
                    "10.1.0.0/16",
                    json!({ "SourceIpamPoolId": pool_id("a") }),
                ),
                ipv4(
                    "b",
                    Some("日本"),
                    "10.3.0.0/16",
                    json!({ "SourceIpamPoolId": pool_id("a") }),
                ),
                ipv4("a", Some("Global"), "10.0.0.0/8", json!({})),
                // A name YAML would read as a number where it stands unquoted.
                ipv4(
                    "f",
                    Some("10"),
                    "10.4.0.0/16",
                    json!({ "SourceIpamPoolId": pool_id("a") }),
                ),
                // Same name as an IPv4 pool, in another list.
                (
                    demo_pool(
                        &network_ipam(),
                        &pool_id("e"),
                        Some("global"),
                        json!({ "AddressFamily": "ipv6" }),
                    ),
                    vec![demo_cidr("fd00:aa00::/40", "provisioned")],
                ),
            ],
        );
        let result = small_scan(&aws);
        clean(&result);

        let ipv4: Vec<(&str, &str)> = spec(&result)["ipam"]["pools"]["ipv4"]
            .as_array()
            .unwrap()
            .iter()
            .map(|pool| {
                (
                    pool["name"].as_str().unwrap(),
                    pool["sourcePoolRef"].as_str().unwrap_or(""),
                )
            })
            .collect();
        assert_eq!(
            ipv4,
            [
                ("global", ""),
                // Unnamable in Kubernetes: named after its id.
                ("pool-000aab", "global"),
                ("pool-10", "global"),
                // Two pools that come to the same name: the lower id keeps it.
                ("prod-east", "global"),
                ("prod-east-000aad", "global"),
            ]
        );
        assert_eq!(
            spec(&result)["ipam"]["pools"]["ipv6"]["ula"][0]["name"],
            "global-000aae"
        );

        // Scanning again gives the same names.
        assert_eq!(spec(&small_scan(&aws)), spec(&result));
    }

    #[test]
    fn pool_refs_give_the_spec_name_of_adopted_pools_only() {
        let mut out = MapCtx::new("acme", "default", "default");
        assert!(pool_refs(&out).is_empty());

        let result = demo_scan();
        out.foundation
            .insert("ipam".to_string(), spec(&result)["ipam"].clone());
        let refs = pool_refs(&out);
        // Eleven the Foundation's IPAM holds: not the four its networks hold.
        assert_eq!(refs.len(), 11);
        assert_eq!(refs["ipam-pool-0a1b2c3d4e5f6a7bb"], "use1");
        assert_eq!(refs["ipam-pool-0a1b2c3d4e5f6a7bd"], "pool-f6a7bd");
        assert_eq!(refs["ipam-pool-0a1b2c3d4e5f6a7be"], "ula");
        assert_eq!(refs["ipam-pool-0a1b2c3d4e5f6a7b4"], "public-v6");
        // The pool in the custom scope.
        assert_eq!(refs["ipam-pool-0a1b2c3d4e5f6a7b5"], "lab");
        assert!(!refs.contains_key("ipam-pool-0a1b2c3d4e5f6a7b6"));
        assert_eq!(refs["ipam-pool-0a1b2c3d4e5f6a7b0"], "byoip-v6");
        // The team IPAM's pool is not in the spec, so it has no name.
        assert!(!refs.contains_key("ipam-pool-0d0e0f0a0b0c0d0ea"));
    }

    #[test]
    fn an_ipam_in_the_management_account_uses_the_foundations_own_provider_config() {
        let mut aws = small_org();
        // Made by CloudFormation: AWS's own tags are not part of the stated tags.
        let ipam = with(
            demo_ipam(MANAGEMENT, "us-east-1", STEM, &["us-east-1"]),
            json!({ "Tags": [{ "Key": "aws:cloudformation:stack-name", "Value": "network" }] }),
        );
        install(
            &mut aws,
            &ipam,
            &[],
            &[(
                demo_pool(&ipam, &pool_id("a"), Some("global"), json!({})),
                vec![demo_cidr("10.0.0.0/8", "provisioned")],
            )],
        );
        let result = small_scan(&aws);
        clean(&result);
        let ipam = &spec(&result)["ipam"];
        assert_eq!(ipam["externalName"], format!("ipam-{STEM}0"));
        assert!(ipam.get("providerConfigRef").is_none());
        // A missing description and no tags are stated as empty, not left to the template.
        assert_eq!(
            ipam["forProvider"],
            json!({ "description": "", "tags": {}, "tier": "advanced" })
        );
    }

    #[test]
    fn an_account_without_an_organization_still_gets_its_ipam() {
        let mut aws = MemoryAws::default();
        aws.answer(
            AwsCall::new("sts", "get-caller-identity"),
            json!({ "Account": MANAGEMENT, "Arn": format!("arn:aws:iam::{MANAGEMENT}:user/solo") }),
        );
        aws.fail(
            AwsCall::new("organizations", "describe-organization"),
            "AWSOrganizationsNotInUseException",
            "Your account is not a member of an organization.",
        );
        quiet(&mut aws, MANAGEMENT, "us-east-1");
        let ipam = demo_ipam(MANAGEMENT, "us-east-1", STEM, &["us-east-1"]);
        install(
            &mut aws,
            &ipam,
            &[],
            &[(
                demo_pool(&ipam, &pool_id("a"), Some("global"), json!({})),
                vec![demo_cidr("10.0.0.0/8", "provisioned")],
            )],
        );
        install_shares(
            &mut aws,
            MANAGEMENT,
            "us-east-1",
            &[DemoShare {
                name: "pools",
                id: "00000000-0000-4000-8000-000000000001",
                status: "ACTIVE",
                external: true,
                resources: &[&format!(
                    "arn:aws:ec2::{MANAGEMENT}:ipam-pool/{}",
                    pool_id("a")
                )],
                principals: &["200000000002"],
                ..Default::default()
            }],
        );
        let result = small_scan(&aws);
        clean(&result);
        assert_eq!(spec(&result)["ipam"]["pools"]["ipv4"][0]["name"], "global");
        assert!(spec(&result)["ipam"].get("providerConfigRef").is_none());
        // The share is reached the same way, and an account is named by its id.
        assert_eq!(
            spec(&result)["ramShares"],
            json!([{
                "name": "pools",
                "shareName": "pools",
                "externalName": format!("arn:aws:ram:us-east-1:{MANAGEMENT}:resource-share/00000000-0000-4000-8000-000000000001"),
                "managementPolicies": ["Observe"],
                "region": "us-east-1",
                "allowExternalPrincipals": true,
                "forProvider": { "tags": {} },
                "resources": [{ "name": "global", "ipamPoolRef": "global" }],
                "principals": [{ "name": "account-200000000002", "type": "account", "id": "200000000002" }],
            }])
        );
    }

    #[test]
    fn an_ipam_in_an_account_outside_the_foundation_is_a_misfit() {
        let mut org = OrgBuilder::new("o-test", MANAGEMENT);
        // AWS gave no e-mail address for it: the organization domain leaves it out.
        let root = org.root();
        org.account(&root, NETWORK, "Network", "", "ACTIVE");
        let mut aws = org.build();
        quiet(&mut aws, MANAGEMENT, "us-east-1");
        install(
            &mut aws,
            &network_ipam(),
            &[],
            &[ipv4("a", Some("global"), "10.0.0.0/8", json!({}))],
        );
        quiet_shares(&mut aws);
        let result = small_scan(&aws);
        clean(&result);
        assert!(spec(&result).get("ipam").is_none());
        assert_misfit(
            &result,
            &format!("ipam-{STEM}0"),
            "not one of the Foundation's accounts",
        );
        assert_misfit(&result, &pool_id("a"), "is not adopted");
        assert_misfit(
            &result,
            &format!("10.0.0.0/8_{}", pool_id("a")),
            "is not adopted",
        );
        assert_out_of_scope(
            &result,
            &format!("ipam-scope-{STEM}1"),
            "built-in default scope",
        );
    }

    /// `install` replaces the IPAM answer `quiet` gave, not the RAM one.
    fn quiet_shares(aws: &mut MemoryAws) {
        aws.answer(
            AwsCall::new("ram", "get-resource-shares")
                .account(NETWORK)
                .region("us-east-1")
                .arg("--resource-owner", "SELF"),
            json!({ "resourceShares": [] }),
        );
    }

    #[test]
    fn the_delegated_administrators_ipam_wins_over_one_with_more_pools() {
        let mut aws = small_org();
        install(
            &mut aws,
            &network_ipam(),
            &[],
            &[ipv4("a", Some("global"), "10.0.0.0/8", json!({}))],
        );
        let other = demo_ipam(MANAGEMENT, "us-east-1", "00000000000000bb", &["us-east-1"]);
        install(
            &mut aws,
            &other,
            &[],
            &[
                (
                    demo_pool(
                        &other,
                        "ipam-pool-00000000000000bba",
                        Some("one"),
                        json!({}),
                    ),
                    vec![],
                ),
                (
                    demo_pool(
                        &other,
                        "ipam-pool-00000000000000bbb",
                        Some("two"),
                        json!({}),
                    ),
                    vec![],
                ),
            ],
        );
        let result = small_scan(&aws);
        clean(&result);
        assert_eq!(
            spec(&result)["ipam"]["externalName"],
            format!("ipam-{STEM}0")
        );
        // The other one is not lost: it is an IPAM of its own.
        assert_eq!(
            adopted_by(&result, "ipam-00000000000000bb0"),
            ("IPAM/ipam-000bb0", "spec")
        );
        assert_eq!(
            adopted_by(&result, "ipam-pool-00000000000000bbb"),
            ("IPAM/ipam-000bb0", "spec.pools.ipv4")
        );
    }

    #[test]
    fn an_ipam_the_foundation_does_not_hold_is_a_file_of_its_own() {
        let mut aws = small_org();
        install(
            &mut aws,
            &network_ipam(),
            &[],
            &[ipv4("a", Some("global"), "10.0.0.0/8", json!({}))],
        );
        // Two in the management account, in two regions, both called what the
        // Foundation calls its own; one is free, one allows private GUAs.
        let named = |region: &str, stem: &str, extra: Value| {
            let ipam = demo_ipam(MANAGEMENT, region, stem, &[region]);
            with(
                with(ipam, json!({ "Tags": demo_tags(Some("acme-ipam")) })),
                extra,
            )
        };
        let free = named("us-east-1", "00000000000000bb", json!({ "Tier": "free" }));
        let scope = with(
            demo_scope(&free, "ipam-scope-00000000000000bb3", "private"),
            json!({ "Tags": demo_tags(Some("lab")) }),
        );
        install(
            &mut aws,
            &free,
            &[scope],
            &[(
                demo_pool(
                    &free,
                    "ipam-pool-00000000000000bba",
                    Some("one"),
                    json!({ "IpamScopeArn": "arn:aws:ec2::100000000001:ipam-scope/ipam-scope-00000000000000bb3" }),
                ),
                vec![demo_cidr("172.16.0.0/12", "provisioned")],
            )],
        );
        quiet(&mut aws, MANAGEMENT, "eu-west-1");
        quiet(&mut aws, NETWORK, "eu-west-1");
        let gua = named(
            "eu-west-1",
            "00000000000000cc",
            json!({ "EnablePrivateGua": true }),
        );
        install(&mut aws, &gua, &[], &[]);
        let result = scan(&aws, &options(&["us-east-1", "eu-west-1"])).unwrap();
        clean(&result);

        let own = own_ipams(&result);
        let paths: Vec<&str> = own.iter().map(|manifest| manifest.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "ipams/management/us-east-1/acme-ipam-000bb0.yaml",
                "ipams/management/eu-west-1/acme-ipam-000cc0.yaml"
            ]
        );
        assert_eq!(
            own[0].document,
            json!({
                "apiVersion": "aws.hops.ops.com.ai/v1alpha1",
                "kind": "IPAM",
                "metadata": { "name": "acme-ipam-000bb0", "namespace": "default" },
                "spec": {
                    "externalName": "ipam-00000000000000bb0",
                    "managementPolicies": ["Observe"],
                    "providerConfigRef": { "name": "default", "kind": "ProviderConfig" },
                    "region": "us-east-1",
                    "operatingRegions": ["us-east-1"],
                    "forProvider": { "description": "", "tags": { "Name": "acme-ipam" }, "tier": "free" },
                    "scopes": [{
                        "name": "lab",
                        "externalName": "ipam-scope-00000000000000bb3",
                        "forProvider": { "description": "", "tags": { "Name": "lab" } },
                    }],
                    "pools": { "ipv4": [{
                        "name": "one",
                        "externalName": "ipam-pool-00000000000000bba",
                        "managementPolicies": ["Observe"],
                        "scopeRef": "lab",
                        "cidr": "172.16.0.0/12",
                        "cidrExternalName": "172.16.0.0/12_ipam-pool-00000000000000bba",
                        "forProvider": { "description": "", "tags": { "Name": "one" } },
                    }] },
                },
            })
        );
        assert_eq!(
            adopted_by(&result, "ipam-scope-00000000000000bb3"),
            ("IPAM/acme-ipam-000bb0", "spec.scopes")
        );
        // The IPAM package has no switch, unlike the Foundation's block.
        let gua = &own[1].document["spec"];
        assert!(
            gua.get("enabled").is_none() && gua.get("pools").is_none(),
            "{gua}"
        );
        assert_eq!(gua["forProvider"]["enablePrivateGua"], true);
        assert!(own[0].document["spec"]["forProvider"]
            .get("enablePrivateGua")
            .is_none());
    }

    #[test]
    fn two_ipams_of_one_long_name_are_told_apart_within_a_label() {
        let mut aws = small_org();
        install(
            &mut aws,
            &network_ipam(),
            &[],
            &[ipv4("a", Some("global"), "10.0.0.0/8", json!({}))],
        );
        let long = "x".repeat(80);
        let ipam = |region: &str, stem: &str| {
            with(
                demo_ipam(MANAGEMENT, region, stem, &[region]),
                json!({ "Tags": demo_tags(Some(&long)) }),
            )
        };
        install(&mut aws, &ipam("us-east-1", "00000000000000bb"), &[], &[]);
        quiet(&mut aws, NETWORK, "eu-west-1");
        quiet(&mut aws, MANAGEMENT, "eu-west-1");
        install(&mut aws, &ipam("eu-west-1", "00000000000000cc"), &[], &[]);
        let result = scan(&aws, &options(&["us-east-1", "eu-west-1"])).unwrap();
        let names: BTreeSet<&str> = own_ipams(&result)
            .iter()
            .map(|manifest| manifest.document["metadata"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(names.len(), 2);
        assert!(names.iter().all(|name| name.len() <= 63), "{names:?}");
    }

    #[test]
    fn an_ipam_with_only_ipv6_pools_or_with_none_fits() {
        let mut aws = small_org();
        install(
            &mut aws,
            &network_ipam(),
            &[],
            &[(
                demo_pool(
                    &network_ipam(),
                    &pool_id("a"),
                    Some("ula"),
                    json!({ "AddressFamily": "ipv6" }),
                ),
                vec![demo_cidr("fd00:aa00::/40", "provisioned")],
            )],
        );
        let result = small_scan(&aws);
        clean(&result);
        let ipam = &spec(&result)["ipam"];
        assert_eq!(
            ipam["pools"],
            json!({ "ipv6": { "ula": [{
            "name": "ula",
            "externalName": pool_id("a"),
            "managementPolicies": ["Observe"],
            "cidr": "fd00:aa00::/40",
            "cidrExternalName": format!("fd00:aa00::/40_{}", pool_id("a")),
            "forProvider": { "description": "", "tags": { "Name": "ula" } },
        }] } })
        );
        assert!(ipam.get("enabled").is_none());
        assert_adopted(&result, &format!("ipam-{STEM}0"), "spec.ipam");
        assert_adopted(
            &result,
            &format!("fd00:aa00::/40_{}", pool_id("a")),
            "spec.ipam.pools.ipv6.ula",
        );

        // No pools at all: the IPAM has to be turned on, or the Foundation leaves it out.
        let mut aws = small_org();
        install(&mut aws, &network_ipam(), &[], &[]);
        let result = small_scan(&aws);
        clean(&result);
        assert_eq!(
            spec(&result)["ipam"],
            json!({
                "enabled": true,
                "externalName": format!("ipam-{STEM}0"),
                "managementPolicies": ["Observe"],
                "region": "us-east-1",
                "operatingRegions": ["us-east-1"],
                "forProvider": { "description": "", "tags": {}, "tier": "advanced" },
                "providerConfigRef": { "name": "network", "kind": "ProviderConfig" },
            })
        );
        assert_adopted(&result, &format!("ipam-{STEM}0"), "spec.ipam");

        // The same when none of its pools fits.
        let mut aws = small_org();
        install(
            &mut aws,
            &network_ipam(),
            &[],
            &[ipv4(
                "a",
                Some("going"),
                "10.0.0.0/8",
                json!({ "State": "delete-in-progress" }),
            )],
        );
        let result = small_scan(&aws);
        clean(&result);
        assert_eq!(spec(&result)["ipam"]["enabled"], true);
        assert!(spec(&result)["ipam"].get("pools").is_none());
        assert_misfit(&result, &pool_id("a"), "is being deleted");
    }

    #[test]
    fn custom_scopes_are_adopted_and_named_by_their_pools() {
        let ipam = network_ipam();
        let scope_id = |tail: &str| format!("ipam-scope-{STEM}{tail}");
        let scope =
            |tail: &str, extra: Value| with(demo_scope(&ipam, &scope_id(tail), "private"), extra);
        let in_scope =
            |id: &str| json!({ "IpamScopeArn": format!("arn:aws:ec2::{NETWORK}:ipam-scope/{id}") });
        let mut aws = small_org();
        install(
            &mut aws,
            &ipam,
            &[
                scope(
                    "3",
                    json!({ "Description": "Lab: overlaps", "Tags": [
                        { "Key": "Name", "Value": "Lab" },
                        { "Key": "aws:cloudformation:stack-name", "Value": "lab" },
                    ]}),
                ),
                // No name, no description, no tags.
                scope("4", json!({})),
                // The same name again.
                scope("5", json!({ "Tags": demo_tags(Some("lab")) })),
                scope(
                    "6",
                    json!({ "Tags": demo_tags(Some("going")), "State": "delete-in-progress" }),
                ),
            ],
            &[
                ipv4("a", Some("lab"), "10.0.0.0/8", in_scope(&scope_id("3"))),
                // A child is in its parent's scope, and does not say so.
                ipv4(
                    "b",
                    Some("lab-use1"),
                    "10.1.0.0/16",
                    with(
                        in_scope(&scope_id("3")),
                        json!({ "SourceIpamPoolId": pool_id("a") }),
                    ),
                ),
                (
                    demo_pool(
                        &ipam,
                        &pool_id("c"),
                        Some("ula"),
                        with(in_scope(&scope_id("4")), json!({ "AddressFamily": "ipv6" })),
                    ),
                    vec![demo_cidr("fd00:aa00::/40", "provisioned")],
                ),
                // Scopes that cannot be named: one on its way out, one that
                // was not listed, and the public scope for an IPv4 pool.
                ipv4(
                    "d",
                    Some("in-going"),
                    "10.0.0.0/8",
                    in_scope(&scope_id("6")),
                ),
                ipv4(
                    "e",
                    Some("in-unlisted"),
                    "10.0.0.0/8",
                    in_scope("ipam-scope-0000000000000ffff"),
                ),
                ipv4(
                    "f",
                    Some("in-public"),
                    "198.51.100.0/24",
                    with(
                        in_scope(&scope_id("2")),
                        json!({ "IpamScopeType": "public" }),
                    ),
                ),
            ],
        );
        let result = small_scan(&aws);
        clean(&result);
        let ipam = &spec(&result)["ipam"];
        assert_eq!(
            ipam["scopes"],
            json!([
                { "name": "scope-000aa4", "externalName": scope_id("4"), "forProvider": { "description": "", "tags": {} } },
                {
                    "name": "lab",
                    "externalName": scope_id("3"),
                    "forProvider": { "description": "Lab: overlaps", "tags": { "Name": "Lab" } },
                },
                { "name": "lab-000aa5", "externalName": scope_id("5"), "forProvider": { "description": "", "tags": { "Name": "lab" } } },
            ])
        );
        assert_adopted(&result, &scope_id("3"), "spec.ipam.scopes");
        assert_adopted(&result, &scope_id("4"), "spec.ipam.scopes");
        assert_misfit(
            &result,
            &scope_id("6"),
            "is being deleted (state delete-in-progress)",
        );
        assert_out_of_scope(&result, &scope_id("1"), "built-in default scope");

        let pool = |name: &str| {
            let pools = [&ipam["pools"]["ipv4"], &ipam["pools"]["ipv6"]["ula"]];
            let found = pools
                .into_iter()
                .flat_map(|list| list.as_array().unwrap())
                .find(|pool| pool["name"] == name);
            found.unwrap_or_else(|| panic!("no pool {name}")).clone()
        };
        assert_eq!(pool("lab")["scopeRef"], "lab");
        assert!(pool("lab")["forProvider"].get("ipamScopeId").is_none());
        assert!(pool("lab-use1").get("scopeRef").is_none());
        assert_eq!(pool("lab-use1")["sourcePoolRef"], "lab");
        assert_eq!(pool("ula")["scopeRef"], "scope-000aa4");
        for (name, scope) in [
            ("in-going", scope_id("6")),
            ("in-unlisted", "ipam-scope-0000000000000ffff".to_string()),
            ("in-public", scope_id("2")),
        ] {
            assert!(pool(name).get("scopeRef").is_none(), "{name}");
            assert_eq!(pool(name)["forProvider"]["ipamScopeId"], scope, "{name}");
        }
        // A pool in a custom scope has a name for networks like any other.
        let mut out = MapCtx::new("acme", "default", "default");
        out.foundation.insert("ipam".to_string(), ipam.clone());
        assert_eq!(pool_refs(&out)[&pool_id("a")], "lab");

        // The scopes could not be read: nothing is said about them, and the
        // pools point at theirs by id.
        aws.fail(
            AwsCall::new("ec2", "describe-ipam-scopes")
                .account(NETWORK)
                .region("us-east-1"),
            "UnauthorizedOperation",
            "You are not authorized.",
        );
        let result = small_scan(&aws);
        assert_eq!(result.unread.len(), 1);
        assert!(spec(&result)["ipam"].get("scopes").is_none());
        let lab = spec(&result)["ipam"]["pools"]["ipv4"]
            .as_array()
            .unwrap()
            .iter()
            .find(|pool| pool["name"] == "lab");
        assert_eq!(lab.unwrap()["forProvider"]["ipamScopeId"], scope_id("3"));
    }

    #[test]
    fn public_ipv6_pools_state_their_cidr_source_and_service_or_that_they_have_none() {
        let ipam = network_ipam();
        let public = json!({
            "AddressFamily": "ipv6",
            "IpamScopeArn": format!("arn:aws:ec2::{NETWORK}:ipam-scope/ipam-scope-{STEM}2"),
            "IpamScopeType": "public",
            "PublicIpSource": "amazon",
            "AwsService": "ec2",
        });
        let gua = |tail: &str, name: &str, extra: Value| {
            demo_pool(
                &ipam,
                &pool_id(tail),
                Some(name),
                with(public.clone(), extra),
            )
        };
        let mut aws = small_org();
        install(
            &mut aws,
            &ipam,
            &[],
            &[
                ipv4("a", Some("global"), "10.0.0.0/8", json!({})),
                (
                    gua("b", "v6", json!({})),
                    vec![demo_cidr("2600:1f28:3d::/48", "provisioned")],
                ),
                // A child states its CIDR like any other pool.
                (
                    gua(
                        "c",
                        "v6-use1",
                        json!({ "SourceIpamPoolId": pool_id("b"), "Locale": "us-east-1" }),
                    ),
                    vec![demo_cidr("2600:1f28:3d:1000::/52", "provisioned")],
                ),
                // A child with no CIDR yet states none.
                (
                    gua(
                        "6",
                        "v6-bare",
                        json!({ "SourceIpamPoolId": pool_id("b"), "Locale": "us-east-1" }),
                    ),
                    vec![],
                ),
                // A min without a default: the typed field would add a default of 56.
                (
                    gua("d", "v6-min", json!({ "AllocationMinNetmaskLength": 52 })),
                    vec![demo_cidr("2600:1f28:4d::/48", "provisioned")],
                ),
                // A top-level pool with no CIDR: the package would ask for one
                // unless told not to.
                (
                    gua("e", "v6-empty", json!({})),
                    vec![demo_cidr("2600:1f28:7d::/48", "pending-provision")],
                ),
                // A length the package could not ask Amazon for; stated by value, it fits.
                (
                    gua("f", "v6-byoip", json!({ "PublicIpSource": "byoip" })),
                    vec![demo_cidr("2001:db8::/32", "provisioned")],
                ),
                (
                    gua("4", "v6-no-service", json!({ "AwsService": null })),
                    vec![demo_cidr("2600:1f28:5d::/48", "provisioned")],
                ),
                (
                    gua(
                        "5",
                        "v6-odd-source",
                        json!({ "PublicIpSource": "elsewhere" }),
                    ),
                    vec![demo_cidr("2600:1f28:6d::/48", "provisioned")],
                ),
                (
                    gua("7", "v6-no-source", json!({ "PublicIpSource": null })),
                    vec![demo_cidr("2600:1f28:8d::/48", "provisioned")],
                ),
            ],
        );
        let result = small_scan(&aws);
        clean(&result);

        let gua = spec(&result)["ipam"]["pools"]["ipv6"]["gua"]
            .as_array()
            .unwrap();
        let names: Vec<&str> = gua
            .iter()
            .map(|pool| pool["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "v6",
                "v6-bare",
                "v6-use1",
                "v6-byoip",
                "v6-empty",
                "v6-min",
                "v6-no-service",
                "v6-no-source",
                "v6-odd-source"
            ]
        );
        assert_eq!(gua[0]["cidr"], "2600:1f28:3d::/48");
        assert!(gua[0].get("netmaskLength").is_none());
        assert_eq!(gua[1]["sourcePoolRef"], "v6");
        assert!(gua[1].get("cidr").is_none());
        assert!(gua[1].get("cidrExternalName").is_none());
        assert_eq!(gua[2]["sourcePoolRef"], "v6");
        assert_eq!(gua[2]["cidr"], "2600:1f28:3d:1000::/52");
        assert_eq!(
            gua[2]["cidrExternalName"],
            format!("2600:1f28:3d:1000::/52_{}", pool_id("c"))
        );
        assert_eq!(gua[3]["cidr"], "2001:db8::/32");
        assert_eq!(gua[3]["publicIpSource"], "byoip");
        assert!(gua[5].get("allocations").is_none());
        assert_eq!(gua[5]["forProvider"]["allocationMinNetmaskLength"], 52);
        // Only the top-level pool without a CIDR has to say so.
        let empty: Vec<bool> = gua
            .iter()
            .map(|pool| pool.get("provisionCidr") == Some(&json!(false)))
            .collect();
        assert_eq!(
            empty,
            [false, false, false, false, true, false, false, false, false]
        );
        assert!(gua[4].get("cidr").is_none());
        // Typed where the package's field can say it, over its default otherwise.
        let said = |pool: &Value, key: &str| {
            (
                pool.get(key).cloned(),
                pool["forProvider"].get(key).cloned(),
            )
        };
        assert_eq!(
            said(&gua[0], "publicIpSource"),
            (Some(json!("amazon")), None)
        );
        assert_eq!(said(&gua[0], "awsService"), (Some(json!("ec2")), None));
        assert_eq!(said(&gua[6], "awsService"), (None, Some(json!(""))));
        assert_eq!(said(&gua[7], "publicIpSource"), (None, Some(json!(""))));
        assert_eq!(
            said(&gua[8], "publicIpSource"),
            (None, Some(json!("elsewhere")))
        );

        assert_adopted(
            &result,
            &format!("2600:1f28:3d:1000::/52_{}", pool_id("c")),
            "spec.ipam.pools.ipv6.gua",
        );
        assert_adopted(
            &result,
            &format!("2001:db8::/32_{}", pool_id("f")),
            "spec.ipam.pools.ipv6.gua",
        );
        for tail in ["e", "4", "5", "7"] {
            assert_adopted(&result, &pool_id(tail), "spec.ipam.pools.ipv6.gua");
        }
        assert_out_of_scope(
            &result,
            &format!("2600:1f28:7d::/48_{}", pool_id("e")),
            "state pending-provision",
        );
        assert_adopted(
            &result,
            &format!("2600:1f28:5d::/48_{}", pool_id("4")),
            "spec.ipam.pools.ipv6.gua",
        );
    }

    #[test]
    fn every_provisioned_cidr_of_a_pool_is_stated_under_a_name_of_its_own() {
        let mut aws = small_org();
        install(
            &mut aws,
            &network_ipam(),
            &[],
            &[
                (
                    demo_pool(&network_ipam(), &pool_id("a"), Some("v4"), json!({})),
                    vec![
                        demo_cidr("172.16.0.0/12", "provisioned"),
                        demo_cidr("192.168.0.0/16", "deprovisioned"),
                        demo_cidr("100.64.0.0/10", "pending-provision"),
                        demo_cidr("10.0.0.0/8", "provisioned"),
                        demo_cidr("11.0.0.0/8", "provisioned"),
                    ],
                ),
                (
                    // Two CIDRs that come to the same name.
                    demo_pool(
                        &network_ipam(),
                        &pool_id("b"),
                        Some("v6"),
                        json!({ "AddressFamily": "ipv6" }),
                    ),
                    vec![
                        demo_cidr("fd00:1::/48", "provisioned"),
                        demo_cidr("fd00:2:3::/48", "provisioned"),
                        demo_cidr("fd00:2::3:0/48", "provisioned"),
                    ],
                ),
            ],
        );
        let result = small_scan(&aws);
        clean(&result);
        let pools = &spec(&result)["ipam"]["pools"];
        let id = |cidr: &str, tail: &str| format!("{cidr}_{}", pool_id(tail));
        assert_eq!(pools["ipv4"][0]["cidr"], "10.0.0.0/8");
        assert_eq!(
            pools["ipv4"][0]["additionalCidrs"],
            json!([
                { "name": "11-0-0-0-8", "cidr": "11.0.0.0/8", "externalName": id("11.0.0.0/8", "a") },
                { "name": "172-16-0-0-12", "cidr": "172.16.0.0/12", "externalName": id("172.16.0.0/12", "a") },
            ])
        );
        let names: Vec<&str> = pools["ipv6"]["ula"][0]["additionalCidrs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|cidr| cidr["name"].as_str().unwrap())
            .collect();
        assert_eq!(names.len(), 2);
        assert_ne!(names[0], names[1]);
        for (cidr, tail, list) in [
            ("10.0.0.0/8", "a", "ipv4"),
            ("11.0.0.0/8", "a", "ipv4"),
            ("172.16.0.0/12", "a", "ipv4"),
            ("fd00:2:3::/48", "b", "ipv6.ula"),
        ] {
            assert_adopted(&result, &id(cidr, tail), &format!("spec.ipam.pools.{list}"));
        }
        assert_out_of_scope(&result, &id("192.168.0.0/16", "a"), "state deprovisioned");
        assert_out_of_scope(
            &result,
            &id("100.64.0.0/10", "a"),
            "state pending-provision",
        );
    }

    #[test]
    fn allocation_rules_outside_the_typed_range_are_stated_as_overrides() {
        let mut aws = small_org();
        install(
            &mut aws,
            &network_ipam(),
            &[],
            &[
                ipv4(
                    "a",
                    Some("in-range"),
                    "10.0.0.0/8",
                    json!({ "AllocationMinNetmaskLength": 8, "AllocationMaxNetmaskLength": 32 }),
                ),
                ipv4(
                    "b",
                    Some("out-of-range"),
                    "11.0.0.0/8",
                    json!({ "AllocationDefaultNetmaskLength": 16, "AllocationMinNetmaskLength": 0 }),
                ),
            ],
        );
        let result = small_scan(&aws);
        clean(&result);
        let pools = &spec(&result)["ipam"]["pools"]["ipv4"];
        assert_eq!(
            pools[0]["allocations"],
            json!({ "netmaskLength": { "min": 8, "max": 32 } })
        );
        assert!(pools[0]["forProvider"]
            .get("allocationMinNetmaskLength")
            .is_none());
        assert!(pools[1].get("allocations").is_none());
        assert_eq!(
            pools[1]["forProvider"]["allocationDefaultNetmaskLength"],
            16
        );
        assert_eq!(pools[1]["forProvider"]["allocationMinNetmaskLength"], 0);
    }

    #[test]
    fn a_misfit_pool_takes_its_children_with_it() {
        let mut aws = small_org();
        install(
            &mut aws,
            &network_ipam(),
            &[],
            &[
                ipv4("a", Some("global"), "10.0.0.0/8", json!({})),
                ipv4(
                    "b",
                    Some("going"),
                    "10.1.0.0/16",
                    json!({ "SourceIpamPoolId": pool_id("a"), "State": "delete-in-progress" }),
                ),
                ipv4(
                    "c",
                    Some("below"),
                    "10.1.0.0/20",
                    json!({ "SourceIpamPoolId": pool_id("b") }),
                ),
                ipv4(
                    "d",
                    Some("orphan"),
                    "10.9.0.0/16",
                    json!({ "SourceIpamPoolId": "ipam-pool-0000000000000ffff" }),
                ),
                // Each other's parent: never reached, and nothing loops.
                ipv4(
                    "e",
                    Some("loop-1"),
                    "10.8.0.0/16",
                    json!({ "SourceIpamPoolId": pool_id("f") }),
                ),
                ipv4(
                    "f",
                    Some("loop-2"),
                    "10.8.0.0/20",
                    json!({ "SourceIpamPoolId": pool_id("e") }),
                ),
                ipv4(
                    "4",
                    Some("carrier"),
                    "10.7.0.0/16",
                    json!({ "AddressFamily": "ipv5" }),
                ),
                ipv4(
                    "5",
                    Some("nowhere"),
                    "10.6.0.0/16",
                    json!({ "IpamScopeArn": null }),
                ),
            ],
        );
        let result = small_scan(&aws);
        clean(&result);
        assert_eq!(
            spec(&result)["ipam"]["pools"]["ipv4"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_misfit(
            &result,
            &pool_id("b"),
            "is being deleted (state delete-in-progress)",
        );
        assert_misfit(&result, &pool_id("c"), "its parent pool does not fit");
        assert_misfit(
            &result,
            &format!("10.1.0.0/20_{}", pool_id("c")),
            "its pool does not fit",
        );
        assert_misfit(&result, &pool_id("d"), "its parent pool was not found");
        assert_misfit(&result, &pool_id("e"), "its parent pool was not found");
        assert_misfit(&result, &pool_id("f"), "its parent pool was not found");
        assert_misfit(&result, &pool_id("4"), "address family is \"ipv5\"");
        assert_misfit(&result, &pool_id("5"), "its scope could not be read");
    }

    #[test]
    fn a_cidr_listed_twice_is_counted_once() {
        let mut aws = small_org();
        install(
            &mut aws,
            &network_ipam(),
            &[],
            &[(
                demo_pool(&network_ipam(), &pool_id("a"), Some("global"), json!({})),
                // Taken out and put back: the provisioned entry is the live one.
                vec![
                    demo_cidr("10.0.0.0/8", "deprovisioned"),
                    demo_cidr("10.0.0.0/8", "provisioned"),
                    demo_cidr("10.0.0.0/8", "deprovisioned"),
                ],
            )],
        );
        let result = small_scan(&aws);
        clean(&result);
        assert_adopted(
            &result,
            &format!("10.0.0.0/8_{}", pool_id("a")),
            "spec.ipam.pools.ipv4",
        );
        assert_eq!(
            spec(&result)["ipam"]["pools"]["ipv4"][0]["cidr"],
            "10.0.0.0/8"
        );
    }

    #[test]
    fn denied_reads_are_reported_and_nothing_is_guessed() {
        let at = |operation: &str| {
            AwsCall::new("ec2", operation)
                .account(NETWORK)
                .region("us-east-1")
        };
        let denied = |aws: &mut MemoryAws, call: AwsCall| {
            aws.fail(call, "UnauthorizedOperation", "You are not authorized.")
        };
        let pools = [
            ipv4("a", Some("global"), "10.0.0.0/8", json!({})),
            ipv4(
                "b",
                Some("use1"),
                "10.0.0.0/12",
                json!({ "SourceIpamPoolId": pool_id("a") }),
            ),
        ];

        // The IPAMs of an account: nothing is known, nothing is claimed.
        let mut aws = small_org();
        denied(&mut aws, at("describe-ipams"));
        let result = small_scan(&aws);
        assert_eq!(result.unread.len(), 1);
        assert!(result.unread[0].call.contains("describe-ipams"));
        assert!(result.inventory.ipam.ipams.is_empty());
        assert!(spec(&result).get("ipam").is_none());

        // The pools of an IPAM: it is not taken for an IPAM without pools.
        let mut aws = small_org();
        install(&mut aws, &network_ipam(), &[], &pools);
        denied(&mut aws, at("describe-ipam-pools"));
        let result = small_scan(&aws);
        assert_eq!(result.unread.len(), 1);
        assert_misfit(
            &result,
            &format!("ipam-{STEM}0"),
            "its pools could not be read",
        );
        assert!(spec(&result).get("ipam").is_none());

        // The CIDRs of one pool: that pool and its children are left out.
        let mut aws = small_org();
        install(&mut aws, &network_ipam(), &[], &pools);
        denied(
            &mut aws,
            at("get-ipam-pool-cidrs").arg("--ipam-pool-id", &pool_id("b")),
        );
        let result = small_scan(&aws);
        assert_eq!(result.unread.len(), 1);
        assert_adopted(&result, &pool_id("a"), "spec.ipam.pools.ipv4");
        assert_misfit(&result, &pool_id("b"), "its CIDRs could not be read");

        // The scopes: the IPAM and its pools are still adopted.
        let mut aws = small_org();
        install(&mut aws, &network_ipam(), &[], &pools);
        denied(&mut aws, at("describe-ipam-scopes"));
        let result = small_scan(&aws);
        assert_eq!(result.unread.len(), 1);
        assert_adopted(&result, &pool_id("b"), "spec.ipam.pools.ipv4");

        // The shares of an account.
        let mut aws = small_org();
        let shares = AwsCall::new("ram", "get-resource-shares")
            .account(NETWORK)
            .region("us-east-1")
            .arg("--resource-owner", "SELF");
        aws.fail(shares, "AccessDeniedException", "You are not authorized.");
        let result = small_scan(&aws);
        assert_eq!(result.unread.len(), 1);
        assert!(result.inventory.ipam.shares.is_empty());
    }

    #[test]
    fn answers_with_missing_or_odd_keys_do_not_crash_the_scan() {
        let at = |operation: &str| {
            AwsCall::new("ec2", operation)
                .account(NETWORK)
                .region("us-east-1")
        };

        // Bare minimum keys everywhere.
        let mut aws = small_org();
        let arn = format!("arn:aws:ec2::{NETWORK}:ipam/ipam-{STEM}0");
        aws.answer(
            at("describe-ipams"),
            json!({ "Ipams": [{ "IpamId": format!("ipam-{STEM}0"), "IpamArn": arn }] }),
        );
        aws.answer(at("describe-ipam-scopes"), json!({}));
        aws.answer(
            at("describe-ipam-pools"),
            json!({ "IpamPools": [
                { "IpamPoolId": pool_id("a"), "IpamArn": arn, "AddressFamily": "ipv4" },
                { "IpamArn": arn },
                { "IpamPoolId": pool_id("b"), "IpamArn": "arn:aws:ec2::100000000002:ipam/ipam-unknown" },
                "not an object",
            ]}),
        );
        aws.answer(
            at("get-ipam-pool-cidrs").arg("--ipam-pool-id", &pool_id("a")),
            json!({ "IpamPoolCidrs": [{}] }),
        );
        let result = small_scan(&aws);
        // The pool has no scope to state, so it is not guessed into one, and
        // that leaves the IPAM without pools.
        assert_adopted(&result, &format!("ipam-{STEM}0"), "spec.ipam");
        assert_eq!(spec(&result)["ipam"]["enabled"], true);
        assert_misfit(&result, &pool_id("a"), "its scope could not be read");
        assert_eq!(
            result
                .ledger
                .entries
                .iter()
                .filter(|entry| entry.resource.kind.starts_with("ec2:ipam"))
                .count(),
            2
        );
        // The three unusable pools are reported, not dropped.
        assert_eq!(result.unread.len(), 3, "{:?}", result.unread);
        assert!(result
            .unread
            .iter()
            .all(|unread| unread.code == "UnexpectedAnswer"));
        assert!(result.ledger.errors.is_empty());

        // Lists that are not lists, and an IPAM without an id.
        let mut aws = small_org();
        aws.answer(
            at("describe-ipams"),
            json!({ "Ipams": { "IpamId": "ipam-1" } }),
        );
        assert!(small_scan(&aws).ledger.errors.is_empty());
        aws.answer(
            at("describe-ipams"),
            json!({ "Ipams": [{ "Description": "no id" }] }),
        );
        let result = small_scan(&aws);
        assert_eq!(result.unread.len(), 1);
        assert!(result.inventory.ipam.ipams.is_empty());
    }

    #[test]
    fn regions_are_discovered_per_account_when_none_are_chosen() {
        let mut aws = small_org();
        install(
            &mut aws,
            &network_ipam(),
            &[],
            &[ipv4("a", Some("global"), "10.0.0.0/8", json!({}))],
        );
        for account in [MANAGEMENT, NETWORK] {
            aws.answer(
                AwsCall::new("ec2", "describe-regions").account(account).region("us-east-1"),
                json!({ "Regions": [{ "RegionName": "us-east-1", "OptInStatus": "opt-in-not-required" }] }),
            );
        }
        let result = scan(&aws, &options(&[])).unwrap();
        clean(&result);
        assert_adopted(&result, &pool_id("a"), "spec.ipam.pools.ipv4");
    }

    #[test]
    fn a_pool_without_a_locale_or_in_the_wrong_region_is_read_as_such() {
        let mut aws = small_org();
        let elsewhere = with(
            network_ipam(),
            json!({ "IpamId": "ipam-00000000000000cc0", "IpamRegion": "eu-west-1" }),
        );
        aws.answer(
            AwsCall::new("ec2", "describe-ipams")
                .account(NETWORK)
                .region("us-east-1"),
            json!({ "Ipams": [elsewhere] }),
        );
        // An IPAM whose home is another region is left to that region's read.
        assert!(small_scan(&aws).inventory.ipam.ipams.is_empty());

        install(
            &mut aws,
            &network_ipam(),
            &[],
            &[ipv4(
                "a",
                Some("global"),
                "10.0.0.0/8",
                json!({ "Locale": "None" }),
            )],
        );
        let result = small_scan(&aws);
        clean(&result);
        assert!(spec(&result)["ipam"]["pools"]["ipv4"][0]
            .get("locale")
            .is_none());
    }

    fn share_arn(n: u8) -> String {
        format!(
            "arn:aws:ram:us-east-1:{NETWORK}:resource-share/00000000-0000-4000-8000-00000000000{n}"
        )
    }

    /// An active share of the Network account, number `n`.
    fn share<'a>(
        n: u8,
        name: &'a str,
        resources: &'a [&'a str],
        principals: &'a [&'a str],
    ) -> DemoShare<'a> {
        const IDS: [&str; 10] = [
            "00000000-0000-4000-8000-000000000000",
            "00000000-0000-4000-8000-000000000001",
            "00000000-0000-4000-8000-000000000002",
            "00000000-0000-4000-8000-000000000003",
            "00000000-0000-4000-8000-000000000004",
            "00000000-0000-4000-8000-000000000005",
            "00000000-0000-4000-8000-000000000006",
            "00000000-0000-4000-8000-000000000007",
            "00000000-0000-4000-8000-000000000008",
            "00000000-0000-4000-8000-000000000009",
        ];
        DemoShare {
            name,
            id: IDS[usize::from(n)],
            status: "ACTIVE",
            resources,
            principals,
            ..Default::default()
        }
    }

    fn shares(result: &ScanResult) -> &Vec<Value> {
        spec(result)["ramShares"].as_array().expect("ramShares")
    }

    #[test]
    fn shares_of_other_things_and_removed_associations_are_accounted_for() {
        let mut aws = small_org();
        install(
            &mut aws,
            &network_ipam(),
            &[],
            &[ipv4("a", Some("global"), "10.0.0.0/8", json!({}))],
        );
        let pool_arn = format!("arn:aws:ec2::{NETWORK}:ipam-pool/{}", pool_id("a"));
        let unknown_pool = format!("arn:aws:ec2::{NETWORK}:ipam-pool/ipam-pool-0000000000000ffff");
        let gateway = "arn:aws:ec2:us-east-1:100000000002:transit-gateway/tgw-0123456789abcdef0";
        install_shares(
            &mut aws,
            NETWORK,
            "us-east-1",
            &[
                DemoShare {
                    external: true,
                    tags: &[
                        ("Owner", "network"),
                        ("aws:cloudformation:stack-name", "shares"),
                    ],
                    ..share(
                        1,
                        "Mixed: pools & gateways",
                        &[&pool_arn, &unknown_pool, gateway],
                        &[MANAGEMENT, "!100000000009"],
                    )
                },
                share(2, "empty", &[], &[]),
            ],
        );
        let result = small_scan(&aws);
        clean(&result);
        assert_eq!(
            spec(&result)["ramShares"],
            json!([
                {
                    "name": "mixed-pools-gateways",
                    // The name it has in AWS, whatever is in it.
                    "shareName": "Mixed: pools & gateways",
                    "externalName": share_arn(1),
                    "managementPolicies": ["Observe"],
                    "region": "us-east-1",
                    "providerConfigRef": { "name": "network", "kind": "ProviderConfig" },
                    "allowExternalPrincipals": true,
                    // Without the tag AWS set itself.
                    "forProvider": { "tags": { "Owner": "network" } },
                    "resources": [
                        { "name": "global", "ipamPoolRef": "global" },
                        // A pool the Foundation does not hold: by ARN, like anything else.
                        { "name": "ipam-pool-0000000000000ffff", "arn": unknown_pool },
                        { "name": "tgw-0123456789abcdef0", "arn": gateway },
                    ],
                    // The management account is not one of `spec.accounts`: by id.
                    "principals": [{ "name": "account-100000000001", "type": "account", "id": MANAGEMENT }],
                },
                {
                    "name": "empty",
                    "shareName": "empty",
                    "externalName": share_arn(2),
                    "managementPolicies": ["Observe"],
                    "region": "us-east-1",
                    "providerConfigRef": { "name": "network", "kind": "ProviderConfig" },
                    "allowExternalPrincipals": false,
                    "forProvider": { "tags": {} },
                },
            ])
        );
        assert_adopted(&result, &share_arn(1), "spec.ramShares");
        assert_adopted(&result, &share_arn(2), "spec.ramShares");
        assert_adopted(
            &result,
            &format!("{},{gateway}", share_arn(1)),
            "spec.ramShares[mixed-pools-gateways].resources",
        );
        assert_adopted(
            &result,
            &format!("{},{MANAGEMENT}", share_arn(1)),
            "spec.ramShares[mixed-pools-gateways].principals",
        );
        // What was taken out of the share is not read as part of it.
        assert_eq!(
            result.inventory.ipam.shares[0].principals.as_deref(),
            Some(&[MANAGEMENT.to_string()][..])
        );
        let associations = result
            .ledger
            .entries
            .iter()
            .filter(|entry| entry.resource.kind.ends_with("-association"));
        assert_eq!(associations.count(), 4);
    }

    #[test]
    fn principals_are_listed_by_type_and_one_that_has_none_is_left_out_of_its_adopted_share() {
        let organization = "arn:aws:organizations::100000000001:organization/o-test";
        let unit = "arn:aws:organizations::100000000001:ou/o-test/ou-infra";
        let role = "arn:aws:iam::100000000002:role/ci/Deploy";
        let user = "arn:aws:iam::100000000002:user/alice@example.com";
        let service = "pca-connector-ad.amazonaws.com";
        let china = "example.cn-north-1.amazonaws.com.cn";
        let policy = "arn:aws:organizations::100000000001:policy/o-test/service_control_policy/p-1";
        let session = "arn:aws:sts::100000000002:assumed-role/Deploy/ci";
        let root = "arn:aws:iam::100000000002:root";
        let comma = "arn:aws:iam::100000000002:user/doe,jane";
        let unknown = [
            policy,
            session,
            root,
            ".amazonaws.com",
            "Not A Service.amazonaws.com",
            "amazonaws.com",
            "not a principal",
        ];
        let mut aws = small_org();
        install_shares(
            &mut aws,
            NETWORK,
            "us-east-1",
            &[share(
                1,
                "ca",
                &["arn:aws:acm-pca:us-east-1:100000000002:certificate-authority/12345"],
                &[
                    &[
                        organization,
                        unit,
                        NETWORK,
                        "200000000002",
                        role,
                        user,
                        service,
                        china,
                        comma,
                    ][..],
                    &unknown,
                ]
                .concat(),
            )],
        );
        let result = small_scan(&aws);
        clean(&result);
        assert_eq!(
            shares(&result)[0]["principals"],
            json!([
                // An account of the Foundation, by its name there.
                { "name": "network", "type": "account", "accountRef": "network" },
                // An account outside the organization.
                { "name": "account-200000000002", "type": "account", "id": "200000000002" },
                { "name": "deploy", "type": "iamRole", "arn": role },
                { "name": "alice-example-com", "type": "iamUser", "arn": user },
                { "name": "organization", "type": "organization", "arn": organization },
                { "name": "ou-infra", "type": "organizationalUnit", "arn": unit },
                { "name": "example-cn-north-1", "type": "service", "id": china },
                { "name": "pca-connector-ad", "type": "service", "id": service },
            ])
        );
        // Named so that it is not read as a number.
        assert_eq!(shares(&result)[0]["resources"][0]["name"], "resource-12345");
        assert_adopted(&result, &share_arn(1), "spec.ramShares");
        for principal in [unit, role, user, service, china] {
            assert_adopted(
                &result,
                &format!("{},{principal}", share_arn(1)),
                "spec.ramShares[ca].principals",
            );
        }
        for principal in unknown {
            assert_misfit(
                &result,
                &format!("{},{principal}", share_arn(1)),
                "shares with those only. Its share is adopted without it",
            );
        }
        assert_misfit(
            &result,
            &format!("{},{comma}", share_arn(1)),
            "has a comma in it",
        );
    }

    #[test]
    fn names_in_shares_are_unique_and_safe_to_write_unquoted() {
        let subnet = |region: &str| format!("arn:aws:ec2:{region}:{NETWORK}:subnet/subnet-1");
        let (east, west, south) = (
            subnet("us-east-1"),
            subnet("us-west-2"),
            subnet("sa-east-1"),
        );
        let spaced = format!("arn:aws:glue:us-east-1:{NETWORK}:database/sales data");
        let long = "x".repeat(200);
        let mut aws = small_org();
        install(
            &mut aws,
            &network_ipam(),
            &[],
            &[ipv4("a", Some("10"), "10.0.0.0/8", json!({}))],
        );
        let pool_arn = format!("arn:aws:ec2::{NETWORK}:ipam-pool/{}", pool_id("a"));
        install_shares(
            &mut aws,
            NETWORK,
            "us-east-1",
            &[
                share(1, "10", &[&pool_arn, &east, &west, &south, &spaced], &[]),
                share(2, "No", &[], &[]),
                share(3, "Team A", &[], &[]),
                share(4, "team-a", &[], &[]),
                share(5, "日本", &[], &[]),
                share(6, &long, &[], &[]),
            ],
        );
        let result = small_scan(&aws);
        clean(&result);
        let names: Vec<&str> = shares(&result)
            .iter()
            .map(|share| share["name"].as_str().unwrap())
            .collect();
        // A name taken twice, or one with nothing usable in it, gets a piece
        // of the share's id. "acme-" and the name fit in 63 characters.
        assert_eq!(
            names,
            [
                "share-10",
                "share-no",
                "team-a",
                "team-a-0-0000",
                "share-0-0000",
                &"x".repeat(58)
            ]
        );
        assert_eq!(shares(&result)[5]["shareName"], long);
        assert_eq!(
            shares(&result)[0]["resources"],
            json!([
                { "name": "pool-10", "ipamPoolRef": "pool-10" },
                // The same id in three regions.
                { "name": "subnet-1", "arn": south },
                { "name": "subnet-1-bnet-1", "arn": east },
                { "name": "subnet-1-2", "arn": west },
            ])
        );
        assert_misfit(
            &result,
            &format!("{},{spaced}", share_arn(1)),
            "white space",
        );
        // Scanning again gives the same names.
        assert_eq!(spec(&small_scan(&aws)), spec(&result));

        // A Foundation whose own name leaves no room for the share's.
        let name: &'static str = "a-foundation-with-a-name-that-is-nearly-as-long-as-a-label";
        let result = scan(
            &aws,
            &ScanOptions {
                name,
                ..options(&["us-east-1"])
            },
        )
        .unwrap();
        clean(&result);
        let names: Vec<&str> = shares(&result)
            .iter()
            .map(|share| share["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["team", "xxxx"]);
        for n in [1, 2, 4, 5] {
            assert_misfit(&result, &share_arn(n), "its name is too long");
        }
        assert_misfit(
            &result,
            &format!("{},{east}", share_arn(1)),
            "its share 10 is not adopted",
        );
    }

    #[test]
    fn shares_that_are_not_active_standard_or_readable_are_not_adopted() {
        let pool_arn = format!("arn:aws:ec2::{NETWORK}:ipam-pool/{}", pool_id("a"));
        let mut aws = small_org();
        install_shares(
            &mut aws,
            NETWORK,
            "us-east-1",
            &[
                DemoShare {
                    status: "PENDING",
                    ..share(1, "pending", &[&pool_arn], &[MANAGEMENT])
                },
                DemoShare {
                    status: "FAILED",
                    ..share(2, "failed", &[], &[])
                },
                DemoShare {
                    status: "DELETING",
                    ..share(3, "deleting", &[&pool_arn], &[])
                },
                DemoShare {
                    feature_set: "CREATED_FROM_POLICY",
                    ..share(4, "from-policy", &[&pool_arn], &[])
                },
                DemoShare {
                    feature_set: "PROMOTING_TO_STANDARD",
                    ..share(5, "promoting", &[], &[])
                },
            ],
        );
        let result = small_scan(&aws);
        clean(&result);
        assert!(spec(&result).get("ramShares").is_none());
        assert_misfit(
            &result,
            &share_arn(1),
            "share status is PENDING, and only an active share is adopted",
        );
        assert_misfit(
            &result,
            &format!("{},{pool_arn}", share_arn(1)),
            "its share pending is not adopted",
        );
        assert_misfit(
            &result,
            &format!("{},{MANAGEMENT}", share_arn(1)),
            "its share pending is not adopted",
        );
        assert_misfit(&result, &share_arn(2), "share status is FAILED");
        assert_out_of_scope(&result, &share_arn(3), "share status is DELETING");
        assert_out_of_scope(
            &result,
            &format!("{},{pool_arn}", share_arn(3)),
            "its share deleting is not adopted",
        );
        assert_out_of_scope(
            &result,
            &share_arn(4),
            "made it from a resource policy (feature set CREATED_FROM_POLICY)",
        );
        assert_out_of_scope(
            &result,
            &format!("{},{pool_arn}", share_arn(4)),
            "its share from-policy is not adopted",
        );
        assert_out_of_scope(&result, &share_arn(5), "feature set PROMOTING_TO_STANDARD");

        // What a share shares could not be read: it is not taken for an empty share.
        let mut aws = small_org();
        install_shares(
            &mut aws,
            NETWORK,
            "us-east-1",
            &[share(1, "pools", &[&pool_arn], &[MANAGEMENT])],
        );
        aws.fail(
            AwsCall::new("ram", "get-resource-share-associations")
                .account(NETWORK)
                .region("us-east-1")
                .arg("--association-type", "RESOURCE"),
            "AccessDeniedException",
            "You are not authorized.",
        );
        let result = small_scan(&aws);
        assert_eq!(result.unread.len(), 1);
        assert!(spec(&result).get("ramShares").is_none());
        assert_misfit(&result, &share_arn(1), "could not be read");
        assert_misfit(
            &result,
            &format!("{},{MANAGEMENT}", share_arn(1)),
            "its share pools is not adopted",
        );

        // Bare minimum keys, a share without an ARN, and associations of
        // shares that were not listed.
        let mut aws = small_org();
        let at = |operation: &str| {
            AwsCall::new("ram", operation)
                .account(NETWORK)
                .region("us-east-1")
        };
        aws.answer(
            at("get-resource-shares").arg("--resource-owner", "SELF"),
            json!({ "resourceShares": [{ "resourceShareArn": share_arn(1) }, { "name": "no arn" }, "not an object"] }),
        );
        for kind in ["RESOURCE", "PRINCIPAL"] {
            aws.answer(
                at("get-resource-share-associations").arg("--association-type", kind),
                json!({ "resourceShareAssociations": [
                    { "resourceShareArn": share_arn(1), "status": "ASSOCIATED" },
                    { "resourceShareArn": share_arn(9), "associatedEntity": "100000000001", "status": "ASSOCIATED" },
                    { "associatedEntity": "100000000001" },
                    7,
                ]}),
            );
        }
        let result = small_scan(&aws);
        assert_misfit(&result, &share_arn(1), "share status is not known");
        assert_eq!(
            result
                .ledger
                .entries
                .iter()
                .filter(|entry| entry.resource.kind.starts_with("ram:"))
                .count(),
            1
        );
        // The two unusable shares and, of each kind, the association of nothing.
        assert_eq!(result.unread.len(), 4, "{:?}", result.unread);
        assert!(result
            .unread
            .iter()
            .all(|unread| unread.code == "UnexpectedAnswer"));
        assert!(result.ledger.errors.is_empty());
    }

    #[test]
    fn the_demo_answers_replay_from_a_recording() {
        use crate::commands::scan::aws::ReplayAws;
        use crate::commands::scan::report;
        let mut aws = synth::acme();
        demo(&mut aws);
        let dir =
            std::env::temp_dir().join(format!("hops-scan-ipam-test-{}", uuid::Uuid::new_v4()));
        aws.dump(&dir).unwrap();
        let live = scan(&aws, &options(DEMO_REGIONS)).unwrap();
        let replayed = scan(&ReplayAws::new(dir.clone()), &options(DEMO_REGIONS)).unwrap();
        assert_eq!(report::json(&live), report::json(&replayed));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
