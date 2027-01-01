//! IPAM and RAM shares: the managed resources the `IPAM` and `RAMShare`
//! packages render, from `domains::ipam::Inventory`.
//!
//! | Managed resource | Imports | External name |
//! |---|---|---|
//! | `VPCIpam` | `ec2:ipam` | the IPAM id |
//! | `VPCIpamScope` | `ec2:ipam-scope` | the scope id |
//! | `VPCIpamPool` | `ec2:ipam-pool` | the pool id |
//! | `VPCIpamPoolCidr` | `ec2:ipam-pool-cidr` | `<cidr>_<pool id>` |
//! | `ResourceShare` | `ram:resource-share` | the share ARN |
//! | `ResourceAssociation` | `ram:resource-association` | `<share ARN>,<resource ARN>` |
//! | `PrincipalAssociation` | `ram:principal-association` | `<share ARN>,<principal>` |
//!
//! The external names are the provider's: `config/externalname.go` of
//! provider-upjet-aws gives the first five `IdentifierFromProvider` (the
//! Terraform id) and the two associations
//! `FormattedIdentifierFromProvider(",", "resource_share_arn", ...)`. The
//! Terraform ids are built in `internal/service/ec2/vpc_ipam_pool_cidr.go`
//! (`ipamPoolCIDRCreateResourceID`) and `internal/service/ram/
//! {resource,principal}_association.go` (`flex.FlattenResourceId`, two
//! parts) of terraform-provider-aws.
//!
//! The two packages render nothing else but `Usage` objects, which are not
//! managed resources.
//!
//! # Assumptions
//! - A resource in a state the provider's finder treats as gone is not live
//!   here either: an IPAM, scope or pool in `delete-complete`, a
//!   `deprovisioned` pool CIDR, a `DELETED` share. The inventory holds only
//!   `ASSOCIATED` associations, so any other is not found.
//! - `region` is where the scan read the resource: the IPAM's home region
//!   for everything in an IPAM, the share's region for a share and its
//!   associations.
//! - The provider finds a resource only through a provider config that
//!   reaches the account that owns it. (A pool shared through RAM can be
//!   read from the accounts it is shared with, but not managed there.) A
//!   resource that names no provider config is looked for in every account.
//! - A pool without a locale reports none here. (The provider reports the
//!   text `None`; no template sets a locale it was not given.)
//!
//! # Not read by the scan
//! - `ResourceShare.permissionArns`: the scan lists no permissions, and the
//!   RAM share package sets the field only when the spec states it.
//! - `VPCIpam.meteredAccount`, `VPCIpamPoolCidr.netmaskLength`,
//!   `.cidrAuthorizationContext`: reachable only through a `forProvider`
//!   override the scan never writes. The provider computes the first two when
//!   they are not stated (`vpc_ipam.go:78-83`,
//!   `vpc_ipam_pool_cidr.go:91-98`).

use super::{account_of, Kind, Live};
use crate::commands::scan::domains::ipam::{
    association_resource, cidr_resource, ipam_resource, pool_resource, scope_resource,
    share_resource, Ipam, Pool, Share,
};
use crate::commands::scan::domains::Inventory;
use serde_json::{json, Value};

const EC2: &str = "ec2.aws.m.upbound.io";
const RAM: &str = "ram.aws.m.upbound.io";

pub(super) const KINDS: &[Kind] = &[
    Kind {
        group: EC2,
        kind: "VPCIpam",
        ledger: "ec2:ipam",
        // A set in the provider's schema; AWS lists the regions in its own order.
        // Silence: `internal/service/ec2/vpc_ipam.go:197-209`.
        sets: &[
            "operatingRegions",
            "unstated:description",
            "unstated:enablePrivateGua",
            "unstated:tier=advanced",
        ],
        live: vpc_ipam,
    },
    Kind {
        group: EC2,
        kind: "VPCIpamScope",
        ledger: "ec2:ipam-scope",
        sets: &["unstated:description"],
        live: vpc_ipam_scope,
    },
    Kind {
        group: EC2,
        kind: "VPCIpamPool",
        ledger: "ec2:ipam-pool",
        // `internal/service/ec2/vpc_ipam_pool.go:34-215`, read back at `:311-338`.
        sets: &[
            "unstated:allocationDefaultNetmaskLength",
            "unstated:allocationMaxNetmaskLength",
            "unstated:allocationMinNetmaskLength",
            "unstated:autoImport",
            "unstated:awsService",
            "unstated:description",
            // AWS says `None` for a pool with no locale; the scan leaves it out.
            "unstated:locale=None|",
            "unstated:publicIpSource=|byoip",
            "unstated:publiclyAdvertisable",
            "unstated:sourceIpamPoolId",
            "unstated:sourceResource",
        ],
        live: vpc_ipam_pool,
    },
    Kind {
        group: EC2,
        kind: "VPCIpamPoolCidr",
        ledger: "ec2:ipam-pool-cidr",
        sets: &[],
        live: vpc_ipam_pool_cidr,
    },
    Kind {
        group: RAM,
        kind: "ResourceShare",
        ledger: "ram:resource-share",
        sets: &["permissionArns", "unstated:allowExternalPrincipals"],
        live: resource_share,
    },
    Kind {
        group: RAM,
        kind: "ResourceAssociation",
        ledger: "ram:resource-association",
        sets: &[],
        live: resource_association,
    },
    Kind {
        group: RAM,
        kind: "PrincipalAssociation",
        ledger: "ram:principal-association",
        sets: &[],
        live: principal_association,
    },
];

/// The pool with this id and its IPAM, unless the provider would call it gone.
fn pool<'i>(inventory: &'i Inventory, id: &str) -> Option<(&'i Ipam, &'i Pool)> {
    inventory
        .ipam
        .ipams
        .iter()
        .flat_map(|ipam| ipam.pools.iter().flatten().map(move |pool| (ipam, pool)))
        .find(|(_, pool)| pool.id == id && pool.state != "delete-complete")
}

/// The share with this ARN, unless the provider would call it gone.
fn share<'i>(inventory: &'i Inventory, arn: &str) -> Option<&'i Share> {
    inventory
        .ipam
        .shares
        .iter()
        .find(|share| share.arn == arn && share.status != "DELETED")
}

/// Whether the provider config of `rendered` reaches `account`.
fn reaches(inventory: &Inventory, rendered: &Value, account: &str) -> bool {
    account_of(inventory, rendered).is_none_or(|reached| reached == account)
}

/// Sets `key` when the inventory has a value for it.
fn put<T: Into<Value>>(at_provider: &mut Value, key: &str, value: Option<T>) {
    if let Some(value) = value {
        at_provider[key] = value.into();
    }
}

fn vpc_ipam(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let ipam = inventory
        .ipam
        .ipams
        .iter()
        .find(|ipam| ipam.id == external_name && ipam.state != "delete-complete")
        .filter(|ipam| reaches(inventory, rendered, &ipam.account))?;
    let operating_regions: Vec<Value> = ipam
        .operating_regions
        .iter()
        .map(|region| json!({ "regionName": region }))
        .collect();
    Some(Live {
        resource: ipam_resource(ipam),
        at_provider: json!({
            "id": ipam.id,
            "arn": ipam.arn,
            "description": ipam.description,
            "region": ipam.region,
            "operatingRegions": operating_regions,
            "privateDefaultScopeId": ipam.private_default_scope_id,
            "publicDefaultScopeId": ipam.public_default_scope_id,
            "tier": ipam.tier,
            "enablePrivateGua": ipam.enable_private_gua,
            "tags": ipam.tags,
        }),
        unread: &["meteredAccount"],
    })
}

fn vpc_ipam_scope(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let (ipam, scope) = inventory
        .ipam
        .ipams
        .iter()
        .flat_map(|ipam| ipam.scopes.iter().map(move |scope| (ipam, scope)))
        .find(|(_, scope)| scope.id == external_name && scope.state != "delete-complete")
        .filter(|(ipam, _)| reaches(inventory, rendered, &ipam.account))?;
    Some(Live {
        resource: scope_resource(ipam, scope),
        at_provider: json!({
            "id": scope.id,
            "arn": scope.arn,
            "description": scope.description,
            "ipamArn": ipam.arn,
            "ipamId": ipam.id,
            "region": ipam.region,
            "tags": scope.tags,
        }),
        unread: &[],
    })
}

fn vpc_ipam_pool(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let (ipam, pool) = pool(inventory, external_name)
        .filter(|(ipam, _)| reaches(inventory, rendered, &ipam.account))?;
    let mut at_provider = json!({
        "id": pool.id,
        "arn": pool.arn,
        "addressFamily": pool.address_family,
        "description": pool.description,
        "ipamScopeId": pool.scope_id,
        "ipamScopeType": pool.scope_type,
        "region": ipam.region,
        "autoImport": pool.auto_import,
        "allocationResourceTags": pool.allocation_resource_tags,
        "tags": pool.tags,
        "state": pool.state,
    });
    put(
        &mut at_provider,
        "sourceIpamPoolId",
        pool.source_pool_id.clone(),
    );
    put(&mut at_provider, "locale", pool.locale.clone());
    put(
        &mut at_provider,
        "publicIpSource",
        pool.public_ip_source.clone(),
    );
    put(&mut at_provider, "awsService", pool.aws_service.clone());
    put(
        &mut at_provider,
        "publiclyAdvertisable",
        pool.publicly_advertisable,
    );
    put(
        &mut at_provider,
        "allocationDefaultNetmaskLength",
        pool.allocation_default_netmask_length,
    );
    put(
        &mut at_provider,
        "allocationMinNetmaskLength",
        pool.allocation_min_netmask_length,
    );
    put(
        &mut at_provider,
        "allocationMaxNetmaskLength",
        pool.allocation_max_netmask_length,
    );
    let source = pool.source_resource.as_ref().map(|source| {
        json!({
            "resourceId": source.id,
            "resourceOwner": source.owner,
            "resourceRegion": source.region,
            "resourceType": source.kind,
        })
    });
    put(&mut at_provider, "sourceResource", source);
    Some(Live {
        resource: pool_resource(ipam, pool),
        at_provider,
        unread: &[],
    })
}

fn vpc_ipam_pool_cidr(
    inventory: &Inventory,
    external_name: &str,
    rendered: &Value,
) -> Option<Live> {
    // `<cidr>_<pool id>`: neither part holds an underscore.
    let (cidr, pool_id) = external_name.split_once('_')?;
    let (ipam, pool) =
        pool(inventory, pool_id).filter(|(ipam, _)| reaches(inventory, rendered, &ipam.account))?;
    let cidr = pool
        .cidrs
        .iter()
        .flatten()
        .find(|known| known.cidr == cidr && known.state != "deprovisioned")?;
    Some(Live {
        resource: cidr_resource(ipam, pool, &cidr.cidr),
        at_provider: json!({
            "id": external_name,
            "cidr": cidr.cidr,
            "ipamPoolId": pool.id,
            "region": ipam.region,
        }),
        unread: &["netmaskLength", "cidrAuthorizationContext"],
    })
}

fn resource_share(inventory: &Inventory, external_name: &str, rendered: &Value) -> Option<Live> {
    let share = share(inventory, external_name)
        .filter(|share| reaches(inventory, rendered, &share.account))?;
    Some(Live {
        resource: share_resource(share),
        at_provider: json!({
            "id": share.arn,
            "arn": share.arn,
            "name": share.name,
            "allowExternalPrincipals": share.allow_external_principals,
            "region": share.region,
            "tags": share.tags,
        }),
        unread: &["permissionArns"],
    })
}

/// The share and the associated entity an association's id names:
/// `<share ARN>,<entity>`. An id with a second comma (an IAM name may have
/// one) names nothing: the provider wants two parts (`flex.go:255-281`).
fn association<'i>(
    inventory: &'i Inventory,
    external_name: &str,
    rendered: &Value,
    entities: fn(&Share) -> &Option<Vec<String>>,
) -> Option<(&'i Share, &'i String)> {
    let (arn, entity) = external_name
        .split_once(',')
        .filter(|(_, entity)| !entity.contains(','))?;
    let share =
        share(inventory, arn).filter(|share| reaches(inventory, rendered, &share.account))?;
    let entity = entities(share)
        .iter()
        .flatten()
        .find(|known| *known == entity)?;
    Some((share, entity))
}

fn resource_association(
    inventory: &Inventory,
    external_name: &str,
    rendered: &Value,
) -> Option<Live> {
    let (share, resource) =
        association(inventory, external_name, rendered, |share| &share.resources)?;
    Some(Live {
        resource: association_resource(share, "ram:resource-association", resource),
        at_provider: json!({
            "id": external_name,
            "resourceArn": resource,
            "resourceShareArn": share.arn,
            "region": share.region,
        }),
        unread: &[],
    })
}

fn principal_association(
    inventory: &Inventory,
    external_name: &str,
    rendered: &Value,
) -> Option<Live> {
    let (share, principal) = association(inventory, external_name, rendered, |share| {
        &share.principals
    })?;
    Some(Live {
        resource: association_resource(share, "ram:principal-association", principal),
        at_provider: json!({
            "id": external_name,
            "principal": principal,
            "resourceShareArn": share.arn,
            "region": share.region,
        }),
        unread: &[],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scan::core::Disposition;
    use crate::commands::scan::verify::testing::{demo, known_differences, plan_of, under, Status};
    use std::collections::BTreeSet;

    const IPAM: &str = "ipam-0a1b2c3d4e5f6a7b0";
    const POOLS_SHARE: &str =
        "arn:aws:ram:us-east-1:444444444444:resource-share/7ab63972-b505-4e2a-920d-6f5d3a1c0e11";
    const CA_SHARE: &str =
        "arn:aws:ram:us-east-1:555555555555:resource-share/3e4f5a6b-7c8d-4e9f-a0b1-c2d3e4f5a6b7";
    const NOTHING: Value = Value::Null;

    fn pool_id(tail: &str) -> String {
        format!("ipam-pool-0a1b2c3d4e5f6a7b{tail}")
    }

    #[test]
    fn an_ipam_reports_what_its_pools_wait_for() {
        let result = demo();
        let live = vpc_ipam(&result.inventory, IPAM, &NOTHING).expect("the IPAM");
        assert_eq!(live.resource.kind, "ec2:ipam");
        assert_eq!(live.resource.account.as_deref(), Some("444444444444"));
        assert_eq!(
            live.at_provider,
            json!({
                "id": IPAM,
                "arn": "arn:aws:ec2::444444444444:ipam/ipam-0a1b2c3d4e5f6a7b0",
                "description": "Acme address plan",
                "region": "us-east-1",
                "operatingRegions": [{ "regionName": "eu-west-1" }, { "regionName": "us-east-1" }, { "regionName": "us-west-2" }],
                // A top-level pool renders only once it sees these.
                "privateDefaultScopeId": "ipam-scope-0a1b2c3d4e5f6a7b1",
                "publicDefaultScopeId": "ipam-scope-0a1b2c3d4e5f6a7b2",
                "tier": "advanced",
                "enablePrivateGua": false,
                "tags": { "CostCenter": "platform", "Name": "acme" },
            })
        );
        assert!(vpc_ipam(&result.inventory, "ipam-0000000000000000f", &NOTHING).is_none());
        // An id of another kind is not an IPAM.
        assert!(vpc_ipam(&result.inventory, &pool_id("a"), &NOTHING).is_none());
    }

    #[test]
    fn a_scope_names_its_ipam() {
        let result = demo();
        let live = vpc_ipam_scope(&result.inventory, "ipam-scope-0a1b2c3d4e5f6a7b3", &NOTHING)
            .expect("the lab scope");
        assert_eq!(live.resource.kind, "ec2:ipam-scope");
        assert_eq!(
            live.at_provider,
            json!({
                "id": "ipam-scope-0a1b2c3d4e5f6a7b3",
                "arn": "arn:aws:ec2::444444444444:ipam-scope/ipam-scope-0a1b2c3d4e5f6a7b3",
                "description": "Lab networks, overlapping on purpose",
                "ipamArn": "arn:aws:ec2::444444444444:ipam/ipam-0a1b2c3d4e5f6a7b0",
                "ipamId": IPAM,
                "region": "us-east-1",
                "tags": { "Name": "lab" },
            })
        );
        // A default scope is live too; the ledger keeps it out of scope.
        assert!(
            vpc_ipam_scope(&result.inventory, "ipam-scope-0a1b2c3d4e5f6a7b1", &NOTHING).is_some()
        );
        assert!(vpc_ipam_scope(&result.inventory, "ipam-scope-gone", &NOTHING).is_none());
    }

    #[test]
    fn a_pool_reports_what_its_children_wait_for() {
        let result = demo();
        let inventory = &result.inventory;

        let child = vpc_ipam_pool(inventory, &pool_id("b"), &NOTHING).expect("the us-east-1 pool");
        assert_eq!(child.resource.kind, "ec2:ipam-pool");
        assert_eq!(
            child.at_provider,
            json!({
                "id": pool_id("b"),
                // The Foundation resolves a share's `ipamPoolRef` to this.
                "arn": format!("arn:aws:ec2::444444444444:ipam-pool/{}", pool_id("b")),
                "addressFamily": "ipv4",
                "description": "US East (N. Virginia)",
                // A child pool renders only once it sees its parent's.
                "ipamScopeId": "ipam-scope-0a1b2c3d4e5f6a7b1",
                "ipamScopeType": "private",
                "sourceIpamPoolId": pool_id("a"),
                "locale": "us-east-1",
                "region": "us-east-1",
                "autoImport": true,
                "allocationDefaultNetmaskLength": 16,
                "allocationMinNetmaskLength": 16,
                "allocationMaxNetmaskLength": 24,
                "allocationResourceTags": { "ipam": "acme" },
                "tags": { "Name": "use1" },
                "state": "create-complete",
            })
        );

        // What a pool does not have is left out, not written empty.
        let top = vpc_ipam_pool(inventory, &pool_id("a"), &NOTHING).expect("the top pool");
        for absent in [
            "sourceIpamPoolId",
            "locale",
            "publicIpSource",
            "awsService",
            "allocationDefaultNetmaskLength",
        ] {
            assert!(top.at_provider.get(absent).is_none(), "{absent}");
        }

        let public =
            vpc_ipam_pool(inventory, &pool_id("4"), &NOTHING).expect("the public IPv6 pool");
        assert_eq!(
            public.at_provider["ipamScopeId"],
            "ipam-scope-0a1b2c3d4e5f6a7b2"
        );
        assert_eq!(public.at_provider["publicIpSource"], "amazon");
        assert_eq!(public.at_provider["awsService"], "ec2");
        assert_eq!(public.at_provider["addressFamily"], "ipv6");

        // A pool of the IPAM that is not adopted is live all the same.
        let other = vpc_ipam_pool(inventory, "ipam-pool-0d0e0f0a0b0c0d0ea", &NOTHING)
            .expect("the dev pool");
        assert_eq!(other.resource.account.as_deref(), Some("999999999999"));
        assert_eq!(other.at_provider["region"], "eu-west-1");
        assert!(vpc_ipam_pool(inventory, "ipam-pool-gone", &NOTHING).is_none());
    }

    #[test]
    fn a_pool_cidr_is_found_by_cidr_and_pool() {
        let result = demo();
        let inventory = &result.inventory;
        let name = format!("10.16.0.0/12_{}", pool_id("c"));
        let live = vpc_ipam_pool_cidr(inventory, &name, &NOTHING).expect("a provisioned CIDR");
        assert_eq!(live.resource.kind, "ec2:ipam-pool-cidr");
        assert_eq!(live.resource.id, name);
        assert_eq!(
            live.at_provider,
            json!({ "id": name, "cidr": "10.16.0.0/12", "ipamPoolId": pool_id("c"), "region": "us-east-1" })
        );
        // IPv6: the colons are part of the CIDR.
        let v6 = format!("fd7a:c3e0:1200::/40_{}", pool_id("e"));
        assert_eq!(
            vpc_ipam_pool_cidr(inventory, &v6, &NOTHING)
                .expect("an IPv6 CIDR")
                .at_provider["cidr"],
            "fd7a:c3e0:1200::/40"
        );

        // The second CIDR of the same pool.
        let second = format!("10.32.0.0/12_{}", pool_id("c"));
        assert_eq!(
            vpc_ipam_pool_cidr(inventory, &second, &NOTHING)
                .expect("a second CIDR")
                .at_provider["cidr"],
            "10.32.0.0/12"
        );

        // Not in the pool now: the provider does not find it.
        assert!(vpc_ipam_pool_cidr(
            inventory,
            &format!("10.48.0.0/12_{}", pool_id("c")),
            &NOTHING
        )
        .is_none());
        // Another pool's CIDR, an unknown pool, and names that are no CIDR id.
        assert!(vpc_ipam_pool_cidr(
            inventory,
            &format!("10.16.0.0/12_{}", pool_id("a")),
            &NOTHING
        )
        .is_none());
        assert!(vpc_ipam_pool_cidr(inventory, "10.16.0.0/12_ipam-pool-gone", &NOTHING).is_none());
        for odd in ["", "10.16.0.0/12", &pool_id("c"), "_", "10.16.0.0/12_"] {
            assert!(
                vpc_ipam_pool_cidr(inventory, odd, &NOTHING).is_none(),
                "{odd:?}"
            );
        }
    }

    #[test]
    fn a_share_is_found_by_arn_unless_it_is_deleted() {
        let result = demo();
        let inventory = &result.inventory;
        let live = resource_share(inventory, CA_SHARE, &NOTHING).expect("the CA share");
        assert_eq!(live.resource.kind, "ram:resource-share");
        assert_eq!(live.resource.account.as_deref(), Some("555555555555"));
        assert_eq!(
            live.at_provider,
            json!({
                "id": CA_SHARE,
                "arn": CA_SHARE,
                "name": "Private CA",
                "allowExternalPrincipals": false,
                "region": "us-east-1",
                "tags": { "team": "security" },
            })
        );
        // The scan lists no permissions.
        assert_eq!(live.unread, ["permissionArns"]);

        let deleted = "arn:aws:ram:eu-west-1:444444444444:resource-share/1c2d3e4f-0a1b-4c2d-8e3f-4a5b6c7d8e9f";
        assert!(inventory
            .ipam
            .shares
            .iter()
            .any(|share| share.arn == deleted));
        assert!(resource_share(inventory, deleted, &NOTHING).is_none());
        assert!(resource_share(inventory, "Private CA", &NOTHING).is_none());
    }

    #[test]
    fn an_association_is_found_by_share_and_entity() {
        let result = demo();
        let inventory = &result.inventory;

        let pool_arn = format!("arn:aws:ec2::444444444444:ipam-pool/{}", pool_id("b"));
        let name = format!("{POOLS_SHARE},{pool_arn}");
        let resource = resource_association(inventory, &name, &NOTHING).expect("a shared pool");
        assert_eq!(resource.resource.kind, "ram:resource-association");
        assert_eq!(resource.resource.id, name);
        assert_eq!(
            resource.at_provider,
            json!({ "id": name, "resourceArn": pool_arn, "resourceShareArn": POOLS_SHARE, "region": "us-east-1" })
        );

        // An account is a principal by its bare id, an OU by its ARN.
        let name = format!("{CA_SHARE},888888888888");
        let account = principal_association(inventory, &name, &NOTHING).expect("an account");
        assert_eq!(account.resource.kind, "ram:principal-association");
        assert_eq!(
            account.at_provider,
            json!({ "id": name, "principal": "888888888888", "resourceShareArn": CA_SHARE, "region": "us-east-1" })
        );
        let unit =
            format!("{CA_SHARE},arn:aws:organizations::111111111111:ou/o-acme0demo1/ou-demo-prod");
        assert_eq!(
            principal_association(inventory, &unit, &NOTHING)
                .expect("an OU")
                .resource
                .id,
            unit
        );
        for principal in [
            "arn:aws:iam::777777777777:role/cert-issuer",
            "arn:aws:iam::777777777777:user/pki/alice",
            "pca-connector-ad.amazonaws.com",
        ] {
            let live =
                principal_association(inventory, &format!("{CA_SHARE},{principal}"), &NOTHING)
                    .expect(principal);
            assert_eq!(live.at_provider["principal"], principal);
        }

        // Shared with it, but the provider cannot read back an id in three parts.
        let mut with_comma = demo().inventory;
        let user = "arn:aws:iam::777777777777:user/doe,jane";
        let ca = with_comma
            .ipam
            .shares
            .iter_mut()
            .find(|share| share.arn == CA_SHARE)
            .unwrap();
        ca.principals.as_mut().unwrap().push(user.to_string());
        assert!(
            principal_association(&with_comma, &format!("{CA_SHARE},{user}"), &NOTHING).is_none()
        );

        // A resource is not a principal, nor the other way round.
        assert!(
            principal_association(inventory, &format!("{POOLS_SHARE},{pool_arn}"), &NOTHING)
                .is_none()
        );
        assert!(
            resource_association(inventory, &format!("{CA_SHARE},888888888888"), &NOTHING)
                .is_none()
        );
        // The entity of another share, an unknown share, and names that are no association id.
        assert!(
            principal_association(inventory, &format!("{POOLS_SHARE},888888888888"), &NOTHING)
                .is_none()
        );
        assert!(principal_association(
            inventory,
            "arn:aws:ram:us-east-1:1:resource-share/x,888888888888",
            &NOTHING
        )
        .is_none());
        for odd in ["", ",", CA_SHARE, "888888888888"] {
            assert!(
                principal_association(inventory, odd, &NOTHING).is_none(),
                "{odd:?}"
            );
            assert!(
                resource_association(inventory, odd, &NOTHING).is_none(),
                "{odd:?}"
            );
        }
    }

    #[test]
    fn an_empty_inventory_has_nothing_live() {
        let inventory = Inventory::default();
        for known in KINDS {
            for name in ["", IPAM, CA_SHARE, "10.0.0.0/8_ipam-pool-1", "a,b"] {
                assert!(
                    (known.live)(&inventory, name, &NOTHING).is_none(),
                    "{} {name:?}",
                    known.kind
                );
            }
        }
    }

    /// Every resource this domain's map adopted is found again under the
    /// provider's id for it, and is the ledger's own resource: kind, id,
    /// name, account and region.
    #[test]
    fn every_adopted_resource_is_found_under_its_provider_id() {
        let result = demo();
        let mut checked = BTreeSet::new();
        for entry in &result.ledger.entries {
            let Some(known) = KINDS
                .iter()
                .find(|known| known.ledger == entry.resource.kind)
            else {
                continue;
            };
            if !matches!(entry.disposition, Disposition::Adopted { .. }) {
                continue;
            }
            let live = (known.live)(&result.inventory, &entry.resource.id, &NOTHING)
                .unwrap_or_else(|| {
                    panic!(
                        "{} {} is adopted but not found live",
                        known.kind, entry.resource.id
                    )
                });
            assert_eq!(live.resource, entry.resource);
            assert_eq!(
                live.at_provider["id"],
                entry.resource.id.as_str(),
                "{}",
                known.kind
            );
            checked.insert(known.kind);
        }
        // The demo adopts something of every kind.
        assert_eq!(checked.len(), KINDS.len(), "{checked:?}");
    }

    // Renders the demo's Foundation, its second IPAM and its Networks with
    // the real packages. Run with:
    //
    //   HOPS_PACKAGES_DIR=<dir> HOPS_PACKAGE_OVERRIDES=<dir>:<dir> \
    //     cargo test --bin hops-cli scan::verify::live::ipam -- --ignored --nocapture
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn the_demo_imports_render_and_plan_no_change() {
        let result = demo();
        let report = plan_of(&result, &["Foundation", "IPAM", "Network"]);
        for xr in &report.xrs {
            assert_eq!(xr.problems, Vec::<String>::new(), "{}", xr.xr);
        }

        let mut rendered = under(&report, "IPAM");
        rendered.extend(under(&report, "RAMShare"));
        // Of the networks, the planning pools.
        rendered.extend(
            under(&report, "Network")
                .into_iter()
                .filter(|resource| resource.kind.starts_with("VPCIpam")),
        );
        let count = |kind: &str| {
            rendered
                .iter()
                .filter(|resource| resource.kind == kind)
                .count()
        };
        // Everything the specs state renders: two IPAMs, one custom scope,
        // eighteen pools (eleven in the Foundation's IPAM, three in the
        // other, four planning pools in two networks) with a CIDR each, but
        // for one with none and one with two, three shares and what each
        // shares with whom.
        assert_eq!(
            [
                "VPCIpam",
                "VPCIpamScope",
                "VPCIpamPool",
                "VPCIpamPoolCidr",
                "ResourceShare",
                "ResourceAssociation",
                "PrincipalAssociation"
            ]
            .map(count),
            [2, 1, 18, 18, 3, 5, 9]
        );
        let below = |xr: &str| {
            rendered
                .iter()
                .filter(|resource| resource.owner.starts_with(xr))
                .count()
        };
        assert_eq!(
            (
                below("IPAM/ipam-c0d0e0"),
                below("Foundation/acme > Network/acme-billing")
            ),
            (7, 4)
        );

        for resource in &rendered {
            println!(
                "{}/{}: {:?} {}",
                resource.kind, resource.name, resource.status, resource.detail
            );
            assert_eq!(
                resource.management_policies,
                ["Observe"],
                "{}",
                resource.name
            );
            // References are resolved within the render (a pool's scope, an
            // association's share), and an association is found by the id
            // the provider derives, `<share ARN>,<entity>`: nothing differs.
            assert_eq!(
                (resource.status, &resource.differences),
                (Status::AdoptedExact, &Vec::new()),
                "{}/{}: {}",
                resource.kind,
                resource.name,
                resource.detail
            );
        }

        // The ledger and the render agree on IPAM resources and shares.
        let mine = |kind: &str| kind.starts_with("ec2:ipam") || kind == "ram:resource-share";
        let unimported: Vec<_> = report
            .adopted_but_not_imported
            .iter()
            .filter(|missing| mine(&missing.live.kind))
            .map(|missing| &missing.live.id)
            .collect();
        assert_eq!(unimported, Vec::<&String>::new());
        let unadopted: Vec<_> = report
            .imported_but_not_adopted
            .iter()
            .filter(|extra| mine(&extra.live.kind) || extra.live.kind.starts_with("ram:"))
            .map(|extra| &extra.live.id)
            .collect();
        assert_eq!(unadopted, Vec::<&String>::new());
    }

    /// The same files with something wrong in them: what the packages render
    /// from that is not proven, and nothing else is known to differ.
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn demo_imports_with_something_wrong_are_not_exact() {
        let named = |list: &mut Value, name: &str, change: &dyn Fn(&mut Value)| {
            change(
                list.as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|item| item["name"] == name)
                    .unwrap(),
            );
        };
        let mut result = demo();
        for manifest in &mut result.manifests {
            let xr = format!(
                "{}/{}",
                manifest.document["kind"].as_str().unwrap(),
                manifest.document["metadata"]["name"].as_str().unwrap()
            );
            let spec = &mut manifest.document["spec"];
            match xr.as_str() {
                "Foundation/acme" => {
                    // The CIDR of a planning pool, named as if in the pool above it.
                    named(&mut spec["networks"], "checkout", &|network| {
                        let planning = &mut network["ipam"]["resourcePlanning"];
                        planning["ipv6"]["cidrExternalName"] =
                            json!(format!("fd7a:c3e0:1210:1300::/56_{}", pool_id("f")));
                    });
                    named(&mut spec["networks"], "billing", &|network| {
                        network["ipam"]["resourcePlanning"]["ipv6"]["publicIpSource"] =
                            json!("byoip");
                    });
                    named(
                        &mut spec["ipam"]["pools"]["ipv4"],
                        "core-eu-ipv4",
                        &|pool| {
                            pool["forProvider"]["sourceResource"]["resourceId"] =
                                json!("vpc-0a440001");
                        },
                    );
                    // A second CIDR that is not the one named, and one that
                    // is not in the pool any more.
                    named(&mut spec["ipam"]["pools"]["ipv4"], "euw1", &|pool| {
                        let further = pool["additionalCidrs"].as_array_mut().unwrap();
                        further[0]["cidr"] = json!("10.33.0.0/16");
                        let gone = format!("10.48.0.0/12_{}", pool_id("c"));
                        further.push(
                            json!({ "name": "gone", "cidr": "10.48.0.0/12", "externalName": gone }),
                        );
                    });
                    // What the package fills in for a public IPv6 pool: a
                    // service, and a CIDR.
                    named(
                        &mut spec["ipam"]["pools"]["ipv6"]["gua"],
                        "byoip-v6",
                        &|pool| {
                            pool.as_object_mut().unwrap().remove("provisionCidr");
                            pool["forProvider"]
                                .as_object_mut()
                                .unwrap()
                                .remove("awsService");
                        },
                    );
                    // A role, a user and a service the share is not with.
                    named(&mut spec["ramShares"], "private-ca", &|share| {
                        let principals = &mut share["principals"];
                        named(principals, "cert-issuer", &|role| {
                            role["arn"] = json!("arn:aws:iam::777777777777:role/pki/cert-issuer")
                        });
                        named(principals, "alice", &|user| {
                            user["arn"] = json!("arn:aws:iam::777777777777:user/alice")
                        });
                        named(principals, "pca-connector-ad", &|service| {
                            service["id"] = json!("pca-connector-scep.amazonaws.com")
                        });
                    });
                    // A unit and a pool the share is not of.
                    named(&mut spec["ramShares"], "byoip", &|share| {
                        named(&mut share["principals"], "ou-demo-prod", &|unit| {
                            unit["arn"] = json!("arn:aws:organizations::111111111111:ou/o-acme0demo1/ou-demo-security");
                        });
                        share["resources"][0]["ipamPoolRef"] = json!("public-v4");
                    });
                }
                "IPAM/ipam-c0d0e0" => {
                    spec["forProvider"]["tier"] = json!("advanced");
                    named(&mut spec["pools"]["ipv4"], "ci-runners", &|pool| {
                        pool["sourcePoolRef"] = json!("dev")
                    });
                }
                _ => {}
            }
        }
        let report = plan_of(&result, &["Foundation", "IPAM", "Network"]);
        let found: BTreeSet<(String, String, String)> = report
            .xrs
            .iter()
            .flat_map(|xr| &xr.resources)
            .filter(|resource| resource.status != Status::OutsideAws)
            .filter(|resource| {
                let adopted = matches!(
                    resource.status,
                    Status::AdoptedExact | Status::AdoptedWithDifferences
                );
                !adopted || !known_differences(resource).is_empty()
            })
            .map(|resource| {
                println!(
                    "{}/{}: {:?} {} {:?}",
                    resource.kind,
                    resource.name,
                    resource.status,
                    resource.detail,
                    resource.differences
                );
                let paths: Vec<&str> = known_differences(resource)
                    .iter()
                    .map(|difference| difference.path.as_str())
                    .collect();
                let id = resource.external_name.clone().unwrap_or_default();
                (id, format!("{:?}", resource.status), paths.join(" "))
            })
            .collect();
        let byoip = "arn:aws:ram:us-east-1:444444444444:resource-share/5c6d7e8f-9a0b-4c1d-8e2f-3a4b5c6d7e8f";
        let differs = |id: String, path: &str| {
            (
                id,
                "AdoptedWithDifferences".to_string(),
                format!("spec.forProvider.{path}"),
            )
        };
        let nothing = |id: String| (id, "WouldCreate".to_string(), String::new());
        assert_eq!(
            found,
            BTreeSet::from([
                nothing(format!("fd7a:c3e0:1210:1300::/56_{}", pool_id("f"))),
                differs(pool_id("3"), "sourceResource.resourceId"),
                nothing(format!(
                    "{byoip},arn:aws:organizations::111111111111:ou/o-acme0demo1/ou-demo-security"
                )),
                nothing(format!(
                    "{byoip},arn:aws:ec2::444444444444:ipam-pool/{}",
                    pool_id("1")
                )),
                differs(format!("10.32.0.0/12_{}", pool_id("c")), "cidr"),
                nothing(format!("10.48.0.0/12_{}", pool_id("c"))),
                differs(pool_id("0"), "awsService"),
                // The CIDR the package would ask for: nothing says which it is.
                (String::new(), "WouldNotFind".to_string(), String::new()),
                nothing(format!(
                    "{CA_SHARE},arn:aws:iam::777777777777:role/pki/cert-issuer"
                )),
                nothing(format!("{CA_SHARE},arn:aws:iam::777777777777:user/alice")),
                nothing(format!("{CA_SHARE},pca-connector-scep.amazonaws.com")),
                differs("ipam-0d0e0f0a0b0c0d0e0".to_string(), "tier"),
                differs(
                    "ipam-pool-0d0e0f0a0b0c0d0ec".to_string(),
                    "sourceIpamPoolId"
                ),
                differs(pool_id("9"), "publicIpSource"),
            ])
        );
    }
}
