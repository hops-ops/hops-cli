//! IAM Identity Center and its identity store: the managed resource kinds the plan check can compare for this
//! domain (for example `PermissionSet.ssoadmin.aws.m.upbound.io`, `Group.identitystore.aws.m.upbound.io`), from `domains::identity_center::Inventory`.
//!
//! Only this domain's builder edits this file. Add one synthesizer function
//! and one `Kind` line per kind; `live/mod.rs` says how, and
//! `live/organization.rs` is a worked example. Nothing else needs to change:
//! `live/mod.rs` already chains this list into the registry.

use super::Kind;

pub(super) const KINDS: &[Kind] = &[];
