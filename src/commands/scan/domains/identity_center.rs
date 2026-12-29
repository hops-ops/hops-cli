//! IAM Identity Center: instance, groups, users, permission sets, assignments.
//!
//! Not implemented yet: this domain reads nothing and maps nothing, so its
//! resources are absent from the report rather than wrongly counted.

use super::organization;
use crate::commands::scan::core::{Ctx, MapCtx};
use serde::{Deserialize, Serialize};

/// Flip to true once this domain reads and maps its resources.
pub const SCANNED: bool = false;

pub const OPERATIONS: &[(&str, &str)] = &[];

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Inventory {}

pub fn collect(_ctx: &Ctx, _organization: &organization::Inventory) -> Inventory {
    Inventory::default()
}

pub fn map(_inventory: &super::Inventory, _out: &mut MapCtx) {}
