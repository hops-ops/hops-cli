//! Compares what a composition sets in `spec.forProvider` with the live
//! resource, field by field.
//!
//! Only fields the composition sets are compared; a live field it leaves
//! alone is not a difference. Everything else is conservative: unless a rule
//! below says two values are the same, they differ.
//!
//! The rules (the whole normalization; there is nothing else):
//! - **Objects** are compared key by key, over the rendered keys only.
//! - **Maps** are one value, not an object of fields: the provider sends
//!   the whole map, so a live entry the composition does not set is a
//!   difference too (it would be removed). A map is a key named `tags`, at
//!   any depth (in a nested block or a list item too), and every object the
//!   kind's registry entry names in `sets` (`resourceTags`, `labels`): a
//!   map is a set of entries. A rendered object that is neither is a block,
//!   compared key by key; the two cannot be told apart without the
//!   provider's schema, which is why a kind declares its maps.
//!   Under a key named `tags`, live entries whose key starts with `aws:`
//!   are ignored: AWS owns them and nobody can set or remove them. A
//!   declared map gets no such allowance.
//! - **`tagsAll`** is never compared: the provider computes it (the tags
//!   plus the provider config's default tags) and no composition can set it.
//! - **Lists** are compared in order and by length, except the lists the
//!   kind's registry entry names as sets, which are compared as multisets.
//! - **Scalars**: a number and a string are the same when the string is
//!   exactly the number's decimal form (`3600`, `"3600"`, `3600.0`), and a
//!   boolean and the strings `"true"`/`"false"` likewise. Nothing else is
//!   coerced: `"007"` is not `7`, and case matters.
//! - **Empty is absent**: a rendered `null`, `""`, `[]` or `{}` equals a live
//!   field that is absent or empty. The providers' Terraform layer cannot
//!   tell these apart. A rendered `false` or `0` is not empty.
//! - **References** (`...Ref`, `...Refs`, `...Selector`) are resolved
//!   before the comparison, within the rendered set (`references.rs`); the
//!   field they fill is then compared like any other. One that could not be
//!   resolved is still here: it is reported as unchecked, with the reason,
//!   and its resource is not counted as exact.
//! - **`spec.initProvider`** is compared by the same rules as
//!   `spec.forProvider`. An import never applies it, but once the resource
//!   is managed the provider does, so a value there that is not the live
//!   one is a planned change waiting.
//! - A rendered field with no live value is a difference. It says "not read
//!   by the scan" when the kind's synthesizer declares the field unread, and
//!   "no live value" otherwise.

use super::live::Live;
use serde::Serialize;
use serde_json::{Map, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Why {
    /// Both values are known and they are not the same.
    Differs,
    /// The composition sets it; the live resource has no such value.
    NoLiveValue,
    /// The composition sets it; the scan does not read it, so it cannot be compared.
    NotRead,
    /// Set through a reference the plan check could not resolve.
    Reference,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Difference {
    /// Path from the managed resource's root, `spec.forProvider...`.
    pub path: String,
    /// `null` when the difference is a live value the composition does not set.
    pub rendered: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live: Option<Value>,
    pub why: Why,
    /// For an unresolved reference: why it could not be resolved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// What a managed resource's `spec.forProvider` sets that is not known to
/// equal `live`. `sets` is the kind's (`live::Kind`). For the domains' tests
/// of their kinds; the check itself goes through [`differences_at`].
#[cfg(test)]
pub fn differences(for_provider: &Value, live: &Live, sets: &[&str]) -> Vec<Difference> {
    differences_at("spec.forProvider", for_provider, live, sets)
}

/// `root` is where `parameters` sits in the managed resource:
/// `spec.forProvider` or `spec.initProvider`.
pub fn differences_at(root: &str, parameters: &Value, live: &Live, sets: &[&str]) -> Vec<Difference> {
    let mut walk = Walk { sets, unread: live.unread, found: Vec::new() };
    walk.value(root, "", parameters, Some(&live.at_provider));
    // By path, so the report does not depend on map iteration order.
    walk.found.sort_by(|a, b| a.path.cmp(&b.path));
    walk.found
}

struct Walk<'a> {
    sets: &'a [&'a str],
    unread: &'a [&'a str],
    found: Vec<Difference>,
}

fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.is_empty(),
        Value::Array(items) => items.is_empty(),
        Value::Object(fields) => fields.is_empty(),
        Value::Bool(_) | Value::Number(_) => false,
    }
}

fn is_reference(key: &str) -> bool {
    key.ends_with("Ref") || key.ends_with("Refs") || key.ends_with("Selector")
}

/// The text two scalars must share to be the same value.
fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Number(number) => Some(match number.as_f64() {
            // Integral floats print as integers; i64/u64 already do.
            Some(float) if number.is_f64() && float.fract() == 0.0 && float.abs() < 1e15 => {
                format!("{float:.0}")
            }
            _ => number.to_string(),
        }),
        _ => None,
    }
}

fn child_path(path: &str, key: &str) -> String {
    if key.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-') {
        format!("{path}.{key}")
    } else {
        format!("{path}[{key}]")
    }
}

fn child_schema(schema: &str, key: &str) -> String {
    if schema.is_empty() {
        key.to_string()
    } else {
        format!("{schema}.{key}")
    }
}

impl Walk<'_> {
    fn note(&mut self, path: &str, rendered: &Value, live: Option<&Value>, why: Why) {
        self.found.push(Difference {
            path: path.to_string(),
            rendered: rendered.clone(),
            live: live.cloned(),
            why,
            note: None,
        });
    }

    /// `schema` is the path below `forProvider` without list indexes.
    fn missing(&self, schema: &str) -> Why {
        let top = schema.split('.').next().unwrap_or_default();
        if self.unread.contains(&top) {
            Why::NotRead
        } else {
            Why::NoLiveValue
        }
    }

    /// A field's value.
    fn value(&mut self, path: &str, schema: &str, rendered: &Value, live: Option<&Value>) {
        let is_tags = schema.rsplit('.').next() == Some("tags");
        if let (true, Value::Object(map)) = (is_tags || self.sets.contains(&schema), rendered) {
            return self.map(path, schema, map, live, is_tags);
        }
        self.item(path, schema, rendered, live);
    }

    /// A field's value that is not a map, or one item of a list. An item
    /// has its list's `schema`, and an object there is a block: `sets`
    /// names the list, not a map.
    fn item(&mut self, path: &str, schema: &str, rendered: &Value, live: Option<&Value>) {
        if is_empty(rendered) && live.is_none_or(is_empty) {
            return;
        }
        match (rendered, live) {
            // An object with no live counterpart still recurses, so each
            // field the composition sets is named.
            (Value::Object(fields), None | Some(Value::Object(_))) => {
                for (key, value) in fields {
                    let path = child_path(path, key);
                    if is_reference(key) {
                        self.note(&path, value, None, Why::Reference);
                    } else if key != "tagsAll" {
                        let live = live.and_then(|live| live.get(key));
                        self.value(&path, &child_schema(schema, key), value, live);
                    }
                }
            }
            (_, None) => {
                let why = self.missing(schema);
                self.note(path, rendered, None, why);
            }
            (Value::Array(items), Some(Value::Array(live_items))) => {
                if self.sets.contains(&schema) {
                    if !self.same_set(schema, items, live_items) {
                        self.note(path, rendered, live, Why::Differs);
                    }
                } else if items.len() != live_items.len() {
                    self.note(path, rendered, live, Why::Differs);
                } else {
                    for (index, (item, live_item)) in items.iter().zip(live_items).enumerate() {
                        self.item(&format!("{path}[{index}]"), schema, item, Some(live_item));
                    }
                }
            }
            (rendered, Some(live_value)) => {
                let same = match (scalar_text(rendered), scalar_text(live_value)) {
                    (Some(rendered), Some(live)) => rendered == live,
                    _ => false,
                };
                if !same {
                    self.note(path, rendered, live, Why::Differs);
                }
            }
        }
    }

    /// A map the provider replaces whole. `aws_owned`: live `aws:` entries
    /// are nobody's to set or remove.
    fn map(&mut self, path: &str, schema: &str, tags: &Map<String, Value>, live: Option<&Value>, aws_owned: bool) {
        let empty = Map::new();
        let live_tags = match live {
            None | Some(Value::Null) => &empty,
            Some(Value::Object(live_tags)) => live_tags,
            Some(other) => return self.note(path, &Value::Object(tags.clone()), Some(other), Why::Differs),
        };
        for (key, value) in tags {
            let path = child_path(path, key);
            match live_tags.get(key) {
                Some(live_value) if scalar_text(value) == scalar_text(live_value) && scalar_text(value).is_some() => {}
                Some(live_value) => self.note(&path, value, Some(live_value), Why::Differs),
                None if live.is_none() => {
                    let why = self.missing(schema);
                    self.note(&path, value, None, why);
                }
                None => self.note(&path, value, None, Why::NoLiveValue),
            }
        }
        for (key, live_value) in live_tags {
            if !tags.contains_key(key) && !(aws_owned && key.starts_with("aws:")) {
                self.note(&child_path(path, key), &Value::Null, Some(live_value), Why::Differs);
            }
        }
    }

    /// True when every rendered item matches a live item of its own and no
    /// live item is left over.
    fn same_set(&self, schema: &str, items: &[Value], live_items: &[Value]) -> bool {
        if items.len() != live_items.len() {
            return false;
        }
        let mut unmatched: Vec<&Value> = live_items.iter().collect();
        items.iter().all(|item| {
            let found = unmatched.iter().position(|live_item| {
                let mut probe = Walk { sets: self.sets, unread: self.unread, found: Vec::new() };
                probe.item("", schema, item, Some(live_item));
                probe.found.is_empty()
            });
            found.map(|index| unmatched.swap_remove(index)).is_some()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scan::core::Resource;
    use serde_json::json;

    fn live(at_provider: Value) -> Live {
        Live { resource: Resource::new("test:thing", "t-1"), at_provider, unread: &[] }
    }

    fn paths(found: &[Difference]) -> Vec<(&str, Why)> {
        found.iter().map(|difference| (difference.path.as_str(), difference.why)).collect()
    }

    #[test]
    fn only_fields_the_composition_sets_are_compared() {
        let rendered = json!({ "name": "Prod", "parentId": "r-1" });
        let observed = live(json!({ "name": "Prod", "parentId": "r-1", "arn": "arn:aws:...", "id": "ou-1" }));
        assert_eq!(differences(&rendered, &observed, &[]), Vec::new());
    }

    #[test]
    fn a_different_value_is_reported_with_both_sides() {
        let rendered = json!({ "name": "log-archive", "email": "a@example.com" });
        let observed = live(json!({ "name": "Log Archive", "email": "a@example.com" }));
        assert_eq!(
            differences(&rendered, &observed, &[]),
            vec![Difference {
                path: "spec.forProvider.name".to_string(),
                rendered: json!("log-archive"),
                live: Some(json!("Log Archive")),
                why: Why::Differs,
                note: None,
            }]
        );
    }

    #[test]
    fn nested_objects_and_ordered_lists_are_compared_in_place() {
        let rendered = json!({ "rule": [{ "port": 443, "cidr": "10.0.0.0/8" }, { "port": 80 }] });
        let observed = live(json!({ "rule": [{ "port": 443, "cidr": "10.0.0.0/16", "id": "x" }, { "port": 80 }] }));
        let found = differences(&rendered, &observed, &[]);
        assert_eq!(paths(&found), vec![("spec.forProvider.rule[0].cidr", Why::Differs)]);
    }

    #[test]
    fn list_order_matters_unless_the_kind_says_it_is_a_set() {
        let rendered = json!({ "principals": ["b", "a"], "zones": ["b", "a"] });
        let observed = live(json!({ "principals": ["a", "b"], "zones": ["a", "b"] }));
        let found = differences(&rendered, &observed, &["principals"]);
        assert_eq!(paths(&found), vec![("spec.forProvider.zones[0]", Why::Differs), ("spec.forProvider.zones[1]", Why::Differs)]);
    }

    #[test]
    fn a_set_differs_by_membership_and_by_count() {
        let observed = live(json!({ "types": ["SCP"] }));
        let more = differences(&json!({ "types": ["SCP", "TAG"] }), &observed, &["types"]);
        assert_eq!(more.len(), 1);
        assert_eq!(more[0].path, "spec.forProvider.types");
        assert_eq!(more[0].live, Some(json!(["SCP"])));
        // A multiset: a duplicate is not the same as one.
        let twice = live(json!({ "types": ["SCP", "SCP"] }));
        assert_eq!(differences(&json!({ "types": ["SCP", "TAG"] }), &twice, &["types"]).len(), 1);
        assert_eq!(differences(&json!({ "types": ["SCP", "SCP"] }), &twice, &["types"]), Vec::new());
    }

    #[test]
    fn a_set_of_objects_matches_each_rendered_item_to_its_own_live_item() {
        let rendered = json!({ "route": [{ "cidr": "0.0.0.0/0", "gateway": "igw-1" }, { "cidr": "10.0.0.0/8" }] });
        let same = live(json!({ "route": [{ "cidr": "10.0.0.0/8", "gateway": "local" }, { "cidr": "0.0.0.0/0", "gateway": "igw-1" }] }));
        assert_eq!(differences(&rendered, &same, &["route"]), Vec::new());
        let other = live(json!({ "route": [{ "cidr": "10.0.0.0/8" }, { "cidr": "0.0.0.0/0", "gateway": "igw-2" }] }));
        assert_eq!(paths(&differences(&rendered, &other, &["route"])), vec![("spec.forProvider.route", Why::Differs)]);
    }

    #[test]
    fn a_shorter_or_longer_list_is_one_difference() {
        let observed = live(json!({ "zones": ["a", "b"] }));
        let found = differences(&json!({ "zones": ["a"] }), &observed, &[]);
        assert_eq!(paths(&found), vec![("spec.forProvider.zones", Why::Differs)]);
    }

    #[test]
    fn tags_are_one_value_so_extra_live_tags_differ_but_aws_tags_do_not() {
        let rendered = json!({ "tags": { "hops.ops.com.ai/managed": "true", "team": "platform" } });
        let observed = live(json!({ "tags": {
            "team": "data",
            "cost-center": "42",
            "aws:cloudformation:stack-name": "legacy",
        } }));
        let found = differences(&rendered, &observed, &[]);
        assert_eq!(
            found,
            vec![
                Difference {
                    path: "spec.forProvider.tags.cost-center".to_string(),
                    rendered: Value::Null,
                    live: Some(json!("42")),
                    why: Why::Differs, note: None,
                },
                Difference {
                    path: "spec.forProvider.tags.team".to_string(),
                    rendered: json!("platform"),
                    live: Some(json!("data")),
                    why: Why::Differs, note: None,
                },
                Difference {
                    path: "spec.forProvider.tags[hops.ops.com.ai/managed]".to_string(),
                    rendered: json!("true"),
                    live: None,
                    why: Why::NoLiveValue, note: None,
                },
            ]
        );
    }

    #[test]
    fn a_declared_map_is_one_value_like_tags_but_keeps_aws_entries() {
        let rendered = json!({ "resourceTags": {}, "block": { "a": 1 } });
        let observed = live(json!({
            "resourceTags": { "team": "data", "aws:created-by": "x" },
            "block": { "a": 1, "b": 2 },
        }));
        // Undeclared, both are blocks: only what is rendered is compared.
        assert_eq!(differences(&rendered, &observed, &[]), Vec::new());
        let found = differences(&rendered, &observed, &["resourceTags"]);
        assert_eq!(
            paths(&found),
            vec![
                ("spec.forProvider.resourceTags.team", Why::Differs),
                ("spec.forProvider.resourceTags[aws:created-by]", Why::Differs),
            ]
        );
        // Declared by its path, so not a map of the same name elsewhere.
        let nested = json!({ "rule": [{ "resourceTags": {} }] });
        let observed = live(json!({ "rule": [{ "resourceTags": { "team": "data" } }] }));
        assert_eq!(differences(&nested, &observed, &["resourceTags"]), Vec::new());
        let found = differences(&nested, &observed, &["rule.resourceTags"]);
        assert_eq!(paths(&found), vec![("spec.forProvider.rule[0].resourceTags.team", Why::Differs)]);
    }

    #[test]
    fn tags_in_nested_blocks_are_maps_and_tags_all_is_never_compared() {
        let rendered = json!({
            "tagsAll": { "team": "platform" },
            "tagSpecifications": [{ "resourceType": "instance", "tags": {}, "tagsAll": { "x": "y" } }],
            "launchTemplate": { "tags": { "team": "platform" } },
        });
        let observed = live(json!({
            "tagsAll": { "team": "data", "default": "tag" },
            "tagSpecifications": [{ "resourceType": "instance", "tags": { "team": "data" } }],
            "launchTemplate": { "tags": { "team": "platform", "aws:eks:cluster-name": "core" } },
        }));
        let found = differences(&rendered, &observed, &[]);
        assert_eq!(paths(&found), vec![("spec.forProvider.tagSpecifications[0].tags.team", Why::Differs)]);
        // Inside a set too: the item with other tags is not the same item.
        let found = differences(&rendered, &observed, &["tagSpecifications"]);
        assert_eq!(paths(&found), vec![("spec.forProvider.tagSpecifications", Why::Differs)]);
    }

    #[test]
    fn a_list_named_tags_or_named_as_a_set_holds_blocks_not_maps() {
        // Tags as a list of blocks (an Auto Scaling group's), and a set of blocks.
        let rendered = json!({ "tags": [{ "key": "team" }], "rule": [{ "port": 80 }] });
        let observed = live(json!({
            "tags": [{ "key": "team", "value": "data", "propagateAtLaunch": true }],
            "rule": [{ "port": 80, "id": "r-1" }],
        }));
        assert_eq!(differences(&rendered, &observed, &["rule", "tags"]), Vec::new());
    }

    #[test]
    fn empty_rendered_tags_still_remove_live_tags() {
        let observed = live(json!({ "tags": { "team": "data" } }));
        let found = differences(&json!({ "tags": {} }), &observed, &[]);
        assert_eq!(paths(&found), vec![("spec.forProvider.tags.team", Why::Differs)]);
        assert_eq!(differences(&json!({ "tags": {} }), &live(json!({})), &[]), Vec::new());
    }

    #[test]
    fn a_field_the_scan_does_not_read_is_not_called_absent() {
        let rendered = json!({ "tags": { "a": "1" }, "roleName": "Admin", "nested": { "deep": true } });
        let mut observed = live(json!({}));
        observed.unread = &["tags", "nested"];
        let found = differences(&rendered, &observed, &[]);
        assert_eq!(
            paths(&found),
            vec![
                ("spec.forProvider.nested.deep", Why::NotRead),
                ("spec.forProvider.roleName", Why::NoLiveValue),
                ("spec.forProvider.tags.a", Why::NotRead),
            ]
        );
    }

    #[test]
    fn numbers_booleans_and_their_exact_text_are_the_same() {
        let rendered = json!({ "duration": "3600", "port": 443, "ratio": 3600.0, "enabled": "true", "flag": false });
        let observed = live(json!({ "duration": 3600, "port": "443", "ratio": 3600, "enabled": true, "flag": "false" }));
        assert_eq!(differences(&rendered, &observed, &[]), Vec::new());
    }

    #[test]
    fn nothing_else_is_coerced() {
        let rendered = json!({ "account": 12345678901u64, "name": "prod", "count": "1.0", "on": "True" });
        let observed = live(json!({ "account": "012345678901", "name": "Prod", "count": 1, "on": true }));
        let found = differences(&rendered, &observed, &[]);
        assert_eq!(found.len(), 4, "{found:?}");
        assert!(found.iter().all(|difference| difference.why == Why::Differs));
    }

    #[test]
    fn empty_equals_absent_but_false_and_zero_do_not() {
        let rendered = json!({ "principals": [], "description": "", "options": {}, "nothing": null, "enabled": false, "count": 0 });
        let found = differences(&rendered, &live(json!({ "principals": [] })), &[]);
        assert_eq!(
            paths(&found),
            vec![("spec.forProvider.count", Why::NoLiveValue), ("spec.forProvider.enabled", Why::NoLiveValue)]
        );
        // Empty against something is still a difference.
        let found = differences(&json!({ "principals": [], "description": "" }), &live(json!({ "principals": ["a"], "description": "x" })), &[]);
        assert_eq!(found.len(), 2);
    }

    #[test]
    fn references_are_reported_as_unchecked_at_any_depth() {
        let rendered = json!({
            "accountIdSelector": { "matchLabels": { "name": "network" } },
            "rule": [{ "groupIdRef": { "name": "sg" } }],
            "subnetIdRefs": [{ "name": "a" }],
        });
        let found = differences(&rendered, &live(json!({ "rule": [{}] })), &[]);
        assert_eq!(
            paths(&found),
            vec![
                ("spec.forProvider.accountIdSelector", Why::Reference),
                ("spec.forProvider.rule[0].groupIdRef", Why::Reference),
                ("spec.forProvider.subnetIdRefs", Why::Reference),
            ]
        );
    }

    #[test]
    fn a_value_of_another_shape_differs() {
        let rendered = json!({ "a": { "b": 1 }, "c": [1], "d": "x" });
        let observed = live(json!({ "a": "text", "c": "text", "d": { "x": 1 } }));
        assert_eq!(differences(&rendered, &observed, &[]).len(), 3);
    }
}
