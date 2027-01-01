//! IAM policy documents compared by meaning, the way the provider does.
//!
//! The provider's Terraform resources suppress a difference between two
//! policy strings that mean the same (`verify.SuppressEquivalentPolicyDiffs`,
//! `internal/verify/json.go:23-50` of upbound/terraform-provider-aws at
//! 582d6d5ef287, the commit provider-upjet-aws v2.11.0 builds on), which is
//! `awspolicy.PoliciesAreEquivalent` of hashicorp/awspolicyequivalence
//! v1.8.0 (`aws_policy_equivalence.go`). This file follows that function;
//! the line of each rule is given where it is applied.
//!
//! What is the same document:
//! - whitespace around the text, key order, and anything JSON parsing
//!   drops; an empty string and `{}`; one pair of `[` `]` around the whole
//!   text (lines 33-49);
//! - only `Version`, `Id` and `Statement` of a document count, and only
//!   `Sid`, `Effect`, `Action`, `NotAction`, `Resource`, `NotResource`,
//!   `Principal`, `NotPrincipal` and `Condition` of a statement; any other
//!   key is ignored (the structs at 81-85 and 179-189);
//! - `Statement` as one object or a list of one (93-106); statements in any
//!   order (125-175);
//! - `Effect` in any letter case (196);
//! - `Action`, `NotAction`, `Resource`, `NotResource`: a single value or a
//!   list, in any order; a boolean or number is its text (200-222, 414-447);
//! - `Condition` values likewise, as sets (341-404, 453-474);
//! - `Principal`, `NotPrincipal`: a single value or a list per key, and a
//!   12-digit account id is the same as that account's
//!   `arn:<partition>:iam::<id>:root` (255-337, 476-495).
//!
//! Everything else differs: `Version`, `Id`, `Sid`, the case of an action,
//! a missing statement, `"*"` against `{"AWS": "*"}`.
//!
//! Stricter than the library in three corners, so never equal where it
//! would differ: keys are matched by exact case (Go's decoder ignores
//! case); a value that is not of the type the library reads (a number for
//! `Sid`, a statement that is not an object) equals nothing; and two
//! principals are compared even when they are not both maps. The library
//! has no case for that (255-302 treats anything that is not a map as a map
//! with no entries), so to it `"Principal": "a"` and `"Principal": "b"` are
//! the same, and the provider plans no change between them. Here they
//! differ: who may assume a role is not something to wave through.

use serde_json::{Map, Value};

/// The document as JSON, or `None` when the text is not a JSON object.
/// Lines 33-49: trimmed, one enclosing `[ ]` removed, empty is `{}`.
pub fn parse(text: &str) -> Option<Value> {
    let mut text = text.trim();
    if text.starts_with('[') && text.ends_with(']') {
        text = text[1..text.len() - 1].trim();
    }
    if text.is_empty() {
        text = "{}";
    }
    serde_json::from_str::<Value>(text)
        .ok()
        .filter(Value::is_object)
}

/// True when the provider would see no difference between the two.
pub fn equivalent(rendered: &str, live: &str) -> bool {
    match (parse(rendered), parse(live)) {
        (Some(rendered), Some(live)) => unmatched(&rendered, &live).is_none(),
        _ => false,
    }
}

/// What two parsed documents do not share: `Version` and `Id` when they
/// differ, and the statements of each with no equivalent in the other.
/// `None` when the documents are equivalent.
pub fn unmatched(rendered: &Value, live: &Value) -> Option<(Value, Value)> {
    let mut only = (Map::new(), Map::new());
    for key in ["Version", "Id"] {
        // Lines 129-134. A value that is not text is not one the library reads.
        if text(rendered, key).is_none() || text(rendered, key) != text(live, key) {
            only.0.insert(
                key.to_string(),
                rendered.get(key).cloned().unwrap_or(Value::Null),
            );
            only.1.insert(
                key.to_string(),
                live.get(key).cloned().unwrap_or(Value::Null),
            );
        }
    }
    let (ours, theirs) = (statements(rendered), statements(live));
    let lonely = |from: &[&Value], other: &[&Value]| -> Vec<Value> {
        from.iter()
            .filter(|one| !other.iter().any(|two| same_statement(one, two)))
            .map(|one| (*one).clone())
            .collect()
    };
    let (mut mine, mut yours) = (lonely(&ours, &theirs), lonely(&theirs, &ours));
    // Line 135: the same statements, as many times.
    if mine.is_empty() && yours.is_empty() && ours.len() != theirs.len() {
        mine = ours.iter().map(|one| (*one).clone()).collect();
        yours = theirs.iter().map(|one| (*one).clone()).collect();
    }
    if !mine.is_empty() || !yours.is_empty() {
        only.0.insert("Statement".to_string(), Value::Array(mine));
        only.1.insert("Statement".to_string(), Value::Array(yours));
    }
    (!only.0.is_empty()).then(|| (Value::Object(only.0), Value::Object(only.1)))
}

/// A key the library reads as text: absent is the empty text.
fn text<'a>(object: &'a Value, key: &str) -> Option<&'a str> {
    match object.get(key) {
        None | Some(Value::Null) => Some(""),
        Some(Value::String(text)) => Some(text),
        Some(_) => None,
    }
}

/// Lines 93-106: one statement or a list of them.
fn statements(document: &Value) -> Vec<&Value> {
    match document.get("Statement") {
        Some(Value::Array(statements)) => statements.iter().collect(),
        Some(statement @ Value::Object(_)) => vec![statement],
        _ => Vec::new(),
    }
}

/// Lines 191-253.
fn same_statement(ours: &Value, theirs: &Value) -> bool {
    if !ours.is_object() || !theirs.is_object() {
        return false;
    }
    let same_text = |key: &str, fold: bool| match (text(ours, key), text(theirs, key)) {
        (Some(ours), Some(theirs)) if fold => ours.eq_ignore_ascii_case(theirs),
        (Some(ours), Some(theirs)) => ours == theirs,
        _ => false,
    };
    let same_list = |key: &str| {
        let sorted = |statement: &Value| {
            strings(statement.get(key)).map(|mut values| {
                values.sort();
                values
            })
        };
        sorted(ours) == sorted(theirs)
    };
    let same_principal = |key: &str| match (present(ours.get(key)), present(theirs.get(key))) {
        (None, None) => true,
        (Some(ours @ Value::Object(_)), Some(theirs @ Value::Object(_))) => {
            same_principals(ours, theirs)
        }
        (Some(ours), Some(theirs)) => ours == theirs || same_name(ours, theirs),
        _ => false,
    };
    same_text("Sid", false)
        && same_text("Effect", true)
        && ["Action", "NotAction", "Resource", "NotResource"]
            .into_iter()
            .all(same_list)
        && same_conditions(
            present(ours.get("Condition")),
            present(theirs.get("Condition")),
        )
        && same_principal("Principal")
        && same_principal("NotPrincipal")
}

fn present(value: Option<&Value>) -> Option<&Value> {
    value.filter(|value| !value.is_null())
}

/// Lines 414-447: a value or a list of values as texts. `None` is what the
/// library cannot read (an object, a list holding one).
fn strings(value: Option<&Value>) -> Option<Vec<String>> {
    let one = |value: &Value| match value {
        Value::String(text) => Some(text.clone()),
        Value::Bool(flag) => Some(flag.to_string()),
        // `strconv.FormatFloat(v, 'f', -1, 64)`: no exponent, no trailing zeros.
        Value::Number(number) => Some(match number.as_i64() {
            Some(integer) => integer.to_string(),
            None => number
                .as_f64()
                .map_or_else(|| number.to_string(), |float| float.to_string()),
        }),
        _ => None,
    };
    match present(value) {
        None => Some(Vec::new()),
        Some(Value::Array(values)) => values.iter().map(one).collect(),
        Some(value) => one(value).map(|text| vec![text]),
    }
}

/// Lines 453-474: the same members, and as many values.
fn same_set(ours: Option<&Value>, theirs: Option<&Value>) -> bool {
    let (Some(mut ours), Some(mut theirs)) = (strings(ours), strings(theirs)) else {
        return false;
    };
    if ours.len() != theirs.len() {
        return false;
    }
    for values in [&mut ours, &mut theirs] {
        values.sort();
        values.dedup();
    }
    ours == theirs
}

/// Lines 341-404. A missing block is not an empty one.
fn same_conditions(ours: Option<&Value>, theirs: Option<&Value>) -> bool {
    let (ours, theirs) = match (ours, theirs) {
        (None, None) => return true,
        (Some(Value::Object(ours)), Some(Value::Object(theirs))) => (ours, theirs),
        _ => return false,
    };
    let within = |ours: &Map<String, Value>, theirs: &Map<String, Value>| {
        ours.iter()
            .all(|(operator, keys)| match (keys, theirs.get(operator)) {
                (Value::Object(keys), Some(Value::Object(other))) => {
                    keys.iter().all(|(key, values)| {
                        other
                            .get(key)
                            .is_some_and(|theirs| same_set(Some(values), Some(theirs)))
                    })
                }
                _ => false,
            })
    };
    ours.len() == theirs.len() && within(ours, theirs) && within(theirs, ours)
}

/// Lines 304-337: two principal names.
fn same_name(ours: &Value, theirs: &Value) -> bool {
    match (ours.as_str(), theirs.as_str()) {
        (Some(ours), Some(theirs)) => {
            ours == theirs || is_root_of(ours, theirs) || is_root_of(theirs, ours)
        }
        _ => false,
    }
}

/// `arn` is the root user ARN of account `account`.
fn is_root_of(arn: &str, account: &str) -> bool {
    let is_account = account.len() == 12 && account.bytes().all(|byte| byte.is_ascii_digit());
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    is_account
        && parts.len() == 6
        && parts[0] == "arn"
        && parts[2] == "iam"
        && parts[4] == account
        && parts[5] == "root"
}

/// Lines 255-302: principals by type (`AWS`, `Service`, ...). A type with
/// no principals is not there.
fn same_principals(ours: &Value, theirs: &Value) -> bool {
    let by_type = |principals: &Value| -> Vec<(String, Vec<String>)> {
        principals
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(kind, names)| Some((kind.clone(), strings(Some(names))?)))
            .filter(|(_, names)| !names.is_empty())
            .collect()
    };
    let (ours, theirs) = (by_type(ours), by_type(theirs));
    // Lines 476-495.
    let covers = |ours: &[String], theirs: &[String]| {
        ours.len() == theirs.len()
            && ours.iter().all(|name| {
                let name = Value::String(name.clone());
                theirs
                    .iter()
                    .any(|other| same_name(&name, &Value::String(other.clone())))
            })
    };
    let within = |ours: &[(String, Vec<String>)], theirs: &[(String, Vec<String>)]| {
        ours.iter().all(|(kind, names)| {
            theirs
                .iter()
                .any(|(other, others)| kind == other && covers(names, others))
        })
    };
    within(&ours, &theirs) && within(&theirs, &ours)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn same(rendered: Value, live: Value) -> bool {
        equivalent(&rendered.to_string(), &live.to_string())
    }

    #[test]
    fn text_that_parses_to_the_same_document_is_the_same() {
        let pretty = "{\n  \"Version\": \"2012-10-17\",\n  \"Statement\": [\n    {\"Effect\": \"Allow\", \"Action\": \"sts:AssumeRole\", \"Principal\": {\"Service\": \"eks.amazonaws.com\"}}\n  ]\n}\n";
        let compact = r#"{"Statement":[{"Action":"sts:AssumeRole","Principal":{"Service":"eks.amazonaws.com"},"Effect":"Allow"}],"Version":"2012-10-17"}"#;
        assert!(equivalent(pretty, compact));
        assert!(equivalent("", "{}"));
        assert!(equivalent("  ", ""));
        assert!(equivalent(&format!("[{compact}]"), pretty));
        // Not JSON, or not a document, is never equivalent, not even to itself.
        assert!(!equivalent("not json", "not json"));
        assert!(!equivalent("[1, 2]", "[1, 2]"));
        assert!(!equivalent(compact, ""));
    }

    #[test]
    fn a_single_value_is_a_list_of_one_and_order_does_not_matter() {
        let rendered = json!({
            "Version": "2012-10-17",
            "Statement": {
                "Sid": "Read",
                "Effect": "allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": "arn:aws:s3:::logs",
                "Principal": { "AWS": "111111111111", "Service": ["ec2.amazonaws.com"] },
                "Condition": { "StringEquals": { "aws:PrincipalOrgID": "o-1", "aws:SecureTransport": true } },
            },
        });
        let live = json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": "Read",
                "Effect": "Allow",
                "Action": ["s3:ListBucket", "s3:GetObject"],
                "Resource": ["arn:aws:s3:::logs"],
                "Principal": { "Service": "ec2.amazonaws.com", "AWS": ["arn:aws:iam::111111111111:root"] },
                "Condition": { "StringEquals": { "aws:SecureTransport": "true", "aws:PrincipalOrgID": ["o-1"] } },
            }],
        });
        assert!(same(rendered.clone(), live.clone()));
        assert!(same(live, rendered));
    }

    #[test]
    fn statements_match_in_any_order_but_each_needs_its_own() {
        let allow = |action: &str| json!({ "Effect": "Allow", "Action": action, "Resource": "*" });
        let document =
            |statements: Vec<Value>| json!({ "Version": "2012-10-17", "Statement": statements });
        assert!(same(
            document(vec![allow("a:One"), allow("b:Two")]),
            document(vec![allow("b:Two"), allow("a:One")])
        ));
        assert!(!same(
            document(vec![allow("a:One"), allow("b:Two")]),
            document(vec![allow("a:One")])
        ));
        assert!(!same(
            document(vec![allow("a:One"), allow("a:One")]),
            document(vec![allow("a:One")])
        ));

        let (rendered, live) = unmatched(
            &document(vec![allow("a:One"), allow("b:Two")]),
            &document(vec![allow("c:Three"), allow("a:One")]),
        )
        .unwrap();
        assert_eq!(rendered, json!({ "Statement": [allow("b:Two")] }));
        assert_eq!(live, json!({ "Statement": [allow("c:Three")] }));
    }

    #[test]
    fn what_the_provider_does_not_treat_as_the_same_differs() {
        let base = json!({ "Version": "2012-10-17", "Statement": [{ "Sid": "A", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "*" }] });
        let with = |pointer: &str, value: Value| {
            let mut changed = base.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            changed
        };
        for changed in [
            with("/Version", json!("2008-10-17")),
            with("/Statement/0/Sid", json!("B")),
            with("/Statement/0/Effect", json!("Deny")),
            // The case of an action is not folded.
            with("/Statement/0/Action", json!("s3:getobject")),
            with(
                "/Statement/0/Action",
                json!(["s3:GetObject", "s3:PutObject"]),
            ),
            with("/Statement/0/Resource", json!("arn:aws:s3:::logs")),
        ] {
            assert!(!same(base.clone(), changed.clone()), "{changed}");
        }
        let mut conditional = base.clone();
        conditional["Statement"][0]["Condition"] = json!({});
        assert!(
            !same(base.clone(), conditional),
            "a missing Condition is not an empty one"
        );
        let mut identified = base.clone();
        identified["Id"] = json!("policy-1");
        let (rendered, live) = unmatched(&base, &identified).unwrap();
        assert_eq!(
            (rendered, live),
            (json!({ "Id": null }), json!({ "Id": "policy-1" }))
        );

        let principal = |principal: Value| {
            let mut changed = base.clone();
            changed["Statement"][0]["Principal"] = principal;
            changed
        };
        assert!(!same(
            principal(json!("*")),
            principal(json!({ "AWS": "*" }))
        ));
        assert!(!same(
            principal(json!({ "AWS": "111111111111" })),
            principal(json!({ "AWS": "arn:aws:iam::222222222222:root" }))
        ));
        assert!(!same(
            principal(json!({ "AWS": "111111111111" })),
            principal(json!({ "AWS": "arn:aws:iam::111111111111:user/root" }))
        ));
        assert!(!same(
            principal(json!({ "AWS": "111111111111" })),
            base.clone()
        ));
        // The library cannot tell these two apart; this check does.
        assert!(!same(
            principal(json!("arn:aws:iam::111111111111:role/a")),
            principal(json!("arn:aws:iam::111111111111:role/b"))
        ));
        assert!(same(
            principal(json!("111111111111")),
            principal(json!("arn:aws:iam::111111111111:root"))
        ));
        // Keys the library does not read are not compared.
        let mut extra = base.clone();
        extra["Statement"][0]["Note"] = json!("ignored");
        assert!(same(base, extra));
    }
}
