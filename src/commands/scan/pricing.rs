//! The fixed price to move what a scan adopted to managed mode.
//!
//! The scan counts; the owner of Hops sets the rates. A pricing file
//! (`--pricing <FILE>`, YAML like the rest of the CLI's configuration) gives
//! a currency, an optional base fee and one rate per unit:
//!
//! ```yaml
//! currency: EUR
//! base: 5000
//! rates:
//!   account: 400
//!   network: 1500
//!   cluster: 2500
//!   nodeGroup: 300
//!   identityCenter: 2000
//!   ipam: 1000
//!   misfit: 150
//! ```
//!
//! The price is `base` plus, for every unit, its count times its rate. No
//! number is ever made up here: without a pricing file every rate, every
//! amount and the total are absent, in the report and in `report.json`.
//!
//! # The units
//! [`UNITS`] is the whole list. Each is something the ledger counts and that
//! a move to managed mode has to deal with one at a time: an account (its
//! provider config has to be able to write), a network, a cluster, a node
//! group (its own file), Identity Center and an IPAM (one each, however large),
//! and every resource that did not fit (somebody has to decide what becomes
//! of it). Every other adopted resource (a subnet, a role, a permission set)
//! adds nothing to the price.
//!
//! # Assumptions
//! - A rate is a whole number of the currency, from 0 to [`MAX_RATE`]. With
//!   that limit no ledger that fits in memory can overflow the sum, so the
//!   arithmetic below saturates only in theory.
//! - Every unit must have a rate: one left out would price that unit at
//!   nothing without anybody having said so. `0` says so.
//! - The currency is three capital letters and is printed, not interpreted.
//! - A file that is wrong in any way is an error before the scan reads
//!   anything, naming the file and the line.

use super::core::{Disposition, Ledger};
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::path::Path;

/// More than any price per unit; small enough that sums cannot overflow.
const MAX_RATE: u64 = 1_000_000_000;

/// What a unit counts in the ledger.
enum Counts {
    /// Adopted resources of this kind.
    Adopted(&'static str),
    /// One, when any resource of a kind with one of these prefixes is adopted.
    AnyAdopted(&'static [&'static str]),
    /// Resources that did not fit.
    Misfit,
}

pub struct Unit {
    /// The key in the pricing file and in `report.json`.
    pub key: &'static str,
    /// The line in the report's table.
    pub what: &'static str,
    counts: Counts,
}

pub const UNITS: &[Unit] = &[
    Unit {
        key: "account",
        what: "Accounts adopted",
        counts: Counts::Adopted("organizations:account"),
    },
    Unit {
        key: "network",
        what: "Networks (VPCs) adopted",
        counts: Counts::Adopted("ec2:vpc"),
    },
    Unit {
        key: "cluster",
        what: "EKS clusters adopted",
        counts: Counts::Adopted("eks:cluster"),
    },
    Unit {
        key: "nodeGroup",
        what: "EKS node groups adopted",
        counts: Counts::Adopted("eks:nodegroup"),
    },
    Unit {
        key: "identityCenter",
        what: "IAM Identity Center, when any of it is adopted",
        counts: Counts::AnyAdopted(&["sso:", "identitystore:"]),
    },
    Unit {
        key: "ipam",
        what: "IPAMs adopted",
        counts: Counts::Adopted("ec2:ipam"),
    },
    Unit {
        key: "misfit",
        what: "Resources that did not fit, one decision each",
        counts: Counts::Misfit,
    },
];

impl Unit {
    fn count(&self, ledger: &Ledger) -> usize {
        let adopted = |matches: &dyn Fn(&str) -> bool| {
            ledger
                .entries
                .iter()
                .filter(|entry| {
                    matches!(entry.disposition, Disposition::Adopted { .. })
                        && matches(&entry.resource.kind)
                })
                .count()
        };
        match self.counts {
            Counts::Adopted(kind) => adopted(&|found| found == kind),
            Counts::AnyAdopted(prefixes) => {
                adopted(&|found| prefixes.iter().any(|prefix| found.starts_with(prefix))).min(1)
            }
            Counts::Misfit => ledger.counts().1,
        }
    }
}

/// A whole, non-negative amount of the currency, as the file must state it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Amount(u64);

impl<'de> Deserialize<'de> for Amount {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Whole;
        impl Visitor<'_> for Whole {
            type Value = Amount;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                write!(f, "a whole number from 0 to {MAX_RATE}")
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Amount, E> {
                if value > MAX_RATE {
                    return Err(E::custom(format!(
                        "{value} is more than {MAX_RATE}, the most an amount can be"
                    )));
                }
                Ok(Amount(value))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Amount, E> {
                match u64::try_from(value) {
                    Ok(value) => self.visit_u64(value),
                    Err(_) => Err(E::custom(format!(
                        "{value} is negative; an amount is 0 or more"
                    ))),
                }
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Amount, E> {
                Err(E::custom(format!(
                    "{value} is not a whole number; amounts are whole numbers of the currency"
                )))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Amount, E> {
                Err(E::custom(format!("`{value}` is not a number")))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Amount, E> {
                Err(E::custom("no number is given"))
            }
        }
        deserializer.deserialize_any(Whole)
    }
}

/// Three capital letters, as ISO 4217 writes a currency.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Currency(String);

impl<'de> Deserialize<'de> for Currency {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Code;
        impl Visitor<'_> for Code {
            type Value = Currency;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a currency as three capital letters, like EUR")
            }

            fn visit_str<E: de::Error>(self, code: &str) -> Result<Currency, E> {
                if code.len() == 3 && code.bytes().all(|byte| byte.is_ascii_uppercase()) {
                    Ok(Currency(code.to_string()))
                } else {
                    Err(E::custom(format!(
                        "`{code}` is not three capital letters, like EUR"
                    )))
                }
            }

            fn visit_unit<E: de::Error>(self) -> Result<Currency, E> {
                Err(E::custom(
                    "no currency is given; write three capital letters, like EUR",
                ))
            }
        }
        deserializer.deserialize_any(Code)
    }
}

/// The entries of `rates` as written, in order. Which keys are units is
/// checked afterwards ([`parse`]): the YAML reader places an error about a
/// key at the start of its mapping, not on the key's own line.
#[derive(Debug)]
struct Rates(Vec<(String, u64)>);

impl<'de> Deserialize<'de> for Rates {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Entries;
        impl<'de> Visitor<'de> for Entries {
            type Value = Rates;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a rate for each unit")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Rates, A::Error> {
                let mut entries = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    let Amount(rate) = map.next_value()?;
                    entries.push((key, rate));
                }
                Ok(Rates(entries))
            }
        }
        deserializer.deserialize_map(Entries)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    currency: Currency,
    #[serde(default)]
    base: Amount,
    rates: Rates,
}

/// A pricing file that passed every check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pricing {
    currency: String,
    base: u64,
    rates: BTreeMap<&'static str, u64>,
}

/// The line (from 1) on which `key` is written as a mapping key for the
/// `nth` time (from 1). `None` for a file written some other way (a flow
/// mapping on one line).
fn line_of_key(text: &str, key: &str, nth: usize) -> Option<usize> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| {
            let line = line.trim_start().trim_start_matches(['"', '\'']);
            line.strip_prefix(key).is_some_and(|rest| {
                rest.trim_start_matches(['"', '\''])
                    .trim_start()
                    .starts_with(':')
            })
        })
        .nth(nth - 1)
        .map(|(index, _)| index + 1)
}

/// The error says what is wrong and on which line.
pub fn parse(text: &str) -> Result<Pricing, String> {
    let file: File = serde_yaml::from_str(text).map_err(|error| {
        let error = error.to_string();
        match error.contains(" at line ") {
            true => error,
            // A key that is not there has no line of its own.
            false => format!(
                "{error}: it is on none of the lines 1 to {}",
                text.lines().count().max(1)
            ),
        }
    })?;
    // Where `rates` starts stands in for a line that cannot be found.
    let rates_line = line_of_key(text, "rates", 1).unwrap_or(1);
    let units = || {
        UNITS
            .iter()
            .map(|unit| unit.key)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut rates = BTreeMap::new();
    for (key, rate) in &file.rates.0 {
        let line = |nth| line_of_key(text, key, nth).unwrap_or(rates_line);
        let Some(unit) = UNITS.iter().find(|unit| unit.key == key) else {
            return Err(format!(
                "rates: `{key}` is not a unit; the units are {} at line {}",
                units(),
                line(1)
            ));
        };
        if rates.insert(unit.key, *rate).is_some() {
            return Err(format!(
                "rates: unit `{key}` is given twice at line {}",
                line(2)
            ));
        }
    }
    if let Some(missing) = UNITS.iter().find(|unit| !rates.contains_key(unit.key)) {
        return Err(format!(
            "rates: no rate for unit `{}`; every unit needs one, and 0 is a rate (the units are {}) at line {rates_line}",
            missing.key,
            units()
        ));
    }
    Ok(Pricing {
        currency: file.currency.0,
        base: file.base.0,
        rates,
    })
}

pub fn load(path: &Path) -> Result<Pricing, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("--pricing {}: cannot read it: {error}", path.display()))?;
    parse(&text).map_err(|error| format!("--pricing {}: {error}", path.display()))
}

/// A pricing file with every unit and no number: it does not parse until
/// each is filled in, so it cannot be passed back by accident.
pub fn template() -> String {
    let mut text =
        "# Pricing for `hops scan --pricing <FILE>`: what a move to managed mode costs.\n\
# The price is `base` plus, for each unit, what the scan counted times its rate.\n\
# Rates are whole numbers of the currency; 0 is a rate. Every unit needs one.\n\
\n\
# Three capital letters, for example EUR.\n\
currency:\n\
\n\
# A fixed fee, charged once. Leave the line out for none.\n\
base:\n\
\n\
rates:\n"
            .to_string();
    for unit in UNITS {
        let _ = writeln!(text, "  # {}\n  {}:", unit.what, unit.key);
    }
    text
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Line {
    pub unit: &'static str,
    pub what: &'static str,
    pub count: usize,
    /// `None` when no pricing file was given.
    pub rate: Option<u64>,
    pub amount: Option<u64>,
}

/// What the scan counted and, with a pricing file, what that costs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Price {
    pub currency: Option<String>,
    pub base: Option<u64>,
    pub units: Vec<Line>,
    pub total: Option<u64>,
}

pub fn price(ledger: &Ledger, pricing: Option<&Pricing>) -> Price {
    let units: Vec<Line> = UNITS
        .iter()
        .map(|unit| {
            let count = unit.count(ledger);
            let rate = pricing.map(|pricing| pricing.rates[unit.key]);
            // Cannot saturate: see the module's assumptions.
            let amount = rate.map(|rate| rate.saturating_mul(count as u64));
            Line {
                unit: unit.key,
                what: unit.what,
                count,
                rate,
                amount,
            }
        })
        .collect();
    let total = pricing.map(|pricing| {
        units
            .iter()
            .filter_map(|line| line.amount)
            .fold(pricing.base, u64::saturating_add)
    });
    Price {
        currency: pricing.map(|pricing| pricing.currency.clone()),
        base: pricing.map(|pricing| pricing.base),
        units,
        total,
    }
}

/// `1234567` as `1,234,567`.
fn grouped(amount: u64) -> String {
    let digits = amount.to_string();
    let mut text = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// What a scan found, as far as the price's wording needs it.
pub struct Counted {
    pub adopted: usize,
    pub files: usize,
    pub misfit: usize,
    pub out_of_scope: usize,
    pub unread: usize,
}

impl Price {
    /// The last section of the report. `template` is where the scan wrote
    /// the pricing template, relative to the report.
    pub fn markdown(&self, counted: &Counted, template: &str) -> String {
        let mut md = "## Move to managed mode\n\n".to_string();
        let _ = writeln!(
            md,
            "Everything this scan wrote is observe-only: Hops reads the resources and changes nothing. Moving to managed mode means Hops takes them over, file by file. This is what that move is counted in."
        );
        match (&self.currency, self.total) {
            (Some(currency), Some(total)) => {
                let _ = writeln!(md, "\n| Counted | Count | Rate ({currency}) | Amount ({currency}) |\n|---|---:|---:|---:|");
                for line in &self.units {
                    let _ = writeln!(
                        md,
                        "| {} | {} | {} | {} |",
                        line.what,
                        line.count,
                        grouped(line.rate.unwrap_or_default()),
                        grouped(line.amount.unwrap_or_default())
                    );
                }
                let _ = writeln!(
                    md,
                    "| Base fee | | | {} |",
                    grouped(self.base.unwrap_or_default())
                );
                let _ = writeln!(
                    md,
                    "| **Fixed price** | | | **{currency} {}** |",
                    grouped(total)
                );
                let _ = writeln!(
                    md,
                    "\nThe fixed price to move to managed mode is **{currency} {}**. It is the base fee plus each count times its rate, from the pricing file this scan was given, and nothing else.",
                    grouped(total)
                );
                let _ = writeln!(md, "\nWhat the price covers:\n");
                let _ = writeln!(
                    md,
                    "- Moving what this scan adopted, {} in {}, from observe-only to managed.",
                    plural(counted.adopted, "resource", "resources"),
                    plural(counted.files, "file", "files")
                );
                match counted.misfit {
                    0 => {
                        let _ = writeln!(
                            md,
                            "- No decisions: every resource of a kind Hops models fitted."
                        );
                    }
                    misfit => {
                        let _ = writeln!(
                            md,
                            "- A decision on each resource that did not fit: the {} listed under \"Did not fit\" above {} priced as {}.",
                            plural(misfit, "resource", "resources"),
                            if misfit == 1 { "is" } else { "are" },
                            plural(misfit, "decision", "decisions")
                        );
                    }
                }
                let _ = writeln!(
                    md,
                    "- Adopted resources of other kinds than the ones counted (subnets, roles, permission sets and the like) add nothing to the price."
                );
                let _ = writeln!(md, "\nWhat it does not cover:\n");
            }
            _ => {
                let _ = writeln!(
                    md,
                    "\n| Counted | Count | Rate | Amount |\n|---|---:|---:|---:|"
                );
                for line in &self.units {
                    let _ = writeln!(md, "| {} | {} | not set | not set |", line.what, line.count);
                }
                let _ = writeln!(
                    md,
                    "| Base fee | | | not set |\n| **Fixed price** | | | **not set** |"
                );
                let _ = writeln!(
                    md,
                    "\nThe price is not set: this scan was given no pricing file. A template with every unit is in `{template}`, next to this report. Fill in the currency and a rate for each line of the table, then run the scan again with `--pricing <FILE>`."
                );
                let _ = writeln!(
                    md,
                    "\nWhat a price would not cover, because it is not counted:\n"
                );
            }
        }
        if counted.out_of_scope > 0 {
            let _ = writeln!(
                md,
                "- The {} seen and left out of scope, listed under \"Out of scope\" above.",
                plural(counted.out_of_scope, "resource", "resources")
            );
        }
        if counted.unread > 0 {
            let _ = writeln!(
                md,
                "- Whatever the {} that got no answer would have shown, listed under \"Could not read\" above: a resource the scan could not see is in no count.",
                plural(counted.unread, "read", "reads")
            );
        }
        let _ = writeln!(md, "- Anything created or changed in AWS after this scan.");
        md
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scan::core::Resource;

    const GOOD: &str = "currency: EUR\nbase: 5000\nrates:\n  account: 400\n  network: 1500\n  cluster: 2500\n  nodeGroup: 300\n  identityCenter: 2000\n  ipam: 1000\n  misfit: 150\n";

    fn ledger() -> Ledger {
        let mut ledger = Ledger::default();
        for id in ["1", "2", "3"] {
            ledger.adopted(
                Resource::new("organizations:account", id),
                "Foundation/acme",
                "spec.accounts",
            );
        }
        ledger.adopted(
            Resource::new("ec2:vpc", "vpc-1"),
            "Foundation/acme",
            "spec.networks",
        );
        ledger.adopted(
            Resource::new("ec2:subnet", "subnet-1"),
            "Foundation/acme",
            "spec.networks",
        );
        // Two parts of one Identity Center are one Identity Center.
        ledger.adopted(
            Resource::new("sso:permission-set", "ps-1"),
            "Foundation/acme",
            "spec.identityCenter",
        );
        ledger.adopted(
            Resource::new("identitystore:group", "g-1"),
            "Foundation/acme",
            "spec.identityCenter",
        );
        // Counted where it is: a misfit account is a decision, not an account.
        ledger.misfit(Resource::new("organizations:account", "4"), "suspended");
        ledger.misfit(Resource::new("ec2:route-table", "rtb-1"), "unused");
        ledger.out_of_scope(Resource::new("eks:cluster", "old"), "being deleted");
        ledger
    }

    fn counted() -> Counted {
        Counted {
            adopted: 7,
            files: 1,
            misfit: 2,
            out_of_scope: 1,
            unread: 0,
        }
    }

    #[test]
    fn the_price_is_the_base_fee_plus_each_count_times_its_rate() {
        let pricing = parse(GOOD).unwrap();
        let price = price(&ledger(), Some(&pricing));
        let lines: Vec<(&str, usize, Option<u64>, Option<u64>)> = price
            .units
            .iter()
            .map(|line| (line.unit, line.count, line.rate, line.amount))
            .collect();
        assert_eq!(
            lines,
            [
                ("account", 3, Some(400), Some(1200)),
                ("network", 1, Some(1500), Some(1500)),
                ("cluster", 0, Some(2500), Some(0)),
                ("nodeGroup", 0, Some(300), Some(0)),
                ("identityCenter", 1, Some(2000), Some(2000)),
                ("ipam", 0, Some(1000), Some(0)),
                ("misfit", 2, Some(150), Some(300)),
            ]
        );
        assert_eq!(
            (price.currency.as_deref(), price.base, price.total),
            (Some("EUR"), Some(5000), Some(10_000))
        );

        let md = price.markdown(&counted(), "pricing.example.yaml");
        assert!(md.starts_with("## Move to managed mode\n"), "{md}");
        assert!(
            md.contains("| Accounts adopted | 3 | 400 | 1,200 |"),
            "{md}"
        );
        assert!(
            md.contains("| Base fee | | | 5,000 |\n| **Fixed price** | | | **EUR 10,000** |"),
            "{md}"
        );
        assert!(
            md.contains("The fixed price to move to managed mode is **EUR 10,000**."),
            "{md}"
        );
        assert!(md.contains("- Moving what this scan adopted, 7 resources in 1 file, from observe-only to managed."), "{md}");
        assert!(
            md.contains(
                "the 2 resources listed under \"Did not fit\" above are priced as 2 decisions."
            ),
            "{md}"
        );
        assert!(
            md.contains("- The 1 resource seen and left out of scope"),
            "{md}"
        );
        // Nothing went unread, so nothing is said about it.
        assert!(!md.contains("got no answer"), "{md}");
        assert!(!md.contains("not set"), "{md}");

        let json = serde_json::to_value(&price).unwrap();
        assert_eq!(json["total"], 10_000);
        assert_eq!(
            json["units"][0],
            serde_json::json!({ "unit": "account", "what": "Accounts adopted", "count": 3, "rate": 400, "amount": 1200 })
        );
    }

    #[test]
    fn a_base_fee_is_optional_and_a_rate_of_nothing_is_a_rate() {
        let pricing = parse(
            &GOOD
                .replace("base: 5000\n", "")
                .replace("misfit: 150", "misfit: 0"),
        )
        .unwrap();
        let price = price(&ledger(), Some(&pricing));
        assert_eq!((price.base, price.total), (Some(0), Some(4700)));
        assert_eq!(price.units.last().unwrap().amount, Some(0));
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(1000), "1,000");
        assert_eq!(grouped(1_234_567), "1,234,567");
    }

    #[test]
    fn without_a_pricing_file_the_units_are_counted_and_no_number_is_made_up() {
        let price = price(&ledger(), None);
        assert_eq!(
            (price.currency.clone(), price.base, price.total),
            (None, None, None)
        );
        assert!(price
            .units
            .iter()
            .all(|line| line.rate.is_none() && line.amount.is_none()));
        assert_eq!(
            price
                .units
                .iter()
                .map(|line| line.count)
                .collect::<Vec<_>>(),
            [3, 1, 0, 0, 1, 0, 2]
        );

        let md = price.markdown(
            &Counted {
                unread: 3,
                ..counted()
            },
            "pricing.example.yaml",
        );
        assert!(
            md.contains("| Accounts adopted | 3 | not set | not set |"),
            "{md}"
        );
        assert!(md.contains("| **Fixed price** | | | **not set** |"), "{md}");
        assert!(
            md.contains("The price is not set: this scan was given no pricing file. A template with every unit is in `pricing.example.yaml`, next to this report. Fill in the currency and a rate for each line of the table, then run the scan again with `--pricing <FILE>`."),
            "{md}"
        );
        assert!(
            md.contains("- Whatever the 3 reads that got no answer would have shown"),
            "{md}"
        );
        // No amount of any currency anywhere.
        assert!(!md.contains("EUR") && !md.contains("covers:"), "{md}");
        let json = serde_json::to_value(&price).unwrap();
        assert_eq!(json["total"], serde_json::Value::Null);
        assert_eq!(
            json["units"][6],
            serde_json::json!({ "unit": "misfit", "what": "Resources that did not fit, one decision each", "count": 2, "rate": null, "amount": null })
        );
    }

    #[test]
    fn a_wrong_pricing_file_is_refused_with_the_line() {
        let cases: &[(&str, String, &str)] = &[
            ("an unknown unit", GOOD.replace("  ipam: 1000\n", "  ipam: 1000\n  subnet: 5\n"), "rates: `subnet` is not a unit; the units are account, network, cluster, nodeGroup, identityCenter, ipam, misfit at line 10"),
            ("a negative rate", GOOD.replace("cluster: 2500", "cluster: -1"), "rates.cluster: -1 is negative; an amount is 0 or more at line 6 column 12"),
            ("a rate with a fraction", GOOD.replace("cluster: 2500", "cluster: 99.5"), "rates.cluster: 99.5 is not a whole number; amounts are whole numbers of the currency at line 6"),
            ("a rate that is text", GOOD.replace("cluster: 2500", "cluster: lots"), "rates.cluster: `lots` is not a number at line 6"),
            ("a rate left empty", GOOD.replace("cluster: 2500", "cluster:"), "rates.cluster: no number is given at line 6"),
            ("a rate beyond the limit", GOOD.replace("cluster: 2500", "cluster: 1000000001"), "rates.cluster: 1000000001 is more than 1000000000, the most an amount can be at line 6"),
            ("a unit given twice", GOOD.replace("  ipam: 1000\n", "  ipam: 1000\n  account: 1\n"), "rates: unit `account` is given twice at line 10"),
            ("a unit left out", GOOD.replace("  ipam: 1000\n", ""), "rates: no rate for unit `ipam`; every unit needs one, and 0 is a rate (the units are account, network, cluster, nodeGroup, identityCenter, ipam, misfit) at line 3"),
            ("no currency", GOOD.replace("currency: EUR\n", ""), "missing field `currency`: it is on none of the lines 1 to 9"),
            ("an empty currency", GOOD.replace("currency: EUR", "currency:"), "currency: no currency is given; write three capital letters, like EUR at line 1"),
            ("a currency that is not a code", GOOD.replace("currency: EUR", "currency: euros"), "currency: `euros` is not three capital letters, like EUR at line 1"),
            ("a negative base fee", GOOD.replace("base: 5000", "base: -5000"), "base: -5000 is negative; an amount is 0 or more at line 2"),
            ("an unknown key", GOOD.replace("base: 5000", "discount: 10"), "unknown field `discount`, expected one of `currency`, `base`, `rates` at line 2"),
            ("no rates", "currency: EUR\n".to_string(), "missing field `rates`: it is on none of the lines 1 to 1"),
            ("rates that are not a mapping", "currency: EUR\nrates: 5\n".to_string(), "rates: invalid type: integer `5`, expected a rate for each unit at line 2"),
            ("a quote that is never closed", GOOD.replace("currency: EUR", "currency: \"EUR"), "line "),
            ("a mapping that is never closed", "currency: EUR\nrates: {account: 1\n".to_string(), "line "),
            ("an empty file", String::new(), "missing field `currency`: it is on none of the lines 1 to 1"),
        ];
        for (what, text, expected) in cases {
            let error = parse(text).expect_err(what);
            assert!(error.contains(expected), "{what}: {error}");
            assert!(error.contains(" line"), "{what} names no line: {error}");
        }
        // Units written on one line have no line of their own: the line of `rates` it is.
        let error = parse("currency: EUR\nrates: {account: 1, subnet: 2}\n").unwrap_err();
        assert!(error.ends_with("at line 2"), "{error}");
        assert_eq!(
            line_of_key("a: 1\n  \"b\" : 2\n  b: 3\nbb: 4\n", "b", 2),
            Some(3)
        );
    }

    #[test]
    fn the_file_is_named_in_the_error() {
        let dir = std::env::temp_dir().join(format!("hops-scan-pricing-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pricing.yaml");
        std::fs::write(&path, GOOD.replace("misfit: 150", "misfit: -150")).unwrap();
        let error = load(&path).unwrap_err();
        assert_eq!(error, format!("--pricing {}: rates.misfit: -150 is negative; an amount is 0 or more at line 10 column 11", path.display()));
        std::fs::write(&path, GOOD).unwrap();
        assert_eq!(load(&path), parse(GOOD));
        assert!(load(&dir.join("missing.yaml"))
            .unwrap_err()
            .contains("cannot read it"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_template_names_every_unit_and_cannot_be_used_unfilled() {
        let template = template();
        for unit in UNITS {
            assert!(
                template.contains(&format!("  # {}\n  {}:\n", unit.what, unit.key)),
                "{template}"
            );
        }
        assert!(parse(&template)
            .unwrap_err()
            .contains("no currency is given"));
        // Filled in, it is a pricing file.
        let mut filled = template
            .replace("currency:\n", "currency: USD\n")
            .replace("base:\n", "base: 0\n");
        for unit in UNITS {
            filled = filled.replace(
                &format!("  {}:\n", unit.key),
                &format!("  {}: 1\n", unit.key),
            );
        }
        let pricing = parse(&filled).unwrap();
        assert_eq!(pricing.currency, "USD");
        assert_eq!(pricing.rates.len(), UNITS.len());
    }

    use crate::commands::scan::{
        report, run, scan, synth, write_output, ScanArgs, ScanOptions, ScanResult,
    };

    /// The made-up organization, scanned as `hops scan --demo` scans it.
    fn demo() -> ScanResult {
        let options = ScanOptions {
            only: Vec::new(),
            name: "acme",
            namespace: "default",
            provider_config: "default",
            regions: synth::DEMO_REGIONS
                .iter()
                .map(|region| region.to_string())
                .collect(),
        };
        scan(&synth::acme(), &options).unwrap()
    }

    #[test]
    fn the_report_of_the_demo_ends_with_the_price_or_says_that_it_is_not_set() {
        let mut result = demo();
        let (adopted, misfit, _) = result.ledger.counts();

        // No pricing file: counted, and no number anywhere.
        let md = report::markdown(&result);
        let section = md.split("\n## ").last().unwrap();
        assert!(
            section.starts_with("Move to managed mode\n"),
            "the report ends with the price: {section}"
        );
        assert!(
            section.contains(&format!(
                "| Resources that did not fit, one decision each | {misfit} | not set | not set |"
            )),
            "{section}"
        );
        assert!(
            section.contains("| **Fixed price** | | | **not set** |"),
            "{section}"
        );
        assert!(
            section.contains("The price is not set: this scan was given no pricing file. A template with every unit is in `pricing.example.yaml`, next to this report. Fill in the currency and a rate for each line of the table, then run the scan again with `--pricing <FILE>`."),
            "{section}"
        );
        assert!(md.contains("- Price to move to managed mode: not set, no pricing file was given; see the end of this report\n"), "{md}");
        let json = report::json(&result);
        let price = &json["price"];
        assert!(
            price["currency"].is_null() && price["base"].is_null() && price["total"].is_null(),
            "{price}"
        );
        let units = price["units"].as_array().unwrap();
        assert_eq!(
            units
                .iter()
                .map(|unit| unit["unit"].as_str().unwrap())
                .collect::<Vec<_>>(),
            UNITS.iter().map(|unit| unit.key).collect::<Vec<_>>()
        );
        assert!(
            units.iter().all(|unit| unit["rate"].is_null()
                && unit["amount"].is_null()
                && unit["count"].is_u64()),
            "{price}"
        );
        // The demo has something of every unit: no count is a zero that proves nothing.
        assert!(
            units.iter().all(|unit| unit["count"].as_u64() > Some(0)),
            "{price}"
        );

        // With one: the same counts, and the total is what the lines add up to.
        result.pricing = Some(parse(GOOD).unwrap());
        let md = report::markdown(&result);
        let priced = report::json(&result)["price"].clone();
        let lines = priced["units"].as_array().unwrap();
        let mut total = 5000;
        for (line, unset) in lines.iter().zip(units) {
            assert_eq!(line["count"], unset["count"]);
            assert_eq!(
                line["amount"].as_u64().unwrap(),
                line["count"].as_u64().unwrap() * line["rate"].as_u64().unwrap()
            );
            total += line["amount"].as_u64().unwrap();
        }
        assert_eq!(
            (
                priced["total"].as_u64(),
                priced["currency"].as_str(),
                priced["base"].as_u64()
            ),
            (Some(total), Some("EUR"), Some(5000))
        );
        let section = md.split("\n## ").last().unwrap();
        assert!(
            section.starts_with("Move to managed mode\n") && !section.contains("not set"),
            "{section}"
        );
        assert!(
            section.contains(&format!(
                "The fixed price to move to managed mode is **EUR {}**.",
                grouped(total)
            )),
            "{section}"
        );
        assert!(section.contains(&format!("- Moving what this scan adopted, {adopted} resources in {} files, from observe-only to managed.", result.manifests.len())), "{section}");
        assert!(section.contains(&format!("the {misfit} resources listed under \"Did not fit\" above are priced as {misfit} decisions.")), "{section}");
        assert!(md.contains("- Price to move to managed mode: set from the pricing file given; see the end of this report\n"), "{md}");
    }

    #[test]
    fn the_template_is_written_next_to_the_report_only_when_no_price_is_set() {
        let dir = std::env::temp_dir().join(format!("hops-scan-pricing-{}", uuid::Uuid::new_v4()));
        let mut result = demo();
        write_output(&dir.join("unset"), &result).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("unset/report").join(report::PRICING_TEMPLATE))
                .unwrap(),
            template()
        );
        result.pricing = Some(parse(GOOD).unwrap());
        write_output(&dir.join("set"), &result).unwrap();
        assert!(!dir
            .join("set/report")
            .join(report::PRICING_TEMPLATE)
            .exists());
        // The rates are the owner's: they are in the report, and in nothing a repository gets.
        let readme = std::fs::read_to_string(dir.join("set/README.md")).unwrap();
        assert_eq!(
            readme,
            std::fs::read_to_string(dir.join("unset/README.md")).unwrap()
        );
        assert!(
            !readme.contains("EUR") && !readme.to_lowercase().contains("pric"),
            "{readme}"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_wrong_pricing_file_stops_the_scan_before_anything_is_read_or_written() {
        let dir = std::env::temp_dir().join(format!("hops-scan-pricing-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pricing.yaml");
        std::fs::write(&path, GOOD.replace("  ipam: 1000\n", "  subnet: 5\n")).unwrap();
        let args = ScanArgs {
            output: dir.join("out"),
            profile: None,
            regions: Vec::new(),
            member_role: None,
            account_profiles: Vec::new(),
            record: None,
            // No answers to replay: a scan that got as far as reading would fail on that instead.
            replay: Some(dir.join("no-answers")),
            demo: false,
            only: Vec::new(),
            concurrency: 1,
            name: Some("acme".to_string()),
            namespace: Some("default".to_string()),
            provider_config: Some("default".to_string()),
            plan: false,
            packages_dir: None,
            packages: Vec::new(),
            terraform_state: Vec::new(),
            pricing: Some(path.clone()),
        };
        let error = run(&args).unwrap_err().to_string();
        assert_eq!(
            error,
            format!("--pricing {}: rates: `subnet` is not a unit; the units are account, network, cluster, nodeGroup, identityCenter, ipam, misfit at line 9", path.display())
        );
        assert!(!dir.join("out").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
