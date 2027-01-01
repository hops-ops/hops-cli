//! Compares what a composition sets in `spec.forProvider` with the live
//! resource, field by field.
//!
//! The fields the composition sets are compared, and of the ones it leaves
//! out those whose silence the provider reads as a value ("What silence
//! means" below). Everything else is conservative: unless a rule below says
//! two values are the same, they differ.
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
//! - **The provider's own tags** ([`PROVIDER_TAGS`]) are ignored on both
//!   sides under a key named `tags`. No composition sets them: the
//!   provider's tagger writes them into `spec.forProvider.tags` itself, from
//!   the managed resource's kind, name, namespace and provider config
//!   (`GetExternalTags`, crossplane-runtime v2.5.1
//!   `pkg/resource/resource.go:406-437`), and not while the resource is
//!   observe-only (`Tagger.Initialize`, upjet at 4f0ed97a93f0
//!   `pkg/config/resource.go:372-377`). The figure measures what a
//!   composition sets. What the tagger will do to a live resource that
//!   already carries them is reported apart (`plan.rs`).
//! - **Policy documents**: a field the kind declares `policy:<path>` holds
//!   an IAM policy as JSON text and is compared by meaning, as the
//!   provider's diff suppression does (`policy.rs` has the rules and their
//!   source). Two that do not mean the same are a difference, reported as
//!   what each document has that the other lacks. Which fields are policy
//!   documents is declared, never guessed from the value.
//! - **JSON documents**: a field the kind declares `json:<path>` holds JSON
//!   text the provider compares as JSON and not as an IAM policy
//!   (`DiffSuppressFunc: verify.SuppressEquivalentJSONDiffs` on the
//!   Terraform attribute; `internal/verify/json.go:54-56` and `:102-128`
//!   of upbound/terraform-provider-aws at 582d6d5ef287, the commit
//!   provider-upjet-aws v2.11.0 builds from: both texts are parsed and the
//!   values compared with `reflect.DeepEqual`). Whitespace and the order of
//!   an object's keys make no difference; the order of a list does, and so
//!   does a single value against a list of one. [`same_json`] is that.
//!   Text that is not JSON must be the same text.
//! - **Parameters AWS never returns**: a field the kind declares
//!   `write-only:<path>` is one no AWS API reports. It is not compared and
//!   is not a difference: the provider starts an import from the parameters
//!   of the spec (`copyParams`, upjet at 4f0ed97a93f0
//!   `pkg/controller/external_tfpluginsdk.go:327-334`: an empty observation
//!   is seeded with them) and its read never overwrites a value AWS does
//!   not return, so it sees what the spec says and plans nothing. The value
//!   still takes effect on the next create or update, so each is listed in
//!   the report with the value the package sets. Inside an item of a
//!   list declared a set it is not compared either, but not listed: which
//!   live item an item corresponds to is only known once they match.
//! - **An IAM OIDC provider's URL**: a field the kind declares
//!   `openid-url:<path>` is the same with and without `https://`. IAM
//!   returns the URL without its scheme and the provider stores that
//!   (`resourceOpenIDConnectProviderRead`, `d.Set(url, output.Url)`,
//!   `internal/service/iam/openid_connect_provider.go:143` of
//!   upbound/terraform-provider-aws at 70894c6370d2), while its schema
//!   demands an `https://` URL of the spec and declares
//!   `DiffSuppressFunc: suppressOpenIDURL` (`:70`). That function
//!   (`internal/service/iam/diff.go:12-26`) parses both, gives the stored
//!   one the scheme `https`, and calls them the same when they then print
//!   alike. [`same_openid_url`] is that for the texts Go's parser and
//!   printer leave as they are; any other pair must be the same text.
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
//! - **Fields left out**: a field the kind declares `unstated:<path>` is a
//!   difference when the composition does not set it and live has a value; one
//!   declared `unstated:<path>=<value>|<value>` when live is none of those:
//!   the first is what the provider then plans, any other a live value it
//!   leaves alone too. An empty one is no value, and a JSON object is a block
//!   whose named fields have those values. A declared field the synthesizer
//!   says it does not read is reported as not read. A path below a block
//!   (`a.b`) asks only where the composition sets the block. A field no kind
//!   declares is not looked at.
//! - **`tags` left out** needs no declaration: it is a difference for every
//!   kind whose live resource has a tag that is not AWS's (`aws:`) and not
//!   the provider's own, and "not read" where the synthesizer says so. Only
//!   the resource's own `tags`: one in a nested block is the block's.
//!
//! # What silence means
//! What the provider does with a field the spec does not have, once the
//! resource goes from `["Observe"]` to `["*"]`. Read in provider-upjet-aws
//! v2.11.0 and what it builds from: crossplane-runtime v2.5.1, upjet
//! 4f0ed97a93f0, terraform-plugin-sdk v2.40.1, upbound/terraform-provider-aws
//! 582d6d5ef287. Nothing here was run against AWS.
//!
//! **Late initialization does not protect the first pass.** The provider
//! plans from the spec as it was read (`getResourceDataDiff`, upjet
//! `pkg/controller/external_tfpluginsdk.go:505`, called at `:629`), and only
//! then copies live values into the spec (`:671-673`). The pass is "up to
//! date" by that earlier plan (`:638`, `:714`), and the reconciler that saves
//! the filled-in spec goes on to update in the same pass (crossplane-runtime
//! `pkg/reconciler/managed/reconciler.go:1603-1663`). While the policy is
//! `["Observe"]` neither happens (`:628`, `:671`), so an imported resource
//! arrives at `["*"]` with nothing filled in; one the provider created was
//! made from the same silence and has nothing to fill.
//!
//! So whether silence is harmless is decided by the plan alone
//! (terraform-plugin-sdk `helper/schema/schema.go`):
//! - **optional and computed**: no change (`diffString:1746-1752`,
//!   `diffList:1351`; the framework's equal is upjet
//!   `pkg/controller/proposed_state.go:507-510`). Never declared here;
//! - **a schema default**: the default is planned
//!   (`field_reader_config.go:224-238`). Declared with it. A zero default
//!   (`false`) is what a bare declaration means;
//! - **optional, neither**: removal is planned, for a block or a map as for a
//!   scalar (`diffList:1393-1421`). Declared bare. Live `false`, `0` and `""`
//!   are the same as nothing (`diffString:1723-1744`);
//! - **`ForceNew`** on either: the provider refuses the whole update, with an
//!   error (`assertNoForceNew`, upjet `external_tfpluginsdk.go:817-835`,
//!   called at `:850`). It never replaces the resource. The same for the
//!   plan, so declared the same;
//! - **a field the provider's read never sets**: with no default there is
//!   nothing to remove, and it is not declared. With one, an update is
//!   planned; it is declared only where that update writes to AWS or is
//!   refused (`bootstrapSelfManagedAddons` of a cluster), not where it writes
//!   nothing (`forceDetachPolicies` of a role,
//!   `bypassPolicyLockoutSafetyCheck` of a key, `closeOnDeletion` and
//!   `createGovcloud` of an account);
//! - **a diff the schema suppresses**: declared with the live values the
//!   suppression lets pass;
//! - **a map of tags** (`allocationResourceTags`, `resourceTags`): no change,
//!   though the Terraform source says optional and no more. All of them are
//!   one schema object (`TagsSchema`, `internal/tags/tags.go:12`), and it is
//!   computed by the time the provider runs: the bucket configuration moves
//!   `lifecycle_rule` to the status with the tags inside it
//!   (`config/namespaced/s3/config.go:57`, upjet
//!   `pkg/config/common.go:109-131`), and a computed map left out is ignored
//!   (`diffMap:1535`). Never declared here.
//!
//! A resource's own `tags` are never silent once it is managed, whatever
//! the schema says: the provider's tagger first writes its own into
//! `spec.forProvider.tags` (`Tagger.Initialize`, upjet
//! `pkg/config/resource.go:371-395`, added to every resource with a `tags`
//! map by `AddExternalTagsField`, provider-upjet-aws
//! `config/overrides.go:158`), and the provider sends the map whole. So left
//! out, those are all it plans, and every other live tag is removed. While
//! the policy is `["Observe"]` the tagger does nothing (`:372`).
//!
//! The declarations were compared with the plan the SDK itself makes
//! (`schemaMap.Diff`, offline, with v2.11.0's own configuration of each
//! resource, a sample live value and an empty spec). By reading alone:
//! `PodIdentityAssociation`, which is not an SDK resource, own `tags`, and
//! `vpcConfig.endpointPublicAccess`, `taint.value`,
//! `permissionsBoundary.customerManagedPolicyReference.path` and what is
//! inside `outpostConfig`, `remoteNetworkConfig` and `zonalShiftConfig`.
//!
//! What late initialization changes is the pass after. It fills only a
//! top-level field that is unset, whose live value is not zero, and that the
//! provider's configuration does not exclude (upjet
//! `pkg/resource/lateinit.go:119-143`, `:280`). By that (inferred, not run)
//! a silent `ForceNew` field ends in one refused update and is then left
//! alone, a silent mutable one is written to AWS and then written back, and
//! one that is live zero, inside a stated block or excluded stays wrong.
//! This check reports the first plan, not where it settles.
//!
//! # A field left out, in a real cluster
//! There the live value is what the provider observed, `status.atProvider`
//! ([`differences_observed`]). It has every field `spec.forProvider` has, by
//! the same name, except a sensitive one (upjet `pkg/types/field.go:372-387`),
//! and no `unstated:` field is sensitive (terraform-provider-aws at
//! 582d6d5ef287). So a value there answers the rule, whatever the scan read.
//!
//! A field that is **not** there says less. A scalar the provider's read sets
//! is there even when AWS returned nothing (the SDK stores that as `""`,
//! `helper/schema/field_writer_map.go:246-249`), so a missing one was not
//! read. But an empty list, block or map is dropped on the way to the status
//! (`omitempty`, `pkg/types/field.go:150`), and so is a `null` of a framework
//! resource: there, missing is how none is written. The object does not say
//! which it is. So the scan's reading is the second witness: when the scan
//! looked and there is nothing, there is nothing; when it did not look, or
//! read a value, the field is "not read".
//!
//! Where the scan's reading and the provider's are not the same, the pair is
//! listed ([`Disputed`]), whether or not it makes a difference to the plan.
//! Lists the kind declares sets, policy documents and the rest are compared by
//! the rules above, blocks over the fields the scan reads.
//!
//! What `atProvider` holds is the provider's state, not always AWS's answer.
//! `bootstrapSelfManagedAddons` and
//! `accessConfig.bootstrapClusterCreatorAdminPermissions` of a cluster are in
//! no answer; the provider fills in a value of its own for one left out
//! (`internal/service/eks/cluster.go:1149-1163`, `:2329-2334`). The verdict
//! stands all the same: that state is what the provider plans from.
//!
//! # Limits of the silence rules
//! - `spec.initProvider` is not consulted: the provider drops a change to a
//!   field stated only there (`filterInitExclusiveDiffs`, upjet
//!   `external_tfpluginsdk.go:388`), this check reports it. No package
//!   renders one.
//! - A block the synthesizer does not report has no rules for its inside: a
//!   composition that sets it differs already.
//! - Own `tags` left out, in a cluster, that neither the provider reports nor
//!   the scan can be asked about (it has no such resource): nothing is said,
//!   because the kind may have no tags.

use super::live::Live;
use super::policy;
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
    /// The composition does not set it, and the provider would then plan
    /// another value than the live one.
    Unstated,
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
    /// For an unresolved reference: why it could not be resolved. For a
    /// field left out: what the provider would take it to be.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Tags the provider writes on every resource it manages, from the managed
/// resource itself. See the module documentation.
pub const PROVIDER_TAGS: [&str; 5] = [
    "crossplane-kind",
    "crossplane-name",
    "crossplane-namespace",
    "crossplane-providerconfig",
    "crossplane-providerconfig-kind",
];

/// Prefixes an entry of `Kind.sets` may have. Without one it names a set.
pub const POLICY: &str = "policy:";
pub const WRITE_ONLY: &str = "write-only:";
pub const OPENID_URL: &str = "openid-url:";
pub const JSON: &str = "json:";
/// `unstated:<path>` or `unstated:<path>=<value>|<value>`.
pub const UNSTATED: &str = "unstated:";

/// The OIDC provider rule, as the reports state it under "What was assumed".
pub const OPENID_URL_ASSUMED: &str = "**An IAM OIDC provider's `url`** is the same with and without `https://`: IAM returns it without the scheme, the provider stores it so, and its diff suppression gives the stored value the scheme `https` before it compares (`suppressOpenIDURL`, terraform-provider-aws `internal/service/iam/diff.go:12`). Any other difference between the two is a difference.";

/// True for an entry of `Kind.sets` this file would silently ignore. The
/// registry's test holds every kind to it.
#[cfg(test)]
pub fn is_unknown_rule(entry: &str) -> bool {
    entry.contains(':')
        && ![POLICY, WRITE_ONLY, OPENID_URL, JSON, UNSTATED]
            .iter()
            .any(|prefix| entry.starts_with(prefix))
}

/// `verify.JSONStringsEqual`: both texts are JSON, and the values they hold
/// are the same. Go reads every number as a float and an object as a map,
/// so `1` is `1.0` and the order of keys is nothing; a list keeps its order.
fn same_json(rendered: &str, live: &str) -> bool {
    fn same(a: &Value, b: &Value) -> bool {
        match (a, b) {
            (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
            (Value::Array(a), Value::Array(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same(a, b))
            }
            (Value::Object(a), Value::Object(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .all(|(key, a)| b.get(key).is_some_and(|b| same(a, b)))
            }
            (a, b) => a == b,
        }
    }
    match (
        serde_json::from_str::<Value>(rendered),
        serde_json::from_str::<Value>(live),
    ) {
        (Ok(rendered), Ok(live)) => same(&rendered, &live),
        _ => false,
    }
}

/// `suppressOpenIDURL(k, old, new)` for a stored `observed` and a configured
/// `configured`: true when `observed`, given the scheme `https`, prints as
/// `configured` does.
///
/// Only for an `observed` that Go's `url.Parse` reads as a path with no
/// scheme and prints back unchanged after `https://`: it starts with a letter
/// or digit and holds nothing but unreserved characters and `/` (so no `:`,
/// which would make a scheme or a port, no `%`, `?`, `#` or `@`). What IAM
/// returns is of that form (`oidc.eks.<region>.amazonaws.com/id/<id>`).
/// Outside it this answers false, and the two must be the same text.
fn same_openid_url(configured: &str, observed: &str) -> bool {
    let unreserved = |ch: char| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.' | '_' | '~');
    observed.starts_with(|ch: char| ch.is_ascii_alphanumeric())
        && observed.chars().all(|ch| unreserved(ch) || ch == '/')
        && configured.strip_prefix("https://") == Some(observed)
}

/// A parameter the composition sets that no AWS API returns.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct WriteOnly {
    /// Path from the managed resource's root, `spec.forProvider...`.
    pub path: String,
    pub rendered: Value,
    /// What AWS holds for it, where the scan could tell from elsewhere (the
    /// kind's synthesizer states it). Shown, never compared.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub held: Option<Value>,
}

/// A field the composition leaves out that the scan and the provider read
/// differently. `None`: read as nothing by the scan, not reported by the
/// provider.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Disputed {
    /// Path from the managed resource's root, `spec.forProvider...`.
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scan: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<Value>,
}

#[derive(Debug, Default, PartialEq)]
pub struct Compared {
    pub differences: Vec<Difference>,
    pub write_only: Vec<WriteOnly>,
    /// Only [`differences_observed`] has two readings to hold together.
    pub disputed: Vec<Disputed>,
    silences: Vec<Silence>,
}

/// A field the composition leaves out that was asked about, and the answer.
#[derive(Clone, Debug, PartialEq)]
struct Silence {
    path: String,
    live: Option<Value>,
    /// False when there is no live value because nobody read it.
    read: bool,
    /// Live is nothing, or the default a rule says may be written as nothing.
    none: bool,
    /// Live is what the provider would make of the silence.
    keeps: bool,
    note: String,
}

/// What a managed resource's `spec.forProvider` sets that is not known to
/// equal `live`. `sets` is the kind's (`live::Kind`). For the domains' tests
/// of their kinds; the check itself goes through [`differences_at`].
#[cfg(test)]
pub fn differences(for_provider: &Value, live: &Live, sets: &[&str]) -> Vec<Difference> {
    differences_at("spec.forProvider", for_provider, live, sets).differences
}

/// `root` is where `parameters` sits in the managed resource:
/// `spec.forProvider` or `spec.initProvider`.
pub fn differences_at(root: &str, parameters: &Value, live: &Live, sets: &[&str]) -> Compared {
    // Asked once, of what the managed resource states for good.
    let rules = Rules::of(sets, root == "spec.forProvider");
    let mut walk = Walk {
        rules: &rules,
        unread: live.unread,
        found: Compared::default(),
    };
    walk.value(root, "", parameters, Some(&live.at_provider));
    // By path, so the report does not depend on map iteration order.
    walk.found.differences.sort_by(|a, b| a.path.cmp(&b.path));
    walk.found.write_only.sort_by(|a, b| a.path.cmp(&b.path));
    walk.found
}

/// [`differences_at`] for a resource its provider observed: `observed` holds
/// `status.atProvider`, `scanned` what the scan read of the same live
/// resource, if it has it. See "A field left out, in a real cluster".
pub fn differences_observed(
    root: &str,
    parameters: &Value,
    observed: &Live,
    scanned: Option<&Live>,
    sets: &[&str],
) -> Compared {
    let mut found = differences_at(root, parameters, observed, sets);
    let scan = scanned
        .map(|scanned| differences_at(root, parameters, scanned, sets).silences)
        .unwrap_or_default();
    for silence in std::mem::take(&mut found.silences) {
        let scan = scan
            .iter()
            .find(|scan| scan.path == silence.path && scan.read);
        if let Some(scan) = scan {
            if !(scan.none && silence.none)
                && !same_reading(
                    &silence.path,
                    scan.live.as_ref(),
                    silence.live.as_ref(),
                    sets,
                )
            {
                found.disputed.push(Disputed {
                    path: silence.path.clone(),
                    scan: scan.live.clone(),
                    provider: silence.live.clone(),
                });
            }
        }
        let nothing_there = scan.is_some_and(|scan| scan.none);
        // The kind may have no tags: only the scan can say it has.
        let no_tags = scanned.is_none() && silence.path == format!("{root}.tags");
        if silence.live.is_some() || nothing_there || no_tags {
            continue;
        }
        found
            .differences
            .retain(|difference| difference.path != silence.path);
        found.differences.push(Difference {
            path: silence.path,
            rendered: Value::Null,
            live: None,
            why: Why::NotRead,
            note: Some(silence.note),
        });
    }
    found.differences.sort_by(|a, b| a.path.cmp(&b.path));
    found.disputed.sort_by(|a, b| a.path.cmp(&b.path));
    found
}

/// True when two readings of the live value at `path`, the scan's and the
/// provider's, are the same by the rules of the kind's `sets`. A block is
/// compared over the fields the scan has.
pub fn same_reading(
    path: &str,
    scan: Option<&Value>,
    provider: Option<&Value>,
    sets: &[&str],
) -> bool {
    let (Some(scan), Some(provider)) = (scan, provider) else {
        return is_nothing(scan) && is_nothing(provider);
    };
    let rules = Rules::of(sets, false);
    let schema = schema_of(path);
    if rules.policies.contains(&schema.as_str()) && scan.is_object() && provider.is_object() {
        // What a policy difference holds: documents, parsed.
        return policy::equivalent(&scan.to_string(), &provider.to_string());
    }
    // One block is written as an object or as a list of one.
    let (scan, provider) = match (scan, provider) {
        (Value::Array(items), Value::Object(_)) if items.len() == 1 => (&items[0], provider),
        (Value::Object(_), Value::Array(items)) if items.len() == 1 => (scan, &items[0]),
        both => both,
    };
    let mut walk = Walk {
        rules: &rules,
        unread: &[],
        found: Compared::default(),
    };
    walk.value("", &schema, scan, Some(provider));
    // Terraform cannot tell a zero from nothing inside a block either.
    walk.found.differences.iter().all(|difference| {
        is_nothing(Some(&difference.rendered)) && is_nothing(difference.live.as_ref())
    })
}

/// The dotted path below `forProvider`, without list indexes and map keys in
/// brackets: `spec.forProvider.rule[1].port` is `rule.port`.
fn schema_of(path: &str) -> String {
    let below = path
        .strip_prefix("spec.forProvider.")
        .or_else(|| path.strip_prefix("spec.initProvider."))
        .unwrap_or(path);
    let mut schema = String::new();
    let mut inside = false;
    for ch in below.chars() {
        match ch {
            '[' => inside = true,
            ']' => inside = false,
            ch if !inside => schema.push(ch),
            _ => {}
        }
    }
    schema
}

/// `Kind.sets`, by what each entry says.
struct Rules<'a> {
    sets: Vec<&'a str>,
    policies: Vec<&'a str>,
    write_only: Vec<&'a str>,
    openid_urls: Vec<&'a str>,
    jsons: Vec<&'a str>,
    /// `None` where silence is not asked about.
    unstated: Option<Vec<Unstated<'a>>>,
}

impl<'a> Rules<'a> {
    fn of(sets: &[&'a str], silence: bool) -> Self {
        let rule = |prefix: &str| {
            sets.iter()
                .filter_map(|entry| entry.strip_prefix(prefix))
                .collect::<Vec<&'a str>>()
        };
        Self {
            sets: sets
                .iter()
                .copied()
                .filter(|entry| !entry.contains(':'))
                .collect(),
            policies: rule(POLICY),
            write_only: rule(WRITE_ONLY),
            openid_urls: rule(OPENID_URL),
            jsons: rule(JSON),
            unstated: silence.then(|| rule(UNSTATED).into_iter().map(Unstated::parse).collect()),
        }
    }
}

/// A field whose silence the provider reads as a value.
struct Unstated<'a> {
    /// The path of the block it is in; empty at the top.
    block: &'a str,
    key: &'a str,
    /// The live values silence leaves alone, `|` between them, the one the
    /// provider plans first. `None`: a live value that is nothing or zero.
    keeps: Option<&'a str>,
}

impl<'a> Unstated<'a> {
    fn parse(entry: &'a str) -> Self {
        let (path, keeps) = entry
            .split_once('=')
            .map_or((entry, None), |(path, keeps)| (path, Some(keeps)));
        let (block, key) = path.rsplit_once('.').unwrap_or(("", path));
        Self { block, key, keeps }
    }

    fn keeps(&self, live: Option<&Value>) -> bool {
        let live = live.filter(|live| !is_empty(live));
        match (self.keeps, live) {
            (None, live) => is_nothing(live),
            (Some(values), None) => values.split('|').any(str::is_empty),
            (Some(values), Some(live)) => values.split('|').any(|value| is_value(live, value)),
        }
    }

    /// True when `live` is nothing, or the default where the rule lists
    /// nothing beside it: `None` of `locale=None|`, which the scan may leave
    /// out and the provider states.
    fn none(&self, live: Option<&Value>) -> bool {
        let planned = self
            .keeps
            .filter(|values| values.split('|').any(str::is_empty))
            .and_then(|values| values.split('|').next());
        is_nothing(live)
            || live
                .zip(planned)
                .is_some_and(|(live, planned)| is_value(live, planned))
    }

    /// What the provider takes the silence to be, for the report.
    fn note(&self) -> String {
        match self
            .keeps
            .and_then(|values| values.split('|').next())
            .filter(|value| !value.is_empty())
        {
            Some(value) => format!("not set: the provider would plan `{value}`"),
            None => "not set: the provider would plan no value".to_string(),
        }
    }
}

/// True when `live` is the scalar or the block a rule writes as `value`.
fn is_value(live: &Value, value: &str) -> bool {
    scalar_text(live).as_deref() == Some(value) || is_block_of(live, value)
}

/// True when `live` is one block that has every field of the JSON object
/// `wanted` with the same value.
fn is_block_of(live: &Value, wanted: &str) -> bool {
    let block = match live {
        Value::Array(items) if items.len() == 1 => &items[0],
        other => other,
    };
    match serde_json::from_str(wanted) {
        Ok(Value::Object(fields)) => fields
            .iter()
            .all(|(key, value)| scalar_text(&block[key]) == scalar_text(value)),
        _ => false,
    }
}

struct Walk<'a> {
    rules: &'a Rules<'a>,
    unread: &'a [&'a str],
    found: Compared,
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

/// No value, an empty one, `false` or zero: the same to the provider for a
/// field with no default.
fn is_nothing(live: Option<&Value>) -> bool {
    live.is_none_or(|live| {
        is_empty(live) || *live == Value::Bool(false) || live.as_f64() == Some(0.0)
    })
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
    if key
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
    {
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
        self.found.differences.push(Difference {
            path: path.to_string(),
            rendered: rendered.clone(),
            live: live.cloned(),
            why,
            note: None,
        });
    }

    /// `schema` is the path below `forProvider` without list indexes. A field
    /// is unread when it is named so, or a block it is in is.
    fn missing(&self, schema: &str) -> Why {
        let within = |field: &str| {
            schema
                .strip_prefix(field)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
        };
        if self.unread.iter().any(|field| within(field)) {
            Why::NotRead
        } else {
            Why::NoLiveValue
        }
    }

    /// A field's value.
    fn value(&mut self, path: &str, schema: &str, rendered: &Value, live: Option<&Value>) {
        let is_tags = schema.rsplit('.').next() == Some("tags");
        if let (true, Value::Object(map)) = (is_tags || self.rules.sets.contains(&schema), rendered)
        {
            return self.map(path, schema, map, live, is_tags);
        }
        if let (true, Value::String(document), Some(Value::String(observed))) =
            (self.rules.policies.contains(&schema), rendered, live)
        {
            return self.policy(path, document, observed);
        }
        if let (true, Value::String(configured), Some(Value::String(observed))) =
            (self.rules.openid_urls.contains(&schema), rendered, live)
        {
            if same_openid_url(configured, observed) {
                return;
            }
        }
        if let (true, Value::String(document), Some(Value::String(observed))) =
            (self.rules.jsons.contains(&schema), rendered, live)
        {
            if same_json(document, observed) {
                return;
            }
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
                    let schema = child_schema(schema, key);
                    let live = live.and_then(|live| live.get(key));
                    if is_reference(key) {
                        self.note(&path, value, None, Why::Reference);
                    } else if self.rules.write_only.contains(&schema.as_str()) {
                        if !is_empty(value) {
                            self.found.write_only.push(WriteOnly {
                                path,
                                rendered: value.clone(),
                                held: live.cloned(),
                            });
                        }
                    } else if key != "tagsAll" {
                        self.value(&path, &schema, value, live);
                    }
                }
                if let Some(live) = live {
                    self.left_out(path, schema, fields, live);
                }
            }
            (_, None) => {
                let why = self.missing(schema);
                self.note(path, rendered, None, why);
            }
            (Value::Array(items), Some(Value::Array(live_items))) => {
                if self.rules.sets.contains(&schema) {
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

    /// The fields of a block that `fields` leaves out and the provider would
    /// change by it.
    fn left_out(&mut self, path: &str, schema: &str, fields: &Map<String, Value>, live: &Value) {
        let Some(unstated) = &self.rules.unstated else {
            return;
        };
        if schema.is_empty() {
            self.tags_left_out(path, fields, live);
        }
        for rule in unstated.iter().filter(|rule| rule.block == schema) {
            // A live `null` is no value: the scan may not have read it.
            let observed = live.get(rule.key).filter(|live| !live.is_null());
            // A `null` is a field left out; against a live value it differs already.
            let stated = fields
                .get(rule.key)
                .is_some_and(|value| !value.is_null() || observed.is_some());
            // `subnetIdRefs` for `subnetIds`: unresolved, so reported already.
            let referred =
                |key: &String| is_reference(key) && key.starts_with(rule.key.trim_end_matches('s'));
            if stated || fields.keys().any(referred) {
                continue;
            }
            self.silence(Silence {
                path: child_path(path, rule.key),
                live: observed.cloned(),
                read: observed.is_some()
                    || self.missing(&child_schema(schema, rule.key)) != Why::NotRead,
                none: rule.none(observed),
                keeps: rule.keeps(observed),
                note: rule.note(),
            });
        }
    }

    fn silence(&mut self, silence: Silence) {
        if !silence.read || !silence.keeps {
            self.found.differences.push(Difference {
                path: silence.path.clone(),
                rendered: Value::Null,
                live: silence.live.clone(),
                why: if silence.read {
                    Why::Unstated
                } else {
                    Why::NotRead
                },
                note: Some(silence.note.clone()),
            });
        }
        self.found.silences.push(silence);
    }

    /// The resource's own `tags`, left out: the provider would then plan its
    /// own alone. A `null` against live tags differs already.
    fn tags_left_out(&mut self, path: &str, fields: &Map<String, Value>, live: &Value) {
        let observed = live.get("tags").filter(|tags| !tags.is_null());
        if fields
            .get("tags")
            .is_some_and(|tags| !tags.is_null() || observed.is_some())
        {
            return;
        }
        let removed: Option<Map<String, Value>> = observed.and_then(Value::as_object).map(|tags| {
            let theirs = |key: &str| key.starts_with("aws:") || PROVIDER_TAGS.contains(&key);
            tags.iter()
                .filter(|(key, _)| !theirs(key))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect()
        });
        let none = removed.as_ref().is_none_or(Map::is_empty);
        self.silence(Silence {
            path: child_path(path, "tags"),
            read: removed.is_some() || self.missing("tags") != Why::NotRead,
            live: removed.map(Value::Object),
            none,
            keeps: none,
            note: "not set: the provider would plan its own tags alone".to_string(),
        });
    }

    /// Two policy documents as text. Not the same in meaning: what each
    /// has that the other lacks.
    fn policy(&mut self, path: &str, rendered: &str, live: &str) {
        // The same text is no difference whatever it holds: the provider
        // asks about meaning only once two texts differ.
        if rendered == live || policy::equivalent(rendered, live) {
            return;
        }
        let (rendered, live, note) = match (policy::parse(rendered), policy::parse(live)) {
            (Some(ours), Some(theirs)) => match policy::unmatched(&ours, &theirs) {
                Some((ours, theirs)) => (ours, theirs, "policy documents that do not mean the same; shown is what each has and the other lacks"),
                None => return,
            },
            _ => (Value::String(rendered.to_string()), Value::String(live.to_string()), "not a JSON policy document"),
        };
        self.found.differences.push(Difference {
            path: path.to_string(),
            rendered,
            live: Some(live),
            why: Why::Differs,
            note: Some(note.to_string()),
        });
    }

    /// A map the provider replaces whole. `aws_owned`: these are AWS tags,
    /// where live `aws:` entries are nobody's to set or remove and the
    /// provider's own are not a composition's.
    fn map(
        &mut self,
        path: &str,
        schema: &str,
        tags: &Map<String, Value>,
        live: Option<&Value>,
        aws_owned: bool,
    ) {
        let empty = Map::new();
        let live_tags = match live {
            None | Some(Value::Null) => &empty,
            Some(Value::Object(live_tags)) => live_tags,
            Some(other) => {
                return self.note(
                    path,
                    &Value::Object(tags.clone()),
                    Some(other),
                    Why::Differs,
                )
            }
        };
        let skipped = |key: &str| aws_owned && PROVIDER_TAGS.contains(&key);
        for (key, value) in tags.iter().filter(|(key, _)| !skipped(key)) {
            let path = child_path(path, key);
            match live_tags.get(key) {
                Some(live_value)
                    if scalar_text(value) == scalar_text(live_value)
                        && scalar_text(value).is_some() => {}
                Some(live_value) => self.note(&path, value, Some(live_value), Why::Differs),
                None if live.is_none() => {
                    let why = self.missing(schema);
                    self.note(&path, value, None, why);
                }
                None => self.note(&path, value, None, Why::NoLiveValue),
            }
        }
        for (key, live_value) in live_tags {
            if !tags.contains_key(key) && !(aws_owned && key.starts_with("aws:")) && !skipped(key) {
                self.note(
                    &child_path(path, key),
                    &Value::Null,
                    Some(live_value),
                    Why::Differs,
                );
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
                let mut probe = Walk {
                    rules: self.rules,
                    unread: self.unread,
                    found: Compared::default(),
                };
                probe.item("", schema, item, Some(live_item));
                probe.found.differences.is_empty()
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
        Live {
            resource: Resource::new("test:thing", "t-1"),
            at_provider,
            unread: &[],
        }
    }

    fn paths(found: &[Difference]) -> Vec<(&str, Why)> {
        found
            .iter()
            .map(|difference| (difference.path.as_str(), difference.why))
            .collect()
    }

    #[test]
    fn only_fields_the_composition_sets_are_compared() {
        let rendered = json!({ "name": "Prod", "parentId": "r-1" });
        let observed =
            live(json!({ "name": "Prod", "parentId": "r-1", "arn": "arn:aws:...", "id": "ou-1" }));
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
        let observed = live(
            json!({ "rule": [{ "port": 443, "cidr": "10.0.0.0/16", "id": "x" }, { "port": 80 }] }),
        );
        let found = differences(&rendered, &observed, &[]);
        assert_eq!(
            paths(&found),
            vec![("spec.forProvider.rule[0].cidr", Why::Differs)]
        );
    }

    #[test]
    fn list_order_matters_unless_the_kind_says_it_is_a_set() {
        let rendered = json!({ "principals": ["b", "a"], "zones": ["b", "a"] });
        let observed = live(json!({ "principals": ["a", "b"], "zones": ["a", "b"] }));
        let found = differences(&rendered, &observed, &["principals"]);
        assert_eq!(
            paths(&found),
            vec![
                ("spec.forProvider.zones[0]", Why::Differs),
                ("spec.forProvider.zones[1]", Why::Differs)
            ]
        );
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
        assert_eq!(
            differences(&json!({ "types": ["SCP", "TAG"] }), &twice, &["types"]).len(),
            1
        );
        assert_eq!(
            differences(&json!({ "types": ["SCP", "SCP"] }), &twice, &["types"]),
            Vec::new()
        );
    }

    #[test]
    fn a_set_of_objects_matches_each_rendered_item_to_its_own_live_item() {
        let rendered = json!({ "route": [{ "cidr": "0.0.0.0/0", "gateway": "igw-1" }, { "cidr": "10.0.0.0/8" }] });
        let same = live(
            json!({ "route": [{ "cidr": "10.0.0.0/8", "gateway": "local" }, { "cidr": "0.0.0.0/0", "gateway": "igw-1" }] }),
        );
        assert_eq!(differences(&rendered, &same, &["route"]), Vec::new());
        let other = live(
            json!({ "route": [{ "cidr": "10.0.0.0/8" }, { "cidr": "0.0.0.0/0", "gateway": "igw-2" }] }),
        );
        assert_eq!(
            paths(&differences(&rendered, &other, &["route"])),
            vec![("spec.forProvider.route", Why::Differs)]
        );
    }

    #[test]
    fn a_shorter_or_longer_list_is_one_difference() {
        let observed = live(json!({ "zones": ["a", "b"] }));
        let found = differences(&json!({ "zones": ["a"] }), &observed, &[]);
        assert_eq!(
            paths(&found),
            vec![("spec.forProvider.zones", Why::Differs)]
        );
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
                    why: Why::Differs,
                    note: None,
                },
                Difference {
                    path: "spec.forProvider.tags.team".to_string(),
                    rendered: json!("platform"),
                    live: Some(json!("data")),
                    why: Why::Differs,
                    note: None,
                },
                Difference {
                    path: "spec.forProvider.tags[hops.ops.com.ai/managed]".to_string(),
                    rendered: json!("true"),
                    live: None,
                    why: Why::NoLiveValue,
                    note: None,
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
                (
                    "spec.forProvider.resourceTags[aws:created-by]",
                    Why::Differs
                ),
            ]
        );
        // Declared by its path, so not a map of the same name elsewhere.
        let nested = json!({ "rule": [{ "resourceTags": {} }] });
        let observed = live(json!({ "rule": [{ "resourceTags": { "team": "data" } }] }));
        assert_eq!(
            differences(&nested, &observed, &["resourceTags"]),
            Vec::new()
        );
        let found = differences(&nested, &observed, &["rule.resourceTags"]);
        assert_eq!(
            paths(&found),
            vec![("spec.forProvider.rule[0].resourceTags.team", Why::Differs)]
        );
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
        assert_eq!(
            paths(&found),
            vec![(
                "spec.forProvider.tagSpecifications[0].tags.team",
                Why::Differs
            )]
        );
        // Inside a set too: the item with other tags is not the same item.
        let found = differences(&rendered, &observed, &["tagSpecifications"]);
        assert_eq!(
            paths(&found),
            vec![("spec.forProvider.tagSpecifications", Why::Differs)]
        );
    }

    #[test]
    fn a_list_named_tags_or_named_as_a_set_holds_blocks_not_maps() {
        // Tags as a list of blocks (an Auto Scaling group's), and a set of blocks.
        let rendered = json!({ "tags": [{ "key": "team" }], "rule": [{ "port": 80 }] });
        let observed = live(json!({
            "tags": [{ "key": "team", "value": "data", "propagateAtLaunch": true }],
            "rule": [{ "port": 80, "id": "r-1" }],
        }));
        assert_eq!(
            differences(&rendered, &observed, &["rule", "tags"]),
            Vec::new()
        );
    }

    #[test]
    fn the_providers_own_tags_are_no_ones_difference() {
        let rendered = json!({ "tags": { "team": "platform", "crossplane-name": "anything" } });
        let observed = live(json!({ "tags": {
            "team": "platform",
            "crossplane-kind": "vpc.ec2.aws.upbound.io",
            "crossplane-name": "core",
            "crossplane-namespace": "default",
            "crossplane-providerconfig": "default",
            "crossplane-providerconfig-kind": "ProviderConfig",
        } }));
        assert_eq!(differences(&rendered, &observed, &[]), Vec::new());
        // Only as AWS tags: in a declared map they are entries like any other.
        let rendered = json!({ "labels": {} });
        let observed = live(json!({ "labels": { "crossplane-name": "core" } }));
        assert_eq!(
            paths(&differences(&rendered, &observed, &["labels"])),
            vec![("spec.forProvider.labels.crossplane-name", Why::Differs)]
        );
    }

    #[test]
    fn a_declared_policy_document_is_compared_by_meaning() {
        let document = |action: Value| json!({ "Version": "2012-10-17", "Statement": [{ "Effect": "Allow", "Action": action, "Resource": "*" }] });
        let pretty = serde_json::to_string_pretty(&document(json!("s3:GetObject"))).unwrap();
        let observed = live(
            json!({ "policy": document(json!(["s3:GetObject"])).to_string(), "inline": [{ "policy": document(json!("s3:GetObject")).to_string() }] }),
        );
        let rendered = json!({ "policy": pretty, "inline": [{ "policy": pretty }] });
        // Undeclared, it is text, and the text differs.
        assert_eq!(differences(&rendered, &observed, &[]).len(), 2);
        assert_eq!(
            differences(
                &rendered,
                &observed,
                &["policy:policy", "policy:inline.policy"]
            ),
            Vec::new()
        );
        // In an item of a set too.
        assert_eq!(
            differences(
                &rendered,
                &observed,
                &["inline", "policy:policy", "policy:inline.policy"]
            ),
            Vec::new()
        );

        let other = json!({ "policy": document(json!("s3:PutObject")).to_string() });
        let found = differences(&other, &observed, &["policy:policy"]);
        assert_eq!(
            paths(&found),
            vec![("spec.forProvider.policy", Why::Differs)]
        );
        assert_eq!(
            found[0].rendered,
            json!({ "Statement": [{ "Effect": "Allow", "Action": "s3:PutObject", "Resource": "*" }] })
        );
        assert_eq!(
            found[0].live,
            Some(
                json!({ "Statement": [{ "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "*" }] })
            )
        );
        assert!(found[0]
            .note
            .as_deref()
            .unwrap()
            .starts_with("policy documents that do not mean the same"));
        // Text that is no document differs as text.
        let found = differences(
            &json!({ "policy": "nonsense" }),
            &observed,
            &["policy:policy"],
        );
        assert_eq!(found[0].note.as_deref(), Some("not a JSON policy document"));
        assert_eq!(
            differences(
                &json!({ "policy": "nonsense" }),
                &live(json!({ "policy": "nonsense" })),
                &["policy:policy"]
            ),
            Vec::new()
        );
        // No live document is still "no live value".
        let found = differences(
            &json!({ "policy": pretty }),
            &live(json!({})),
            &["policy:policy"],
        );
        assert_eq!(
            paths(&found),
            vec![("spec.forProvider.policy", Why::NoLiveValue)]
        );
    }

    #[test]
    fn a_declared_json_document_is_compared_as_json_and_not_as_a_policy() {
        let held = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":["s3:*"],"Resource":"*","Count":1}]}"#;
        let observed = live(json!({ "content": held }));
        let rule = ["json:content"];
        let found = |content: &str| {
            paths(&differences(
                &json!({ "content": content }),
                &observed,
                &rule,
            ))
            .len()
        };
        // Whitespace and the order of keys are nothing, nor is 1 against 1.0.
        let rewritten = "{\n\t\"Statement\": [ { \"Count\": 1.0, \"Resource\": \"*\", \"Action\": [\"s3:*\"], \"Effect\": \"Deny\" } ],\n\t\"Version\": \"2012-10-17\"\n}\n";
        assert_eq!(found(rewritten), 0);
        // Undeclared, it is text, and the text differs.
        assert_eq!(
            differences(&json!({ "content": rewritten }), &observed, &[]).len(),
            1
        );
        // What an IAM policy comparison would let pass is a difference here:
        // a single value for a list of one, and another letter case.
        assert_eq!(found(&held.replace(r#"["s3:*"]"#, r#""s3:*""#)), 1);
        assert_eq!(found(&held.replace("Deny", "deny")), 1);
        assert_eq!(
            differences(
                &json!({ "content": held.replace(r#"["s3:*"]"#, r#""s3:*""#) }),
                &observed,
                &["policy:content"]
            ),
            Vec::new()
        );
        // Another meaning, and a list in another order.
        assert_eq!(found(&held.replace("s3:*", "ec2:*")), 1);
        let two = live(json!({ "content": r#"{"a":[1,2]}"# }));
        assert_eq!(
            differences(&json!({ "content": r#"{"a":[2,1]}"# }), &two, &rule).len(),
            1
        );
        // Text that is not JSON is the same only as text.
        assert_eq!(
            differences(
                &json!({ "content": "nonsense" }),
                &live(json!({ "content": "nonsense" })),
                &rule
            ),
            Vec::new()
        );
        assert_eq!(
            differences(
                &json!({ "content": "nonsense" }),
                &live(json!({ "content": "nonsense " })),
                &rule
            )
            .len(),
            1
        );
        // No live document is still "no live value".
        assert_eq!(
            paths(&differences(
                &json!({ "content": held }),
                &live(json!({})),
                &rule
            )),
            vec![("spec.forProvider.content", Why::NoLiveValue)]
        );
    }

    #[test]
    fn a_parameter_aws_never_returns_is_listed_not_compared() {
        let rendered = json!({ "deletionWindowInDays": 7, "bootstrap": false, "pool": "ipam-pool-1", "unset": "", "block": [{ "secret": "x" }] });
        let observed = live(json!({ "pool": "ipam-pool-2", "block": [{}] }));
        let sets = [
            "write-only:deletionWindowInDays",
            "write-only:bootstrap",
            "write-only:pool",
            "write-only:unset",
            "write-only:block.secret",
        ];
        let compared = differences_at("spec.forProvider", &rendered, &observed, &sets);
        assert_eq!(compared.differences, Vec::new());
        let listed: Vec<(&str, Value, Option<Value>)> = compared
            .write_only
            .iter()
            .map(|one| (one.path.as_str(), one.rendered.clone(), one.held.clone()))
            .collect();
        assert_eq!(
            listed,
            vec![
                ("spec.forProvider.block[0].secret", json!("x"), None),
                ("spec.forProvider.bootstrap", json!(false), None),
                ("spec.forProvider.deletionWindowInDays", json!(7), None),
                // What the scan read elsewhere is shown beside it, and decides nothing.
                (
                    "spec.forProvider.pool",
                    json!("ipam-pool-1"),
                    Some(json!("ipam-pool-2"))
                ),
            ]
        );
        assert!(is_unknown_rule("polcy:policy"));
        assert!(
            !is_unknown_rule("policy:policy")
                && !is_unknown_rule("write-only:x")
                && !is_unknown_rule("rule.filters")
        );
        assert!(!is_unknown_rule("openid-url:url") && is_unknown_rule("openid:url"));
        assert!(!is_unknown_rule("json:content"));
    }

    #[test]
    fn a_declared_openid_url_is_the_same_with_and_without_https() {
        // What IAM returns and the provider stores, and what its schema
        // makes a spec say.
        let stored = "oidc.eks.eu-west-1.amazonaws.com/id/0123456789ABCDEF0123456789ABCDEF";
        let observed = live(json!({ "url": stored }));
        let configured = |url: &str| json!({ "url": url });
        let rule = ["openid-url:url"];
        let same = configured(&format!("https://{stored}"));
        assert_eq!(differences(&same, &observed, &rule), Vec::new());
        // Undeclared, the two are different text.
        assert_eq!(
            paths(&differences(&same, &observed, &[])),
            vec![("spec.forProvider.url", Why::Differs)]
        );
        // The same text is the same, declared or not.
        assert_eq!(
            differences(&configured(stored), &observed, &rule),
            Vec::new()
        );
        // Nothing else is forgiven: another host, path, scheme or letter
        // case, a trailing slash, or the scheme on the stored side only.
        for other in [
            "https://oidc.eks.us-east-1.amazonaws.com/id/0123456789ABCDEF0123456789ABCDEF",
            "https://oidc.eks.eu-west-1.amazonaws.com/id/0123456789abcdef0123456789abcdef",
            "https://oidc.eks.eu-west-1.amazonaws.com/id/0123456789ABCDEF0123456789ABCDEF/",
            "http://oidc.eks.eu-west-1.amazonaws.com/id/0123456789ABCDEF0123456789ABCDEF",
            "HTTPS://oidc.eks.eu-west-1.amazonaws.com/id/0123456789ABCDEF0123456789ABCDEF",
            "https://",
        ] {
            assert_eq!(
                paths(&differences(&configured(other), &observed, &rule)),
                vec![("spec.forProvider.url", Why::Differs)],
                "{other}"
            );
        }
        let with_scheme = live(json!({ "url": format!("https://{stored}") }));
        assert_eq!(
            paths(&differences(&configured(stored), &with_scheme, &rule)),
            vec![("spec.forProvider.url", Why::Differs)]
        );
        // A stored value Go would not read as a bare path is compared as text:
        // a port or scheme, an escape, a query, a leading slash, nothing.
        for odd in [
            "localhost:8443/id/x",
            "http://example.com/x",
            "example.com/a%20b",
            "example.com/x?y",
            "/example.com/x",
            "//example.com/x",
            "",
        ] {
            let observed = live(json!({ "url": odd }));
            let found = differences(&configured(&format!("https://{odd}")), &observed, &rule);
            assert_eq!(
                paths(&found),
                vec![("spec.forProvider.url", Why::Differs)],
                "{odd}"
            );
        }
        // No stored value is still "no live value".
        assert_eq!(
            paths(&differences(&same, &live(json!({})), &rule)),
            vec![("spec.forProvider.url", Why::NoLiveValue)]
        );
    }

    #[test]
    fn empty_rendered_tags_still_remove_live_tags() {
        let observed = live(json!({ "tags": { "team": "data" } }));
        let found = differences(&json!({ "tags": {} }), &observed, &[]);
        assert_eq!(
            paths(&found),
            vec![("spec.forProvider.tags.team", Why::Differs)]
        );
        assert_eq!(
            differences(&json!({ "tags": {} }), &live(json!({})), &[]),
            Vec::new()
        );
    }

    #[test]
    fn a_field_the_scan_does_not_read_is_not_called_absent() {
        let rendered =
            json!({ "tags": { "a": "1" }, "roleName": "Admin", "nested": { "deep": true } });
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
        let observed = live(
            json!({ "duration": 3600, "port": "443", "ratio": 3600, "enabled": true, "flag": "false" }),
        );
        assert_eq!(differences(&rendered, &observed, &[]), Vec::new());
    }

    #[test]
    fn nothing_else_is_coerced() {
        let rendered =
            json!({ "account": 12345678901u64, "name": "prod", "count": "1.0", "on": "True" });
        let observed =
            live(json!({ "account": "012345678901", "name": "Prod", "count": 1, "on": true }));
        let found = differences(&rendered, &observed, &[]);
        assert_eq!(found.len(), 4, "{found:?}");
        assert!(found
            .iter()
            .all(|difference| difference.why == Why::Differs));
    }

    #[test]
    fn empty_equals_absent_but_false_and_zero_do_not() {
        let rendered = json!({ "principals": [], "description": "", "options": {}, "nothing": null, "enabled": false, "count": 0 });
        let found = differences(&rendered, &live(json!({ "principals": [] })), &[]);
        assert_eq!(
            paths(&found),
            vec![
                ("spec.forProvider.count", Why::NoLiveValue),
                ("spec.forProvider.enabled", Why::NoLiveValue)
            ]
        );
        // Empty against something is still a difference.
        let found = differences(
            &json!({ "principals": [], "description": "" }),
            &live(json!({ "principals": ["a"], "description": "x" })),
            &[],
        );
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

    /// What leaving `field` out is, with live `observed` and the kind's `rule`.
    fn silence(rule: &str, observed: Value) -> Vec<(Why, Option<Value>)> {
        let found = differences(
            &json!({ "name": "a" }),
            &live(json!({ "name": "a", "field": observed })),
            &[rule],
        );
        assert!(
            found
                .iter()
                .all(|difference| difference.path == "spec.forProvider.field"
                    && difference.rendered.is_null()),
            "{found:?}"
        );
        found
            .into_iter()
            .map(|difference| (difference.why, difference.live))
            .collect()
    }

    #[test]
    fn a_field_left_out_with_a_default_is_planned_as_the_default() {
        let rule = "unstated:field=600";
        assert_eq!(
            silence(rule, json!(60)),
            vec![(Why::Unstated, Some(json!(60)))]
        );
        assert_eq!(silence(rule, json!(600)), vec![]);
        // Live has none, and the provider plans one.
        assert_eq!(silence(rule, json!(null)), vec![(Why::Unstated, None)]);
        assert_eq!(
            silence("unstated:field=true", json!(false)),
            vec![(Why::Unstated, Some(json!(false)))]
        );
        assert_eq!(silence("unstated:field=true", json!(true)), vec![]);
        // No rule, no difference.
        assert_eq!(silence("field", json!(60)), vec![]);

        // Stated, it is compared as it always was, whatever the default is.
        let observed = live(json!({ "field": 60 }));
        assert_eq!(
            differences(&json!({ "field": 60 }), &observed, &[rule]),
            Vec::new()
        );
        assert_eq!(
            paths(&differences(&json!({ "field": 600 }), &observed, &[rule])),
            vec![("spec.forProvider.field", Why::Differs)]
        );
        let nothing = live(json!({}));
        assert_eq!(
            paths(&differences(&json!({ "field": 600 }), &nothing, &[rule])),
            vec![("spec.forProvider.field", Why::NoLiveValue)]
        );

        let found = differences(&json!({}), &observed, &[rule]);
        assert_eq!(
            found[0].note.as_deref(),
            Some("not set: the provider would plan `600`")
        );
    }

    #[test]
    fn a_field_left_out_with_no_default_is_planned_away() {
        let rule = "unstated:field";
        for held in [
            json!("x"),
            json!("0"),
            json!("false"),
            json!(["a"]),
            json!({ "a": 1 }),
            json!([{}]),
            json!(true),
            json!(16),
            json!(-0.5),
        ] {
            assert_eq!(
                silence(rule, held.clone()),
                vec![(Why::Unstated, Some(held))]
            );
        }
        // Nothing and zero are the same to the provider.
        for nothing in [
            json!(null),
            json!(""),
            json!([]),
            json!({}),
            json!(false),
            json!(0),
            json!(0.0),
        ] {
            assert_eq!(silence(rule, nothing), vec![]);
        }
        assert_eq!(
            differences(&json!({}), &live(json!({})), &[rule]),
            Vec::new()
        );
        let found = differences(&json!({}), &live(json!({ "field": "x" })), &[rule]);
        assert_eq!(
            found[0].note.as_deref(),
            Some("not set: the provider would plan no value")
        );
        // A map is one value here too, and `{}` states it.
        let labels = live(json!({ "labels": { "team": "data" } }));
        let rules = ["labels", "unstated:labels"];
        assert_eq!(
            paths(&differences(&json!({}), &labels, &rules)),
            vec![("spec.forProvider.labels", Why::Unstated)]
        );
        assert_eq!(
            paths(&differences(&json!({ "labels": {} }), &labels, &rules)),
            vec![("spec.forProvider.labels.team", Why::Differs)]
        );
    }

    #[test]
    fn a_field_left_out_keeps_every_live_value_its_rule_names() {
        // Planned as no value, with one more the provider suppresses.
        let suppressed = "unstated:field=|byoip";
        assert_eq!(silence(suppressed, json!("byoip")), vec![]);
        assert_eq!(silence(suppressed, json!(null)), vec![]);
        assert_eq!(silence(suppressed, json!("amazon")).len(), 1);
        // A default that AWS, or the scan, may also say as nothing.
        let none = "unstated:field=None|";
        assert_eq!(silence(none, json!("None")), vec![]);
        assert_eq!(silence(none, json!(null)), vec![]);
        assert_eq!(silence(none, json!("eu-west-1")).len(), 1);

        // A block is what it has in the named fields, as an object or a list of one.
        let block = r#"unstated:field={"type":"AES256","on":false}|"#;
        assert_eq!(
            silence(
                block,
                json!([{ "type": "AES256", "on": false, "key": null }])
            ),
            vec![]
        );
        assert_eq!(
            silence(block, json!({ "type": "AES256", "on": false })),
            vec![]
        );
        assert_eq!(silence(block, json!(null)), vec![]);
        for other in [
            json!([{ "type": "KMS", "on": false }]),
            json!([{ "type": "AES256", "on": true }]),
            json!([{ "type": "AES256" }]),
            json!([{ "type": "AES256", "on": false }, {}]),
            json!("AES256"),
        ] {
            assert_eq!(silence(block, other.clone()).len(), 1, "{other}");
        }
    }

    #[test]
    fn a_field_left_out_that_the_scan_does_not_read_is_not_called_unchanged() {
        let rules = [
            "unstated:tier=advanced",
            "unstated:vpc.groups",
            "unstated:vpc.zones",
        ];
        let mut observed = live(json!({ "vpc": {} }));
        observed.unread = &["tier", "vpc.groups"];
        let found = differences(&json!({ "vpc": { "id": null } }), &observed, &rules);
        assert_eq!(
            paths(&found),
            vec![
                ("spec.forProvider.tier", Why::NotRead),
                ("spec.forProvider.vpc.groups", Why::NotRead)
            ]
        );
        assert_eq!(
            found[0].note.as_deref(),
            Some("not set: the provider would plan `advanced`")
        );
        // A rendered `null` is a field left out, and a live one is not a value.
        let found = differences(&json!({ "tier": null }), &observed, &rules);
        assert_eq!(paths(&found), vec![("spec.forProvider.tier", Why::NotRead)]);
        observed.at_provider = json!({ "tier": null });
        assert_eq!(
            paths(&differences(&json!({}), &observed, &rules)),
            vec![("spec.forProvider.tier", Why::NotRead)]
        );
        // Known after all, so compared.
        observed.at_provider = json!({ "tier": "advanced" });
        assert_eq!(differences(&json!({}), &observed, &rules), Vec::new());
    }

    #[test]
    fn a_field_inside_a_block_is_left_out_only_of_a_stated_block() {
        let rules = ["unstated:remote.key", "unstated:rule.port=80"];
        let observed = live(
            json!({ "remote": { "key": "k", "groups": ["g"] }, "rule": [{ "cidr": "a", "port": 80 }, { "cidr": "b", "port": 443 }] }),
        );
        assert_eq!(differences(&json!({}), &observed, &rules), Vec::new());
        let rendered =
            json!({ "remote": { "groups": ["g"] }, "rule": [{ "cidr": "a" }, { "cidr": "b" }] });
        assert_eq!(
            paths(&differences(&rendered, &observed, &rules)),
            vec![
                ("spec.forProvider.remote.key", Why::Unstated),
                ("spec.forProvider.rule[1].port", Why::Unstated)
            ]
        );
        // In a set, the item whose silence is a change is not the live item.
        let in_a_set = ["rule", "unstated:rule.port=80"];
        assert_eq!(
            paths(&differences(&rendered, &observed, &in_a_set)),
            vec![("spec.forProvider.rule", Why::Differs)]
        );
        let stated = json!({ "rule": [{ "cidr": "b", "port": 443 }, { "cidr": "a" }] });
        assert_eq!(differences(&stated, &observed, &in_a_set), Vec::new());
        // A block live does not have has nothing in it to change.
        let found = differences(
            &json!({ "remote": { "groups": ["g"] } }),
            &live(json!({})),
            &rules,
        );
        assert_eq!(
            paths(&found),
            vec![("spec.forProvider.remote.groups", Why::NoLiveValue)]
        );
    }

    #[test]
    fn silence_is_asked_of_for_provider_once_and_not_of_an_unresolved_reference() {
        let observed = live(json!({ "subnetIds": ["s-1"], "roleArn": "arn:x" }));
        let rules = ["unstated:subnetIds", "unstated:roleArn"];
        assert_eq!(
            differences_at(
                "spec.initProvider",
                &json!({ "x": null }),
                &observed,
                &rules
            ),
            Compared::default()
        );
        let rendered = json!({ "subnetIdRefs": [{ "name": "a" }], "roleArnSelector": { "matchControllerRef": true } });
        let found = differences(&rendered, &observed, &rules);
        assert_eq!(found.len(), 2);
        assert!(found
            .iter()
            .all(|difference| difference.why == Why::Reference));
        assert!(!is_unknown_rule("unstated:a=b") && is_unknown_rule("unset:a"));
    }

    #[test]
    fn tags_left_out_altogether_are_replaced_by_the_providers_own() {
        let left_out =
            |observed: &Live| differences(&json!({ "name": "a", "nested": {} }), observed, &[]);
        let tagged = live(json!({
            "name": "a",
            "tags": { "team": "data", "aws:cloudformation:stack-name": "s", "crossplane-kind": "thing" },
            // A block's own tags are not the resource's.
            "nested": { "tags": { "team": "data" } },
        }));
        // No kind declares it, and only what would go is shown.
        let found = left_out(&tagged);
        assert_eq!(
            paths(&found),
            vec![("spec.forProvider.tags", Why::Unstated)]
        );
        assert_eq!(found[0].live, Some(json!({ "team": "data" })));
        assert_eq!(
            found[0].note.as_deref(),
            Some("not set: the provider would plan its own tags alone")
        );

        // Nothing would go: no tags, AWS's and the provider's alone.
        for tags in [
            json!(null),
            json!({}),
            json!({ "aws:cloudformation:stack-name": "s", "crossplane-name": "a" }),
        ] {
            assert_eq!(
                left_out(&live(json!({ "name": "a", "tags": tags }))),
                Vec::new(),
                "{tags}"
            );
        }
        // Not known to go.
        let mut unread = live(json!({ "name": "a" }));
        unread.unread = &["tags"];
        assert_eq!(
            paths(&left_out(&unread)),
            vec![("spec.forProvider.tags", Why::NotRead)]
        );

        // Said once, however they are left out, and not when they are stated.
        assert_eq!(differences(&json!({ "tags": null }), &tagged, &[]).len(), 1);
        assert_eq!(
            paths(&differences(&json!({ "tags": null }), &unread, &[])),
            vec![("spec.forProvider.tags", Why::NotRead)]
        );
        assert_eq!(
            paths(&differences(&json!({ "tags": {} }), &tagged, &[])),
            vec![("spec.forProvider.tags.team", Why::Differs)]
        );
        assert_eq!(
            differences(&json!({ "tags": { "team": "data" } }), &tagged, &[]),
            Vec::new()
        );
        assert_eq!(
            differences_at("spec.initProvider", &json!({}), &tagged, &[]),
            Compared::default()
        );
    }

    /// What a cluster shows for `rule` left out: the differences, and whether
    /// the two readings part. `None` is a field `atProvider` has not, or the
    /// scan did not read.
    fn observed(rule: &str, provider: Option<Value>, scan: Option<Value>) -> (Vec<Why>, bool) {
        let holding = |value: Option<Value>| {
            live(value.map_or_else(
                || json!({ "id": "a" }),
                |value| json!({ "id": "a", "field": value }),
            ))
        };
        let mut scanned = holding(scan.clone());
        if scan.is_none() {
            scanned.unread = &["field"];
        }
        let found = differences_observed(
            "spec.forProvider",
            &json!({}),
            &holding(provider),
            Some(&scanned),
            &[rule],
        );
        assert!(found.differences.iter().all(|difference| difference
            .note
            .as_deref()
            .is_some_and(|note| note.starts_with("not set: "))));
        (
            found
                .differences
                .into_iter()
                .map(|difference| difference.why)
                .collect(),
            !found.disputed.is_empty(),
        )
    }

    #[test]
    fn in_a_cluster_the_provider_answers_for_a_field_left_out_and_the_scan_for_what_it_omits() {
        let rule = "unstated:field=600";
        // The provider's value decides, whatever the scan has.
        assert_eq!(
            observed(rule, Some(json!(600)), Some(json!(600))),
            (vec![], false)
        );
        assert_eq!(observed(rule, Some(json!(600)), None), (vec![], false));
        assert_eq!(
            observed(rule, Some(json!(600)), Some(json!(60))),
            (vec![], true)
        );
        assert_eq!(
            observed(rule, Some(json!(60)), Some(json!("60"))),
            (vec![Why::Unstated], false)
        );
        assert_eq!(
            observed(rule, Some(json!(60)), Some(json!(600))),
            (vec![Why::Unstated], true)
        );
        // It has none. The scan knows, or nobody does.
        assert_eq!(observed(rule, None, None), (vec![Why::NotRead], false));
        assert_eq!(
            observed(rule, None, Some(json!(600))),
            (vec![Why::NotRead], true)
        );
        // Both say there is nothing, and the provider would plan a default.
        assert_eq!(
            observed(rule, None, Some(json!(null))),
            (vec![Why::Unstated], false)
        );

        // Nothing, zero and empty are one thing to a rule with no default.
        let bare = "unstated:field";
        for provider in [
            None,
            Some(json!("")),
            Some(json!(false)),
            Some(json!(0)),
            Some(json!([])),
        ] {
            for scan in [json!(null), json!(""), json!(false), json!(0), json!([])] {
                assert_eq!(
                    observed(bare, provider.clone(), Some(scan.clone())),
                    (vec![], false),
                    "{provider:?} {scan}"
                );
            }
        }
        assert_eq!(observed(bare, None, None), (vec![Why::NotRead], false));
        assert_eq!(
            observed(bare, Some(json!("")), Some(json!("x"))),
            (vec![], true)
        );

        // A default the scan writes as nothing and the provider in full is
        // one reading; a value the provider lets pass is not nothing.
        assert_eq!(
            observed(
                "unstated:field=None|",
                Some(json!("None")),
                Some(json!(null))
            ),
            (vec![], false)
        );
        assert_eq!(
            observed("unstated:field=None|", None, Some(json!(null))),
            (vec![], false)
        );
        assert_eq!(
            observed(
                "unstated:field=|byoip",
                Some(json!("byoip")),
                Some(json!(null))
            ),
            (vec![], true)
        );

        // The scan has no such live resource: only the provider can say.
        let alone = |provider: Value| {
            paths(
                &differences_observed(
                    "spec.forProvider",
                    &json!({}),
                    &live(provider),
                    None,
                    &[bare],
                )
                .differences,
            )
            .len()
        };
        assert_eq!(
            (
                alone(json!({ "field": "" })),
                alone(json!({ "field": "x" })),
                alone(json!({ "id": "a" }))
            ),
            (0, 1, 1)
        );
        // And what is stated is compared with the provider alone.
        let stated = differences_observed(
            "spec.forProvider",
            &json!({ "field": "x" }),
            &live(json!({ "field": "x" })),
            Some(&live(json!({ "field": "y" }))),
            &[bare],
        );
        assert_eq!((stated.differences.len(), stated.disputed.len()), (0, 0));
    }

    #[test]
    fn a_field_left_out_of_a_block_is_held_against_the_same_block_the_scan_read() {
        let sets = [
            "block.groups",
            "unstated:block.groups",
            "unstated:rule.port=80",
        ];
        let rendered =
            json!({ "block": { "id": "a" }, "rule": [{ "cidr": "a" }, { "cidr": "b" }] });
        let provider = live(
            json!({ "block": { "id": "a" }, "rule": [{ "cidr": "a", "port": 80 }, { "cidr": "b", "port": 443 }] }),
        );
        let rules =
            |second: u16| json!([{ "cidr": "a", "port": 80 }, { "cidr": "b", "port": second }]);
        let found = |scan: Value| {
            let found = differences_observed(
                "spec.forProvider",
                &rendered,
                &provider,
                Some(&live(scan)),
                &sets,
            );
            let disputed: Vec<String> = found
                .disputed
                .iter()
                .map(|disputed| disputed.path.clone())
                .collect();
            (
                found
                    .differences
                    .into_iter()
                    .map(|difference| (difference.path, difference.why))
                    .collect::<Vec<_>>(),
                disputed,
            )
        };
        let port = ("spec.forProvider.rule[1].port".to_string(), Why::Unstated);
        assert_eq!(
            found(json!({ "block": { "id": "a", "groups": [] }, "rule": rules(443) })),
            (vec![port.clone()], vec![])
        );
        assert_eq!(
            found(json!({ "block": { "id": "a" }, "rule": rules(8080) })),
            (
                vec![port.clone()],
                vec!["spec.forProvider.rule[1].port".to_string()]
            )
        );
        // The scan has no such block, so it did not look inside.
        let groups = ("spec.forProvider.block.groups".to_string(), Why::NotRead);
        assert_eq!(
            found(json!({ "rule": rules(443) })),
            (vec![groups, port], vec![])
        );
    }

    #[test]
    fn two_readings_are_the_same_by_the_rules_of_the_kind() {
        let same = |path: &str, scan: Value, provider: Value, sets: &[&str]| {
            same_reading(
                &format!("spec.forProvider.{path}"),
                Some(&scan),
                Some(&provider),
                sets,
            )
        };
        assert!(same(
            "groups",
            json!(["a", "b"]),
            json!(["b", "a"]),
            &["groups"]
        ));
        assert!(!same("groups", json!(["a", "b"]), json!(["b", "a"]), &[]));
        assert!(!same(
            "groups",
            json!(["a"]),
            json!(["b", "a"]),
            &["groups"]
        ));
        // The path of an item is its list's, and a map's key is not in it.
        assert!(same(
            "rule[3].groups",
            json!(["a", "b"]),
            json!(["b", "a"]),
            &["rule.groups"]
        ));
        assert_eq!(
            schema_of("spec.forProvider.rule[3].tags[hops.ops.com.ai/managed]"),
            "rule.tags"
        );
        // One block, as an object and as a list; a zero and nothing inside it.
        assert!(same(
            "options",
            json!([{ "format": "text", "hive": false, "key": null }]),
            json!({ "format": "text" }),
            &[]
        ));
        assert!(same(
            "options",
            json!({ "format": "text" }),
            json!([{ "format": "text", "id": "x" }]),
            &[]
        ));
        assert!(!same(
            "options",
            json!({ "format": "text" }),
            json!([{ "format": "parquet" }]),
            &[]
        ));
        // Policy documents, whole and as a difference holds them.
        let (one, list) = (
            json!({ "Statement": [{ "Effect": "Allow", "Action": "a:B" }] }),
            json!({ "Statement": [{ "Effect": "Allow", "Action": ["a:B"] }] }),
        );
        assert!(same(
            "policy",
            json!(one.to_string()),
            json!(list.to_string()),
            &["policy:policy"]
        ));
        assert!(
            same("policy", one.clone(), list.clone(), &["policy:policy"])
                && !same("policy", one, list, &[])
        );
        // Tags are one value, both ways.
        assert!(
            !same("tags", json!({}), json!({ "team": "data" }), &[])
                && !same("tags", json!({ "team": "data" }), json!({}), &[])
        );
        assert!(
            same_reading("spec.forProvider.a", None, Some(&json!([])), &[])
                && !same_reading("spec.forProvider.a", None, Some(&json!("x")), &[])
        );
    }

    #[test]
    fn a_value_of_another_shape_differs() {
        let rendered = json!({ "a": { "b": 1 }, "c": [1], "d": "x" });
        let observed = live(json!({ "a": "text", "c": "text", "d": { "x": 1 } }));
        assert_eq!(differences(&rendered, &observed, &[]).len(), 3);
    }
}
