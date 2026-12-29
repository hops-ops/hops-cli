//! Shared pieces every scan domain uses: the read context, the ledger that
//! accounts for each live resource exactly once, and Kubernetes-safe naming.

use super::aws::{AwsCall, AwsError, AwsReader};
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

/// Region asked which regions an account has enabled. Correct for the
/// commercial partition; GovCloud and China need a different one.
const DISCOVERY_REGION: &str = "us-east-1";

/// A read that got no usable answer. Reported, never silently dropped: a scan
/// that could not see something must not claim the thing is absent.
#[derive(Clone, Debug, Serialize)]
pub struct Unread {
    pub call: String,
    pub code: String,
    pub message: String,
}

pub struct Ctx<'a> {
    pub aws: &'a dyn AwsReader,
    /// Regions the user asked for. Empty means "every region enabled in the
    /// account"; use [`Ctx::regions`] rather than reading this directly.
    chosen_regions: Vec<String>,
    enabled_regions: Mutex<BTreeMap<String, Vec<String>>>,
    unread: Mutex<Vec<Unread>>,
}

impl<'a> Ctx<'a> {
    pub fn new(aws: &'a dyn AwsReader, regions: Vec<String>) -> Self {
        Self {
            aws,
            chosen_regions: regions,
            enabled_regions: Mutex::new(BTreeMap::new()),
            unread: Mutex::new(Vec::new()),
        }
    }

    /// Regions to look in for regional resources of `account`: the ones the
    /// user chose, or else every region enabled in that account. Empty when
    /// the account's regions could not be read (already noted as unread).
    pub fn regions(&self, account: &str) -> Vec<String> {
        if !self.chosen_regions.is_empty() {
            return self.chosen_regions.clone();
        }
        if let Some(regions) = self.enabled_regions.lock().unwrap().get(account) {
            return regions.clone();
        }
        // Without --all-regions this lists exactly the regions enabled for the account.
        let answer = self.read(
            AwsCall::new("ec2", "describe-regions")
                .account(account)
                .region(DISCOVERY_REGION),
        );
        let mut regions: Vec<String> = answer
            .as_ref()
            .and_then(|answer| answer["Regions"].as_array())
            .into_iter()
            .flatten()
            .filter_map(|region| region["RegionName"].as_str().map(str::to_string))
            .collect();
        regions.sort();
        self.enabled_regions
            .lock()
            .unwrap()
            .insert(account.to_string(), regions.clone());
        regions
    }

    /// Reads and returns the answer, or records the failure and returns `None`.
    pub fn read(&self, call: AwsCall) -> Option<Value> {
        match self.aws.call(&call) {
            Ok(value) => Some(value),
            Err(error) => {
                self.note_unread(&call, &error);
                None
            }
        }
    }

    /// Reads without recording a failure, for calls where an error code is an
    /// expected answer (for example "this account is not in an organization").
    /// The caller decides whether to call [`Ctx::note_unread`].
    pub fn try_read(&self, call: &AwsCall) -> Result<Value, AwsError> {
        self.aws.call(call)
    }

    pub fn note_unread(&self, call: &AwsCall, error: &AwsError) {
        self.unread.lock().unwrap().push(Unread {
            call: call.to_string(),
            code: error.code.clone(),
            message: error.message.clone(),
        });
    }

    pub fn unread(&self) -> Vec<Unread> {
        self.unread.lock().unwrap().clone()
    }
}

/// A live AWS resource the scan saw.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Resource {
    /// `<service>:<type>`, for example `organizations:account` or `ec2:vpc`.
    pub kind: String,
    /// The AWS identifier (id or ARN) that is unique within kind+account+region.
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

impl Resource {
    pub fn new(kind: &str, id: &str) -> Self {
        Self {
            kind: kind.to_string(),
            id: id.to_string(),
            name: None,
            account: None,
            region: None,
        }
    }

    pub fn named(mut self, name: &str) -> Self {
        self.name = Some(name.to_string());
        self
    }

    pub fn in_account(mut self, account: &str) -> Self {
        self.account = Some(account.to_string());
        self
    }

    pub fn in_region(mut self, region: &str) -> Self {
        self.region = Some(region.to_string());
        self
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum Disposition {
    /// Written into a generated manifest as an import.
    Adopted {
        /// `Kind/name` of the generated XR.
        xr: String,
        /// Where in that XR's spec the import lives.
        path: String,
    },
    /// A kind Hops models, but this resource's shape does not fit the model.
    Misfit { reason: String },
    /// Seen, but not something a generated manifest should own.
    OutOfScope { reason: String },
}

#[derive(Clone, Debug, Serialize)]
pub struct Entry {
    #[serde(flatten)]
    pub resource: Resource,
    #[serde(flatten)]
    pub disposition: Disposition,
}

/// Every live resource, each with exactly one disposition.
#[derive(Default, Debug, Serialize)]
pub struct Ledger {
    pub entries: Vec<Entry>,
    /// Bugs in the scanner itself (a resource registered twice). Always empty
    /// in a correct run; surfaced in the report instead of panicking.
    pub errors: Vec<String>,
    #[serde(skip)]
    seen: BTreeSet<(String, String, Option<String>, Option<String>)>,
}

impl Ledger {
    fn record(&mut self, resource: Resource, disposition: Disposition) {
        let key = (
            resource.kind.clone(),
            resource.id.clone(),
            resource.account.clone(),
            resource.region.clone(),
        );
        if !self.seen.insert(key) {
            self.errors.push(format!(
                "{} {} was accounted for twice; the first disposition was kept",
                resource.kind, resource.id
            ));
            return;
        }
        self.entries.push(Entry { resource, disposition });
    }

    pub fn adopted(&mut self, resource: Resource, xr: &str, path: &str) {
        self.record(
            resource,
            Disposition::Adopted {
                xr: xr.to_string(),
                path: path.to_string(),
            },
        );
    }

    pub fn misfit(&mut self, resource: Resource, reason: impl Into<String>) {
        self.record(resource, Disposition::Misfit { reason: reason.into() });
    }

    pub fn out_of_scope(&mut self, resource: Resource, reason: impl Into<String>) {
        self.record(resource, Disposition::OutOfScope { reason: reason.into() });
    }

    /// (adopted, misfit, out of scope)
    pub fn counts(&self) -> (usize, usize, usize) {
        let mut counts = (0, 0, 0);
        for entry in &self.entries {
            match entry.disposition {
                Disposition::Adopted { .. } => counts.0 += 1,
                Disposition::Misfit { .. } => counts.1 += 1,
                Disposition::OutOfScope { .. } => counts.2 += 1,
            }
        }
        counts
    }
}

/// Lowercase RFC 1123 label from free text. Returns `None` when nothing usable
/// is left (the caller then picks a fallback that includes an AWS id).
pub fn dns_label(text: &str) -> Option<String> {
    let mut label = String::new();
    for ch in text.chars() {
        let ch = ch.to_ascii_lowercase();
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            label.push(ch);
        } else if !label.ends_with('-') {
            label.push('-');
        }
    }
    let label: String = label.trim_matches('-').chars().take(63).collect();
    let label = label.trim_matches('-').to_string();
    (!label.is_empty()).then_some(label)
}

/// Assigns unique Kubernetes-safe names to things identified by AWS ids.
/// Deterministic: the same inputs in the same order give the same names.
#[derive(Default, Debug)]
pub struct Names {
    by_id: BTreeMap<String, String>,
    taken: BTreeSet<String>,
}

impl Names {
    /// Names `id` after `preferred`. On a clash, appends the tail of the id.
    pub fn assign(&mut self, id: &str, preferred: &str, fallback_prefix: &str) -> String {
        if let Some(name) = self.by_id.get(id) {
            return name.clone();
        }
        let tail: String = dns_label(id)
            .unwrap_or_default()
            .chars()
            .rev()
            .take(6)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        let base = dns_label(preferred).unwrap_or_else(|| format!("{fallback_prefix}-{tail}"));
        let mut name = base.clone();
        if self.taken.contains(&name) {
            name = format!("{}-{tail}", base.chars().take(63 - 1 - tail.len()).collect::<String>());
        }
        let mut counter = 2;
        while self.taken.contains(&name) {
            name = format!("{base}-{counter}");
            counter += 1;
        }
        self.taken.insert(name.clone());
        self.by_id.insert(id.to_string(), name.clone());
        name
    }

    pub fn get(&self, id: &str) -> Option<&str> {
        self.by_id.get(id).map(String::as_str)
    }
}

/// A generated manifest file, relative to the output directory.
#[derive(Clone, Debug)]
pub struct Manifest {
    pub path: String,
    pub document: Value,
}

/// What mapping produces. Domains add their own sections of the Foundation
/// spec, their own extra manifests, and account for the resources they read.
pub struct MapCtx {
    /// Name and namespace of the generated Foundation.
    pub name: String,
    pub namespace: String,
    /// `spec` of the generated Foundation. Each domain owns its own keys.
    pub foundation: Map<String, Value>,
    /// XRs other than the Foundation (clusters, registry caches, ...).
    pub manifests: Vec<Manifest>,
    pub ledger: Ledger,
    /// Account id -> Foundation account name. Filled by the organization
    /// domain, read by every domain that refers to accounts. Holds only
    /// accounts that made it into `spec.accounts`.
    pub accounts: Names,
    /// The organization's management account id, when there is one. Resources
    /// in it are reached without naming an account.
    pub management_account: Option<String>,
    /// Name of the AWS ProviderConfig the Foundation itself uses.
    pub provider_config: String,
}

impl MapCtx {
    pub fn new(name: &str, namespace: &str, provider_config: &str) -> Self {
        Self {
            name: name.to_string(),
            namespace: namespace.to_string(),
            foundation: Map::new(),
            manifests: Vec::new(),
            ledger: Ledger::default(),
            accounts: Names::default(),
            management_account: None,
            provider_config: provider_config.to_string(),
        }
    }

    pub fn foundation_ref(&self) -> String {
        format!("Foundation/{}", self.name)
    }

    /// Name of the AWS ProviderConfig that reaches `account`, for XRs that
    /// live outside the Foundation (clusters, registry caches).
    ///
    /// The Foundation creates one ProviderConfig per member account, named
    /// after the account. The management account, and a lone account with no
    /// organization, use the Foundation's own. `None` means the account is not
    /// in the Foundation, so nothing generated can reach it.
    pub fn provider_config_for(&self, account: &str) -> Option<String> {
        match &self.management_account {
            None => Some(self.provider_config.clone()),
            Some(management) if management == account => Some(self.provider_config.clone()),
            Some(_) => self.accounts.get(account).map(str::to_string),
        }
    }
}

/// Imports are observe-only: Crossplane reads the resource and never writes.
pub fn observe_only() -> Value {
    serde_json::json!(["Observe"])
}
