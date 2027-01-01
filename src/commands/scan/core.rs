//! Shared pieces every scan domain uses: the read context, the ledger that
//! accounts for each live resource exactly once, and Kubernetes-safe naming.

use super::aws::{AwsCall, AwsError, AwsReader};
use serde::Serialize;
use serde_json::{Map, Value};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;

/// Threads the scan may run for every read it may have in flight.
///
/// A thread is a place in the work, and most of the time it waits: for its
/// turn to read, or for the items it handed out. With one thread per read, a
/// thread that becomes free is not put to use until some other thread comes
/// back for its next item, and reads go unmade meanwhile. Measured on the
/// made-up organization with 8 reads in flight: 5.9 times faster than one
/// read at a time with 1 thread per read, 6.5 with 2, 6.9 with 4, and no
/// more with 8.
const THREADS_PER_READ: usize = 4;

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

/// An [`Unread`] and where it goes in the list of them.
struct Note {
    /// The place of the context that noted it, then its number in that
    /// context. Sorting by this gives the order a scan that reads one thing at
    /// a time notes them in, whichever thread got its answer first.
    place: Vec<u32>,
    unread: Unread,
    /// Set when this is an account's regions that could not be listed. The
    /// listing is read once and every context that asks notes the failure;
    /// only the first in the order is kept, which is where a scan that reads
    /// one thing at a time makes the read.
    regions_of: Option<String>,
}

/// An account's enabled regions, or why they could not be listed.
type Regions = Result<Vec<String>, Unread>;

/// What all the contexts of one scan share.
struct Shared {
    /// Regions the user asked for. Empty means "every region enabled in the
    /// account".
    chosen_regions: Vec<String>,
    /// Account id -> its regions. The cell makes threads that ask about the
    /// same account at the same moment wait for one read.
    enabled_regions: Mutex<BTreeMap<String, Arc<OnceLock<Regions>>>>,
    notes: Mutex<Vec<Note>>,
    /// How many more reads may be in flight. This is what limits how hard
    /// the scan leans on AWS (and how many `aws` processes run), whatever
    /// the number of threads.
    free_reads: Mutex<usize>,
    read_freed: Condvar,
    /// How many more threads [`Ctx::for_each_parallel`] may start. Never
    /// waited for: with none to spare, work runs on the thread that has it.
    spare_threads: Mutex<usize>,
}

/// The right to have one read in flight, given back when dropped.
struct ReadInFlight<'s>(&'s Shared);

/// The right to run one more thread, given back when dropped.
struct SpareThread<'s>(&'s Shared);

impl Shared {
    /// Waits until fewer reads are in flight than the scan may have.
    fn read_in_flight(&self) -> ReadInFlight<'_> {
        let mut free = self.free_reads.lock().unwrap();
        while *free == 0 {
            free = self.read_freed.wait(free).unwrap();
        }
        *free -= 1;
        ReadInFlight(self)
    }

    fn spare_thread(&self) -> Option<SpareThread<'_>> {
        let mut spare = self.spare_threads.lock().unwrap();
        (*spare > 0).then(|| {
            *spare -= 1;
            SpareThread(self)
        })
    }
}

impl Drop for ReadInFlight<'_> {
    fn drop(&mut self) {
        *self.0.free_reads.lock().unwrap() += 1;
        self.0.read_freed.notify_one();
    }
}

impl Drop for SpareThread<'_> {
    fn drop(&mut self) {
        *self.0.spare_threads.lock().unwrap() += 1;
    }
}

/// What domains read AWS through.
///
/// A context is one place in the scan's order of work. It can be sent to
/// another thread but not shared between threads (the `Cell` sees to that), so
/// work that runs side by side cannot note failed reads in the same place:
/// each piece gets a context of its own from [`Ctx::for_each_parallel`] or
/// [`Ctx::fork`].
///
/// The list of failed reads is ordered by place, not by time. A place is the
/// path of numbers that leads to it: a context numbers its notes and its
/// forks as it makes them, and a fork's place is its parent's place followed
/// by its own number. One thread at a time uses a context, so the numbers
/// depend only on what the code does with the answers it gets, never on
/// which thread was faster.
pub struct Ctx<'a> {
    /// Private: every read goes through [`Ctx::call`], which limits how many
    /// are in flight.
    aws: &'a dyn AwsReader,
    shared: Arc<Shared>,
    place: Vec<u32>,
    /// The number of this context's next note or fork.
    next: Cell<u32>,
}

impl<'a> Ctx<'a> {
    /// A context that reads one thing at a time, unless
    /// [`Ctx::concurrency`] says otherwise.
    pub fn new(aws: &'a dyn AwsReader, regions: Vec<String>) -> Self {
        Self {
            aws,
            shared: Arc::new(Shared {
                chosen_regions: regions,
                enabled_regions: Mutex::new(BTreeMap::new()),
                notes: Mutex::new(Vec::new()),
                free_reads: Mutex::new(1),
                read_freed: Condvar::new(),
                spare_threads: Mutex::new(0),
            }),
            place: Vec::new(),
            next: Cell::new(0),
        }
    }

    /// Lets the scan have up to `concurrency` reads in flight, over this
    /// context and all its forks together. With 1 everything runs on the
    /// calling thread, in order. Set before any work is started.
    pub fn concurrency(self, concurrency: usize) -> Self {
        *self.shared.free_reads.lock().unwrap() = concurrency.max(1);
        *self.shared.spare_threads.lock().unwrap() =
            concurrency.saturating_sub(1) * THREADS_PER_READ;
        self
    }

    /// Makes the call once the scan may have another read in flight.
    fn call(&self, call: &AwsCall) -> Result<Value, AwsError> {
        let _in_flight = self.shared.read_in_flight();
        self.aws.call(call)
    }

    fn next_place(&self) -> Vec<u32> {
        let number = self.next.get();
        self.next.set(number + 1);
        let mut place = self.place.clone();
        place.push(number);
        place
    }

    /// A context whose failed reads are listed here: after what this context
    /// noted so far and before what it notes from now on, whenever the fork
    /// is used. Work that has to wait for something else takes its fork at
    /// the point where a scan that reads one thing at a time does that work.
    pub fn fork(&self) -> Ctx<'a> {
        Ctx {
            aws: self.aws,
            shared: self.shared.clone(),
            place: self.next_place(),
            next: Cell::new(0),
        }
    }

    /// Runs `f` on every item and returns the results in the order of
    /// `items`. Items run side by side while the scan has threads to spare
    /// and in order on this thread when it has none, so nesting is safe.
    ///
    /// Each item gets a fork of this context, taken in the order of `items`,
    /// so the unread list does not depend on which item finished first. `f`
    /// must not depend on another item having run: all that the items share
    /// is what `f` can borrow, which the compiler limits to `Sync` data.
    pub fn for_each_parallel<I: Send, T: Send>(
        &self,
        items: Vec<I>,
        f: impl Fn(&Ctx<'a>, I) -> T + Sync,
    ) -> Vec<T> {
        self.for_each_placed(
            items.into_iter().map(|item| (self.fork(), item)).collect(),
            f,
        )
    }

    /// [`Ctx::for_each_parallel`] for items that each come with the context
    /// to run in: a fork taken earlier, at the item's place in the order of
    /// work, when the items were found among other work.
    pub fn for_each_placed<I: Send, T: Send>(
        &self,
        tasks: Vec<(Ctx<'a>, I)>,
        f: impl Fn(&Ctx<'a>, I) -> T + Sync,
    ) -> Vec<T> {
        let batch = Batch {
            shared: &self.shared,
            results: Mutex::new(tasks.iter().map(|_| None).collect()),
            queue: Mutex::new(tasks.into_iter().enumerate()),
            f,
        };
        // A panic in `f` on any thread comes out of `scope` as a panic.
        thread::scope(|scope| batch.work(scope));
        let results = batch.results.into_inner().unwrap();
        results
            .into_iter()
            .map(|result| result.expect("every item ran"))
            .collect()
    }

    /// Runs `f(context, account, region)` for every region of every account,
    /// side by side, and returns the results in account then region order.
    pub fn for_each_region<T: Send>(
        &self,
        accounts: Vec<String>,
        f: impl Fn(&Ctx<'a>, &str, &str) -> T + Sync,
    ) -> Vec<T> {
        let by_account = self.for_each_parallel(accounts, |ctx, account| {
            ctx.for_each_parallel(ctx.regions(&account), |ctx, region| {
                f(ctx, &account, &region)
            })
        });
        by_account.into_iter().flatten().collect()
    }

    /// Regions to look in for regional resources of `account`: the ones the
    /// user chose, or else every region enabled in that account. Empty when
    /// the account's regions could not be read (noted as unread).
    pub fn regions(&self, account: &str) -> Vec<String> {
        if !self.shared.chosen_regions.is_empty() {
            return self.shared.chosen_regions.clone();
        }
        let cell = self
            .shared
            .enabled_regions
            .lock()
            .unwrap()
            .entry(account.to_string())
            .or_default()
            .clone();
        let regions = cell.get_or_init(|| {
            // Without --all-regions this lists exactly the regions enabled for the account.
            let call = AwsCall::new("ec2", "describe-regions")
                .account(account)
                .region(DISCOVERY_REGION);
            let answer = self.call(&call).map_err(|error| unread(&call, &error))?;
            let mut regions: Vec<String> = answer["Regions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|region| region["RegionName"].as_str().map(str::to_string))
                .collect();
            regions.sort();
            Ok(regions)
        });
        match regions {
            Ok(regions) => regions.clone(),
            Err(unread) => {
                self.note(unread.clone(), Some(account));
                Vec::new()
            }
        }
    }

    /// The role the scan reads member accounts through, when it was given
    /// one (`--member-role`).
    pub fn member_role(&self) -> Option<&str> {
        self.aws.member_role()
    }

    /// Reads and returns the answer, or records the failure and returns `None`.
    pub fn read(&self, call: AwsCall) -> Option<Value> {
        match self.call(&call) {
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
        self.call(call)
    }

    pub fn note_unread(&self, call: &AwsCall, error: &AwsError) {
        self.note(unread(call, error), None);
    }

    fn note(&self, unread: Unread, regions_of: Option<&str>) {
        let note = Note {
            place: self.next_place(),
            unread,
            regions_of: regions_of.map(str::to_string),
        };
        self.shared.notes.lock().unwrap().push(note);
    }

    /// Every failed read of the scan so far, in the order a scan that reads
    /// one thing at a time notes them in.
    pub fn unread(&self) -> Vec<Unread> {
        let mut notes = self.shared.notes.lock().unwrap();
        notes.sort_by(|a, b| a.place.cmp(&b.place));
        let mut listed = BTreeSet::new();
        notes
            .iter()
            .filter(|note| {
                note.regions_of
                    .as_ref()
                    .is_none_or(|account| listed.insert(account))
            })
            .map(|note| note.unread.clone())
            .collect()
    }
}

fn unread(call: &AwsCall, error: &AwsError) -> Unread {
    Unread {
        call: call.to_string(),
        code: error.code.clone(),
        message: error.message.clone(),
    }
}

/// The items of one [`Ctx::for_each_parallel`], shared by the threads on it.
struct Batch<'s, 'a, I, T, F> {
    shared: &'s Shared,
    queue: Mutex<std::iter::Enumerate<std::vec::IntoIter<(Ctx<'a>, I)>>>,
    results: Mutex<Vec<Option<T>>>,
    f: F,
}

impl<'a, I: Send, T: Send, F: Fn(&Ctx<'a>, I) -> T + Sync> Batch<'_, 'a, I, T, F> {
    /// Takes items until none are left. Before each, starts a thread to help
    /// when more items wait and the scan has a thread to spare: a thread
    /// another batch gave back is picked up at the next item.
    fn work<'scope, 'env>(&'env self, scope: &'scope thread::Scope<'scope, 'env>) {
        loop {
            let (task, more) = {
                let mut queue = self.queue.lock().unwrap();
                (queue.next(), queue.len() > 0)
            };
            let Some((index, (ctx, item))) = task else {
                return;
            };
            if let Some(spare) = more.then(|| self.shared.spare_thread()).flatten() {
                scope.spawn(move || {
                    let _spare = spare;
                    self.work(scope);
                });
            }
            let result = (self.f)(&ctx, item);
            self.results.lock().unwrap()[index] = Some(result);
        }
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
    /// What the owner should know of a resource all the same, now that it is
    /// adopted. A misfit and a resource out of scope say it in their reason.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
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
        self.entries.push(Entry {
            resource,
            disposition,
            note: None,
        });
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

    /// [`Ledger::adopted`], with something to say of the resource: a
    /// sentence of its own, as the report prints it.
    pub fn adopted_noting(&mut self, resource: Resource, xr: &str, path: &str, note: String) {
        let entered = self.entries.len();
        self.adopted(resource, xr, path);
        // Nothing is entered for a resource that already is.
        if let Some(entry) = self.entries.get_mut(entered) {
            entry.note = Some(note);
        }
    }

    pub fn misfit(&mut self, resource: Resource, reason: impl Into<String>) {
        self.record(
            resource,
            Disposition::Misfit {
                reason: reason.into(),
            },
        );
    }

    pub fn out_of_scope(&mut self, resource: Resource, reason: impl Into<String>) {
        self.record(
            resource,
            Disposition::OutOfScope {
                reason: reason.into(),
            },
        );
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
            name = format!(
                "{}-{tail}",
                base.chars().take(63 - 1 - tail.len()).collect::<String>()
            );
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

    /// Keeps `name` for something that is not one of the things named
    /// here: no id is ever given it.
    pub fn reserve(&mut self, name: &str) {
        self.taken.insert(name.to_string());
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
