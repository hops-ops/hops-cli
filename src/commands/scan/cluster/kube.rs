//! The one way `hops scan check` reaches a cluster: `kubectl`, against a
//! kubeconfig file and a context that are both named on the command line.
//!
//! The machine this runs on usually has a production cluster as its current
//! context, so nothing here ever falls back to the default kubeconfig:
//! - the context must be one the harness made (its name starts with
//!   [`CONTEXT_PREFIX`]); any other is refused before `kubectl` is run;
//! - the kubeconfig must be a file of its own: `~/.kube/config` is refused,
//!   however it is spelled;
//! - the context must exist in that file and its API server must be on this
//!   machine (a kind cluster's is), so a production cluster that was given
//!   a matching name is refused too;
//! - every call passes `--kubeconfig` and `--context` and sets `KUBECONFIG`
//!   to the same file, so neither kubectl nor a plugin reads another.
//!
//! Assumption: `kubectl` is on PATH. Each call's exit status is checked; a
//! failed call is an error with kubectl's own message, never an empty
//! result. (`kubectl get -o json` prints an empty list when it could not
//! read: only its exit status tells that from a kind with no objects.)
//!
//! # A connection that drops
//! A call that got no answer from the API server ([`transient`]) is made
//! again; one the server answered, with whatever error, is not. Every call
//! made here can be repeated whether or not the attempt before it landed:
//! - `list` reads;
//! - `apply` is a server-side apply of one whole object by one field
//!   manager with `--force-conflicts`: the second leaves what the first did.
//!   Nothing applied is relative to what is there (replicas are a number,
//!   never an increment);
//! - `delete` names one object and passes `--ignore-not-found`. kubectl
//!   then takes *any* 404 for success, so what must be gone is read back
//!   (`install::stop`).
//!
//! A call that would not be the same made twice (`create`, a JSON patch, a
//! delete by selector) does not belong here.
//!
//! What this adds to a run is bounded: an attempt is killed after
//! [`ATTEMPT_LIMIT`]; a call makes no new attempt more than [`CALL_LIMIT`]
//! after its first one failed, so it ends within 4 minutes of that; and a
//! step loses at most [`STEP_LIMIT`] to all its calls together, and the one
//! attempt under way when that is used up. After that the first call without
//! an answer ends the step.

use serde_json::Value;
use std::cell::Cell;
use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const CONTEXT_PREFIX: &str = "kind-hops-scan-check";
/// The field manager of everything this module applies.
pub const FIELD_MANAGER: &str = "hops-scan-check";

/// How long one attempt may run before it is killed and counted as not
/// answered. kubectl has no such limit of its own. Far above what a call
/// takes: in an install of the scan's demo the largest read, all 374 managed
/// resource definitions, took under 9 seconds with two smaller calls.
pub const ATTEMPT_LIMIT: Duration = Duration::from_secs(120);
/// No attempt at a call begins later than this after its first one failed.
pub const CALL_LIMIT: Duration = Duration::from_secs(120);
/// The most one step (one `Kubectl`) spends on calls that are failing.
pub const STEP_LIMIT: Duration = Duration::from_secs(600);
/// The wait before the second attempt; doubled each time, up to the longest.
/// With attempts that fail at once: 8 of them over 91 seconds.
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(30);

/// Why the objects of a kind could not be listed.
#[derive(Clone, Debug, PartialEq)]
pub enum Unread {
    /// The API server answered that it has no such kind (yet), so there are
    /// no objects of it.
    NotServed(String),
    /// Anything else. What is in the cluster is not known.
    Failed(String),
}

impl fmt::Display for Unread {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Unread::NotServed(error) | Unread::Failed(error) => f.write_str(error),
        }
    }
}

impl From<Unread> for String {
    fn from(unread: Unread) -> String {
        unread.to_string()
    }
}

/// What the check needs from a cluster. [`Kubectl`] is the real one; tests
/// use [`tests::MemoryCluster`].
pub trait Cluster {
    /// The context's name, for the report.
    fn context(&self) -> &str;
    /// Every object of one kind, in one namespace or (for `None`) cluster-wide.
    /// A kind the cluster does not serve is an error of its own.
    fn list(
        &self,
        api_version: &str,
        kind: &str,
        namespace: Option<&str>,
    ) -> Result<Vec<Value>, Unread>;
    /// Server-side apply of one object. The error is the API server's reason.
    fn apply(&self, object: &Value) -> Result<(), String>;
    /// Asks for one object to be deleted, by name, without waiting for its
    /// finalizers. One that is not there is not an error.
    fn delete(
        &self,
        api_version: &str,
        kind: &str,
        namespace: &str,
        name: &str,
    ) -> Result<(), String>;
}

/// Refuses a target that is not the harness's own, before anything is run.
/// `home` is the user's home directory, when known.
pub fn guard(kubeconfig: &Path, context: &str, home: Option<&Path>) -> Result<(), String> {
    if !context.starts_with(CONTEXT_PREFIX) {
        return Err(format!(
            "refusing context `{context}`: this check only runs against a cluster its own harness made (a context named {CONTEXT_PREFIX}-...)"
        ));
    }
    if !kubeconfig.is_absolute() {
        return Err(format!(
            "--kubeconfig {} must be an absolute path",
            kubeconfig.display()
        ));
    }
    let refused = || {
        format!(
            "refusing kubeconfig {}: it is the default kubeconfig; this check needs a file of its own",
            kubeconfig.display()
        )
    };
    let default = home.map(|home| home.join(".kube").join("config"));
    // By name first: the default kubeconfig is refused before it is touched.
    if default.as_deref() == Some(kubeconfig) {
        return Err(refused());
    }
    let real = kubeconfig
        .canonicalize()
        .map_err(|error| format!("cannot read kubeconfig {}: {error}", kubeconfig.display()))?;
    // And as resolved: either path may be a link to the other.
    if default.is_some_and(|default| default.canonicalize().is_ok_and(|default| default == real)) {
        return Err(refused());
    }
    if !real.is_file() {
        return Err(format!("kubeconfig {} is not a file", kubeconfig.display()));
    }
    Ok(())
}

/// True when `server` (a kubeconfig cluster's URL) is on this machine.
pub fn is_local(server: &str) -> bool {
    let host = server.split_once("://").map_or(server, |(_, rest)| rest);
    let host = host.split('/').next().unwrap_or_default();
    let host = match host.strip_prefix('[') {
        Some(bracketed) => bracketed.split(']').next().unwrap_or_default(),
        None => host.rsplit_once(':').map_or(host, |(host, _)| host),
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1" | "0.0.0.0")
}

/// The API server of `context` in what `kubectl config view -o json` printed.
pub fn server_of(config: &Value, context: &str) -> Result<String, String> {
    let named = |list: &Value, name: &str| -> Option<Value> {
        list.as_array()?
            .iter()
            .find(|entry| entry["name"] == name)
            .cloned()
    };
    let entry = named(&config["contexts"], context)
        .ok_or_else(|| format!("the kubeconfig has no context named `{context}`"))?;
    let cluster = entry["context"]["cluster"].as_str().unwrap_or_default();
    named(&config["clusters"], cluster)
        .and_then(|cluster| cluster["cluster"]["server"].as_str().map(str::to_string))
        .ok_or_else(|| format!("context `{context}` names no cluster with a server"))
}

/// How kubectl ends a line about a request that got no answer, or an answer
/// that says to ask again. Go wraps errors from the outside in, so the cause
/// is at the end; matched there and nowhere else, a resource's own text that
/// an error quotes is not taken for one. Most were seen from kubectl
/// v1.38.0; the tests say which were not.
const NO_ANSWER: [&str; 20] = [
    "connection reset by peer",
    "connection refused",
    "broken pipe",
    ": EOF",
    "=\"EOF",
    "unexpected EOF",
    "TLS handshake timeout",
    "i/o timeout",
    "context deadline exceeded",
    "(Client.Timeout exceeded while awaiting headers)",
    "(Client.Timeout or context cancellation while reading body)",
    "http2: client connection lost",
    "http2: client connection force closed via ClientConn.Close",
    "http: server closed idle connection",
    "use of closed network connection",
    // "The connection to the server 127.0.0.1:1 was refused - did you ..."
    "did you specify the right host or port?",
    // 503, 429, 504 and any other 5xx, where kubectl leaves the status out.
    "the server is currently unable to handle the request",
    "has asked us to try again later",
    "in the time allotted, but may still be processing the request",
    "has prevented the request from succeeding",
];

fn no_answer(line: &str) -> bool {
    // Of the manifest, not of the connection to the server.
    if line.contains("error parsing") {
        return false;
    }
    let line = line
        .split("; if you choose to ignore these errors")
        .next()
        .unwrap_or_default();
    let line = line.trim_end().trim_end_matches('"');
    // A connection the server is closing: the frame's details follow.
    NO_ANSWER.iter().any(|ending| line.ends_with(ending)) || line.contains("GOAWAY")
}

/// The line of kubectl's `stderr` that says the API server did not answer,
/// or could not just then: the same call may work if made again. `None` when
/// the server did answer, and for everything not known to pass by itself.
///
/// The server's answer decides wherever there is one, by its reason and not
/// by what its message quotes. Without one, any line will do: when kubectl
/// cannot read what kinds there are, it logs that first and ends with "the
/// server doesn't have a resource type", which is then not known.
pub fn transient(stderr: &str) -> Option<&str> {
    let mut found = None;
    for line in stderr.lines().map(str::trim) {
        if line.starts_with("The ") && line.contains(" is invalid: ") {
            return None;
        }
        if let Some(answer) = line.strip_prefix("Error from server") {
            // These stay so however often they are asked.
            if ["denied the request", "is too large", "larger than max"]
                .iter()
                .any(|refusal| answer.contains(refusal))
            {
                return None;
            }
            let reason = answer
                .strip_prefix(" (")
                .and_then(|rest| rest.split_once(')'))
                .map(|(reason, _)| reason);
            let passes = match reason {
                Some(reason) => matches!(
                    reason,
                    "TooManyRequests"
                        | "InternalError"
                        | "ServiceUnavailable"
                        | "Timeout"
                        | "ServerTimeout"
                ),
                None => {
                    no_answer(line)
                        || [
                            "etcdserver: request timed out",
                            "etcdserver: leader changed",
                            "code = Unavailable",
                        ]
                        .iter()
                        .any(|text| answer.contains(text))
                }
            };
            return passes.then_some(line);
        }
        if no_answer(line) {
            found = Some(line);
        }
    }
    found
}

/// True when `error`, from a `kubectl get` of a whole kind, is the API
/// server's answer that it does not have the kind.
fn not_served(error: &str) -> bool {
    error.lines().any(|line| {
        line.starts_with("error: the server doesn't have a resource type")
            || line.starts_with("Error from server (NotFound)")
    })
}

/// How one attempt at a command failed.
#[derive(Clone, Debug)]
enum Failed {
    /// kubectl reported an error; this is what it printed on stderr.
    Exit(String),
    /// It had not ended after [`ATTEMPT_LIMIT`], and was killed.
    Slow,
    /// kubectl could not be run, or not be listened to.
    Local(String),
}

/// One attempt at a `kubectl` command, and the clock the attempts are paced
/// by. [`Process`] is the real one; tests script the answers.
trait Runner {
    fn attempt(&self, args: &[&str], stdin: Option<&[u8]>) -> Result<String, Failed>;
    fn now(&self) -> Instant;
    fn pause(&self, time: Duration);
}

struct Process {
    kubeconfig: PathBuf,
    context: String,
}

impl Runner for Process {
    fn attempt(&self, args: &[&str], stdin: Option<&[u8]>) -> Result<String, Failed> {
        let started = Instant::now();
        let local =
            |error: std::io::Error| Failed::Local(format!("could not run kubectl: {error}"));
        let mut child = Command::new("kubectl")
            .env("KUBECONFIG", &self.kubeconfig)
            .arg("--kubeconfig")
            .arg(&self.kubeconfig)
            .arg("--context")
            .arg(&self.context)
            .args(args)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(local)?;
        // Each pipe on its own thread: kubectl may print before it has read
        // everything, and more than a pipe holds.
        if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
            let input = input.to_vec();
            std::thread::spawn(move || {
                let _ = pipe.write_all(&input);
            });
        }
        let (stdout, stderr) = (read_all(child.stdout.take()), read_all(child.stderr.take()));
        let status = loop {
            if let Some(status) = child.try_wait().map_err(local)? {
                break status;
            }
            if started.elapsed() >= ATTEMPT_LIMIT {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Failed::Slow);
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let text = |reader: std::thread::JoinHandle<std::io::Result<Vec<u8>>>| match reader.join() {
            Ok(Ok(bytes)) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
            Ok(Err(error)) => Err(local(error)),
            Err(_) => Err(Failed::Local(
                "could not read what kubectl printed".to_string(),
            )),
        };
        let (stdout, stderr) = (text(stdout)?, text(stderr)?);
        log::debug!(
            "kubectl --context {} {}: {status} in {} ms",
            self.context,
            args.join(" "),
            started.elapsed().as_millis()
        );
        match status.success() {
            true => Ok(stdout),
            false => Err(Failed::Exit(stderr.trim().to_string())),
        }
    }

    fn now(&self) -> Instant {
        Instant::now()
    }

    fn pause(&self, time: Duration) {
        std::thread::sleep(time);
    }
}

fn read_all(
    pipe: Option<impl Read + Send + 'static>,
) -> std::thread::JoinHandle<std::io::Result<Vec<u8>>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = pipe {
            pipe.read_to_end(&mut bytes)?;
        }
        Ok(bytes)
    })
}

pub struct Kubectl {
    context: String,
    runner: Box<dyn Runner>,
    /// Time spent on calls from their first failure on, of [`STEP_LIMIT`].
    lost: Cell<Duration>,
}

impl Kubectl {
    pub fn new(kubeconfig: &Path, context: &str) -> Result<Self, String> {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        guard(kubeconfig, context, home.as_deref())?;
        let runner = Process {
            kubeconfig: kubeconfig.to_path_buf(),
            context: context.to_string(),
        };
        let kubectl = Self::with(Box::new(runner), context);
        // Without --raw: credentials are not printed.
        let config = kubectl.json("read the kubeconfig", &["config", "view", "-o", "json"])?;
        let server = server_of(&config, context)?;
        if !is_local(&server) {
            return Err(format!(
                "refusing context `{context}`: its API server {server} is not on this machine, so it is not a kind cluster this check's harness made"
            ));
        }
        Ok(kubectl)
    }

    fn with(runner: Box<dyn Runner>, context: &str) -> Self {
        Self {
            context: context.to_string(),
            runner,
            lost: Cell::new(Duration::ZERO),
        }
    }

    /// Runs `kubectl <args>` with `stdin` until it is answered or the time
    /// for that is up, and returns what it printed. Only for a command that
    /// may be repeated: see the head of this file. `what` names the call in
    /// the output; `stdin` is never shown: it may hold credentials.
    fn run(&self, what: &str, args: &[&str], stdin: Option<&[u8]>) -> Result<String, String> {
        let mut attempts = 0;
        let mut pause = FIRST_PAUSE;
        let mut failing_since = None;
        let before = self.lost.get();
        loop {
            attempts += 1;
            let result = self.runner.attempt(args, stdin);
            let now = self.runner.now();
            let lost = failing_since.map_or(Duration::ZERO, |since| now - since);
            self.lost.set(before + lost);
            let failed = match result {
                Ok(printed) => {
                    if attempts > 1 {
                        log::info!("{what}: answered at attempt {attempts}, {}s after the first one failed", lost.as_secs());
                    }
                    return Ok(printed);
                }
                Err(failed) => failed,
            };
            let reason = match &failed {
                Failed::Exit(stderr) => match transient(stderr) {
                    Some(reason) => reason.to_string(),
                    None => return Err(stderr.clone()),
                },
                Failed::Slow => format!("kubectl had not ended after {}s", ATTEMPT_LIMIT.as_secs()),
                Failed::Local(error) => return Err(error.clone()),
            };
            failing_since.get_or_insert(now);
            // Only the line that says so: whatever else kubectl printed is
            // not to be read as the server's answer.
            let give_up = |why: String| {
                Err(format!("{reason} ({what}: no answer from the API server in {attempts} attempts over {}s; {why})", lost.as_secs()))
            };
            if lost + pause > CALL_LIMIT {
                return give_up(format!(
                    "no call is tried for longer than {}s",
                    CALL_LIMIT.as_secs()
                ));
            }
            if before + lost + pause > STEP_LIMIT {
                return give_up(format!(
                    "this step has lost {}s to such calls, and may lose {}s",
                    (before + lost).as_secs(),
                    STEP_LIMIT.as_secs()
                ));
            }
            log::warn!("{what}: no answer from the API server, trying again in {}s (attempt {attempts} failed: {reason})", pause.as_secs());
            self.runner.pause(pause);
            pause = (pause * 2).min(LONGEST_PAUSE);
        }
    }

    fn json(&self, what: &str, args: &[&str]) -> Result<Value, String> {
        let text = self.run(what, args, None)?;
        serde_json::from_str(&text)
            .map_err(|error| format!("kubectl {} printed invalid JSON: {error}", args.join(" ")))
    }
}

/// How `kubectl` wants a kind named so that no other group's kind of the
/// same name is meant: `VPC.v1beta1.ec2.aws.m.upbound.io`.
pub fn resource_argument(api_version: &str, kind: &str) -> String {
    match api_version.rsplit_once('/') {
        Some((group, version)) => format!("{kind}.{version}.{group}"),
        None => kind.to_string(),
    }
}

impl Cluster for Kubectl {
    fn context(&self) -> &str {
        &self.context
    }

    fn list(
        &self,
        api_version: &str,
        kind: &str,
        namespace: Option<&str>,
    ) -> Result<Vec<Value>, Unread> {
        let resource = resource_argument(api_version, kind);
        let mut args = vec!["get", resource.as_str(), "-o", "json"];
        // kubectl ignores either flag for a cluster-scoped kind.
        match namespace {
            Some(namespace) => args.extend(["--namespace", namespace]),
            None => args.push("--all-namespaces"),
        }
        let listed =
            self.json(&format!("list {resource}"), &args)
                .map_err(|error| match not_served(&error) {
                    true => Unread::NotServed(error),
                    false => Unread::Failed(error),
                })?;
        // No list at all is not an empty one.
        listed["items"]
            .as_array()
            .cloned()
            .ok_or_else(|| Unread::Failed(format!("kubectl {} printed no list", args.join(" "))))
    }

    fn apply(&self, object: &Value) -> Result<(), String> {
        let body = serde_json::to_vec(object).map_err(|error| error.to_string())?;
        let text = |value: &Value| value.as_str().unwrap_or("?").to_string();
        self.run(
            &format!(
                "apply {}/{}",
                text(&object["kind"]),
                text(&object["metadata"]["name"])
            ),
            &[
                "apply",
                "--server-side",
                "--force-conflicts",
                "--field-manager",
                FIELD_MANAGER,
                "-f",
                "-",
            ],
            Some(&body),
        )
        .map(|_| ())
    }

    fn delete(
        &self,
        api_version: &str,
        kind: &str,
        namespace: &str,
        name: &str,
    ) -> Result<(), String> {
        let resource = resource_argument(api_version, kind);
        self.run(
            &format!("delete {kind} {namespace}/{name}"),
            &[
                "delete",
                resource.as_str(),
                name,
                "--namespace",
                namespace,
                "--ignore-not-found",
                "--wait=false",
            ],
            None,
        )
        .map(|_| ())
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet};
    use std::rc::Rc;
    use std::sync::Mutex;

    /// A cluster held in memory: what was put there, and what was applied.
    #[derive(Default)]
    pub struct MemoryCluster {
        pub objects: Vec<Value>,
        pub applied: Mutex<Vec<Value>>,
        /// `Kind/namespace/name` of each delete asked for.
        pub deleted: Mutex<Vec<String>>,
        /// `Kind/name` -> the reason the API server refuses it.
        pub refuses: BTreeMap<String, String>,
        /// Kind -> why it cannot be listed.
        pub unreadable: BTreeMap<String, Unread>,
        /// Every kind that was asked for.
        pub listed: Mutex<BTreeSet<String>>,
    }

    impl Cluster for MemoryCluster {
        fn context(&self) -> &str {
            "kind-hops-scan-check-test"
        }

        fn list(
            &self,
            api_version: &str,
            kind: &str,
            namespace: Option<&str>,
        ) -> Result<Vec<Value>, Unread> {
            self.listed.lock().unwrap().insert(kind.to_string());
            if let Some(unread) = self.unreadable.get(kind) {
                return Err(unread.clone());
            }
            Ok(self
                .objects
                .iter()
                .filter(|object| object["apiVersion"] == api_version && object["kind"] == kind)
                .filter(|object| {
                    namespace.is_none()
                        || object["metadata"]["namespace"]
                            .as_str()
                            .is_none_or(|own| Some(own) == namespace)
                })
                .cloned()
                .collect())
        }

        fn apply(&self, object: &Value) -> Result<(), String> {
            let label = format!(
                "{}/{}",
                object["kind"].as_str().unwrap_or_default(),
                object["metadata"]["name"].as_str().unwrap_or_default()
            );
            if let Some(reason) = self.refuses.get(&label) {
                return Err(reason.clone());
            }
            self.applied.lock().unwrap().push(object.clone());
            Ok(())
        }

        fn delete(
            &self,
            _api_version: &str,
            kind: &str,
            namespace: &str,
            name: &str,
        ) -> Result<(), String> {
            self.deleted
                .lock()
                .unwrap()
                .push(format!("{kind}/{namespace}/{name}"));
            Ok(())
        }
    }

    /// What a scripted [`Kubectl`] was asked to do, and how long it took by
    /// its own clock: no test waits.
    #[derive(Default)]
    pub struct Asked {
        pub calls: RefCell<Vec<String>>,
        pub time: Cell<Duration>,
    }

    struct Scripted<F> {
        answer: RefCell<F>,
        asked: Rc<Asked>,
        began: Instant,
    }

    impl<F: FnMut(&str) -> (Duration, Result<String, Failed>)> Runner for Scripted<F> {
        fn attempt(&self, args: &[&str], _stdin: Option<&[u8]>) -> Result<String, Failed> {
            let call = args.join(" ");
            self.asked.calls.borrow_mut().push(call.clone());
            let (took, answer) = (self.answer.borrow_mut())(&call);
            self.pause(took);
            answer
        }

        fn now(&self) -> Instant {
            self.began + self.asked.time.get()
        }

        fn pause(&self, time: Duration) {
            self.asked.time.set(self.asked.time.get() + time);
        }
    }

    fn timed(
        answer: impl FnMut(&str) -> (Duration, Result<String, Failed>) + 'static,
    ) -> (Kubectl, Rc<Asked>) {
        let asked = Rc::new(Asked::default());
        let runner = Scripted {
            answer: RefCell::new(answer),
            asked: asked.clone(),
            began: Instant::now(),
        };
        (
            Kubectl::with(Box::new(runner), "kind-hops-scan-check-test"),
            asked,
        )
    }

    /// The real wrapper over a `kubectl` that prints what `answer` says to
    /// the arguments it is given; an `Err` is its stderr.
    pub fn scripted(
        mut answer: impl FnMut(&str) -> Result<String, String> + 'static,
    ) -> (Kubectl, Rc<Asked>) {
        timed(move |call| (Duration::ZERO, answer(call).map_err(Failed::Exit)))
    }

    pub const RESET: &str = "Unable to connect to the server: read tcp 127.0.0.1:54069->127.0.0.1:54010: read: connection reset by peer";

    /// What kubectl v1.38.0 printed, against a stub of an API server that
    /// fails in each way, but for those marked.
    const TRANSIENT: [&str; 27] = [
        RESET,
        // The one that ended an install after ten minutes.
        "error: Get \"https://127.0.0.1:52011/apis/pkg.crossplane.io/v1/providers?limit=500\": read tcp 127.0.0.1:1->127.0.0.1:52011: read: connection reset by peer - error from a previous attempt: EOF",
        "error: context deadline exceeded - error from a previous attempt: read tcp 127.0.0.1:50777->127.0.0.1:50725: read: connection reset by peer",
        "error: error validating \"STDIN\": error validating data: context deadline exceeded - error from a previous attempt: EOF; if you choose to ignore these errors, turn validation off with --validate=false",
        "Unable to connect to the server: EOF",
        "E1230 13:36:55.207367   52735 request.go:1205] \"Unexpected error when reading response body\" err=\"unexpected EOF\"\nerror: unexpected error when reading response body. Please retry. Original error: unexpected EOF",
        "Unable to connect to the server: net/http: request canceled (Client.Timeout exceeded while awaiting headers)",
        "error: error validating \"STDIN\": error validating data: Get \"https://127.0.0.1:51107/openapi/v3?timeout=32s\": net/http: request canceled (Client.Timeout exceeded while awaiting headers); if you choose to ignore these errors, turn validation off with --validate=false",
        "E1230 13:37:04.734408   53326 memcache.go:381] \"Couldn't get current server API group list\" err=\"Get \\\"https://127.0.0.1:1/api?timeout=32s\\\": dial tcp 127.0.0.1:1: connect: connection refused\"\nThe connection to the server 127.0.0.1:1 was refused - did you specify the right host or port?",
        "Error from server (TooManyRequests): storage is (re)initializing",
        "error: error validating \"STDIN\": error validating data: the server has received too many requests and has asked us to try again later; if you choose to ignore these errors, turn validation off with --validate=false",
        "Error from server (ServiceUnavailable): the server is currently unable to handle the request",
        "error: error validating \"STDIN\": error validating data: the server is currently unable to handle the request; if you choose to ignore these errors, turn validation off with --validate=false",
        "Error from server (InternalError): Internal error occurred: failed calling webhook \"x\": Post \"https://a.svc:9443/v\": dial tcp 10.96.0.9:9443: connect: connection refused",
        "Error from server (InternalError): an error on the server (\"bad gateway\") has prevented the request from succeeding (get pods)",
        "error: error validating \"STDIN\": error validating data: an error on the server (\"bad gateway\") has prevented the request from succeeding; if you choose to ignore these errors, turn validation off with --validate=false",
        "Error from server (Timeout): Timeout: request did not complete within requested timeout - context deadline exceeded",
        "error: error validating \"STDIN\": error validating data: the server was unable to return a response in the time allotted, but may still be processing the request; if you choose to ignore these errors, turn validation off with --validate=false",
        "Error from server: etcdserver: request timed out",
        "Error from server: conversion webhook for a/v1, Kind=B failed: Post \"https://a.svc:9443/convert\": dial tcp 10.96.0.9:9443: connect: connection refused",
        // From a run on a loaded machine.
        "E1230 10:01:02.000000   100 memcache.go:381] \"Couldn't get current server API group list\" err=\"Get \\\"https://127.0.0.1:57959/api?timeout=32s\\\": net/http: TLS handshake timeout\"",
        "Unable to connect to the server: net/http: TLS handshake timeout",
        // Not seen: how Go's HTTP client is known to word these.
        "Unable to connect to the server: dial tcp 127.0.0.1:52011: i/o timeout",
        "Unable to connect to the server: http2: client connection lost",
        "error: http2: server sent GOAWAY and closed the connection; LastStreamID=7, ErrCode=NO_ERROR, debug=\"\"",
        "Unable to connect to the server: write tcp 127.0.0.1:1->127.0.0.1:2: write: broken pipe",
        // A group's kinds could not be read, so nobody knows about this one.
        "E1230 10:01:02.000000   100 memcache.go:287] \"Unhandled Error\" err=\"couldn't get resource list for ec2.aws.m.upbound.io/v1beta1: EOF\"\nerror: the server doesn't have a resource type \"VPC\" in group \"v1beta1.ec2.aws.m.upbound.io\"",
    ];

    /// What the API server or kubectl itself has decided: printed by the
    /// same kubectl, or made up after its wording. Several quote what would
    /// be a dropped connection anywhere else.
    const PERMANENT: [&str; 18] = [
        "error: the server doesn't have a resource type \"VPC\" in group \"v1beta1.ec2.aws.m.upbound.io\"",
        "error: resource mapping not found for name: \"a\" namespace: \"default\" from \"STDIN\": no matches for kind \"VPC\" in version \"ec2.aws.m.upbound.io/v1beta1\"\nensure CRDs are installed first",
        "Error from server (NotFound): Unable to list \"/v1, Resource=pods\": the server could not find the requested resource",
        "Error from server (Forbidden): pods is forbidden: User \"a\" cannot list resource \"pods\": connection refused",
        "Error from server (BadRequest): strict decoding error: unknown field \"spec.x\"",
        "Error from server (Conflict): Apply failed with 1 conflict: conflict with \"other\": .spec.x: EOF",
        "The request is invalid: Secret \"a\" is invalid: data: Invalid value: \"x\": connection reset by peer",
        "The Foundation \"acme\" is invalid: spec.name: Invalid value: \"i/o timeout\": must not end in i/o timeout",
        "Error from server: admission webhook \"x\" denied the request: dial tcp: connection refused",
        "Error from server (InternalError): admission webhook \"x\" denied the request: no",
        "Error from server: etcdserver: request is too large",
        "Error from server (InternalError): rpc error: code = ResourceExhausted desc = trying to send message larger than max (3000000 vs. 2097152)",
        "error: error validating \"STDIN\": error validating data: the server rejected our request due to an error in our request; if you choose to ignore these errors, turn validation off with --validate=false",
        "error: error validating \"STDIN\": error validating data: ValidationError(Foundation.spec): unknown field \"connection refused\" in ai.com.ops.hops.aws.v1alpha1.Foundation.spec; if you choose to ignore these errors, turn validation off with --validate=false",
        "error: error parsing STDIN: json: line 1: unexpected EOF",
        "error: You must be logged in to the server (Unauthorized)",
        "Unable to connect to the server: tls: failed to verify certificate: x509: certificate signed by unknown authority",
        "Unable to connect to the server: dial tcp: lookup nowhere.example: no such host",
    ];

    const EMPTY: &str = r#"{ "apiVersion": "v1", "items": [], "kind": "List" }"#;

    /// Every call a step can make, by the wrapper's own methods.
    fn each_call() -> [(&'static str, fn(&Kubectl) -> Result<(), String>); 3] {
        [
            ("get Pod -o json --all-namespaces", |kubectl| {
                kubectl
                    .list("v1", "Pod", None)
                    .map(|pods| assert!(pods.is_empty()))
                    .map_err(String::from)
            }),
            (
                "apply --server-side --force-conflicts --field-manager hops-scan-check -f -",
                |kubectl| {
                    kubectl.apply(&json!({ "apiVersion": "v1", "kind": "Secret", "metadata": { "name": "a" } }))
                },
            ),
            (
                "delete Secret a --namespace default --ignore-not-found --wait=false",
                |kubectl| kubectl.delete("v1", "Secret", "default", "a"),
            ),
        ]
    }

    #[test]
    fn a_call_that_got_no_answer_is_made_again_until_it_has_one() {
        for message in TRANSIENT {
            for (command, call) in each_call() {
                let mut left = 3;
                let (kubectl, asked) = scripted(move |_| {
                    left -= 1;
                    if left >= 0 {
                        Err(message.to_string())
                    } else {
                        Ok(EMPTY.to_string())
                    }
                });
                assert_eq!(call(&kubectl), Ok(()), "{message}");
                // The same command each time, after 1, 2 and 4 seconds.
                assert_eq!(*asked.calls.borrow(), [command; 4], "{message}");
                assert_eq!(asked.time.get(), Duration::from_secs(7));
            }
        }
    }

    #[test]
    fn what_the_server_has_answered_is_not_asked_again() {
        for message in PERMANENT {
            for (command, call) in each_call() {
                let (kubectl, asked) = scripted(move |_| Err(message.to_string()));
                assert_eq!(call(&kubectl), Err(message.to_string()));
                assert_eq!(*asked.calls.borrow(), [command], "{message}");
                assert_eq!(asked.time.get(), Duration::ZERO);
            }
        }
        // Nor when it answers after a drop.
        let mut first = true;
        let (kubectl, asked) = scripted(move |_| {
            Err(if std::mem::take(&mut first) {
                RESET
            } else {
                PERMANENT[3]
            }
            .to_string())
        });
        assert_eq!(kubectl.apply(&json!({})), Err(PERMANENT[3].to_string()));
        assert_eq!(asked.calls.borrow().len(), 2);
    }

    #[test]
    fn a_server_that_never_answers_fails_the_call_within_the_bound() {
        for message in TRANSIENT {
            for (command, call) in each_call() {
                let (kubectl, asked) = scripted(move |_| Err(message.to_string()));
                let error = call(&kubectl).unwrap_err();
                assert!(
                    error.contains("no answer from the API server in 8 attempts over 91s"),
                    "{error}"
                );
                assert_eq!(*asked.calls.borrow(), [command; 8], "{message}");
                assert_eq!(asked.time.get(), Duration::from_secs(91));
            }
        }
        // A kubectl that hangs: each attempt takes all it may.
        for (_, call) in each_call() {
            let (kubectl, asked) = timed(|_| (ATTEMPT_LIMIT, Err(Failed::Slow)));
            let error = call(&kubectl).unwrap_err();
            assert!(
                error.starts_with("kubectl had not ended after 120s"),
                "{error}"
            );
            let after_the_first = asked.time.get() - ATTEMPT_LIMIT;
            assert!(
                after_the_first <= CALL_LIMIT + ATTEMPT_LIMIT,
                "{after_the_first:?}"
            );
        }
        // One that cannot be run at all is not waited for.
        let (kubectl, asked) = timed(|_| {
            (
                Duration::ZERO,
                Err(Failed::Local(
                    "could not run kubectl: no such file".to_string(),
                )),
            )
        });
        assert_eq!(
            kubectl.apply(&json!({})),
            Err("could not run kubectl: no such file".to_string())
        );
        assert_eq!(asked.calls.borrow().len(), 1);
    }

    #[test]
    fn a_step_loses_no_more_than_its_limit_to_all_its_calls() {
        // Every call is answered, each after hanging once: no single one
        // ever reaches its own limit.
        let mut hangs = false;
        let (kubectl, asked) = timed(move |_| {
            hangs = !hangs;
            if hangs {
                (ATTEMPT_LIMIT, Err(Failed::Slow))
            } else {
                (Duration::from_secs(50), Ok(EMPTY.to_string()))
            }
        });
        let mut answered: u32 = 0;
        let error = loop {
            match kubectl.list("v1", "Pod", None) {
                Ok(_) => answered += 1,
                Err(error) => break error.to_string(),
            }
            assert!(answered < 100, "it never gave up");
        };
        // 51 seconds from a first failure to the answer.
        assert_eq!(answered, 12, "{error}");
        assert!(
            error.contains("this step has lost 612s to such calls, and may lose 600s"),
            "{error}"
        );
        assert!(kubectl.lost.get() <= STEP_LIMIT + ATTEMPT_LIMIT);
        assert_eq!(
            asked.calls.borrow().len(),
            25,
            "the last call is tried once"
        );
    }

    #[test]
    fn a_kind_is_not_served_only_when_the_server_says_so() {
        let list = |message: &'static str| {
            scripted(move |_| Err(message.to_string()))
                .0
                .list("ec2.aws.m.upbound.io/v1beta1", "VPC", None)
                .unwrap_err()
        };
        assert_eq!(
            list(PERMANENT[0]),
            Unread::NotServed(PERMANENT[0].to_string())
        );
        assert_eq!(
            list(PERMANENT[2]),
            Unread::NotServed(PERMANENT[2].to_string())
        );
        for message in PERMANENT[3..].iter().chain(&TRANSIENT) {
            assert!(matches!(list(message), Unread::Failed(_)), "{message}");
        }
        // kubectl prints an empty list when it fails, and only its status
        // tells; an answer that holds no list is not an empty one either.
        let (kubectl, _) = scripted(|_| Ok("{}".to_string()));
        assert!(
            matches!(kubectl.list("v1", "Pod", None), Err(Unread::Failed(error)) if error.ends_with("printed no list"))
        );
    }

    fn temp_file(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hops-scan-check-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join(".kube")).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, "apiVersion: v1\nkind: Config\n").unwrap();
        path
    }

    #[test]
    fn only_the_harness_own_context_is_accepted() {
        let file = temp_file("config");
        assert_eq!(guard(&file, "kind-hops-scan-check-a1", None), Ok(()));
        for other in [
            "pat-local",
            "kind-hops",
            "arn:aws:eks:us-east-1:111111111111:cluster/prod",
            "",
            "hops-scan-check-a1",
            "xkind-hops-scan-check",
        ] {
            let error = guard(&file, other, None).unwrap_err();
            assert!(
                error.starts_with(&format!("refusing context `{other}`")),
                "{error}"
            );
        }
        std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
    }

    #[test]
    fn the_default_kubeconfig_is_refused_however_it_is_spelled() {
        let home = temp_file("unused").parent().unwrap().to_path_buf();
        let default = home.join(".kube/config");
        std::fs::write(&default, "apiVersion: v1\n").unwrap();
        let context = "kind-hops-scan-check-a1";
        for spelled in [default.clone(), home.join(".kube/../.kube/config")] {
            let error = guard(&spelled, context, Some(&home)).unwrap_err();
            assert!(error.contains("it is the default kubeconfig"), "{error}");
        }
        #[cfg(unix)]
        {
            let link = home.join("link");
            std::os::unix::fs::symlink(&default, &link).unwrap();
            assert!(guard(&link, context, Some(&home))
                .unwrap_err()
                .contains("default kubeconfig"));
        }
        // A file of its own is fine; a missing or relative one is not.
        assert_eq!(guard(&home.join("unused"), context, Some(&home)), Ok(()));
        assert!(guard(&home.join("missing"), context, Some(&home))
            .unwrap_err()
            .contains("cannot read kubeconfig"));
        assert!(guard(Path::new("config"), context, Some(&home))
            .unwrap_err()
            .contains("absolute"));
        assert!(guard(&home, context, Some(&home))
            .unwrap_err()
            .contains("is not a file"));
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn the_api_server_must_be_on_this_machine() {
        for local in [
            "https://127.0.0.1:52011",
            "https://localhost:6443",
            "https://[::1]:6443",
            "https://0.0.0.0:6443/",
        ] {
            assert!(is_local(local), "{local}");
        }
        for remote in [
            "https://ABCDEF.gr7.us-east-1.eks.amazonaws.com",
            "https://10.0.0.12:6443",
            "https://127.0.0.1.example.com:6443",
            "https://localhost.example.com",
            "",
        ] {
            assert!(!is_local(remote), "{remote}");
        }
        let config = json!({
            "contexts": [
                { "name": "kind-hops-scan-check-a1", "context": { "cluster": "kind-hops-scan-check-a1" } },
                { "name": "kind-hops-scan-check-b2", "context": { "cluster": "gone" } },
            ],
            "clusters": [{ "name": "kind-hops-scan-check-a1", "cluster": { "server": "https://127.0.0.1:52011" } }],
        });
        assert_eq!(
            server_of(&config, "kind-hops-scan-check-a1").unwrap(),
            "https://127.0.0.1:52011"
        );
        assert!(server_of(&config, "kind-hops-scan-check-b2")
            .unwrap_err()
            .contains("names no cluster"));
        assert!(server_of(&config, "prod")
            .unwrap_err()
            .contains("no context named `prod`"));
    }

    #[test]
    fn a_kind_is_named_with_its_version_and_group() {
        assert_eq!(
            resource_argument("ec2.aws.m.upbound.io/v1beta1", "VPC"),
            "VPC.v1beta1.ec2.aws.m.upbound.io"
        );
        assert_eq!(resource_argument("v1", "Secret"), "Secret");
    }
}
