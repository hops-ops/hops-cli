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
//! failed call is an error with kubectl's own message, never an empty result.

use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const CONTEXT_PREFIX: &str = "kind-hops-scan-check";
/// The field manager of everything this module applies.
pub const FIELD_MANAGER: &str = "hops-scan-check";

/// What the check needs from a cluster. [`Kubectl`] is the real one; tests
/// use [`tests::MemoryCluster`].
pub trait Cluster {
    /// The context's name, for the report.
    fn context(&self) -> &str;
    /// Every object of one kind, in one namespace or (for `None`) cluster-wide.
    /// A kind the cluster does not serve is an error.
    fn list(&self, api_version: &str, kind: &str, namespace: Option<&str>) -> Result<Vec<Value>, String>;
    /// Server-side apply of one object. The error is the API server's reason.
    fn apply(&self, object: &Value) -> Result<(), String>;
    /// Asks for one object to be deleted, by name, without waiting for its
    /// finalizers. One that is not there is not an error.
    fn delete(&self, api_version: &str, kind: &str, namespace: &str, name: &str) -> Result<(), String>;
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
        return Err(format!("--kubeconfig {} must be an absolute path", kubeconfig.display()));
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
        list.as_array()?.iter().find(|entry| entry["name"] == name).cloned()
    };
    let entry = named(&config["contexts"], context)
        .ok_or_else(|| format!("the kubeconfig has no context named `{context}`"))?;
    let cluster = entry["context"]["cluster"].as_str().unwrap_or_default();
    named(&config["clusters"], cluster)
        .and_then(|cluster| cluster["cluster"]["server"].as_str().map(str::to_string))
        .ok_or_else(|| format!("context `{context}` names no cluster with a server"))
}

pub struct Kubectl {
    kubeconfig: PathBuf,
    context: String,
}

impl Kubectl {
    pub fn new(kubeconfig: &Path, context: &str) -> Result<Self, String> {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        guard(kubeconfig, context, home.as_deref())?;
        let kubectl = Self { kubeconfig: kubeconfig.to_path_buf(), context: context.to_string() };
        // Without --raw: credentials are not printed.
        let config = kubectl.json(&["config", "view", "-o", "json"])?;
        let server = server_of(&config, context)?;
        if !is_local(&server) {
            return Err(format!(
                "refusing context `{context}`: its API server {server} is not on this machine, so it is not a kind cluster this check's harness made"
            ));
        }
        Ok(kubectl)
    }

    fn command(&self) -> Command {
        let mut command = Command::new("kubectl");
        command
            .env("KUBECONFIG", &self.kubeconfig)
            .arg("--kubeconfig")
            .arg(&self.kubeconfig)
            .arg("--context")
            .arg(&self.context);
        command
    }

    /// Runs `kubectl <args>` with `stdin`, and returns what it printed.
    /// `stdin` is never logged: it may hold credentials.
    pub fn run(&self, args: &[&str], stdin: Option<&[u8]>) -> Result<String, String> {
        log::debug!("Running: kubectl --context {} {}", self.context, args.join(" "));
        let mut command = self.command();
        command.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        command.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
        let mut child = command.spawn().map_err(|error| format!("could not run kubectl: {error}"))?;
        if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
            // On its own thread: kubectl may print before it has read it all.
            let input = input.to_vec();
            std::thread::spawn(move || {
                let _ = pipe.write_all(&input);
            });
        }
        let output = child
            .wait_with_output()
            .map_err(|error| format!("could not run kubectl: {error}"))?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    pub fn json(&self, args: &[&str]) -> Result<Value, String> {
        let text = self.run(args, None)?;
        serde_json::from_str(&text).map_err(|error| format!("kubectl {} printed invalid JSON: {error}", args.join(" ")))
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

    fn list(&self, api_version: &str, kind: &str, namespace: Option<&str>) -> Result<Vec<Value>, String> {
        let resource = resource_argument(api_version, kind);
        let mut args = vec!["get", resource.as_str(), "-o", "json"];
        // kubectl ignores either flag for a cluster-scoped kind.
        match namespace {
            Some(namespace) => args.extend(["--namespace", namespace]),
            None => args.push("--all-namespaces"),
        }
        let listed = self.json(&args)?;
        Ok(listed["items"].as_array().cloned().unwrap_or_default())
    }

    fn apply(&self, object: &Value) -> Result<(), String> {
        let body = serde_json::to_vec(object).map_err(|error| error.to_string())?;
        self.run(
            &["apply", "--server-side", "--force-conflicts", "--field-manager", FIELD_MANAGER, "-f", "-"],
            Some(&body),
        )
        .map(|_| ())
    }

    fn delete(&self, api_version: &str, kind: &str, namespace: &str, name: &str) -> Result<(), String> {
        let resource = resource_argument(api_version, kind);
        self.run(&["delete", resource.as_str(), name, "--namespace", namespace, "--ignore-not-found", "--wait=false"], None).map(|_| ())
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;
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
    }

    impl Cluster for MemoryCluster {
        fn context(&self) -> &str {
            "kind-hops-scan-check-test"
        }

        fn list(&self, api_version: &str, kind: &str, namespace: Option<&str>) -> Result<Vec<Value>, String> {
            Ok(self
                .objects
                .iter()
                .filter(|object| object["apiVersion"] == api_version && object["kind"] == kind)
                .filter(|object| namespace.is_none() || object["metadata"]["namespace"].as_str().is_none_or(|own| Some(own) == namespace))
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

        fn delete(&self, _api_version: &str, kind: &str, namespace: &str, name: &str) -> Result<(), String> {
            self.deleted.lock().unwrap().push(format!("{kind}/{namespace}/{name}"));
            Ok(())
        }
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
        for other in ["pat-local", "kind-hops", "arn:aws:eks:us-east-1:111111111111:cluster/prod", "", "hops-scan-check-a1", "xkind-hops-scan-check"] {
            let error = guard(&file, other, None).unwrap_err();
            assert!(error.starts_with(&format!("refusing context `{other}`")), "{error}");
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
            assert!(guard(&link, context, Some(&home)).unwrap_err().contains("default kubeconfig"));
        }
        // A file of its own is fine; a missing or relative one is not.
        assert_eq!(guard(&home.join("unused"), context, Some(&home)), Ok(()));
        assert!(guard(&home.join("missing"), context, Some(&home)).unwrap_err().contains("cannot read kubeconfig"));
        assert!(guard(Path::new("config"), context, Some(&home)).unwrap_err().contains("absolute"));
        assert!(guard(&home, context, Some(&home)).unwrap_err().contains("is not a file"));
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn the_api_server_must_be_on_this_machine() {
        for local in ["https://127.0.0.1:52011", "https://localhost:6443", "https://[::1]:6443", "https://0.0.0.0:6443/"] {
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
        assert_eq!(server_of(&config, "kind-hops-scan-check-a1").unwrap(), "https://127.0.0.1:52011");
        assert!(server_of(&config, "kind-hops-scan-check-b2").unwrap_err().contains("names no cluster"));
        assert!(server_of(&config, "prod").unwrap_err().contains("no context named `prod`"));
    }

    #[test]
    fn a_kind_is_named_with_its_version_and_group() {
        assert_eq!(resource_argument("ec2.aws.m.upbound.io/v1beta1", "VPC"), "VPC.v1beta1.ec2.aws.m.upbound.io");
        assert_eq!(resource_argument("v1", "Secret"), "Secret");
    }
}
