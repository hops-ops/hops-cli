//! Runs one XR through its package's composition, offline.
//!
//! The renderer is `crossplane render` (the open Crossplane CLI), which runs
//! the real composition functions in Docker containers. The packages'
//! `composition.yaml` names a function that `up` builds from
//! `functions/<dir>/` at package build time; that function is
//! function-go-templating reading the directory as a filesystem source. Here
//! the same templates are handed to the stock function-go-templating inline,
//! concatenated the way its filesystem source concatenates them (every
//! non-hidden file in lexical order, each followed by `\n---\n`). For the
//! demo Foundation this gives output identical to `up composition render`
//! (see the fixture test in `mod.rs`).
//!
//! Assumptions, and what breaks them:
//! - `crossplane` is on PATH with a `render` that has the flags in
//!   `RENDER_FLAGS` (v2.5.1 does), and a Docker daemon is reachable.
//!   [`CrossplaneRender::new`] fails with a message naming whichever is
//!   missing.
//! - The function images below can be pulled (or are already local), and so
//!   can the Crossplane image `crossplane render` runs its engine in (the
//!   CLI's own default; this module does not choose it).
//! - Nothing is written into the package directory: generated files go to a
//!   temporary directory that is removed when the renderer is dropped.
//! - The Docker daemon is shared with other renders on the same machine, so
//!   everything this renderer creates carries its own random name
//!   (`hops-scan-<id>`: one network and one container per function, reused
//!   by every render and removed when the renderer is dropped) and nothing
//!   else is ever removed. A process killed before the drop leaves those
//!   behind; `docker ps -a --filter name=hops-scan-` finds them.
//! - A pipeline step this module does not know how to supply (anything other
//!   than a `functions/<dir>` template function, function-go-templating with
//!   its own input, or function-auto-ready) is an error, not a skipped step.

use super::packages::{read_yaml, templates, Package};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Condvar, Mutex, MutexGuard};

/// Pinned so the same scan gives the same plan on every machine.
const GO_TEMPLATING: &str = "xpkg.crossplane.io/crossplane-contrib/function-go-templating:v0.12.3";
const AUTO_READY: &str = "xpkg.crossplane.io/crossplane-contrib/function-auto-ready:v0.7.5";
const GO_TEMPLATING_NAME: &str = "function-go-templating";
const AUTO_READY_NAME: &str = "function-auto-ready";

/// `crossplane render` processes running at once. Each starts one container
/// (the Crossplane render engine); the function containers are shared.
const PARALLEL_RENDERS: usize = 8;
const RENDER_TIMEOUT: &str = "3m";
/// What `crossplane render` must support; older CLIs lack some of these.
const RENDER_FLAGS: &[&str] = &[
    "--include-full-xr",
    "--xrd",
    "--observed-resources",
    "--crossplane-docker-network",
];

pub const RESOURCE_NAME_ANNOTATION: &str = "crossplane.io/composition-resource-name";

/// What one pass through a composition produced.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Rendered {
    /// The XR as given, plus the status the composition wrote.
    pub xr: Value,
    /// Composed resources, each annotated with its composition resource name.
    pub resources: Vec<Value>,
}

pub trait Renderer: Sync {
    /// Renders `xr` through `package`'s composition, with `observed` as the
    /// composed resources Crossplane would see in the cluster.
    fn render(&self, package: &Package, xr: &Value, observed: &[Value])
        -> Result<Rendered, String>;
}

/// The Composition `crossplane render` runs, and the Functions it needs.
pub fn pipeline(package: &Package) -> Result<(Value, Vec<Value>), String> {
    let mut composition = read_yaml(&package.composition)?;
    if composition["spec"]["mode"] != "Pipeline" {
        return Err(format!(
            "{} is not a Pipeline composition",
            package.composition.display()
        ));
    }
    let function_dirs = function_dirs(&package.root);
    let Some(steps) = composition["spec"]["pipeline"].as_array_mut() else {
        return Err(format!("{} has no pipeline", package.composition.display()));
    };
    let mut images = BTreeMap::new();
    for step in steps {
        let name = step["functionRef"]["name"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        // The longest directory name wins, so `functions/render` is not
        // mistaken for the function of `functions/prerender`.
        let embedded = function_dirs
            .iter()
            .filter(|dir| name.ends_with(dir.as_str()))
            .max_by_key(|dir| dir.len());
        let function = if name.ends_with("function-auto-ready") {
            images.insert(AUTO_READY_NAME, AUTO_READY);
            AUTO_READY_NAME
        } else if let Some(dir) = embedded {
            let template = templates(&package.root.join("functions").join(dir))?;
            step["input"] = json!({
                "apiVersion": "gotemplating.fn.crossplane.io/v1beta1",
                "kind": "GoTemplate",
                "source": "Inline",
                "inline": { "template": template },
            });
            images.insert(GO_TEMPLATING_NAME, GO_TEMPLATING);
            GO_TEMPLATING_NAME
        } else if name.ends_with("function-go-templating") && step["input"].is_object() {
            images.insert(GO_TEMPLATING_NAME, GO_TEMPLATING);
            GO_TEMPLATING_NAME
        } else {
            return Err(format!(
                "{}: the plan check cannot run pipeline function `{name}` (it is neither a functions/<dir> template function of this package nor function-auto-ready)",
                package.composition.display()
            ));
        };
        step["functionRef"] = json!({ "name": function });
    }
    let functions = images
        .into_iter()
        .map(|(name, image)| {
            json!({
                "apiVersion": "pkg.crossplane.io/v1",
                "kind": "Function",
                "metadata": { "name": name },
                "spec": { "package": image },
            })
        })
        .collect();
    Ok((composition, functions))
}

fn function_dirs(root: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(root.join("functions")) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|entry| entry.path().is_dir())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| !name.starts_with('.'))
        .collect()
}

/// Splits what `crossplane render --include-full-xr` prints into the XR
/// (always the first document) and its composed resources.
///
/// The XR is told by its position and identity, not by lacking the
/// composition resource name annotation: an XR that is itself composed by
/// another XR carries that annotation too.
pub fn parse_output(output: &str, xr: &Value) -> Result<Rendered, String> {
    let mut documents = Vec::new();
    for document in serde_yaml::Deserializer::from_str(output) {
        let document = Value::deserialize(document).map_err(|error| {
            format!("crossplane render printed something that is not YAML: {error}")
        })?;
        if !document.is_null() {
            documents.push(document);
        }
    }
    let mut documents = documents.into_iter();
    let is_xr = |document: &Value| {
        document["apiVersion"] == xr["apiVersion"]
            && document["kind"] == xr["kind"]
            && document["metadata"]["name"] == xr["metadata"]["name"]
    };
    let Some(rendered_xr) = documents.next().filter(is_xr) else {
        return Err("crossplane render did not print the XR first".to_string());
    };
    let resources: Vec<Value> = documents.collect();
    if let Some(stray) = resources
        .iter()
        .find(|resource| !resource["metadata"]["annotations"][RESOURCE_NAME_ANNOTATION].is_string())
    {
        return Err(format!(
            "crossplane render printed a {} that is not a composed resource",
            stray["kind"].as_str().unwrap_or("document without a kind")
        ));
    }
    Ok(Rendered {
        xr: rendered_xr,
        resources,
    })
}

/// Counting semaphore: at most `free` holders at a time.
struct Slots {
    free: Mutex<usize>,
    released: Condvar,
}

impl Slots {
    fn run<T>(&self, work: impl FnOnce() -> T) -> T {
        let mut free = self
            .free
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while *free == 0 {
            free = self
                .released
                .wait(free)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        *free -= 1;
        drop(free);
        let result = work();
        *self
            .free
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) += 1;
        self.released.notify_one();
        result
    }
}

pub struct CrossplaneRender {
    work: PathBuf,
    /// Docker network of this renderer's containers. Its name, with a
    /// function's name appended, names that function's container.
    network: String,
    /// Package root -> its generated files and the functions it runs.
    prepared: Mutex<BTreeMap<PathBuf, Result<Prepared, String>>>,
    /// Functions whose container is known to be up.
    started: Mutex<BTreeSet<String>>,
    slots: Slots,
}

#[derive(Clone)]
struct Prepared {
    dir: PathBuf,
    functions: BTreeSet<String>,
}

fn tool(program: &str, args: &[&str], needed_for: &str) -> Result<String, String> {
    match Command::new(program).args(args).output() {
        Ok(output) if output.status.success() => {
            Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
        }
        Ok(output) => Err(format!(
            "the plan check needs {needed_for}, but `{program} {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )),
        Err(error) if error.kind() == ErrorKind::NotFound => Err(format!(
            "the plan check needs {needed_for}, but `{program}` is not on PATH"
        )),
        Err(error) => Err(format!("the plan check could not run `{program}`: {error}")),
    }
}

fn function_name(function: &Value) -> String {
    function["metadata"]["name"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

impl CrossplaneRender {
    /// Fails, naming what is missing, unless `crossplane` and a Docker daemon
    /// are both usable.
    pub fn new() -> Result<Self, String> {
        let crossplane = "the Crossplane CLI (v2) to render compositions";
        let help = tool("crossplane", &["render", "--help"], crossplane)?;
        if let Some(flag) = RENDER_FLAGS.iter().find(|flag| !help.contains(*flag)) {
            return Err(format!(
                "the plan check needs {crossplane}, but the `crossplane` on PATH is too old: its `render` has no {flag}"
            ));
        }
        let docker =
            "a running Docker daemon (crossplane render runs composition functions in containers)";
        tool(
            "docker",
            &["version", "--format", "{{.Server.Version}}"],
            docker,
        )?;

        let id = uuid::Uuid::new_v4().simple().to_string();
        let network = format!("hops-scan-{}", &id[..12]);
        let work = std::env::temp_dir().join(&network);
        fs::create_dir_all(&work)
            .map_err(|error| format!("cannot create {}: {error}", work.display()))?;
        if let Err(error) = tool("docker", &["network", "create", &network], docker) {
            let _ = fs::remove_dir_all(&work);
            return Err(error);
        }
        Ok(Self {
            work,
            network,
            prepared: Mutex::new(BTreeMap::new()),
            started: Mutex::new(BTreeSet::new()),
            slots: Slots {
                free: Mutex::new(PARALLEL_RENDERS),
                released: Condvar::new(),
            },
        })
    }

    fn container(&self, function: &str) -> String {
        format!("{}-{function}", self.network)
    }

    /// Writes the package's composition and functions files once.
    fn prepare(&self, package: &Package) -> Result<Prepared, String> {
        let mut prepared = lock(&self.prepared);
        if let Some(known) = prepared.get(&package.root) {
            return known.clone();
        }
        let dir = self.work.join(format!("package-{}", prepared.len()));
        let result = (|| {
            let (composition, mut functions) = pipeline(package)?;
            for function in &mut functions {
                // One container per function for the whole check, on this
                // renderer's own network, instead of one per render.
                function["metadata"]["annotations"] = json!({
                    "render.crossplane.io/runtime-docker-name": self.container(&function_name(function)),
                    "render.crossplane.io/runtime-docker-network": self.network,
                    "render.crossplane.io/runtime-docker-cleanup": "Orphan",
                });
            }
            write(&dir.join("composition.json"), &composition.to_string())?;
            write(&dir.join("functions.yaml"), &documents(&functions))?;
            Ok(Prepared {
                dir,
                functions: functions.iter().map(function_name).collect(),
            })
        })();
        prepared.insert(package.root.clone(), result.clone());
        result
    }

    fn crossplane_render(
        &self,
        command: &mut Command,
        functions: &BTreeSet<String>,
    ) -> std::io::Result<Output> {
        // The first render that needs a function creates its container.
        // Two renders doing that at once would fight over the name, so
        // renders wait here until every function they need is up.
        let mut started = lock(&self.started);
        if functions.is_subset(&started) {
            drop(started);
            return self.slots.run(|| command.output());
        }
        let output = command.output();
        if output.as_ref().is_ok_and(|output| output.status.success()) {
            started.extend(functions.iter().cloned());
        }
        output
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write(path: &Path, text: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    }
    fs::write(path, text).map_err(|error| format!("cannot write {}: {error}", path.display()))
}

/// JSON documents as one YAML stream (JSON is YAML).
fn documents(values: &[Value]) -> String {
    values
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n---\n")
}

impl Renderer for CrossplaneRender {
    fn render(
        &self,
        package: &Package,
        xr: &Value,
        observed: &[Value],
    ) -> Result<Rendered, String> {
        let prepared = self.prepare(package)?;
        let scratch = self
            .work
            .join(format!("render-{}", uuid::Uuid::new_v4().simple()));
        write(&scratch.join("xr.json"), &xr.to_string())?;

        let mut command = Command::new("crossplane");
        command
            .arg("render")
            .arg(scratch.join("xr.json"))
            .arg(prepared.dir.join("composition.json"))
            .arg(prepared.dir.join("functions.yaml"))
            .arg("--include-full-xr")
            .arg(format!("--timeout={RENDER_TIMEOUT}"))
            .arg(format!("--crossplane-docker-network={}", self.network))
            // The XRD's defaults apply to the XR, as they would in a cluster.
            .arg("--xrd")
            .arg(&package.xrd);
        if !observed.is_empty() {
            write(&scratch.join("observed.yaml"), &documents(observed))?;
            command
                .arg("--observed-resources")
                .arg(scratch.join("observed.yaml"));
        }

        let output = self.crossplane_render(&mut command, &prepared.functions);
        let _ = fs::remove_dir_all(&scratch);
        let output = output.map_err(|error| format!("could not run crossplane render: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "crossplane render failed for {} {}: {}",
                xr["kind"].as_str().unwrap_or_default(),
                xr["metadata"]["name"].as_str().unwrap_or_default(),
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        parse_output(&String::from_utf8_lossy(&output.stdout), xr)
    }
}

impl Drop for CrossplaneRender {
    /// Removes what this renderer created, and only that: its own function
    /// containers and network, by the names it gave them.
    fn drop(&mut self) {
        let functions: BTreeSet<String> = lock(&self.prepared)
            .values()
            .flatten()
            .flat_map(|prepared| prepared.functions.iter().cloned())
            .collect();
        let mut removals: Vec<Vec<String>> = functions
            .iter()
            .map(|function| {
                vec![
                    "rm".to_string(),
                    "--force".to_string(),
                    self.container(function),
                ]
            })
            .collect();
        removals.push(vec![
            "network".to_string(),
            "rm".to_string(),
            self.network.clone(),
        ]);
        for removal in removals {
            // A busy daemon can refuse; say what is left rather than leave it
            // silently. A container that was never created is not left.
            let removed = Command::new("docker").args(&removal).output();
            let gone = removed.is_ok_and(|output| {
                output.status.success()
                    || String::from_utf8_lossy(&output.stderr).contains("No such container")
            });
            if !gone {
                log::warn!(
                    "The plan check could not clean up after itself; run `docker {}`",
                    removal.join(" ")
                );
            }
        }
        let _ = fs::remove_dir_all(&self.work);
    }
}

#[cfg(test)]
mod tests {
    use super::super::packages::tests::{temp_dir, write_package};
    use super::super::packages::Packages;
    use super::*;

    fn account_package(dir: &Path) -> Package {
        write_package(dir, "account", "Account", "first");
        let xr = json!({ "apiVersion": "aws.hops.ops.com.ai/v1alpha1", "kind": "Account" });
        Packages::discover(dir)
            .unwrap()
            .find(&xr)
            .unwrap()
            .unwrap()
            .clone()
    }

    #[test]
    fn the_embedded_function_becomes_inline_go_templating() {
        let dir = temp_dir();
        let package = account_package(&dir);
        let templates = package.root.join("functions/render");
        fs::write(templates.join("000-init.yaml.gotmpl"), "zero").unwrap();
        fs::write(templates.join(".hidden"), "never").unwrap();

        let (composition, functions) = pipeline(&package).unwrap();
        let steps = composition["spec"]["pipeline"].as_array().unwrap();
        assert_eq!(steps[0]["functionRef"]["name"], GO_TEMPLATING_NAME);
        assert_eq!(steps[0]["input"]["source"], "Inline");
        // Lexical order, each file closed by a document separator, hidden files left out.
        assert_eq!(
            steps[0]["input"]["inline"]["template"],
            "zero\n---\nfirst\n---\n"
        );
        assert_eq!(steps[1]["functionRef"]["name"], AUTO_READY_NAME);
        // The composition keeps its own name: templates can see it.
        assert_eq!(
            composition["metadata"]["name"],
            "accounts.aws.hops.ops.com.ai"
        );
        let images: Vec<&str> = functions
            .iter()
            .filter_map(|f| f["spec"]["package"].as_str())
            .collect();
        assert_eq!(images, vec![AUTO_READY, GO_TEMPLATING]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_unknown_pipeline_function_is_an_error() {
        let dir = temp_dir();
        let package = account_package(&dir);
        let composition = fs::read_to_string(&package.composition)
            .unwrap()
            .replace("hops-ops-aws-accountrender", "someone-elses-function");
        fs::write(&package.composition, composition).unwrap();
        let error = pipeline(&package).unwrap_err();
        assert!(error.contains("someone-elses-function"), "{error}");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_package_without_templates_is_an_error() {
        let dir = temp_dir();
        let package = account_package(&dir);
        fs::remove_file(package.root.join("functions/render/100-main.yaml.gotmpl")).unwrap();
        assert!(pipeline(&package)
            .unwrap_err()
            .contains("holds no templates"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn output_splits_into_the_xr_and_composed_resources() {
        let xr = json!({ "apiVersion": "aws.hops.ops.com.ai/v1alpha1", "kind": "Account", "metadata": { "name": "a" } });
        let output = "---\napiVersion: aws.hops.ops.com.ai/v1alpha1\nkind: Account\nmetadata:\n  name: a\nstatus:\n  accountId: \"012345678901\"\n---\napiVersion: organizations.aws.m.upbound.io/v1beta1\nkind: Account\nmetadata:\n  name: a\n  annotations:\n    crossplane.io/composition-resource-name: member-account\n";
        let rendered = parse_output(output, &xr).unwrap();
        // A quoted account id stays a string, leading zero and all.
        assert_eq!(rendered.xr["status"]["accountId"], "012345678901");
        assert_eq!(rendered.resources.len(), 1);
        assert_eq!(
            rendered.resources[0]["apiVersion"],
            "organizations.aws.m.upbound.io/v1beta1"
        );
    }

    #[test]
    fn an_xr_composed_by_another_xr_is_still_the_xr() {
        let xr = json!({ "apiVersion": "aws.hops.ops.com.ai/v1alpha1", "kind": "Account", "metadata": { "name": "a" } });
        // As the parent's composition rendered it: with a composition resource name.
        let output = "apiVersion: aws.hops.ops.com.ai/v1alpha1\nkind: Account\nmetadata:\n  name: a\n  annotations:\n    crossplane.io/composition-resource-name: account-a\n";
        let rendered = parse_output(output, &xr).unwrap();
        assert_eq!(rendered.xr["metadata"]["name"], "a");
        assert!(rendered.resources.is_empty());
    }

    #[test]
    fn output_without_the_xr_or_with_strays_is_an_error() {
        let xr = json!({ "apiVersion": "aws.hops.ops.com.ai/v1alpha1", "kind": "Account", "metadata": { "name": "a" } });
        assert!(parse_output("", &xr)
            .unwrap_err()
            .contains("did not print the XR"));
        let other =
            "apiVersion: aws.hops.ops.com.ai/v1alpha1\nkind: Account\nmetadata:\n  name: b\n";
        assert!(parse_output(other, &xr)
            .unwrap_err()
            .contains("did not print the XR"));
        let stray = "apiVersion: aws.hops.ops.com.ai/v1alpha1\nkind: Account\nmetadata:\n  name: a\n---\napiVersion: v1\nkind: ConfigMap\n";
        assert!(parse_output(stray, &xr).unwrap_err().contains("ConfigMap"));
    }

    #[test]
    fn a_missing_tool_is_named() {
        let error = tool(
            "hops-scan-no-such-tool",
            &["version"],
            "a tool that does not exist",
        )
        .unwrap_err();
        assert!(
            error.contains("`hops-scan-no-such-tool` is not on PATH"),
            "{error}"
        );
    }
}
