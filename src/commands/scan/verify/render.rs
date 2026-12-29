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
//! - `crossplane` (v2, with `render --include-full-xr --xrd`) is on PATH and a
//!   Docker daemon is reachable. [`CrossplaneRender::new`] fails with a
//!   message naming whichever is missing.
//! - The function images below can be pulled (or are already local).
//! - Nothing is written into the package directory: generated files go to a
//!   temporary directory that is removed when the renderer is dropped.
//! - Each `crossplane render` starts and removes its own containers and
//!   network. Nothing here removes a container it did not start: the Docker
//!   daemon is shared with other renders on the same machine.
//! - A pipeline step this module does not know how to supply (anything other
//!   than a `functions/<dir>` template function, function-go-templating with
//!   its own input, or function-auto-ready) is an error, not a skipped step.

use super::packages::{read_yaml, Package};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Condvar, Mutex};

/// Pinned so the same scan gives the same plan on every machine.
const GO_TEMPLATING: &str = "xpkg.crossplane.io/crossplane-contrib/function-go-templating:v0.12.3";
const AUTO_READY: &str = "xpkg.crossplane.io/crossplane-contrib/function-auto-ready:v0.7.5";
const GO_TEMPLATING_NAME: &str = "function-go-templating";
const AUTO_READY_NAME: &str = "function-auto-ready";

/// `crossplane render` processes running at once. Each starts three containers.
const PARALLEL_RENDERS: usize = 4;
const RENDER_TIMEOUT: &str = "3m";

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
    fn render(&self, package: &Package, xr: &Value, observed: &[Value]) -> Result<Rendered, String>;
}

/// The Composition `crossplane render` runs, and the Functions it needs.
pub fn pipeline(package: &Package) -> Result<(Value, Vec<Value>), String> {
    let mut composition = read_yaml(&package.composition)?;
    if composition["spec"]["mode"] != "Pipeline" {
        return Err(format!("{} is not a Pipeline composition", package.composition.display()));
    }
    let function_dirs = function_dirs(&package.root);
    let Some(steps) = composition["spec"]["pipeline"].as_array_mut() else {
        return Err(format!("{} has no pipeline", package.composition.display()));
    };
    let mut images = BTreeMap::new();
    for step in steps {
        let name = step["functionRef"]["name"].as_str().unwrap_or_default().to_string();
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
    let Ok(entries) = fs::read_dir(root.join("functions")) else { return Vec::new() };
    entries
        .flatten()
        .filter(|entry| entry.path().is_dir())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| !name.starts_with('.'))
        .collect()
}

/// The directory's templates as one template, as function-go-templating's
/// filesystem source builds it.
fn templates(dir: &Path) -> Result<String, String> {
    let mut template = String::new();
    append_templates(dir, &mut template)?;
    if template.is_empty() {
        return Err(format!("{} holds no templates", dir.display()));
    }
    Ok(template)
}

fn append_templates(dir: &Path, template: &mut String) -> Result<(), String> {
    let unreadable = |error| format!("cannot read {}: {error}", dir.display());
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(unreadable)?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| !path.file_name().is_some_and(|name| name.to_string_lossy().starts_with('.')))
        .collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            append_templates(&path, template)?;
        } else {
            let text = fs::read_to_string(&path)
                .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
            template.push_str(&text);
            template.push_str("\n---\n");
        }
    }
    Ok(())
}

/// Splits what `crossplane render --include-full-xr` prints into the XR and
/// its composed resources.
pub fn parse_output(output: &str, xr: &Value) -> Result<Rendered, String> {
    let mut rendered = Rendered::default();
    let mut found_xr = false;
    for document in serde_yaml::Deserializer::from_str(output) {
        let document = Value::deserialize(document)
            .map_err(|error| format!("crossplane render printed something that is not YAML: {error}"))?;
        if document.is_null() {
            continue;
        }
        let is_composed = document["metadata"]["annotations"][RESOURCE_NAME_ANNOTATION].is_string();
        if !is_composed
            && !found_xr
            && document["kind"] == xr["kind"]
            && document["apiVersion"] == xr["apiVersion"]
        {
            rendered.xr = document;
            found_xr = true;
        } else if is_composed {
            rendered.resources.push(document);
        } else {
            return Err(format!(
                "crossplane render printed a {} that is neither the XR nor a composed resource",
                document["kind"].as_str().unwrap_or("document without a kind")
            ));
        }
    }
    if !found_xr {
        return Err("crossplane render did not print the XR".to_string());
    }
    Ok(rendered)
}

/// Counting semaphore: at most `free` holders at a time.
struct Slots {
    free: Mutex<usize>,
    released: Condvar,
}

impl Slots {
    fn run<T>(&self, work: impl FnOnce() -> T) -> T {
        let mut free = self.free.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        while *free == 0 {
            free = self.released.wait(free).unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        *free -= 1;
        drop(free);
        let result = work();
        *self.free.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) += 1;
        self.released.notify_one();
        result
    }
}

pub struct CrossplaneRender {
    work: PathBuf,
    /// Package root -> directory holding its generated composition and functions.
    prepared: Mutex<BTreeMap<PathBuf, Result<PathBuf, String>>>,
    slots: Slots,
}

fn tool_runs(program: &str, args: &[&str], needed_for: &str) -> Result<(), String> {
    match Command::new(program).args(args).output() {
        Ok(output) if output.status.success() => Ok(()),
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

impl CrossplaneRender {
    /// Fails, naming what is missing, unless `crossplane` and a Docker daemon
    /// are both usable.
    pub fn new() -> Result<Self, String> {
        tool_runs(
            "crossplane",
            &["version", "--client"],
            "the Crossplane CLI (v2) to render compositions",
        )?;
        tool_runs(
            "docker",
            &["version", "--format", "{{.Server.Version}}"],
            "a running Docker daemon (crossplane render runs composition functions in containers)",
        )?;
        let work = std::env::temp_dir().join(format!("hops-scan-plan-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&work).map_err(|error| format!("cannot create {}: {error}", work.display()))?;
        Ok(Self {
            work,
            prepared: Mutex::new(BTreeMap::new()),
            slots: Slots {
                free: Mutex::new(PARALLEL_RENDERS),
                released: Condvar::new(),
            },
        })
    }

    /// Writes the package's composition and functions files once.
    fn prepare(&self, package: &Package) -> Result<PathBuf, String> {
        let mut prepared = self.prepared.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(known) = prepared.get(&package.root) {
            return known.clone();
        }
        let result = (|| {
            let (composition, functions) = pipeline(package)?;
            let dir = self.work.join(format!("package-{}", prepared.len()));
            write(&dir.join("composition.json"), &composition.to_string())?;
            write(&dir.join("functions.yaml"), &documents(&functions))?;
            Ok(dir)
        })();
        prepared.insert(package.root.clone(), result.clone());
        result
    }
}

fn write(path: &Path, text: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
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
    fn render(&self, package: &Package, xr: &Value, observed: &[Value]) -> Result<Rendered, String> {
        let prepared = self.prepare(package)?;
        let run = self.work.join(format!("render-{}", uuid::Uuid::new_v4()));
        write(&run.join("xr.json"), &xr.to_string())?;

        let mut command = Command::new("crossplane");
        command
            .arg("render")
            .arg(run.join("xr.json"))
            .arg(prepared.join("composition.json"))
            .arg(prepared.join("functions.yaml"))
            .arg("--include-full-xr")
            .arg(format!("--timeout={RENDER_TIMEOUT}"))
            // The XRD's defaults apply to the XR, as they would in a cluster.
            .arg("--xrd")
            .arg(&package.xrd);
        if !observed.is_empty() {
            write(&run.join("observed.yaml"), &documents(observed))?;
            command.arg("--observed-resources").arg(run.join("observed.yaml"));
        }

        let output = self.slots.run(|| command.output());
        let _ = fs::remove_dir_all(&run);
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
    fn drop(&mut self) {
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
        Packages::discover(dir).unwrap().find(&xr).unwrap().unwrap().clone()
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
        assert_eq!(steps[0]["input"]["inline"]["template"], "zero\n---\nfirst\n---\n");
        assert_eq!(steps[1]["functionRef"]["name"], AUTO_READY_NAME);
        // The composition keeps its own name: templates can see it.
        assert_eq!(composition["metadata"]["name"], "accounts.aws.hops.ops.com.ai");
        let images: Vec<&str> = functions.iter().filter_map(|f| f["spec"]["package"].as_str()).collect();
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
        assert!(pipeline(&package).unwrap_err().contains("holds no templates"));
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
        assert_eq!(rendered.resources[0]["apiVersion"], "organizations.aws.m.upbound.io/v1beta1");
    }

    #[test]
    fn output_without_the_xr_or_with_strays_is_an_error() {
        let xr = json!({ "apiVersion": "aws.hops.ops.com.ai/v1alpha1", "kind": "Account" });
        assert!(parse_output("", &xr).unwrap_err().contains("did not print the XR"));
        let stray = "apiVersion: aws.hops.ops.com.ai/v1alpha1\nkind: Account\n---\napiVersion: v1\nkind: ConfigMap\n";
        assert!(parse_output(stray, &xr).unwrap_err().contains("ConfigMap"));
    }

    #[test]
    fn a_missing_tool_is_named() {
        let error = tool_runs("hops-scan-no-such-tool", &["version"], "a tool that does not exist").unwrap_err();
        assert!(error.contains("`hops-scan-no-such-tool` is not on PATH"), "{error}");
    }
}
