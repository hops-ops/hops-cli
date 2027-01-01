//! What a control plane must have installed before a scan's files can be
//! applied to it: the Hops packages that define their kinds, the providers
//! and functions those depend on, and whether the files fit the packages.
//!
//! Nothing here is known from the scan alone. It is worked out from package
//! directories, the same ones `--plan` renders with (`--packages-dir`,
//! `--package`), by the same lookups the cluster check installs from
//! (`cluster::install::needed` and `providers`). Without `--plan` there is
//! no [`Requirements`], and the README and the report say that the
//! requirement is not verified, and list only the kinds the files use.
//!
//! # Which version a file needs
//! The scan cannot know what is released: it reads no registry. It says
//! what it can see instead, and no more:
//! - **Whether the files fit a package.** Every field a generated XR sets,
//!   and every field the packages' templates pass down to the XRs they
//!   compose, is looked up in the XRD of the package that defines the kind
//!   ([`look_up`]). A field the XRD does not define would be dropped (or
//!   refused) by a control plane that has that package, and the composition
//!   would then render something else than was checked. That is `undefined`.
//! - **Whether a package knows what it keeps.** See the next section. That
//!   is `unnamed`.
//! - **Which version that package directory is.** From git, when the
//!   directory is a checkout: the tag its HEAD is at, or its commit and
//!   that it is at no tag, and whether its package files are modified
//!   ([`version`]). A directory that is not a checkout says nothing, and
//!   that is what is reported.
//! - **Whether an older copy would do.** A kind taken from `--package`
//!   replaces the one under `--packages-dir`. The files are checked against
//!   the replaced copy too: fields it does not define are fields that only
//!   the newer checkout has, which is how "these files need a version that
//!   is not the one you have" is told, package by package.
//!
//! # Fields a package keeps without naming them
//! An object of an XRD that lists `properties` and also keeps unknown fields
//! accepts a field that only a newer version of the package reads. An older
//! one refuses nothing, drops nothing and renders as if the field were not
//! there. The schema cannot tell that from a field the templates read all the
//! same, or one in an object they hand on whole, so the templates are asked:
//! - A field whose name they use is taken to be read. So is one named like
//!   something else they use: that one goes unreported. A comment does not
//!   count, a line that starts with `#`.
//! - A field that an XR this one composes states too, anywhere in it with
//!   the same value, was handed on, and is looked up there. The Foundation names one field of
//!   an IPAM pool and hands on all of them.
//! - The copy a `--package` replaced was not rendered, so what the newer one
//!   hands on says little of it. There the field counts as handed on only if
//!   the copy's templates also write out whole an object the field is in
//!   ([`writes_whole`]): the released Foundation does so with a pool, and
//!   not with a permission set, which it writes field by field.
//!
//! What is left is reported as not named, not as ignored: whether a template
//! reaches a field without its name is more than its text says. Not looked at:
//! - What is in a `forProvider` (or `eipForProvider`): a package hands that to
//!   the provider as it is, and only the provider's schema knows its fields.
//! - An object that lists no properties, and a map: their keys are data.
//!
//! # Assumptions, and what breaks them
//! - An XRD is a structural schema, as Crossplane requires: a field is
//!   defined when its parent lists it under `properties`, allows it through
//!   `additionalProperties`, or keeps unknown fields
//!   (`x-kubernetes-preserve-unknown-fields`). That, `enum` and the names
//!   in the templates are all that is checked. Types, `required`, patterns
//!   and CEL rules are not: a file can pass here and still be refused by the
//!   API server.
//! - "At a tag" means a tag of the local checkout. A checkout whose tags
//!   were never fetched reads as "at no tag" even on a released commit.
//! - `git` is run in the package directory, read-only: with file-system
//!   monitors off and without refreshing the index (`--no-optional-locks`). Without `git` on PATH every version reads as not stated.
//! - Nothing written from here goes into a committed file with a local
//!   path in it: a path may hold a person's name.

use super::cluster::install;
use super::core::Manifest;
use super::verify::packages::{read_yaml, templates, Package, Packages};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

/// What git says a package directory is.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Version {
    /// The tag HEAD is at, when it is at one.
    pub tag: Option<String>,
    /// HEAD, abbreviated. `None`: the directory is not a git checkout.
    pub commit: Option<String>,
    /// `apis/`, `functions/` or `upbound.yaml` differ from HEAD.
    pub modified: bool,
}

impl Version {
    /// A tagged commit with nothing changed on top of it.
    pub fn released(&self) -> bool {
        self.tag.is_some() && !self.modified
    }

    fn sentence(&self) -> String {
        let modified = if self.modified {
            ", with uncommitted changes"
        } else {
            ""
        };
        match (&self.tag, &self.commit) {
            (Some(tag), _) => format!("`{tag}`{modified}"),
            (None, Some(commit)) => format!("commit `{commit}`, at no tag{modified}"),
            (None, None) => "not stated by its directory".to_string(),
        }
    }
}

fn git(root: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        // Read only: no monitor a repository may configure is run, and the
        // index is not refreshed on disk.
        .args(["--no-optional-locks", "-c", "core.fsmonitor=false"])
        .args(args)
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// What git says of the package at `root`. Everything unset when `root` is
/// not the top of a checkout: a package inside some other repository is
/// not described by that repository's tags.
pub fn version(root: &Path) -> Version {
    let top = git(root, &["rev-parse", "--show-toplevel"]);
    let is_top = match (top.map(std::fs::canonicalize), std::fs::canonicalize(root)) {
        (Some(Ok(top)), Ok(root)) => top == root,
        _ => false,
    };
    if !is_top {
        return Version::default();
    }
    Version {
        tag: git(root, &["describe", "--tags", "--exact-match", "HEAD"])
            .filter(|tag| !tag.is_empty()),
        commit: git(root, &["rev-parse", "--short", "HEAD"]).filter(|commit| !commit.is_empty()),
        // What the package is made of; a status that cannot be read counts as modified.
        modified: git(
            root,
            &[
                "status",
                "--porcelain",
                "--",
                "apis",
                "functions",
                "upbound.yaml",
            ],
        )
        .is_none_or(|status| !status.is_empty()),
    }
}

/// Something an XR states that an XRD has no place for, or no name for.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Undefined {
    pub kind: String,
    /// `spec.routeTables.forProvider`; `[]` for the items of a list, `*`
    /// for the entries of a map.
    pub path: String,
    /// Set when the field is defined and it is the value its `enum` lacks.
    pub value: Option<String>,
    /// The generated files that state it, themselves or in an XR they compose.
    pub files: BTreeSet<String>,
}

/// What an XRD says to the fields of an XR.
#[derive(Default)]
struct LookedUp<'x> {
    /// Fields it does not define, and values an `enum` of it does not list:
    /// `(path, value)`, the value set for the second.
    undefined: BTreeSet<(String, Option<String>)>,
    /// Fields it keeps without naming them, next to some it names.
    unnamed: Vec<(String, &'x Value)>,
}

/// Whether what is in an object of this name is the provider's to know.
fn is_the_providers(object: &str) -> bool {
    object == "forProvider" || object.ends_with("ForProvider")
}

/// The names of the objects on the way to the field at `path`.
fn objects(path: &str) -> impl Iterator<Item = &str> {
    let within = path.rsplit_once('.').map_or("", |(within, _)| within);
    within
        .split('.')
        .skip(1)
        .map(|name| name.trim_end_matches("[]"))
}

fn walk<'x>(value: &'x Value, schema: &Value, path: &str, found: &mut LookedUp<'x>) {
    match value {
        Value::Object(fields) => {
            let keeps_unknown = schema["x-kubernetes-preserve-unknown-fields"] == true
                || schema["additionalProperties"] == true;
            let names_some = schema["properties"]
                .as_object()
                .is_some_and(|properties| !properties.is_empty());
            for (key, field) in fields {
                let at = format!("{path}.{key}");
                if let Some(defined) = schema["properties"].get(key) {
                    walk(field, defined, &at, found);
                } else if schema["additionalProperties"].is_object() {
                    walk(
                        field,
                        &schema["additionalProperties"],
                        &format!("{path}.*"),
                        found,
                    );
                } else if !keeps_unknown {
                    found.undefined.insert((at, None));
                } else if names_some && !objects(&at).any(is_the_providers) {
                    found.unnamed.push((at, field));
                }
            }
        }
        Value::Array(items) => {
            // A list whose items have no schema cannot be judged.
            if schema["items"].is_object() {
                for item in items {
                    walk(item, &schema["items"], &format!("{path}[]"), found);
                }
            }
        }
        scalar => {
            if let Some(allowed) = schema["enum"].as_array() {
                if !allowed.contains(scalar) {
                    found
                        .undefined
                        .insert((path.to_string(), Some(scalar.to_string())));
                }
            }
        }
    }
}

/// Looks up every field under `spec` of `xr` in `xrd`. An error when the XRD
/// has no schema for the XR's version, which is itself a way of not fitting.
fn look_up<'x>(xr: &'x Value, xrd: &Value) -> Result<LookedUp<'x>, String> {
    let api_version = xr["apiVersion"].as_str().unwrap_or_default();
    let wanted = api_version.rsplit('/').next().unwrap_or_default();
    let version = xrd["spec"]["versions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|version| version["name"] == wanted)
        .ok_or_else(|| format!("its XRD has no version `{wanted}`"))?;
    let schema = &version["schema"]["openAPIV3Schema"]["properties"]["spec"];
    if !schema.is_object() {
        return Err(format!(
            "its XRD has no schema for `spec` in version `{wanted}`"
        ));
    }
    let mut found = LookedUp::default();
    walk(&xr["spec"], schema, "spec", &mut found);
    Ok(found)
}

/// Whether the templates use `name`, as a word of its own outside a comment.
fn uses(templates: &str, name: &str) -> bool {
    let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    templates
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .any(|line| line.split(|ch| !word(ch)).any(|used| used == name))
}

/// Whether `value` holds a field `key` that is `field`, at any depth.
fn states(value: &Value, key: &str, field: &Value) -> bool {
    match value {
        Value::Object(fields) => {
            fields.get(key) == Some(field) || fields.values().any(|value| states(value, key, field))
        }
        Value::Array(items) => items.iter().any(|item| states(item, key, field)),
        _ => false,
    }
}

/// Whether an XR that `xr` composes states `field` under the same name.
fn handed_on(xr: &Value, key: &str, field: &Value, composed: &[(String, Value)]) -> bool {
    let made_by_it = |child: &Value| {
        let owners = child["metadata"]["ownerReferences"]
            .as_array()
            .into_iter()
            .flatten();
        owners.into_iter().any(|owner| {
            owner["controller"] == true
                && owner["kind"] == xr["kind"]
                && owner["name"] == xr["metadata"]["name"]
        })
    };
    composed
        .iter()
        .any(|(_, child)| made_by_it(child) && states(&child["spec"], key, field))
}

/// Whether a line of the templates writes out the whole of something called
/// `object`: `{{ toYaml $network.vpc }}`, `{{ toYaml $ipv4Pools }}` (a
/// variable that has `ipv4` in its name), or `users: {{ toJson . }}`.
fn writes_whole(templates: &str, object: &str) -> bool {
    let object = object.to_lowercase();
    templates.lines().any(|line| {
        line.match_indices("{{").any(|(at, _)| {
            let action = line[at + 2..].split("}}").next().unwrap_or_default();
            let words = || action.trim_matches(['-', ' ']).split_whitespace();
            let dumps = |word: &str| word == "toYaml" || word == "toJson";
            let Some(what) = words()
                .find(|word| !dumps(word))
                .filter(|_| words().any(dumps))
            else {
                return false;
            };
            let what = match what {
                "." => line[..at]
                    .trim()
                    .trim_start_matches("- ")
                    .trim_end_matches(':'),
                what => what,
            }
            .to_lowercase();
            match what.rsplit_once('.') {
                Some((_, last)) => last == object,
                None => what == object || (what.starts_with('$') && what.contains(&object)),
            }
        })
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageNeed {
    /// `metadata.name` of its `upbound.yaml`, or the directory's name.
    pub name: String,
    /// Where it is published, from `spec.repository`.
    pub repository: Option<String>,
    pub kinds: Vec<String>,
    pub version: Version,
    /// Given with `--package`, in place of one under `--packages-dir`.
    pub replaces_packages_dir: bool,
    /// XRs checked against it: generated, and composed by generated ones.
    pub xrs_checked: usize,
    pub undefined: Vec<Undefined>,
    /// Fields its XRD keeps without naming them, that its templates do not
    /// name either and that no XR it composes was handed (see the module doc).
    pub unnamed: Vec<Undefined>,
    /// For a `--package` that replaced a copy under `--packages-dir`: what
    /// the replaced copy does not define. `None` when nothing was replaced.
    pub undefined_in_packages_dir: Option<Vec<Undefined>>,
    /// And what the replaced copy keeps without naming it.
    pub unnamed_in_packages_dir: Option<Vec<Undefined>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Dependency {
    pub package: String,
    /// The versions the packages ask for (`>=v2`), as their `upbound.yaml` says.
    pub constraints: Vec<String>,
    /// The version the plan check's tables were read from and the cluster
    /// check installs. `None` for a function, and for a provider those
    /// checks have no version for.
    pub checked_with: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Requirements {
    pub packages: Vec<PackageNeed>,
    pub providers: Vec<Dependency>,
    pub functions: Vec<Dependency>,
    /// What could not be worked out. Empty when everything was.
    pub problems: Vec<String>,
}

/// `error` without the place of any package on this machine: what is
/// written from here may be committed, and a path may hold a person's name.
fn without_paths(mut error: String, packages: &[&Package]) -> String {
    for package in packages {
        let name = package
            .root
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        error = error.replace(&package.root.display().to_string(), &format!("<{name}>"));
    }
    error
}

/// The files each thing is stated in, by kind, path and value.
type Stated = BTreeMap<(String, String, Option<String>), BTreeSet<String>>;

/// The findings of one package's XRs.
#[derive(Default)]
struct Findings {
    undefined: Stated,
    unnamed: Stated,
}

impl Findings {
    /// Adds what `package` says to `xr`, which came from `file`. `composed`
    /// was rendered with `package` itself, or (`rendered` is false) with the
    /// one that took its place.
    fn add(
        &mut self,
        file: &str,
        xr: &Value,
        package: &Package,
        rendered: bool,
        composed: &[(String, Value)],
    ) -> Result<(), String> {
        let found = look_up(xr, &read_yaml(&package.xrd)?)?;
        let state = |stated: &mut Stated, path: String, value: Option<String>| {
            stated
                .entry((package.kind.clone(), path, value))
                .or_default()
                .insert(file.to_string());
        };
        for (path, value) in found.undefined {
            state(&mut self.undefined, path, value);
        }
        if found.unnamed.is_empty() {
            return Ok(());
        }
        let text = templates(&package.root.join("functions"))?;
        for (path, field) in found.unnamed {
            let key = path.rsplit('.').next().unwrap_or_default();
            let passed = handed_on(xr, key, field, composed)
                && (rendered || objects(&path).any(|object| writes_whole(&text, object)));
            if !passed && !uses(&text, key) {
                state(&mut self.unnamed, path, None);
            }
        }
        Ok(())
    }
}

fn listed(stated: Stated) -> Vec<Undefined> {
    stated
        .into_iter()
        .map(|((kind, path, value), files)| Undefined {
            kind,
            path,
            value,
            files,
        })
        .collect()
}

fn functions_of(project: &Value, into: &mut BTreeMap<String, BTreeSet<String>>) {
    for dependency in project["spec"]["dependsOn"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|dependency| dependency["kind"] == "Function")
    {
        if let Some(package) = dependency["package"].as_str() {
            into.entry(package.to_string())
                .or_default()
                .extend(dependency["version"].as_str().map(str::to_string));
        }
    }
}

/// `packages` is what the plan rendered with; `packages_dir` the packages
/// under `--packages-dir` alone, when that was given; `composed` the XRs
/// the generated ones compose, each with the generated file it came from.
pub fn of(
    packages: &Packages,
    packages_dir: Option<&Packages>,
    manifests: &[Manifest],
    composed: &[(String, Value)],
) -> Requirements {
    let mut requirements = Requirements::default();
    let roots: Vec<(String, Value)> = manifests
        .iter()
        .map(|manifest| (manifest.path.clone(), manifest.document.clone()))
        .collect();
    // With the composed XRs too, which rendering found: a template may write
    // the kind of one as an expression, and its text then names no package.
    let known: Vec<(String, Value)> = roots.iter().chain(composed).cloned().collect();
    let needed = match install::needed(packages, &known) {
        Ok((needed, _)) => needed,
        Err(error) => {
            requirements.problems.push(error);
            return requirements;
        }
    };

    // One entry per package directory: a package may define several kinds.
    let mut by_root: BTreeMap<&Path, (PackageNeed, Findings, Option<Findings>)> = BTreeMap::new();
    let mut functions = BTreeMap::new();
    for package in &needed {
        let entry = by_root.entry(package.root.as_path()).or_insert_with(|| {
            let project = read_yaml(&package.root.join("upbound.yaml")).unwrap_or_else(|error| {
                requirements.problems.push(without_paths(error, &needed));
                Value::Null
            });
            functions_of(&project, &mut functions);
            let directory = package
                .root
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            let need = PackageNeed {
                name: project["metadata"]["name"]
                    .as_str()
                    .map_or(directory, str::to_string),
                repository: project["spec"]["repository"].as_str().map(str::to_string),
                version: version(&package.root),
                ..PackageNeed::default()
            };
            (need, Findings::default(), None)
        });
        entry.0.kinds.push(package.kind.clone());
    }

    for (file, xr) in roots.iter().chain(composed) {
        let Ok(Some(package)) = packages.find(xr) else {
            continue;
        };
        let Some((need, findings, in_packages_dir)) = by_root.get_mut(package.root.as_path())
        else {
            continue;
        };
        need.xrs_checked += 1;
        let mut check = |against: &Package, into: &mut Findings| {
            if let Err(error) = into.add(file, xr, against, against.root == package.root, composed)
            {
                let problem = format!(
                    "{}: {}",
                    package.kind,
                    without_paths(error, &[package, against])
                );
                if !requirements.problems.contains(&problem) {
                    requirements.problems.push(problem);
                }
            }
        };
        check(package, findings);
        // The copy this one replaced, when it replaced one.
        if let Some(Ok(Some(replaced))) = packages_dir.map(|packages_dir| packages_dir.find(xr)) {
            if replaced.root != package.root {
                need.replaces_packages_dir = true;
                check(
                    replaced,
                    in_packages_dir.get_or_insert_with(Findings::default),
                );
            }
        }
    }

    requirements.packages = by_root
        .into_values()
        .map(|(mut need, findings, in_packages_dir)| {
            need.kinds.sort();
            need.undefined = listed(findings.undefined);
            need.unnamed = listed(findings.unnamed);
            if let Some(replaced) = in_packages_dir {
                need.undefined_in_packages_dir = Some(listed(replaced.undefined));
                need.unnamed_in_packages_dir = Some(listed(replaced.unnamed));
            }
            need
        })
        .collect();
    requirements.packages.sort_by(|a, b| a.name.cmp(&b.name));

    match install::providers(&needed) {
        Ok(providers) => {
            requirements.providers = providers
                .into_iter()
                .map(|(package, pinned)| Dependency {
                    package,
                    constraints: pinned.constraints.into_iter().collect(),
                    checked_with: pinned.version.map(str::to_string),
                })
                .collect();
        }
        Err(error) => requirements.problems.push(without_paths(error, &needed)),
    }
    requirements.functions = functions
        .into_iter()
        .map(|(package, constraints)| Dependency {
            package,
            constraints: constraints.into_iter().collect(),
            checked_with: None,
        })
        .collect();
    requirements
}

/// A few of `fields`, and how many more there are.
fn some(fields: &[Undefined]) -> String {
    const SHOWN: usize = 4;
    let mut text: Vec<String> = fields
        .iter()
        .take(SHOWN)
        .map(|field| match &field.value {
            Some(value) => format!("`{}` (value `{value}`)", field.path),
            None => format!("`{}`", field.path),
        })
        .collect();
    if fields.len() > SHOWN {
        text.push(format!("{} more", fields.len() - SHOWN));
    }
    text.join(", ")
}

fn count(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// The kinds the files use, for when nothing more is known.
fn kinds_used(manifests: &[Manifest]) -> BTreeMap<String, usize> {
    let mut kinds = BTreeMap::new();
    for manifest in manifests {
        let kind = format!(
            "{} ({})",
            manifest.document["kind"].as_str().unwrap_or("?"),
            manifest.document["apiVersion"].as_str().unwrap_or("?")
        );
        *kinds.entry(kind).or_default() += 1;
    }
    kinds
}

/// What the files need of a provider beyond what the packages ask for.
///
/// One thing so far, from the Network package's README ("spec.vpcEndpoints[]",
/// at f16b2d5): its `upbound.yaml` asks for any v2 of provider-aws-ec2. A
/// network states its endpoints in the generated file, be it one of the
/// Foundation's or a Network of its own, so these are all there is to look at.
fn provider_note(manifests: &[Manifest]) -> Option<String> {
    let has_endpoints = |network: &Value| {
        network["vpcEndpoints"]
            .as_array()
            .is_some_and(|endpoints| !endpoints.is_empty())
    };
    let files = manifests
        .iter()
        .filter(|manifest| match manifest.document["kind"].as_str() {
            Some("Network") => has_endpoints(&manifest.document["spec"]),
            Some("Foundation") => manifest.document["spec"]["networks"]
                .as_array()
                .is_some_and(|networks| networks.iter().any(has_endpoints)),
            _ => false,
        })
        .count();
    (files > 0).then(|| {
        format!(
            "`provider-aws-ec2` has to be **v2.7.0 or later**: {} VPC endpoints (`vpcEndpoints`). Up to v2.6.0 the provider changes the external name of an endpoint's route table and subnet associations on every reconcile, and once it may manage them deletes and recreates them.",
            if files == 1 { "1 file imports".to_string() } else { format!("{files} files import") }
        )
    })
}

/// The section of the README and of the report, under a heading of its own
/// that the caller writes. `requirements` is `None` for a scan without
/// `--plan`. Holds no local path and nothing about who scanned.
pub fn markdown(requirements: Option<&Requirements>, manifests: &[Manifest]) -> String {
    let mut md = String::new();
    let Some(requirements) = requirements else {
        let _ = writeln!(
            md,
            "Not verified. This scan ran without `--plan`, so it looked at no Hops package: it does not know which package versions define every field these files set, nor which providers and functions those packages need. The files use these kinds:\n"
        );
        for (kind, files) in kinds_used(manifests) {
            let _ = writeln!(md, "- {kind}: {}", count(files, "file", "files"));
        }
        if let Some(note) = provider_note(manifests) {
            let _ = writeln!(md, "\n{note}");
        }
        let _ = writeln!(
            md,
            "\nTo find out, scan again with `--plan --packages-dir <DIR>`, where `<DIR>` holds a checkout of each Hops package at the version your control plane has. This section then names the packages, providers and functions, and every field a file sets that a package does not define, or keeps without knowing it."
        );
        return md;
    };

    for problem in &requirements.problems {
        let _ = writeln!(md, "- Could not be worked out: {problem}");
    }
    if !requirements.problems.is_empty() {
        let _ = writeln!(md);
    }
    let _ = writeln!(
        md,
        "Checked against the package directories this scan was given with `--plan`. For each package: every field a file sets, and every field the packages pass down to the XRs they compose, was looked up in the package's XRD, and each value in its `enum` where it has one. Where an XRD keeps fields it does not name, the package's templates were searched for them, but for what is in a `forProvider`, which is the provider's to know. Types, required fields and validation rules were not checked.\n"
    );
    let _ = writeln!(md, "| Hops package | Kinds | Version checked | XRs checked | Fields it does not define |\n|---|---|---|---:|---:|");
    for package in &requirements.packages {
        let _ = writeln!(
            md,
            "| `{}` | {} | {} | {} | {} |",
            package.repository.as_deref().unwrap_or(&package.name),
            package.kinds.join(", "),
            package.version.sentence(),
            package.xrs_checked,
            package.undefined.len()
        );
    }

    let unfit: Vec<&PackageNeed> = requirements
        .packages
        .iter()
        .filter(|package| !package.undefined.is_empty())
        .collect();
    let unreleased: Vec<&PackageNeed> = requirements
        .packages
        .iter()
        .filter(|package| !package.version.released())
        .collect();
    let newer: Vec<(&PackageNeed, &Vec<Undefined>)> = requirements
        .packages
        .iter()
        .filter_map(|package| {
            Some((
                package,
                package
                    .undefined_in_packages_dir
                    .as_ref()
                    .filter(|fields| !fields.is_empty())?,
            ))
        })
        .collect();
    let _ = writeln!(md);
    match unfit.len() {
        0 => {
            let _ = writeln!(
                md,
                "Every field the files set has a place in the package version checked: its XRD defines the field, or keeps any field there. A control plane with these versions drops none of them."
            );
        }
        unfit_count => {
            let _ = writeln!(
                md,
                "**{} checked {} not define every field the files set.** A control plane with that version drops or refuses those fields, and what it renders is then not what was checked:\n",
                count(unfit_count, "package as", "packages as"),
                if unfit_count == 1 { "does" } else { "do" }
            );
            for package in unfit {
                let _ = writeln!(md, "- `{}`: {}", package.name, some(&package.undefined));
            }
        }
    }
    let unnamed: Vec<(&PackageNeed, &Vec<Undefined>)> = requirements
        .packages
        .iter()
        .filter(|package| !package.unnamed.is_empty())
        .map(|package| (package, &package.unnamed))
        .collect();
    if !unnamed.is_empty() {
        let _ = writeln!(
            md,
            "\n**{} as checked {} fields that nothing in it names.** The XRD accepts any field where the files set these, so a control plane with that version refuses nothing and gives no warning. But the XRD does not name them, no template of that version does, and no XR it composed was handed them. Most likely it ignores them, as a version older than the field does. The schema alone cannot tell; the plan check rendered with that version, and `report/plan.md` shows what came of it:\n",
            count(unnamed.len(), "package", "packages"),
            if unnamed.len() == 1 { "keeps" } else { "keep" }
        );
        for (package, fields) in unnamed {
            let _ = writeln!(
                md,
                "- `{}` ({}): {}",
                package.name,
                package.version.sentence(),
                some(fields)
            );
        }
    }
    if !newer.is_empty() {
        let _ = writeln!(
            md,
            "\n**For {} the files need a newer version than the one under `--packages-dir`.** Each was checked from a `--package` directory given in its place, and the files set fields that only that one defines:\n",
            count(newer.len(), "package", "packages")
        );
        for (package, fields) in newer {
            let _ = writeln!(
                md,
                "- `{}` ({}): {}",
                package.name,
                package.version.sentence(),
                some(fields)
            );
        }
    }
    let unnamed_there: Vec<(&PackageNeed, &Vec<Undefined>)> = requirements
        .packages
        .iter()
        .filter_map(|package| {
            Some((
                package,
                package
                    .unnamed_in_packages_dir
                    .as_ref()
                    .filter(|fields| !fields.is_empty())?,
            ))
        })
        .collect();
    if !unnamed_there.is_empty() {
        let _ = writeln!(
            md,
            "\n**{} under `--packages-dir` {} names.** A control plane with that version accepts them without a warning and most likely ignores them. This is read from its XRD and its templates alone: the plan check rendered with the `--package` given in its place, and says nothing about it:\n",
            count(unnamed_there.len(), "package", "packages"),
            if unnamed_there.len() == 1 { "keeps fields that nothing in it" } else { "keep fields that nothing in them" }
        );
        for (package, fields) in unnamed_there {
            let _ = writeln!(md, "- `{}`: {}", package.name, some(fields));
        }
    }
    if unreleased.is_empty() {
        let _ = writeln!(md, "\nEvery package was checked at a tag, with nothing changed on top of it: install those versions.");
    } else {
        let _ = writeln!(
            md,
            "\n**{} of {} checked from a directory that is not at a tag** ({}). For these the scan cannot name a released version that the files fit: what it checked is the directory as it was. Do not apply the files to a control plane until it has a version of each that defines the same fields.",
            unreleased.len(),
            count(requirements.packages.len(), "package was", "packages were"),
            unreleased.iter().map(|package| format!("`{}`", package.name)).collect::<Vec<_>>().join(", ")
        );
    }

    let _ = writeln!(md, "\nProviders the packages depend on, with the version the plan check's rules were read from and the cluster check installs:\n");
    for provider in &requirements.providers {
        let asked = match provider.constraints.is_empty() {
            true => String::new(),
            false => format!(
                " (the packages ask for {})",
                provider
                    .constraints
                    .iter()
                    .map(|constraint| format!("`{constraint}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        };
        let checked = provider
            .checked_with
            .as_deref()
            .map_or("no version known to the checks".to_string(), |version| {
                format!("`{version}`")
            });
        let _ = writeln!(md, "- `{}`: {checked}{asked}", provider.package);
    }
    if let Some(note) = provider_note(manifests) {
        let _ = writeln!(md, "\n{note}");
    }
    let _ = writeln!(md, "\nFunctions the packages depend on (each package also brings the function that holds its own templates):\n");
    for function in &requirements.functions {
        let asked = function
            .constraints
            .iter()
            .map(|constraint| format!("`{constraint}`"))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            md,
            "- `{}`{}",
            function.package,
            if asked.is_empty() {
                String::new()
            } else {
                format!(": the packages ask for {asked}")
            }
        );
    }
    if requirements.functions.is_empty() {
        let _ = writeln!(md, "- none named by a package");
    }
    md
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scan::verify::packages::tests::{temp_dir, write_package};
    use serde_json::json;
    use std::fs;

    const SCHEMA: &str = r#"
  versions:
  - name: v1alpha1
    schema:
      openAPIV3Schema:
        type: object
        properties:
          spec:
            type: object
            properties:
              region:
                type: string
              strategy:
                type: string
                enum: [SingleAz, HighlyAvailable]
              vpc:
                type: object
                properties:
                  cidr:
                    type: string
                  forProvider:
                    type: object
                    x-kubernetes-preserve-unknown-fields: true
              subnets:
                type: array
                items:
                  type: object
                  properties:
                    name:
                      type: string
              tags:
                type: object
                additionalProperties:
                  type: string
              nat:
                type: object
                additionalProperties:
                  type: object
                  properties:
                    id:
                      type: string
              loose:
                type: array
"#;

    /// A package whose XRD has [`SCHEMA`], plus `extra` lines under `spec.properties`.
    fn package(root: &Path, name: &str, kind: &str, extra: &str) -> std::path::PathBuf {
        let package = write_package(root, name, kind, "");
        let plural = format!("{}s", kind.to_lowercase());
        let path = package.join("apis").join(&plural).join("definition.yaml");
        let mut xrd = fs::read_to_string(&path).unwrap();
        xrd.push_str(SCHEMA.trim_start_matches('\n'));
        xrd = xrd.replace(
            "              region:\n",
            &format!("{extra}              region:\n"),
        );
        fs::write(&path, xrd).unwrap();
        fs::write(
            package.join("upbound.yaml"),
            format!(
                "apiVersion: meta.dev.upbound.io/v2alpha1\nkind: Project\nmetadata:\n  name: aws-{name}\nspec:\n  repository: ghcr.io/hops-ops/aws-{name}\n  dependsOn:\n  - kind: Provider\n    package: xpkg.crossplane.io/crossplane-contrib/provider-aws-ec2\n    version: '>=v2'\n  - kind: Function\n    package: xpkg.crossplane.io/crossplane-contrib/function-auto-ready\n    version: '>=v0.6.2'\n"
            ),
        )
        .unwrap();
        package
    }

    fn xr(kind: &str, spec: Value) -> Value {
        json!({ "apiVersion": "aws.hops.ops.com.ai/v1alpha1", "kind": kind, "metadata": { "name": "x" }, "spec": spec })
    }

    fn manifest(path: &str, document: Value) -> Manifest {
        Manifest {
            path: path.to_string(),
            document,
        }
    }

    #[test]
    fn a_package_whose_kind_a_template_writes_as_an_expression_is_still_needed() {
        let dir = temp_dir();
        let foundation = package(&dir, "foundation", "Foundation", "");
        package(&dir, "network", "Network", "");
        let packages = Packages::discover(&dir).unwrap();
        let manifests = [manifest(
            "foundation/a.yaml",
            xr("Foundation", json!({ "region": "us-east-1" })),
        )];
        let composed = [(
            "foundation/a.yaml".to_string(),
            xr("Network", json!({ "egress": true })),
        )];
        let needs = |template: &str| {
            fs::write(
                foundation.join("functions/render/100-main.yaml.gotmpl"),
                template,
            )
            .unwrap();
            let requirements = of(&packages, None, &manifests, &composed);
            assert_eq!(requirements.problems, Vec::<String>::new());
            let names: Vec<String> = requirements
                .packages
                .iter()
                .map(|package| package.name.clone())
                .collect();
            let undefined: Vec<String> = requirements
                .packages
                .iter()
                .flat_map(|package| &package.undefined)
                .map(|field| field.path.clone())
                .collect();
            let providers: Vec<String> = requirements
                .providers
                .iter()
                .map(|provider| provider.package.rsplit('/').next().unwrap().to_string())
                .collect();
            (names, undefined, providers)
        };
        let expected = (
            vec!["aws-foundation".to_string(), "aws-network".to_string()],
            vec!["spec.egress".to_string()],
            vec![
                "provider-aws-ec2".to_string(),
                "provider-family-aws".to_string(),
            ],
        );
        assert_eq!(
            needs("---\napiVersion: aws.hops.ops.com.ai/v1alpha1\nkind: Network\n"),
            expected
        );
        assert_eq!(
            needs("---\napiVersion: aws.hops.ops.com.ai/v1alpha1\nkind: {{ $kind }}\n"),
            expected
        );

        // A provider is needed because a package's `upbound.yaml` says so,
        // whatever its templates write of the provider's kinds.
        let (_, _, providers) =
            needs("---\napiVersion: ec2.aws.m.upbound.io/v1beta1\nkind: {{ $association.kind }}\n");
        assert_eq!(providers, expected.2);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_field_is_undefined_only_where_the_schema_has_no_place_for_it() {
        let dir = temp_dir();
        let root = package(&dir, "network", "Network", "");
        let xrd = read_yaml(&root.join("apis/networks/definition.yaml")).unwrap();
        let fits = xr(
            "Network",
            json!({
                "region": "us-east-1",
                "strategy": "SingleAz",
                // Anything goes where unknown fields are kept.
                "vpc": { "cidr": "10.0.0.0/16", "forProvider": { "tags": { "a": "b" }, "anything": [1] } },
                "subnets": [{ "name": "a" }],
                // A map's keys are data.
                "tags": { "Name": "x", "env": "prod" },
                "nat": { "a": { "id": "nat-1" } },
                // Items without a schema are not judged.
                "loose": [{ "whatever": 1 }],
            }),
        );
        assert_eq!(look_up(&fits, &xrd).unwrap().undefined, BTreeSet::new());

        let misfits = xr(
            "Network",
            json!({
                "strategy": "PerRegion",
                "routeTables": { "forProvider": {} },
                "vpc": { "externalName": "vpc-1" },
                "subnets": [{ "name": "a", "ipv6": {} }, { "name": "b", "ipv6": {} }],
                "nat": { "a": { "eip": "x" }, "b": { "eip": "y" } },
            }),
        );
        let found: Vec<(String, Option<String>)> = look_up(&misfits, &xrd)
            .unwrap()
            .undefined
            .into_iter()
            .collect();
        assert_eq!(
            found,
            [
                ("spec.nat.*.eip".to_string(), None),
                ("spec.routeTables".to_string(), None),
                (
                    "spec.strategy".to_string(),
                    Some("\"PerRegion\"".to_string())
                ),
                // Once, however many items state it.
                ("spec.subnets[].ipv6".to_string(), None),
                ("spec.vpc.externalName".to_string(), None),
            ]
        );

        // A version the XRD does not have, and an XRD without a schema.
        let mut other = fits.clone();
        other["apiVersion"] = json!("aws.hops.ops.com.ai/v2");
        assert_eq!(
            look_up(&other, &xrd).err().unwrap(),
            "its XRD has no version `v2`"
        );
        let bare = read_yaml(
            &write_package(&dir.join("bare"), "bare", "Network", "")
                .join("apis/networks/definition.yaml"),
        )
        .unwrap();
        assert_eq!(
            look_up(&fits, &bare).err().unwrap(),
            "its XRD has no version `v1alpha1`"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    /// `spec.pools` whose items keep any field and name some, as an IPAM's
    /// (`all`) or a Foundation's do.
    fn pools(all: bool) -> String {
        let named = "                    cidr:
                      type: string
                    forProvider:
                      type: object
                      x-kubernetes-preserve-unknown-fields: true
                      properties:
                        description:
                          type: string
                    tags:
                      type: object
                      x-kubernetes-preserve-unknown-fields: true
                      additionalProperties:
                        type: string
                    allocations:
                      type: object
                      x-kubernetes-preserve-unknown-fields: true
";
        format!(
            "              pools:
                type: array
                items:
                  type: object
                  x-kubernetes-preserve-unknown-fields: true
                  properties:
                    name:
                      type: string
{}",
            if all { named } else { "" }
        )
    }

    fn pool() -> Value {
        json!({
            "name": "euw1",
            "cidr": "10.16.0.0/12",
            "additionalCidrs": [{ "name": "more", "cidr": "10.32.0.0/12" }],
            "provisionCidr": false,
            "forProvider": { "description": "Europe", "awsService": "", "tags": { "Name": "euw1" } },
            "tags": { "team": "network" },
            "allocations": { "netmaskLength": 20 },
        })
    }

    fn write_template(package: &Path, template: &str) {
        fs::write(
            package.join("functions/render/100-main.yaml.gotmpl"),
            template,
        )
        .unwrap();
    }

    fn paths(fields: &[Undefined]) -> Vec<&str> {
        fields.iter().map(|field| field.path.as_str()).collect()
    }

    #[test]
    fn a_field_a_package_keeps_but_nothing_in_it_names_is_told_apart() {
        let dir = temp_dir();
        let ipam = package(&dir, "ipam", "IPAM", &pools(true));
        let packages = Packages::discover(&dir).unwrap();
        let manifests = [manifest(
            "ipams/a.yaml",
            xr("IPAM", json!({ "region": "us-east-1", "pools": [pool()] })),
        )];

        // An older version: a comment is no use of a field. What is in
        // `forProvider`, a map or an object without properties is not its to know.
        write_template(&ipam, "# additionalCidrs: one CIDR per pool, for now\ncidr: {{ $pool.cidr }}\nname: {{ $pool.provisionCidrs }}\n");
        let requirements = of(&packages, None, &manifests, &[]);
        assert_eq!(requirements.problems, Vec::<String>::new());
        let old = &requirements.packages[0];
        assert_eq!(old.undefined, []);
        assert_eq!(
            paths(&old.unnamed),
            ["spec.pools[].additionalCidrs", "spec.pools[].provisionCidr"]
        );
        assert_eq!(
            old.unnamed[0].files,
            BTreeSet::from(["ipams/a.yaml".to_string()])
        );
        assert_eq!(old.unnamed_in_packages_dir, None);
        let json = serde_json::to_value(&requirements).unwrap();
        assert_eq!(
            (
                &json["packages"][0]["undefined"],
                &json["packages"][0]["unnamed"][1]["path"]
            ),
            (&json!([]), &json!("spec.pools[].provisionCidr"))
        );
        let md = markdown(Some(&requirements), &manifests);
        assert!(
            md.contains("**1 package as checked keeps fields that nothing in it names.**"),
            "{md}"
        );
        assert!(md.contains("- `aws-ipam` (not stated by its directory): `spec.pools[].additionalCidrs`, `spec.pools[].provisionCidr`\n"), "{md}");
        // It is not said to drop or refuse them.
        assert!(!md.contains("not define every field"), "{md}");

        // A version that reads them, by either way a template has of naming a field.
        write_template(&ipam, "{{- range $pool.additionalCidrs }}{{- if hasKey $pool \"provisionCidr\" }}{{ end }}{{ end }}\n");
        let requirements = of(&packages, None, &manifests, &[]);
        assert_eq!(requirements.packages[0].unnamed, []);
        assert!(!markdown(Some(&requirements), &manifests).contains("nothing in it names"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_field_that_is_handed_on_is_looked_up_where_it_arrives() {
        let dir = temp_dir();
        let have = dir.join("have");
        let released = package(&have, "foundation", "Foundation", &pools(false));
        write_template(
            &package(&have, "ipam", "IPAM", &pools(true)),
            "cidr: {{ $pool.cidr }}\n",
        );
        let newer = dir.join("newer");
        write_template(
            &package(&newer, "foundation", "Foundation", &pools(false)),
            "{{- with $pools }}\npools: {{ toJson . }}\n{{- end }}\n",
        );
        let packages_dir = Packages::discover(&have).unwrap();
        let packages = Packages::discover_with(Some(&have), &[newer]).unwrap();

        let manifests = [manifest(
            "foundation/f.yaml",
            xr("Foundation", json!({ "pools": [pool()] })),
        )];
        let child = |owner: &str, pool: Value| {
            let mut ipam = xr("IPAM", json!({ "pools": [pool] }));
            ipam["metadata"] = json!({ "name": "x-ipam", "ownerReferences": [{ "kind": "Foundation", "name": owner, "controller": true }] });
            [("foundation/f.yaml".to_string(), ipam)]
        };
        let unnamed = |composed: &[(String, Value)]| -> Vec<(String, Vec<String>)> {
            let requirements = of(&packages, Some(&packages_dir), &manifests, composed);
            assert_eq!(requirements.problems, Vec::<String>::new());
            requirements
                .packages
                .iter()
                .map(|package| {
                    (
                        package.name.clone(),
                        paths(&package.unnamed)
                            .iter()
                            .map(|path| path.replace("spec.pools[].", ""))
                            .collect(),
                    )
                })
                .collect()
        };
        let found = |foundation: &[&str], ipam: &[&str]| {
            let owned = |fields: &[&str]| {
                fields
                    .iter()
                    .map(|field| field.to_string())
                    .collect::<Vec<_>>()
            };
            vec![
                ("aws-foundation".to_string(), owned(foundation)),
                ("aws-ipam".to_string(), owned(ipam)),
            ]
        };
        // The Foundation knows a pool's name and hands on the rest: what the
        // IPAM does not know is said of the IPAM, and nothing of the Foundation.
        assert_eq!(
            unnamed(&child("x", pool())),
            found(&[], &["additionalCidrs", "provisionCidr"])
        );
        // One that arrives as something else, or not at all, is not handed on.
        let mut changed = pool();
        changed["provisionCidr"] = json!(true);
        changed.as_object_mut().unwrap().remove("allocations");
        assert_eq!(
            unnamed(&child("x", changed)),
            found(
                &["allocations", "provisionCidr"],
                &["additionalCidrs", "provisionCidr"]
            )
        );
        // Nor is one that only another Foundation's IPAM has.
        assert_eq!(unnamed(&child("y", pool()))[0].1.len(), 6);

        // Of the copy that was not rendered only its templates tell.
        let there = |template: &str| -> Vec<String> {
            write_template(&released, template);
            let requirements = of(
                &packages,
                Some(&packages_dir),
                &manifests,
                &child("x", pool()),
            );
            let foundation = &requirements.packages[0];
            assert!(foundation.replaces_packages_dir && foundation.unnamed.is_empty());
            let md = markdown(Some(&requirements), &manifests);
            let fields = foundation.unnamed_in_packages_dir.as_ref().unwrap();
            assert_eq!(
                md.contains(
                    "**1 package under `--packages-dir` keeps fields that nothing in it names.**"
                ),
                !fields.is_empty(),
                "{md}"
            );
            paths(fields)
                .iter()
                .map(|path| path.replace("spec.pools[].", ""))
                .collect()
        };
        // It writes a pool whole, and so hands on what it does not know.
        assert_eq!(
            there("pools:\n  {{- toYaml $pools | nindent 2 }}\n"),
            Vec::<String>::new()
        );
        // It writes a pool field by field, and leaves out what it does not know.
        let by_field = "{{- range $pools }}\n- cidr: {{ .cidr | toJson }}\n  forProvider: {{ toJson .forProvider }}\n  tags: {{ toJson .tags }}\n  allocations: {{ toJson .allocations }}\n{{- end }}\n";
        assert_eq!(there(by_field), ["additionalCidrs", "provisionCidr"]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn what_a_template_writes_out_whole_is_told_from_the_line_that_does() {
        for (line, object, whole) in [
            ("    {{- toYaml $network.vpc | nindent 4 }}", "vpc", true),
            ("      {{- toYaml $ipv4Pools | nindent 6 }}", "ipv4", true),
            ("  users: {{ toJson . }}", "users", true),
            ("  - users: {{ toJson . }}", "users", true),
            ("  region: {{ $ic.region | toJson }}", "region", true),
            // A field of it, something named like it, and its name alone.
            (
                "  managementPolicies: {{ toJson $ipam.managementPolicies }}",
                "ipam",
                false,
            ),
            (
                "  vpcEndpoints: {{ toJson $network.vpcEndpoints }}",
                "vpc",
                false,
            ),
            ("  users: {{ $users }}", "users", false),
            ("users toJson", "users", false),
        ] {
            assert_eq!(writes_whole(line, object), whole, "{line}");
        }
    }

    /// The packages the environment names know every field the demo states,
    /// down to what the Foundation hands on.
    #[test]
    #[ignore = "needs crossplane, Docker and the Hops packages"]
    fn the_packages_name_every_field_of_the_demo() {
        use crate::commands::scan::verify::testing::{
            demo, package_overrides, packages_dir, plan_of,
        };
        let result = demo();
        let plan = plan_of(
            &result,
            &["Foundation", "IPAM", "Network", "ECRRegistryCache"],
        );
        let packages =
            Packages::discover_with(Some(&packages_dir()), &package_overrides()).unwrap();
        let requirements = of(&packages, None, &result.manifests, &plan.composed_xrs);
        assert_eq!(requirements.problems, Vec::<String>::new());
        assert!(requirements
            .packages
            .iter()
            .any(|package| package.name == "aws-ipam" && package.xrs_checked == 2));
        for package in &requirements.packages {
            assert_eq!(
                (paths(&package.undefined), paths(&package.unnamed)),
                (vec![], vec![]),
                "{}",
                package.name
            );
        }
    }

    #[test]
    fn a_file_that_needs_a_newer_package_than_the_packages_dir_has_is_told_by_its_fields() {
        let dir = temp_dir();
        // What the control plane has, and a newer checkout of one of them.
        let have = dir.join("have");
        package(&have, "network", "Network", "");
        package(&have, "cluster", "Cluster", "");
        let newer = dir.join("newer");
        package(&newer, "network", "Network", "              routeTables:\n                type: object\n                x-kubernetes-preserve-unknown-fields: true\n");

        let manifests = [
            manifest(
                "networks/a.yaml",
                xr(
                    "Network",
                    json!({ "region": "us-east-1", "routeTables": { "externalNames": {} } }),
                ),
            ),
            manifest(
                "networks/b.yaml",
                xr(
                    "Network",
                    json!({ "region": "us-east-1", "routeTables": {}, "strategy": "SingleAz" }),
                ),
            ),
            manifest(
                "clusters/c.yaml",
                xr(
                    "Cluster",
                    json!({ "region": "us-east-1", "version": "1.31" }),
                ),
            ),
        ];
        let packages_dir = Packages::discover(&have).unwrap();
        // A composed XR counts for the file that composes it.
        let composed = [(
            "clusters/c.yaml".to_string(),
            xr("Network", json!({ "egress": true })),
        )];

        // With only what the control plane has: both kinds fall short.
        let requirements = of(&packages_dir, Some(&packages_dir), &manifests, &composed);
        assert_eq!(requirements.problems, Vec::<String>::new());
        let names: Vec<&str> = requirements
            .packages
            .iter()
            .map(|package| package.name.as_str())
            .collect();
        assert_eq!(names, ["aws-cluster", "aws-network"]);
        let network = &requirements.packages[1];
        assert_eq!(
            (
                network.repository.as_deref(),
                network.kinds.clone(),
                network.xrs_checked
            ),
            (
                Some("ghcr.io/hops-ops/aws-network"),
                vec!["Network".to_string()],
                3
            )
        );
        assert!(!network.replaces_packages_dir && network.undefined_in_packages_dir.is_none());
        let fields: Vec<(&str, Vec<&str>)> = network
            .undefined
            .iter()
            .map(|field| {
                (
                    field.path.as_str(),
                    field.files.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            fields,
            [
                ("spec.egress", vec!["clusters/c.yaml"]),
                (
                    "spec.routeTables",
                    vec!["networks/a.yaml", "networks/b.yaml"]
                )
            ]
        );
        assert_eq!(requirements.packages[0].undefined[0].path, "spec.version");
        // A temporary directory is no checkout: it says nothing of its version.
        assert_eq!(network.version, Version::default());
        assert!(!network.version.released());

        // The newer Network in place of the old: the files fit it, and the
        // fields the old one lacks are what makes it needed.
        let packages = Packages::discover_with(Some(&have), &[newer.clone()]).unwrap();
        let requirements = of(&packages, Some(&packages_dir), &manifests, &composed);
        let network = &requirements.packages[1];
        assert!(network.replaces_packages_dir);
        assert_eq!(
            network
                .undefined
                .iter()
                .map(|field| field.path.as_str())
                .collect::<Vec<_>>(),
            ["spec.egress"]
        );
        let old: Vec<&str> = network
            .undefined_in_packages_dir
            .as_ref()
            .unwrap()
            .iter()
            .map(|field| field.path.as_str())
            .collect();
        assert_eq!(old, ["spec.egress", "spec.routeTables"]);
        assert!(!requirements.packages[0].replaces_packages_dir);

        // Providers come from where the cluster check takes them; functions from the same files.
        let providers: Vec<(&str, Option<&str>, Vec<&str>)> = requirements
            .providers
            .iter()
            .map(|provider| {
                (
                    provider.package.as_str(),
                    provider.checked_with.as_deref(),
                    provider.constraints.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            providers,
            [
                (
                    "xpkg.crossplane.io/crossplane-contrib/provider-aws-ec2",
                    Some(install::AWS_PROVIDER_VERSION),
                    vec![">=v2"]
                ),
                (
                    "xpkg.crossplane.io/crossplane-contrib/provider-family-aws",
                    Some(install::AWS_PROVIDER_VERSION),
                    vec![]
                ),
            ]
        );
        assert_eq!(
            requirements.functions,
            [Dependency {
                package: "xpkg.crossplane.io/crossplane-contrib/function-auto-ready".to_string(),
                constraints: vec![">=v0.6.2".to_string()],
                checked_with: None,
            }]
        );

        let md = markdown(Some(&requirements), &manifests);
        assert!(md.contains("| `ghcr.io/hops-ops/aws-network` | Network | not stated by its directory | 3 | 1 |"), "{md}");
        assert!(
            md.contains("**2 packages as checked do not define every field the files set.**"),
            "{md}"
        );
        assert!(md.contains("- `aws-network`: `spec.egress`\n"), "{md}");
        assert!(md.contains("**For 1 package the files need a newer version than the one under `--packages-dir`.**"), "{md}");
        assert!(md.contains("- `aws-network` (not stated by its directory): `spec.egress`, `spec.routeTables`\n"), "{md}");
        assert!(md.contains("**2 of 2 packages were checked from a directory that is not at a tag** (`aws-cluster`, `aws-network`)."), "{md}");
        assert!(md.contains("- `xpkg.crossplane.io/crossplane-contrib/provider-aws-ec2`: `v2.11.0` (the packages ask for `>=v2`)"), "{md}");
        assert!(md.contains("- `xpkg.crossplane.io/crossplane-contrib/function-auto-ready`: the packages ask for `>=v0.6.2`"), "{md}");
        // No local path reaches a file that gets committed.
        assert!(!md.contains(&dir.display().to_string()), "{md}");
        assert!(!serde_json::to_string(&requirements)
            .unwrap()
            .contains(&dir.display().to_string()));

        // A kind no package defines is a problem, not a silence.
        let lost = [manifest("x.yaml", xr("Unknown", json!({})))];
        let requirements = of(&packages, None, &lost, &[]);
        assert_eq!(requirements.problems.len(), 1);
        assert!(
            requirements.problems[0].contains("no package defines"),
            "{:?}",
            requirements.problems
        );
        assert!(markdown(Some(&requirements), &lost)
            .starts_with("- Could not be worked out: no package defines"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn without_packages_the_requirement_is_said_to_be_unverified() {
        let manifests = [
            manifest("networks/a.yaml", xr("Network", json!({}))),
            manifest("networks/b.yaml", xr("Network", json!({}))),
            manifest("foundation/f.yaml", xr("Foundation", json!({}))),
        ];
        let md = markdown(None, &manifests);
        assert!(
            md.starts_with("Not verified. This scan ran without `--plan`"),
            "{md}"
        );
        assert!(md.contains("- Foundation (aws.hops.ops.com.ai/v1alpha1): 1 file\n- Network (aws.hops.ops.com.ai/v1alpha1): 2 files\n"), "{md}");
        assert!(
            md.contains("scan again with `--plan --packages-dir <DIR>`"),
            "{md}"
        );
        // No version of anything is named.
        assert!(!md.contains("v2.11.0") && !md.contains("provider-"), "{md}");
    }

    #[test]
    fn vpc_endpoints_ask_for_a_provider_that_leaves_their_associations_alone() {
        let dir = temp_dir();
        package(
            &dir,
            "network",
            "Network",
            "              vpcEndpoints:\n                type: array\n",
        );
        package(
            &dir,
            "foundation",
            "Foundation",
            "              networks:\n                type: array\n",
        );
        let packages = Packages::discover(&dir).unwrap();
        let network = |path: &str, endpoints: Value| {
            manifest(path, xr("Network", json!({ "vpcEndpoints": endpoints })))
        };
        let without = [
            network("networks/a.yaml", json!([])),
            manifest("networks/b.yaml", xr("Network", json!({}))),
        ];
        let one = [
            network("networks/a.yaml", json!([{ "name": "s3" }])),
            manifest("networks/b.yaml", xr("Network", json!({}))),
        ];
        // One of the Foundation's networks, however many of them have some.
        let foundation = manifest(
            "foundation/f.yaml",
            xr(
                "Foundation",
                json!({ "networks": [{ "name": "a" }, { "vpcEndpoints": [{ "name": "s3" }] }, { "vpcEndpoints": [{ "name": "s3" }] }] }),
            ),
        );
        let two = [
            network("networks/a.yaml", json!([{ "name": "s3" }])),
            foundation.clone(),
        ];
        for verified in [false, true] {
            let said = |manifests: &[Manifest]| {
                let requirements = verified.then(|| of(&packages, None, manifests, &[]));
                markdown(requirements.as_ref(), manifests)
            };
            assert!(!said(&without).contains("v2.7.0"));
            let wanted =
                "`provider-aws-ec2` has to be **v2.7.0 or later**: 1 file imports VPC endpoints";
            assert!(said(&one).contains(wanted), "{}", said(&one));
            assert!(
                said(&[foundation.clone()]).contains(wanted),
                "{}",
                said(&[foundation.clone()])
            );
            assert!(
                said(&two).contains("2 files import VPC endpoints"),
                "{}",
                said(&two)
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    /// `crossplane render` hands a composition every field it is given, defined
    /// or not, so the plan check cannot tell that a Foundation is too old for
    /// what its networks state. This is what does.
    #[test]
    fn what_a_foundation_network_states_is_looked_up_field_by_field() {
        let dir = temp_dir();
        let networks = "              networks:
                type: array
                items:
                  type: object
                  properties:
                    name:
                      type: string
                    subnets:
                      type: array
                      items:
                        type: object
                        properties:
                          name:
                            type: string
                          ipv6:
                            type: object
                            properties:
                              ulaCidr:
                                type: string
                          forProvider:
                            type: object
                            x-kubernetes-preserve-unknown-fields: true
                    routeTables:
                      type: object
                      properties:
                        externalNames:
                          type: object
                          additionalProperties:
                            type: string
";
        package(&dir, "foundation", "Foundation", networks);
        let packages = Packages::discover(&dir).unwrap();
        let network = json!({
            "name": "main",
            "additionalFlowLogs": [{ "name": "x" }],
            "vpcEndpoints": [{ "name": "s3" }],
            "subnets": [
                { "name": "a", "forProvider": { "enableDns64": true } },
                { "name": "b", "routeTable": "a", "ipv6": { "native": true, "ulaCidr": "fd00::/64" } },
            ],
            "routeTables": { "externalNames": { "private-a": "rtb-1" }, "additionalKeys": ["private-1"], "routes": {}, "defaultRoutes": {} },
        });
        let manifests = [manifest(
            "foundation/f.yaml",
            xr(
                "Foundation",
                json!({ "networks": [{ "name": "other" }, network] }),
            ),
        )];
        let requirements = of(&packages, None, &manifests, &[]);
        let fields: Vec<&str> = requirements.packages[0]
            .undefined
            .iter()
            .map(|field| field.path.as_str())
            .collect();
        assert_eq!(
            fields,
            [
                "spec.networks[].additionalFlowLogs",
                "spec.networks[].routeTables.additionalKeys",
                "spec.networks[].routeTables.defaultRoutes",
                "spec.networks[].routeTables.routes",
                "spec.networks[].subnets[].ipv6.native",
                "spec.networks[].subnets[].routeTable",
                "spec.networks[].vpcEndpoints",
            ]
        );
        fs::remove_dir_all(dir).unwrap();
    }

    fn run_git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args([
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "tag.gpgsign=false",
            ])
            .args(args)
            .output()
            .expect("git runs");
        assert!(
            status.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&status.stderr)
        );
    }

    #[test]
    fn a_checkout_says_which_version_it_is_and_whether_that_is_a_release() {
        let dir = temp_dir();
        let root = package(&dir, "network", "Network", "");
        assert_eq!(version(&root), Version::default());
        assert_eq!(version(&root).sentence(), "not stated by its directory");

        run_git(&root, &["init", "-q"]);
        run_git(&root, &["add", "."]);
        run_git(&root, &["commit", "-q", "-m", "one"]);
        let untagged = version(&root);
        assert!(
            untagged.tag.is_none() && !untagged.modified && !untagged.released(),
            "{untagged:?}"
        );
        let commit = untagged.commit.clone().expect("a commit");
        assert_eq!(untagged.sentence(), format!("commit `{commit}`, at no tag"));

        run_git(&root, &["tag", "v1.2.3"]);
        let tagged = version(&root);
        assert_eq!(
            (tagged.tag.as_deref(), tagged.released()),
            (Some("v1.2.3"), true)
        );
        assert_eq!(tagged.sentence(), "`v1.2.3`");

        // A template nobody committed is not that release.
        fs::write(root.join("functions/render/200-new.yaml.gotmpl"), "x").unwrap();
        let changed = version(&root);
        assert!(changed.modified && !changed.released());
        assert_eq!(changed.sentence(), "`v1.2.3`, with uncommitted changes");
        // A file that is no part of the package does not count.
        fs::remove_file(root.join("functions/render/200-new.yaml.gotmpl")).unwrap();
        fs::write(root.join("notes.txt"), "x").unwrap();
        assert!(version(&root).released());

        // A package inside the checkout is not the checkout.
        let inner = package(&root.join("nested"), "other", "Other", "");
        assert_eq!(version(&inner), Version::default());
        fs::remove_dir_all(dir).unwrap();
    }
}
