//! Finds the Hops package that defines an XR kind, by reading the XRDs under
//! the packages directory. Read-only: nothing under that directory is written.
//!
//! Assumptions about a package (true of every package under `xrs/` today):
//! - its XRD is `apis/<plural>/definition.yaml` and the Composition for it is
//!   `composition.yaml` in the same directory;
//! - the package root is the directory that holds `apis/`.
//!
//! Hidden directories are skipped (`.git`, `.up`, and `.worktrees`, which
//! holds whole copies of a package and would make every kind ambiguous).

use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// `xrs/aws/<package>/apis/<plural>/definition.yaml` is four levels below
/// `xrs/aws` and five below `xrs`; anything deeper is not a package.
const MAX_DEPTH: usize = 6;
const SKIPPED_DIRS: &[&str] = &["node_modules", "_output", "tests", "examples", "functions"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    pub group: String,
    pub kind: String,
    /// Directory that holds `apis/` and `functions/`.
    pub root: PathBuf,
    pub xrd: PathBuf,
    pub composition: PathBuf,
    /// Whether the templates may read the XR's own status (see
    /// [`reads_own_status`]). Decides whether the fixed-point driver has to
    /// feed the status back in.
    pub reads_own_status: bool,
}

#[derive(Debug, Default)]
pub struct Packages {
    by_kind: BTreeMap<(String, String), Vec<Package>>,
}

/// The group of an `apiVersion` (`group/version`; a bare version has none).
pub fn group_of(api_version: &str) -> &str {
    api_version.rsplit_once('/').map_or("", |(group, _)| group)
}

pub fn read_yaml(path: &Path) -> Result<Value, String> {
    let text = fs::read_to_string(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    serde_yaml::from_str(&text).map_err(|error| format!("cannot parse {}: {error}", path.display()))
}

impl Packages {
    /// Every package under `dir`, except that a kind defined under one of
    /// `overrides` comes from there instead. An override is a directory
    /// holding one or more package checkouts (a git worktree of a package,
    /// say); it replaces exactly the kinds its XRDs define. A kind defined
    /// by two overrides is ambiguous, and an error when it is looked up.
    /// Without `dir`, the overrides are all there is.
    pub fn discover_with(dir: Option<&Path>, overrides: &[PathBuf]) -> Result<Self, String> {
        let mut packages = match dir {
            Some(dir) => Self::discover(dir)?,
            None if overrides.is_empty() => {
                return Err(
                    "no packages to render with: name a packages directory or a package"
                        .to_string(),
                )
            }
            None => Self::default(),
        };
        let mut replaced = std::collections::BTreeSet::new();
        for over in overrides {
            for (kind, found) in Self::discover(over)?.by_kind {
                if replaced.insert(kind.clone()) {
                    packages.by_kind.insert(kind, found);
                } else {
                    packages.by_kind.entry(kind).or_default().extend(found);
                }
            }
        }
        Ok(packages)
    }

    pub fn discover(dir: &Path) -> Result<Self, String> {
        if !dir.is_dir() {
            return Err(format!(
                "packages directory {} does not exist",
                dir.display()
            ));
        }
        let mut definitions = Vec::new();
        find_definitions(dir, 0, &mut definitions);
        definitions.sort();

        let mut packages = Self::default();
        for xrd in definitions {
            // A definition.yaml that is not a readable XRD is not a package.
            let Ok(document) = read_yaml(&xrd) else {
                continue;
            };
            if document["kind"] != "CompositeResourceDefinition" {
                continue;
            }
            let (Some(group), Some(kind)) = (
                document["spec"]["group"].as_str(),
                document["spec"]["names"]["kind"].as_str(),
            ) else {
                continue;
            };
            let Some(api_dir) = xrd.parent() else {
                continue;
            };
            let Some(root) = api_dir.parent().and_then(Path::parent) else {
                continue;
            };
            let package = Package {
                group: group.to_string(),
                kind: kind.to_string(),
                root: root.to_path_buf(),
                composition: api_dir.join("composition.yaml"),
                // Unreadable or absent templates: assume the worst.
                reads_own_status: templates(&root.join("functions"))
                    .map_or(true, |text| reads_own_status(&text)),
                xrd: xrd.clone(),
            };
            packages
                .by_kind
                .entry((package.group.clone(), package.kind.clone()))
                .or_default()
                .push(package);
        }
        if packages.by_kind.is_empty() {
            return Err(format!(
                "no package (apis/<plural>/definition.yaml) found under {}",
                dir.display()
            ));
        }
        Ok(packages)
    }

    /// The package that defines this resource's kind. `Ok(None)` when no
    /// package does (the resource is not a Hops XR).
    pub fn find(&self, resource: &Value) -> Result<Option<&Package>, String> {
        let group = group_of(resource["apiVersion"].as_str().unwrap_or_default());
        let kind = resource["kind"].as_str().unwrap_or_default();
        match self
            .by_kind
            .get(&(group.to_string(), kind.to_string()))
            .map(Vec::as_slice)
        {
            None => Ok(None),
            Some([package]) => Ok(Some(package)),
            Some(several) => Err(format!(
                "{kind}.{group} is defined by more than one package: {}",
                several
                    .iter()
                    .map(|package| package.root.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }

    /// The API groups packages define this kind in.
    pub fn groups_of<'a>(&'a self, kind: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.by_kind
            .keys()
            .filter(move |(_, known)| known == kind)
            .map(|(group, _)| group.as_str())
    }

    /// True when some package defines a kind in this API group.
    pub fn has_group(&self, group: &str) -> bool {
        self.by_kind.keys().any(|(known, _)| known == group)
    }
}

impl Package {
    /// Where this package's templates write a managed resource of this
    /// kind: `<file>:<line>` of each `kind:` line that has the group's
    /// `apiVersion:` right next to it. When none states the kind, the lines
    /// that write one of the group's kinds as an expression: any of them may
    /// be the one.
    pub fn renders(&self, group: &str, kind: &str) -> Vec<String> {
        let written: Vec<Written> = self
            .written()
            .unwrap_or_default()
            .into_iter()
            .filter(|written| written.root && written.group.as_deref() == Some(group))
            .collect();
        let at = |wanted: Option<&str>| -> Vec<String> {
            written
                .iter()
                .filter(|written| written.kind.as_deref() == wanted)
                .map(|written| written.at.clone())
                .collect()
        };
        let stated = at(Some(kind));
        if stated.is_empty() {
            at(None)
        } else {
            stated
        }
    }

    /// Every `apiVersion:` and `kind:` this package's templates write next
    /// to each other.
    pub fn written(&self) -> Result<Vec<Written>, String> {
        let sources = template_sources(&self.root.join("functions"))?;
        let all: String = sources
            .iter()
            .map(|(_, text)| text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let own = composite_variables(&all);
        Ok(sources
            .iter()
            .flat_map(|(path, text)| self.written_in(path, text, &own))
            .collect())
    }

    fn written_in(&self, path: &Path, text: &str, own: &[&str]) -> Vec<Written> {
        let lines: Vec<&str> = text.lines().collect();
        let field = |at: usize, key: &str| -> Option<(usize, &str)> {
            let line = lines.get(at)?;
            let value = line.trim_start().strip_prefix(key)?.strip_prefix(": ")?;
            Some((line.len() - line.trim_start().len(), scalar(value)))
        };
        let mut found = Vec::new();
        for index in 0..lines.len() {
            let Some((indent, api_version)) = field(index, "apiVersion") else {
                continue;
            };
            let near = [index.checked_sub(1), Some(index + 1)]
                .into_iter()
                .flatten();
            let Some((at, kind)) = near
                .filter_map(|at| {
                    Some((at, field(at, "kind").filter(|(near, _)| *near == indent)?.1))
                })
                .next()
            else {
                continue;
            };
            // The part before the first `/`; a bare version has no group.
            let group = api_version.split_once('/').map_or(
                if is_expression(api_version) {
                    api_version
                } else {
                    ""
                },
                |(group, _)| group,
            );
            found.push(Written {
                at: format!("{}:{}", path.display(), at + 1),
                root: indent == 0,
                group: match is_expression(group) {
                    true => is_own(api_version, "apiVersion", own).then(|| self.group.clone()),
                    false => Some(group.to_string()),
                },
                kind: match is_expression(kind) {
                    true => is_own(kind, "kind", own).then(|| self.kind.clone()),
                    false => Some(kind.to_string()),
                },
                api_version: api_version.to_string(),
            });
        }
        found
    }
}

/// An `apiVersion:` and a `kind:` next to each other in a template, as far
/// as the text says what they are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Written {
    /// `<file>:<line>` of the `kind:`.
    pub at: String,
    /// Not indented: a resource the template composes. An indented pair may
    /// be part of one, like the two resources a `Usage` names.
    pub root: bool,
    /// As written, expressions included.
    pub api_version: String,
    /// `None`: a template expression, and not one that names the XR itself.
    pub group: Option<String>,
    pub kind: Option<String>,
}

pub fn is_expression(text: &str) -> bool {
    text.contains("{{")
}

/// The value of `key: value` without a comment after it and without quotes.
fn scalar(value: &str) -> &str {
    let value = value.trim();
    if is_expression(value) {
        return value;
    }
    value
        .split(" #")
        .next()
        .unwrap_or_default()
        .trim()
        .trim_matches(['"', '\''])
}

/// True when `expression` is the XR's own `field`: `{{ $xr.kind }}`, with
/// `$xr` one of the variables `own`. A template that states the XR's status
/// names the XR so.
fn is_own(expression: &str, field: &str, own: &[&str]) -> bool {
    let inner = expression
        .trim_start_matches("{{")
        .trim_end_matches("}}")
        .trim_matches(['-', ' ']);
    let value = inner.split('|').next().unwrap_or_default().trim();
    value
        .strip_suffix(field)
        .and_then(|value| value.strip_suffix('.'))
        .is_some_and(|xr| {
            xr.contains(GETTER)
                || xr.ends_with(OBSERVED)
                || xr.strip_prefix('$').is_some_and(|name| own.contains(&name))
        })
}

/// Every non-hidden file under `dir` as one template, the way
/// function-go-templating's filesystem source builds it: in lexical order,
/// each file followed by `\n---\n`.
pub fn templates(dir: &Path) -> Result<String, String> {
    Ok(template_sources(dir)?
        .into_iter()
        .map(|(_, text)| text + "\n---\n")
        .collect())
}

fn template_sources(dir: &Path) -> Result<Vec<(PathBuf, String)>, String> {
    let mut sources = Vec::new();
    append_templates(dir, &mut sources)?;
    if sources.is_empty() {
        return Err(format!("{} holds no templates", dir.display()));
    }
    Ok(sources)
}

fn append_templates(dir: &Path, sources: &mut Vec<(PathBuf, String)>) -> Result<(), String> {
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|error| format!("cannot read {}: {error}", dir.display()))?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            !path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with('.'))
        })
        .collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            append_templates(&path, sources)?;
        } else {
            let text = fs::read_to_string(&path)
                .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
            sources.push((path, text));
        }
    }
    Ok(())
}

fn is_identifier(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

/// What a template gets the XR it renders by.
const GETTER: &str = "getCompositeResource";
const OBSERVED: &str = ".observed.composite.resource";

/// The variable what is at `at` is assigned to: `$name := ...` or `$name = ...`.
fn assigned_to(template: &str, at: usize) -> Option<&str> {
    let before = template[..at].trim_end();
    let before = before
        .strip_suffix(":=")
        .or_else(|| before.strip_suffix('='))
        .map(str::trim_end)?;
    let name = &before[before.rfind('$')? + 1..];
    (!name.is_empty() && name.chars().all(is_identifier)).then_some(name)
}

/// The variables a template holds the XR in.
fn composite_variables(template: &str) -> Vec<&str> {
    [GETTER, OBSERVED]
        .iter()
        .flat_map(|source| template.match_indices(source))
        .filter_map(|(at, _)| assigned_to(template, at))
        .collect()
}

/// Whether templates may read the status of the XR they render.
///
/// Every Hops package reads the XR as `$xr := getCompositeResource .` and
/// then only `$xr.spec`, `$xr.metadata`, `$xr.kind` and `$xr.apiVersion`.
/// Anything else (another use of the variable, `getCompositeResource`
/// without such an assignment, `.observed.composite`) may reach the status,
/// so it answers true. Wrongly true only costs render passes; it is wrongly
/// false only for a template that reaches the XR in a way not listed here.
pub fn reads_own_status(template: &str) -> bool {
    if template.contains(".observed.composite") {
        return true;
    }
    let mut variables: Vec<&str> = Vec::new();
    for (at, _) in template.match_indices(GETTER) {
        match assigned_to(template, at) {
            Some(name) => variables.push(name),
            None => return true,
        }
    }
    variables.iter().any(|name| {
        let variable = format!("${name}");
        template.match_indices(&variable).any(|(at, _)| {
            let rest = &template[at + variable.len()..];
            if rest.starts_with(is_identifier) {
                return false; // A longer name that starts the same.
            }
            let assigned = rest.trim_start();
            let assigned = assigned
                .strip_prefix(":=")
                .or_else(|| assigned.strip_prefix('='));
            if assigned.is_some_and(|value| value.trim_start().starts_with(GETTER)) {
                return false;
            }
            ![".spec", ".metadata", ".kind", ".apiVersion"]
                .iter()
                .any(|field| {
                    rest.strip_prefix(field)
                        .is_some_and(|after| !after.starts_with(is_identifier))
                })
        })
    })
}

fn find_definitions(dir: &Path, depth: usize, found: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() {
            if depth < MAX_DEPTH && !name.starts_with('.') && !SKIPPED_DIRS.contains(&name.as_ref())
            {
                find_definitions(&path, depth + 1, found);
            }
        } else if name == "definition.yaml"
            && path
                .parent()
                .and_then(Path::parent)
                .is_some_and(|apis| apis.file_name().is_some_and(|name| name == "apis"))
        {
            found.push(path);
        }
    }
}

#[cfg(test)]
pub(in crate::commands::scan) mod tests {
    use super::*;
    use serde_json::json;

    pub fn temp_dir() -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("hops-scan-verify-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Writes a minimal package: an XRD, a Composition with one embedded
    /// function step, and one template.
    pub fn write_package(root: &Path, name: &str, kind: &str, template: &str) -> PathBuf {
        let package = root.join(name);
        let plural = format!("{}s", kind.to_lowercase());
        let api = package.join("apis").join(&plural);
        fs::create_dir_all(&api).unwrap();
        fs::write(
            api.join("definition.yaml"),
            format!(
                "apiVersion: apiextensions.crossplane.io/v2\nkind: CompositeResourceDefinition\nmetadata:\n  name: {plural}.aws.hops.ops.com.ai\nspec:\n  scope: Namespaced\n  group: aws.hops.ops.com.ai\n  names:\n    kind: {kind}\n    plural: {plural}\n"
            ),
        )
        .unwrap();
        fs::write(
            api.join("composition.yaml"),
            format!(
                "apiVersion: apiextensions.crossplane.io/v1\nkind: Composition\nmetadata:\n  name: {plural}.aws.hops.ops.com.ai\nspec:\n  compositeTypeRef:\n    apiVersion: aws.hops.ops.com.ai/v1alpha1\n    kind: {kind}\n  mode: Pipeline\n  pipeline:\n  - functionRef:\n      name: hops-ops-aws-{name}render\n    step: render\n  - functionRef:\n      name: crossplane-contrib-function-auto-ready\n    step: crossplane-contrib-function-auto-ready\n"
            ),
        )
        .unwrap();
        let templates = package.join("functions").join("render");
        fs::create_dir_all(&templates).unwrap();
        fs::write(templates.join("100-main.yaml.gotmpl"), template).unwrap();
        package
    }

    #[test]
    fn finds_the_package_of_a_kind_and_skips_hidden_copies() {
        let dir = temp_dir();
        let package = write_package(&dir.join("aws"), "account", "Account", "");
        // A git worktree inside a package is a second copy of every XRD.
        write_package(&package.join(".worktrees"), "account", "Account", "");

        let packages = Packages::discover(&dir).unwrap();
        let xr = json!({ "apiVersion": "aws.hops.ops.com.ai/v1alpha1", "kind": "Account" });
        let found = packages.find(&xr).unwrap().expect("the Account package");
        assert_eq!(found.root, package);
        assert_eq!(
            found.composition,
            package.join("apis/accounts/composition.yaml")
        );

        let managed =
            json!({ "apiVersion": "organizations.aws.m.upbound.io/v1beta1", "kind": "Account" });
        assert!(
            packages.find(&managed).unwrap().is_none(),
            "same kind, other group"
        );
        assert!(packages.has_group("aws.hops.ops.com.ai"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_kind_is_found_where_it_is_stated_or_else_where_it_may_be() {
        let dir = temp_dir();
        let template = "---\napiVersion: ec2.aws.m.upbound.io/v1beta1\nkind: VPCEndpoint\n---\napiVersion: ec2.aws.m.upbound.io/v1beta1\nkind: {{ $association.kind }}\n---\napiVersion: protection.crossplane.io/v1beta1\nkind: Usage\nspec:\n  by:\n    apiVersion: ec2.aws.m.upbound.io/v1beta1\n    kind: {{ $association.kind }}\n";
        write_package(&dir, "network", "Network", template);
        let packages = Packages::discover(&dir).unwrap();
        let package = packages
            .find(&json!({ "apiVersion": "aws.hops.ops.com.ai/v1alpha1", "kind": "Network" }))
            .unwrap()
            .unwrap();
        let lines = |group: &str, kind: &str| -> Vec<String> {
            package
                .renders(group, kind)
                .iter()
                .map(|at| at.rsplit(':').next().unwrap().to_string())
                .collect()
        };
        assert_eq!(lines("ec2.aws.m.upbound.io", "VPCEndpoint"), ["3"]);
        // Only what composes it, not the `Usage` that names it.
        assert_eq!(
            lines("ec2.aws.m.upbound.io", "VPCEndpointSubnetAssociation"),
            ["6"]
        );
        assert_eq!(lines("iam.aws.m.upbound.io", "Role"), Vec::<String>::new());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_spec_and_metadata_reads_leave_the_xr_status_unread() {
        let hops = "{{- $xr := getCompositeResource . }}\n{{- $spec := $xr.spec | default dict }}\nname: {{ $xr.metadata.name }}\nkind: {{ lower $xr.kind }}\n{{ $xrd := 1 }}{{ $resource.status.atProvider.id }}";
        assert!(!reads_own_status(hops));
        assert!(!reads_own_status(
            "no composite at all: {{ .observed.resources }}"
        ));
        for reads in [
            "{{- $xr := getCompositeResource . }}{{ $xr.status.accountId }}",
            "{{- $xr := getCompositeResource . }}{{ $xr | toYaml }}",
            "{{- $xr := getCompositeResource . }}{{ index $xr \"status\" }}",
            "{{- $xr := getCompositeResource . }}{{ $xr.specification }}",
            "{{ (getCompositeResource .).status.ready }}",
            "{{ .observed.composite.resource.status.ready }}",
        ] {
            assert!(reads_own_status(reads), "{reads}");
        }
    }

    #[test]
    fn a_package_records_whether_its_templates_read_the_xr_status() {
        let dir = temp_dir();
        write_package(
            &dir,
            "account",
            "Account",
            "{{- $xr := getCompositeResource . }}{{ $xr.spec.email }}",
        );
        write_package(
            &dir,
            "network",
            "Network",
            "{{- $xr := getCompositeResource . }}{{ $xr.status.vpcId }}",
        );
        let unknown = write_package(&dir, "other", "Other", "");
        fs::remove_dir_all(unknown.join("functions")).unwrap();
        let packages = Packages::discover(&dir).unwrap();
        let reads = |kind: &str| {
            let xr = json!({ "apiVersion": "aws.hops.ops.com.ai/v1alpha1", "kind": kind });
            packages.find(&xr).unwrap().unwrap().reads_own_status
        };
        assert!(!reads("Account"));
        assert!(reads("Network"));
        assert!(
            reads("Other"),
            "templates that cannot be read are assumed to"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_override_replaces_exactly_the_kinds_it_defines() {
        let dir = temp_dir();
        let main = dir.join("main");
        let account = write_package(&main, "account", "Account", "");
        write_package(&main, "network", "Network", "");
        // A worktree inside the main checkout: hidden from the walk of
        // `main`, found when named as an override.
        let worktree = account.join(".worktrees/scan-import");
        write_package(&worktree, "account", "Account", "");

        let packages = Packages::discover_with(Some(&main), &[worktree.join("account")]).unwrap();
        let root = |kind: &str| {
            let xr = json!({ "apiVersion": "aws.hops.ops.com.ai/v1alpha1", "kind": kind });
            packages.find(&xr).unwrap().unwrap().root.clone()
        };
        assert_eq!(root("Account"), worktree.join("account"));
        assert_eq!(root("Network"), main.join("network"));

        // Two overrides for one kind: nobody said which one wins.
        let twice =
            Packages::discover_with(Some(&main), &[worktree.join("account"), account.clone()])
                .unwrap();
        let xr = json!({ "apiVersion": "aws.hops.ops.com.ai/v1alpha1", "kind": "Account" });
        assert!(twice
            .find(&xr)
            .unwrap_err()
            .contains("more than one package"));
        assert!(Packages::discover_with(Some(&main), &[dir.join("missing")]).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_kind_defined_twice_is_an_error_not_a_guess() {
        let dir = temp_dir();
        write_package(&dir, "account", "Account", "");
        write_package(&dir, "account-copy", "Account", "");
        let packages = Packages::discover(&dir).unwrap();
        let xr = json!({ "apiVersion": "aws.hops.ops.com.ai/v1alpha1", "kind": "Account" });
        let error = packages.find(&xr).unwrap_err();
        assert!(error.contains("more than one package"), "{error}");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_directory_without_packages_is_an_error() {
        let dir = temp_dir();
        assert!(Packages::discover(&dir).unwrap_err().contains("no package"));
        assert!(Packages::discover(&dir.join("missing"))
            .unwrap_err()
            .contains("does not exist"));
        fs::remove_dir_all(dir).unwrap();
    }
}
