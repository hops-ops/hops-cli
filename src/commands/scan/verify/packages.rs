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
    let text = fs::read_to_string(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    serde_yaml::from_str(&text).map_err(|error| format!("cannot parse {}: {error}", path.display()))
}

impl Packages {
    pub fn discover(dir: &Path) -> Result<Self, String> {
        if !dir.is_dir() {
            return Err(format!("packages directory {} does not exist", dir.display()));
        }
        let mut definitions = Vec::new();
        find_definitions(dir, 0, &mut definitions);
        definitions.sort();

        let mut packages = Self::default();
        for xrd in definitions {
            // A definition.yaml that is not a readable XRD is not a package.
            let Ok(document) = read_yaml(&xrd) else { continue };
            if document["kind"] != "CompositeResourceDefinition" {
                continue;
            }
            let (Some(group), Some(kind)) = (
                document["spec"]["group"].as_str(),
                document["spec"]["names"]["kind"].as_str(),
            ) else {
                continue;
            };
            let Some(api_dir) = xrd.parent() else { continue };
            let Some(root) = api_dir.parent().and_then(Path::parent) else { continue };
            packages
                .by_kind
                .entry((group.to_string(), kind.to_string()))
                .or_default()
                .push(Package {
                    group: group.to_string(),
                    kind: kind.to_string(),
                    root: root.to_path_buf(),
                    composition: api_dir.join("composition.yaml"),
                    xrd,
                });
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
        match self.by_kind.get(&(group.to_string(), kind.to_string())).map(Vec::as_slice) {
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

    /// True when some package defines a kind in this API group.
    pub fn has_group(&self, group: &str) -> bool {
        self.by_kind.keys().any(|(known, _)| known == group)
    }
}

fn find_definitions(dir: &Path, depth: usize, found: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() {
            if depth < MAX_DEPTH && !name.starts_with('.') && !SKIPPED_DIRS.contains(&name.as_ref()) {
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
pub(super) mod tests {
    use super::*;
    use serde_json::json;

    pub fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hops-scan-verify-test-{}", uuid::Uuid::new_v4()));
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
        assert_eq!(found.composition, package.join("apis/accounts/composition.yaml"));

        let managed = json!({ "apiVersion": "organizations.aws.m.upbound.io/v1beta1", "kind": "Account" });
        assert!(packages.find(&managed).unwrap().is_none(), "same kind, other group");
        assert!(packages.has_group("aws.hops.ops.com.ai"));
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
        assert!(Packages::discover(&dir.join("missing")).unwrap_err().contains("does not exist"));
        fs::remove_dir_all(dir).unwrap();
    }
}
