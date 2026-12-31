//! Expands an XR into everything it would compose once the cluster settles.
//!
//! One render pass with nothing observed gives only the first layer: these
//! compositions render a resource only once the ones it depends on are
//! observed ready, and copy ids out of their observed status. So the driver
//! plays the cluster's part:
//!
//! 1. render the XR with the observed resources known so far;
//! 2. for every composed resource, work out what the cluster would observe:
//!    - a managed resource gets `status.atProvider` of the live resource it
//!      imports and `Ready`/`Synced` conditions; when it imports nothing live
//!      it is observed as rendered, without a status, so it is never ready;
//!    - a Hops XR is expanded the same way through its own package, and is
//!      observed with the status and conditions that expansion ends with;
//!    - anything else (a `Usage`) is observed ready;
//! 3. feed those back and render again, until a pass leaves them unchanged
//!    (the next pass would then get the same input and give the same
//!    output, so it is not run). A package whose templates may read the XR's
//!    own status (`Package::reads_own_status`) is also given the status the
//!    last pass wrote, as the cluster would, and must leave that unchanged
//!    too.
//!
//! Assumptions, and what breaks them:
//! - A render is a pure function of the XR and the observed resources. A
//!   composition that reads something else (required resources, the clock)
//!   may never settle; that is reported after `max_passes`, not looped on.
//! - A managed resource is anything with `spec.forProvider`. A resource whose
//!   API group belongs to a Hops package but whose kind no package defines is
//!   reported as a problem: its subtree is missing from the plan.
//! - Composed resources are told apart by their composition resource name.

use super::packages::{group_of, Packages};
use super::render::{Rendered, Renderer, RESOURCE_NAME_ANNOTATION};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// An organizational-unit tree five levels deep (the AWS limit) needs about
/// ten passes of the Organization composition.
pub const MAX_PASSES: usize = 16;
/// XRs nested deeper than this are a composition composing itself.
const MAX_DEPTH: usize = 8;
/// Child XRs expanded at once. The renderer limits the actual work.
const PARALLEL_CHILDREN: usize = 16;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Expansion {
    /// The XR after the last pass, status included.
    pub xr: Value,
    /// Render passes of this XR alone (its children count their own).
    pub passes: usize,
    /// Why this expansion is incomplete or cannot be trusted. Empty when it settled.
    pub problems: Vec<String>,
    pub composed: Vec<Composed>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Composed {
    /// A managed resource, as rendered.
    Managed(Value),
    /// A Hops XR and what it expands to.
    Xr(Value, Expansion),
    /// Neither: a `Usage`, or a kind nothing here understands.
    Other(Value),
}

pub struct Driver<'a> {
    pub packages: &'a Packages,
    pub renderer: &'a dyn Renderer,
    /// `status.atProvider` of the live resource a rendered managed resource
    /// imports, or `None` when it imports nothing live.
    /// What the provider would observe of a managed resource, given the
    /// other resources its XR rendered in the same pass (its references
    /// resolve among them).
    pub at_provider: &'a (dyn Fn(&Value, &[Value]) -> Option<Value> + Sync),
    pub max_passes: usize,
}

pub fn label(resource: &Value) -> String {
    format!(
        "{}/{}",
        resource["kind"].as_str().unwrap_or("?"),
        resource["metadata"]["name"].as_str().unwrap_or("?")
    )
}

fn resource_name(resource: &Value) -> &str {
    resource["metadata"]["annotations"][RESOURCE_NAME_ANNOTATION]
        .as_str()
        .unwrap_or_default()
}

fn ready_conditions() -> Value {
    json!([
        { "type": "Synced", "status": "True", "reason": "ReconcileSuccess" },
        { "type": "Ready", "status": "True", "reason": "Available" },
    ])
}

/// Drops condition timestamps, which a renderer may take from the clock.
fn without_times(mut status: Value) -> Value {
    for condition in status["conditions"].as_array_mut().into_iter().flatten() {
        if let Some(condition) = condition.as_object_mut() {
            condition.remove("lastTransitionTime");
        }
    }
    status
}

fn with_status(resource: &Value, status: Value) -> Value {
    let mut observed = resource.clone();
    if !status.is_null() {
        observed["status"] = status;
    }
    observed
}

impl Driver<'_> {
    pub fn expand(&self, xr: &Value) -> Expansion {
        self.expand_at(xr, 0)
    }

    fn expand_at(&self, xr: &Value, depth: usize) -> Expansion {
        let failed = |problem: String| Expansion {
            xr: xr.clone(),
            problems: vec![problem],
            ..Expansion::default()
        };
        let package = match self.packages.find(xr) {
            Ok(Some(package)) => package,
            Ok(None) => return failed(format!("no package defines {}", label(xr))),
            Err(error) => return failed(error),
        };
        if depth > MAX_DEPTH {
            return failed(format!(
                "{} is nested more than {MAX_DEPTH} XRs deep",
                label(xr)
            ));
        }

        let mut input = xr.clone();
        let mut observed: Vec<Value> = Vec::new();
        // Composition resource name -> (child XR as rendered, its expansion).
        let mut children: BTreeMap<String, (Value, Expansion)> = BTreeMap::new();
        let mut state = Expansion {
            xr: xr.clone(),
            ..Expansion::default()
        };

        for pass in 1..=self.max_passes {
            let Rendered {
                xr: rendered_xr,
                resources,
            } = match self.renderer.render(package, &input, &observed) {
                Ok(rendered) => rendered,
                Err(error) => {
                    state.problems.push(format!("pass {pass}: {error}"));
                    return state;
                }
            };

            let mut problems = Vec::new();
            self.expand_children(&resources, &mut children, depth, &mut problems);

            let mut composed = Vec::new();
            let mut next_observed = Vec::new();
            for resource in resources.iter().cloned() {
                let name = resource_name(&resource).to_string();
                if let Some((_, expansion)) =
                    children.get(&name).filter(|(child, _)| *child == resource)
                {
                    next_observed.push(with_status(&resource, expansion.xr["status"].clone()));
                    composed.push(Composed::Xr(resource, expansion.clone()));
                } else if resource["spec"]["forProvider"].is_object() {
                    let status = match (self.at_provider)(&resource, &resources) {
                        Some(at_provider) => {
                            json!({ "atProvider": at_provider, "conditions": ready_conditions() })
                        }
                        None => Value::Null,
                    };
                    next_observed.push(with_status(&resource, status));
                    composed.push(Composed::Managed(resource));
                } else {
                    let group = group_of(resource["apiVersion"].as_str().unwrap_or_default());
                    if self.packages.has_group(group) {
                        // A Hops XR that could not be expanded (an ambiguous
                        // kind is already reported). Left without a status,
                        // so nothing waits on it as if it were ready.
                        if matches!(self.packages.find(&resource), Ok(None)) {
                            problems.push(format!(
                                "no package defines {}; what it would compose is missing from this plan",
                                label(&resource)
                            ));
                        }
                        next_observed.push(resource.clone());
                    } else {
                        next_observed.push(with_status(
                            &resource,
                            json!({ "conditions": ready_conditions() }),
                        ));
                    }
                    composed.push(Composed::Other(resource));
                }
            }
            next_observed.sort_by(|a, b| resource_name(a).cmp(resource_name(b)));

            // The cluster would hand the XR back with the status this pass
            // wrote. Only a composition that reads it needs another pass to
            // see it; for the others that pass would change nothing.
            let mut next_input = xr.clone();
            if package.reads_own_status && rendered_xr["status"].is_object() {
                next_input["status"] = without_times(rendered_xr["status"].clone());
            }
            let settled = next_observed == observed && next_input == input;
            state = Expansion {
                xr: rendered_xr,
                passes: pass,
                problems,
                composed,
            };
            if settled {
                return state;
            }
            observed = next_observed;
            input = next_input;
        }
        state.problems.push(format!(
            "{} did not settle after {} render passes; the plan below is its last pass and may be incomplete",
            label(xr),
            self.max_passes
        ));
        state
    }

    /// Expands the child XRs among `resources` that are new or changed since
    /// they were last expanded.
    fn expand_children(
        &self,
        resources: &[Value],
        children: &mut BTreeMap<String, (Value, Expansion)>,
        depth: usize,
        problems: &mut Vec<String>,
    ) {
        let mut pending: Vec<&Value> = Vec::new();
        for resource in resources {
            match self.packages.find(resource) {
                Ok(Some(_)) => {
                    let known = children.get(resource_name(resource));
                    if known.is_none_or(|(child, _)| child != resource) {
                        pending.push(resource);
                    }
                }
                Ok(None) => {}
                Err(error) => problems.push(error),
            }
        }
        for batch in pending.chunks(PARALLEL_CHILDREN) {
            let expansions: Vec<Expansion> = std::thread::scope(|scope| {
                let workers: Vec<_> = batch
                    .iter()
                    .map(|child| scope.spawn(move || self.expand_at(child, depth + 1)))
                    .collect();
                workers
                    .into_iter()
                    .zip(batch)
                    .map(|(worker, child)| {
                        worker.join().unwrap_or_else(|_| Expansion {
                            xr: (*child).clone(),
                            problems: vec![format!("expanding {} panicked", label(child))],
                            ..Expansion::default()
                        })
                    })
                    .collect()
            });
            for (child, expansion) in batch.iter().zip(expansions) {
                children.insert(
                    resource_name(child).to_string(),
                    ((*child).clone(), expansion),
                );
            }
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::packages::tests::{temp_dir, write_package};
    use super::super::packages::Package;
    use super::*;
    use std::sync::Mutex;

    /// A renderer that is a closure, and counts how often each XR was rendered.
    pub struct FakeRenderer<F> {
        pub render: F,
        pub calls: Mutex<Vec<String>>,
    }

    impl<F: Fn(&Value, &BTreeMap<String, Value>) -> Result<Rendered, String> + Sync> FakeRenderer<F> {
        pub fn new(render: F) -> Self {
            Self {
                render,
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl<F: Fn(&Value, &BTreeMap<String, Value>) -> Result<Rendered, String> + Sync> Renderer
        for FakeRenderer<F>
    {
        fn render(&self, _: &Package, xr: &Value, observed: &[Value]) -> Result<Rendered, String> {
            self.calls.lock().unwrap().push(label(xr));
            let by_name = observed
                .iter()
                .map(|resource| (resource_name(resource).to_string(), resource.clone()))
                .collect();
            (self.render)(xr, &by_name)
        }
    }

    pub fn composed(
        api_version: &str,
        kind: &str,
        name: &str,
        resource_name: &str,
        spec: Value,
    ) -> Value {
        json!({
            "apiVersion": api_version,
            "kind": kind,
            "metadata": { "name": name, "annotations": { RESOURCE_NAME_ANNOTATION: resource_name } },
            "spec": spec,
        })
    }

    pub fn is_ready(observed: &BTreeMap<String, Value>, name: &str) -> bool {
        observed
            .get(name)
            .and_then(|resource| resource["status"]["conditions"].as_array())
            .is_some_and(|conditions| {
                conditions
                    .iter()
                    .any(|condition| condition["type"] == "Ready" && condition["status"] == "True")
            })
    }

    pub const HOPS: &str = "aws.hops.ops.com.ai/v1alpha1";
    pub const ORGANIZATIONS: &str = "organizations.aws.m.upbound.io/v1beta1";

    pub fn xr(kind: &str, name: &str, spec: Value) -> Value {
        json!({ "apiVersion": HOPS, "kind": kind, "metadata": { "name": name }, "spec": spec })
    }

    /// With the XR's own conditions as `crossplane render` writes them: ready
    /// when every composed resource is observed ready.
    fn rendered(
        xr: &Value,
        status: Value,
        resources: Vec<Value>,
        observed: &BTreeMap<String, Value>,
    ) -> Rendered {
        let ready = resources
            .iter()
            .all(|resource| is_ready(observed, resource_name(resource)));
        let mut status = status;
        status["conditions"] = json!([{
            "type": "Ready",
            "status": if ready { "True" } else { "False" },
            "lastTransitionTime": format!("{:?}", std::time::Instant::now()),
        }]);
        let mut xr = xr.clone();
        xr["status"] = status;
        Rendered { xr, resources }
    }

    /// A two-level model of the real packages: a `Parent` composes a managed
    /// `Organization`, then (once that is ready) a `Child` XR per name in its
    /// spec; a `Child` composes one managed `Account` and reports its id.
    pub fn model(xr: &Value, observed: &BTreeMap<String, Value>) -> Result<Rendered, String> {
        match xr["kind"].as_str() {
            Some("Parent") => {
                let mut resources = vec![composed(
                    ORGANIZATIONS,
                    "Organization",
                    "org",
                    "organization",
                    json!({ "forProvider": {}, "externalName": xr["spec"]["organization"] }),
                )];
                let mut accounts = Vec::new();
                if is_ready(observed, "organization") {
                    let root = observed["organization"]["status"]["atProvider"]["rootId"].clone();
                    for child in xr["spec"]["children"].as_array().into_iter().flatten() {
                        let name = child.as_str().unwrap_or_default();
                        let resource_name = format!("child-{name}");
                        if let Some(observed_child) = observed.get(&resource_name) {
                            accounts.push(json!({
                                "name": name,
                                "id": observed_child["status"]["accountId"],
                                "ready": is_ready(observed, &resource_name),
                            }));
                        }
                        resources.push(composed(
                            HOPS,
                            "Child",
                            name,
                            &resource_name,
                            json!({ "id": name, "parentId": root }),
                        ));
                    }
                }
                Ok(rendered(
                    xr,
                    json!({ "accounts": accounts }),
                    resources,
                    observed,
                ))
            }
            Some("Child") => {
                let account = composed(
                    ORGANIZATIONS,
                    "Account",
                    xr["metadata"]["name"].as_str().unwrap_or_default(),
                    "member-account",
                    json!({ "forProvider": { "parentId": xr["spec"]["parentId"] }, "externalName": xr["spec"]["id"] }),
                );
                let status = match observed.get("member-account") {
                    Some(account) => json!({ "accountId": account["status"]["atProvider"]["id"] }),
                    None => json!({}),
                };
                Ok(rendered(xr, status, vec![account], observed))
            }
            other => Err(format!("the model has no composition for {other:?}")),
        }
    }

    /// Live: organization `o-1` (root `r-1`) and accounts `a` and `b`.
    pub fn live(resource: &Value, _: &[Value]) -> Option<Value> {
        let id = resource["spec"]["externalName"].as_str()?;
        match (resource["kind"].as_str()?, id) {
            ("Organization", "o-1") => Some(json!({ "id": id, "rootId": "r-1" })),
            ("Account", "a" | "b") => Some(json!({ "id": id })),
            _ => None,
        }
    }

    pub fn model_packages() -> (std::path::PathBuf, Packages) {
        let dir = temp_dir();
        write_package(&dir, "parent", "Parent", "");
        write_package(&dir, "child", "Child", "");
        let packages = Packages::discover(&dir).unwrap();
        (dir, packages)
    }

    fn managed(expansion: &Expansion) -> Vec<String> {
        let mut names = Vec::new();
        for composed in &expansion.composed {
            match composed {
                Composed::Managed(resource) => names.push(label(resource)),
                Composed::Xr(_, child) => names.extend(managed(child)),
                Composed::Other(_) => {}
            }
        }
        names
    }

    #[test]
    fn gated_layers_and_child_xrs_expand_to_a_fixed_point() {
        let (dir, packages) = model_packages();
        let renderer = FakeRenderer::new(model);
        let driver = Driver {
            packages: &packages,
            renderer: &renderer,
            at_provider: &live,
            max_passes: MAX_PASSES,
        };
        let parent = xr(
            "Parent",
            "p",
            json!({ "organization": "o-1", "children": ["a", "b"] }),
        );

        let expansion = driver.expand(&parent);

        assert_eq!(expansion.problems, Vec::<String>::new());
        assert_eq!(
            managed(&expansion),
            vec!["Organization/org", "Account/a", "Account/b"]
        );
        // The id flowed from live, through the observed organization, into the children.
        let Composed::Xr(child, child_expansion) = &expansion.composed[1] else {
            panic!("a child XR")
        };
        assert_eq!(child["spec"]["parentId"], "r-1");
        assert_eq!(child_expansion.xr["status"]["accountId"], "a");
        // And the children's status flowed back up into the parent's.
        assert_eq!(
            expansion.xr["status"]["accounts"],
            json!([{ "name": "a", "id": "a", "ready": true }, { "name": "b", "id": "b", "ready": true }])
        );
        // Pass 1: organization. 2: children appear. 3: their status is seen,
        // and nothing observed changes any more.
        assert_eq!(expansion.passes, 3);
        assert_eq!(child_expansion.passes, 2);
        // A child is expanded once, not once per parent pass.
        let calls = renderer.calls.lock().unwrap();
        assert_eq!(
            calls.iter().filter(|call| *call == "Child/a").count(),
            child_expansion.passes
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_resource_that_imports_nothing_live_is_never_ready_and_gates_what_follows() {
        let (dir, packages) = model_packages();
        let renderer = FakeRenderer::new(model);
        let driver = Driver {
            packages: &packages,
            renderer: &renderer,
            at_provider: &live,
            max_passes: MAX_PASSES,
        };
        let parent = xr(
            "Parent",
            "p",
            json!({ "organization": "o-gone", "children": ["a"] }),
        );

        let expansion = driver.expand(&parent);

        assert_eq!(expansion.problems, Vec::<String>::new());
        assert_eq!(
            managed(&expansion),
            vec!["Organization/org"],
            "children wait for the organization"
        );
        assert_eq!(expansion.xr["status"]["conditions"][0]["status"], "False");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A package whose template reads the XR's own status, and a renderer
    /// that counts passes in that status up to `limit`.
    fn status_reader(
        limit: u64,
    ) -> (
        std::path::PathBuf,
        Packages,
        FakeRenderer<impl Fn(&Value, &BTreeMap<String, Value>) -> Result<Rendered, String> + Sync>,
    ) {
        let dir = temp_dir();
        write_package(
            &dir,
            "parent",
            "Parent",
            "{{ $xr := getCompositeResource . }}{{ $xr.status.pass }}",
        );
        let packages = Packages::discover(&dir).unwrap();
        let renderer = FakeRenderer::new(move |xr: &Value, _: &BTreeMap<String, Value>| {
            let pass = (xr["status"]["pass"].as_u64().unwrap_or(0) + 1).min(limit);
            let mut xr = xr.clone();
            xr["status"] = json!({ "pass": pass });
            Ok(Rendered {
                xr,
                resources: Vec::new(),
            })
        });
        (dir, packages, renderer)
    }

    #[test]
    fn a_package_that_reads_its_own_status_is_given_it_back() {
        let (dir, packages, renderer) = status_reader(3);
        let driver = Driver {
            packages: &packages,
            renderer: &renderer,
            at_provider: &live,
            max_passes: MAX_PASSES,
        };

        let expansion = driver.expand(&xr("Parent", "p", json!({})));

        assert_eq!(expansion.problems, Vec::<String>::new());
        assert_eq!(expansion.xr["status"]["pass"], 3);
        // Three passes to reach 3, one more that changes nothing.
        assert_eq!(expansion.passes, 4);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_package_that_does_not_read_its_status_is_not_rendered_again_for_it() {
        let (dir, _, renderer) = status_reader(3);
        write_package(
            &dir,
            "parent",
            "Parent",
            "{{ $xr := getCompositeResource . }}{{ $xr.spec.name }}",
        );
        let packages = Packages::discover(&dir).unwrap();
        let driver = Driver {
            packages: &packages,
            renderer: &renderer,
            at_provider: &live,
            max_passes: MAX_PASSES,
        };

        let expansion = driver.expand(&xr("Parent", "p", json!({})));

        assert_eq!(expansion.passes, 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_composition_that_never_settles_is_reported_not_looped_on() {
        let (dir, packages, renderer) = status_reader(u64::MAX);
        let driver = Driver {
            packages: &packages,
            renderer: &renderer,
            at_provider: &live,
            max_passes: 5,
        };

        let expansion = driver.expand(&xr("Parent", "p", json!({})));

        assert_eq!(expansion.passes, 5);
        assert_eq!(renderer.calls.lock().unwrap().len(), 5);
        assert!(
            expansion.problems[0].contains("did not settle after 5 render passes"),
            "{:?}",
            expansion.problems
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_failed_render_keeps_what_earlier_passes_found() {
        let (dir, packages) = model_packages();
        let renderer = FakeRenderer::new(|xr: &Value, observed: &BTreeMap<String, Value>| {
            if xr["kind"] == "Child" {
                return Err("template: boom".to_string());
            }
            model(xr, observed)
        });
        let driver = Driver {
            packages: &packages,
            renderer: &renderer,
            at_provider: &live,
            max_passes: MAX_PASSES,
        };

        let expansion = driver.expand(&xr(
            "Parent",
            "p",
            json!({ "organization": "o-1", "children": ["a"] }),
        ));

        assert_eq!(managed(&expansion), vec!["Organization/org"]);
        let Composed::Xr(_, child) = &expansion.composed[1] else {
            panic!("a child XR")
        };
        assert_eq!(child.problems, vec!["pass 1: template: boom"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_xr_kind_without_a_package_is_a_problem() {
        let (dir, packages) = model_packages();
        let renderer = FakeRenderer::new(|xr: &Value, observed: &BTreeMap<String, Value>| {
            let stray = composed(HOPS, "Network", "n", "network", json!({}));
            Ok(rendered(xr, json!({}), vec![stray], observed))
        });
        let driver = Driver {
            packages: &packages,
            renderer: &renderer,
            at_provider: &live,
            max_passes: MAX_PASSES,
        };

        let top = driver.expand(&xr("Network", "n", json!({})));
        assert_eq!(top.problems, vec!["no package defines Network/n"]);
        assert_eq!(top.passes, 0);

        let nested = driver.expand(&xr("Parent", "p", json!({})));
        assert!(
            nested.problems[0].contains("no package defines Network/n"),
            "{:?}",
            nested.problems
        );
        assert!(matches!(nested.composed[0], Composed::Other(_)));
        // Not observed ready: nothing may wait on it as if it existed.
        assert_eq!(nested.xr["status"]["conditions"][0]["status"], "False");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn other_resources_are_observed_ready() {
        let (dir, packages) = model_packages();
        let renderer = FakeRenderer::new(|xr: &Value, observed: &BTreeMap<String, Value>| {
            let usage = composed(
                "protection.crossplane.io/v1beta1",
                "Usage",
                "u",
                "usage",
                json!({}),
            );
            Ok(rendered(xr, json!({}), vec![usage], observed))
        });
        let driver = Driver {
            packages: &packages,
            renderer: &renderer,
            at_provider: &live,
            max_passes: MAX_PASSES,
        };

        let expansion = driver.expand(&xr("Parent", "p", json!({})));
        assert_eq!(expansion.problems, Vec::<String>::new());
        assert_eq!(expansion.xr["status"]["conditions"][0]["status"], "True");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
