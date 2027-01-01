//! What the check cluster needs before a scan's output is applied to it, and
//! the switch that lets its AWS providers run.
//!
//! [`install`] puts in: the composition functions; the providers the
//! packages depend on, with their controllers **stopped** (a
//! `DeploymentRuntimeConfig` with `replicas: 0`, so the package manager
//! installs their CRDs and starts nothing); an activation policy for the
//! managed resource kinds the packages' templates write; and each package's
//! XRD and Composition, read from its directory.
//!
//! # Kinds written as template expressions
//! A template may write `kind: {{ $association.kind }}`: which kinds that is
//! only rendering tells, and for the XRs at hand alone. What the text does
//! say is used, and every definition that fits it is activated: with the
//! group stated, all kinds of the group; with the kind stated, that kind in
//! every group. That is more than the package composes, and never less than
//! what its providers define. The largest group, `ec2.aws.m.upbound.io`, has
//! 104: activating 97 of them took 14 s and 0.5 GB of the API server's
//! memory on a kind cluster.
//! Expressions that name the XR itself (`{{ $xr.kind }}`, how a template
//! states the XR's status) stand for the package's own kind. When neither
//! group nor kind is stated, or the group is one of XRs, so that a whole
//! package is not known, [`install`] stops before it touches the cluster and
//! names the line.
//!
//! These definitions are taken from the cluster, by name. A wildcard
//! (`*.ec2.aws.m.upbound.io`) would activate the same ones: a policy matches
//! names with `filepath.Match` (Crossplane 2.5.0
//! `apis/apiextensions/v1alpha1/mrd_policy_types.go:32`). But it would not
//! say what to wait for. All of a provider's definitions exist once it is
//! `Healthy` (`internal/controller/pkg/revision/reconciler.go:671-710`).
//!
//! A package is installed from source without building it: its Composition
//! is given the package's templates inline, for the stock
//! function-go-templating, by the same `verify::render::pipeline` the
//! offline plan check renders with. So the cluster and the plan check run
//! one composition, and no image is built or pushed. What this does not
//! exercise is the package as `up project build` would publish it.
//!
//! [`start`] is the only thing that lets a provider reach AWS: it creates a
//! Secret from the credentials file, one `ProviderConfig` per account, and
//! sets the AWS providers' replicas to 1. [`stop`] sets them back to 0.
//! The Kubernetes and Helm providers are never started: what the packages
//! compose for them (provider configs for the EKS clusters, Helm releases)
//! would write to live clusters, which no CloudTrail query would show.
//!
//! # Credentials
//! The provider configs the Foundation composes cannot be used for a
//! read-only check, so [`start`] writes its own under the same names:
//! - the Foundation's assume the role its `memberAccountsProviderConfigs`
//!   names, by default `OrganizationAccountAccessRole`, an administrator
//!   role, starting from the `credentials` stated there, by default
//!   `{source: PodIdentity}`, which a kind cluster has not
//!   (`foundation/functions/render/400-account-providerconfigs.yaml.gotmpl:50-52`,
//!   `000-state-init.yaml.gotmpl:146`). A scan never states `credentials`,
//!   because nothing in AWS says where the control plane will run;
//! - the provider's assume-role chain takes a role ARN, an external id and
//!   session tags, and no session policy (provider-upjet-aws v2.11.0
//!   `apis/namespaced/v1beta1/types.go:53-74`,
//!   `internal/clients/provider_config.go:632-645`), so a session it assumes
//!   has all the role's permissions.
//!
//! What it writes instead, per account, from an AWS credentials file (INI):
//! - a section named after the account id (`[222222222222]`) holds
//!   credentials for that account as they are, session token included (the
//!   provider reads `aws_session_token`, `provider_config.go:307`). This is
//!   how a session capped by a session policy is handed over: whoever makes
//!   the file runs `sts assume-role --policy-arns ...ReadOnlyAccess`;
//! - otherwise `[default]` and an assume-role chain into `--member-role` in
//!   that account, for a role that is itself read-only;
//! - `[default]` alone is the Foundation's own provider config, the
//!   management account's. A file without `[default]` is a run without the
//!   management account: that provider config is not written, no role can be
//!   assumed from it, and the cluster check reports every resource that
//!   names a provider config that is not there as not checked. No provider
//!   has credentials to offer AWS for those.
//!
//! The file's values are never printed or logged, and reach the cluster only
//! as the Secret's data on kubectl's standard input.
//!
//! # Assumptions
//! - Provider versions are pinned here: the AWS family at the version the
//!   plan check's identity and reference tables were read from.
//! - A template writes a managed resource's `apiVersion:` and `kind:` on
//!   lines next to each other, and not indented where either is an
//!   expression. A kind written any other way is not activated, and the XR
//!   that composes it reports the missing kind.

use super::kube::{Cluster, Unread};
use super::mutations::{record_start, AccessKey, Started};
use super::ScanOutput;
use crate::commands::scan::verify::packages::{
    group_of, is_expression, read_yaml, Package, Packages,
};
use crate::commands::scan::verify::render::pipeline;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};

/// The version `verify::identity::SOURCE` and `verify::references::SOURCE` name.
pub const AWS_PROVIDER_VERSION: &str = "v2.11.0";
const AWS_FAMILY: &str = "xpkg.crossplane.io/crossplane-contrib/provider-family-aws";
/// Providers outside the AWS family the packages depend on.
const OTHER_PROVIDERS: &[(&str, &str)] = &[
    (
        "xpkg.crossplane.io/crossplane-contrib/provider-kubernetes",
        "v1.5.0",
    ),
    (
        "xpkg.crossplane.io/crossplane-contrib/provider-helm",
        "v1.6.0",
    ),
];
/// Runtime config of the AWS providers: `replicas` is the switch.
pub const AWS_RUNTIME: &str = "hops-scan-check-aws";
/// Runtime config of every other provider: never started.
const STOPPED_RUNTIME: &str = "hops-scan-check-stopped";
/// Runtime config of the composition functions.
const FUNCTION_RUNTIME: &str = "hops-scan-check-functions";
/// The largest request a function accepts, in MB. Crossplane sends a
/// function every resource its XR composes, as observed and as desired so
/// far: measured on a kind cluster, about 4.4 kB for each resource nothing
/// has observed yet. At the functions' default of 4 MB an XR that composes
/// some 950 resources can no longer be reconciled at all ("grpc: received
/// message larger than max"): 800 account assignments in one Identity
/// Center composed, 1,000 did not. A real one is checked here all the same.
///
/// What this cannot raise is the 4 MiB Crossplane itself accepts back from
/// a function, for which Crossplane 2.5 has no flag. The answer holds every
/// desired resource, about 1.25 kB for an account assignment: 3,250 composed
/// with this limit raised and 3,500 did not (4,402,826 bytes). Such an XR
/// shows in the cluster check as not Synced, with that message.
const FUNCTION_MESSAGE_MB: u32 = 256;
const ACTIVATION: &str = "hops-scan-check";
pub const SECRET: &str = "hops-scan-check-aws";
const MRD_API_VERSION: &str = "apiextensions.crossplane.io/v1alpha1";
const POLL: Duration = Duration::from_secs(5);

fn is_aws_provider(package: &str) -> bool {
    package == AWS_FAMILY
        || package
            .rsplit('/')
            .next()
            .is_some_and(|name| name.starts_with("provider-aws-"))
}

/// The pinned version of a provider package, or `None` for one this check
/// has no pin for.
pub fn provider_version(package: &str) -> Option<&'static str> {
    if is_aws_provider(package) {
        return Some(AWS_PROVIDER_VERSION);
    }
    OTHER_PROVIDERS
        .iter()
        .find(|(known, _)| *known == package)
        .map(|(_, version)| *version)
}

/// The provider packages a Hops package depends on, from its `upbound.yaml`.
pub fn provider_dependencies(project: &Value) -> Vec<String> {
    project["spec"]["dependsOn"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|dependency| dependency["kind"] == "Provider")
        .filter_map(|dependency| dependency["package"].as_str().map(str::to_string))
        .collect()
}

/// A provider these packages need, as this check installs it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinnedProvider {
    /// The version this check installs. `None`: it has no pin for it.
    pub version: Option<&'static str>,
    /// The package directories whose `upbound.yaml` names it.
    pub wanted_by: Vec<String>,
    /// The versions those files ask for (`>=v2`), as written.
    pub constraints: BTreeSet<String>,
}

/// The providers the packages depend on, by package: what [`install`] puts
/// into the check cluster, and what a scan's README says a control plane
/// needs. The AWS family provider is always among them: every AWS provider
/// needs it, and no `upbound.yaml` names it.
pub fn providers(needed: &[&Package]) -> Result<BTreeMap<String, PinnedProvider>, String> {
    let mut providers = BTreeMap::from([(
        AWS_FAMILY.to_string(),
        PinnedProvider {
            version: Some(AWS_PROVIDER_VERSION),
            ..PinnedProvider::default()
        },
    )]);
    for package in needed {
        let project = read_yaml(&package.root.join("upbound.yaml"))?;
        for name in provider_dependencies(&project) {
            let constraint = project["spec"]["dependsOn"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|dependency| {
                    dependency["kind"] == "Provider" && dependency["package"] == name.as_str()
                })
                .and_then(|dependency| dependency["version"].as_str());
            let provider = providers.entry(name.clone()).or_default();
            provider.version = provider_version(&name);
            let wanted_by = package.root.display().to_string();
            if !provider.wanted_by.contains(&wanted_by) {
                provider.wanted_by.push(wanted_by);
            }
            provider.constraints.extend(constraint.map(str::to_string));
        }
    }
    Ok(providers)
}

/// The kinds the templates of some packages write.
#[derive(Debug, Default, PartialEq)]
pub struct Kinds {
    /// `(apiVersion, kind)`, both stated.
    pub stated: BTreeSet<(String, String)>,
    /// Managed resource kinds of which only a part is stated: `(group, kind)`.
    pub partly: BTreeSet<(Option<String>, Option<String>)>,
    /// What cannot be told from the text at all, by file and line.
    pub unknown: Vec<String>,
}

fn is_managed(group: &str) -> bool {
    group.ends_with(".m.upbound.io") || group.ends_with(".m.crossplane.io")
}

/// The packages the XRs of a scan need: the ones that define their kinds,
/// and the ones that define the XRs those compose, to any depth. Also every
/// kind their templates write.
pub fn needed<'p>(
    packages: &'p Packages,
    manifests: &[(String, Value)],
) -> Result<(Vec<&'p Package>, Kinds), String> {
    let mut found: Vec<&Package> = Vec::new();
    let mut kinds = Kinds::default();
    let mut queue: Vec<Value> = manifests
        .iter()
        .map(|(_, manifest)| manifest.clone())
        .collect();
    while let Some(resource) = queue.pop() {
        let Some(package) = packages.find(&resource)? else {
            // A root nobody defines cannot be applied; a composed kind
            // nobody defines is a managed resource.
            if manifests.iter().any(|(_, manifest)| *manifest == resource) {
                return Err(format!(
                    "no package defines {} of {}",
                    resource["kind"], resource["apiVersion"]
                ));
            }
            continue;
        };
        if found
            .iter()
            .any(|known| known.root == package.root && known.kind == package.kind)
        {
            continue;
        }
        found.push(package);
        for written in package.written()? {
            let api_version = written.api_version;
            match (written.group, written.kind) {
                (Some(group), Some(kind)) => {
                    // A package is found by the group alone.
                    queue.push(json!({ "apiVersion": format!("{group}/"), "kind": kind }));
                    if !is_expression(&api_version) {
                        kinds.stated.insert((api_version, kind));
                    } else if is_managed(&group) {
                        kinds.partly.insert((Some(group), Some(kind)));
                    }
                }
                // Something a composed resource refers to, not one of them.
                _ if !written.root => {}
                (Some(group), None) if packages.has_group(&group) => {
                    kinds.unknown.push(format!("{} writes a kind of {group} as a template expression: which package defines it is not known", written.at));
                }
                (Some(group), None) => {
                    if is_managed(&group) {
                        kinds.partly.insert((Some(group), None));
                    }
                }
                (None, Some(kind)) => {
                    queue.extend(
                        packages.groups_of(&kind).map(
                            |group| json!({ "apiVersion": format!("{group}/"), "kind": kind }),
                        ),
                    );
                    kinds.partly.insert((None, Some(kind)));
                }
                (None, None) => {
                    kinds.unknown.push(format!(
                        "{} writes both the apiVersion and the kind as template expressions",
                        written.at
                    ));
                }
            }
        }
    }
    found.sort_by(|a, b| a.kind.cmp(&b.kind));
    Ok((found, kinds))
}

fn object_name(package: &str) -> String {
    // `<org>-<package>`, the name every Hops install gives a package object.
    let mut parts = package.rsplit('/');
    let (name, org) = (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    );
    format!("{org}-{name}")
}

fn runtime(name: &str, replicas: u64, args: &[&str]) -> Value {
    json!({
        "apiVersion": "pkg.crossplane.io/v1beta1",
        "kind": "DeploymentRuntimeConfig",
        "metadata": { "name": name },
        "spec": { "deploymentTemplate": { "spec": {
            "replicas": replicas,
            "selector": {},
            "template": { "spec": { "containers": [{ "name": "package-runtime", "args": args }] } },
        } } },
    })
}

/// `--debug`: the only trace a provider leaves of a difference it computed
/// for an observe-only resource is a debug line (see `check`).
fn aws_runtime(replicas: u64) -> Value {
    runtime(AWS_RUNTIME, replicas, &["--debug"])
}

pub fn provider(package: &str, version: &str) -> Value {
    json!({
        "apiVersion": "pkg.crossplane.io/v1",
        "kind": "Provider",
        "metadata": { "name": object_name(package) },
        "spec": {
            "package": format!("{package}:{version}"),
            // Nothing is installed that is not named here, with a stopped runtime.
            "skipDependencyResolution": true,
            "runtimeConfigRef": {
                "apiVersion": "pkg.crossplane.io/v1beta1",
                "kind": "DeploymentRuntimeConfig",
                "name": if is_aws_provider(package) { AWS_RUNTIME } else { STOPPED_RUNTIME },
            },
        },
    })
}

/// The names of the definitions to activate: those of the kinds the
/// packages write, and those that may be one of the kinds they write in
/// part. `definitions` is every `ManagedResourceDefinition`.
pub fn activations(definitions: &[Value], kinds: &Kinds) -> Vec<String> {
    let wanted: BTreeSet<(&str, &str)> = kinds
        .stated
        .iter()
        .map(|(api_version, kind)| (group_of(api_version), kind.as_str()))
        .collect();
    let mut names: Vec<String> = definitions
        .iter()
        .filter(|definition| {
            wanted.contains(&group_kind(definition)) || fits(definition, &kinds.partly)
        })
        .filter_map(|definition| definition["metadata"]["name"].as_str().map(str::to_string))
        .collect();
    names.sort();
    names
}

fn group_kind(definition: &Value) -> (&str, &str) {
    let spec = &definition["spec"];
    (
        spec["group"].as_str().unwrap_or_default(),
        spec["names"]["kind"].as_str().unwrap_or_default(),
    )
}

/// True when `definition` may be one of the kinds of which `partly` has a
/// part. Never a cluster-scoped one: an XR in a namespace composes none.
fn fits(definition: &Value, partly: &BTreeSet<(Option<String>, Option<String>)>) -> bool {
    let (group, kind) = group_kind(definition);
    let is = |part: &Option<String>, value: &str| part.as_deref().is_none_or(|part| part == value);
    is_managed(group)
        && partly
            .iter()
            .any(|(part_group, part_kind)| is(part_group, group) && is(part_kind, kind))
}

/// The definitions that fit `partly` whose CRD is not served yet.
fn not_established(
    definitions: &[Value],
    partly: &BTreeSet<(Option<String>, Option<String>)>,
) -> Vec<String> {
    definitions
        .iter()
        .filter(|definition| fits(definition, partly) && !is_true(definition, "Established"))
        .filter_map(|definition| definition["metadata"]["name"].as_str().map(str::to_string))
        .collect()
}

fn is_true(object: &Value, condition: &str) -> bool {
    object["status"]["conditions"]
        .as_array()
        .is_some_and(|conditions| {
            conditions
                .iter()
                .any(|found| found["type"] == condition && found["status"] == "True")
        })
}

/// Polls `ready` until it says nothing is missing, or fails naming what is.
fn wait(
    what: &str,
    timeout: Duration,
    mut missing: impl FnMut() -> Result<Vec<String>, String>,
) -> Result<(), String> {
    let started = Instant::now();
    loop {
        let left = missing()?;
        if left.is_empty() {
            return Ok(());
        }
        if started.elapsed() > timeout {
            return Err(format!(
                "timed out after {}s waiting for {what}: {}",
                timeout.as_secs(),
                left.join(", ")
            ));
        }
        log::info!("Waiting for {what}: {} left", left.len());
        sleep(POLL);
    }
}

fn not_true(
    cluster: &dyn Cluster,
    api_version: &str,
    kind: &str,
    names: &[String],
    condition: &str,
) -> Result<Vec<String>, String> {
    let objects = cluster.list(api_version, kind, None)?;
    Ok(names
        .iter()
        .filter(|name| {
            !objects.iter().any(|object| {
                object["metadata"]["name"] == name.as_str() && is_true(object, condition)
            })
        })
        .cloned()
        .collect())
}

/// Kinds of `kinds` the API server does not serve yet. One that could not be
/// asked about is an error: waiting longer would not name what is wrong.
fn not_served(
    cluster: &dyn Cluster,
    kinds: &BTreeSet<(String, String)>,
) -> Result<Vec<String>, String> {
    let mut left = Vec::new();
    for (api_version, kind) in kinds {
        match cluster.list(api_version, kind, None) {
            Ok(_) => {}
            Err(Unread::NotServed(_)) => left.push(format!("{kind}.{}", group_of(api_version))),
            Err(Unread::Failed(error)) => return Err(error),
        }
    }
    Ok(left)
}

/// Pods of provider controllers, by the label the package manager gives them.
pub fn provider_pods(cluster: &dyn Cluster) -> Result<Vec<String>, String> {
    let mut running: Vec<String> = cluster
        .list("v1", "Pod", None)?
        .iter()
        .filter(|pod| pod["metadata"]["labels"]["pkg.crossplane.io/provider"].is_string())
        .filter(|pod| matches!(pod["status"]["phase"].as_str(), Some("Running" | "Pending")))
        .map(|pod| {
            pod["metadata"]["name"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        })
        .collect();
    running.sort();
    Ok(running)
}

pub fn install(
    cluster: &dyn Cluster,
    packages: &Packages,
    scan: &ScanOutput,
) -> Result<(), String> {
    let (needed, mut kinds) = needed(packages, &scan.manifests)?;
    if !kinds.unknown.is_empty() {
        return Err(format!(
            "cannot tell what to install: {}",
            kinds.unknown.join("; ")
        ));
    }
    log::info!(
        "Installing {} packages: {}",
        needed.len(),
        needed
            .iter()
            .map(|package| package.kind.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );

    let mut providers = BTreeMap::new();
    for (provider, pinned) in self::providers(&needed)? {
        let version = pinned.version.ok_or_else(|| {
            format!(
                "{} depends on provider {provider}, which this check has no pinned version for",
                pinned.wanted_by.join(", ")
            )
        })?;
        providers.insert(provider, version);
    }
    let mut functions: BTreeMap<String, Value> = BTreeMap::new();
    let mut compositions = Vec::new();
    for package in &needed {
        let (composition, needs) = pipeline(package)?;
        for function in needs {
            functions.insert(
                function["metadata"]["name"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                function,
            );
        }
        compositions.push(composition);
    }

    // Stopped before any provider exists, so none ever starts.
    cluster.apply(&aws_runtime(0))?;
    cluster.apply(&runtime(STOPPED_RUNTIME, 0, &[]))?;
    let message_size = format!("--max-recv-message-size={FUNCTION_MESSAGE_MB}");
    cluster.apply(&runtime(FUNCTION_RUNTIME, 1, &[message_size.as_str()]))?;
    for function in functions.values_mut() {
        function["spec"]["runtimeConfigRef"] = json!({
            "apiVersion": "pkg.crossplane.io/v1beta1",
            "kind": "DeploymentRuntimeConfig",
            "name": FUNCTION_RUNTIME,
        });
        cluster.apply(function)?;
    }
    let names: Vec<String> = providers
        .keys()
        .map(|package| object_name(package))
        .collect();
    for (package, version) in &providers {
        cluster.apply(&provider(package, version))?;
    }
    log::info!("Installed {} providers at {AWS_PROVIDER_VERSION} (AWS) with stopped controllers; waiting for their definitions", names.len());
    wait("providers to install", Duration::from_secs(900), || {
        not_true(
            cluster,
            "pkg.crossplane.io/v1",
            "Provider",
            &names,
            "Installed",
        )
    })?;

    // Only the kinds the packages write are activated: these providers
    // define several hundred, and each one activated is a CRD to serve.
    kinds
        .stated
        .retain(|(api_version, _)| is_managed(group_of(api_version)));
    // A provider's definitions appear as its package is unpacked, some time
    // after it reports itself installed: the policy is written again each
    // time more of them are there, until every kind is served. A kind with
    // no definition to activate (its provider installs plain CRDs) is
    // served already; one that never appears is named when this gives up.
    let mut activated: Vec<String> = Vec::new();
    let mut written_once = false;
    wait(
        "managed resource kinds to be served",
        Duration::from_secs(900),
        || {
            // For a kind stated in part, the definitions that fit are known only
            // when all are there. Read before them: healthy now, complete then.
            let mut left = match kinds.partly.is_empty() {
                true => Vec::new(),
                false => not_true(
                    cluster,
                    "pkg.crossplane.io/v1",
                    "Provider",
                    &names,
                    "Healthy",
                )?,
            };
            let definitions = cluster.list(MRD_API_VERSION, "ManagedResourceDefinition", None)?;
            let activate = activations(&definitions, &kinds);
            // No definition may be there yet on the first read, and the policy's
            // schema refuses an empty list: wait for the first one.
            if !activate.is_empty() && (activate != activated || !written_once) {
                cluster.apply(&json!({
                    "apiVersion": MRD_API_VERSION,
                    "kind": "ManagedResourceActivationPolicy",
                    "metadata": { "name": ACTIVATION },
                    "spec": { "activate": activate },
                }))?;
                log::info!(
                    "Activated {} of {} managed resource definitions",
                    activate.len(),
                    definitions.len()
                );
                activated = activate;
                written_once = true;
            }
            left.extend(not_established(&definitions, &kinds.partly));
            left.extend(not_served(cluster, &kinds.stated)?);
            Ok(left)
        },
    )?;

    let mut xr_kinds = BTreeSet::new();
    for package in &needed {
        let definition = read_yaml(&package.xrd)?;
        for version in definition["spec"]["versions"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if let Some(version) = version["name"].as_str() {
                xr_kinds.insert((format!("{}/{version}", package.group), package.kind.clone()));
            }
        }
        cluster.apply(&definition)?;
    }
    wait("XR kinds to be served", Duration::from_secs(300), || {
        not_served(cluster, &xr_kinds)
    })?;
    for composition in &compositions {
        cluster.apply(composition)?;
    }
    let function_names: Vec<String> = functions.keys().cloned().collect();
    wait("functions to be healthy", Duration::from_secs(600), || {
        not_true(
            cluster,
            "pkg.crossplane.io/v1",
            "Function",
            &function_names,
            "Healthy",
        )
    })?;

    let running = provider_pods(cluster)?;
    if !running.is_empty() {
        return Err(format!(
            "provider controllers are running, and none should be: {}",
            running.join(", ")
        ));
    }
    log::info!("No provider controller is running: nothing in this cluster can reach AWS until `hops scan check start`");
    Ok(())
}

/// One section of an AWS credentials file, by name, with only the keys a
/// provider reads. Values are kept as written and never shown.
pub fn credential_sections(text: &str) -> Result<BTreeMap<String, String>, String> {
    const KEYS: [&str; 3] = [
        "aws_access_key_id",
        "aws_secret_access_key",
        "aws_session_token",
    ];
    let mut sections: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut current: Option<String> = None;
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            let name = name.trim().to_string();
            sections.entry(name.clone()).or_default();
            current = Some(name);
            continue;
        }
        // The line itself may be a secret: say where, not what.
        let (Some(section), Some((key, value))) = (&current, line.split_once('=')) else {
            return Err(format!(
                "line {} of the credentials file is neither a [section] nor key = value",
                number + 1
            ));
        };
        let key = key.trim().to_lowercase();
        if KEYS.contains(&key.as_str()) {
            sections
                .entry(section.clone())
                .or_default()
                .push((key, value.trim().to_string()));
        }
    }
    let mut found = BTreeMap::new();
    for (name, pairs) in sections {
        for required in &KEYS[..2] {
            if !pairs.iter().any(|(key, _)| key == required) {
                return Err(format!(
                    "section [{name}] of the credentials file has no {required}"
                ));
            }
        }
        let body: String = pairs
            .iter()
            .map(|(key, value)| format!("{key} = {value}\n"))
            .collect();
        // Every key of the Secret is a file of its own, read as `[default]`.
        found.insert(name, format!("[default]\n{body}"));
    }
    Ok(found)
}

/// The namespaced `ProviderConfig` and the `ClusterProviderConfig` of the AWS providers.
pub const AWS_CONFIG_API_VERSION: &str = "aws.m.upbound.io/v1beta1";

fn provider_config(name: &str, namespace: &str, key: &str, role_arn: Option<String>) -> Value {
    let mut config = json!({
        "apiVersion": AWS_CONFIG_API_VERSION,
        "kind": "ProviderConfig",
        "metadata": { "name": name, "namespace": namespace },
        "spec": { "credentials": {
            "source": "Secret",
            "secretRef": { "name": SECRET, "namespace": namespace, "key": key },
        } },
    });
    if let Some(role_arn) = role_arn {
        config["spec"]["assumeRoleChain"] = json!([{ "roleARN": role_arn }]);
    }
    config
}

/// What [`start`] puts into the cluster before a provider runs, and the
/// provider configs the scan's XRs name that it could not write.
pub struct Access {
    pub objects: Vec<Value>,
    /// Provider configs of the account the scan ran in, not written because
    /// the file has no `[default]`.
    pub without_default: Vec<String>,
    pub unreachable: Vec<String>,
    /// Namespace and name of each provider config that is not written. One
    /// left by an earlier run must go: it would stand for credentials this
    /// run does not have.
    pub absent: Vec<(String, String)>,
    /// Provider configs whose session has whatever the assumed role allows.
    pub by_role: Vec<String>,
    /// The accounts a provider config was written for, by id, each with
    /// how the providers reach it. The mutation check reports it.
    pub accounts: BTreeMap<String, String>,
}

/// The Secret and the provider configs for a scan's XRs. `sections` is
/// [`credential_sections`] of the credentials file.
pub fn access(
    scan: &ScanOutput,
    sections: &BTreeMap<String, String>,
    member_role: Option<&str>,
) -> Result<Access, String> {
    if sections.is_empty() {
        return Err("the credentials file has no section with credentials in it".to_string());
    }
    // Without it, the account the scan ran in is not read, and there is
    // nothing to assume a member's role from.
    let has_default = sections.contains_key("default");
    let foundation = scan
        .manifests
        .iter()
        .map(|(_, manifest)| manifest)
        .find(|manifest| manifest["kind"] == "Foundation");
    let partition = scan
        .inventory
        .caller
        .arn
        .split(':')
        .nth(1)
        .filter(|partition| !partition.is_empty())
        .unwrap_or("aws");
    // Account id by the name its provider config has.
    let mut members: BTreeMap<String, String> = BTreeMap::new();
    for account in foundation
        .and_then(|foundation| foundation["spec"]["accounts"].as_array())
        .into_iter()
        .flatten()
    {
        if let (Some(name), Some(id)) = (account["name"].as_str(), account["externalName"].as_str())
        {
            members.insert(name.to_string(), id.to_string());
        }
    }
    // Every provider config a generated XR names, by namespace.
    let mut wanted: BTreeSet<(String, String)> = BTreeSet::new();
    for (_, manifest) in &scan.manifests {
        let namespace = manifest["metadata"]["namespace"]
            .as_str()
            .unwrap_or("default")
            .to_string();
        if let Some(name) = manifest["spec"]["providerConfigRef"]["name"].as_str() {
            wanted.insert((namespace.clone(), name.to_string()));
        }
        if manifest["kind"] == "Foundation" {
            // The Foundation's XRs use its members' provider configs.
            wanted.extend(members.keys().map(|name| (namespace.clone(), name.clone())));
        }
    }
    let own =
        foundation.and_then(|foundation| foundation["spec"]["providerConfigRef"]["name"].as_str());
    let mut result = Access {
        objects: Vec::new(),
        without_default: Vec::new(),
        unreachable: Vec::new(),
        absent: Vec::new(),
        by_role: Vec::new(),
        accounts: BTreeMap::new(),
    };
    let mut namespaces = BTreeSet::new();
    for (namespace, name) in wanted {
        let config = match members.get(&name).filter(|_| Some(name.as_str()) != own) {
            None if has_default => {
                // Not a member's: the account the scan ran in.
                result.accounts.insert(
                    scan.inventory.caller.account.clone(),
                    "its own credentials, [default]".to_string(),
                );
                provider_config(&name, &namespace, "default", None)
            }
            None => {
                result.absent.push((namespace, name.clone()));
                result.without_default.push(name);
                continue;
            }
            Some(id) if sections.contains_key(id) => {
                result
                    .accounts
                    .insert(id.clone(), format!("its own credentials, [{id}]"));
                provider_config(&name, &namespace, id, None)
            }
            Some(id) => match member_role.filter(|_| has_default) {
                Some(role) => {
                    result
                        .accounts
                        .insert(id.clone(), format!("role `{role}`, assumed from [default]"));
                    result.by_role.push(format!("{name} ({id})"));
                    provider_config(
                        &name,
                        &namespace,
                        "default",
                        Some(format!("arn:{partition}:iam::{id}:role/{role}")),
                    )
                }
                None => {
                    result.unreachable.push(format!("{name} ({id})"));
                    result.absent.push((namespace, name));
                    continue;
                }
            },
        };
        result.objects.push(config);
        namespaces.insert(namespace);
    }
    for namespace in namespaces {
        // First: the provider configs name it.
        result.objects.insert(
            0,
            json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": { "name": SECRET, "namespace": namespace },
                "type": "Opaque",
                "stringData": sections,
            }),
        );
    }
    Ok(result)
}

/// The AWS providers whose controllers are not yet as `replicas` wants
/// them: started and ready, or stopped with no pod left.
///
/// The package manager names a provider's Deployment after its revision
/// and selects its pods by the provider's name. It keeps a provider that
/// has no activated managed resource definition scaled to zero itself
/// (`RuntimeActive` is False on its revision): such a provider has nothing
/// to run, and is not waited for.
pub fn not_scaled(
    providers: &[Value],
    revisions: &[Value],
    deployments: &[Value],
    replicas: u64,
) -> Vec<String> {
    let dormant = |provider: &str| {
        revisions
            .iter()
            .filter(|revision| {
                revision["metadata"]["labels"]["pkg.crossplane.io/package"] == provider
            })
            .any(|revision| {
                let conditions = revision["status"]["conditions"].as_array();
                conditions.is_some_and(|conditions| {
                    conditions
                        .iter()
                        .any(|found| found["type"] == "RuntimeActive" && found["status"] == "False")
                })
            })
    };
    providers
        .iter()
        .filter(|provider| provider["spec"]["runtimeConfigRef"]["name"] == AWS_RUNTIME)
        .filter_map(|provider| provider["metadata"]["name"].as_str())
        .filter(|name| {
            let count =
                |deployment: &Value, key: &str| deployment["status"][key].as_u64().unwrap_or(0);
            let own: Vec<&Value> = deployments
                .iter()
                .filter(|deployment| {
                    deployment["spec"]["selector"]["matchLabels"]["pkg.crossplane.io/provider"]
                        == *name
                })
                .collect();
            let as_wanted = !own.is_empty()
                && own.iter().all(|deployment| {
                    count(deployment, "replicas") == replicas
                        && count(deployment, "readyReplicas") == replicas
                });
            match replicas {
                0 => !own.is_empty() && !as_wanted,
                _ => !as_wanted && !dormant(name),
            }
        })
        .map(str::to_string)
        .collect()
}

fn set_replicas(cluster: &dyn Cluster, replicas: u64) -> Result<(), String> {
    cluster.apply(&aws_runtime(replicas))?;
    // A first start pulls an image of some 240 MB for each provider, one
    // after the other: about twenty minutes for twelve.
    wait(
        "the AWS provider controllers",
        Duration::from_secs(45 * 60),
        || {
            Ok(not_scaled(
                &cluster.list("pkg.crossplane.io/v1", "Provider", None)?,
                &cluster.list("pkg.crossplane.io/v1", "ProviderRevision", None)?,
                &cluster.list("apps/v1", "Deployment", Some("crossplane-system"))?,
                replicas,
            ))
        },
    )
}

/// The access key id of each section of a credentials file, from
/// [`credential_sections`]. An id is not a secret; nothing else is taken.
pub fn access_key_ids(sections: &BTreeMap<String, String>) -> Vec<AccessKey> {
    sections
        .iter()
        .filter_map(|(section, body)| {
            let id = body
                .lines()
                .find_map(|line| line.strip_prefix("aws_access_key_id = "))?;
            Some(AccessKey {
                id: id.to_string(),
                given: format!("to `start` as [{section}]"),
            })
        })
        .collect()
}

/// The sections whose keys do not expire: they have no session token.
fn lasting(sections: &BTreeMap<String, String>) -> Vec<&str> {
    let token = |body: &str| {
        body.lines().any(|line| {
            line.strip_prefix("aws_session_token = ")
                .is_some_and(|token| !token.is_empty())
        })
    };
    sections
        .iter()
        .filter(|(_, body)| !token(body))
        .map(|(section, _)| section.as_str())
        .collect()
}

/// `starts` is where what the providers were given is recorded for the
/// mutation check (never a secret); `now` is in seconds since 1970.
pub fn start(
    cluster: &dyn Cluster,
    scan: &ScanOutput,
    credentials: &Path,
    member_role: Option<&str>,
    starts: &Path,
    now: u64,
) -> Result<(), String> {
    // The error names the file, never what is in it.
    let text = fs::read_to_string(credentials).map_err(|error| {
        format!(
            "cannot read the credentials file {}: {error}",
            credentials.display()
        )
    })?;
    let sections = credential_sections(&text)?;
    let access = access(scan, &sections, member_role)?;
    if !access
        .objects
        .iter()
        .any(|object| object["kind"] == "ProviderConfig")
    {
        return Err("the credentials file has credentials for none of the accounts the scan's XRs use; nothing to start".to_string());
    }
    // What an earlier `start` left must not outlive it: a provider config
    // this run has no credentials for, and keys of the Secret this file
    // does not have (a Secret that is applied keeps the keys it had).
    // A provider config in use is only marked for deletion, and stays so
    // for as long as a managed resource names it: the check reads one that
    // is going as gone, and it cannot be written again.
    let going: Vec<String> = cluster
        .list(AWS_CONFIG_API_VERSION, "ProviderConfig", None)?
        .iter()
        .filter(|config| !config["metadata"]["deletionTimestamp"].is_null())
        .filter(|config| {
            access.objects.iter().any(|object| {
                object["kind"] == "ProviderConfig"
                    && object["metadata"]["name"] == config["metadata"]["name"]
                    && object["metadata"]["namespace"] == config["metadata"]["namespace"]
            })
        })
        .filter_map(|config| config["metadata"]["name"].as_str().map(str::to_string))
        .collect();
    if !going.is_empty() {
        return Err(format!(
            "provider configs {} are being deleted: an earlier start had no credentials for them, and removed them. Run this one in a new cluster (scan-check.sh down, then up)",
            going.join(", ")
        ));
    }
    // A cluster that cannot be deleted (Docker went away) keeps the Secret.
    let lasting = lasting(&sections);
    if !lasting.is_empty() {
        log::warn!(
            "The credentials in these sections have no session token, so they do not expire, in this cluster or anywhere: {}. Use credentials of a session",
            lasting.join(", ")
        );
    }
    // Whatever fails from here on, the Secret may be in the cluster (a write
    // that was not answered may still have been made) and, at the end, the
    // providers may be running.
    write_access(cluster, &access)
        .and_then(|()| run_providers(cluster, &access, &sections, member_role, starts, now))
        .map_err(|error| format!("{error}\nThe credentials Secret may be in the cluster and the providers may be running: run `hops scan check stop`, or delete the cluster"))
}

fn write_access(cluster: &dyn Cluster, access: &Access) -> Result<(), String> {
    for (namespace, name) in &access.absent {
        cluster.delete(AWS_CONFIG_API_VERSION, "ProviderConfig", namespace, name)?;
    }
    for secret in access
        .objects
        .iter()
        .filter(|object| object["kind"] == "Secret")
    {
        cluster.delete(
            "v1",
            "Secret",
            secret["metadata"]["namespace"].as_str().unwrap_or_default(),
            SECRET,
        )?;
    }
    for object in &access.objects {
        cluster.apply(object).map_err(|error| {
            format!(
                "could not apply {} {}: {error}",
                object["kind"].as_str().unwrap_or_default(),
                object["metadata"]["name"].as_str().unwrap_or_default()
            )
        })?;
    }
    log::info!(
        "Wrote the credentials Secret and {} provider configs",
        access
            .objects
            .iter()
            .filter(|object| object["kind"] == "ProviderConfig")
            .count()
    );
    Ok(())
}

fn run_providers(
    cluster: &dyn Cluster,
    access: &Access,
    sections: &BTreeMap<String, String>,
    member_role: Option<&str>,
    starts: &Path,
    now: u64,
) -> Result<(), String> {
    if !access.by_role.is_empty() {
        log::warn!(
            "These accounts are reached by assuming a role, with everything that role allows; they are read-only only if the role is: {}",
            access.by_role.join(", ")
        );
    }
    if !access.without_default.is_empty() {
        log::warn!(
            "The credentials file has no [default] section: this run is without the management account. Not written, and their resources will be reported as not checked: provider configs {}",
            access.without_default.join(", ")
        );
    }
    if !access.unreachable.is_empty() {
        log::warn!(
            "No credentials for these accounts (no section named after the account id, and no --member-role with a [default] to assume it from); their resources will be reported as not checked: {}",
            access.unreachable.join(", ")
        );
    }
    // Before a provider runs: the mutation check must know these whatever
    // happens next.
    let roles = member_role
        .filter(|_| !access.by_role.is_empty())
        .map(str::to_string)
        .into_iter()
        .collect();
    record_start(
        starts,
        &Started {
            at: now,
            access_keys: access_key_ids(sections),
            accounts: access.accounts.clone(),
            roles,
        },
    )?;
    set_replicas(cluster, 1)?;
    log::info!(
        "The AWS provider controllers are running: {}",
        provider_pods(cluster)?.join(", ")
    );
    Ok(())
}

/// Stops the providers and takes the credentials back out of the cluster.
/// The Secret goes whether or not the providers stopped in time, and what is
/// reported is everything that did not work. `Ok` means both were read back
/// from the cluster: no provider pod, and no Secret of that name.
pub fn stop(cluster: &dyn Cluster) -> Result<(), String> {
    // A pod whose image was still being pulled goes only when the pull ends.
    let stopped = set_replicas(cluster, 0).and_then(|()| {
        wait("provider pods to stop", Duration::from_secs(900), || {
            provider_pods(cluster)
        })
    });
    let removed = remove_credentials(cluster);
    let failed: Vec<String> = [
        stopped
            .err()
            .map(|error| format!("the providers may still be running: {error}")),
        removed.err(),
    ]
    .into_iter()
    .flatten()
    .collect();
    if !failed.is_empty() {
        return Err(failed.join("\n"));
    }
    log::info!("No provider controller is running, and the credentials Secret is in no namespace");
    Ok(())
}

/// Deletes the Secret [`start`] wrote, from every namespace: `stop` is not
/// told which ones the scan used. Then looks for it: a delete that was asked
/// for is no proof (kubectl reports any 404 as done, and a finalizer keeps
/// the object), only not finding it is. So what is returned is what that
/// last read says; what went wrong before it is told as well.
fn remove_credentials(cluster: &dyn Cluster) -> Result<(), String> {
    let mut failed = Vec::new();
    match cluster.list("v1", "Namespace", None) {
        Err(error) => failed.push(format!("could not list the namespaces: {error}")),
        Ok(namespaces) => {
            for namespace in namespaces {
                let namespace = namespace["metadata"]["name"].as_str().unwrap_or_default();
                if let Err(error) = cluster.delete("v1", "Secret", namespace, SECRET) {
                    failed.push(format!(
                        "could not delete it in namespace {namespace}: {error}"
                    ));
                }
            }
        }
    }
    let found = match cluster.list("v1", "Secret", None) {
        Err(error) => format!("THE CREDENTIALS SECRET {SECRET} MAY STILL BE IN THE CLUSTER: could not look for it: {error}"),
        Ok(secrets) => {
            let left: Vec<&str> = secrets
                .iter()
                .filter(|secret| secret["metadata"]["name"] == SECRET)
                .map(|secret| secret["metadata"]["namespace"].as_str().unwrap_or_default())
                .collect();
            if left.is_empty() {
                for problem in failed {
                    log::warn!("Removing the credentials Secret: {problem}; it is in no namespace all the same");
                }
                return Ok(());
            }
            format!("THE CREDENTIALS SECRET {SECRET} IS STILL IN THE CLUSTER, in namespace {}", left.join(", "))
        }
    };
    failed.insert(0, found);
    Err(failed.join("; "))
}

#[cfg(test)]
mod tests {
    use super::super::kube::tests::{scripted, Asked, MemoryCluster, RESET};
    use super::super::kube::Kubectl;
    use super::*;
    use crate::commands::scan::verify::packages::tests::{temp_dir, write_package};
    use crate::commands::scan::verify::testing::demo;
    use std::rc::Rc;

    fn output() -> ScanOutput {
        let result = demo();
        ScanOutput {
            manifests: result
                .manifests
                .iter()
                .map(|manifest| (manifest.path.clone(), manifest.document.clone()))
                .collect(),
            inventory: serde_json::from_value(serde_json::to_value(&result.inventory).unwrap())
                .unwrap(),
            report: Value::Null,
        }
    }

    /// The kinds of a scan of one `Network`, whose package has `template`.
    /// A `Cluster` package is there too.
    fn kinds_of(template: &str) -> (Vec<String>, Kinds) {
        let dir = temp_dir();
        write_package(&dir, "network", "Network", template);
        write_package(
            &dir,
            "cluster",
            "Cluster",
            "---\napiVersion: eks.aws.m.upbound.io/v1beta1\nkind: Cluster\n",
        );
        let packages = Packages::discover(&dir).unwrap();
        let network = json!({ "apiVersion": "aws.hops.ops.com.ai/v1alpha1", "kind": "Network" });
        let (found, mut kinds) =
            needed(&packages, &[("networks/a.yaml".to_string(), network)]).unwrap();
        kinds
            .unknown
            .iter_mut()
            .for_each(|unknown| *unknown = unknown.replace(&dir.display().to_string(), ""));
        let found = found.iter().map(|package| package.kind.clone()).collect();
        fs::remove_dir_all(&dir).unwrap();
        (found, kinds)
    }

    fn stated(kinds: &[(&str, &str)]) -> BTreeSet<(String, String)> {
        kinds
            .iter()
            .map(|(api_version, kind)| (api_version.to_string(), kind.to_string()))
            .collect()
    }

    fn partly(
        kinds: &[(Option<&str>, Option<&str>)],
    ) -> BTreeSet<(Option<String>, Option<String>)> {
        kinds
            .iter()
            .map(|(group, kind)| (group.map(str::to_string), kind.map(str::to_string)))
            .collect()
    }

    /// `(name, established)` of a definition.
    fn definition(name: &str, kind: &str, established: bool) -> Value {
        let (_, group) = name.split_once('.').unwrap();
        json!({
            "metadata": { "name": name },
            "spec": { "group": group, "names": { "kind": kind } },
            "status": { "conditions": [{ "type": "Established", "status": if established { "True" } else { "False" } }] },
        })
    }

    fn definitions() -> Vec<Value> {
        vec![
            definition("vpcs.ec2.aws.m.upbound.io", "VPC", true),
            definition("vpcs.ec2.aws.upbound.io", "VPC", true),
            definition(
                "vpcendpointsubnetassociations.ec2.aws.m.upbound.io",
                "VPCEndpointSubnetAssociation",
                false,
            ),
            definition("policies.iam.aws.m.upbound.io", "Policy", true),
            definition("policies.organizations.aws.m.upbound.io", "Policy", false),
        ]
    }

    #[test]
    fn a_kind_both_parts_of_which_are_stated_is_activated_and_waited_for_by_name() {
        let template = "---\napiVersion: ec2.aws.m.upbound.io/v1beta1\nkind: VPC\nmetadata: {}\n---\n  kind: Usage\n  apiVersion: protection.crossplane.io/v1beta1\n---\nkind: \"Policy\" # by hand\napiVersion: 'iam.aws.m.upbound.io/v1beta1'\n---\nkind: List\n";
        let (found, kinds) = kinds_of(template);
        assert_eq!(found, ["Network"]);
        assert_eq!(
            kinds,
            Kinds {
                stated: stated(&[
                    ("ec2.aws.m.upbound.io/v1beta1", "VPC"),
                    ("iam.aws.m.upbound.io/v1beta1", "Policy"),
                    ("protection.crossplane.io/v1beta1", "Usage")
                ]),
                ..Kinds::default()
            }
        );
        // Not the other kinds of the group, the other `Policy`, or the cluster-scoped VPC.
        assert_eq!(
            activations(&definitions(), &kinds),
            ["policies.iam.aws.m.upbound.io", "vpcs.ec2.aws.m.upbound.io"]
        );
        assert_eq!(
            not_established(&definitions(), &kinds.partly),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_kind_written_as_an_expression_activates_what_the_rest_of_the_line_allows() {
        // As the network package writes the associations of a VPC endpoint,
        // and names them again in a `Usage`.
        let (found, kinds) = kinds_of(
            "---\napiVersion: ec2.aws.m.upbound.io/v1beta1\nkind: {{ $association.kind }}\n---\napiVersion: protection.crossplane.io/v1beta1\nkind: Usage\nspec:\n  of:\n    apiVersion: iam.aws.m.upbound.io/v1beta1\n    kind: {{ $association.parent.kind }}\n",
        );
        assert_eq!(found, ["Network"]);
        // The expression is nobody's kind: nothing waits for it by name.
        assert_eq!(
            kinds,
            Kinds {
                stated: stated(&[("protection.crossplane.io/v1beta1", "Usage")]),
                partly: partly(&[(Some("ec2.aws.m.upbound.io"), None)]),
                unknown: vec![],
            }
        );
        assert_eq!(
            activations(&definitions(), &kinds),
            [
                "vpcendpointsubnetassociations.ec2.aws.m.upbound.io",
                "vpcs.ec2.aws.m.upbound.io"
            ]
        );
        assert_eq!(
            not_established(&definitions(), &kinds.partly),
            ["vpcendpointsubnetassociations.ec2.aws.m.upbound.io"]
        );

        // The kind stated, and the group or only the version not.
        let (_, kinds) = kinds_of("---\napiVersion: {{ $group }}/v1beta1\nkind: Policy\n---\napiVersion: ec2.aws.m.upbound.io/{{ $version }}\nkind: VPC\n");
        assert_eq!(
            kinds,
            Kinds {
                partly: partly(&[
                    (None, Some("Policy")),
                    (Some("ec2.aws.m.upbound.io"), Some("VPC"))
                ]),
                ..Kinds::default()
            }
        );
        assert_eq!(
            activations(&definitions(), &kinds),
            [
                "policies.iam.aws.m.upbound.io",
                "policies.organizations.aws.m.upbound.io",
                "vpcs.ec2.aws.m.upbound.io"
            ]
        );
        assert_eq!(
            not_established(&definitions(), &kinds.partly),
            ["policies.organizations.aws.m.upbound.io"]
        );
        // An XR composed so brings in its package.
        let (found, _) = kinds_of("---\napiVersion: {{ $api }}\nkind: Cluster\n");
        assert_eq!(found, ["Cluster", "Network"]);
        // A kind nothing has to be activated for.
        assert_eq!(
            kinds_of("---\napiVersion: v1\nkind: {{ $kind }}\n").1,
            Kinds::default()
        );
    }

    #[test]
    fn a_template_that_states_the_status_of_its_xr_writes_no_other_kind() {
        for (xr, own) in [
            ("{{- $xr := getCompositeResource . }}\n", "$xr"),
            ("{{ $oxr := .observed.composite.resource }}\n", "$oxr"),
            ("", "$.observed.composite.resource"),
        ] {
            let (found, kinds) = kinds_of(&format!("{xr}---\napiVersion: {{{{ {own}.apiVersion }}}}\nkind: {{{{- {own}.kind | quote -}}}}\nstatus: {{}}\n"));
            assert_eq!(
                (found, kinds),
                (vec!["Network".to_string()], Kinds::default()),
                "{own}"
            );
        }
        // Another XR of the same group: its package is known.
        let (found, _) = kinds_of("{{- $xr := getCompositeResource . }}\n---\napiVersion: {{ $xr.apiVersion }}\nkind: Cluster\n");
        assert_eq!(found, ["Cluster", "Network"]);
    }

    #[test]
    fn a_kind_nothing_is_known_of_stops_the_install_before_it_starts() {
        let line = "/network/functions/render/100-main.yaml.gotmpl:3";
        let (_, kinds) =
            kinds_of("---\napiVersion: {{ $resource.apiVersion }}\nkind: {{ $resource.kind }}\n");
        assert_eq!(
            kinds,
            Kinds {
                unknown: vec![format!(
                    "{line} writes both the apiVersion and the kind as template expressions"
                )],
                ..Kinds::default()
            }
        );
        let (_, kinds) =
            kinds_of("---\napiVersion: aws.hops.ops.com.ai/v1alpha1\nkind: {{ $kind }}\n");
        assert_eq!(kinds, Kinds {
            unknown: vec![format!("{line} writes a kind of aws.hops.ops.com.ai as a template expression: which package defines it is not known")],
            ..Kinds::default()
        });

        let dir = temp_dir();
        write_package(
            &dir,
            "network",
            "Network",
            "---\napiVersion: {{ $resource.apiVersion }}\nkind: {{ $resource.kind }}\n",
        );
        let scan = ScanOutput {
            manifests: vec![(
                "networks/a.yaml".to_string(),
                json!({ "apiVersion": "aws.hops.ops.com.ai/v1alpha1", "kind": "Network" }),
            )],
            ..output()
        };
        let cluster = MemoryCluster::default();
        let error = install(&cluster, &Packages::discover(&dir).unwrap(), &scan).unwrap_err();
        assert!(
            error.starts_with("cannot tell what to install: ") && error.contains(line),
            "{error}"
        );
        assert!(cluster.applied.lock().unwrap().is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn providers_are_pinned_stopped_and_resolve_nothing_themselves() {
        let project = json!({ "spec": { "dependsOn": [
            { "kind": "Function", "package": "xpkg.crossplane.io/crossplane-contrib/function-auto-ready" },
            { "kind": "Provider", "package": "xpkg.crossplane.io/crossplane-contrib/provider-aws-ec2", "version": "^v2" },
            { "kind": "Provider", "package": "xpkg.crossplane.io/crossplane-contrib/provider-kubernetes" },
            { "kind": "Configuration", "package": "ghcr.io/hops-ops/aws-network" },
        ] } });
        let dependencies = provider_dependencies(&project);
        assert_eq!(
            dependencies,
            [
                "xpkg.crossplane.io/crossplane-contrib/provider-aws-ec2",
                "xpkg.crossplane.io/crossplane-contrib/provider-kubernetes"
            ]
        );
        assert_eq!(provider_version(&dependencies[0]), Some("v2.11.0"));
        assert_eq!(provider_version(AWS_FAMILY), Some("v2.11.0"));
        assert_eq!(
            provider_version("xpkg.crossplane.io/someone/provider-other"),
            None
        );

        let ec2 = provider(&dependencies[0], "v2.11.0");
        assert_eq!(
            ec2["metadata"]["name"],
            "crossplane-contrib-provider-aws-ec2"
        );
        assert_eq!(
            ec2["spec"]["package"],
            "xpkg.crossplane.io/crossplane-contrib/provider-aws-ec2:v2.11.0"
        );
        assert_eq!(ec2["spec"]["skipDependencyResolution"], true);
        assert_eq!(ec2["spec"]["runtimeConfigRef"]["name"], AWS_RUNTIME);
        // The Kubernetes provider is never started, whatever the AWS ones do.
        assert_eq!(
            provider(&dependencies[1], "v1.5.0")["spec"]["runtimeConfigRef"]["name"],
            STOPPED_RUNTIME
        );
        assert_eq!(
            aws_runtime(0)["spec"]["deploymentTemplate"]["spec"]["replicas"],
            0
        );
        assert_eq!(
            runtime(STOPPED_RUNTIME, 0, &[])["spec"]["deploymentTemplate"]["spec"]["replicas"],
            0
        );
    }

    #[test]
    fn a_provider_is_waited_for_until_its_controller_is_as_wanted() {
        // Shapes as Crossplane 2.5 writes them.
        let provider = |name: &str, runtime: &str| json!({ "metadata": { "name": name }, "spec": { "runtimeConfigRef": { "name": runtime } } });
        let revision = |provider: &str, active: &str| {
            json!({
                "metadata": { "name": format!("{provider}-0123456789ab"), "labels": { "pkg.crossplane.io/package": provider } },
                "status": { "conditions": [{ "type": "RuntimeActive", "status": active }] },
            })
        };
        let deployment = |provider: &str, status: Value| {
            json!({
                "metadata": { "name": format!("{provider}-0123456789ab") },
                "spec": { "selector": { "matchLabels": { "pkg.crossplane.io/provider": provider } } },
                "status": status,
            })
        };
        let providers = [
            provider("p-ec2", AWS_RUNTIME),
            provider("p-iam", AWS_RUNTIME),
            provider("p-sqs", AWS_RUNTIME),
            provider("p-kubernetes", STOPPED_RUNTIME),
        ];
        let revisions = [
            revision("p-ec2", "True"),
            revision("p-iam", "True"),
            revision("p-sqs", "False"),
            revision("p-kubernetes", "True"),
        ];
        // Stopped: a deployment scaled to zero reports no replica counts.
        let stopped = [
            deployment("p-ec2", json!({})),
            deployment("p-iam", json!({})),
            deployment("p-sqs", json!({})),
            deployment("p-kubernetes", json!({})),
        ];
        assert_eq!(
            not_scaled(&providers, &revisions, &stopped, 0),
            Vec::<String>::new()
        );
        // Asked to start: the two with something to run are waited for; the
        // one with no activated kind stays at zero, and the Kubernetes
        // provider is not an AWS provider.
        assert_eq!(
            not_scaled(&providers, &revisions, &stopped, 1),
            ["p-ec2", "p-iam"]
        );
        let starting = [
            deployment("p-ec2", json!({ "replicas": 1, "readyReplicas": 1 })),
            deployment("p-iam", json!({ "replicas": 1, "unavailableReplicas": 1 })),
            deployment("p-sqs", json!({})),
        ];
        assert_eq!(not_scaled(&providers, &revisions, &starting, 1), ["p-iam"]);
        // Asked to stop: a pod that is still there is waited for.
        assert_eq!(
            not_scaled(&providers, &revisions, &starting, 0),
            ["p-ec2", "p-iam"]
        );
        // A provider with no deployment yet has not started.
        assert_eq!(
            not_scaled(&providers, &revisions, &[], 1),
            ["p-ec2", "p-iam"]
        );
        assert_eq!(
            not_scaled(&providers, &revisions, &[], 0),
            Vec::<String>::new()
        );
    }

    #[test]
    fn credentials_are_split_by_section_and_keep_only_what_a_provider_reads() {
        let text = "# made by hand\n[default]\naws_access_key_id = AKIAEXAMPLE\naws_secret_access_key=abc/def+ghi=\nregion = us-east-1\n\n[222222222222]\nAWS_ACCESS_KEY_ID = ASIAEXAMPLE\naws_secret_access_key = s3cr3t\naws_session_token = tok==\n";
        let sections = credential_sections(text).unwrap();
        assert_eq!(
            sections.keys().collect::<Vec<_>>(),
            ["222222222222", "default"]
        );
        assert_eq!(
            sections["default"],
            "[default]\naws_access_key_id = AKIAEXAMPLE\naws_secret_access_key = abc/def+ghi=\n"
        );
        assert_eq!(sections["222222222222"], "[default]\naws_access_key_id = ASIAEXAMPLE\naws_secret_access_key = s3cr3t\naws_session_token = tok==\n");

        // An error says where, and never repeats the line.
        let error =
            credential_sections("[default]\naws_access_key_id = AKIAEXAMPLE\nSUPERSECRETVALUE\n")
                .unwrap_err();
        assert_eq!(
            error,
            "line 3 of the credentials file is neither a [section] nor key = value"
        );
        let error =
            credential_sections("[default]\naws_access_key_id = AKIAEXAMPLE\n").unwrap_err();
        assert_eq!(
            error,
            "section [default] of the credentials file has no aws_secret_access_key"
        );
        assert!(!error.contains("AKIAEXAMPLE"));
    }

    fn sections(names: &[&str]) -> BTreeMap<String, String> {
        names
            .iter()
            .map(|name| {
                (
                    name.to_string(),
                    "[default]\naws_access_key_id = k\naws_secret_access_key = s\n".to_string(),
                )
            })
            .collect()
    }

    fn config<'a>(access: &'a Access, name: &str) -> &'a Value {
        access
            .objects
            .iter()
            .find(|object| object["kind"] == "ProviderConfig" && object["metadata"]["name"] == name)
            .unwrap_or_else(|| panic!("no provider config {name}"))
    }

    #[test]
    fn each_account_gets_a_provider_config_from_its_own_section_or_the_member_role() {
        let scan = output();
        // 444444444444 is the demo's Network account, 222222222222 its Log Archive.
        let access = access(
            &scan,
            &sections(&["default", "444444444444"]),
            Some("HopsReadOnly"),
        )
        .unwrap();
        assert_eq!(access.unreachable, Vec::<String>::new());

        let own = config(&access, "default");
        assert_eq!(
            own["spec"]["credentials"],
            json!({ "source": "Secret", "secretRef": { "name": SECRET, "namespace": "default", "key": "default" } })
        );
        assert_eq!(own["spec"]["assumeRoleChain"], Value::Null);
        // Its own section: the credentials as they are, no role assumed.
        let network = config(&access, "network");
        assert_eq!(
            network["spec"]["credentials"]["secretRef"]["key"],
            "444444444444"
        );
        assert_eq!(network["spec"]["assumeRoleChain"], Value::Null);
        // No section: the role, from the default credentials.
        let logs = config(&access, "log-archive");
        assert_eq!(logs["spec"]["credentials"]["secretRef"]["key"], "default");
        assert_eq!(
            logs["spec"]["assumeRoleChain"],
            json!([{ "roleARN": "arn:aws:iam::222222222222:role/HopsReadOnly" }])
        );
        assert!(access
            .by_role
            .contains(&"log-archive (222222222222)".to_string()));
        // And each account is recorded with how the providers reach it.
        assert_eq!(
            access.accounts["111111111111"],
            "its own credentials, [default]"
        );
        assert_eq!(
            access.accounts["444444444444"],
            "its own credentials, [444444444444]"
        );
        assert_eq!(
            access.accounts["222222222222"],
            "role `HopsReadOnly`, assumed from [default]"
        );
        assert!(!access
            .by_role
            .iter()
            .any(|account| account.starts_with("network ")));

        // The Secret comes first and holds every section.
        let secret = &access.objects[0];
        assert_eq!(
            (secret["kind"].as_str(), secret["metadata"]["name"].as_str()),
            (Some("Secret"), Some(SECRET))
        );
        assert_eq!(secret["stringData"].as_object().unwrap().len(), 2);
        // Every provider config a generated XR names is written.
        for (_, manifest) in &scan.manifests {
            if let Some(name) = manifest["spec"]["providerConfigRef"]["name"].as_str() {
                config(&access, name);
            }
        }
    }

    #[test]
    fn a_start_without_an_account_removes_what_an_earlier_start_left_for_it() {
        use crate::commands::scan::cluster::kube::tests::MemoryCluster;
        let dir = std::env::temp_dir().join(format!("hops-scan-check-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("credentials");
        let write = |sections: &[&str]| {
            let text: String = sections.iter().map(|name| format!("[{name}]\naws_access_key_id = AKIAMADEUP{name}\naws_secret_access_key = made-up-secret\naws_session_token = made-up-token\n")).collect();
            fs::write(&file, text).unwrap();
        };
        let cluster = MemoryCluster::default();

        // Credentials for no account the scan uses: nothing is written.
        write(&["000000000000"]);
        let starts = dir.join("check-starts.json");
        let error = start(&cluster, &output(), &file, None, &starts, 100).unwrap_err();
        assert!(
            error.contains("credentials for none of the accounts"),
            "{error}"
        );
        assert!(
            cluster.applied.lock().unwrap().is_empty()
                && cluster.deleted.lock().unwrap().is_empty()
        );
        assert!(!starts.exists(), "nothing was started, nothing is recorded");

        write(&["444444444444"]);
        assert_eq!(
            start(&cluster, &output(), &file, None, &starts, 200),
            Ok(())
        );
        // What the mutation check will look for: the key id and the account, and no secret.
        let recorded = fs::read_to_string(&starts).unwrap();
        assert_eq!(
            crate::commands::scan::cluster::mutations::starts(&starts).unwrap(),
            [Started {
                at: 200,
                access_keys: vec![AccessKey {
                    id: "AKIAMADEUP444444444444".to_string(),
                    given: "to `start` as [444444444444]".to_string()
                }],
                accounts: BTreeMap::from([(
                    "444444444444".to_string(),
                    "its own credentials, [444444444444]".to_string()
                )]),
                roles: Vec::new(),
            }]
        );
        assert!(
            !recorded.contains("made-up-secret") && !recorded.contains("made-up-token"),
            "{recorded}"
        );
        let deleted = cluster.deleted.lock().unwrap().clone();
        assert!(
            deleted.contains(&"ProviderConfig/default/default".to_string()),
            "{deleted:?}"
        );
        assert!(
            deleted.contains(&"Secret/default/hops-scan-check-aws".to_string()),
            "{deleted:?}"
        );
        assert!(
            !deleted.contains(&"ProviderConfig/default/network".to_string()),
            "{deleted:?}"
        );

        // One that is still going cannot be written again.
        write(&["default", "444444444444"]);
        let mut cluster = MemoryCluster::default();
        let mut going = provider_config("default", "default", "default", None);
        going["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
        cluster.objects.push(going);
        let error = start(&cluster, &output(), &file, None, &starts, 300).unwrap_err();
        assert!(
            error.starts_with("provider configs default are being deleted"),
            "{error}"
        );
        assert!(cluster.applied.lock().unwrap().is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn stopping_takes_the_credentials_out_of_every_namespace() {
        use crate::commands::scan::cluster::kube::tests::MemoryCluster;
        let cluster = MemoryCluster {
            objects: ["default", "network"]
                .iter()
                .map(|name| json!({ "apiVersion": "v1", "kind": "Namespace", "metadata": { "name": name } }))
                .collect(),
            ..MemoryCluster::default()
        };
        assert_eq!(stop(&cluster), Ok(()));
        let applied = cluster.applied.lock().unwrap();
        assert_eq!(applied.len(), 1);
        assert_eq!(applied[0]["metadata"]["name"], AWS_RUNTIME);
        assert_eq!(
            applied[0]["spec"]["deploymentTemplate"]["spec"]["replicas"],
            0
        );
        assert_eq!(
            *cluster.deleted.lock().unwrap(),
            [
                "Secret/default/hops-scan-check-aws",
                "Secret/network/hops-scan-check-aws"
            ]
        );
    }

    /// A cluster behind the real kubectl wrapper that holds the credentials
    /// Secret in `default`, with every provider stopped. `answer` decides
    /// first, given the call and whether the Secret is there; what it leaves
    /// is answered as a cluster would.
    fn holding_the_secret(
        mut answer: impl FnMut(&str, &mut bool) -> Option<Result<String, String>> + 'static,
    ) -> (Kubectl, Rc<Asked>) {
        let mut there = true;
        scripted(move |call| {
            if let Some(answered) = answer(call, &mut there) {
                return answered;
            }
            if call == DELETE_SECRET {
                there = false;
            }
            let items = match call {
                "get Namespace -o json --all-namespaces" => {
                    json!([{ "metadata": { "name": "default" } }])
                }
                LIST_SECRETS if there => json!([
                    { "metadata": { "name": SECRET, "namespace": "default" } },
                    { "metadata": { "name": "crossplane-root-ca", "namespace": "crossplane-system" } },
                ]),
                _ => json!([]),
            };
            Ok(json!({ "items": items }).to_string())
        })
    }

    const DELETE_SECRET: &str =
        "delete Secret hops-scan-check-aws --namespace default --ignore-not-found --wait=false";
    const LIST_SECRETS: &str = "get Secret -o json --all-namespaces";

    fn count(asked: &Asked, call: &str) -> usize {
        asked
            .calls
            .borrow()
            .iter()
            .filter(|asked| *asked == call)
            .count()
    }

    #[test]
    fn stop_rides_out_a_dropped_delete_whether_or_not_it_landed() {
        for landed in [false, true] {
            let mut dropped = false;
            let (cluster, asked) = holding_the_secret(move |call, there| {
                if dropped || call != DELETE_SECRET {
                    return None;
                }
                dropped = true;
                *there = !landed;
                Some(Err(RESET.to_string()))
            });
            assert_eq!(stop(&cluster), Ok(()), "landed: {landed}");
            assert_eq!(count(&asked, DELETE_SECRET), 2);
            assert_eq!(
                asked.calls.borrow().last().unwrap(),
                LIST_SECRETS,
                "it is looked for after the last delete"
            );
        }
    }

    #[test]
    fn stop_fails_unless_the_secret_was_looked_for_and_is_gone() {
        // kubectl says it is deleted, and it is not.
        let (cluster, _) =
            holding_the_secret(|call, _| (call == DELETE_SECRET).then(|| Ok(String::new())));
        assert_eq!(stop(&cluster), Err("THE CREDENTIALS SECRET hops-scan-check-aws IS STILL IN THE CLUSTER, in namespace default".to_string()));

        // Deleted, and then nobody answers the question whether it is gone.
        let (cluster, _) =
            holding_the_secret(|call, _| (call == LIST_SECRETS).then(|| Err(RESET.to_string())));
        let error = stop(&cluster).unwrap_err();
        assert!(error.starts_with("THE CREDENTIALS SECRET hops-scan-check-aws MAY STILL BE IN THE CLUSTER: could not look for it: ") && error.contains("no answer from the API server"), "{error}");

        // It was never asked to go: the namespaces could not be read.
        let (cluster, _) = holding_the_secret(|call, _| {
            call.starts_with("get Namespace")
                .then(|| Err(RESET.to_string()))
        });
        let error = stop(&cluster).unwrap_err();
        assert!(
            error.contains(
                "IS STILL IN THE CLUSTER, in namespace default; could not list the namespaces: "
            ),
            "{error}"
        );

        // No answer to any delete, but the last one landed: it is gone.
        let (cluster, _) = holding_the_secret(|call, there| {
            (call == DELETE_SECRET).then(|| {
                *there = false;
                Err(RESET.to_string())
            })
        });
        assert_eq!(stop(&cluster), Ok(()));
    }

    #[test]
    fn stop_reports_the_secret_as_well_as_providers_that_did_not_stop() {
        // Nobody answers anything.
        let (cluster, asked) = holding_the_secret(|_, _| Some(Err(RESET.to_string())));
        let error = stop(&cluster).unwrap_err();
        assert!(
            error.starts_with("the providers may still be running: "),
            "{error}"
        );
        assert!(
            error.contains(
                "\nTHE CREDENTIALS SECRET hops-scan-check-aws MAY STILL BE IN THE CLUSTER"
            ),
            "{error}"
        );
        assert!(
            count(&asked, LIST_SECRETS) > 1,
            "the Secret is looked for all the same"
        );

        // The runtime could not be written; the Secret still goes.
        let (cluster, asked) = holding_the_secret(|call, _| {
            call.starts_with("apply")
                .then(|| Err("Error from server (Forbidden): no".to_string()))
        });
        assert_eq!(
            stop(&cluster),
            Err(
                "the providers may still be running: Error from server (Forbidden): no".to_string()
            )
        );
        assert_eq!(
            (count(&asked, DELETE_SECRET), count(&asked, LIST_SECRETS)),
            (1, 1)
        );
    }

    #[test]
    fn keys_that_do_not_expire_are_named_by_section() {
        let text = "[default]\naws_access_key_id = a\naws_secret_access_key = b\naws_session_token=c\n[444444444444]\naws_access_key_id = a\naws_secret_access_key = aws_session_token\n[555555555555]\naws_access_key_id = a\naws_secret_access_key = b\naws_session_token =\n";
        assert_eq!(
            lasting(&credential_sections(text).unwrap()),
            ["444444444444", "555555555555"]
        );
    }

    #[test]
    fn a_start_that_fails_after_its_first_write_says_the_secret_may_be_there() {
        let dir = std::env::temp_dir().join(format!("hops-scan-check-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("credentials");
        fs::write(
            &file,
            "[default]\naws_access_key_id = AKIAMADEUP\naws_secret_access_key = made-up-secret\n",
        )
        .unwrap();
        let starts = dir.join("check-starts.json");
        let told = "The credentials Secret may be in the cluster and the providers may be running: run `hops scan check stop`, or delete the cluster";
        // Each write in turn is never answered: the Secret, a provider
        // config, the runtime that starts the providers.
        for refused in [
            format!("Secret/{SECRET}"),
            "ProviderConfig/default".to_string(),
            format!("DeploymentRuntimeConfig/{AWS_RUNTIME}"),
        ] {
            let cluster = MemoryCluster {
                refuses: BTreeMap::from([(refused.clone(), RESET.to_string())]),
                ..MemoryCluster::default()
            };
            let error = start(&cluster, &output(), &file, None, &starts, 100).unwrap_err();
            assert!(
                error.contains(RESET) && error.ends_with(told),
                "{refused}: {error}"
            );
            assert!(!error.contains("made-up-secret"), "{error}");
        }
        // Before the first write there is nothing to stop.
        let cluster = MemoryCluster {
            unreadable: BTreeMap::from([(
                "ProviderConfig".to_string(),
                Unread::Failed(RESET.to_string()),
            )]),
            ..MemoryCluster::default()
        };
        assert_eq!(
            start(&cluster, &output(), &file, None, &starts, 100),
            Err(RESET.to_string())
        );
        assert!(cluster.applied.lock().unwrap().is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_wait_rides_out_a_dropped_read_and_is_not_told_that_anything_is_there() {
        // The read that ended an install, dropped twice; then the provider is there.
        let mut drops = 2;
        let (cluster, asked) = scripted(move |_| {
            drops -= 1;
            if drops >= 0 {
                return Err(RESET.to_string());
            }
            Ok(json!({ "items": [{ "metadata": { "name": "p" }, "status": { "conditions": [{ "type": "Installed", "status": "True" }] } }] }).to_string())
        });
        let names = ["p".to_string()];
        assert_eq!(
            wait("providers to install", Duration::ZERO, || not_true(
                &cluster,
                "pkg.crossplane.io/v1",
                "Provider",
                &names,
                "Installed"
            )),
            Ok(())
        );
        assert_eq!(asked.calls.borrow().len(), 3);

        let kinds = BTreeSet::from([(
            "ec2.aws.m.upbound.io/v1beta1".to_string(),
            "VPC".to_string(),
        )]);
        let unreadable = |unread: Unread| MemoryCluster {
            unreadable: BTreeMap::from([("VPC".to_string(), unread)]),
            ..MemoryCluster::default()
        };
        assert_eq!(
            not_served(&MemoryCluster::default(), &kinds),
            Ok(Vec::new())
        );
        // Not there yet: waited for. Not known: neither served nor waited for.
        assert_eq!(
            not_served(
                &unreadable(Unread::NotServed("no such kind".to_string())),
                &kinds
            ),
            Ok(vec!["VPC.ec2.aws.m.upbound.io".to_string()])
        );
        assert_eq!(
            not_served(&unreadable(Unread::Failed(RESET.to_string())), &kinds),
            Err(RESET.to_string())
        );
    }

    #[test]
    fn an_account_with_no_way_in_is_named_and_gets_no_provider_config() {
        let scan = output();
        let access = access(&scan, &sections(&["default"]), None).unwrap();
        assert!(
            access
                .unreachable
                .contains(&"network (444444444444)".to_string()),
            "{:?}",
            access.unreachable
        );
        assert!(!access
            .objects
            .iter()
            .any(|object| object["metadata"]["name"] == "network"));
        config(&access, "default");

        assert_eq!(
            access_error(&scan, &sections(&[])),
            "the credentials file has no section with credentials in it"
        );
    }

    #[test]
    fn member_sections_alone_are_a_run_without_the_management_account() {
        let scan = output();
        // A member role cannot be assumed from credentials that are not there.
        let access = access(&scan, &sections(&["444444444444"]), Some("HopsReadOnly")).unwrap();
        let written: Vec<&str> = access
            .objects
            .iter()
            .filter(|object| object["kind"] == "ProviderConfig")
            .filter_map(|object| object["metadata"]["name"].as_str())
            .collect();
        assert_eq!(written, ["network"]);
        assert_eq!(
            config(&access, "network")["spec"]["credentials"]["secretRef"]["key"],
            "444444444444"
        );
        assert_eq!(access.without_default, ["default"]);
        assert_eq!(access.accounts.keys().collect::<Vec<_>>(), ["444444444444"]);
        assert_eq!(access.by_role, Vec::<String>::new());
        assert!(
            access
                .unreachable
                .contains(&"log-archive (222222222222)".to_string()),
            "{:?}",
            access.unreachable
        );
        // Every one of those is removed if an earlier run left it.
        assert!(access
            .absent
            .contains(&("default".to_string(), "default".to_string())));
        assert!(access
            .absent
            .contains(&("default".to_string(), "log-archive".to_string())));
        assert!(!access
            .absent
            .contains(&("default".to_string(), "network".to_string())));
        assert_eq!(
            access.objects[0]["stringData"]
                .as_object()
                .unwrap()
                .keys()
                .collect::<Vec<_>>(),
            ["444444444444"]
        );
    }

    fn access_error(scan: &ScanOutput, sections: &BTreeMap<String, String>) -> String {
        match access(scan, sections, None) {
            Err(error) => error,
            Ok(_) => panic!("expected an error"),
        }
    }
}
