//! What the check cluster needs before a scan's output is applied to it, and
//! the switch that lets its AWS providers run.
//!
//! [`install`] puts in: the composition functions; the providers the
//! packages depend on, with their controllers **stopped** (a
//! `DeploymentRuntimeConfig` with `replicas: 0`, so the package manager
//! installs their CRDs and starts nothing); an activation policy for exactly
//! the managed resource kinds the packages' templates write; and each
//! package's XRD and Composition, read from its directory.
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
//! - A template writes a managed resource's `apiVersion:` and `kind:` as
//!   literal lines next to each other. A kind written elsewhere is not
//!   activated, and the XR that composes it reports the missing kind. A
//!   template expression on that line (`kind: {{ $association.kind }}`, the
//!   VPC endpoint associations of the network package) is taken for a kind
//!   of that name, which nothing serves: [`install`] then gives up waiting
//!   for it. The Foundation's templates write a Network, so that is every
//!   scan with either of the two.

use super::kube::Cluster;
use super::mutations::{record_start, AccessKey, Started};
use super::ScanOutput;
use crate::commands::scan::verify::packages::{group_of, read_yaml, templates, Package, Packages};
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
    ("xpkg.crossplane.io/crossplane-contrib/provider-kubernetes", "v1.5.0"),
    ("xpkg.crossplane.io/crossplane-contrib/provider-helm", "v1.6.0"),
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
    package == AWS_FAMILY || package.rsplit('/').next().is_some_and(|name| name.starts_with("provider-aws-"))
}

/// The pinned version of a provider package, or `None` for one this check
/// has no pin for.
pub fn provider_version(package: &str) -> Option<&'static str> {
    if is_aws_provider(package) {
        return Some(AWS_PROVIDER_VERSION);
    }
    OTHER_PROVIDERS.iter().find(|(known, _)| *known == package).map(|(_, version)| *version)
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
        PinnedProvider { version: Some(AWS_PROVIDER_VERSION), ..PinnedProvider::default() },
    )]);
    for package in needed {
        let project = read_yaml(&package.root.join("upbound.yaml"))?;
        for name in provider_dependencies(&project) {
            let constraint = project["spec"]["dependsOn"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|dependency| dependency["kind"] == "Provider" && dependency["package"] == name.as_str())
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

/// Every `(apiVersion, kind)` a template text writes as two literal lines
/// next to each other, in either order.
pub fn written_kinds(template: &str) -> BTreeSet<(String, String)> {
    let lines: Vec<&str> = template.lines().map(str::trim).collect();
    let mut kinds = BTreeSet::new();
    for (index, line) in lines.iter().enumerate() {
        let Some(api_version) = line.strip_prefix("apiVersion: ") else { continue };
        let near = [index.checked_sub(1), Some(index + 1)];
        let kind = near
            .into_iter()
            .flatten()
            .filter_map(|at| lines.get(at)?.strip_prefix("kind: "))
            .next();
        if let Some(kind) = kind {
            kinds.insert((api_version.trim().to_string(), kind.trim().to_string()));
        }
    }
    kinds
}

/// The packages the XRs of a scan need: the ones that define their kinds,
/// and the ones that define the XRs those compose, to any depth. Also every
/// kind their templates write.
pub fn needed<'p>(packages: &'p Packages, manifests: &[(String, Value)]) -> Result<(Vec<&'p Package>, BTreeSet<(String, String)>), String> {
    let mut found: Vec<&Package> = Vec::new();
    let mut written = BTreeSet::new();
    let mut queue: Vec<Value> = manifests.iter().map(|(_, manifest)| manifest.clone()).collect();
    while let Some(resource) = queue.pop() {
        let Some(package) = packages.find(&resource)? else {
            // A root nobody defines cannot be applied; a composed kind
            // nobody defines is a managed resource.
            if manifests.iter().any(|(_, manifest)| *manifest == resource) {
                return Err(format!("no package defines {} of {}", resource["kind"], resource["apiVersion"]));
            }
            continue;
        };
        if found.iter().any(|known| known.root == package.root && known.kind == package.kind) {
            continue;
        }
        found.push(package);
        let text = templates(&package.root.join("functions"))?;
        for (api_version, kind) in written_kinds(&text) {
            queue.push(json!({ "apiVersion": api_version, "kind": kind }));
            written.insert((api_version, kind));
        }
    }
    found.sort_by(|a, b| a.kind.cmp(&b.kind));
    Ok((found, written))
}

fn object_name(package: &str) -> String {
    // `<org>-<package>`, the name every Hops install gives a package object.
    let mut parts = package.rsplit('/');
    let (name, org) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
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
/// packages write. `definitions` is every `ManagedResourceDefinition`.
pub fn activations(definitions: &[Value], written: &BTreeSet<(String, String)>) -> Vec<String> {
    let wanted: BTreeSet<(&str, &str)> = written.iter().map(|(api_version, kind)| (group_of(api_version), kind.as_str())).collect();
    let mut names: Vec<String> = definitions
        .iter()
        .filter(|definition| {
            let group = definition["spec"]["group"].as_str().unwrap_or_default();
            let kind = definition["spec"]["names"]["kind"].as_str().unwrap_or_default();
            wanted.contains(&(group, kind))
        })
        .filter_map(|definition| definition["metadata"]["name"].as_str().map(str::to_string))
        .collect();
    names.sort();
    names
}

fn is_true(object: &Value, condition: &str) -> bool {
    object["status"]["conditions"]
        .as_array()
        .is_some_and(|conditions| conditions.iter().any(|found| found["type"] == condition && found["status"] == "True"))
}

/// Polls `ready` until it says nothing is missing, or fails naming what is.
fn wait(what: &str, timeout: Duration, mut missing: impl FnMut() -> Result<Vec<String>, String>) -> Result<(), String> {
    let started = Instant::now();
    loop {
        let left = missing()?;
        if left.is_empty() {
            return Ok(());
        }
        if started.elapsed() > timeout {
            return Err(format!("timed out after {}s waiting for {what}: {}", timeout.as_secs(), left.join(", ")));
        }
        log::info!("Waiting for {what}: {} left", left.len());
        sleep(POLL);
    }
}

fn not_true(cluster: &dyn Cluster, api_version: &str, kind: &str, names: &[String], condition: &str) -> Result<Vec<String>, String> {
    let objects = cluster.list(api_version, kind, None)?;
    Ok(names
        .iter()
        .filter(|name| !objects.iter().any(|object| object["metadata"]["name"] == name.as_str() && is_true(object, condition)))
        .cloned()
        .collect())
}

/// Kinds of `kinds` the API server does not serve yet.
fn not_served(cluster: &dyn Cluster, kinds: &BTreeSet<(String, String)>) -> Result<Vec<String>, String> {
    Ok(kinds
        .iter()
        .filter(|(api_version, kind)| cluster.list(api_version, kind, None).is_err())
        .map(|(api_version, kind)| format!("{kind}.{}", group_of(api_version)))
        .collect())
}

/// Pods of provider controllers, by the label the package manager gives them.
pub fn provider_pods(cluster: &dyn Cluster) -> Result<Vec<String>, String> {
    let mut running: Vec<String> = cluster
        .list("v1", "Pod", None)?
        .iter()
        .filter(|pod| pod["metadata"]["labels"]["pkg.crossplane.io/provider"].is_string())
        .filter(|pod| matches!(pod["status"]["phase"].as_str(), Some("Running" | "Pending")))
        .map(|pod| pod["metadata"]["name"].as_str().unwrap_or_default().to_string())
        .collect();
    running.sort();
    Ok(running)
}

pub fn install(cluster: &dyn Cluster, packages: &Packages, scan: &ScanOutput) -> Result<(), String> {
    let (needed, written) = needed(packages, &scan.manifests)?;
    log::info!("Installing {} packages: {}", needed.len(), needed.iter().map(|package| package.kind.as_str()).collect::<Vec<_>>().join(", "));

    let mut providers = BTreeMap::new();
    for (provider, pinned) in self::providers(&needed)? {
        let version = pinned.version.ok_or_else(|| {
            format!("{} depends on provider {provider}, which this check has no pinned version for", pinned.wanted_by.join(", "))
        })?;
        providers.insert(provider, version);
    }
    let mut functions: BTreeMap<String, Value> = BTreeMap::new();
    let mut compositions = Vec::new();
    for package in &needed {
        let (composition, needs) = pipeline(package)?;
        for function in needs {
            functions.insert(function["metadata"]["name"].as_str().unwrap_or_default().to_string(), function);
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
    let names: Vec<String> = providers.keys().map(|package| object_name(package)).collect();
    for (package, version) in &providers {
        cluster.apply(&provider(package, version))?;
    }
    log::info!("Installed {} providers at {AWS_PROVIDER_VERSION} (AWS) with stopped controllers; waiting for their definitions", names.len());
    wait("providers to install", Duration::from_secs(900), || {
        not_true(cluster, "pkg.crossplane.io/v1", "Provider", &names, "Installed")
    })?;

    // Only the kinds the packages write are activated: these providers
    // define several hundred, and each one activated is a CRD to serve.
    let managed: BTreeSet<(String, String)> = written
        .iter()
        .filter(|(api_version, _)| {
            let group = group_of(api_version);
            group.ends_with(".m.upbound.io") || group.ends_with(".m.crossplane.io")
        })
        .cloned()
        .collect();
    // A provider's definitions appear as its package is unpacked, some time
    // after it reports itself installed: the policy is written again each
    // time more of them are there, until every kind is served. A kind with
    // no definition to activate (its provider installs plain CRDs) is
    // served already; one that never appears is named when this gives up.
    let mut activated: Vec<String> = Vec::new();
    let mut written_once = false;
    wait("managed resource kinds to be served", Duration::from_secs(900), || {
        let definitions = cluster.list(MRD_API_VERSION, "ManagedResourceDefinition", None)?;
        let activate = activations(&definitions, &managed);
        // No definition may be there yet on the first read, and the policy's
        // schema refuses an empty list: wait for the first one.
        if !activate.is_empty() && (activate != activated || !written_once) {
            cluster.apply(&json!({
                "apiVersion": MRD_API_VERSION,
                "kind": "ManagedResourceActivationPolicy",
                "metadata": { "name": ACTIVATION },
                "spec": { "activate": activate },
            }))?;
            log::info!("Activated {} of {} managed resource definitions", activate.len(), definitions.len());
            activated = activate;
            written_once = true;
        }
        not_served(cluster, &managed)
    })?;

    let mut xr_kinds = BTreeSet::new();
    for package in &needed {
        let definition = read_yaml(&package.xrd)?;
        for version in definition["spec"]["versions"].as_array().into_iter().flatten() {
            if let Some(version) = version["name"].as_str() {
                xr_kinds.insert((format!("{}/{version}", package.group), package.kind.clone()));
            }
        }
        cluster.apply(&definition)?;
    }
    wait("XR kinds to be served", Duration::from_secs(300), || not_served(cluster, &xr_kinds))?;
    for composition in &compositions {
        cluster.apply(composition)?;
    }
    let function_names: Vec<String> = functions.keys().cloned().collect();
    wait("functions to be healthy", Duration::from_secs(600), || {
        not_true(cluster, "pkg.crossplane.io/v1", "Function", &function_names, "Healthy")
    })?;

    let running = provider_pods(cluster)?;
    if !running.is_empty() {
        return Err(format!("provider controllers are running, and none should be: {}", running.join(", ")));
    }
    log::info!("No provider controller is running: nothing in this cluster can reach AWS until `hops scan check start`");
    Ok(())
}

/// One section of an AWS credentials file, by name, with only the keys a
/// provider reads. Values are kept as written and never shown.
pub fn credential_sections(text: &str) -> Result<BTreeMap<String, String>, String> {
    const KEYS: [&str; 3] = ["aws_access_key_id", "aws_secret_access_key", "aws_session_token"];
    let mut sections: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut current: Option<String> = None;
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
            let name = name.trim().to_string();
            sections.entry(name.clone()).or_default();
            current = Some(name);
            continue;
        }
        // The line itself may be a secret: say where, not what.
        let (Some(section), Some((key, value))) = (&current, line.split_once('=')) else {
            return Err(format!("line {} of the credentials file is neither a [section] nor key = value", number + 1));
        };
        let key = key.trim().to_lowercase();
        if KEYS.contains(&key.as_str()) {
            sections.entry(section.clone()).or_default().push((key, value.trim().to_string()));
        }
    }
    let mut found = BTreeMap::new();
    for (name, pairs) in sections {
        for required in &KEYS[..2] {
            if !pairs.iter().any(|(key, _)| key == required) {
                return Err(format!("section [{name}] of the credentials file has no {required}"));
            }
        }
        let body: String = pairs.iter().map(|(key, value)| format!("{key} = {value}\n")).collect();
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
pub fn access(scan: &ScanOutput, sections: &BTreeMap<String, String>, member_role: Option<&str>) -> Result<Access, String> {
    if sections.is_empty() {
        return Err("the credentials file has no section with credentials in it".to_string());
    }
    // Without it, the account the scan ran in is not read, and there is
    // nothing to assume a member's role from.
    let has_default = sections.contains_key("default");
    let foundation = scan.manifests.iter().map(|(_, manifest)| manifest).find(|manifest| manifest["kind"] == "Foundation");
    let partition = scan.inventory.caller.arn.split(':').nth(1).filter(|partition| !partition.is_empty()).unwrap_or("aws");
    // Account id by the name its provider config has.
    let mut members: BTreeMap<String, String> = BTreeMap::new();
    for account in foundation.and_then(|foundation| foundation["spec"]["accounts"].as_array()).into_iter().flatten() {
        if let (Some(name), Some(id)) = (account["name"].as_str(), account["externalName"].as_str()) {
            members.insert(name.to_string(), id.to_string());
        }
    }
    // Every provider config a generated XR names, by namespace.
    let mut wanted: BTreeSet<(String, String)> = BTreeSet::new();
    for (_, manifest) in &scan.manifests {
        let namespace = manifest["metadata"]["namespace"].as_str().unwrap_or("default").to_string();
        if let Some(name) = manifest["spec"]["providerConfigRef"]["name"].as_str() {
            wanted.insert((namespace.clone(), name.to_string()));
        }
        if manifest["kind"] == "Foundation" {
            // The Foundation's XRs use its members' provider configs.
            wanted.extend(members.keys().map(|name| (namespace.clone(), name.clone())));
        }
    }
    let own = foundation.and_then(|foundation| foundation["spec"]["providerConfigRef"]["name"].as_str());
    let mut result =
        Access { objects: Vec::new(), without_default: Vec::new(), unreachable: Vec::new(), absent: Vec::new(), by_role: Vec::new(), accounts: BTreeMap::new() };
    let mut namespaces = BTreeSet::new();
    for (namespace, name) in wanted {
        let config = match members.get(&name).filter(|_| Some(name.as_str()) != own) {
            None if has_default => {
                // Not a member's: the account the scan ran in.
                result.accounts.insert(scan.inventory.caller.account.clone(), "its own credentials, [default]".to_string());
                provider_config(&name, &namespace, "default", None)
            }
            None => {
                result.absent.push((namespace, name.clone()));
                result.without_default.push(name);
                continue;
            }
            Some(id) if sections.contains_key(id) => {
                result.accounts.insert(id.clone(), format!("its own credentials, [{id}]"));
                provider_config(&name, &namespace, id, None)
            }
            Some(id) => match member_role.filter(|_| has_default) {
                Some(role) => {
                    result.accounts.insert(id.clone(), format!("role `{role}`, assumed from [default]"));
                    result.by_role.push(format!("{name} ({id})"));
                    provider_config(&name, &namespace, "default", Some(format!("arn:{partition}:iam::{id}:role/{role}")))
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
        result.objects.insert(0, json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": SECRET, "namespace": namespace },
            "type": "Opaque",
            "stringData": sections,
        }));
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
pub fn not_scaled(providers: &[Value], revisions: &[Value], deployments: &[Value], replicas: u64) -> Vec<String> {
    let dormant = |provider: &str| {
        revisions
            .iter()
            .filter(|revision| revision["metadata"]["labels"]["pkg.crossplane.io/package"] == provider)
            .any(|revision| {
                let conditions = revision["status"]["conditions"].as_array();
                conditions.is_some_and(|conditions| conditions.iter().any(|found| found["type"] == "RuntimeActive" && found["status"] == "False"))
            })
    };
    providers
        .iter()
        .filter(|provider| provider["spec"]["runtimeConfigRef"]["name"] == AWS_RUNTIME)
        .filter_map(|provider| provider["metadata"]["name"].as_str())
        .filter(|name| {
            let count = |deployment: &Value, key: &str| deployment["status"][key].as_u64().unwrap_or(0);
            let own: Vec<&Value> = deployments
                .iter()
                .filter(|deployment| deployment["spec"]["selector"]["matchLabels"]["pkg.crossplane.io/provider"] == *name)
                .collect();
            let as_wanted = !own.is_empty() && own.iter().all(|deployment| count(deployment, "replicas") == replicas && count(deployment, "readyReplicas") == replicas);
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
    wait("the AWS provider controllers", Duration::from_secs(45 * 60), || {
        Ok(not_scaled(
            &cluster.list("pkg.crossplane.io/v1", "Provider", None)?,
            &cluster.list("pkg.crossplane.io/v1", "ProviderRevision", None)?,
            &cluster.list("apps/v1", "Deployment", Some("crossplane-system"))?,
            replicas,
        ))
    })
}

/// The access key id of each section of a credentials file, from
/// [`credential_sections`]. An id is not a secret; nothing else is taken.
pub fn access_key_ids(sections: &BTreeMap<String, String>) -> Vec<AccessKey> {
    sections
        .iter()
        .filter_map(|(section, body)| {
            let id = body.lines().find_map(|line| line.strip_prefix("aws_access_key_id = "))?;
            Some(AccessKey { id: id.to_string(), given: format!("to `start` as [{section}]") })
        })
        .collect()
}

/// `starts` is where what the providers were given is recorded for the
/// mutation check (never a secret); `now` is in seconds since 1970.
pub fn start(cluster: &dyn Cluster, scan: &ScanOutput, credentials: &Path, member_role: Option<&str>, starts: &Path, now: u64) -> Result<(), String> {
    // The error names the file, never what is in it.
    let text = fs::read_to_string(credentials).map_err(|error| format!("cannot read the credentials file {}: {error}", credentials.display()))?;
    let sections = credential_sections(&text)?;
    let access = access(scan, &sections, member_role)?;
    if !access.objects.iter().any(|object| object["kind"] == "ProviderConfig") {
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
    for (namespace, name) in &access.absent {
        cluster.delete(AWS_CONFIG_API_VERSION, "ProviderConfig", namespace, name)?;
    }
    for secret in access.objects.iter().filter(|object| object["kind"] == "Secret") {
        cluster.delete("v1", "Secret", secret["metadata"]["namespace"].as_str().unwrap_or_default(), SECRET)?;
    }
    for object in &access.objects {
        cluster.apply(object).map_err(|error| {
            format!("could not apply {} {}: {error}", object["kind"].as_str().unwrap_or_default(), object["metadata"]["name"].as_str().unwrap_or_default())
        })?;
    }
    log::info!(
        "Wrote the credentials Secret and {} provider configs",
        access.objects.iter().filter(|object| object["kind"] == "ProviderConfig").count()
    );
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
    let roles = member_role.filter(|_| !access.by_role.is_empty()).map(str::to_string).into_iter().collect();
    record_start(starts, &Started { at: now, access_keys: access_key_ids(&sections), accounts: access.accounts.clone(), roles })?;
    set_replicas(cluster, 1)?;
    log::info!("The AWS provider controllers are running: {}", provider_pods(cluster)?.join(", "));
    Ok(())
}

/// Stops the providers and takes the credentials back out of the cluster.
/// The Secret goes whether or not the providers stopped in time: what is
/// reported then is that they did not.
pub fn stop(cluster: &dyn Cluster) -> Result<(), String> {
    // A pod whose image was still being pulled goes only when the pull ends.
    let stopped =
        set_replicas(cluster, 0).and_then(|()| wait("provider pods to stop", Duration::from_secs(900), || provider_pods(cluster)));
    let removed = remove_credentials(cluster);
    stopped?;
    removed?;
    log::info!("No provider controller is running, and the credentials Secret is deleted");
    Ok(())
}

/// Deletes the Secret [`start`] wrote, from every namespace: `stop` is not
/// told which ones the scan used.
fn remove_credentials(cluster: &dyn Cluster) -> Result<(), String> {
    for namespace in cluster.list("v1", "Namespace", None)? {
        let namespace = namespace["metadata"]["name"].as_str().unwrap_or_default();
        cluster
            .delete("v1", "Secret", namespace, SECRET)
            .map_err(|error| format!("could not delete the credentials Secret {SECRET} in namespace {namespace}: {error}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scan::verify::testing::demo;

    fn output() -> ScanOutput {
        let result = demo();
        ScanOutput {
            manifests: result.manifests.iter().map(|manifest| (manifest.path.clone(), manifest.document.clone())).collect(),
            inventory: serde_json::from_value(serde_json::to_value(&result.inventory).unwrap()).unwrap(),
            report: Value::Null,
        }
    }

    #[test]
    fn a_templates_kinds_are_read_from_adjacent_lines() {
        let template = "---\napiVersion: ec2.aws.m.upbound.io/v1beta1\nkind: VPC\nmetadata: {}\n---\n  kind: Usage\n  apiVersion: protection.crossplane.io/v1beta1\n---\napiVersion: {{ $api }}\nkind: Thing\n---\nkind: List\n";
        let kinds: Vec<(String, String)> = written_kinds(template).into_iter().collect();
        assert_eq!(kinds, [
            ("ec2.aws.m.upbound.io/v1beta1".to_string(), "VPC".to_string()),
            ("protection.crossplane.io/v1beta1".to_string(), "Usage".to_string()),
            ("{{ $api }}".to_string(), "Thing".to_string()),
        ]);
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
        assert_eq!(dependencies, ["xpkg.crossplane.io/crossplane-contrib/provider-aws-ec2", "xpkg.crossplane.io/crossplane-contrib/provider-kubernetes"]);
        assert_eq!(provider_version(&dependencies[0]), Some("v2.11.0"));
        assert_eq!(provider_version(AWS_FAMILY), Some("v2.11.0"));
        assert_eq!(provider_version("xpkg.crossplane.io/someone/provider-other"), None);

        let ec2 = provider(&dependencies[0], "v2.11.0");
        assert_eq!(ec2["metadata"]["name"], "crossplane-contrib-provider-aws-ec2");
        assert_eq!(ec2["spec"]["package"], "xpkg.crossplane.io/crossplane-contrib/provider-aws-ec2:v2.11.0");
        assert_eq!(ec2["spec"]["skipDependencyResolution"], true);
        assert_eq!(ec2["spec"]["runtimeConfigRef"]["name"], AWS_RUNTIME);
        // The Kubernetes provider is never started, whatever the AWS ones do.
        assert_eq!(provider(&dependencies[1], "v1.5.0")["spec"]["runtimeConfigRef"]["name"], STOPPED_RUNTIME);
        assert_eq!(aws_runtime(0)["spec"]["deploymentTemplate"]["spec"]["replicas"], 0);
        assert_eq!(runtime(STOPPED_RUNTIME, 0, &[])["spec"]["deploymentTemplate"]["spec"]["replicas"], 0);
    }

    #[test]
    fn a_provider_is_waited_for_until_its_controller_is_as_wanted() {
        // Shapes as Crossplane 2.5 writes them.
        let provider = |name: &str, runtime: &str| json!({ "metadata": { "name": name }, "spec": { "runtimeConfigRef": { "name": runtime } } });
        let revision = |provider: &str, active: &str| json!({
            "metadata": { "name": format!("{provider}-0123456789ab"), "labels": { "pkg.crossplane.io/package": provider } },
            "status": { "conditions": [{ "type": "RuntimeActive", "status": active }] },
        });
        let deployment = |provider: &str, status: Value| json!({
            "metadata": { "name": format!("{provider}-0123456789ab") },
            "spec": { "selector": { "matchLabels": { "pkg.crossplane.io/provider": provider } } },
            "status": status,
        });
        let providers = [provider("p-ec2", AWS_RUNTIME), provider("p-iam", AWS_RUNTIME), provider("p-sqs", AWS_RUNTIME), provider("p-kubernetes", STOPPED_RUNTIME)];
        let revisions = [revision("p-ec2", "True"), revision("p-iam", "True"), revision("p-sqs", "False"), revision("p-kubernetes", "True")];
        // Stopped: a deployment scaled to zero reports no replica counts.
        let stopped = [deployment("p-ec2", json!({})), deployment("p-iam", json!({})), deployment("p-sqs", json!({})), deployment("p-kubernetes", json!({}))];
        assert_eq!(not_scaled(&providers, &revisions, &stopped, 0), Vec::<String>::new());
        // Asked to start: the two with something to run are waited for; the
        // one with no activated kind stays at zero, and the Kubernetes
        // provider is not an AWS provider.
        assert_eq!(not_scaled(&providers, &revisions, &stopped, 1), ["p-ec2", "p-iam"]);
        let starting = [
            deployment("p-ec2", json!({ "replicas": 1, "readyReplicas": 1 })),
            deployment("p-iam", json!({ "replicas": 1, "unavailableReplicas": 1 })),
            deployment("p-sqs", json!({})),
        ];
        assert_eq!(not_scaled(&providers, &revisions, &starting, 1), ["p-iam"]);
        // Asked to stop: a pod that is still there is waited for.
        assert_eq!(not_scaled(&providers, &revisions, &starting, 0), ["p-ec2", "p-iam"]);
        // A provider with no deployment yet has not started.
        assert_eq!(not_scaled(&providers, &revisions, &[], 1), ["p-ec2", "p-iam"]);
        assert_eq!(not_scaled(&providers, &revisions, &[], 0), Vec::<String>::new());
    }

    #[test]
    fn only_the_kinds_the_packages_write_are_activated() {
        let definition = |name: &str, group: &str, kind: &str| json!({ "metadata": { "name": name }, "spec": { "group": group, "names": { "kind": kind } } });
        let definitions = [
            definition("vpcs.ec2.aws.m.upbound.io", "ec2.aws.m.upbound.io", "VPC"),
            definition("vpcs.ec2.aws.upbound.io", "ec2.aws.upbound.io", "VPC"),
            definition("instances.ec2.aws.m.upbound.io", "ec2.aws.m.upbound.io", "Instance"),
            definition("policies.iam.aws.m.upbound.io", "iam.aws.m.upbound.io", "Policy"),
        ];
        let written = BTreeSet::from([
            ("ec2.aws.m.upbound.io/v1beta1".to_string(), "VPC".to_string()),
            ("iam.aws.m.upbound.io/v1beta1".to_string(), "Policy".to_string()),
            ("organizations.aws.m.upbound.io/v1beta1".to_string(), "Policy".to_string()),
        ]);
        assert_eq!(activations(&definitions, &written), ["policies.iam.aws.m.upbound.io", "vpcs.ec2.aws.m.upbound.io"]);
    }

    #[test]
    fn credentials_are_split_by_section_and_keep_only_what_a_provider_reads() {
        let text = "# made by hand\n[default]\naws_access_key_id = AKIAEXAMPLE\naws_secret_access_key=abc/def+ghi=\nregion = us-east-1\n\n[222222222222]\nAWS_ACCESS_KEY_ID = ASIAEXAMPLE\naws_secret_access_key = s3cr3t\naws_session_token = tok==\n";
        let sections = credential_sections(text).unwrap();
        assert_eq!(sections.keys().collect::<Vec<_>>(), ["222222222222", "default"]);
        assert_eq!(sections["default"], "[default]\naws_access_key_id = AKIAEXAMPLE\naws_secret_access_key = abc/def+ghi=\n");
        assert_eq!(sections["222222222222"], "[default]\naws_access_key_id = ASIAEXAMPLE\naws_secret_access_key = s3cr3t\naws_session_token = tok==\n");

        // An error says where, and never repeats the line.
        let error = credential_sections("[default]\naws_access_key_id = AKIAEXAMPLE\nSUPERSECRETVALUE\n").unwrap_err();
        assert_eq!(error, "line 3 of the credentials file is neither a [section] nor key = value");
        let error = credential_sections("[default]\naws_access_key_id = AKIAEXAMPLE\n").unwrap_err();
        assert_eq!(error, "section [default] of the credentials file has no aws_secret_access_key");
        assert!(!error.contains("AKIAEXAMPLE"));
    }

    fn sections(names: &[&str]) -> BTreeMap<String, String> {
        names.iter().map(|name| (name.to_string(), "[default]\naws_access_key_id = k\naws_secret_access_key = s\n".to_string())).collect()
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
        let access = access(&scan, &sections(&["default", "444444444444"]), Some("HopsReadOnly")).unwrap();
        assert_eq!(access.unreachable, Vec::<String>::new());

        let own = config(&access, "default");
        assert_eq!(own["spec"]["credentials"], json!({ "source": "Secret", "secretRef": { "name": SECRET, "namespace": "default", "key": "default" } }));
        assert_eq!(own["spec"]["assumeRoleChain"], Value::Null);
        // Its own section: the credentials as they are, no role assumed.
        let network = config(&access, "network");
        assert_eq!(network["spec"]["credentials"]["secretRef"]["key"], "444444444444");
        assert_eq!(network["spec"]["assumeRoleChain"], Value::Null);
        // No section: the role, from the default credentials.
        let logs = config(&access, "log-archive");
        assert_eq!(logs["spec"]["credentials"]["secretRef"]["key"], "default");
        assert_eq!(logs["spec"]["assumeRoleChain"], json!([{ "roleARN": "arn:aws:iam::222222222222:role/HopsReadOnly" }]));
        assert!(access.by_role.contains(&"log-archive (222222222222)".to_string()));
        // And each account is recorded with how the providers reach it.
        assert_eq!(access.accounts["111111111111"], "its own credentials, [default]");
        assert_eq!(access.accounts["444444444444"], "its own credentials, [444444444444]");
        assert_eq!(access.accounts["222222222222"], "role `HopsReadOnly`, assumed from [default]");
        assert!(!access.by_role.iter().any(|account| account.starts_with("network ")));

        // The Secret comes first and holds every section.
        let secret = &access.objects[0];
        assert_eq!((secret["kind"].as_str(), secret["metadata"]["name"].as_str()), (Some("Secret"), Some(SECRET)));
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
        assert!(error.contains("credentials for none of the accounts"), "{error}");
        assert!(cluster.applied.lock().unwrap().is_empty() && cluster.deleted.lock().unwrap().is_empty());
        assert!(!starts.exists(), "nothing was started, nothing is recorded");

        write(&["444444444444"]);
        assert_eq!(start(&cluster, &output(), &file, None, &starts, 200), Ok(()));
        // What the mutation check will look for: the key id and the account, and no secret.
        let recorded = fs::read_to_string(&starts).unwrap();
        assert_eq!(crate::commands::scan::cluster::mutations::starts(&starts).unwrap(), [Started {
            at: 200,
            access_keys: vec![AccessKey { id: "AKIAMADEUP444444444444".to_string(), given: "to `start` as [444444444444]".to_string() }],
            accounts: BTreeMap::from([("444444444444".to_string(), "its own credentials, [444444444444]".to_string())]),
            roles: Vec::new(),
        }]);
        assert!(!recorded.contains("made-up-secret") && !recorded.contains("made-up-token"), "{recorded}");
        let deleted = cluster.deleted.lock().unwrap().clone();
        assert!(deleted.contains(&"ProviderConfig/default/default".to_string()), "{deleted:?}");
        assert!(deleted.contains(&"Secret/default/hops-scan-check-aws".to_string()), "{deleted:?}");
        assert!(!deleted.contains(&"ProviderConfig/default/network".to_string()), "{deleted:?}");

        // One that is still going cannot be written again.
        write(&["default", "444444444444"]);
        let mut cluster = MemoryCluster::default();
        let mut going = provider_config("default", "default", "default", None);
        going["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
        cluster.objects.push(going);
        let error = start(&cluster, &output(), &file, None, &starts, 300).unwrap_err();
        assert!(error.starts_with("provider configs default are being deleted"), "{error}");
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
        assert_eq!(applied[0]["spec"]["deploymentTemplate"]["spec"]["replicas"], 0);
        assert_eq!(*cluster.deleted.lock().unwrap(), ["Secret/default/hops-scan-check-aws", "Secret/network/hops-scan-check-aws"]);
    }

    #[test]
    fn an_account_with_no_way_in_is_named_and_gets_no_provider_config() {
        let scan = output();
        let access = access(&scan, &sections(&["default"]), None).unwrap();
        assert!(access.unreachable.contains(&"network (444444444444)".to_string()), "{:?}", access.unreachable);
        assert!(!access.objects.iter().any(|object| object["metadata"]["name"] == "network"));
        config(&access, "default");

        assert_eq!(access_error(&scan, &sections(&[])), "the credentials file has no section with credentials in it");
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
        assert_eq!(config(&access, "network")["spec"]["credentials"]["secretRef"]["key"], "444444444444");
        assert_eq!(access.without_default, ["default"]);
        assert_eq!(access.accounts.keys().collect::<Vec<_>>(), ["444444444444"]);
        assert_eq!(access.by_role, Vec::<String>::new());
        assert!(access.unreachable.contains(&"log-archive (222222222222)".to_string()), "{:?}", access.unreachable);
        // Every one of those is removed if an earlier run left it.
        assert!(access.absent.contains(&("default".to_string(), "default".to_string())));
        assert!(access.absent.contains(&("default".to_string(), "log-archive".to_string())));
        assert!(!access.absent.contains(&("default".to_string(), "network".to_string())));
        assert_eq!(access.objects[0]["stringData"].as_object().unwrap().keys().collect::<Vec<_>>(), ["444444444444"]);
    }

    fn access_error(scan: &ScanOutput, sections: &BTreeMap<String, String>) -> String {
        match access(scan, sections, None) {
            Err(error) => error,
            Ok(_) => panic!("expected an error"),
        }
    }
}
