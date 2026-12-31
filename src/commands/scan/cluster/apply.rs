//! Applies a scan's generated manifests to the check cluster.
//!
//! Server-side apply, one manifest at a time, the Foundation first: it
//! composes the organization and the provider config every other XR names.
//! The rest follow in the order the scan wrote them, which puts a cluster
//! before its node groups and pod identities. Order only matters for how
//! soon things settle; no XR is refused for coming early.
//!
//! A manifest the API server refuses is reported with its file and the
//! server's reason, and the others are still applied. One it did not answer
//! for in time (see `kube`) counts as refused, with that as the reason: it
//! may be there all the same, and applying again does no harm.
//!
//! Why server-side: a client-side apply stores the whole manifest again in
//! the `kubectl.kubernetes.io/last-applied-configuration` annotation, and
//! annotations may hold 262,144 bytes in total. Server-side apply writes no
//! such annotation; what bounds an XR then is etcd's limit on one object
//! (see [`REQUEST_LIMIT`]).
//!
//! Assumption: the namespaces the manifests name may be created here. One
//! that is missing is created; `default` is never touched.

use super::kube::Cluster;
use super::ScanOutput;
use serde::Serialize;
use serde_json::{json, Value};
use std::fmt::Write as _;

/// The largest object etcd stores by default (`--max-request-bytes`, 1.5
/// MiB), which is what bounds an XR applied server-side. Measured on a
/// kind cluster (Kubernetes v1.36.1) by growing the Identity Center
/// assignments of a Foundation: a manifest of 1,570,483 bytes of JSON was
/// stored (as 1,571,933 bytes with its managed fields and status) and one
/// of 1,571,299 bytes was refused with `etcdserver: request is too large`.
/// That is about 15,300 assignments at 102 bytes each, in a Foundation
/// that holds nothing else.
///
/// An XR stops working long before that, and not at apply: see
/// `install::FUNCTION_MESSAGE_MB`.
pub const REQUEST_LIMIT: usize = 1_572_864;

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Applied {
    pub file: String,
    pub xr: String,
    /// Size of the object as sent, in bytes of JSON.
    pub bytes: usize,
    /// The API server's reason, when it refused the object, or that it
    /// did not answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyReport {
    pub context: String,
    pub files: Vec<Applied>,
}

/// The manifests in the order they are applied.
pub fn order(manifests: &[(String, Value)]) -> Vec<&(String, Value)> {
    let mut ordered: Vec<&(String, Value)> = manifests.iter().collect();
    // Stable: everything but the Foundation keeps the scan's order.
    ordered.sort_by_key(|(_, manifest)| manifest["kind"] != "Foundation");
    ordered
}

pub fn apply(cluster: &dyn Cluster, scan: &ScanOutput) -> ApplyReport {
    let mut report = ApplyReport {
        context: cluster.context().to_string(),
        files: Vec::new(),
    };
    let mut namespaces: Vec<&str> = Vec::new();
    for (file, manifest) in order(&scan.manifests) {
        let kind = manifest["kind"].as_str().unwrap_or("?");
        let name = manifest["metadata"]["name"].as_str().unwrap_or("?");
        let mut applied = Applied {
            file: file.clone(),
            xr: format!("{kind}/{name}"),
            bytes: serde_json::to_vec(manifest).map_or(0, |body| body.len()),
            refused: None,
        };
        let namespace = manifest["metadata"]["namespace"]
            .as_str()
            .unwrap_or("default");
        if namespace != "default" && !namespaces.contains(&namespace) {
            namespaces.push(namespace);
            let created = cluster.apply(&json!({ "apiVersion": "v1", "kind": "Namespace", "metadata": { "name": namespace } }));
            if let Err(error) = created {
                applied.refused = Some(format!(
                    "its namespace {namespace} could not be created: {error}"
                ));
            }
        }
        if applied.refused.is_none() {
            applied.refused = cluster.apply(manifest).err();
        }
        match &applied.refused {
            None => log::info!("Applied {file} ({} bytes)", applied.bytes),
            Some(reason) => log::error!("{file} was not applied: {reason}"),
        }
        report.files.push(applied);
    }
    report
}

impl ApplyReport {
    pub fn refused(&self) -> impl Iterator<Item = &Applied> {
        self.files.iter().filter(|file| file.refused.is_some())
    }

    pub fn markdown(&self) -> String {
        let refused = self.refused().count();
        let mut md = format!(
            "## Apply\n\nApplied to the cluster `{}` with server-side apply: {} of {} generated manifests were accepted, {refused} refused.\n",
            self.context,
            self.files.len() - refused,
            self.files.len()
        );
        if refused > 0 {
            let _ = writeln!(md, "\n### Refused\n");
            for file in self.refused() {
                let reason = file.refused.as_deref().unwrap_or_default();
                let _ = writeln!(
                    md,
                    "- `{}` ({}, {} bytes): {reason}",
                    file.file, file.xr, file.bytes
                );
            }
        }
        let _ = writeln!(
            md,
            "\nThe largest object etcd stores by default is {REQUEST_LIMIT} bytes (1.5 MiB); the share of it each manifest takes is shown.\n\n| File | XR | Bytes | Of the limit | Accepted |\n|---|---|---:|---:|---|"
        );
        for file in &self.files {
            let _ = writeln!(
                md,
                "| `{}` | `{}` | {} | {:.1}% | {} |",
                file.file,
                file.xr,
                file.bytes,
                file.bytes as f64 * 100.0 / REQUEST_LIMIT as f64,
                if file.refused.is_none() { "yes" } else { "no" }
            );
        }
        md
    }
}

#[cfg(test)]
mod tests {
    use super::super::kube::tests::MemoryCluster;
    use super::*;
    use crate::commands::scan::domains::Inventory;

    fn manifest(kind: &str, name: &str, namespace: Option<&str>) -> (String, Value) {
        let mut document = json!({ "apiVersion": "aws.hops.ops.com.ai/v1alpha1", "kind": kind, "metadata": { "name": name }, "spec": {} });
        if let Some(namespace) = namespace {
            document["metadata"]["namespace"] = json!(namespace);
        }
        (format!("{}s/{name}.yaml", kind.to_lowercase()), document)
    }

    fn scan(manifests: Vec<(String, Value)>) -> ScanOutput {
        ScanOutput {
            manifests,
            inventory: Inventory::default(),
            report: Value::Null,
        }
    }

    #[test]
    fn the_foundation_goes_first_and_the_rest_keep_their_order() {
        let scan = scan(vec![
            manifest("Network", "edge", None),
            manifest("EKSCluster", "data", None),
            manifest("Foundation", "acme", None),
            manifest("EKSNodeGroup", "workers", None),
        ]);
        let cluster = MemoryCluster::default();
        let report = apply(&cluster, &scan);
        let applied: Vec<String> = cluster
            .applied
            .lock()
            .unwrap()
            .iter()
            .map(|object| object["kind"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            applied,
            ["Foundation", "Network", "EKSCluster", "EKSNodeGroup"]
        );
        assert_eq!(report.files[0].file, "foundations/acme.yaml");
        assert_eq!(report.refused().count(), 0);
        assert_eq!(
            report.files[0].bytes,
            serde_json::to_vec(&scan.manifests[2].1).unwrap().len()
        );
    }

    #[test]
    fn a_refused_manifest_is_named_with_the_reason_and_the_others_are_applied() {
        let scan = scan(vec![
            manifest("Foundation", "acme", None),
            manifest("Network", "edge", None),
            manifest("Network", "shared", None),
        ]);
        let mut cluster = MemoryCluster::default();
        cluster.refuses.insert(
            "Network/edge".to_string(),
            "The Network \"edge\" is invalid: spec.region: Required value".to_string(),
        );
        let report = apply(&cluster, &scan);
        assert_eq!(cluster.applied.lock().unwrap().len(), 2);
        let refused: Vec<&Applied> = report.refused().collect();
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].file, "networks/edge.yaml");
        let markdown = report.markdown();
        assert!(
            markdown.contains("2 of 3 generated manifests were accepted, 1 refused."),
            "{markdown}"
        );
        assert!(
            markdown.contains("- `networks/edge.yaml` (Network/edge, "),
            "{markdown}"
        );
        assert!(
            markdown
                .contains("bytes): The Network \"edge\" is invalid: spec.region: Required value"),
            "{markdown}"
        );
        assert!(
            markdown.contains("| `networks/shared.yaml` | `Network/shared` |"),
            "{markdown}"
        );
    }

    #[test]
    fn a_namespace_the_manifests_name_is_created_once_and_default_is_left_alone() {
        let scan = scan(vec![
            manifest("Foundation", "acme", Some("default")),
            manifest("Network", "edge", Some("platform")),
            manifest("Network", "shared", Some("platform")),
        ]);
        let cluster = MemoryCluster::default();
        apply(&cluster, &scan);
        let applied: Vec<String> = cluster
            .applied
            .lock()
            .unwrap()
            .iter()
            .map(|object| {
                format!(
                    "{}/{}",
                    object["kind"].as_str().unwrap(),
                    object["metadata"]["name"].as_str().unwrap()
                )
            })
            .collect();
        assert_eq!(
            applied,
            [
                "Foundation/acme",
                "Namespace/platform",
                "Network/edge",
                "Network/shared"
            ]
        );

        // A namespace that cannot be created is the reason its manifest is refused.
        let mut cluster = MemoryCluster::default();
        cluster
            .refuses
            .insert("Namespace/platform".to_string(), "forbidden".to_string());
        let report = apply(&cluster, &scan);
        assert_eq!(
            report.files[1].refused.as_deref(),
            Some("its namespace platform could not be created: forbidden")
        );
    }
}
