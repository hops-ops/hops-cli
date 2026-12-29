use super::demo::*;
use super::map::canonical;
use super::*;
use crate::commands::scan::aws::{AwsCall, AwsError, AwsReader, MemoryAws, ReplayAws};
use crate::commands::scan::core::{Ctx, Disposition, MapCtx, Unread};
use crate::commands::scan::domains::{self, Caller, Scope};
use crate::commands::scan::synth;
use serde_json::{json, Value};
use std::sync::Mutex;

const ACCOUNT: &str = "123456789012";
const REGION: &str = "us-west-2";
const OTHER_REGION: &str = "eu-central-1";
const THUMBPRINT: &str = "9e99a48a9960b14926bb7f3b02e22da2b0ab7280";


/// Failed reads of this domain's services. Other domains read in the same
/// scan; their failures are theirs to test.
fn own_unread(unread: &[Unread]) -> Vec<&Unread> {
    unread
        .iter()
        .filter(|unread| ["eks ", "iam ", "kms "].iter().any(|service| unread.call.starts_with(service)))
        .collect()
}

/// What one run of this domain produced.
struct Run {
    inventory: Inventory,
    out: MapCtx,
    unread: Vec<Unread>,
}

impl Run {
    fn state(&self, kind: &str, name: &str) -> &Disposition {
        entry_of(&self.out.ledger.entries, kind, name)
    }

    fn misfit(&self, kind: &str, name: &str) -> &str {
        match self.state(kind, name) {
            Disposition::Misfit { reason } => reason,
            other => panic!("{kind} {name} should be a misfit, found {other:?}"),
        }
    }

    fn document(&self, path: &str) -> &Value {
        let manifest = self
            .out
            .manifests
            .iter()
            .find(|manifest| manifest.path == path)
            .unwrap_or_else(|| panic!("no manifest at {path}; have {:?}", self.paths()));
        &manifest.document
    }

    fn spec(&self, path: &str) -> &Value {
        &self.document(path)["spec"]
    }

    fn paths(&self) -> Vec<&str> {
        self.out.manifests.iter().map(|manifest| manifest.path.as_str()).collect()
    }

    /// Entries of the kinds this domain accounts for.
    fn count(&self, kind: &str) -> usize {
        self.out.ledger.entries.iter().filter(|entry| entry.resource.kind == kind).count()
    }

    fn clean(&self) {
        assert!(own_unread(&self.unread).is_empty(), "{:?}", self.unread);
        assert_eq!(self.out.ledger.errors, Vec::<String>::new());
    }
}

// ---- the demo organization: the organization domain, then this one ----

fn demo_aws() -> MemoryAws {
    let mut aws = synth::acme();
    demo(&mut aws);
    aws
}

/// Runs only the organization domain (which names the accounts) and this
/// one, so that what other domains add to a scan cannot change the result.
fn demo_run_on(aws: &dyn AwsReader) -> Run {
    let regions = synth::DEMO_REGIONS.iter().map(|region| region.to_string()).collect();
    let ctx = Ctx::new(aws, regions);
    let caller = Caller {
        account: "111111111111".to_string(),
        arn: "arn:aws:iam::111111111111:user/scanner".to_string(),
    };
    let organization = domains::organization::collect(&ctx);
    let eks = collect(&ctx, &Scope { caller: &caller, organization: &organization, ipam: None });
    let inventory = domains::Inventory {
        caller,
        organization,
        eks,
        ..domains::Inventory::default()
    };
    let mut out = MapCtx::new("acme", "default", "default");
    domains::organization::map(&inventory, &mut out);
    map(&inventory, &mut out);
    Run {
        inventory: inventory.eks,
        out,
        unread: ctx.unread(),
    }
}

fn demo_run() -> Run {
    demo_run_on(&demo_aws())
}

fn entry_of<'e>(entries: &'e [crate::commands::scan::core::Entry], kind: &str, name: &str) -> &'e Disposition {
    let mut found = entries.iter().filter(|entry| {
        entry.resource.kind == kind && (entry.resource.name.as_deref() == Some(name) || entry.resource.id == name)
    });
    let entry = found.next().unwrap_or_else(|| panic!("no ledger entry for {kind} {name}"));
    assert!(found.next().is_none(), "{kind} {name} has more than one ledger entry");
    &entry.disposition
}

fn reason(disposition: &Disposition) -> &str {
    match disposition {
        Disposition::Misfit { reason } | Disposition::OutOfScope { reason } => reason,
        Disposition::Adopted { xr, path } => panic!("adopted by {xr} at {path}, expected a reason"),
    }
}

fn adopted(disposition: &Disposition) -> (&str, &str) {
    match disposition {
        Disposition::Adopted { xr, path } => (xr, path),
        other => panic!("expected an adopted resource, found {other:?}"),
    }
}

#[test]
fn demo_is_read_completely_and_every_resource_is_accounted_for_once() {
    let run = demo_run();
    run.clean();

    let mut paths: Vec<&str> = run.paths().into_iter().filter(|path| path.starts_with("clusters/")).collect();
    paths.sort();
    assert_eq!(
        paths,
        [
            "clusters/data-prod/eu-west-1/data.yaml",
            "clusters/data-prod/eu-west-1/data/node-groups/workers.yaml",
            "clusters/dev/eu-west-1/dev/node-groups/general.yaml",
            "clusters/storefront-prod/us-east-1/storefront.yaml",
            "clusters/storefront-prod/us-east-1/storefront/pod-identities/storefront.checkout.yaml",
        ]
    );

    assert_eq!(run.count("eks:cluster"), 5);
    assert_eq!(run.count("eks:nodegroup"), 5);
    assert_eq!(run.count("eks:addon"), 9);
    assert_eq!(run.count("eks:access-entry"), 10);
    assert_eq!(run.count("eks:pod-identity-association"), 2);
    assert_eq!(run.count("iam:role"), 15);
    assert_eq!(run.count("iam:policy"), 2);
    assert_eq!(run.count("kms:key"), 2);
    assert_eq!(run.count("iam:oidc-provider"), 1);
    // Everything read is in the ledger: nothing dropped, nothing twice.
    assert_eq!(run.inventory.clusters.len(), 5);
    assert_eq!(run.inventory.roles.len(), 15);
    assert_eq!(run.inventory.policies.len(), 2);
    // 27 adopted, 22 that do not fit, 2 out of scope: what Hops made is
    // imported, what was made by hand or changed since is not.
    let own = |entry: &&crate::commands::scan::core::Entry| !entry.resource.kind.starts_with("organizations:");
    let adopted = |entry: &&crate::commands::scan::core::Entry| matches!(entry.disposition, Disposition::Adopted { .. });
    let entries = &run.out.ledger.entries;
    assert_eq!(entries.iter().filter(own).count(), 51);
    assert_eq!(entries.iter().filter(own).filter(adopted).count(), 27);
    for entry in &run.out.ledger.entries {
        if let Disposition::Misfit { reason } | Disposition::OutOfScope { reason } = &entry.disposition {
            assert!(!reason.is_empty(), "{} has no reason", entry.resource.id);
        }
    }
}

#[test]
fn an_auto_mode_cluster_becomes_an_observe_only_autoekscluster() {
    let run = demo_run();
    assert_eq!(
        run.document("clusters/storefront-prod/us-east-1/storefront.yaml"),
        &json!({
            "apiVersion": "aws.hops.ops.com.ai/v1alpha1",
            "kind": "AutoEKSCluster",
            "metadata": { "name": "storefront", "namespace": "default" },
            "spec": {
                "managementPolicies": ["Observe"],
                "providerConfigRef": { "name": "storefront-prod", "kind": "ProviderConfig" },
                "externalName": "storefront",
                "clusterName": "storefront",
                "region": "us-east-1",
                "accountId": "666666666666",
                "version": "1.33",
                "subnetIds": ["subnet-0bc9bf57085b57f9a", "subnet-0bc9bf570b5b57f9a", "subnet-0bc9bf570a5b57f9a"],
                "privateAccess": true,
                "publicAccess": true,
                "encryptionEnabled": true,
                "kms": { "externalName": "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d" },
                "iam": {
                    "controlPlaneRole": { "externalName": "storefront-controlplane" },
                    "nodeRole": { "externalName": "storefront-node" },
                },
                // The node role's own entry is rendered by the composition.
                "accessEntries": [
                    {
                        "principalArn": "arn:aws:iam::666666666666:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_1f2e3d4c5b6a7980",
                        "type": "STANDARD",
                        "accessPolicies": [{
                            "policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy",
                            "accessScope": { "type": "cluster" },
                        }],
                    },
                    {
                        "principalArn": "arn:aws:iam::666666666666:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Developer_0a9b8c7d6e5f4a3b",
                        "type": "STANDARD",
                        "kubernetesGroups": ["storefront-developers"],
                        "accessPolicies": [{
                            "policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy",
                            "accessScope": { "type": "namespace", "namespaces": ["storefront", "checkout"] },
                        }],
                    },
                ],
                // Name and the hops.ops.com.ai tags are the composition's own.
                "tags": { "team": "storefront" },
                // Inside the cluster, so not visible to a scan.
                "nodeConfig": { "enabled": false },
                "storage": { "defaultClass": { "enabled": false } },
            },
        })
    );

    let entries = &run.out.ledger.entries;
    let xr = "AutoEKSCluster/storefront";
    assert_eq!(adopted(entry_of(entries, "eks:cluster", "storefront")), (xr, "spec"));
    assert_eq!(adopted(entry_of(entries, "iam:role", "storefront-controlplane")).0, xr);
    assert_eq!(adopted(entry_of(entries, "iam:role", "storefront-node")).0, xr);
    assert_eq!(
        adopted(entry_of(entries, "kms:key", "arn:aws:kms:us-east-1:666666666666:key/1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d")),
        (xr, "spec.kms")
    );
    assert_eq!(
        adopted(entry_of(entries, "eks:access-entry", "arn:aws:iam::666666666666:role/storefront-node")),
        (xr, "spec.iam.nodeRole (its access entry)")
    );
}

#[test]
fn a_standard_cluster_becomes_an_observe_only_ekscluster() {
    let run = demo_run();
    let provider = "arn:aws:iam::777777777777:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/0DBA13B4B2720E6073BEEEE5F7F1C367";
    assert_eq!(
        run.document("clusters/data-prod/eu-west-1/data.yaml"),
        &json!({
            "apiVersion": "aws.hops.ops.com.ai/v1alpha1",
            "kind": "EKSCluster",
            "metadata": { "name": "data", "namespace": "default" },
            "spec": {
                "managementPolicies": ["Observe"],
                "providerConfigRef": { "name": "data-prod", "kind": "ProviderConfig" },
                "externalName": "data",
                "clusterName": "data",
                "region": "eu-west-1",
                "accountId": "777777777777",
                "version": "1.32",
                "ipFamily": "ipv4",
                "subnetIds": ["subnet-0dba13b4b1720e607", "subnet-0dba13b4b4720e607", "subnet-0dba13b4b3720e607"],
                "privateAccess": true,
                "publicAccess": false,
                "encryptionEnabled": true,
                "kms": { "externalName": "9f8e7d6c-5b4a-4c3d-9e2f-1a0b9c8d7e6f" },
                "iam": {
                    "controlPlaneRole": { "externalName": "data-controlplane" },
                    "nodeRole": { "externalName": "data-node" },
                },
                "oidc": { "enabled": true, "externalName": provider },
                "accessEntries": [
                    { "principalArn": "arn:aws:iam::777777777777:role/data-batch-node", "type": "EC2_LINUX" },
                    {
                        "principalArn": "arn:aws:iam::777777777777:role/platform-admin",
                        "type": "STANDARD",
                        "accessPolicies": [{
                            "policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy",
                            "accessScope": { "type": "cluster" },
                        }],
                    },
                ],
                "addons": {
                    "vpcCni": {
                        "enabled": true,
                        "version": "v1.19.5-eksbuild.1",
                        "configurationValues": "{\"env\":{\"ENABLE_PREFIX_DELEGATION\":\"true\"}}",
                    },
                    "kubeProxy": { "enabled": true, "version": "v1.32.3-eksbuild.7" },
                    "podIdentityAgent": { "enabled": true, "version": "v1.3.7-eksbuild.2" },
                    "ebsCsi": { "enabled": true, "version": "v1.44.0-eksbuild.1" },
                    // Live CoreDNS has no configuration values; the package would add some.
                    "coredns": { "enabled": false },
                },
                "tags": { "cost-center": "data-platform", "environment": "prod" },
                // Not read, or inside the cluster.
                "fargate": { "enabled": false },
                "karpenter": { "enabled": false },
                "storage": { "defaultClass": { "enabled": false } },
            },
        })
    );

    let entries = &run.out.ledger.entries;
    let xr = "EKSCluster/data";
    assert_eq!(adopted(entry_of(entries, "iam:oidc-provider", provider)), (xr, "spec.oidc"));
    assert_eq!(adopted(entry_of(entries, "eks:addon", "data/vpc-cni")), (xr, "spec.addons.vpcCni"));
    assert_eq!(adopted(entry_of(entries, "eks:addon", "data/aws-ebs-csi-driver")), (xr, "spec.addons.ebsCsi"));
    assert_eq!(adopted(entry_of(entries, "iam:role", "data-ebs-csi")).0, xr);
    assert_eq!(
        adopted(entry_of(entries, "iam:policy", "data-ebs-csi")),
        (xr, "spec.addons.ebsCsi (its IAM policy)")
    );
    assert!(reason(entry_of(entries, "eks:addon", "data/coredns")).contains("no configuration values"));
    assert!(reason(entry_of(entries, "eks:addon", "data/amazon-cloudwatch-observability")).contains("only models"));
}

#[test]
fn managed_node_groups_become_their_own_xrs() {
    let run = demo_run();
    assert_eq!(
        run.document("clusters/data-prod/eu-west-1/data/node-groups/workers.yaml"),
        &json!({
            "apiVersion": "aws.hops.ops.com.ai/v1alpha1",
            "kind": "EKSNodeGroup",
            // From the node group's hops.ops.com.ai/eksnodegroup tag.
            "metadata": { "name": "data-workers", "namespace": "default" },
            "spec": {
                "managementPolicies": ["Observe"],
                "providerConfigRef": { "name": "data-prod", "kind": "ProviderConfig" },
                "cluster": { "name": "data", "type": "eksCluster" },
                "region": "eu-west-1",
                "accountId": "777777777777",
                "subnetIds": ["subnet-0062ccca0480451b8", "subnet-0062ccca0580451b8"],
                // The cluster XR owns this role; the node group only refers to it.
                "nodeRole": { "create": false, "arn": "arn:aws:iam::777777777777:role/data-node" },
                "nodeGroup": {
                    "name": "workers",
                    "externalName": "workers",
                    "capacityType": "ON_DEMAND",
                    "instanceTypes": ["m7g.large"],
                    "scaling": { "minSize": 2, "desiredSize": 3, "maxSize": 6 },
                    "labels": { "workload": "general" },
                    "updateConfig": { "maxUnavailable": 1 },
                    "amiType": "AL2023_ARM_64_STANDARD",
                    "releaseVersion": "1.32.3-20250519",
                    "diskSize": 20,
                },
                "tags": { "cost-center": "data-platform" },
            },
        })
    );
    let entries = &run.out.ledger.entries;
    assert_eq!(
        adopted(entry_of(entries, "eks:nodegroup", "data/workers")),
        ("EKSNodeGroup/data-workers", "spec.nodeGroup")
    );

    // The node group added in the console has none of the tags EKSNodeGroup
    // writes, and the package cannot leave them out.
    let batch = reason(entry_of(entries, "eks:nodegroup", "data/Spot_Batch"));
    assert_eq!(
        batch,
        "it does not carry exactly the tags EKSNodeGroup writes on what it manages; importing it would add the tags Name, hops.ops.com.ai/eksnodegroup, hops.ops.com.ai/managed"
    );
    assert_eq!(
        reason(entry_of(entries, "iam:role", "data-batch-node")),
        "the node group data/Spot_Batch that uses it does not fit"
    );

    // A node group Hops made for a cluster it does not manage brings its
    // role along.
    let general = run.spec("clusters/dev/eu-west-1/dev/node-groups/general.yaml");
    assert_eq!(general["cluster"], json!({ "name": "dev", "type": "external" }));
    assert_eq!(
        general["nodeRole"],
        json!({
            "create": false,
            "arn": "arn:aws:iam::999999999999:role/dev-general-node",
            "externalName": "dev-general-node",
            "name": "dev-general-node",
        })
    );
    assert_eq!(
        adopted(entry_of(entries, "iam:role", "dev-general-node")),
        ("EKSNodeGroup/dev-general", "spec.nodeRole")
    );
}

#[test]
fn a_pod_identity_association_becomes_a_podidentity() {
    let run = demo_run();
    assert_eq!(
        run.document(
            "clusters/storefront-prod/us-east-1/storefront/pod-identities/storefront.checkout.yaml"
        ),
        &json!({
            "apiVersion": "aws.hops.ops.com.ai/v1alpha1",
            "kind": "PodIdentity",
            // From the role's hops.ops.com.ai/podidentity tag.
            "metadata": { "name": "checkout", "namespace": "default" },
            "spec": {
                "managementPolicies": ["Observe"],
                "providerConfigRef": { "name": "storefront-prod", "kind": "ProviderConfig" },
                "region": "us-east-1",
                "clusterName": "storefront",
                "serviceAccount": { "name": "checkout", "namespace": "storefront" },
                "role": { "externalName": "storefront-checkout" },
                "roleNameOverride": "storefront-checkout",
                "association": { "externalName": "a-0storefront1checkout" },
                "managedPolicyArns": ["arn:aws:iam::aws:policy/AmazonSQSFullAccess"],
                "inlinePolicy": [{
                    "name": "orders-table",
                    "policy": "{\"Statement\":[{\"Action\":[\"dynamodb:GetItem\",\"dynamodb:PutItem\",\"dynamodb:Query\"],\"Effect\":\"Allow\",\"Resource\":\"arn:aws:dynamodb:us-east-1:666666666666:table/orders\"}],\"Version\":\"2012-10-17\"}",
                }],
                "tags": { "team": "storefront" },
            },
        })
    );
    let entries = &run.out.ledger.entries;
    assert_eq!(
        adopted(entry_of(entries, "eks:pod-identity-association", "storefront/storefront/checkout")),
        ("PodIdentity/checkout", "spec.association")
    );
    assert_eq!(
        adopted(entry_of(entries, "iam:role", "storefront-checkout")),
        ("PodIdentity/checkout", "spec.role")
    );
    // An association an add-on made for itself is the add-on's business.
    let owned = entry_of(entries, "eks:pod-identity-association", "data/amazon-cloudwatch/cloudwatch-agent");
    assert!(matches!(owned, Disposition::OutOfScope { reason } if reason.contains("amazon-cloudwatch-observability")));
    assert!(matches!(
        entry_of(entries, "iam:role", "data-cloudwatch-agent"),
        Disposition::OutOfScope { .. }
    ));
}

#[test]
fn demo_misfits_say_what_would_change() {
    let run = demo_run();
    let entries = &run.out.ledger.entries;
    let misfit = |kind: &str, name: &str| match entry_of(entries, kind, name) {
        Disposition::Misfit { reason } => reason.as_str(),
        other => panic!("{kind} {name} should be a misfit, found {other:?}"),
    };

    // An account that is not in the Foundation: nothing in it is reachable.
    for (kind, name) in [
        ("eks:cluster", "legacy"),
        ("eks:nodegroup", "legacy/nodes"),
        ("eks:addon", "legacy/vpc-cni"),
        ("iam:role", "eksClusterRole"),
        ("iam:role", "legacy-nodes"),
    ] {
        assert!(misfit(kind, name).contains("not one of the Foundation's accounts"), "{kind} {name}");
    }

    // An Auto Mode cluster made in the console.
    let shop = misfit("eks:cluster", "shop");
    for fragment in [
        "it does not carry exactly the tags AutoEKSCluster writes on what it manages; importing it would add the tags Name, hops.ops.com.ai/autoekscluster, hops.ops.com.ai/managed",
        "node pools are [general-purpose, system]",
        "always uses a role named shop-node",
        "not encrypted with a KMS key",
        "does not have the policy shop-resource-tagging attached",
    ] {
        assert!(shop.contains(fragment), "{fragment:?} missing from {shop:?}");
    }
    for name in ["AmazonEKSAutoClusterRole", "AmazonEKSAutoNodeRole"] {
        assert_eq!(misfit("iam:role", name), "its cluster shop does not fit AutoEKSCluster");
    }
    assert_eq!(
        misfit("eks:access-entry", "arn:aws:iam::888888888888:role/staging-admin"),
        "its cluster shop does not fit AutoEKSCluster"
    );

    // A standard cluster that still uses the aws-auth ConfigMap.
    let dev = misfit("eks:cluster", "dev");
    assert!(dev.contains("authentication mode is API_AND_CONFIG_MAP"), "{dev}");
    assert!(dev.contains("does not have the policy AmazonEC2ContainerRegistryPullOnly attached"), "{dev}");
    // Its own tag would be kept through spec.tags; the package's are missing.
    assert!(dev.contains("importing it would add the tags Name, hops.ops.com.ai/ekscluster, hops.ops.com.ai/managed;"), "{dev}");
    assert_eq!(misfit("eks:addon", "dev/coredns"), "its cluster dev does not fit EKSCluster");
    assert!(misfit("eks:nodegroup", "dev/gpu").contains("launch template lt-0d3v9pu0000000001"));
    assert_eq!(misfit("iam:role", "dev-eks-nodes"), "the node group dev/gpu that uses it does not fit");

    assert!(run.out.manifests.iter().all(|manifest| !manifest.path.contains("/shop")
        && !manifest.path.contains("/legacy")
        && manifest.path != "clusters/dev/eu-west-1/dev.yaml"));
}

#[test]
fn every_generated_xr_is_observe_only_and_names_its_provider_config() {
    let run = demo_run();
    let mut names = std::collections::BTreeSet::new();
    for manifest in run.out.manifests.iter().filter(|manifest| manifest.path.starts_with("clusters/")) {
        let document = &manifest.document;
        assert_eq!(document["spec"]["managementPolicies"], json!(["Observe"]), "{}", manifest.path);
        assert!(document["spec"]["providerConfigRef"]["name"].is_string(), "{}", manifest.path);
        assert!(
            names.insert((document["kind"].to_string(), document["metadata"]["name"].to_string())),
            "{} repeats a name",
            manifest.path
        );
        // serde_yaml must be able to write it.
        serde_yaml::to_string(document).expect("YAML");
    }
}

#[test]
fn a_recorded_demo_replays_to_the_same_result() {
    let aws = demo_aws();
    let dir = std::env::temp_dir().join(format!("hops-scan-eks-test-{}", uuid::Uuid::new_v4()));
    aws.dump(&dir).unwrap();
    let live = demo_run_on(&aws);
    let replayed = demo_run_on(&ReplayAws::new(dir.clone()));
    std::fs::remove_dir_all(&dir).unwrap();

    replayed.clean();
    assert_eq!(
        serde_json::to_value(&replayed.out.ledger.entries).unwrap(),
        serde_json::to_value(&live.out.ledger.entries).unwrap()
    );
    let documents = |run: &Run| -> Vec<(String, Value)> {
        run.out
            .manifests
            .iter()
            .map(|manifest| (manifest.path.clone(), manifest.document.clone()))
            .collect()
    };
    assert_eq!(documents(&replayed), documents(&live));
    assert_eq!(documents(&live).len(), 5);
}

// ---- one account without an organization, through collect and map ----

fn collect_and_map(aws: &dyn AwsReader, regions: &[&str], management_account: Option<&str>) -> Run {
    let ctx = Ctx::new(aws, regions.iter().map(|region| region.to_string()).collect());
    let caller = Caller {
        account: ACCOUNT.to_string(),
        arn: format!("arn:aws:iam::{ACCOUNT}:user/scanner"),
    };
    let organization = domains::organization::Inventory::default();
    let inventory = domains::Inventory {
        eks: collect(&ctx, &Scope { caller: &caller, organization: &organization, ipam: None }),
        ..domains::Inventory::default()
    };
    let mut out = MapCtx::new("acme", "default", "default");
    out.management_account = management_account.map(str::to_string);
    map(&inventory, &mut out);
    Run {
        inventory: inventory.eks,
        out,
        unread: ctx.unread(),
    }
}

/// Builds made-up answers, lets `spoil` break some, then scans.
fn run_with(build: impl FnOnce(&mut Fake), spoil: impl FnOnce(&mut MemoryAws)) -> Run {
    let mut aws = MemoryAws::default();
    let mut fake = Fake::new(&mut aws);
    build(&mut fake);
    fake.finish(&[ACCOUNT], &[REGION, OTHER_REGION]);
    spoil(&mut aws);
    collect_and_map(&aws, &[REGION, OTHER_REGION], None)
}

fn run(build: impl FnOnce(&mut Fake)) -> Run {
    run_with(build, |_| {})
}

fn standard_node_policies() -> Vec<String> {
    ["AmazonEKSWorkerNodePolicy", "AmazonEC2ContainerRegistryPullOnly", "AmazonEKS_CNI_Policy"]
        .map(aws_policy)
        .to_vec()
}

/// A standard cluster Hops made, with its roles: it fits EKSCluster as it
/// is, and `change` makes it not.
fn standard(fake: &mut Fake, region: &str, name: &str, change: impl FnOnce(&mut Value, &mut Parts)) {
    standard_as(fake, region, (name, name, &[]), change)
}

/// The same, made by an XR named `xr` with `custom` in its `spec.tags`.
fn standard_as(
    fake: &mut Fake,
    region: &str,
    (name, xr, custom): (&str, &str, &[(&str, &str)]),
    change: impl FnOnce(&mut Value, &mut Parts),
) {
    let tags = |resource: &str| hops_tags(resource, "EKSCluster", xr, custom);
    let node_role = role_arn(ACCOUNT, &format!("{name}-node"));
    fake.role(
        ACCOUNT,
        &format!("{name}-controlplane"),
        cluster_trust(),
        &[aws_policy("AmazonEKSClusterPolicy")],
        role_tags(&tags(&format!("{name}-controlplane"))),
    );
    fake.role(
        ACCOUNT,
        &format!("{name}-node"),
        node_trust(),
        &standard_node_policies(),
        role_tags(&tags(&format!("{name}-node"))),
    );
    let mut cluster = cluster(ACCOUNT, region, name, &format!("{name}-controlplane"));
    cluster["tags"] = tag_map(&tags(name));
    let mut parts = Parts {
        entries: vec![entry(&node_role, "EC2_LINUX", &[], &[])],
        ..Parts::default()
    };
    change(&mut cluster, &mut parts);
    fake.cluster(ACCOUNT, region, cluster, parts);
}

const KEY_ID: &str = "11111111-2222-4333-8444-555555555555";

/// An Auto Mode cluster Hops made: it fits AutoEKSCluster as it is.
fn auto(fake: &mut Fake, region: &str, name: &str, change: impl FnOnce(&mut Value, &mut Parts)) {
    let tags = |resource: &str| hops_tags(resource, "AutoEKSCluster", name, &[]);
    let node_role = role_arn(ACCOUNT, &format!("{name}-node"));
    let mut cluster_policies = auto_cluster_policies();
    cluster_policies.push(format!("arn:aws:iam::{ACCOUNT}:policy/{name}-resource-tagging"));
    fake.role(
        ACCOUNT,
        &format!("{name}-controlplane"),
        cluster_trust(),
        &cluster_policies,
        role_tags(&tags(&format!("{name}-controlplane"))),
    );
    fake.role(
        ACCOUNT,
        &format!("{name}-node"),
        node_trust(),
        &["AmazonEC2ContainerRegistryPullOnly", "AmazonEKSWorkerNodeMinimalPolicy"].map(aws_policy),
        role_tags(&tags(&format!("{name}-node"))),
    );
    let key = fake.key(
        (ACCOUNT, region, KEY_ID),
        &format!("Encryption key for EKS secrets in cluster {name}"),
        &[&format!("alias/{name}-secrets")],
        &tags(&format!("{name}-secrets")),
    );
    let mut cluster = cluster(ACCOUNT, region, name, &format!("{name}-controlplane"));
    auto_mode(&mut cluster, &node_role, &["general-purpose"]);
    encrypt(&mut cluster, &key);
    cluster["tags"] = tag_map(&tags(name));
    let mut parts = Parts {
        entries: vec![entry(&node_role, "EC2", &[], &[("AmazonEKSAutoNodePolicy", "cluster", &[])])],
        ..Parts::default()
    };
    change(&mut cluster, &mut parts);
    fake.cluster(ACCOUNT, region, cluster, parts);
}

/// A managed node group made through an EKSNodeGroup named `xr`.
fn hops_nodegroup(name: &str, xr: &str, node_role: &str) -> Value {
    let mut group = nodegroup(name, &role_arn(ACCOUNT, node_role), "ON_DEMAND");
    group["tags"] = tag_map(&hops_tags(name, "EKSNodeGroup", xr, &[]));
    group
}

/// A role made through a PodIdentity named `xr`.
fn pod_role(fake: &mut Fake, name: &str, xr: &str, attached: &[String]) {
    fake.role(
        ACCOUNT,
        name,
        pod_identity_trust(),
        attached,
        role_tags(&hops_tags(name, "PodIdentity", xr, &[])),
    );
}

fn cluster_path(name: &str) -> String {
    format!("clusters/{ACCOUNT}/{REGION}/{name}.yaml")
}

fn eks_call(operation: &str, region: &str) -> AwsCall {
    AwsCall::new("eks", operation).account(ACCOUNT).region(region)
}

fn iam_call(operation: &str, role: &str) -> AwsCall {
    AwsCall::new("iam", operation).account(ACCOUNT).arg("--role-name", role)
}

#[test]
fn the_test_baselines_fit() {
    let run = run(|fake| {
        standard(fake, REGION, "app", |_, _| {});
        auto(fake, REGION, "auto", |_, _| {});
    });
    run.clean();
    // Without an organization the account directory is the account id and
    // the provider config is the Foundation's own.
    assert_eq!(run.paths(), [cluster_path("app"), cluster_path("auto")]);
    for name in ["app", "auto"] {
        let spec = run.spec(&cluster_path(name));
        assert_eq!(spec["providerConfigRef"], json!({ "name": "default", "kind": "ProviderConfig" }));
        assert_eq!(spec["iam"]["nodeRole"]["externalName"], format!("{name}-node"));
        assert!(spec.get("tags").is_none());
        assert!(spec.get("accessEntries").is_none());
    }
    let app = run.spec(&cluster_path("app"));
    // No encryption, no OIDC provider, no add-ons: all said out loud,
    // because the package's defaults would create each of them.
    assert_eq!(app["encryptionEnabled"], false);
    assert!(app.get("kms").is_none());
    assert_eq!(app["oidc"], json!({ "enabled": false }));
    for addon in ["vpcCni", "coredns", "kubeProxy", "podIdentityAgent", "ebsCsi"] {
        assert_eq!(app["addons"][addon], json!({ "enabled": false }));
    }
    assert!(run.spec(&cluster_path("auto")).get("oidc").is_none());
    // Two clusters, their four roles, the Auto Mode cluster's tagging policy
    // and key, and two node access entries.
    assert_eq!(run.out.ledger.counts(), (10, 0, 0));
}

fn policy_call(operation: &str, name: &str) -> AwsCall {
    let arn = format!("arn:aws:iam::{ACCOUNT}:policy/{name}");
    AwsCall::new("iam", operation).account(ACCOUNT).arg("--policy-arn", &arn)
}

#[test]
fn customer_managed_policies_of_the_roles_are_read_and_accounted_for() {
    let with_pod = |fake: &mut Fake| {
        auto(fake, REGION, "auto", |_, parts| {
            parts.associations.push(association("a-1", "team", "app", &role_arn(ACCOUNT, "pod")))
        });
        let attached = [aws_policy("ReadOnlyAccess"), format!("arn:aws:iam::{ACCOUNT}:policy/team-buckets")];
        pod_role(fake, "pod", "app-pod", &attached);
        let document = json!({ "Version": "2012-10-17", "Statement": [{ "Effect": "Allow", "Action": "s3:Get*", "Resource": "*" }] });
        fake.policy(ACCOUNT, "team-buckets", document, &[("team".to_string(), "app".to_string())]);
    };
    let run = run(with_pod);
    // Only the account's own policies are read: an AWS managed policy has no
    // answer here, and asking for one would be an unread call.
    run.clean();
    let names: Vec<&str> = run.inventory.policies.iter().map(|policy| policy.name.as_str()).collect();
    assert_eq!(names, ["auto-resource-tagging", "team-buckets"]);
    let buckets = &run.inventory.policies[1];
    assert_eq!(buckets.arn, format!("arn:aws:iam::{ACCOUNT}:policy/team-buckets"));
    assert_eq!((buckets.account.as_str(), buckets.path.as_str()), (ACCOUNT, "/"));
    assert_eq!(buckets.document.as_ref().unwrap()["Statement"][0]["Action"], "s3:Get*");
    assert_eq!(buckets.tags["team"], "app");
    assert_eq!(buckets.description, None);

    // The policy AutoEKSCluster renders is imported with the cluster.
    assert_eq!(
        adopted(run.state("iam:policy", "auto-resource-tagging")),
        ("AutoEKSCluster/auto", "spec.iam.controlPlaneRole (its tagging policy)")
    );
    // One a PodIdentity attaches by ARN is not rendered by anything.
    let pod = run.spec(&format!("clusters/{ACCOUNT}/{REGION}/auto/pod-identities/team.app.yaml"));
    assert_eq!(pod["managedPolicyArns"], json!([buckets.arn, aws_policy("ReadOnlyAccess")]));
    match run.state("iam:policy", "team-buckets") {
        Disposition::OutOfScope { reason } => assert!(reason.contains("no generated manifest renders it"), "{reason}"),
        other => panic!("expected out of scope, found {other:?}"),
    }

    // A policy that cannot be read is noted and is nowhere; the cluster,
    // whose fit is that the policy is attached, is still imported.
    let denied = run_with(with_pod, |aws| aws.fail(policy_call("get-policy", "auto-resource-tagging"), "AccessDenied", "no"));
    assert_eq!(denied.unread.len(), 1);
    assert_eq!(denied.inventory.policies.len(), 1);
    assert_eq!(denied.count("iam:policy"), 1);
    assert_eq!(adopted(denied.state("eks:cluster", "auto")).0, "AutoEKSCluster/auto");

    // A document that cannot be read is unknown, not empty.
    let version = policy_call("get-policy-version", "auto-resource-tagging").arg("--version-id", "v1");
    let undocumented = run_with(with_pod, |aws| aws.fail(version, "AccessDenied", "no"));
    assert_eq!(undocumented.unread.len(), 1);
    assert_eq!(undocumented.inventory.policies[0].document, None);
    assert_eq!(adopted(undocumented.state("iam:policy", "auto-resource-tagging")).0, "AutoEKSCluster/auto");
}

#[test]
fn an_account_without_clusters_costs_one_call_per_region() {
    // Only `list-clusters` has an answer: any other call would be unread.
    let mut aws = MemoryAws::default();
    for region in [REGION, OTHER_REGION] {
        aws.answer(eks_call("list-clusters", region), json!({ "clusters": [] }));
    }
    let run = collect_and_map(&aws, &[REGION, OTHER_REGION], None);
    run.clean();
    assert!(run.inventory.clusters.is_empty() && run.inventory.roles.is_empty());
    assert!(run.out.manifests.is_empty());
    assert!(run.out.ledger.entries.is_empty());
}

#[test]
fn an_answer_without_its_list_means_nothing_there() {
    // Every list of this domain answered with `{}`.
    struct Nothing;
    impl AwsReader for Nothing {
        fn call(&self, _: &AwsCall) -> Result<Value, AwsError> {
            Ok(json!({}))
        }
    }
    let run = collect_and_map(&Nothing, &[REGION], None);
    run.clean();
    assert!(run.unread.is_empty());
    assert!(run.inventory.clusters.is_empty());
    assert!(run.out.ledger.entries.is_empty() && run.out.manifests.is_empty());

    // A cluster whose child lists are all `{}` has no children.
    let bare = run_with(
        |fake| standard(fake, REGION, "app", |_, _| {}),
        |aws| {
            for operation in ["list-nodegroups", "list-addons", "list-pod-identity-associations"] {
                aws.answer(eks_call(operation, REGION).arg("--cluster-name", "app"), json!({}));
            }
            aws.answer(
                AwsCall::new("iam", "list-open-id-connect-providers").account(ACCOUNT),
                json!({ "OpenIDConnectProviderList": null }),
            );
        },
    );
    bare.clean();
    assert_eq!(bare.paths(), [cluster_path("app")]);

    // A list of the wrong type is not "nothing there".
    let odd = run_with(
        |fake| standard(fake, REGION, "app", |_, _| {}),
        |aws| aws.answer(eks_call("list-clusters", OTHER_REGION), json!({ "clusters": "none" })),
    );
    assert_eq!(odd.unread.len(), 1);
    assert_eq!(odd.unread[0].code, "UnexpectedAnswer");
}

#[test]
fn a_denied_cluster_list_is_unread_not_empty() {
    let run = run_with(
        |fake| standard(fake, REGION, "app", |_, _| {}),
        |aws| aws.fail(eks_call("list-clusters", OTHER_REGION), "AccessDeniedException", "not authorized"),
    );
    assert_eq!(run.unread.len(), 1);
    assert_eq!(run.unread[0].code, "AccessDeniedException");
    assert!(run.unread[0].call.contains("list-clusters"));
    // The region that could be read is still mapped.
    assert_eq!(run.paths(), [cluster_path("app")]);
}

#[test]
fn a_cluster_that_cannot_be_described_is_unread_and_not_in_the_ledger() {
    let describe = || eks_call("describe-cluster", REGION).arg("--name", "app");
    let denied = run_with(
        |fake| standard(fake, REGION, "app", |_, _| {}),
        |aws| aws.fail(describe(), "AccessDeniedException", "not authorized"),
    );
    assert_eq!(denied.unread.len(), 1);
    assert!(denied.out.ledger.entries.is_empty());

    // A cluster that was listed has a description; an answer without one is
    // not read as an empty cluster.
    for answer in [json!({}), json!({ "Cluster": { "name": "app" } }), json!({ "cluster": [] })] {
        let odd = run_with(
            |fake| standard(fake, REGION, "app", |_, _| {}),
            |aws| aws.answer(describe(), answer),
        );
        assert_eq!(odd.unread[0].code, "UnexpectedAnswer");
        assert!(odd.out.ledger.entries.is_empty());
    }
}

#[test]
fn unread_children_are_never_taken_for_absent() {
    let of_cluster = |operation: &str| eks_call(operation, REGION).arg("--cluster-name", "app");

    let entries = run_with(
        |fake| standard(fake, REGION, "app", |_, _| {}),
        |aws| aws.fail(of_cluster("list-access-entries"), "AccessDeniedException", "no"),
    );
    assert_eq!(entries.unread.len(), 1);
    assert_eq!(entries.inventory.clusters[0].unread, ["access entries"]);
    assert!(entries.misfit("eks:cluster", "app").contains("could not read its access entries"));

    // Without the add-on list, "no add-ons" cannot be written into the spec.
    let addons = run_with(
        |fake| standard(fake, REGION, "app", |_, _| {}),
        |aws| aws.fail(of_cluster("list-addons"), "ThrottlingException", "slow down"),
    );
    assert!(addons.misfit("eks:cluster", "app").contains("could not read its add-ons"));

    // One add-on that cannot be described has the same effect.
    let addon = run_with(
        |fake| standard(fake, REGION, "app", |_, parts| parts.addons.push(addon("vpc-cni", "v1.19.5-eksbuild.1"))),
        |aws| aws.fail(of_cluster("describe-addon").arg("--addon-name", "vpc-cni"), "AccessDeniedException", "no"),
    );
    assert!(addon.misfit("eks:cluster", "app").contains("could not read its add-ons"));

    // An Auto Mode cluster has no add-ons in its spec, so it does not care.
    let auto_addons = run_with(
        |fake| auto(fake, REGION, "auto", |_, _| {}),
        |aws| {
            aws.fail(
                eks_call("list-addons", REGION).arg("--cluster-name", "auto"),
                "AccessDeniedException",
                "no",
            )
        },
    );
    assert_eq!(auto_addons.unread.len(), 1);
    assert_eq!(auto_addons.paths(), [cluster_path("auto")]);

    // Node groups are their own XRs: the cluster still fits, the hole is reported.
    let nodegroups = run_with(
        |fake| standard(fake, REGION, "app", |_, _| {}),
        |aws| aws.fail(of_cluster("list-nodegroups"), "AccessDeniedException", "no"),
    );
    assert_eq!(nodegroups.unread.len(), 1);
    assert_eq!(nodegroups.paths(), [cluster_path("app")]);

    let policies = run_with(
        |fake| {
            standard(fake, REGION, "app", |_, parts| {
                parts.entries.push(entry(&role_arn(ACCOUNT, "admin"), "STANDARD", &[], &[]))
            })
        },
        |aws| {
            aws.fail(
                of_cluster("list-associated-access-policies").arg("--principal-arn", &role_arn(ACCOUNT, "admin")),
                "AccessDeniedException",
                "no",
            )
        },
    );
    assert!(policies.misfit("eks:cluster", "app").contains("could not read the access policies"));
}

#[test]
fn an_unreadable_role_is_a_reason_not_a_guess() {
    let role = run_with(
        |fake| standard(fake, REGION, "app", |_, _| {}),
        |aws| aws.fail(iam_call("get-role", "app-controlplane"), "AccessDenied", "no"),
    );
    assert_eq!(role.unread.len(), 1);
    assert!(role.misfit("eks:cluster", "app").contains("its cluster role"));
    assert!(role.misfit("eks:cluster", "app").contains("could not be read"));
    // The node role was read, and belongs to a cluster that does not fit.
    assert_eq!(role.misfit("iam:role", "app-node"), "its cluster app does not fit EKSCluster");

    let attachments = run_with(
        |fake| standard(fake, REGION, "app", |_, _| {}),
        |aws| aws.fail(iam_call("list-attached-role-policies", "app-node"), "AccessDenied", "no"),
    );
    assert!(attachments
        .misfit("eks:cluster", "app")
        .contains("policies attached to its node role app-node could not be read"));
}

#[test]
fn answers_with_missing_or_odd_keys_do_not_panic() {
    let run = run(|fake| {
        // Nothing but a name.
        fake.cluster(ACCOUNT, REGION, json!({ "name": "bare" }), Parts::default());
        // Every key the mapping looks at has the wrong type.
        fake.cluster(
            ACCOUNT,
            REGION,
            json!({
                "name": "odd",
                "status": "ACTIVE",
                "version": 1.33,
                "roleArn": ["not", "a", "string"],
                "resourcesVpcConfig": "none",
                "kubernetesNetworkConfig": [],
                "logging": { "clusterLogging": {} },
                "identity": null,
                "tags": ["a"],
                "encryptionConfig": {},
                "accessConfig": "API",
                "computeConfig": { "enabled": "yes" },
            }),
            Parts {
                nodegroups: vec![json!({ "nodegroupName": "ng", "status": "ACTIVE", "scalingConfig": [], "taints": {} })],
                addons: vec![json!({ "addonName": "vpc-cni" })],
                entries: vec![(json!({ "principalArn": "arn:aws:iam::123456789012:user/x" }), vec![json!({})])],
                associations: vec![json!({ "associationId": "a-1" })],
            },
        );
    });
    run.clean();
    assert!(matches!(
        run.state("eks:cluster", "bare"),
        Disposition::OutOfScope { reason } if reason.contains("its status is not set")
    ));
    let odd = run.misfit("eks:cluster", "odd");
    for fragment in [
        "Kubernetes version could not be read",
        "subnets could not be read",
        "authentication mode is not set",
        "API endpoint access could not be read",
        "its cluster role not set could not be read",
    ] {
        assert!(odd.contains(fragment), "{fragment:?} missing from {odd:?}");
    }
    assert!(run.misfit("eks:nodegroup", "odd/ng").contains("capacity type is not set"));
    assert!(run.misfit("eks:pod-identity-association", "odd//").contains("could not be read"));
    assert!(run.out.manifests.is_empty());
    // 2 clusters, and odd's node group, add-on, access entry and association.
    assert_eq!(run.out.ledger.entries.len(), 6);
}

#[test]
fn a_cluster_that_is_not_running_is_out_of_scope_with_its_parts() {
    let run = run(|fake| {
        standard(fake, REGION, "app", |cluster, parts| {
            cluster["status"] = json!("DELETING");
            parts.nodegroups.push(nodegroup("ng", &role_arn(ACCOUNT, "app-node"), "ON_DEMAND"));
            parts.addons.push(addon("vpc-cni", "v1.19.5-eksbuild.1"));
        })
    });
    run.clean();
    assert!(run.out.manifests.is_empty());
    assert_eq!(run.out.ledger.counts(), (0, 0, 6));
    assert!(matches!(
        run.state("eks:nodegroup", "app/ng"),
        Disposition::OutOfScope { reason } if reason == "its cluster app is not running"
    ));
}

#[test]
fn a_cluster_outside_the_foundation_is_a_misfit_with_everything_in_it() {
    let mut aws = MemoryAws::default();
    let mut fake = Fake::new(&mut aws);
    standard(&mut fake, REGION, "app", |_, parts| {
        parts.nodegroups.push(nodegroup("ng", &role_arn(ACCOUNT, "ng-role"), "ON_DEMAND"));
        parts.associations.push(association("a-1", "default", "app", &role_arn(ACCOUNT, "app-pod")));
    });
    fake.role(ACCOUNT, "ng-role", node_trust(), &[], json!({}));
    fake.role(ACCOUNT, "app-pod", pod_identity_trust(), &[], json!({}));
    fake.finish(&[ACCOUNT], &[REGION]);
    // An organization whose Foundation does not have this account.
    let run = collect_and_map(&aws, &[REGION], Some("000000000000"));
    run.clean();
    assert!(run.out.manifests.is_empty());
    assert_eq!(run.out.ledger.counts(), (0, 8, 0));
    for entry in &run.out.ledger.entries {
        assert!(reason(&entry.disposition).contains("not one of the Foundation's accounts"));
    }
}

#[test]
fn clusters_with_one_name_do_not_clash() {
    // Two control planes each made a cluster "app" with a node group
    // "workers", in two regions of one account. Both land in one namespace.
    let run = run(|fake| {
        for region in [REGION, OTHER_REGION] {
            standard(fake, region, "app", |_, parts| {
                parts.nodegroups.push(hops_nodegroup("workers", "app-workers", "app-workers-node"))
            });
        }
        fake.role(
            ACCOUNT,
            "app-workers-node",
            node_trust(),
            &[],
            role_tags(&hops_tags("app-workers-node", "EKSNodeGroup", "app-workers", &[])),
        );
    });
    run.clean();

    // The packages name what they create after the cluster, so only one
    // cluster of a name can be imported into a namespace.
    let arn = |region: &str| format!("arn:aws:eks:{region}:{ACCOUNT}:cluster/app");
    assert_eq!(adopted(run.state("eks:cluster", &arn(REGION))).0, "EKSCluster/app");
    let second = run.misfit("eks:cluster", &arn(OTHER_REGION));
    assert!(second.contains("another imported cluster is also named app"), "{second}");

    // The same goes for the node groups: the first is imported with the
    // role, the second would need the same resource name.
    let first = run.spec(&format!("clusters/{ACCOUNT}/{REGION}/app/node-groups/workers.yaml"));
    assert_eq!(first["cluster"]["type"], "eksCluster");
    assert_eq!(first["nodeRole"]["externalName"], "app-workers-node");
    let other = run
        .out
        .ledger
        .entries
        .iter()
        .find(|entry| entry.resource.kind == "eks:nodegroup" && entry.resource.region.as_deref() == Some(OTHER_REGION))
        .expect("the second node group");
    assert!(reason(&other.disposition).contains("already has the resource name workers"));
    assert_eq!(run.out.manifests.len(), 2);
    assert_eq!(run.count("iam:role"), 3);
}

#[test]
fn a_role_two_clusters_share_is_owned_once() {
    let run = run(|fake| {
        standard(fake, REGION, "one", |_, _| {});
        standard(fake, REGION, "two", |cluster, _| cluster["roleArn"] = json!(role_arn(ACCOUNT, "one-controlplane")));
    });
    run.clean();
    assert_eq!(adopted(run.state("iam:role", "one-controlplane")).0, "EKSCluster/one");
    assert!(run
        .misfit("eks:cluster", "two")
        .contains("its cluster role one-controlplane is also used by another cluster or manifest"));
    assert_eq!(run.paths(), [cluster_path("one")]);
}

#[test]
fn a_cluster_name_kubernetes_or_yaml_rejects_is_a_misfit() {
    let run = run(|fake| {
        standard(fake, REGION, "Team_A", |_, parts| {
            parts.nodegroups.push(hops_nodegroup("workers", "team-a-workers", "Team_A-node"));
            parts.associations.push(association("a-1", "default", "app", &role_arn(ACCOUNT, "pod")));
        });
        pod_role(fake, "pod", "pod", &[]);
        // Valid Kubernetes names that YAML reads as a number and a boolean.
        standard(fake, REGION, "2024", |_, _| {});
        standard(fake, OTHER_REGION, "true", |_, _| {});
    });
    run.clean();
    for name in ["Team_A", "2024", "true"] {
        assert!(run.misfit("eks:cluster", name).contains("is not a lowercase Kubernetes name"), "{name}");
    }
    // The node group does not derive names from the cluster's, so it is
    // imported; the role is the cluster's, and only referred to.
    let path = format!("clusters/{ACCOUNT}/{REGION}/Team_A/node-groups/workers.yaml");
    assert_eq!(run.paths(), [path.as_str()]);
    assert_eq!(run.out.manifests[0].document["metadata"]["name"], "team-a-workers");
    assert_eq!(run.spec(&path)["cluster"], json!({ "name": "Team_A", "type": "external" }));
    assert_eq!(
        run.spec(&path)["nodeRole"],
        json!({ "create": false, "arn": "arn:aws:iam::123456789012:role/Team_A-node" })
    );
    assert!(run.misfit("iam:role", "Team_A-node").contains("node groups refer to it by ARN instead"));
    assert!(run
        .misfit("eks:pod-identity-association", "Team_A/default/app")
        .contains("not a lowercase Kubernetes name"));
    assert!(run.misfit("iam:role", "pod").contains("does not fit"));
}

#[test]
fn the_xr_is_named_after_the_hops_tag_and_spec_tags_hold_the_rest() {
    let run = run(|fake| {
        standard_as(fake, REGION, ("app", "platform", &[("owner", "platform-team")]), |cluster, _| {
            // What the provider and AWS add is neither the package's nor the owner's.
            cluster["tags"]["crossplane-kind"] = json!("cluster.eks.aws.m.upbound.io");
            cluster["tags"]["crossplane-name"] = json!("app");
            cluster["tags"]["crossplane-providerconfig"] = json!("default");
            cluster["tags"]["aws:cloudformation:stack-name"] = json!("x");
        });
    });
    run.clean();
    let manifest = &run.out.manifests[0].document;
    assert_eq!(manifest["metadata"]["name"], "platform");
    assert_eq!(manifest["spec"]["clusterName"], "app");
    assert_eq!(manifest["spec"]["tags"], json!({ "owner": "platform-team" }));
    assert_eq!(adopted(run.state("eks:cluster", "app")).0, "EKSCluster/platform");
}

/// The packages write `Name` and two Hops tags on everything, next to
/// `spec.tags`, and nothing in a spec can stop them.
#[test]
fn a_resource_whose_tags_an_import_would_change_is_a_misfit() {
    let role = |fake: &mut Fake, name: &str, tags: Vec<(String, String)>| {
        let (trust, policies) = if name.ends_with("-node") {
            (node_trust(), standard_node_policies())
        } else {
            (cluster_trust(), vec![aws_policy("AmazonEKSClusterPolicy")])
        };
        fake.role(ACCOUNT, name, trust, &policies, role_tags(&tags));
    };
    let cases: Vec<(&str, Box<dyn FnOnce(&mut Fake)>)> = vec![
        // Made by hand: no tags at all.
        (
            "it does not carry exactly the tags EKSCluster writes on what it manages; importing it would add the tags Name, hops.ops.com.ai/ekscluster, hops.ops.com.ai/managed",
            Box::new(|fake| standard(fake, REGION, "app", |cluster, _| cluster["tags"] = json!({}))),
        ),
        // A Hops tag that cannot be an XR's name.
        (
            "importing it would change the tags hops.ops.com.ai/ekscluster",
            Box::new(|fake| {
                standard(fake, REGION, "app", |cluster, _| {
                    cluster["tags"]["hops.ops.com.ai/ekscluster"] = json!("Not A Name")
                })
            }),
        ),
        (
            "importing it would change the tags Name",
            Box::new(|fake| standard(fake, REGION, "app", |cluster, _| cluster["tags"]["Name"] = json!("App"))),
        ),
        // A tag on the cluster goes into spec.tags, and from there onto
        // everything else the XR renders.
        (
            "its cluster role app-controlplane does not carry exactly the tags the package writes on what it manages; importing it would add the tags team",
            Box::new(|fake| standard(fake, REGION, "app", |cluster, _| cluster["tags"]["team"] = json!("a"))),
        ),
        // A tag only a role has would be taken off it.
        (
            "its node role app-node does not carry exactly the tags the package writes on what it manages; importing it would remove the tags owner",
            Box::new(move |fake| {
                standard(fake, REGION, "app", |_, _| {});
                role(fake, "app-node", hops_tags("app-node", "EKSCluster", "app", &[("owner", "me")]));
            }),
        ),
        (
            "its cluster role app-controlplane does not carry exactly the tags the package writes on what it manages; importing it would change the tags Name",
            Box::new(move |fake| {
                standard(fake, REGION, "app", |_, _| {});
                role(fake, "app-controlplane", hops_tags("app-cp", "EKSCluster", "app", &[]));
            }),
        ),
    ];
    for (fragment, build) in cases {
        let run = run(build);
        run.clean();
        let reason = run.misfit("eks:cluster", "app");
        assert!(reason.contains(fragment), "{fragment:?} missing from {reason:?}");
        assert!(run.out.manifests.is_empty(), "{fragment}");
    }
}

#[test]
fn what_an_ekscluster_cannot_express_is_a_reason() {
    type Change = Box<dyn FnOnce(&mut Fake)>;
    let with = |change: fn(&mut Value, &mut Parts)| -> Change {
        Box::new(move |fake| standard(fake, REGION, "app", change))
    };
    let then = |after: fn(&mut Fake)| -> Change {
        Box::new(move |fake| {
            standard(fake, REGION, "app", |_, _| {});
            after(fake);
        })
    };
    let cases: Vec<(&str, Change)> = vec![
        (
            "authentication mode is CONFIG_MAP",
            with(|cluster, _| cluster["accessConfig"]["authenticationMode"] = json!("CONFIG_MAP")),
        ),
        (
            "created without cluster-creator admin permissions",
            with(|cluster, _| cluster["accessConfig"]["bootstrapClusterCreatorAdminPermissions"] = json!(false)),
        ),
        (
            "no node role to import",
            with(|_, parts| parts.entries.clear()),
        ),
        (
            "its node role app-node does not have the policy app-node-cni-ipv6 attached",
            with(|cluster, _| cluster["kubernetesNetworkConfig"]["ipFamily"] = json!("ipv6")),
        ),
        (
            "key of another account or region",
            with(|cluster, _| encrypt(cluster, "arn:aws:kms:us-east-1:999999999999:key/abc")),
        ),
        (
            "not the single secrets entry",
            with(|cluster, _| {
                cluster["encryptionConfig"] = json!([{ "resources": ["secrets", "other"], "provider": { "keyArn": "k" } }])
            }),
        ),
        (
            "trust policy of its cluster role app-controlplane is not the one the package writes",
            then(|fake| {
                fake.role(
                    ACCOUNT,
                    "app-controlplane",
                    trust("eks.amazonaws.com", json!("sts:AssumeRole")),
                    &[aws_policy("AmazonEKSClusterPolicy")],
                    json!({}),
                )
            }),
        ),
        (
            "its cluster role app-controlplane does not have the policy AmazonEKSClusterPolicy attached",
            then(|fake| fake.role(ACCOUNT, "app-controlplane", cluster_trust(), &[], json!({}))),
        ),
        (
            "different permissions boundaries",
            then(|fake| {
                fake.role(
                    ACCOUNT,
                    "app-node",
                    node_trust(),
                    &standard_node_policies(),
                    json!({
                        "Tags": tag_list(&hops_tags("app-node", "EKSCluster", "app", &[])),
                        "PermissionsBoundary": {
                            "PermissionsBoundaryType": "Policy",
                            "PermissionsBoundaryArn": "arn:aws:iam::123456789012:policy/boundary",
                        },
                    }),
                )
            }),
        ),
    ];
    for (fragment, change) in cases {
        let run = run(change);
        run.clean();
        let reason = run.misfit("eks:cluster", "app");
        assert!(reason.contains(fragment), "{fragment:?} missing from {reason:?}");
        assert!(run.out.manifests.is_empty(), "{fragment}");
    }
}

#[test]
fn what_an_autoekscluster_cannot_express_is_a_reason() {
    let cases: Vec<(&str, fn(&mut Value, &mut Parts))> = vec![
        ("node pools are []", |cluster, _| cluster["computeConfig"]["nodePools"] = json!([])),
        ("private API endpoint is off", |cluster, _| {
            cluster["resourcesVpcConfig"]["endpointPrivateAccess"] = json!(false)
        }),
        ("block storage or load balancing is off", |cluster, _| {
            cluster["storageConfig"]["blockStorage"]["enabled"] = json!(false)
        }),
        ("not encrypted with a KMS key", |cluster, _| {
            cluster.as_object_mut().unwrap().remove("encryptionConfig");
        }),
        ("no access entry for its node role", |_, parts| parts.entries.clear()),
        ("lacks AmazonEKSAutoNodePolicy", |_, parts| parts.entries[0].1.clear()),
        ("the access entry of its node role has type EC2_LINUX", |_, parts| {
            parts.entries[0].0["type"] = json!("EC2_LINUX")
        }),
        ("authentication mode is API_AND_CONFIG_MAP", |cluster, _| {
            cluster["accessConfig"]["authenticationMode"] = json!("API_AND_CONFIG_MAP")
        }),
    ];
    for (fragment, change) in cases {
        let run = run(|fake| auto(fake, REGION, "auto", change));
        run.clean();
        let reason = run.misfit("eks:cluster", "auto");
        assert!(reason.contains(fragment), "{fragment:?} missing from {reason:?}");
        // Its key and roles are misfits with it, each counted once.
        assert_eq!(run.misfit("iam:role", "auto-node"), "its cluster auto does not fit AutoEKSCluster");
        assert_eq!(run.out.ledger.counts().0, 0, "{fragment}");
    }
}

#[test]
fn the_secrets_key_must_be_the_one_the_package_would_write() {
    let key = format!("arn:aws:kms:{REGION}:{ACCOUNT}:key/{KEY_ID}");
    let description = "Encryption key for EKS secrets in cluster auto";
    let tags = || hops_tags("auto-secrets", "AutoEKSCluster", "auto", &[]);
    let cases: Vec<(&str, Box<dyn FnOnce(&mut Fake)>)> = vec![
        (
            "has no alias alias/auto-secrets",
            Box::new(move |fake| {
                fake.key((ACCOUNT, REGION, KEY_ID), description, &["alias/other"], &tags());
            }),
        ),
        (
            "the description of its KMS key",
            Box::new(move |fake| {
                fake.key((ACCOUNT, REGION, KEY_ID), "eks", &["alias/auto-secrets"], &tags());
            }),
        ),
        (
            "its KMS key 11111111-2222-4333-8444-555555555555 does not carry exactly the tags the package writes on what it manages; importing it would add the tags Name, hops.ops.com.ai/autoekscluster, hops.ops.com.ai/managed",
            Box::new(move |fake| {
                fake.key((ACCOUNT, REGION, KEY_ID), description, &["alias/auto-secrets"], &[]);
            }),
        ),
    ];
    for (fragment, change) in cases {
        let run = run(|fake| {
            auto(fake, REGION, "auto", |_, _| {});
            change(fake);
        });
        run.clean();
        let reason = run.misfit("eks:cluster", "auto");
        assert!(reason.contains(fragment), "{fragment:?} missing from {reason:?}");
        assert_eq!(run.misfit("kms:key", &key), "its cluster auto does not fit AutoEKSCluster");
    }

    for (operation, fragment) in [("list-aliases", "aliases of its KMS key"), ("list-resource-tags", "tags of its KMS key")] {
        let unread = run_with(
            |fake| auto(fake, REGION, "auto", |_, _| {}),
            |aws| {
                aws.fail(
                    AwsCall::new("kms", operation).account(ACCOUNT).region(REGION).arg("--key-id", &key),
                    "AccessDeniedException",
                    "no",
                )
            },
        );
        assert_eq!(unread.unread.len(), 1);
        assert!(unread.misfit("eks:cluster", "auto").contains(fragment), "{fragment}");
    }

    // A standard cluster may have the key, and then it is imported.
    let standard_key = run(|fake| {
        let key = fake.key(
            (ACCOUNT, REGION, "abc"),
            "Encryption key for EKS secrets in cluster app",
            &["alias/app-secrets"],
            &hops_tags("app-secrets", "EKSCluster", "app", &[]),
        );
        standard(fake, REGION, "app", |cluster, _| encrypt(cluster, &key));
    });
    standard_key.clean();
    let spec = standard_key.spec(&cluster_path("app"));
    assert_eq!(spec["encryptionEnabled"], true);
    assert_eq!(spec["kms"], json!({ "externalName": "abc" }));
}

#[test]
fn access_entries_the_package_cannot_write_are_left_out_alone() {
    let run = run(|fake| {
        standard(fake, REGION, "app", |_, parts| {
            parts.entries.push(entry(&role_arn(ACCOUNT, "hybrid"), "HYBRID_LINUX", &[], &[]));
            parts.entries.push(entry(&role_arn(ACCOUNT, "fargate"), "FARGATE_LINUX", &[], &[]));
            parts.entries.push(entry(
                &format!("arn:aws:iam::{ACCOUNT}:user/alice"),
                "STANDARD",
                &["viewers"],
                &[("AmazonEKSViewPolicy", "namespace", &["a"]), ("AmazonEKSEditPolicy", "cluster", &[])],
            ));
        })
    });
    run.clean();
    assert!(run.misfit("eks:access-entry", &role_arn(ACCOUNT, "hybrid")).contains("type HYBRID_LINUX"));
    // In principal order, whatever order AWS listed them in.
    assert_eq!(
        run.spec(&cluster_path("app"))["accessEntries"],
        json!([
            { "principalArn": "arn:aws:iam::123456789012:role/fargate", "type": "FARGATE_LINUX" },
            {
                "principalArn": "arn:aws:iam::123456789012:user/alice",
                "type": "STANDARD",
                "kubernetesGroups": ["viewers"],
                "accessPolicies": [
                    {
                        "policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy",
                        "accessScope": { "type": "namespace", "namespaces": ["a"] },
                    },
                    {
                        "policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy",
                        "accessScope": { "type": "cluster" },
                    },
                ],
            },
        ])
    );

    // AutoEKSCluster knows fewer types.
    let auto_run = run_auto_entry();
    assert!(auto_run
        .misfit("eks:access-entry", &role_arn(ACCOUNT, "linux"))
        .contains("not one AutoEKSCluster accepts (STANDARD, EC2)"));
    assert!(auto_run.spec(&cluster_path("auto")).get("accessEntries").is_none());
}

fn run_auto_entry() -> Run {
    let run = run(|fake| {
        auto(fake, REGION, "auto", |_, parts| {
            parts.entries.push(entry(&role_arn(ACCOUNT, "linux"), "EC2_LINUX", &[], &[]))
        });
        fake.role(ACCOUNT, "linux", node_trust(), &[], json!({}));
    });
    run.clean();
    // The role of a node entry is read; here nothing generated owns it.
    assert!(matches!(run.state("iam:role", "linux"), Disposition::OutOfScope { .. }));
    run
}

#[test]
fn an_oidc_provider_is_imported_only_when_it_is_the_one_the_package_writes() {
    let sts: &[&str] = &["sts.amazonaws.com"];
    let arn = |name: &str| {
        format!(
            "arn:aws:iam::{ACCOUNT}:oidc-provider/{}",
            issuer(REGION, name).trim_start_matches("https://")
        )
    };
    let fitting = run(|fake| {
        fake.oidc_provider(
            ACCOUNT,
            &issuer(REGION, "auto"),
            (sts, &[&THUMBPRINT.to_uppercase()]),
            &hops_tags("auto", "AutoEKSCluster", "auto", &[]),
        );
        auto(fake, REGION, "auto", |_, _| {});
        // Providers of other things, and of clusters that are gone.
        fake.oidc_provider(ACCOUNT, "https://token.actions.githubusercontent.com", (sts, &[THUMBPRINT]), &[]);
        fake.oidc_provider(ACCOUNT, &issuer(REGION, "gone"), (sts, &[THUMBPRINT]), &[]);
    });
    fitting.clean();
    assert_eq!(
        fitting.spec(&cluster_path("auto"))["oidc"],
        json!({ "enabled": true, "externalName": arn("auto") })
    );
    assert!(matches!(
        fitting.state("iam:oidc-provider", &arn("gone")),
        Disposition::OutOfScope { reason } if reason.contains("no scanned cluster has this issuer")
    ));
    // The GitHub provider is not an EKS one: not read, not counted.
    assert_eq!(fitting.inventory.oidc_providers.len(), 2);

    let tags = hops_tags("app", "EKSCluster", "app", &[]);
    let cases: Vec<(&str, &[&str], &[(String, String)])> = vec![
        ("thumbprints", &["06b25927c42a721631c1efd9431e648fa62e1e39"], &tags),
        ("does not carry exactly the tags EKSCluster writes", &[THUMBPRINT], &[]),
    ];
    for (fragment, thumbprints, tags) in cases {
        let run = run(|fake| {
            fake.oidc_provider(ACCOUNT, &issuer(REGION, "app"), (sts, thumbprints), tags);
            standard(fake, REGION, "app", |_, _| {});
        });
        run.clean();
        assert!(run.misfit("iam:oidc-provider", &arn("app")).contains(fragment), "{fragment}");
        // The cluster still fits, and says it wants no provider created.
        assert_eq!(run.spec(&cluster_path("app"))["oidc"], json!({ "enabled": false }));
    }
}

#[test]
fn addons_are_imported_one_by_one() {
    let tags = |resource: &str| hops_tags(resource, "EKSCluster", "app", &[]);
    // The cluster with a tagged EBS CSI add-on that uses `role`, and CoreDNS.
    let with_ebs = move |fake: &mut Fake, role: &str, provider: bool| {
        if provider {
            fake.oidc_provider(ACCOUNT, &issuer(REGION, "app"), (&["sts.amazonaws.com"], &[THUMBPRINT]), &tags("app"));
        }
        let role = role_arn(ACCOUNT, role);
        standard(fake, REGION, "app", move |_, parts| {
            let mut ebs = addon("aws-ebs-csi-driver", "v1.44.0-eksbuild.1");
            ebs["serviceAccountRoleArn"] = json!(role);
            ebs["tags"] = tag_map(&tags("app-ebs-csi"));
            let mut coredns = addon("coredns", "v1.11.4-eksbuild.10");
            coredns["configurationValues"] = json!("{\"computeType\":\"Fargate\"}");
            coredns["tags"] = tag_map(&tags("app-coredns"));
            // Installed by hand: none of the package's tags.
            parts.addons = vec![ebs, coredns, addon("kube-proxy", "v1.33.0-eksbuild.2")];
        });
    };
    // The role of the IRSA the cluster XR renders for the driver.
    let irsa_role = move |fake: &mut Fake, name: &str, policy: &str, tagged: bool| {
        let mut role_tag_list = tags("app-ebs-csi");
        role_tag_list.push(("hops.ops.com.ai/irsa".to_string(), "app-ebs-csi".to_string()));
        fake.role(
            ACCOUNT,
            name,
            irsa_trust(ACCOUNT, &issuer(REGION, "app"), "kube-system", "ebs-csi-controller-sa"),
            &[format!("arn:aws:iam::{ACCOUNT}:policy/{policy}")],
            if tagged { role_tags(&role_tag_list) } else { json!({}) },
        );
    };

    let fitting = run(move |fake| {
        with_ebs(fake, "app-ebs-csi", true);
        irsa_role(fake, "app-ebs-csi", "app-ebs-csi", true);
    });
    fitting.clean();
    let addons = &fitting.spec(&cluster_path("app"))["addons"];
    assert_eq!(addons["ebsCsi"], json!({ "enabled": true, "version": "v1.44.0-eksbuild.1" }));
    assert_eq!(
        addons["coredns"],
        json!({ "enabled": true, "version": "v1.11.4-eksbuild.10", "configurationValues": "{\"computeType\":\"Fargate\"}" })
    );
    assert_eq!(addons["vpcCni"], json!({ "enabled": false }));
    assert_eq!(adopted(fitting.state("iam:role", "app-ebs-csi")).0, "EKSCluster/app");
    // The untagged add-on is left out on its own.
    assert_eq!(addons["kubeProxy"], json!({ "enabled": false }));
    assert!(fitting
        .misfit("eks:addon", "app/kube-proxy")
        .contains("importing it would add the tags Name, hops.ops.com.ai/ekscluster, hops.ops.com.ai/managed"));

    let cases: Vec<(&str, Box<dyn FnOnce(&mut Fake)>)> = vec![
        (
            "always gives it a role named app-ebs-csi",
            Box::new(move |fake| {
                with_ebs(fake, "ebs-driver", true);
                irsa_role(fake, "ebs-driver", "app-ebs-csi", true);
            }),
        ),
        (
            "IAM OIDC provider, which was not imported",
            Box::new(move |fake| {
                with_ebs(fake, "app-ebs-csi", false);
                irsa_role(fake, "app-ebs-csi", "app-ebs-csi", true);
            }),
        ),
        (
            "does not have the policy app-ebs-csi attached",
            Box::new(move |fake| {
                with_ebs(fake, "app-ebs-csi", true);
                irsa_role(fake, "app-ebs-csi", "AmazonEBSCSIDriverPolicy", true);
            }),
        ),
        (
            "its IAM role app-ebs-csi does not carry exactly the tags EKSCluster writes on what it manages; importing it would add the tags Name, hops.ops.com.ai/ekscluster, hops.ops.com.ai/irsa, hops.ops.com.ai/managed",
            Box::new(move |fake| {
                with_ebs(fake, "app-ebs-csi", true);
                irsa_role(fake, "app-ebs-csi", "app-ebs-csi", false);
            }),
        ),
        (
            "trust policy of its IAM role app-ebs-csi",
            Box::new(move |fake| {
                with_ebs(fake, "app-ebs-csi", true);
                fake.role(
                    ACCOUNT,
                    "app-ebs-csi",
                    pod_identity_trust(),
                    &[format!("arn:aws:iam::{ACCOUNT}:policy/app-ebs-csi")],
                    json!({}),
                );
            }),
        ),
    ];
    for (fragment, build) in cases {
        let run = run(build);
        run.clean();
        let reason = run.misfit("eks:addon", "app/aws-ebs-csi-driver");
        assert!(reason.contains(fragment), "{fragment:?} missing from {reason:?}");
        // The cluster still fits, with the add-on switched off.
        assert_eq!(run.spec(&cluster_path("app"))["addons"]["ebsCsi"], json!({ "enabled": false }));
        // Its role was read and is accounted for, though no manifest owns it.
        assert_eq!(run.count("iam:role"), 3);
    }

    // AutoEKSCluster has no add-ons at all.
    let on_auto = run(|fake| auto(fake, REGION, "auto", |_, parts| parts.addons.push(addon("coredns", "v1"))));
    on_auto.clean();
    assert!(on_auto.misfit("eks:addon", "auto/coredns").contains("no place for EKS add-ons"));
    assert_eq!(on_auto.paths(), [cluster_path("auto")]);
}

#[test]
fn node_groups_the_package_cannot_express_are_misfits() {
    let cases: Vec<(&str, fn(&mut Value))> = vec![
        ("uses the launch template my-template", |group| {
            group["launchTemplate"] = json!({ "name": "my-template", "version": "1" })
        }),
        ("capacity type is CAPACITY_BLOCK", |group| group["capacityType"] = json!("CAPACITY_BLOCK")),
        ("scaling configuration could not be read", |group| {
            group.as_object_mut().unwrap().remove("scalingConfig");
        }),
        ("maximum size is 0", |group| {
            group["scalingConfig"] = json!({ "minSize": 0, "maxSize": 0, "desiredSize": 0 })
        }),
        ("subnets or node role could not be read", |group| group["subnets"] = json!([])),
        ("has the effect NO_EXECUTE_ALWAYS", |group| {
            group["taints"] = json!([{ "key": "k", "effect": "NO_EXECUTE_ALWAYS" }])
        }),
        ("\"true\" reads as a number or keyword in YAML", |group| {
            group["taints"] = json!([{ "key": "gpu", "value": "true", "effect": "NO_SCHEDULE" }])
        }),
        ("importing it would add the tags Name, hops.ops.com.ai/eksnodegroup, hops.ops.com.ai/managed", |group| {
            group["tags"] = json!({})
        }),
        ("importing it would change the tags Name", |group| group["tags"]["Name"] = json!("Not_A_Name")),
    ];
    for (fragment, change) in cases {
        let run = run(|fake| {
            standard(fake, REGION, "app", |_, parts| {
                let mut group = hops_nodegroup("ng", "app-ng", "app-node");
                change(&mut group);
                parts.nodegroups.push(group);
            })
        });
        run.clean();
        let reason = run.misfit("eks:nodegroup", "app/ng");
        assert!(reason.contains(fragment), "{fragment:?} missing from {reason:?}");
        assert_eq!(run.paths(), [cluster_path("app")]);
    }

    let creating = run(|fake| {
        standard(fake, REGION, "app", |_, parts| {
            let mut group = hops_nodegroup("ng", "app-ng", "app-node");
            group["status"] = json!("CREATING");
            parts.nodegroups.push(group);
        })
    });
    assert!(matches!(creating.state("eks:nodegroup", "app/ng"), Disposition::OutOfScope { .. }));
}

#[test]
fn a_node_group_spec_carries_only_what_is_live() {
    let boundary = json!({
        "PermissionsBoundaryType": "Policy",
        "PermissionsBoundaryArn": "arn:aws:iam::123456789012:policy/boundary",
    });
    let run = run(|fake| {
        standard(fake, REGION, "app", |_, parts| {
            // The least EKS returns.
            let mut bare = hops_nodegroup("bare", "app-bare", "odd-trust");
            for key in ["instanceTypes", "amiType", "releaseVersion", "version", "diskSize", "labels", "updateConfig"] {
                bare.as_object_mut().unwrap().remove(key);
            }
            // Everything the package can carry.
            let mut full = hops_nodegroup("full", "edge", "Shared.Nodes");
            full["capacityType"] = json!("SPOT");
            full["remoteAccess"] = json!({ "ec2SshKey": "ops", "sourceSecurityGroups": ["sg-0123456789abcdef0"] });
            full["taints"] = json!([{ "key": "spot", "effect": "PREFER_NO_SCHEDULE" }]);
            full["tags"]["team"] = json!("a");
            let again = hops_nodegroup("again", "app-again", "Shared.Nodes");
            // A name EKS allows and Kubernetes does not. The package wrote
            // the Name tag from the name it gave the managed resource.
            let mut odd_name = hops_nodegroup("Spot_Batch", "app-spot", "app-node");
            odd_name["tags"]["Name"] = json!("spot-batch");
            parts.nodegroups = vec![bare, full, again, odd_name];
        });
        // Made by the EKSNodeGroup "app-again", under a name that is not a
        // Kubernetes name.
        fake.role(
            ACCOUNT,
            "Shared.Nodes",
            node_trust(),
            &[],
            json!({
                "Tags": tag_list(&hops_tags("shared-nodes", "EKSNodeGroup", "app-again", &[])),
                "PermissionsBoundary": boundary,
            }),
        );
        // A role EC2 cannot assume alone: referred to, not imported.
        fake.role(
            ACCOUNT,
            "odd-trust",
            trust("ec2.amazonaws.com", json!(["sts:AssumeRole", "sts:TagSession"])),
            &[],
            json!({}),
        );
    });
    run.clean();
    let path = |name: &str| format!("clusters/{ACCOUNT}/{REGION}/app/node-groups/{name}.yaml");

    assert_eq!(
        run.spec(&path("bare"))["nodeGroup"],
        json!({
            "name": "bare",
            "externalName": "bare",
            "capacityType": "ON_DEMAND",
            "scaling": { "minSize": 2, "desiredSize": 3, "maxSize": 6 },
        })
    );
    assert_eq!(
        run.spec(&path("bare"))["nodeRole"],
        json!({ "create": false, "arn": "arn:aws:iam::123456789012:role/odd-trust" })
    );
    assert!(run.spec(&path("bare")).get("tags").is_none());
    assert_eq!(
        run.misfit("iam:role", "odd-trust"),
        "its trust policy is not the one EKSNodeGroup writes for a node role; node groups refer to it by ARN instead"
    );

    let full = run.spec(&path("full"));
    assert_eq!(adopted(run.state("eks:nodegroup", "app/full")).0, "EKSNodeGroup/edge");
    assert_eq!(full["tags"], json!({ "team": "a" }));
    assert_eq!(full["nodeGroup"]["capacityType"], "SPOT");
    assert_eq!(
        full["nodeGroup"]["remoteAccess"],
        json!({ "ec2SshKey": "ops", "sourceSecurityGroupIds": ["sg-0123456789abcdef0"] })
    );
    assert_eq!(full["nodeGroup"]["taints"], json!([{ "key": "spot", "effect": "PREFER_NO_SCHEDULE" }]));
    // Never `version`: the template would write it as a number.
    assert!(full["nodeGroup"].get("version").is_none());

    // The shared role is imported by the node group whose XR made it; its
    // managed resource is named after its Name tag.
    assert_eq!(
        run.spec(&path("again"))["nodeRole"],
        json!({
            "create": false,
            "arn": "arn:aws:iam::123456789012:role/Shared.Nodes",
            "externalName": "Shared.Nodes",
            "name": "shared-nodes",
            "permissionsBoundary": "arn:aws:iam::123456789012:policy/boundary",
        })
    );
    assert_eq!(
        full["nodeRole"],
        json!({ "create": false, "arn": "arn:aws:iam::123456789012:role/Shared.Nodes" })
    );
    assert_eq!(adopted(run.state("iam:role", "Shared.Nodes")).0, "EKSNodeGroup/app-again");

    // The import keeps the real name; the managed resource has a safe one.
    let odd_name = run.spec(&path("Spot_Batch"));
    assert_eq!(odd_name["nodeGroup"]["name"], "spot-batch");
    assert_eq!(odd_name["nodeGroup"]["externalName"], "Spot_Batch");
}

#[test]
fn pod_identities_the_package_cannot_express_are_misfits() {
    let run = run(|fake| {
        standard(fake, REGION, "app", |_, parts| {
            parts.associations = vec![
                association("a-1", "team", "one", &role_arn(ACCOUNT, "shared")),
                association("a-2", "team", "two", &role_arn(ACCOUNT, "shared")),
                association("a-3", "team", "irsa-style", &role_arn(ACCOUNT, "old-trust")),
                association("a-4", "team", "elsewhere", "arn:aws:iam::999999999999:role/remote"),
                association("a-5", "team", "node", &role_arn(ACCOUNT, "app-node")),
                association("a-6", "team", "fine", &role_arn(ACCOUNT, "Fine_Role")),
                association("a-7", "123", "numeric-namespace", &role_arn(ACCOUNT, "numeric")),
                association("a-8", "team", "by-hand", &role_arn(ACCOUNT, "by-hand")),
                association("a-9", "team", "same-name", &role_arn(ACCOUNT, "same-name")),
            ];
        });
        pod_role(fake, "shared", "shared", &[]);
        fake.role(ACCOUNT, "old-trust", trust("pods.eks.amazonaws.com", json!("sts:AssumeRole")), &[], json!({}));
        // Made by the PodIdentity "fine", under a name that is not a
        // Kubernetes name, with a permissions boundary.
        fake.role(
            ACCOUNT,
            "Fine_Role",
            pod_identity_trust(),
            &[],
            json!({
                "Tags": tag_list(&hops_tags("fine-role", "PodIdentity", "fine", &[])),
                "PermissionsBoundary": { "PermissionsBoundaryArn": "arn:aws:iam::123456789012:policy/boundary" },
            }),
        );
        pod_role(fake, "numeric", "numeric", &[]);
        fake.role(ACCOUNT, "by-hand", pod_identity_trust(), &[], json!({}));
        // Claims the name of the PodIdentity before it.
        pod_role(fake, "same-name", "fine", &[]);
    });
    run.clean();
    let misfit = |service_account: &str| run.misfit("eks:pod-identity-association", &format!("app/team/{service_account}"));
    assert!(misfit("one").contains("its role shared serves 2 pod identity associations"));
    assert!(misfit("two").contains("its role shared serves 2 pod identity associations"));
    assert!(misfit("irsa-style").contains("trust policy of its role old-trust"));
    assert!(misfit("elsewhere").contains("belongs to another account"));
    assert!(misfit("node").contains("also used by a cluster or node group"));
    assert_eq!(
        misfit("by-hand"),
        "its role by-hand does not carry exactly the tags PodIdentity writes on what it manages; importing it would add the tags Name, hops.ops.com.ai/managed, hops.ops.com.ai/podidentity"
    );
    assert_eq!(misfit("same-name"), "another imported pod identity already has the manifest name fine");
    assert!(run
        .misfit("eks:pod-identity-association", "app/123/numeric-namespace")
        .contains("reads as a number or keyword in YAML"));
    // Each role is accounted for once, with the reason of its association.
    assert!(run.misfit("iam:role", "shared").contains("serves 2 pod identity associations"));
    assert!(run.misfit("iam:role", "old-trust").contains("does not fit"));
    assert_eq!(adopted(run.state("iam:role", "app-node")).0, "EKSCluster/app");

    // The one that fits: no policies, so none are written.
    assert_eq!(
        run.document(&format!("clusters/{ACCOUNT}/{REGION}/app/pod-identities/team.fine.yaml")),
        &json!({
            "apiVersion": "aws.hops.ops.com.ai/v1alpha1",
            "kind": "PodIdentity",
            "metadata": { "name": "fine", "namespace": "default" },
            "spec": {
                "managementPolicies": ["Observe"],
                "providerConfigRef": { "name": "default", "kind": "ProviderConfig" },
                "region": REGION,
                "clusterName": "app",
                "serviceAccount": { "name": "fine", "namespace": "team" },
                "role": { "externalName": "Fine_Role" },
                // The name of the managed resource, which the Name tag is written from.
                "roleNameOverride": "fine-role",
                "association": { "externalName": "a-6" },
                "permissionsBoundaryArn": "arn:aws:iam::123456789012:policy/boundary",
            },
        })
    );
    assert_eq!(run.out.manifests.len(), 2);
}

#[test]
fn unreadable_inline_policies_are_not_written_as_none() {
    let run = run_with(
        |fake| {
            standard(fake, REGION, "app", |_, parts| {
                parts.associations.push(association("a-1", "team", "app", &role_arn(ACCOUNT, "pod")))
            });
            pod_role(fake, "pod", "app-pod", &[aws_policy("ReadOnlyAccess")]);
        },
        |aws| aws.fail(iam_call("list-role-policies", "pod"), "AccessDenied", "no"),
    );
    assert_eq!(run.unread.len(), 1);
    let spec = run.spec(&format!("clusters/{ACCOUNT}/{REGION}/app/pod-identities/team.app.yaml"));
    assert!(spec.get("inlinePolicy").is_none());
    assert_eq!(spec["managedPolicyArns"], json!(["arn:aws:iam::aws:policy/ReadOnlyAccess"]));
}

#[test]
fn policy_documents_compare_by_meaning() {
    // What IAM returns for the trust policy the packages write.
    let live = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Action": ["sts:TagSession", "sts:AssumeRole"],
            "Effect": "Allow",
            "Principal": { "Service": "eks.amazonaws.com" },
        }],
    });
    let written = json!({
        "Version": "2012-10-17",
        "Statement": { "Effect": "Allow", "Principal": { "Service": ["eks.amazonaws.com"] }, "Action": ["sts:AssumeRole", "sts:TagSession"] },
    });
    assert_eq!(canonical(&live), canonical(&written));

    let mut wider = live.clone();
    wider["Statement"][0]["Principal"]["Service"] = json!(["eks.amazonaws.com", "ec2.amazonaws.com"]);
    assert_ne!(canonical(&wider), canonical(&written));
    let mut conditional = live.clone();
    conditional["Statement"][0]["Condition"] = json!({ "StringEquals": { "aws:SourceAccount": "1" } });
    assert_ne!(canonical(&conditional), canonical(&written));
    let mut second = live.clone();
    second["Statement"].as_array_mut().unwrap().push(json!({ "Effect": "Deny", "Action": "*" }));
    assert_ne!(canonical(&second), canonical(&written));
    assert_ne!(canonical(&json!(null)), canonical(&written));
}

/// Passes calls through and keeps them.
struct Recording<'a> {
    inner: &'a MemoryAws,
    calls: Mutex<Vec<AwsCall>>,
}

impl AwsReader for Recording<'_> {
    fn call(&self, call: &AwsCall) -> Result<Value, AwsError> {
        self.calls.lock().unwrap().push(call.clone());
        self.inner.call(call)
    }
}

#[test]
fn only_registered_operations_are_called_each_in_its_account_and_region() {
    let aws = demo_aws();
    let recording = Recording {
        inner: &aws,
        calls: Mutex::new(Vec::new()),
    };
    demo_run_on(&recording).clean();
    let calls = recording.calls.lock().unwrap();
    let mine: Vec<&AwsCall> = calls
        .iter()
        .filter(|call| ["eks", "iam", "kms"].contains(&call.service.as_str()))
        .collect();
    let mut used = std::collections::BTreeSet::new();
    for call in &mine {
        assert!(
            OPERATIONS.contains(&(call.service.as_str(), call.operation.as_str())),
            "{call} is not registered"
        );
        assert!(call.account.is_some(), "{call} names no account");
        assert_eq!(call.region.is_some(), call.service != "iam", "{call}");
        used.insert((call.service.as_str(), call.operation.as_str()));
    }
    // The demo exercises every operation the domain registers.
    assert_eq!(used.len(), OPERATIONS.len(), "unused: {:?}", OPERATIONS.iter().filter(|op| !used.contains(*op)).collect::<Vec<_>>());
    // Nothing is read twice.
    let mut seen = std::collections::BTreeSet::new();
    for call in &mine {
        assert!(seen.insert(call.transcript_path()), "{call} was made twice");
    }
}

#[test]
fn regions_are_discovered_when_none_are_chosen() {
    let mut aws = MemoryAws::default();
    let mut fake = Fake::new(&mut aws);
    standard(&mut fake, OTHER_REGION, "app", |_, _| {});
    fake.finish(&[ACCOUNT], &[REGION, OTHER_REGION]);
    aws.answer(
        AwsCall::new("ec2", "describe-regions").account(ACCOUNT).region("us-east-1"),
        json!({ "Regions": [
            { "Endpoint": "ec2.us-west-2.amazonaws.com", "RegionName": REGION, "OptInStatus": "opt-in-not-required" },
            { "Endpoint": "ec2.eu-central-1.amazonaws.com", "RegionName": OTHER_REGION, "OptInStatus": "opt-in-not-required" },
        ]}),
    );
    let run = collect_and_map(&aws, &[], None);
    run.clean();
    assert_eq!(run.paths(), [format!("clusters/{ACCOUNT}/{OTHER_REGION}/app.yaml")]);
}

#[test]
fn paths_stay_inside_the_output_directory() {
    // EKS does not allow these names; the scan does not rely on that.
    let run = run(|fake| {
        standard(fake, REGION, "app", |_, parts| {
            let mut escape = hops_nodegroup("../../escape", "app-escape", "app-node");
            escape["tags"]["Name"] = json!("escape");
            parts.nodegroups.push(escape);
            parts.associations.push(association("a-1", "..", "/etc/passwd", &role_arn(ACCOUNT, "pod")));
        });
        pod_role(fake, "pod", "pod", &[]);
    });
    assert_eq!(
        run.paths(),
        [
            format!("clusters/{ACCOUNT}/{REGION}/app.yaml"),
            format!("clusters/{ACCOUNT}/{REGION}/app/node-groups/.._.._escape.yaml"),
            format!("clusters/{ACCOUNT}/{REGION}/app/pod-identities/_..._etc_passwd.yaml"),
        ]
    );
    for path in run.paths() {
        let path = std::path::Path::new(path);
        assert!(path.components().all(|part| matches!(part, std::path::Component::Normal(_))), "{path:?}");
    }
}
