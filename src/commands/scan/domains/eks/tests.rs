use super::demo::*;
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
        .filter(|unread| {
            ["eks ", "iam ", "kms ", "sqs ", "events "]
                .iter()
                .any(|service| unread.call.starts_with(service))
        })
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
        self.out
            .manifests
            .iter()
            .map(|manifest| manifest.path.as_str())
            .collect()
    }

    /// Entries of the kinds this domain accounts for.
    fn count(&self, kind: &str) -> usize {
        self.out
            .ledger
            .entries
            .iter()
            .filter(|entry| entry.resource.kind == kind)
            .count()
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
    let regions = synth::DEMO_REGIONS
        .iter()
        .map(|region| region.to_string())
        .collect();
    let ctx = Ctx::new(aws, regions);
    let caller = Caller {
        account: "111111111111".to_string(),
        arn: "arn:aws:iam::111111111111:user/scanner".to_string(),
    };
    let organization = domains::organization::collect(&ctx);
    let eks = collect(
        &ctx,
        &Scope {
            caller: &caller,
            organization: &organization,
            ipam: None,
        },
    );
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

fn entry_of<'e>(
    entries: &'e [crate::commands::scan::core::Entry],
    kind: &str,
    name: &str,
) -> &'e Disposition {
    let mut found = entries.iter().filter(|entry| {
        entry.resource.kind == kind
            && (entry.resource.name.as_deref() == Some(name) || entry.resource.id == name)
    });
    let entry = found
        .next()
        .unwrap_or_else(|| panic!("no ledger entry for {kind} {name}"));
    assert!(
        found.next().is_none(),
        "{kind} {name} has more than one ledger entry"
    );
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

/// What an import states for a role that has no path and no boundary: its
/// trust policy and its tags, as they are.
fn stated_role(trust: Value, tags: Value) -> Value {
    json!({ "assumeRolePolicy": trust.to_string(), "tags": tags })
}

/// The same for a role that has more policies than its manifest attaches,
/// which are then all stated. `policies` are names of AWS's own.
fn stated_role_with(trust: Value, tags: Value, policies: &[&str]) -> Value {
    let mut stated = stated_role(trust, tags);
    stated["managedPolicyArns"] = policies.iter().map(|name| aws_policy(name)).collect();
    stated
}

const NODE_POLICIES: [&str; 3] = [
    "AmazonEC2ContainerRegistryPullOnly",
    "AmazonEKSWorkerNodePolicy",
    "AmazonEKS_CNI_Policy",
];
/// The three EKSCluster attaches to a node role, and one more.
const NODE_POLICIES_AND_SSM: [&str; 4] = [
    "AmazonEC2ContainerRegistryPullOnly",
    "AmazonEKSWorkerNodePolicy",
    "AmazonEKS_CNI_Policy",
    "AmazonSSMManagedInstanceCore",
];

#[test]
fn demo_is_read_completely_and_every_resource_is_accounted_for_once() {
    let run = demo_run();
    run.clean();

    let mut paths: Vec<&str> = run
        .paths()
        .into_iter()
        .filter(|path| path.starts_with("clusters/"))
        .collect();
    paths.sort();
    assert_eq!(
        paths,
        [
            "clusters/data-prod/eu-west-1/data.yaml",
            "clusters/data-prod/eu-west-1/data/irsas/reports.exporter.yaml",
            "clusters/data-prod/eu-west-1/data/node-groups/Spot_Batch.yaml",
            "clusters/data-prod/eu-west-1/data/node-groups/workers.yaml",
            "clusters/data-prod/eu-west-1/data/pod-identities/exports.exporter.yaml",
            "clusters/dev/eu-west-1/dev.yaml",
            "clusters/dev/eu-west-1/dev/node-groups/general.yaml",
            "clusters/dev/eu-west-1/dev/node-groups/gpu.yaml",
            "clusters/legacy-app/us-east-1/legacy.yaml",
            "clusters/legacy-app/us-east-1/legacy/node-groups/nodes.yaml",
            "clusters/sandbox/eu-west-1/lab.yaml",
            "clusters/sandbox/eu-west-1/lab/irsas/amazon-cloudwatch-observability.yaml",
            "clusters/shared-services/us-east-1/tools.yaml",
            "clusters/shared-services/us-east-1/tools/irsas/aws-ebs-csi-driver.yaml",
            "clusters/shared-services/us-east-1/tools/irsas/vpc-cni.yaml",
            "clusters/shared-services/us-east-1/tools/node-groups/main.yaml",
            "clusters/storefront-prod/us-east-1/storefront.yaml",
            "clusters/storefront-prod/us-east-1/storefront/pod-identities/storefront.checkout.yaml",
            "clusters/storefront-staging/eu-west-1/preview.yaml",
            "clusters/storefront-staging/us-east-1/shop.yaml",
        ]
    );

    assert_eq!(run.count("eks:cluster"), 8);
    assert_eq!(run.count("eks:nodegroup"), 6);
    assert_eq!(run.count("eks:addon"), 16);
    assert_eq!(run.count("eks:access-entry"), 18);
    assert_eq!(run.count("eks:pod-identity-association"), 8);
    assert_eq!(run.count("eks:fargate-profile"), 3);
    assert_eq!(run.count("sqs:queue"), 1);
    assert_eq!(run.count("events:rule"), 5);
    // Three of the roles and a key are only known by ARN.
    assert_eq!(run.count("iam:role"), 43);
    assert_eq!(run.count("iam:policy"), 6);
    assert_eq!(run.count("kms:key"), 4);
    assert_eq!(run.count("ec2:launch-template"), 1);
    assert_eq!(run.count("iam:oidc-provider"), 3);
    // Everything read is in the ledger: nothing dropped, nothing twice.
    assert_eq!(run.inventory.clusters.len(), 8);
    assert_eq!(run.inventory.roles.len(), 40);
    assert_eq!(run.inventory.policies.len(), 6);
    assert_eq!(run.inventory.queues.len(), 1);
    assert_eq!(run.inventory.rules.len(), 5);
    assert_eq!(run.count("ec2:security-group-rule"), 14);
    // 104 adopted, 12 out of scope, and 22 that no manifest can import as they
    // are, though the cluster that uses them is.
    let own = |entry: &&crate::commands::scan::core::Entry| {
        !entry.resource.kind.starts_with("organizations:")
    };
    let adopted = |entry: &&crate::commands::scan::core::Entry| {
        matches!(entry.disposition, Disposition::Adopted { .. })
    };
    let entries = &run.out.ledger.entries;
    assert_eq!(entries.iter().filter(own).count(), 138);
    assert_eq!(entries.iter().filter(own).filter(adopted).count(), 104);
    let mut misfits: Vec<&str> = entries
        .iter()
        .filter(own)
        .filter(|entry| matches!(entry.disposition, Disposition::Misfit { .. }))
        .map(|entry| entry.resource.id.as_str())
        .collect();
    misfits.sort();
    assert_eq!(
        misfits,
        [
            "arn:aws:eks:eu-west-1:121212121212:fargateprofile/lab/experiments/7ec9d2f4-demo",
            "arn:aws:eks:eu-west-1:888888888888:podidentityassociation/preview/a-0preview1secrets",
            "arn:aws:eks:us-east-1:888888888888:podidentityassociation/shop/a-0shop1secrets",
            "arn:aws:iam::121212121212:role/lab-admin",
            "arn:aws:iam::121212121212:role/lab-fargate-pods",
            "arn:aws:iam::555555555555:role/KarpenterNodeRole-tools",
            "arn:aws:iam::555555555555:role/eksctl-tools-nodegroup-runners-NodeInstanceRole-2HG5L8YF3J0S",
            "arn:aws:iam::555555555555:role/platform-admin",
            "arn:aws:iam::777777777777:role/data-cloudwatch-agent",
            "arn:aws:iam::777777777777:role/data-team-readers",
            "arn:aws:iam::777777777777:role/data-vpc-cni",
            "arn:aws:iam::777777777777:role/orders-reader",
            "arn:aws:iam::777777777777:role/platform-admin",
            "arn:aws:iam::888888888888:role/staging-admin",
            "arn:aws:iam::888888888888:role/staging-external-secrets",
            "arn:aws:kms:eu-west-1:555555555555:key/0b9a8c7d-6e5f-4d3c-8b2a-1f0e9d8c7b6a",
            "arn:aws:kms:eu-west-1:777777777777:alias/data-platform",
            "arn:aws:kms:us-east-1:555555555555:key/7d1c2b3a-4f5e-4a6b-9c8d-2e3f4a5b6c7d",
            "default/Karpenter-tools-ScheduledChangeRule-Q1W8/audit",
            "lt-0d3v9pu0000000001",
            &rule_of("777777777777/eu-west-1/data", 2),
            &rule_of("666666666666/us-east-1/storefront", 3),
        ]
    );
    for entry in &run.out.ledger.entries {
        if let Disposition::Misfit { reason } | Disposition::OutOfScope { reason } =
            &entry.disposition
        {
            assert!(!reason.is_empty(), "{} has no reason", entry.resource.id);
        }
    }
}

#[test]
fn an_auto_mode_cluster_becomes_an_observe_only_autoekscluster() {
    let run = demo_run();
    // What AutoEKSCluster wrote on everything it created.
    let tags = |name: &str| {
        json!({
            "Name": name,
            "hops.ops.com.ai/autoekscluster": "storefront",
            "hops.ops.com.ai/managed": "true",
            "team": "storefront",
        })
    };
    let key = "arn:aws:kms:us-east-1:666666666666:key/1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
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
                // What the composition writes on the cluster, as it is in AWS.
                "forProvider": {
                    "accessConfig": { "authenticationMode": "API", "bootstrapClusterCreatorAdminPermissions": true },
                    "computeConfig": {
                        "enabled": true,
                        "nodePools": ["general-purpose"],
                        "nodeRoleArn": "arn:aws:iam::666666666666:role/storefront-node",
                    },
                    "kubernetesNetworkConfig": { "elasticLoadBalancing": { "enabled": true } },
                    "storageConfig": { "blockStorage": { "enabled": true } },
                    "encryptionConfig": { "provider": { "keyArn": key }, "resources": ["secrets"] },
                    "tags": tags("storefront"),
                    // What the composition has no word for.
                    "enabledClusterLogTypes": ["api", "audit"],
                    "zonalShiftConfig": { "enabled": true },
                },
                "kms": {
                    "externalName": "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
                    "forProvider": {
                        "description": "Encryption key for EKS secrets in cluster storefront",
                        "tags": tags("storefront-secrets"),
                        "enableKeyRotation": true,
                    },
                    "alias": { "externalName": "alias/storefront-secrets" },
                },
                "iam": {
                    "controlPlaneRole": {
                        "externalName": "storefront-controlplane",
                        "forProvider": stated_role(cluster_trust(), tags("storefront-controlplane")),
                    },
                    "nodeRole": {
                        "externalName": "storefront-node",
                        "forProvider": stated_role(node_trust(), tags("storefront-node")),
                        // The node role's own entry is rendered by the composition.
                        "accessEntry": { "forProvider": { "type": "EC2", "tags": {} } },
                    },
                    "resourceTaggingPolicy": {
                        "externalName": "storefront-resource-tagging",
                        "forProvider": {
                            "policy": resource_tagging("storefront").to_string(),
                            "tags": tags("storefront-resource-tagging"),
                        },
                    },
                },
                "accessEntries": [
                    {
                        "principalArn": "arn:aws:iam::666666666666:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_1f2e3d4c5b6a7980",
                        "type": "STANDARD",
                        // Without the tag that is AWS's own.
                        "forProvider": { "tags": { "granted-by": "platform: SRE" } },
                        "accessPolicies": [{
                            "policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy",
                            "accessScope": { "type": "cluster" },
                        }],
                    },
                    {
                        "principalArn": "arn:aws:iam::666666666666:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Developer_0a9b8c7d6e5f4a3b",
                        "type": "STANDARD",
                        "forProvider": { "tags": {} },
                        "kubernetesGroups": ["storefront-developers"],
                        "accessPolicies": [{
                            "policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy",
                            "accessScope": { "type": "namespace", "namespaces": ["storefront", "checkout"] },
                        }],
                    },
                ],
                // The one of the three in its security group that is neither
                // EKS's nor a load balancer's.
                "securityGroupRules": {
                    "enabled": true,
                    "ingress": [{
                        "externalName": rule_of("666666666666/us-east-1/storefront", 2),
                        "description": "API server from the VPN",
                        "ipProtocol": "tcp",
                        "fromPort": 443,
                        "toPort": 443,
                        "cidrIpv4": "10.250.0.0/16",
                        "forProvider": { "tags": tags("storefront-sg-rule-0") },
                    }],
                },
                // Inside the cluster, so not visible to a scan and not asked for.
                "clusterAuth": { "enabled": false },
                "nodeConfig": { "enabled": false },
                "storage": { "defaultClass": { "enabled": false } },
            },
        })
    );

    let entries = &run.out.ledger.entries;
    let xr = "AutoEKSCluster/storefront";
    assert_eq!(
        adopted(entry_of(entries, "eks:cluster", "storefront")),
        (xr, "spec")
    );
    assert_eq!(
        adopted(entry_of(entries, "iam:role", "storefront-controlplane")),
        (xr, "spec.iam.controlPlaneRole")
    );
    assert_eq!(
        adopted(entry_of(entries, "iam:role", "storefront-node")),
        (xr, "spec.iam.nodeRole")
    );
    assert_eq!(
        adopted(entry_of(
            entries,
            "iam:policy",
            "storefront-resource-tagging"
        )),
        (xr, "spec.iam.resourceTaggingPolicy")
    );
    assert_eq!(adopted(entry_of(entries, "kms:key", key)), (xr, "spec.kms"));
    assert_eq!(
        adopted(entry_of(
            entries,
            "eks:access-entry",
            "arn:aws:iam::666666666666:role/storefront-node"
        )),
        (xr, "spec.iam.nodeRole.accessEntry")
    );
}

#[test]
fn a_standard_cluster_becomes_an_observe_only_ekscluster() {
    let run = demo_run();
    let provider = "arn:aws:iam::777777777777:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/0DBA13B4B2720E6073BEEEE5F7F1C367";
    let key = "arn:aws:kms:eu-west-1:777777777777:key/9f8e7d6c-5b4a-4c3d-9e2f-1a0b9c8d7e6f";
    // What EKSCluster wrote on everything it created. The live cluster also
    // carries the provider's own crossplane-* tags, which no spec can state.
    let tags = |name: &str| {
        json!({
            "Name": name,
            "cost-center": "data-platform",
            "environment": "prod",
            "hops.ops.com.ai/ekscluster": "data",
            "hops.ops.com.ai/managed": "true",
        })
    };
    // The IRSA the cluster XR renders adds its own tag.
    let mut irsa_tags = tags("data-ebs-csi");
    irsa_tags["hops.ops.com.ai/irsa"] = json!("data-ebs-csi");
    let addon = |version: &str, name: &str| json!({ "enabled": true, "version": version, "forProvider": { "tags": tags(name) } });
    let mut vpc_cni = addon("v1.19.5-eksbuild.1", "data-vpc-cni");
    vpc_cni["configurationValues"] = json!("{\"env\":{\"ENABLE_PREFIX_DELEGATION\":\"true\"}}");
    // The association the add-on made for itself is the add-on's to state.
    vpc_cni["forProvider"]["podIdentityAssociation"] = json!([{ "roleArn": "arn:aws:iam::777777777777:role/data-vpc-cni", "serviceAccount": "aws-node" }]);
    // Live CoreDNS has no configuration values; the empty value replaces the
    // Fargate ones the package would write.
    let mut coredns = addon("v1.11.4-eksbuild.10", "data-coredns");
    coredns["forProvider"]["configurationValues"] = json!("");
    let mut ebs = addon("v1.44.0-eksbuild.1", "data-ebs-csi");
    let issuer = "https://oidc.eks.eu-west-1.amazonaws.com/id/0DBA13B4B2720E6073BEEEE5F7F1C367";
    ebs["irsa"] = json!({
        "role": {
            "externalName": "data-ebs-csi",
            "forProvider": stated_role(
                irsa_trust("777777777777", issuer, "kube-system", "ebs-csi-controller-sa"),
                irsa_tags.clone()
            ),
        },
        "policy": {
            "externalName": "data-ebs-csi",
            "forProvider": { "policy": ebs_csi().to_string(), "tags": irsa_tags },
        },
    });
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
                "forProvider": {
                    "accessConfig": { "authenticationMode": "API", "bootstrapClusterCreatorAdminPermissions": true },
                    "encryptionConfig": { "provider": { "keyArn": key }, "resources": ["secrets"] },
                    "tags": tags("data"),
                    "enabledClusterLogTypes": ["api", "audit", "authenticator", "controllerManager", "scheduler"],
                    // AWS answers each half as a list of one.
                    "remoteNetworkConfig": {
                        "remoteNodeNetworks": { "cidrs": ["192.168.40.0/24", "192.168.41.0/24"] },
                        "remotePodNetworks": { "cidrs": ["192.168.64.0/18"] },
                    },
                    "zonalShiftConfig": { "enabled": false },
                    // Whole, for its security groups.
                    "vpcConfig": {
                        "endpointPrivateAccess": true,
                        "endpointPublicAccess": false,
                        "subnetIds": ["subnet-0dba13b4b1720e607", "subnet-0dba13b4b4720e607", "subnet-0dba13b4b3720e607"],
                        "securityGroupIds": ["sg-0da7a00000000c0de", "sg-0da7a0000000bee00"],
                    },
                },
                "kms": {
                    "externalName": "9f8e7d6c-5b4a-4c3d-9e2f-1a0b9c8d7e6f",
                    "forProvider": {
                        "description": "Encryption key for EKS secrets in cluster data",
                        "tags": tags("data-secrets"),
                    },
                    // The one Hops made, of the key's two.
                    "alias": { "externalName": "alias/data-secrets" },
                },
                "iam": {
                    "controlPlaneRole": {
                        "externalName": "data-controlplane",
                        "forProvider": stated_role(cluster_trust(), tags("data-controlplane")),
                    },
                    "nodeRole": {
                        "externalName": "data-node",
                        "forProvider": stated_role_with(node_trust(), tags("data-node"), &NODE_POLICIES_AND_SSM),
                        "accessEntry": { "forProvider": { "type": "EC2_LINUX", "tags": {} } },
                    },
                },
                "oidc": {
                    "enabled": true,
                    "externalName": provider,
                    "forProvider": {
                        "clientIdList": ["sts.amazonaws.com"],
                        "thumbprintList": ["9e99a48a9960b14926bb7f3b02e22da2b0ab7280"],
                        "tags": tags("data"),
                    },
                },
                "accessEntries": [
                    {
                        "principalArn": "arn:aws:iam::777777777777:role/data-batch-node",
                        "type": "EC2_LINUX",
                        "forProvider": { "tags": {} },
                    },
                    {
                        "principalArn": "arn:aws:iam::777777777777:role/platform-admin",
                        "type": "STANDARD",
                        "forProvider": { "tags": {} },
                        "accessPolicies": [{
                            "policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy",
                            "accessScope": { "type": "cluster" },
                        }],
                    },
                ],
                "addons": {
                    "vpcCni": vpc_cni,
                    "kubeProxy": addon("v1.32.3-eksbuild.7", "data-kube-proxy"),
                    "podIdentityAgent": addon("v1.3.7-eksbuild.2", "data-pod-identity-agent"),
                    "ebsCsi": ebs,
                    "coredns": coredns,
                    // The one EKSCluster has no field for, with the
                    // association it made for itself.
                    "additional": [{
                        "name": "amazon-cloudwatch-observability",
                        "version": "v4.1.0-eksbuild.1",
                        "forProvider": {
                            "tags": {},
                            "podIdentityAssociation": [{
                                "roleArn": "arn:aws:iam::777777777777:role/data-cloudwatch-agent",
                                "serviceAccount": "cloudwatch-agent",
                            }],
                        },
                    }],
                },
                // Not read, or inside the cluster.
                "clusterAuth": { "enabled": false },
                "fargate": { "enabled": false },
                "karpenter": { "enabled": false },
                "storage": { "defaultClass": { "enabled": false } },
            },
        })
    );

    let entries = &run.out.ledger.entries;
    let xr = "EKSCluster/data";
    assert_eq!(
        adopted(entry_of(entries, "iam:oidc-provider", provider)),
        (xr, "spec.oidc")
    );
    assert_eq!(
        adopted(entry_of(entries, "eks:addon", "data/vpc-cni")),
        (xr, "spec.addons.vpcCni")
    );
    assert_eq!(
        adopted(entry_of(entries, "eks:addon", "data/coredns")),
        (xr, "spec.addons.coredns")
    );
    assert_eq!(
        adopted(entry_of(entries, "eks:addon", "data/aws-ebs-csi-driver")),
        (xr, "spec.addons.ebsCsi")
    );
    assert_eq!(
        adopted(entry_of(entries, "iam:role", "data-ebs-csi")),
        (xr, "spec.addons.ebsCsi.irsa.role")
    );
    assert_eq!(
        adopted(entry_of(entries, "iam:policy", "data-ebs-csi")),
        (xr, "spec.addons.ebsCsi.irsa.policy")
    );
    assert_eq!(
        adopted(entry_of(
            entries,
            "eks:addon",
            "data/amazon-cloudwatch-observability"
        )),
        (xr, "spec.addons.additional")
    );
}

/// Made with eksctl: no Hops tag, no name Hops would give, and roles under
/// an IAM path. Every resource EKSCluster renders exists, so it is imported.
#[test]
fn a_cluster_hops_did_not_make_is_imported_as_it_is() {
    let run = demo_run();
    let document = run.document("clusters/dev/eu-west-1/dev.yaml");
    assert_eq!(document["kind"], "EKSCluster");
    assert_eq!(document["metadata"]["name"], "dev");
    let spec = &document["spec"];
    // CloudFormation's `aws:` tags are AWS's own: the provider neither sends
    // nor reports them.
    assert_eq!(
        spec["forProvider"]["tags"],
        json!({ "alpha.eksctl.io/cluster-name": "dev" })
    );
    assert_eq!(
        spec["forProvider"]["accessConfig"]["authenticationMode"],
        "API_AND_CONFIG_MAP"
    );
    // Every log type is off, and it has none of the other settings: it says so by not saying.
    for field in [
        "enabledClusterLogTypes",
        "outpostConfig",
        "remoteNetworkConfig",
        "vpcConfig",
        "zonalShiftConfig",
    ] {
        assert!(spec["forProvider"].get(field).is_none(), "{field}");
    }
    assert!(spec.get("tags").is_none());
    assert_eq!(spec["encryptionEnabled"], false);
    assert!(spec.get("kms").is_none());
    assert_eq!(
        spec["iam"]["controlPlaneRole"],
        json!({
            "externalName": "dev-eks-cluster",
            "forProvider": {
                "assumeRolePolicy": cluster_trust().to_string(),
                "tags": {},
                "path": "/platform/",
                "description": "Control plane of dev: made by hand, ask #platform",
            },
        })
    );
    // The first role with a node access entry that has what the package attaches.
    assert_eq!(
        spec["iam"]["nodeRole"],
        json!({
            "externalName": "dev-eks-nodes",
            "forProvider": stated_role_with(node_trust(), json!({}), &NODE_POLICIES_AND_SSM),
            "accessEntry": { "forProvider": { "type": "EC2_LINUX", "tags": {} } },
        })
    );
    // The other node role's entry is one the spec lists, and so is the one
    // EKS made for the role of the Fargate profiles.
    let pods_role = "eksctl-dev-fargate-FargatePodExecutionRole-9TK4H2QX";
    assert_eq!(
        spec["accessEntries"],
        json!([
            {
                "principalArn": "arn:aws:iam::999999999999:role/dev-general-node",
                "type": "EC2_LINUX",
                "forProvider": { "tags": {} },
            },
            {
                "principalArn": format!("arn:aws:iam::999999999999:role/{pods_role}"),
                "type": "FARGATE_LINUX",
                "forProvider": { "tags": {} },
            },
        ])
    );
    let mut pods = stated_role(fargate_trust("999999999999", "eu-west-1", "dev"), json!({}));
    pods["description"] = json!("Fargate pods of dev");
    pods["inlinePolicy"] = json!([{
        "name": "logs",
        "policy": json!({
            "Version": "2012-10-17",
            "Statement": [{ "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"], "Resource": "*" }],
        }).to_string(),
    }]);
    assert_eq!(
        spec["fargate"],
        json!({
            "enabled": true,
            "profileName": "fp-default",
            "selectors": [{ "namespace": "default" }, { "namespace": "preview-*" }],
            "subnetIds": ["subnet-0dev00000000fa7ea", "subnet-0dev00000000fa7eb"],
            "forProvider": { "tags": { "alpha.eksctl.io/cluster-name": "dev" } },
            "podExecutionRole": { "externalName": pods_role, "forProvider": pods },
            // The second has the same role, so it says nothing of it.
            "additional": [{
                "name": "fp_batch",
                "selectors": [{ "namespace": "jobs", "labels": { "compute": "fargate", "tier": "batch" } }],
                "subnetIds": ["subnet-0dev00000000fa7ea"],
                "forProvider": { "tags": {} },
            }],
        })
    );
    let entries = &run.out.ledger.entries;
    assert_eq!(
        adopted(entry_of(entries, "eks:fargate-profile", "dev/fp-default")),
        ("EKSCluster/dev", "spec.fargate")
    );
    assert_eq!(
        adopted(entry_of(entries, "eks:fargate-profile", "dev/fp_batch")),
        ("EKSCluster/dev", "spec.fargate.additional")
    );
    assert_eq!(
        adopted(entry_of(entries, "iam:role", pods_role)),
        ("EKSCluster/dev", "spec.fargate.podExecutionRole")
    );
    assert_eq!(
        spec["oidc"]["forProvider"]["tags"],
        json!({ "alpha.eksctl.io/cluster-name": "dev" })
    );
    assert_eq!(
        spec["addons"]["coredns"],
        json!({
            "enabled": true,
            "version": "v1.11.3-eksbuild.1",
            "forProvider": { "configurationValues": "", "tags": {} },
        })
    );
    // The driver's role has AWS's policy and one of the account's own; the
    // IRSA that EKSCluster renders imports the second as its policy.
    let irsa = &spec["addons"]["ebsCsi"]["irsa"];
    assert_eq!(irsa["role"]["externalName"], "dev-ebs-csi-driver");
    assert_eq!(irsa["role"]["forProvider"]["path"], "/platform/");
    assert_eq!(
        irsa["role"]["forProvider"]["description"],
        "EBS CSI driver of dev"
    );
    assert_eq!(irsa["role"]["forProvider"]["maxSessionDuration"], 14400);
    assert_eq!(
        irsa["role"]["forProvider"]["managedPolicyArns"],
        json!([
            "arn:aws:iam::999999999999:policy/platform/dev-ebs-kms",
            "arn:aws:iam::aws:policy/service-role/AmazonEBSCSIDriverPolicy",
        ])
    );
    assert_eq!(irsa["policy"]["externalName"], "dev-ebs-kms");
    assert_eq!(irsa["policy"]["forProvider"]["path"], "/platform/");
    assert_eq!(
        irsa["policy"]["forProvider"]["description"],
        "Volumes of dev: grants on the account's keys"
    );
    assert_eq!(
        irsa["policy"]["forProvider"]["tags"],
        json!({ "team": "platform" })
    );

    let entries = &run.out.ledger.entries;
    let xr = "EKSCluster/dev";
    assert_eq!(
        adopted(entry_of(entries, "eks:cluster", "dev")),
        (xr, "spec")
    );
    assert_eq!(
        adopted(entry_of(entries, "iam:role", "dev-eks-cluster")),
        (xr, "spec.iam.controlPlaneRole")
    );
    assert_eq!(
        adopted(entry_of(entries, "iam:role", "dev-eks-nodes")),
        (xr, "spec.iam.nodeRole")
    );
    assert_eq!(
        adopted(entry_of(entries, "iam:role", "dev-ebs-csi-driver")),
        (xr, "spec.addons.ebsCsi.irsa.role")
    );
    assert_eq!(
        adopted(entry_of(entries, "iam:policy", "dev-ebs-kms")),
        (xr, "spec.addons.ebsCsi.irsa.policy")
    );
    assert_eq!(
        adopted(entry_of(entries, "eks:addon", "dev/vpc-cni")),
        (xr, "spec.addons.vpcCni")
    );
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
                    // The managed resource is named after the manifest.
                    "name": "data-workers",
                    "externalName": "workers",
                    "capacityType": "ON_DEMAND",
                    "instanceTypes": ["m7g.large"],
                    "scaling": { "minSize": 2, "desiredSize": 3, "maxSize": 6 },
                    "labels": { "workload": "general" },
                    "amiType": "AL2023_ARM_64_STANDARD",
                    "releaseVersion": "1.32.3-20250519",
                    "diskSize": 20,
                    "forProvider": {
                        "tags": {
                            "Name": "workers",
                            "cost-center": "data-platform",
                            "hops.ops.com.ai/eksnodegroup": "data-workers",
                            "hops.ops.com.ai/managed": "true",
                        },
                        // The template writes nodeGroup.version unquoted.
                        "version": "1.32",
                        // nodeGroup.updateConfig has no update strategy.
                        "updateConfig": { "maxUnavailable": 1, "updateStrategy": "DEFAULT" },
                    },
                },
            },
        })
    );
    let entries = &run.out.ledger.entries;
    assert_eq!(
        adopted(entry_of(entries, "eks:nodegroup", "data/workers")),
        ("EKSNodeGroup/data-workers", "spec.nodeGroup")
    );

    // The node group added in the console has no tags and a name Kubernetes
    // does not allow: it is named after its cluster, states that it has no
    // tags, and brings the role nothing else owns.
    let batch = run.document("clusters/data-prod/eu-west-1/data/node-groups/Spot_Batch.yaml");
    assert_eq!(batch["metadata"]["name"], "data-spot-batch");
    let group = &batch["spec"]["nodeGroup"];
    assert_eq!(
        (&group["name"], &group["externalName"]),
        (&json!("data-spot-batch"), &json!("Spot_Batch"))
    );
    assert_eq!(
        group["forProvider"],
        json!({
            "tags": {},
            "version": "1.32",
            "updateConfig": { "maxUnavailablePercentage": 33, "updateStrategy": "MINIMAL" },
        })
    );
    assert_eq!(
        group["taints"],
        json!([{ "key": "dedicated", "value": "batch", "effect": "NO_SCHEDULE" }])
    );
    assert_eq!(
        batch["spec"]["nodeRole"],
        json!({
            "create": false,
            "arn": "arn:aws:iam::777777777777:role/data-batch-node",
            "externalName": "data-batch-node",
            // `create: false` attaches nothing, so the role says what it has.
            "forProvider": stated_role_with(node_trust(), json!({}), &NODE_POLICIES),
        })
    );
    assert_eq!(
        adopted(entry_of(entries, "iam:role", "data-batch-node")),
        ("EKSNodeGroup/data-spot-batch", "spec.nodeRole")
    );

    // A node group Hops made for a cluster it did not make.
    let general = run.spec("clusters/dev/eu-west-1/dev/node-groups/general.yaml");
    assert_eq!(
        general["cluster"],
        json!({ "name": "dev", "type": "eksCluster" })
    );
    assert_eq!(general["nodeRole"]["externalName"], "dev-general-node");
    // Its warm pool, without the word the provider has no field for.
    assert_eq!(
        general["nodeGroup"]["forProvider"]["warmPoolConfig"],
        json!({ "maxGroupPreparedCapacity": 5, "minSize": 1, "poolState": "STOPPED", "reuseOnScaleIn": false })
    );
    // A node group without an update strategy states its update settings where the spec has a field.
    let legacy =
        &run.spec("clusters/legacy-app/us-east-1/legacy/node-groups/nodes.yaml")["nodeGroup"];
    assert_eq!(legacy["updateConfig"], json!({ "maxUnavailable": 1 }));
    assert!(
        legacy["forProvider"].get("updateConfig").is_none()
            && legacy["forProvider"].get("warmPoolConfig").is_none()
    );
    assert_eq!(
        adopted(entry_of(entries, "iam:role", "dev-general-node")),
        ("EKSNodeGroup/dev-general", "spec.nodeRole")
    );

    // A node group with a launch template refers to it as EKS reports it;
    // the template is not rendered, and what it holds is not in the spec.
    let gpu = &run.spec("clusters/dev/eu-west-1/dev/node-groups/gpu.yaml")["nodeGroup"];
    assert_eq!(
        gpu,
        &json!({
            "name": "dev-gpu",
            "externalName": "gpu",
            "capacityType": "ON_DEMAND",
            "scaling": { "minSize": 2, "desiredSize": 3, "maxSize": 6 },
            "releaseVersion": "1.33.0-20250519",
            "forProvider": {
                "tags": {},
                "version": "1.31",
                "launchTemplate": { "id": "lt-0d3v9pu0000000001", "version": "4" },
                "updateConfig": { "maxUnavailable": 1, "updateStrategy": "DEFAULT" },
            },
        })
    );
    assert!(run
        .spec("clusters/dev/eu-west-1/dev/node-groups/gpu.yaml")
        .get("launchTemplate")
        .is_none());
    assert_eq!(
        adopted(entry_of(entries, "eks:nodegroup", "dev/gpu")),
        ("EKSNodeGroup/dev-gpu", "spec.nodeGroup")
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
                "role": {
                    "externalName": "storefront-checkout",
                    "forProvider": stated_role(
                        pod_identity_trust(),
                        json!({
                            "Name": "storefront-checkout",
                            "hops.ops.com.ai/managed": "true",
                            "hops.ops.com.ai/podidentity": "checkout",
                            "team": "storefront",
                        })
                    ),
                },
                "association": {
                    "externalName": "a-0storefront1checkout",
                    "forProvider": {
                        "tags": { "team": "storefront" },
                        "disableSessionTags": true,
                        "policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"dynamodb:*\",\"sts:AssumeRole\"],\"Resource\":\"*\"}]}",
                        "targetRoleArn": "arn:aws:iam::777777777777:role/orders-reader",
                    },
                },
                "managedPolicyArns": ["arn:aws:iam::aws:policy/AmazonSQSFullAccess"],
                "inlinePolicy": [{
                    "name": "orders-table",
                    "policy": "{\"Statement\":[{\"Action\":[\"dynamodb:GetItem\",\"dynamodb:PutItem\",\"dynamodb:Query\"],\"Effect\":\"Allow\",\"Resource\":\"arn:aws:dynamodb:us-east-1:666666666666:table/orders\"}],\"Version\":\"2012-10-17\"}",
                }],
            },
        })
    );
    let entries = &run.out.ledger.entries;
    assert_eq!(
        adopted(entry_of(
            entries,
            "eks:pod-identity-association",
            "storefront/storefront/checkout"
        )),
        ("PodIdentity/checkout", "spec.association")
    );
    assert_eq!(
        adopted(entry_of(entries, "iam:role", "storefront-checkout")),
        ("PodIdentity/checkout", "spec.role")
    );
    // An association an add-on made for itself is the add-on's business.
    let owned = entry_of(
        entries,
        "eks:pod-identity-association",
        "data/amazon-cloudwatch/cloudwatch-agent",
    );
    assert!(
        matches!(owned, Disposition::OutOfScope { reason } if reason.contains("amazon-cloudwatch-observability"))
    );
    // Its role is in use, and nothing imports it.
    let role = run.misfit("iam:role", "data-cloudwatch-agent");
    assert!(role.starts_with("the add-on data/amazon-cloudwatch-observability refers to it, and no manifest imports it"), "{role}");
}

/// What the demo has that a package renders by default and the cluster has
/// not: said out loud, and nothing else about the cluster changes.
#[test]
fn demo_clusters_without_all_a_package_renders_switch_it_off() {
    let run = demo_run();
    let entries = &run.out.ledger.entries;

    // A cluster from before access entries. No role of its node groups has
    // everything EKSCluster attaches, so it has no node role of its own.
    let legacy = run.document("clusters/legacy-app/us-east-1/legacy.yaml");
    assert_eq!(legacy["kind"], "EKSCluster");
    let spec = &legacy["spec"];
    assert_eq!(
        spec["forProvider"]["accessConfig"]["authenticationMode"],
        "CONFIG_MAP"
    );
    assert_eq!(spec["iam"]["nodeRole"], json!({ "enabled": false }));
    assert_eq!(
        spec["iam"]["controlPlaneRole"]["externalName"],
        "eksClusterRole"
    );
    assert!(spec.get("accessEntries").is_none());
    for (kind, name, path) in [
        ("eks:cluster", "legacy", "spec"),
        ("eks:addon", "legacy/vpc-cni", "spec.addons.vpcCni"),
        ("iam:role", "eksClusterRole", "spec.iam.controlPlaneRole"),
    ] {
        assert_eq!(
            adopted(entry_of(entries, kind, name)),
            ("EKSCluster/legacy", path),
            "{kind} {name}"
        );
    }
    // Its node group imports the role, and now names the cluster's XR.
    assert_eq!(
        adopted(entry_of(entries, "iam:role", "legacy-nodes")).0,
        "EKSNodeGroup/legacy-nodes"
    );

    // An Auto Mode cluster made in the console: no KMS key of its own and
    // no customer managed policy on its role.
    let shop = run.document("clusters/storefront-staging/us-east-1/shop.yaml");
    assert_eq!(shop["kind"], "AutoEKSCluster");
    let spec = &shop["spec"];
    assert_eq!(spec["kms"], json!({ "enabled": false }));
    assert_eq!(spec["encryptionEnabled"], false);
    assert!(spec["forProvider"].get("encryptionConfig").is_none());
    assert_eq!(
        spec["iam"]["resourceTaggingPolicy"],
        json!({ "enabled": false })
    );
    for (kind, name, path) in [
        ("eks:cluster", "shop", "spec"),
        (
            "iam:role",
            "AmazonEKSAutoClusterRole",
            "spec.iam.controlPlaneRole",
        ),
        ("iam:role", "AmazonEKSAutoNodeRole", "spec.iam.nodeRole"),
        (
            "eks:access-entry",
            "arn:aws:iam::888888888888:role/staging-admin",
            "spec.accessEntries",
        ),
    ] {
        assert_eq!(
            adopted(entry_of(entries, kind, name)),
            ("AutoEKSCluster/shop", path),
            "{kind} {name}"
        );
    }

    // A cluster that has it all says none of this.
    for path in [
        "clusters/data-prod/eu-west-1/data.yaml",
        "clusters/storefront-prod/us-east-1/storefront.yaml",
    ] {
        let spec = run.spec(path);
        assert!(spec["kms"].get("enabled").is_none(), "{path}");
        assert!(spec["iam"]["nodeRole"].get("enabled").is_none(), "{path}");
        assert!(
            spec["iam"]["nodeRole"]["accessEntry"]
                .get("enabled")
                .is_none(),
            "{path}"
        );
        assert!(
            spec["iam"]
                .get("resourceTaggingPolicy")
                .is_none_or(|policy| policy.get("enabled").is_none()),
            "{path}"
        );
    }
}

/// What a cluster has in place of what a package renders is stated, and what
/// no manifest can import as it is says why.
#[test]
fn demo_clusters_state_what_a_package_renders_otherwise() {
    let run = demo_run();
    let off = json!({ "enabled": false });
    let role = |name: &str| role_arn("555555555555", name);
    let node = role("eksctl-tools-nodegroup-main-NodeInstanceRole-4PZ7T9RB6C1M");
    let runners = role("eksctl-tools-nodegroup-runners-NodeInstanceRole-2HG5L8YF3J0S");
    let driver = role("eksctl-tools-addon-aws-ebs-csi-driver-Role1-3XM8B2QV5T0R");
    let key = "arn:aws:kms:us-east-1:555555555555:key/7d1c2b3a-4f5e-4a6b-9c8d-2e3f4a5b6c7d";

    let spec = run.spec("clusters/shared-services/us-east-1/tools.yaml");
    assert_eq!(spec["iam"]["nodeRole"], off);
    let principals: Vec<&Value> = spec["accessEntries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| &entry["principalArn"])
        .collect();
    let of_karpenter = role("KarpenterNodeRole-tools");
    assert_eq!(
        principals,
        [
            &json!(of_karpenter),
            &json!(node),
            &json!(runners),
            &json!(role("platform-admin"))
        ]
    );
    assert_eq!(
        (spec.get("kms"), &spec["encryptionEnabled"]),
        (None, &json!(false))
    );
    assert_eq!(
        spec["forProvider"]["encryptionConfig"]["provider"]["keyArn"],
        key
    );
    assert_eq!(
        spec["addons"]["vpcCni"]["forProvider"],
        json!({ "tags": {}, "serviceAccountRoleArn": role("eksctl-tools-addon-vpc-cni-Role1-6WD1K4NE9U7A") })
    );
    assert_eq!(
        spec["addons"]["ebsCsi"],
        json!({
            "enabled": true,
            "version": "v1.44.0-eksbuild.1",
            "irsa": off,
            "forProvider": { "tags": {}, "serviceAccountRoleArn": driver },
        })
    );
    // One owner for the node role; none for the rest.
    assert_eq!(
        adopted(run.state("iam:role", &node)),
        ("EKSNodeGroup/tools-main", "spec.nodeRole")
    );
    for (kind, id, fragment) in [
        ("iam:role", runners.as_str(), "AmazonEC2ContainerRegistryPullOnly attached; EKSCluster renders that attachment with the role"),
        ("iam:role", &of_karpenter, "AmazonEC2ContainerRegistryPullOnly attached; EKSCluster renders that attachment with the role"),
        ("kms:key", key, "it has no alias"),
    ] {
        assert!(run.misfit(kind, id).contains(fragment), "{fragment:?} missing from {:?}", run.misfit(kind, id));
    }
    // The role of the driver has AWS's policy alone, so the nested IRSA is off
    // and one that renders only the role imports it.
    assert_eq!(
        adopted(run.state("iam:role", &driver)),
        ("IRSA/tools-aws-ebs-csi-driver", "spec.role")
    );
    let irsa = run.spec("clusters/shared-services/us-east-1/tools/irsas/aws-ebs-csi-driver.yaml");
    assert_eq!(irsa["policy"], off);
    assert_eq!(
        irsa["role"]["forProvider"]["managedPolicyArns"],
        json!(["arn:aws:iam::aws:policy/service-role/AmazonEBSCSIDriverPolicy"])
    );
    let cloudwatch = "IRSA/lab-amazon-cloudwatch-observability";
    assert_eq!(
        adopted(run.state("iam:role", "lab-cloudwatch")),
        (cloudwatch, "spec.role")
    );

    let spec = run.spec("clusters/sandbox/eu-west-1/lab.yaml");
    assert_eq!(
        (&spec["kms"], &spec["encryptionEnabled"]),
        (&off, &json!(true))
    );
    assert_eq!(
        spec["forProvider"]["encryptionConfig"]["provider"]["keyArn"],
        "arn:aws:kms:eu-west-1:555555555555:key/0b9a8c7d-6e5f-4d3c-8b2a-1f0e9d8c7b6a"
    );
    assert_eq!(spec["iam"]["nodeRole"]["accessEntry"], off);
    assert_eq!(
        spec["accessEntries"][1],
        json!({ "principalArn": "arn:aws:iam::121212121212:role/lab-auto-nodes", "type": "EC2", "forProvider": { "tags": {} } })
    );
    assert_eq!(
        spec["addons"],
        json!({ "additional": [
            {
                "name": "amazon-cloudwatch-observability",
                "version": "v4.1.0-eksbuild.1",
                "configurationValues": "{\"containerLogs\":{\"enabled\":false}}",
                "forProvider": { "tags": {}, "serviceAccountRoleArn": "arn:aws:iam::121212121212:role/lab-cloudwatch" },
            },
            { "name": "metrics-server", "version": "v0.7.2-eksbuild.3", "forProvider": { "tags": { "team": "lab" } } },
        ] })
    );
}

#[test]
fn every_generated_xr_is_observe_only_and_names_its_provider_config() {
    let run = demo_run();
    let mut names = std::collections::BTreeSet::new();
    for manifest in run
        .out
        .manifests
        .iter()
        .filter(|manifest| manifest.path.starts_with("clusters/"))
    {
        let document = &manifest.document;
        assert_eq!(
            document["spec"]["managementPolicies"],
            json!(["Observe"]),
            "{}",
            manifest.path
        );
        assert!(
            document["spec"]["providerConfigRef"]["name"].is_string(),
            "{}",
            manifest.path
        );
        assert!(
            names.insert((
                document["kind"].to_string(),
                document["metadata"]["name"].to_string()
            )),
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
    assert_eq!(documents(&live).len(), 20);
}

/// A recording made before the scan asked for a key's rotation has no answer
/// to it. That is one more read without an answer, not a key without
/// rotation: the manifest does not say, and the plan check says so.
#[test]
fn a_recording_without_the_rotation_of_keys_still_replays() {
    let dir = std::env::temp_dir().join(format!("hops-scan-eks-test-{}", uuid::Uuid::new_v4()));
    demo_aws().dump(&dir).unwrap();
    let now = demo_run_on(&ReplayAws::new(dir.clone()));
    let mut removed = 0;
    for key in &now.inventory.keys {
        let kms = |operation: &str| {
            AwsCall::new("kms", operation)
                .account(&key.account)
                .region(&key.region)
                .arg("--key-id", &key.arn)
        };
        std::fs::remove_file(dir.join(kms("get-key-rotation-status").transcript_path())).unwrap();
        assert!(dir.join(kms("describe-key").transcript_path()).exists());
        removed += 1;
    }
    let old = demo_run_on(&ReplayAws::new(dir.clone()));
    std::fs::remove_dir_all(&dir).unwrap();

    assert_eq!(removed, 3);
    let unread = own_unread(&old.unread);
    assert_eq!(unread.len(), 3);
    for read in unread {
        assert!(
            read.call.starts_with("kms get-key-rotation-status "),
            "{}",
            read.call
        );
        assert_eq!(read.code, "NotRecorded");
    }
    assert_eq!(
        now.inventory
            .keys
            .iter()
            .map(|key| key.rotation)
            .collect::<Vec<_>>(),
        [Some(false), Some(true), Some(false)]
    );
    assert!(old.inventory.keys.iter().all(|key| key.rotation.is_none()));
    // Everything is adopted as before; only the one word is missing.
    assert_eq!(
        serde_json::to_value(&old.out.ledger.entries).unwrap(),
        serde_json::to_value(&now.out.ledger.entries).unwrap()
    );
    let storefront = "clusters/storefront-prod/us-east-1/storefront.yaml";
    assert_eq!(
        now.spec(storefront)["kms"]["forProvider"]["enableKeyRotation"],
        true
    );
    for (before, after) in now.out.manifests.iter().zip(&old.out.manifests) {
        let mut expected = before.document.clone();
        if before.path == storefront {
            expected["spec"]["kms"]["forProvider"]
                .as_object_mut()
                .unwrap()
                .remove("enableKeyRotation");
        }
        assert_eq!(after.document, expected, "{}", before.path);
    }
}

// ---- one account without an organization, through collect and map ----

fn collect_and_map(aws: &dyn AwsReader, regions: &[&str], management_account: Option<&str>) -> Run {
    let ctx = Ctx::new(
        aws,
        regions.iter().map(|region| region.to_string()).collect(),
    );
    let caller = Caller {
        account: ACCOUNT.to_string(),
        arn: format!("arn:aws:iam::{ACCOUNT}:user/scanner"),
    };
    let organization = domains::organization::Inventory::default();
    let inventory = domains::Inventory {
        eks: collect(
            &ctx,
            &Scope {
                caller: &caller,
                organization: &organization,
                ipam: None,
            },
        ),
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
    [
        "AmazonEKSWorkerNodePolicy",
        "AmazonEC2ContainerRegistryPullOnly",
        "AmazonEKS_CNI_Policy",
    ]
    .map(aws_policy)
    .to_vec()
}

/// A standard cluster Hops made, with its roles: it fits EKSCluster as it
/// is, and `change` makes it not.
fn standard(
    fake: &mut Fake,
    region: &str,
    name: &str,
    change: impl FnOnce(&mut Value, &mut Parts),
) {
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
    cluster_policies.push(format!(
        "arn:aws:iam::{ACCOUNT}:policy/{name}-resource-tagging"
    ));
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
        &[
            "AmazonEC2ContainerRegistryPullOnly",
            "AmazonEKSWorkerNodeMinimalPolicy",
        ]
        .map(aws_policy),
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
        entries: vec![entry(
            &node_role,
            "EC2",
            &[],
            &[("AmazonEKSAutoNodePolicy", "cluster", &[])],
        )],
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
    AwsCall::new("eks", operation)
        .account(ACCOUNT)
        .region(region)
}

fn iam_call(operation: &str, role: &str) -> AwsCall {
    AwsCall::new("iam", operation)
        .account(ACCOUNT)
        .arg("--role-name", role)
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
        assert_eq!(
            spec["providerConfigRef"],
            json!({ "name": "default", "kind": "ProviderConfig" })
        );
        assert_eq!(
            spec["iam"]["nodeRole"]["externalName"],
            format!("{name}-node")
        );
        assert!(spec.get("tags").is_none());
        assert!(spec.get("accessEntries").is_none());
        // Nothing inside the cluster is asked for.
        assert_eq!(spec["clusterAuth"], json!({ "enabled": false }));
    }
    let app = run.spec(&cluster_path("app"));
    // No encryption, no OIDC provider, no add-ons: all said out loud,
    // because the package's defaults would create each of them.
    assert_eq!(app["encryptionEnabled"], false);
    assert!(app.get("kms").is_none());
    assert_eq!(app["oidc"], json!({ "enabled": false }));
    for addon in [
        "vpcCni",
        "coredns",
        "kubeProxy",
        "podIdentityAgent",
        "ebsCsi",
    ] {
        assert_eq!(app["addons"][addon], json!({ "enabled": false }));
    }
    assert!(run.spec(&cluster_path("auto")).get("oidc").is_none());
    // Two clusters, their four roles, the Auto Mode cluster's tagging policy
    // and key, and two node access entries. Out of scope: the rule EKS made in
    // the security group of each.
    assert_eq!(run.out.ledger.counts(), (10, 0, 2));
}

/// What else than the cluster itself a cluster's security group lets in is
/// stated rule by rule, each value where the template can write it.
#[test]
fn ingress_rules_of_the_cluster_are_imported_unless_a_controller_makes_them() {
    let rules = |parts: &mut Parts| {
        let mut ping = ingress(8, ("CidrIpv4", json!("10.0.0.0/8")), Some("Ping"));
        (ping["IpProtocol"], ping["ToPort"]) = (json!("icmp"), json!(-1));
        let mut every_port = ingress(
            0,
            ("CidrIpv6", json!("::/0")),
            Some("Replies: every port #1"),
        );
        (every_port["IpProtocol"], every_port["ToPort"]) = (json!("50"), json!(65535));
        let own = json!({ "GroupId": "sg-1", "UserId": ACCOUNT });
        let theirs = json!({ "GroupId": "sg-2", "UserId": "999999999999" });
        let mut nodes = ingress(-1, ("ReferencedGroupInfo", own), None);
        nodes["IpProtocol"] = json!("-1");
        let mut offices = ingress(443, ("PrefixListId", json!("pl-1")), Some("Offices"));
        offices["Tags"] =
            json!([{ "Key": "team", "Value": "a" }, { "Key": "aws:x", "Value": "y" }]);
        parts.ingress = vec![
            ping,
            every_port,
            nodes,
            ingress(22, ("ReferencedGroupInfo", theirs), None),
            offices,
            balancer_ingress(ACCOUNT),
        ];
        let mut service = ingress(
            80,
            ("CidrIpv4", json!("0.0.0.0/0")),
            Some("kubernetes.io/rule/nlb/client=a1b2"),
        );
        service["ToPort"] = json!(80);
        parts.ingress.push(service);
    };
    let id =
        |cluster: &str, number: usize| rule_of(&format!("{ACCOUNT}/{REGION}/{cluster}"), number);
    let run = run(|fake| {
        auto(fake, REGION, "auto", |_, parts| rules(parts));
        standard(fake, REGION, "app", |_, parts| rules(parts));
        standard(fake, REGION, "old", |cluster, parts| {
            cluster["accessConfig"]["authenticationMode"] = Value::Null;
            rules(parts);
        });
    });
    run.clean();
    // The first two are EKS's: the cluster itself, and all of the way out,
    // which is no ingress rule.
    assert_eq!(
        run.spec(&cluster_path("auto"))["securityGroupRules"],
        json!({
            "enabled": true,
            "ingress": [
                { "externalName": id("auto", 2), "description": "Ping", "ipProtocol": "icmp", "fromPort": 8, "cidrIpv4": "10.0.0.0/8", "forProvider": { "tags": {} } },
                {
                    "externalName": id("auto", 3),
                    "description": "",
                    "ipProtocol": "50",
                    "toPort": 65535,
                    "cidrIpv6": "::/0",
                    "forProvider": { "description": "Replies: every port #1", "ipProtocol": "50", "fromPort": 0, "tags": {} },
                },
                { "externalName": id("auto", 4), "description": "", "ipProtocol": "-1", "referencedSecurityGroupId": "sg-1", "forProvider": { "ipProtocol": "-1", "tags": {} } },
                { "externalName": id("auto", 5), "description": "", "ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "referencedSecurityGroupId": "999999999999/sg-2", "forProvider": { "tags": {} } },
                { "externalName": id("auto", 6), "description": "Offices", "ipProtocol": "tcp", "fromPort": 443, "toPort": 443, "forProvider": { "prefixListId": "pl-1", "tags": { "team": "a" } } },
            ],
        })
    );
    let kind = "ec2:security-group-rule";
    assert_eq!(
        adopted(run.state(kind, &id("auto", 3))),
        ("AutoEKSCluster/auto", "spec.securityGroupRules.ingress[1]")
    );
    for (cluster, number) in [("auto", 7), ("auto", 8), ("app", 7), ("app", 8)] {
        let reason = run.misfit(kind, &id(cluster, number));
        assert!(
            reason.starts_with(
                "the load balancer controller of the cluster made it (its description is "
            ),
            "{reason}"
        );
    }
    assert!(run
        .spec(&cluster_path("app"))
        .get("securityGroupRules")
        .is_none());
    for number in 2..7 {
        assert!(run
            .misfit(kind, &id("app", number))
            .starts_with("EKSCluster has no field and no template for an ingress rule"));
        assert_eq!(
            run.misfit(kind, &id("old", number)),
            "its cluster old does not fit EKSCluster"
        );
    }
    for cluster in ["auto", "app", "old"] {
        assert!(
            matches!(run.state(kind, &id(cluster, 0)), Disposition::OutOfScope { reason } if reason.starts_with("EKS makes this rule with the cluster"))
        );
    }
    assert_eq!(run.count(kind), 3 * 8);
    all_accounted_for(&run);

    // Rules that could not be read are reported, and the file says nothing of them.
    let group = run.inventory.clusters[0].cluster_security_group_id.clone();
    let call = AwsCall::new("ec2", "describe-security-group-rules")
        .account(ACCOUNT)
        .region(REGION)
        .arg("--filters", &format!("Name=group-id,Values={group}"));
    let denied = run_with(
        |fake| {
            auto(fake, REGION, &run.inventory.clusters[0].name, |_, parts| {
                rules(parts)
            })
        },
        |aws| aws.fail(call, "UnauthorizedOperation", "no"),
    );
    assert_eq!((denied.unread.len(), denied.count(kind)), (1, 0));
    assert_eq!(denied.inventory.clusters[0].unread, ["ingress rules"]);
    assert!(denied
        .spec(&denied.paths()[0].clone())
        .get("securityGroupRules")
        .is_none());
}

fn policy_call(operation: &str, name: &str) -> AwsCall {
    let arn = format!("arn:aws:iam::{ACCOUNT}:policy/{name}");
    AwsCall::new("iam", operation)
        .account(ACCOUNT)
        .arg("--policy-arn", &arn)
}

#[test]
fn customer_managed_policies_of_the_roles_are_read_and_accounted_for() {
    let with_pod = |fake: &mut Fake| {
        auto(fake, REGION, "auto", |_, parts| {
            parts
                .associations
                .push(association("a-1", "team", "app", &role_arn(ACCOUNT, "pod")))
        });
        let attached = [
            aws_policy("ReadOnlyAccess"),
            format!("arn:aws:iam::{ACCOUNT}:policy/team-buckets"),
        ];
        pod_role(fake, "pod", "app-pod", &attached);
        let document = json!({ "Version": "2012-10-17", "Statement": [{ "Effect": "Allow", "Action": "s3:Get*", "Resource": "*" }] });
        fake.policy(
            ACCOUNT,
            "team-buckets",
            document,
            &[("team".to_string(), "app".to_string())],
        );
    };
    let run = run(with_pod);
    // Only the account's own policies are read: an AWS managed policy has no
    // answer here, and asking for one would be an unread call.
    run.clean();
    let names: Vec<&str> = run
        .inventory
        .policies
        .iter()
        .map(|policy| policy.name.as_str())
        .collect();
    assert_eq!(names, ["auto-resource-tagging", "team-buckets"]);
    let buckets = &run.inventory.policies[1];
    assert_eq!(
        buckets.arn,
        format!("arn:aws:iam::{ACCOUNT}:policy/team-buckets")
    );
    assert_eq!(
        (buckets.account.as_str(), buckets.path.as_str()),
        (ACCOUNT, "/")
    );
    assert_eq!(
        buckets.document.as_ref().unwrap()["Statement"][0]["Action"],
        "s3:Get*"
    );
    assert_eq!(buckets.tags["team"], "app");
    assert_eq!(buckets.description, None);

    // The policy AutoEKSCluster renders is imported with the cluster.
    assert_eq!(
        adopted(run.state("iam:policy", "auto-resource-tagging")),
        ("AutoEKSCluster/auto", "spec.iam.resourceTaggingPolicy")
    );
    // One a PodIdentity attaches by ARN is in use, and not rendered by anything.
    let pod = run.spec(&format!(
        "clusters/{ACCOUNT}/{REGION}/auto/pod-identities/team.app.yaml"
    ));
    assert_eq!(
        pod["managedPolicyArns"],
        json!([buckets.arn, aws_policy("ReadOnlyAccess")])
    );
    let buckets = run.misfit("iam:policy", "team-buckets");
    assert!(
        buckets.starts_with("it is attached to the role pod, whose manifest does not render it"),
        "{buckets}"
    );

    // A policy that cannot be read is noted, and counted: its role names it.
    // The composition renders a Policy all the same, and an import of what
    // was not read would be a guess: the cluster does not fit.
    let unreadable = "the customer managed policies attached to its role auto-controlplane (auto-resource-tagging) could not be read with their documents";
    let denied = run_with(with_pod, |aws| {
        aws.fail(
            policy_call("get-policy", "auto-resource-tagging"),
            "AccessDenied",
            "no",
        )
    });
    assert_eq!(denied.unread.len(), 1);
    assert_eq!(denied.inventory.policies.len(), 1);
    assert_eq!(denied.count("iam:policy"), 2);
    assert!(denied.misfit("eks:cluster", "auto").contains(unreadable));

    // A document that cannot be read is unknown, not empty.
    let version =
        policy_call("get-policy-version", "auto-resource-tagging").arg("--version-id", "v1");
    let undocumented = run_with(with_pod, |aws| aws.fail(version, "AccessDenied", "no"));
    assert_eq!(undocumented.unread.len(), 1);
    assert_eq!(undocumented.inventory.policies[0].document, None);
    assert!(undocumented
        .misfit("eks:cluster", "auto")
        .contains(unreadable));
    for run in [&denied, &undocumented] {
        let tagging = run.misfit("iam:policy", "auto-resource-tagging");
        assert!(
            tagging.starts_with("it is attached to the role auto-controlplane"),
            "{tagging}"
        );
    }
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
            for operation in [
                "list-nodegroups",
                "list-addons",
                "list-pod-identity-associations",
            ] {
                aws.answer(
                    eks_call(operation, REGION).arg("--cluster-name", "app"),
                    json!({}),
                );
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
        |aws| {
            aws.answer(
                eks_call("list-clusters", OTHER_REGION),
                json!({ "clusters": "none" }),
            )
        },
    );
    assert_eq!(odd.unread.len(), 1);
    assert_eq!(odd.unread[0].code, "UnexpectedAnswer");
}

#[test]
fn a_denied_cluster_list_is_unread_not_empty() {
    let run = run_with(
        |fake| standard(fake, REGION, "app", |_, _| {}),
        |aws| {
            aws.fail(
                eks_call("list-clusters", OTHER_REGION),
                "AccessDeniedException",
                "not authorized",
            )
        },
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
    for answer in [
        json!({}),
        json!({ "Cluster": { "name": "app" } }),
        json!({ "cluster": [] }),
    ] {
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
        |aws| {
            aws.fail(
                of_cluster("list-access-entries"),
                "AccessDeniedException",
                "no",
            )
        },
    );
    assert_eq!(entries.unread.len(), 1);
    assert_eq!(entries.inventory.clusters[0].unread, ["access entries"]);
    assert!(entries
        .misfit("eks:cluster", "app")
        .contains("could not read its access entries"));

    // Without the add-on list, "no add-ons" cannot be written into the spec.
    let addons = run_with(
        |fake| standard(fake, REGION, "app", |_, _| {}),
        |aws| {
            aws.fail(
                of_cluster("list-addons"),
                "ThrottlingException",
                "slow down",
            )
        },
    );
    assert!(addons
        .misfit("eks:cluster", "app")
        .contains("could not read its add-ons"));

    // One add-on that cannot be described has the same effect.
    let addon = run_with(
        |fake| {
            standard(fake, REGION, "app", |_, parts| {
                parts.addons.push(addon("vpc-cni", "v1.19.5-eksbuild.1"))
            })
        },
        |aws| {
            aws.fail(
                of_cluster("describe-addon").arg("--addon-name", "vpc-cni"),
                "AccessDeniedException",
                "no",
            )
        },
    );
    assert!(addon
        .misfit("eks:cluster", "app")
        .contains("could not read its add-ons"));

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
                parts
                    .entries
                    .push(entry(&role_arn(ACCOUNT, "admin"), "STANDARD", &[], &[]))
            })
        },
        |aws| {
            aws.fail(
                of_cluster("list-associated-access-policies")
                    .arg("--principal-arn", &role_arn(ACCOUNT, "admin")),
                "AccessDeniedException",
                "no",
            )
        },
    );
    assert!(policies
        .misfit("eks:cluster", "app")
        .contains("could not read the access policies"));
}

#[test]
fn an_unreadable_role_is_a_reason_not_a_guess() {
    let role = run_with(
        |fake| standard(fake, REGION, "app", |_, _| {}),
        |aws| {
            aws.fail(
                iam_call("get-role", "app-controlplane"),
                "AccessDenied",
                "no",
            )
        },
    );
    assert_eq!(role.unread.len(), 1);
    assert!(role
        .misfit("eks:cluster", "app")
        .contains("its cluster role"));
    assert!(role
        .misfit("eks:cluster", "app")
        .contains("could not be read"));
    // The node role was read, and belongs to a cluster that does not fit.
    assert_eq!(
        role.misfit("iam:role", "app-node"),
        "its cluster app does not fit EKSCluster"
    );

    // A node role is not needed to import the cluster, but whether this one
    // can be imported is not guessed either.
    let attachments = run_with(
        |fake| standard(fake, REGION, "app", |_, _| {}),
        |aws| {
            aws.fail(
                iam_call("list-attached-role-policies", "app-node"),
                "AccessDenied",
                "no",
            )
        },
    );
    assert_eq!(attachments.unread.len(), 1);
    assert_eq!(
        attachments.spec(&cluster_path("app"))["iam"]["nodeRole"],
        json!({ "enabled": false })
    );
    assert!(attachments
        .misfit("iam:role", "app-node")
        .contains("policies attached to its node role app-node could not be read"));
    // AutoEKSCluster always renders its node role.
    let attachments = run_with(
        |fake| auto(fake, REGION, "auto", |_, _| {}),
        |aws| {
            aws.fail(
                iam_call("list-attached-role-policies", "auto-node"),
                "AccessDenied",
                "no",
            )
        },
    );
    assert!(attachments
        .misfit("eks:cluster", "auto")
        .contains("policies attached to its node role auto-node could not be read"));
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
                profiles: vec![json!({ "fargateProfileName": "fp", "status": "ACTIVE", "selectors": {}, "subnets": "none" })],
                ingress: vec![json!({ "FromPort": "all", "ReferencedGroupInfo": [], "Tags": {} })],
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
        "authentication mode could not be read",
        "API endpoint access could not be read",
        "its cluster role not set could not be read",
    ] {
        assert!(odd.contains(fragment), "{fragment:?} missing from {odd:?}");
    }
    assert!(run
        .misfit("eks:nodegroup", "odd/ng")
        .contains("capacity type could not be read"));
    assert!(run
        .misfit("eks:pod-identity-association", "odd//")
        .contains("could not be read"));
    assert!(run.out.manifests.is_empty());
    assert!(run
        .misfit("eks:fargate-profile", "odd/fp")
        .contains("its cluster odd does not fit"));
    // 2 clusters, and odd's node group, add-on, access entry, association and
    // Fargate profile. Neither says which security group is its own.
    assert_eq!(run.out.ledger.entries.len(), 7);
}

#[test]
fn a_cluster_that_is_not_running_is_out_of_scope_with_its_parts() {
    let run = run(|fake| {
        standard(fake, REGION, "app", |cluster, parts| {
            cluster["status"] = json!("DELETING");
            parts
                .nodegroups
                .push(nodegroup("ng", &role_arn(ACCOUNT, "app-node"), "ON_DEMAND"));
            parts.addons.push(addon("vpc-cni", "v1.19.5-eksbuild.1"));
        })
    });
    run.clean();
    assert!(run.out.manifests.is_empty());
    // The rule of its security group that EKS made is out of scope anyway.
    assert_eq!(run.out.ledger.counts(), (0, 0, 7));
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
        parts
            .nodegroups
            .push(nodegroup("ng", &role_arn(ACCOUNT, "ng-role"), "ON_DEMAND"));
        parts.associations.push(association(
            "a-1",
            "default",
            "app",
            &role_arn(ACCOUNT, "app-pod"),
        ));
    });
    fake.role(ACCOUNT, "ng-role", node_trust(), &[], json!({}));
    fake.role(ACCOUNT, "app-pod", pod_identity_trust(), &[], json!({}));
    fake.finish(&[ACCOUNT], &[REGION]);
    // An organization whose Foundation does not have this account.
    let run = collect_and_map(&aws, &[REGION], Some("000000000000"));
    run.clean();
    assert!(run.out.manifests.is_empty());
    assert_eq!(run.out.ledger.counts(), (0, 8, 1));
    for entry in run
        .out
        .ledger
        .entries
        .iter()
        .filter(|entry| entry.resource.kind != "ec2:security-group-rule")
    {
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
                parts
                    .nodegroups
                    .push(hops_nodegroup("workers", "app-workers", "app-workers-node"))
            });
        }
        fake.role(
            ACCOUNT,
            "app-workers-node",
            node_trust(),
            &[],
            role_tags(&hops_tags(
                "app-workers-node",
                "EKSNodeGroup",
                "app-workers",
                &[],
            )),
        );
    });
    run.clean();

    // The packages name what they create after the cluster, so only one
    // cluster of a name can be imported into a namespace.
    let arn = |region: &str| format!("arn:aws:eks:{region}:{ACCOUNT}:cluster/app");
    assert_eq!(
        adopted(run.state("eks:cluster", &arn(REGION))).0,
        "EKSCluster/app"
    );
    let second = run.misfit("eks:cluster", &arn(OTHER_REGION));
    assert!(
        second.contains("another imported cluster is also named app"),
        "{second}"
    );

    // Node groups name what they render after their own manifest: the
    // first keeps the Hops name and imports the role, the second is named
    // apart and refers to the role.
    let first = run.spec(&format!(
        "clusters/{ACCOUNT}/{REGION}/app/node-groups/workers.yaml"
    ));
    assert_eq!(first["cluster"]["type"], "eksCluster");
    assert_eq!(first["nodeGroup"]["name"], "app-workers");
    assert_eq!(first["nodeRole"]["externalName"], "app-workers-node");
    let second = run.document(&format!(
        "clusters/{ACCOUNT}/{OTHER_REGION}/app/node-groups/workers.yaml"
    ));
    assert_ne!(second["metadata"]["name"], "app-workers");
    assert_eq!(
        second["spec"]["nodeGroup"]["name"],
        second["metadata"]["name"]
    );
    assert_eq!(
        second["spec"]["cluster"],
        json!({ "name": "app", "type": "external" })
    );
    assert_eq!(
        second["spec"]["nodeRole"],
        json!({ "create": false, "arn": role_arn(ACCOUNT, "app-workers-node") })
    );
    assert_eq!(run.out.manifests.len(), 3);
    assert_eq!(run.count("iam:role"), 3);
}

#[test]
fn a_role_two_clusters_share_is_owned_once() {
    let run = run(|fake| {
        standard(fake, REGION, "one", |_, _| {});
        standard(fake, REGION, "two", |cluster, _| {
            cluster["roleArn"] = json!(role_arn(ACCOUNT, "one-controlplane"))
        });
    });
    run.clean();
    assert_eq!(
        adopted(run.state("iam:role", "one-controlplane")).0,
        "EKSCluster/one"
    );
    assert!(run.misfit("eks:cluster", "two").contains(
        "its cluster role one-controlplane is already imported by another cluster or manifest"
    ));
    assert_eq!(run.paths(), [cluster_path("one")]);
}

#[test]
fn a_cluster_name_kubernetes_or_yaml_rejects_is_a_misfit() {
    let run = run(|fake| {
        standard(fake, REGION, "Team_A", |_, parts| {
            parts
                .nodegroups
                .push(hops_nodegroup("workers", "team-a-workers", "Team_A-node"));
            parts.associations.push(association(
                "a-1",
                "default",
                "app",
                &role_arn(ACCOUNT, "pod"),
            ));
        });
        pod_role(fake, "pod", "pod", &[]);
        // Valid Kubernetes names that YAML reads as a number and a boolean.
        standard(fake, REGION, "2024", |_, _| {});
        standard(fake, OTHER_REGION, "true", |_, _| {});
    });
    run.clean();
    for name in ["Team_A", "2024", "true"] {
        assert!(
            run.misfit("eks:cluster", name)
                .contains("is not a lowercase Kubernetes name"),
            "{name}"
        );
    }
    // The node group does not derive names from the cluster's, so it is
    // imported, and with it the role that no cluster manifest owns now.
    let path = format!("clusters/{ACCOUNT}/{REGION}/Team_A/node-groups/workers.yaml");
    assert_eq!(run.paths(), [path.as_str()]);
    assert_eq!(
        run.out.manifests[0].document["metadata"]["name"],
        "team-a-workers"
    );
    assert_eq!(
        run.spec(&path)["cluster"],
        json!({ "name": "Team_A", "type": "external" })
    );
    assert_eq!(
        run.spec(&path)["nodeRole"]["arn"],
        "arn:aws:iam::123456789012:role/Team_A-node"
    );
    assert_eq!(run.spec(&path)["nodeRole"]["externalName"], "Team_A-node");
    assert_eq!(
        adopted(run.state("iam:role", "Team_A-node")),
        ("EKSNodeGroup/team-a-workers", "spec.nodeRole")
    );
    assert!(run
        .misfit("eks:pod-identity-association", "Team_A/default/app")
        .contains("not a lowercase Kubernetes name"));
    assert!(run.misfit("iam:role", "pod").contains("does not fit"));
}

#[test]
fn the_xr_is_named_after_the_hops_tag_and_tags_are_stated_whole() {
    let run = run(|fake| {
        standard_as(
            fake,
            REGION,
            ("app", "platform", &[("owner", "platform-team")]),
            |cluster, _| {
                // What the provider and AWS add, no spec can state.
                for (key, value) in [
                    ("crossplane-kind", "cluster.eks.aws.m.upbound.io"),
                    ("crossplane-name", "app"),
                    ("crossplane-namespace", "default"),
                    ("crossplane-providerconfig", "default"),
                    ("crossplane-providerconfig-kind", "ProviderConfig"),
                    ("aws:cloudformation:stack-name", "x"),
                ] {
                    cluster["tags"][key] = json!(value);
                }
            },
        );
    });
    run.clean();
    let manifest = &run.out.manifests[0].document;
    assert_eq!(manifest["metadata"]["name"], "platform");
    assert_eq!(manifest["spec"]["clusterName"], "app");
    assert_eq!(
        manifest["spec"]["forProvider"]["tags"],
        json!({
            "Name": "app",
            "hops.ops.com.ai/ekscluster": "platform",
            "hops.ops.com.ai/managed": "true",
            "owner": "platform-team",
        })
    );
    // Never the shared map: it would be written onto every resource.
    assert!(manifest["spec"].get("tags").is_none());
    assert_eq!(
        adopted(run.state("eks:cluster", "app")).0,
        "EKSCluster/platform"
    );
}

/// Nothing has to carry the tags, trust policy or names a package would
/// write: each resource states its own.
#[test]
fn what_hops_did_not_make_is_stated_as_it_is() {
    let boundary = "arn:aws:iam::123456789012:policy/boundary";
    let node_role = "arn:aws:iam::123456789012:role/nodes/app-node";
    let run = run(|fake| {
        standard(fake, REGION, "app", |cluster, parts| {
            // A Hops tag that cannot name a manifest, and a Name that is not the package's.
            cluster["tags"] = json!({ "Name": "App", "hops.ops.com.ai/ekscluster": "Not A Name" });
            parts.entries = vec![entry(node_role, "EC2_LINUX", &[], &[])];
        });
        // Made by hand: no tags, and a trust policy without sts:TagSession.
        fake.role(
            ACCOUNT,
            "app-controlplane",
            trust("eks.amazonaws.com", json!("sts:AssumeRole")),
            &[aws_policy("AmazonEKSClusterPolicy")],
            json!({}),
        );
        // Tags of its own, a path, a permissions boundary and one policy
        // more than the package attaches.
        let mut policies = standard_node_policies();
        policies.push(aws_policy("AmazonSSMManagedInstanceCore"));
        let mut extra = role_at(ACCOUNT, "/nodes/", "app-node");
        extra["Tags"] = tag_list(&[
            ("owner".to_string(), "me".to_string()),
            ("aws:cloudformation:stack-name".to_string(), "x".to_string()),
        ]);
        extra["PermissionsBoundary"] =
            json!({ "PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": boundary });
        fake.role(ACCOUNT, "app-node", node_trust(), &policies, extra);
    });
    run.clean();
    let document = run.document(&cluster_path("app"));
    assert_eq!(document["metadata"]["name"], "app");
    let spec = &document["spec"];
    assert_eq!(
        spec["forProvider"]["tags"],
        json!({ "Name": "App", "hops.ops.com.ai/ekscluster": "Not A Name" })
    );
    assert_eq!(
        spec["iam"]["controlPlaneRole"],
        json!({
            "externalName": "app-controlplane",
            "forProvider": stated_role(trust("eks.amazonaws.com", json!("sts:AssumeRole")), json!({})),
        })
    );
    assert_eq!(
        spec["iam"]["nodeRole"],
        json!({
            "externalName": "app-node",
            "forProvider": {
                "assumeRolePolicy": node_trust().to_string(),
                "tags": { "owner": "me" },
                "path": "/nodes/",
                "permissionsBoundary": boundary,
                "managedPolicyArns": NODE_POLICIES_AND_SSM.map(aws_policy),
            },
            "accessEntry": { "forProvider": { "type": "EC2_LINUX", "tags": {} } },
        })
    );
    // Nothing is said once for every resource.
    assert!(spec.get("tags").is_none() && spec.get("permissionsBoundary").is_none());
    // The cluster, its two roles and the access entry; the policy that is
    // the node role's boundary, which nothing imports; and the ingress rule
    // that EKS made.
    assert_eq!(run.out.ledger.counts(), (4, 1, 1));
    assert!(run.misfit("iam:policy", "boundary").starts_with(
        "it is the permissions boundary of the role app-node, whose manifest does not render it"
    ));
}

/// A policy attached by hand and an inline one, on a role of every kind a
/// cluster, a node group or an association brings: the manifest that imports
/// the role states both. With nothing but what the manifest attaches, the
/// role says nothing of its policies.
#[test]
fn what_else_a_role_may_do_is_stated_whichever_manifest_imports_it() {
    let document = json!({
        "Version": "2012-10-17",
        "Statement": [{ "Effect": "Allow", "Action": "s3:GetObject", "Resource": "*" }],
    });
    let own = |name: &str| format!("arn:aws:iam::{ACCOUNT}:policy/{name}");
    let scan = |more: bool| {
        run(|fake| {
            let issuer = issuer(REGION, "app");
            let irsa = |account: &str| irsa_trust(ACCOUNT, &issuer, "kube-system", account);
            let roles = [
                (
                    "app-controlplane",
                    cluster_trust(),
                    vec![aws_policy("AmazonEKSClusterPolicy")],
                ),
                ("app-node", node_trust(), standard_node_policies()),
                (
                    "app-ebs-csi",
                    irsa("ebs-csi-controller-sa"),
                    vec![own("app-ebs-csi")],
                ),
                (
                    "app-karpenter",
                    irsa("karpenter"),
                    vec![own("app-karpenter")],
                ),
                (
                    "app-fargate",
                    fargate_trust(ACCOUNT, REGION, "app"),
                    vec![aws_policy("AmazonEKSFargatePodExecutionRolePolicy")],
                ),
                (
                    "auto-controlplane",
                    cluster_trust(),
                    [auto_cluster_policies(), vec![own("auto-resource-tagging")]].concat(),
                ),
                (
                    "auto-node",
                    node_trust(),
                    [
                        "AmazonEC2ContainerRegistryPullOnly",
                        "AmazonEKSWorkerNodeMinimalPolicy",
                    ]
                    .map(aws_policy)
                    .to_vec(),
                ),
            ];
            let mut ebs_csi = addon("aws-ebs-csi-driver", "v1.44.0-eksbuild.1");
            ebs_csi["serviceAccountRoleArn"] = json!(role_arn(ACCOUNT, "app-ebs-csi"));
            standard(fake, REGION, "app", |_, parts| {
                parts.addons = vec![ebs_csi];
                parts.profiles = vec![profile(
                    "default",
                    &role_arn(ACCOUNT, "app-fargate"),
                    &["subnet-1"],
                    &[("default", Value::Null)],
                )];
            });
            fake.oidc_provider(
                ACCOUNT,
                &issuer,
                (&["sts.amazonaws.com"], &[THUMBPRINT]),
                &[],
            );
            auto(fake, REGION, "auto", |_, _| {});
            for (name, trust, mut policies) in roles {
                if more {
                    policies.push(aws_policy("AmazonSSMManagedInstanceCore"));
                }
                fake.role(ACCOUNT, name, trust, &policies, json!({}));
                if more {
                    fake.inline_policy(ACCOUNT, name, "bucket", document.clone());
                }
            }
        })
    };
    let imports = |run: &Run| -> Vec<Value> {
        run.clean();
        let app = run.spec(&cluster_path("app"));
        let auto = run.spec(&cluster_path("auto"));
        [
            &app["iam"]["controlPlaneRole"],
            &app["iam"]["nodeRole"],
            &app["addons"]["ebsCsi"]["irsa"]["role"],
            &app["karpenter"]["irsa"]["role"],
            &app["fargate"]["podExecutionRole"],
            &auto["iam"]["controlPlaneRole"],
            &auto["iam"]["nodeRole"],
        ]
        .map(|role| role["forProvider"].clone())
        .to_vec()
    };
    for (index, stated) in imports(&scan(false)).iter().enumerate() {
        assert!(
            stated["assumeRolePolicy"].is_string(),
            "role {index} is not imported"
        );
        assert!(
            stated.get("managedPolicyArns").is_none() && stated.get("inlinePolicy").is_none(),
            "{stated}"
        );
    }
    let run = scan(true);
    for (stated, attached) in imports(&run).iter().zip([2, 4, 2, 2, 2, 7, 3]) {
        let policies = stated["managedPolicyArns"]
            .as_array()
            .unwrap_or_else(|| panic!("{stated}"));
        assert_eq!(policies.len(), attached, "{stated}");
        assert!(
            policies.contains(&json!(aws_policy("AmazonSSMManagedInstanceCore"))),
            "{stated}"
        );
        assert_eq!(
            stated["inlinePolicy"],
            json!([{ "name": "bucket", "policy": document.to_string() }])
        );
    }
}

type Change = Box<dyn FnOnce(&mut Fake)>;

/// Each case is one thing the package renders whatever the spec says and
/// that the cluster lacks, with the template line that renders it.
#[test]
fn what_an_ekscluster_would_create_is_a_reason() {
    let with = |change: fn(&mut Value, &mut Parts)| -> Change {
        Box::new(move |fake| standard(fake, REGION, "app", change))
    };
    let then = |after: fn(&mut Fake)| -> Change {
        Box::new(move |fake| {
            standard(fake, REGION, "app", |_, _| {});
            after(fake);
        })
    };
    let cases: Vec<(&[&str], Change)> = vec![
        (
            &["its encryption configuration is not one entry with one KMS key"],
            with(|cluster, _| {
                let entry = json!({ "resources": ["secrets"], "provider": { "keyArn": "k" } });
                cluster["encryptionConfig"] = json!([entry, entry]);
            }),
        ),
        (
            &[
                "its cluster role app-controlplane does not have the policy AmazonEKSClusterPolicy attached",
                "eks-cluster functions/render/30-iam-attachments.yaml.gotmpl:9-18",
                "The cluster fits once the policy is attached to the role",
            ],
            then(|fake| fake.role(ACCOUNT, "app-controlplane", cluster_trust(), &[], json!({}))),
        ),
    ];
    for (fragments, change) in cases {
        let run = run(change);
        run.clean();
        let reason = run.misfit("eks:cluster", "app");
        for fragment in fragments {
            assert!(
                reason.contains(fragment),
                "{fragment:?} missing from {reason:?}"
            );
        }
        assert!(run.out.manifests.is_empty(), "{fragments:?}");
        assert_eq!(
            run.misfit("iam:role", "app-controlplane"),
            "its cluster app does not fit EKSCluster"
        );
    }
}

/// What is left of a cluster after its roles were deleted is not adopted,
/// and says which resource is gone.
#[test]
fn a_cluster_whose_role_is_gone_says_which() {
    let gone = |role: &'static str| {
        run_with(
            |fake| standard(fake, REGION, "app", |_, _| {}),
            |aws| {
                aws.fail(
                    iam_call("get-role", role),
                    "NoSuchEntity",
                    "The role cannot be found.",
                )
            },
        )
    };
    let run = gone("app-controlplane");
    assert_eq!(run.unread.len(), 1);
    let reason = run.misfit("eks:cluster", "app");
    for fragment in [
        "its cluster role arn:aws:iam::123456789012:role/app-controlplane could not be read (it no longer exists",
        "EKSCluster always renders that Role (eks-cluster functions/render/10-iam-roles.yaml.gotmpl:9) and would create one",
    ] {
        assert!(reason.contains(fragment), "{fragment:?} missing from {reason:?}");
    }
    assert!(run.out.manifests.is_empty());

    // Without its node role the cluster is imported as it is, entry and all.
    let run = gone("app-node");
    assert_eq!(run.unread.len(), 1);
    let spec = run.spec(&cluster_path("app"));
    assert_eq!(spec["iam"]["nodeRole"], json!({ "enabled": false }));
    assert_eq!(
        spec["accessEntries"][0]["principalArn"],
        role_arn(ACCOUNT, "app-node")
    );
    assert_eq!(run.count("iam:role"), 1);
}

/// A node role EKSCluster would change by importing it is left out of the
/// cluster, its access entry is stated with the others, and the first node
/// group that uses it imports it. No other manifest can.
#[test]
fn a_node_role_that_is_not_as_rendered_is_not_the_clusters() {
    let off = json!({ "enabled": false });
    // What eksctl and Terraform attached before the pull-only policy existed.
    let read_only = || {
        [
            "AmazonEKSWorkerNodePolicy",
            "AmazonEC2ContainerRegistryReadOnly",
            "AmazonEKS_CNI_Policy",
        ]
        .map(aws_policy)
    };
    let with_groups = |groups: &'static [&'static str]| {
        move |fake: &mut Fake| {
            standard(fake, REGION, "app", |_, parts| {
                parts.nodegroups = groups
                    .iter()
                    .map(|name| nodegroup(name, &role_arn(ACCOUNT, "app-node"), "ON_DEMAND"))
                    .collect();
            });
            fake.role(ACCOUNT, "app-node", node_trust(), &read_only(), json!({}));
        }
    };
    let entries = json!([{ "principalArn": role_arn(ACCOUNT, "app-node"), "type": "EC2_LINUX", "forProvider": { "tags": {} } }]);

    let grouped = run(with_groups(&["one", "two"]));
    grouped.clean();
    let spec = grouped.spec(&cluster_path("app"));
    assert_eq!(spec["iam"]["nodeRole"], off);
    assert_eq!(spec["accessEntries"], entries);
    assert_eq!(
        adopted(grouped.state("eks:access-entry", &role_arn(ACCOUNT, "app-node"))),
        ("EKSCluster/app", "spec.accessEntries")
    );
    // One owner, though two node groups use it.
    assert_eq!(
        adopted(grouped.state("iam:role", "app-node")),
        ("EKSNodeGroup/app-one", "spec.nodeRole")
    );
    let owners = grouped.out.manifests.iter().filter(|manifest| {
        manifest.document["spec"]["nodeRole"]
            .get("externalName")
            .is_some()
    });
    assert_eq!(owners.count(), 1);

    // Self-managed nodes: nobody can import the role, and the reason says why.
    let ungrouped = run(with_groups(&[]));
    ungrouped.clean();
    assert_eq!(ungrouped.spec(&cluster_path("app"))["iam"]["nodeRole"], off);
    assert_eq!(
        ungrouped.spec(&cluster_path("app"))["accessEntries"],
        entries
    );
    assert_eq!(
        ungrouped.misfit("iam:role", "app-node"),
        "its node role app-node does not have the policy AmazonEC2ContainerRegistryPullOnly attached; EKSCluster renders that attachment with the role (eks-cluster functions/render/30-iam-attachments.yaml.gotmpl:9-18) and would attach it, and no node group's manifest imports it"
    );

    // A second one that is as rendered is the cluster's, whatever its name.
    let second = run(|fake| {
        with_groups(&[])(fake);
        standard(fake, REGION, "app", |_, parts| {
            for role in ["b-nodes", "c-nodes"] {
                parts
                    .entries
                    .push(entry(&role_arn(ACCOUNT, role), "EC2_LINUX", &[], &[]));
            }
        });
        fake.role(ACCOUNT, "app-node", node_trust(), &read_only(), json!({}));
        for role in ["b-nodes", "c-nodes"] {
            fake.role(
                ACCOUNT,
                role,
                node_trust(),
                &standard_node_policies(),
                json!({}),
            );
        }
    });
    second.clean();
    assert_eq!(
        adopted(second.state("iam:role", "b-nodes")),
        ("EKSCluster/app", "spec.iam.nodeRole")
    );
    assert!(second
        .misfit("iam:role", "app-node")
        .contains("AmazonEC2ContainerRegistryPullOnly"));
    assert!(second
        .misfit("iam:role", "c-nodes")
        .contains("EKSCluster imports one node role, which is another"));

    // IPv6 nodes without a policy for it; the cluster's own role; and a role
    // another cluster has.
    let ipv6 = run(|fake| {
        standard(fake, REGION, "app", |cluster, _| {
            cluster["kubernetesNetworkConfig"]["ipFamily"] = json!("ipv6")
        })
    });
    ipv6.clean();
    let iam = &ipv6.spec(&cluster_path("app"))["iam"];
    assert_eq!(
        (&iam["nodeRole"], iam.get("nodeCniIpv6Policy")),
        (&off, None)
    );
    let reason = ipv6.misfit("iam:role", "app-node");
    for fragment in [
        "its role app-node has no customer managed policy attached",
        "EKSCluster renders the Policy app-node-cni-ipv6 next to the role",
        "eks-cluster functions/render/20-iam-policies.yaml.gotmpl:10",
        "eks-cluster functions/render/30-iam-attachments.yaml.gotmpl:15",
    ] {
        assert!(
            reason.contains(fragment),
            "{fragment:?} missing from {reason:?}"
        );
    }
    let one_role = run(|fake| {
        standard(fake, REGION, "app", |_, parts| {
            parts.entries = vec![entry(
                &role_arn(ACCOUNT, "app-controlplane"),
                "EC2_LINUX",
                &[],
                &[],
            )]
        });
        let mut policies = standard_node_policies();
        policies.push(aws_policy("AmazonEKSClusterPolicy"));
        fake.role(
            ACCOUNT,
            "app-controlplane",
            cluster_trust(),
            &policies,
            json!({}),
        );
    });
    one_role.clean();
    assert_eq!(one_role.spec(&cluster_path("app"))["iam"]["nodeRole"], off);
    assert_eq!(
        adopted(one_role.state("iam:role", "app-controlplane")),
        ("EKSCluster/app", "spec.iam.controlPlaneRole")
    );
    let shared = run(|fake| {
        standard(fake, REGION, "one", |_, _| {});
        standard(fake, REGION, "two", |_, parts| {
            parts.entries = vec![entry(&role_arn(ACCOUNT, "one-node"), "EC2_LINUX", &[], &[])]
        });
    });
    shared.clean();
    assert_eq!(
        adopted(shared.state("iam:role", "one-node")),
        ("EKSCluster/one", "spec.iam.nodeRole")
    );
    assert_eq!(shared.spec(&cluster_path("two"))["iam"]["nodeRole"], off);
}

#[test]
fn a_cluster_outside_the_aws_partition_is_a_misfit() {
    let run = run_with(
        |fake| standard(fake, REGION, "app", |_, _| {}),
        |aws| {
            let mut live = cluster(ACCOUNT, REGION, "app", "app-controlplane");
            live["arn"] = json!(format!("arn:aws-us-gov:eks:{REGION}:{ACCOUNT}:cluster/app"));
            aws.answer(
                eks_call("describe-cluster", REGION).arg("--name", "app"),
                json!({ "cluster": live }),
            );
        },
    );
    run.clean();
    let reason = run.misfit(
        "eks:cluster",
        "arn:aws-us-gov:eks:us-west-2:123456789012:cluster/app",
    );
    for fragment in [
        "it is not in the aws partition",
        "eks-cluster functions/render/005-state-ekscluster.yaml.gotmpl:134-138",
    ] {
        assert!(
            reason.contains(fragment),
            "{fragment:?} missing from {reason:?}"
        );
    }
}

#[test]
fn an_ipv6_cluster_imports_the_policy_attached_to_its_node_role() {
    let run = run(|fake| {
        standard(fake, REGION, "app", |cluster, _| {
            cluster["kubernetesNetworkConfig"]["ipFamily"] = json!("ipv6")
        });
        // No AmazonEKS_CNI_Policy: a policy of the account's own stands in
        // for it, under a name and path Hops would not have chosen.
        let policies = [
            aws_policy("AmazonEKSWorkerNodePolicy"),
            aws_policy("AmazonEC2ContainerRegistryPullOnly"),
            format!("arn:aws:iam::{ACCOUNT}:policy/net/cni-v6"),
        ];
        fake.role(ACCOUNT, "app-node", node_trust(), &policies, json!({}));
    });
    run.clean();
    let spec = run.spec(&cluster_path("app"));
    assert_eq!(spec["ipFamily"], "ipv6");
    let policy = &spec["iam"]["nodeCniIpv6Policy"];
    assert_eq!(policy["externalName"], "cni-v6");
    assert_eq!(policy["forProvider"]["path"], "/net/");
    assert_eq!(policy["forProvider"]["tags"], json!({}));
    let document: Value =
        serde_json::from_str(policy["forProvider"]["policy"].as_str().unwrap()).unwrap();
    assert_eq!(document["Statement"][0]["Action"], "sts:GetCallerIdentity");
    assert_eq!(
        adopted(run.state("iam:policy", "cni-v6")),
        ("EKSCluster/app", "spec.iam.nodeCniIpv6Policy")
    );
}

/// A cluster without an access entry for a node role is imported with the
/// role of a node group, when one has all EKSCluster attaches.
#[test]
fn a_node_role_without_an_access_entry_is_found_through_a_node_group() {
    // `mode` without an entry for the node role, and `groups` of (name, role).
    let without_entry = |mode: &'static str, groups: &'static [(&'static str, &'static str)]| {
        move |fake: &mut Fake| {
            standard(fake, REGION, "app", |cluster, parts| {
                cluster["accessConfig"]["authenticationMode"] = json!(mode);
                parts.entries.clear();
                parts.nodegroups = groups
                    .iter()
                    .map(|(name, role)| nodegroup(name, &role_arn(ACCOUNT, role), "ON_DEMAND"))
                    .collect();
            });
            fake.role(
                ACCOUNT,
                "a-nodes",
                node_trust(),
                &standard_node_policies(),
                json!({}),
            );
            fake.role(
                ACCOUNT,
                "partial",
                node_trust(),
                &standard_node_policies()[..2],
                json!({}),
            );
        }
    };
    let off = json!({ "enabled": false });

    for mode in ["CONFIG_MAP", "API_AND_CONFIG_MAP", "API"] {
        // The role Hops would have named, before one with an earlier ARN.
        let run = run(without_entry(
            mode,
            &[
                ("one", "a-nodes"),
                ("two", "app-node"),
                ("three", "partial"),
            ],
        ));
        run.clean();
        let node_role = &run.spec(&cluster_path("app"))["iam"]["nodeRole"];
        assert_eq!(node_role["externalName"], "app-node", "{mode}");
        assert_eq!(node_role["accessEntry"], off, "{mode}");
        assert!(node_role.get("enabled").is_none(), "{mode}");
        assert_eq!(
            adopted(run.state("iam:role", "app-node")),
            ("EKSCluster/app", "spec.iam.nodeRole"),
            "{mode}"
        );
        // The others stay with their node groups.
        assert!(
            adopted(run.state("iam:role", "a-nodes"))
                .0
                .starts_with("EKSNodeGroup/"),
            "{mode}"
        );
        assert!(
            adopted(run.state("iam:role", "partial"))
                .0
                .starts_with("EKSNodeGroup/"),
            "{mode}"
        );
    }

    // None has everything, or there is no node group at all.
    for groups in [&[("three", "partial")][..], &[]] {
        let run = run(without_entry("CONFIG_MAP", groups));
        run.clean();
        assert_eq!(run.spec(&cluster_path("app"))["iam"]["nodeRole"], off);
        // A role nothing names is not guessed at: the scan does not read it.
        assert!(run
            .out
            .ledger
            .entries
            .iter()
            .all(|entry| entry.resource.name.as_deref() != Some("app-node")));
    }

    // The cluster's own role is never its node role too, and an IPv6 node
    // role needs a customer managed policy.
    let shared = run(|fake| {
        without_entry("CONFIG_MAP", &[("one", "app-controlplane")])(fake);
        let mut policies = standard_node_policies();
        policies.push(aws_policy("AmazonEKSClusterPolicy"));
        fake.role(
            ACCOUNT,
            "app-controlplane",
            cluster_trust(),
            &policies,
            json!({}),
        );
    });
    shared.clean();
    assert_eq!(shared.spec(&cluster_path("app"))["iam"]["nodeRole"], off);
    let ipv6 = run(|fake| {
        standard(fake, REGION, "app", |cluster, parts| {
            cluster["kubernetesNetworkConfig"]["ipFamily"] = json!("ipv6");
            parts.entries.clear();
            parts.nodegroups = vec![nodegroup(
                "one",
                &role_arn(ACCOUNT, "app-node"),
                "ON_DEMAND",
            )];
        });
    });
    ipv6.clean();
    let iam = &ipv6.spec(&cluster_path("app"))["iam"];
    assert_eq!(iam["nodeRole"], off);
    assert!(iam.get("nodeCniIpv6Policy").is_none());
}

/// Each of the two is switched off on its own.
#[test]
fn an_auto_mode_cluster_says_which_defaults_it_has_not() {
    let no_key = |cluster: &mut Value, _: &mut Parts| {
        cluster.as_object_mut().unwrap().remove("encryptionConfig");
    };
    let plain_role = |fake: &mut Fake| {
        fake.role(
            ACCOUNT,
            "auto-controlplane",
            cluster_trust(),
            &auto_cluster_policies(),
            json!({}),
        )
    };
    let off = json!({ "enabled": false });

    let without_key = run(|fake| auto(fake, REGION, "auto", no_key));
    without_key.clean();
    let spec = without_key.spec(&cluster_path("auto"));
    assert_eq!(
        (&spec["kms"], &spec["encryptionEnabled"]),
        (&off, &json!(false))
    );
    assert!(spec["forProvider"].get("encryptionConfig").is_none());
    assert_eq!(
        spec["iam"]["resourceTaggingPolicy"]["externalName"],
        "auto-resource-tagging"
    );

    let without_policy = run(|fake| {
        auto(fake, REGION, "auto", |_, _| {});
        plain_role(fake);
    });
    without_policy.clean();
    let spec = without_policy.spec(&cluster_path("auto"));
    assert_eq!(spec["kms"]["externalName"], KEY_ID);
    assert_eq!(spec["iam"]["resourceTaggingPolicy"], off);
}

#[test]
fn what_an_autoekscluster_would_create_is_a_reason() {
    let then = |after: fn(&mut Fake)| -> Change {
        Box::new(move |fake| {
            auto(fake, REGION, "auto", |_, _| {});
            after(fake);
        })
    };
    let cases: Vec<(&[&str], Change)> = vec![
        (
            &[
                "its node role auto-node does not have the policy AmazonEKSWorkerNodeMinimalPolicy attached",
                "auto-eks-cluster functions/render/30-iam-attachments.yaml.gotmpl:17-156",
                "The cluster fits once the policy is attached to the role",
            ],
            then(|fake| fake.role(ACCOUNT, "auto-node", node_trust(), &[aws_policy("AmazonEC2ContainerRegistryPullOnly")], json!({}))),
        ),
        (
            &[
                "its cluster role and node role are the same role, auto-controlplane",
                "auto-eks-cluster functions/render/10-iam-roles.yaml.gotmpl:9 and :48",
            ],
            Box::new(|fake| {
                auto(fake, REGION, "auto", |cluster, _| {
                    cluster["computeConfig"]["nodeRoleArn"] = json!(role_arn(ACCOUNT, "auto-controlplane"))
                });
                let mut policies = auto_cluster_policies();
                policies.extend(["AmazonEC2ContainerRegistryPullOnly", "AmazonEKSWorkerNodeMinimalPolicy"].map(aws_policy));
                fake.role(ACCOUNT, "auto-controlplane", cluster_trust(), &policies, json!({}));
            }),
        ),
    ];
    for (fragments, change) in cases {
        let run = run(change);
        run.clean();
        let reason = run.misfit("eks:cluster", "auto");
        for fragment in fragments {
            assert!(
                reason.contains(fragment),
                "{fragment:?} missing from {reason:?}"
            );
        }
        // Its roles are misfits with it, each counted once.
        assert_eq!(
            run.misfit("iam:role", "auto-controlplane"),
            "its cluster auto does not fit AutoEKSCluster"
        );
        assert_eq!(run.out.ledger.counts().0, 0, "{fragments:?}");
    }

    // A tagging policy that is attached but was not read is not switched off
    // in silence.
    let unread = run_with(
        |fake| auto(fake, REGION, "auto", |_, _| {}),
        |aws| {
            aws.fail(
                policy_call("get-policy", "auto-resource-tagging"),
                "AccessDenied",
                "no",
            )
        },
    );
    let reason = unread.misfit("eks:cluster", "auto");
    for fragment in [
        "the customer managed policies attached to its role auto-controlplane (auto-resource-tagging) could not be read",
        "AutoEKSCluster renders the Policy auto-resource-tagging and attaches it to that role",
        "auto-eks-cluster functions/render/005-state-automode.yaml.gotmpl:31",
        "auto-eks-cluster functions/render/20-iam-policies.yaml.gotmpl:9",
        "auto-eks-cluster functions/render/30-iam-attachments.yaml.gotmpl:113",
    ] {
        assert!(reason.contains(fragment), "{fragment:?} missing from {reason:?}");
    }
}

/// What AutoEKSCluster fixes in its template is stated from the cluster.
/// The entry AutoEKSCluster renders for the node role comes with a policy.
/// One without it is stated with the others; without any, none is.
#[test]
fn an_auto_mode_node_role_is_imported_without_the_entry_it_has_not() {
    let node = role_arn(ACCOUNT, "auto-node");
    let with = |change: fn(&mut Parts)| {
        let run = run(|fake| auto(fake, REGION, "auto", |_, parts| change(parts)));
        run.clean();
        assert_eq!(
            adopted(run.state("iam:role", "auto-node")),
            ("AutoEKSCluster/auto", "spec.iam.nodeRole")
        );
        run
    };
    let off = json!({ "enabled": false });

    let without = with(|parts| parts.entries.clear());
    let spec = without.spec(&cluster_path("auto"));
    assert_eq!(spec["iam"]["nodeRole"]["accessEntry"], off);
    assert!(spec.get("accessEntries").is_none());

    // No policy at all, the policy for a namespace only, or one more.
    for (change, policies) in [
        (
            (|parts| parts.entries[0].1.clear()) as fn(&mut Parts),
            Value::Null,
        ),
        (
            |parts| {
                let node = role_arn(ACCOUNT, "auto-node");
                parts.entries = vec![entry(
                    &node,
                    "EC2",
                    &[],
                    &[("AmazonEKSAutoNodePolicy", "namespace", &["a"])],
                )]
            },
            json!([{
                "policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAutoNodePolicy",
                "accessScope": { "type": "namespace", "namespaces": ["a"] },
            }]),
        ),
        (
            |parts| {
                let node = role_arn(ACCOUNT, "auto-node");
                let policies = [
                    ("AmazonEKSAutoNodePolicy", "cluster", &[] as &[&str]),
                    ("AmazonEKSViewPolicy", "cluster", &[]),
                ];
                parts.entries = vec![entry(&node, "EC2", &[], &policies)]
            },
            json!([
                { "policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAutoNodePolicy", "accessScope": { "type": "cluster" } },
                { "policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy", "accessScope": { "type": "cluster" } },
            ]),
        ),
    ] {
        let run = with(change);
        let spec = run.spec(&cluster_path("auto"));
        assert_eq!(spec["iam"]["nodeRole"]["accessEntry"], off);
        let entry = &spec["accessEntries"][0];
        assert_eq!(
            (&entry["principalArn"], &entry["type"]),
            (&json!(node), &json!("EC2"))
        );
        assert_eq!(
            entry.get("accessPolicies").unwrap_or(&Value::Null),
            &policies
        );
        assert_eq!(
            adopted(run.state("eks:access-entry", &node)),
            ("AutoEKSCluster/auto", "spec.accessEntries")
        );
    }

    // One that has it says none of this.
    let whole = with(|_| {});
    let spec = whole.spec(&cluster_path("auto"));
    assert_eq!(
        spec["iam"]["nodeRole"]["accessEntry"],
        json!({ "forProvider": { "type": "EC2", "tags": {} } })
    );
    assert!(spec.get("accessEntries").is_none() && spec.get("addons").is_none());
}

/// The same for EKSCluster, whose node entry comes with no policy.
#[test]
fn a_node_role_whose_entry_has_a_policy_is_listed_with_it() {
    let run = run(|fake| {
        standard(fake, REGION, "app", |_, parts| {
            parts.entries = vec![entry(
                &role_arn(ACCOUNT, "app-node"),
                "EC2_LINUX",
                &["nodes"],
                &[("AmazonEKSViewPolicy", "cluster", &[])],
            )];
        })
    });
    run.clean();
    let spec = run.spec(&cluster_path("app"));
    assert_eq!(spec["iam"]["nodeRole"]["externalName"], "app-node");
    assert_eq!(
        spec["iam"]["nodeRole"]["accessEntry"],
        json!({ "enabled": false })
    );
    assert_eq!(
        spec["accessEntries"],
        json!([{
            "principalArn": role_arn(ACCOUNT, "app-node"),
            "type": "EC2_LINUX",
            "forProvider": { "tags": {} },
            "kubernetesGroups": ["nodes"],
            "accessPolicies": [{
                "policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy",
                "accessScope": { "type": "cluster" },
            }],
        }])
    );
}

#[test]
fn an_auto_mode_cluster_states_what_the_package_would_fix() {
    let run = run(|fake| {
        auto(fake, REGION, "auto", |cluster, parts| {
            cluster["computeConfig"]["nodePools"] = json!(["general-purpose", "system"]);
            cluster["resourcesVpcConfig"]["endpointPrivateAccess"] = json!(false);
            cluster["accessConfig"]["authenticationMode"] = json!("API_AND_CONFIG_MAP");
            parts.entries[0].0["type"] = json!("EC2_LINUX");
        })
    });
    run.clean();
    let spec = run.spec(&cluster_path("auto"));
    let stated = &spec["forProvider"];
    assert_eq!(
        stated["computeConfig"]["nodePools"],
        json!(["general-purpose", "system"])
    );
    assert_eq!(
        stated["accessConfig"]["authenticationMode"],
        "API_AND_CONFIG_MAP"
    );
    assert_eq!(
        spec["iam"]["nodeRole"]["accessEntry"],
        json!({ "forProvider": { "type": "EC2_LINUX", "tags": {} } })
    );
    // The template reads privateAccess with `| default true`, which turns a
    // stated false back on: the whole block is stated instead.
    assert_eq!(spec["privateAccess"], false);
    assert_eq!(
        stated["vpcConfig"],
        json!({ "endpointPrivateAccess": false, "endpointPublicAccess": true, "subnetIds": spec["subnetIds"] })
    );

    // With private access on, the spec's own field carries it.
    let private = run_plain_auto();
    assert!(private.spec(&cluster_path("auto"))["forProvider"]
        .get("vpcConfig")
        .is_none());
}

/// The inventory keeps whether `describe-cluster` answered each Auto Mode
/// block: the provider reports none for one EKS left out, and `false` for
/// one that is there and off.
#[test]
fn an_auto_mode_block_eks_did_not_answer_is_not_read_as_false() {
    let mode = |run: &Run, name: &str| {
        let mode = &run
            .inventory
            .clusters
            .iter()
            .find(|cluster| cluster.name == name)
            .expect("the cluster")
            .auto_mode;
        (mode.compute, mode.block_storage, mode.load_balancing)
    };
    let off = run(|fake| {
        standard(fake, REGION, "old", |cluster, _| {
            if let Some(network) = cluster["kubernetesNetworkConfig"].as_object_mut() {
                network.remove("elasticLoadBalancing");
            }
        });
        standard(fake, OTHER_REGION, "new", |cluster, _| {
            cluster["computeConfig"] = json!({ "enabled": false });
            cluster["storageConfig"] = json!({ "blockStorage": { "enabled": false } });
        });
    });
    assert_eq!(mode(&off, "old"), (None, None, None));
    assert_eq!(mode(&off, "new"), (Some(false), Some(false), Some(false)));
    // Off either way: both are an EKSCluster.
    for name in ["old", "new"] {
        assert!(
            matches!(off.state("eks:cluster", name), Disposition::Adopted { xr, .. } if xr == &format!("EKSCluster/{name}"))
        );
    }

    let on = run(|fake| {
        auto(fake, REGION, "auto", |cluster, _| {
            if let Some(answer) = cluster.as_object_mut() {
                answer.remove("storageConfig");
            }
            cluster["kubernetesNetworkConfig"]["elasticLoadBalancing"] = json!({});
        });
    });
    // A block without `enabled` is off, as the provider reads it.
    assert_eq!(mode(&on, "auto"), (Some(true), None, Some(false)));
    // What the template would write `true` for is stated as it was answered;
    // a block that was not, empty, which is what the provider holds.
    let stated = &on.spec(&cluster_path("auto"))["forProvider"];
    assert_eq!(stated["storageConfig"], json!({}));
    assert_eq!(
        stated["kubernetesNetworkConfig"],
        json!({ "elasticLoadBalancing": { "enabled": false } })
    );
}

/// A role's path is `Path` of `get-role`; what its ARN holds only when the
/// answer has none.
#[test]
fn a_role_path_is_the_one_get_role_answers() {
    let arn = format!("arn:aws:iam::{ACCOUNT}:role/team/app-controlplane");
    let path_with = |answered: Value| {
        let run = run(|fake| {
            standard(fake, REGION, "app", |cluster, _| {
                cluster["roleArn"] = json!(arn)
            });
            fake.role(
                ACCOUNT,
                "app-controlplane",
                cluster_trust(),
                &[aws_policy("AmazonEKSClusterPolicy")],
                answered,
            );
        });
        let role = run
            .inventory
            .roles
            .iter()
            .find(|role| role.name == "app-controlplane")
            .expect("the cluster role");
        (
            role.path.clone(),
            run.spec(&cluster_path("app"))["iam"]["controlPlaneRole"]["forProvider"]["path"]
                .clone(),
        )
    };
    assert_eq!(
        path_with(json!({ "Arn": arn, "Path": "/team/" })),
        ("/team/".to_string(), json!("/team/"))
    );
    assert_eq!(
        path_with(json!({ "Arn": arn, "Path": null })),
        ("/team/".to_string(), json!("/team/"))
    );
    // Under `/` nothing is stated: it is what the provider assumes.
    assert_eq!(
        path_with(json!({ "Path": null })),
        ("/".to_string(), Value::Null)
    );
}

fn run_plain_auto() -> Run {
    let run = run(|fake| auto(fake, REGION, "auto", |_, _| {}));
    run.clean();
    run
}

#[test]
fn the_secrets_key_is_imported_with_one_of_its_aliases() {
    let key = format!("arn:aws:kms:{REGION}:{ACCOUNT}:key/{KEY_ID}");
    // Not the description, alias or tags a package would write: all stated.
    let own = run(|fake| {
        auto(fake, REGION, "auto", |_, _| {});
        fake.key(
            (ACCOUNT, REGION, KEY_ID),
            "eks",
            &["alias/zeta", "alias/other"],
            &[("team".to_string(), "a".to_string())],
        );
    });
    own.clean();
    assert_eq!(
        own.spec(&cluster_path("auto"))["kms"],
        json!({
            "externalName": KEY_ID,
            "forProvider": { "description": "eks", "tags": { "team": "a" } },
            // The first by name, when none is the one Hops would have made.
            "alias": { "externalName": "alias/other" },
        })
    );
    assert_eq!(
        adopted(own.state("kms:key", &key)),
        ("AutoEKSCluster/auto", "spec.kms")
    );
    // The alias that is imported is the key's; any other nothing imports.
    assert_eq!(own.count("kms:alias"), 1);
    assert_eq!(
        own.misfit("kms:alias", &format!("arn:aws:kms:{REGION}:{ACCOUNT}:alias/zeta")),
        "its key is imported with alias/other, and AutoEKSCluster renders one Alias for a Key (auto-eks-cluster functions/render/40-kms.yaml.gotmpl:37) and has no list of further ones"
    );

    // Any other key is stated by ARN with neither Key nor Alias, and not
    // imported: `kind` (standard or not) of cluster, encrypted with `arn`.
    let stated = |run: &Run, name: &str, arn: &str, reasons: &[&str]| {
        let spec = run.spec(&cluster_path(name));
        assert_eq!(
            spec["forProvider"]["encryptionConfig"],
            json!({ "provider": { "keyArn": arn }, "resources": ["secrets"] })
        );
        if run.document(&cluster_path(name))["kind"] == "AutoEKSCluster" {
            assert_eq!(
                (&spec["kms"], &spec["encryptionEnabled"]),
                (&json!({ "enabled": false }), &json!(true))
            );
        } else {
            assert_eq!(
                (spec.get("kms"), &spec["encryptionEnabled"]),
                (None, &json!(false))
            );
        }
        if reasons.is_empty() {
            assert!(run
                .out
                .ledger
                .entries
                .iter()
                .all(|entry| entry.resource.id != arn));
            return;
        }
        let reason = run.misfit("kms:key", arn);
        for fragment in reasons {
            assert!(
                reason.contains(fragment),
                "{fragment:?} missing from {reason:?}"
            );
        }
    };

    // Without an alias the package would create one.
    let bare = run(|fake| {
        auto(fake, REGION, "auto", |_, _| {});
        fake.key((ACCOUNT, REGION, KEY_ID), "eks", &[], &[]);
    });
    bare.clean();
    stated(&bare, "auto", &key, &[
        "the cluster auto encrypts its secrets with it and states it by ARN, without importing it: it has no alias",
        "auto-eks-cluster functions/render/40-kms.yaml.gotmpl:37",
        "would create alias/auto-secrets",
        "It can be imported once it has an alias",
    ]);

    let kms = |operation: &str| {
        AwsCall::new("kms", operation)
            .account(ACCOUNT)
            .region(REGION)
            .arg("--key-id", &key)
    };
    for (operation, fragment) in [
        ("list-aliases", "its aliases could not be read"),
        ("list-resource-tags", "its tags could not be read"),
    ] {
        let unread = run_with(
            |fake| auto(fake, REGION, "auto", |_, _| {}),
            |aws| aws.fail(kms(operation), "AccessDeniedException", "no"),
        );
        assert_eq!(unread.unread.len(), 1);
        stated(&unread, "auto", &key, &[fragment]);
    }
    // A key that was deleted under the cluster is not there to count.
    let gone = run_with(
        |fake| auto(fake, REGION, "auto", |_, _| {}),
        |aws| aws.fail(kms("describe-key"), "NotFoundException", "gone"),
    );
    assert_eq!(gone.unread.len(), 1);
    stated(&gone, "auto", &key, &[]);
    let foreign = "arn:aws:kms:us-west-2:999999999999:key/abc";
    let elsewhere = run(|fake| {
        auto(fake, REGION, "auto", |cluster, _| encrypt(cluster, foreign));
        standard(fake, REGION, "app", |cluster, _| encrypt(cluster, foreign));
    });
    elsewhere.clean();
    // One of another account is, once.
    for name in ["auto", "app"] {
        stated(
            &elsewhere,
            name,
            foreign,
            &["it is a key of another account or region"],
        );
    }

    // A standard cluster may have a key of its own, too.
    let abc = format!("arn:aws:kms:{REGION}:{ACCOUNT}:key/abc");
    let with_abc = |alias: &'static str, clusters: &'static [&'static str]| {
        let run = run(|fake| {
            let key = fake.key((ACCOUNT, REGION, "abc"), "secrets", &[alias], &[]);
            for name in clusters {
                standard(fake, REGION, name, |cluster, _| encrypt(cluster, &key));
            }
        });
        run.clean();
        run
    };
    let owns = |run: &Run, name: &str, alias: &str| {
        let spec = run.spec(&cluster_path(name));
        assert_eq!(spec["encryptionEnabled"], true);
        assert_eq!(spec["kms"]["alias"], json!({ "externalName": alias }));
        assert_eq!(
            spec["forProvider"]["encryptionConfig"],
            json!({ "provider": { "keyArn": abc }, "resources": ["secrets"] })
        );
        assert_eq!(
            adopted(run.state("kms:key", &abc)),
            (format!("EKSCluster/{name}").as_str(), "spec.kms")
        );
    };
    owns(&with_abc("alias/shared", &["one"]), "one", "alias/shared");
    // One that several clusters use is nobody's, unless it was made for one.
    let shared = with_abc("alias/shared", &["one", "two"]);
    for name in ["one", "two"] {
        stated(
            &shared,
            name,
            &abc,
            &[
                "2 clusters encrypt with it",
                "eks-cluster functions/render/40-kms.yaml.gotmpl:11",
            ],
        );
    }
    for clusters in [&["one", "two"][..], &["two", "zero"]] {
        let lent = with_abc("alias/two-secrets", clusters);
        owns(&lent, "two", "alias/two-secrets");
        for name in clusters.iter().filter(|name| **name != "two") {
            assert_eq!(lent.spec(&cluster_path(name))["encryptionEnabled"], false);
        }
    }
}

/// What the packages have no word for on a key, a cluster, a role and an
/// add-on is stated when it is not what the provider plans on its own.
#[test]
fn settings_the_packages_have_no_word_for_are_stated() {
    let xks = || {
        json!({
            "Enabled": false,
            "KeySpec": "HMAC_256",
            "KeyUsage": "GENERATE_VERIFY_MAC",
            "Origin": "EXTERNAL_KEY_STORE",
            "CustomKeyStoreId": "cks-1234567890abcdef0",
            "XksKeyConfiguration": { "Id": "bb8562717f809024" },
        })
    };
    let run = run(|fake| {
        let key = fake.key_with(
            (ACCOUNT, REGION, KEY_ID),
            "eks",
            &["alias/eks"],
            &[],
            xks(),
            true,
        );
        standard(fake, REGION, "app", |cluster, _| {
            encrypt(cluster, &key);
            cluster["logging"] = json!({ "clusterLogging": [
                { "types": ["audit"], "enabled": true },
                { "types": ["api", "authenticator", "controllerManager", "scheduler"], "enabled": false },
            ]});
            cluster["outpostConfig"] = json!({
                "outpostArns": [format!("arn:aws:outposts:{REGION}:{ACCOUNT}:outpost/op-1")],
                "controlPlaneInstanceType": "m5.large",
                "controlPlanePlacement": { "groupName": "eks", "spreadLevel": "host" },
                // EKS may say more than the provider has a field for.
                "unheardOf": "x",
            });
            // A half that is there and empty, and one that is not there.
            cluster["remoteNetworkConfig"] = json!({ "remoteNodeNetworks": [{ "cidrs": ["10.80.0.0/16"] }], "remotePodNetworks": [] });
            cluster["resourcesVpcConfig"]["securityGroupIds"] = json!(["sg-0123456789abcdef0"]);
        });
        let mut role = role_tags(&hops_tags("app-node", "EKSCluster", "app", &[]));
        role["Description"] = json!("Nodes: of app");
        role["MaxSessionDuration"] = json!(14400);
        fake.role(
            ACCOUNT,
            "app-node",
            node_trust(),
            &standard_node_policies(),
            role,
        );
    });
    // The rotation of a key KMS did not make the material of is not asked
    // for: there is no answer to it here, and nothing is unread.
    run.clean();
    let spec = run.spec(&cluster_path("app"));
    assert_eq!(
        spec["kms"]["forProvider"],
        json!({
            "description": "eks",
            "tags": {},
            "isEnabled": false,
            "customerMasterKeySpec": "HMAC_256",
            "keyUsage": "GENERATE_VERIFY_MAC",
            "customKeyStoreId": "cks-1234567890abcdef0",
            "xksKeyId": "bb8562717f809024",
        })
    );
    let stated = &spec["forProvider"];
    assert_eq!(stated["enabledClusterLogTypes"], json!(["audit"]));
    assert_eq!(
        stated["outpostConfig"],
        json!({
            "outpostArns": [format!("arn:aws:outposts:{REGION}:{ACCOUNT}:outpost/op-1")],
            "controlPlaneInstanceType": "m5.large",
            "controlPlanePlacement": { "groupName": "eks", "spreadLevel": "host" },
        })
    );
    assert_eq!(
        stated["remoteNetworkConfig"],
        json!({ "remoteNodeNetworks": { "cidrs": ["10.80.0.0/16"] } })
    );
    assert_eq!(
        stated["vpcConfig"],
        json!({
            "endpointPrivateAccess": true,
            "endpointPublicAccess": true,
            "subnetIds": spec["subnetIds"],
            "securityGroupIds": ["sg-0123456789abcdef0"],
        })
    );
    let node = &spec["iam"]["nodeRole"]["forProvider"];
    assert_eq!(
        (&node["description"], &node["maxSessionDuration"]),
        (&json!("Nodes: of app"), &json!(14400))
    );
}

/// At the values the provider plans when a field is left out, a manifest is
/// what it was before the scan read them: none of them is mentioned.
#[test]
fn settings_at_their_defaults_are_not_stated() {
    let run = run(|fake| {
        auto(fake, REGION, "auto", |cluster, parts| {
            cluster["logging"] = json!({ "clusterLogging": [
                { "types": ["api", "audit", "authenticator", "controllerManager", "scheduler"], "enabled": false },
            ]});
            cluster["resourcesVpcConfig"]["securityGroupIds"] = json!([]);
            let mut plain = hops_nodegroup("ng", "auto-ng", "auto-node");
            plain["updateConfig"] = json!({ "maxUnavailable": 1 });
            parts.nodegroups.push(plain);
            parts
                .associations
                .push(association("a-1", "team", "app", &role_arn(ACCOUNT, "pod")));
        });
        let mut role = role_tags(&hops_tags("pod", "PodIdentity", "app-pod", &[]));
        role["Description"] = json!("");
        role["MaxSessionDuration"] = json!(3600);
        fake.role(ACCOUNT, "pod", pod_identity_trust(), &[], role);
    });
    run.clean();
    let keys = |value: &Value| -> Vec<String> {
        value
            .as_object()
            .expect("an object")
            .keys()
            .cloned()
            .collect()
    };
    let spec = run.spec(&cluster_path("auto"));
    assert_eq!(
        keys(&spec["forProvider"]),
        [
            "accessConfig",
            "computeConfig",
            "encryptionConfig",
            "kubernetesNetworkConfig",
            "storageConfig",
            "tags"
        ]
    );
    assert_eq!(keys(&spec["kms"]["forProvider"]), ["description", "tags"]);
    for role in ["controlPlaneRole", "nodeRole"] {
        assert_eq!(
            keys(&spec["iam"][role]["forProvider"]),
            ["assumeRolePolicy", "tags"]
        );
    }
    assert_eq!(
        keys(&spec["iam"]["resourceTaggingPolicy"]["forProvider"]),
        ["policy", "tags"]
    );
    let group = &run.spec(&format!(
        "clusters/{ACCOUNT}/{REGION}/auto/node-groups/ng.yaml"
    ))["nodeGroup"];
    assert_eq!(group["updateConfig"], json!({ "maxUnavailable": 1 }));
    assert_eq!(keys(&group["forProvider"]), ["tags", "version"]);
    let pod = run.spec(&format!(
        "clusters/{ACCOUNT}/{REGION}/auto/pod-identities/team.app.yaml"
    ));
    assert_eq!(
        keys(&pod["role"]["forProvider"]),
        ["assumeRolePolicy", "tags"]
    );
    // Tags are the exception: silent, the provider would leave its own alone.
    assert_eq!(pod["association"]["forProvider"], json!({ "tags": {} }));
}

/// A denied rotation is not "off", and an answer without the word is noted.
#[test]
fn an_unknown_key_rotation_is_not_stated() {
    let arn = format!("arn:aws:kms:{REGION}:{ACCOUNT}:key/{KEY_ID}");
    let status = || {
        AwsCall::new("kms", "get-key-rotation-status")
            .account(ACCOUNT)
            .region(REGION)
            .arg("--key-id", &arn)
    };
    let spoiled = |spoil: &dyn Fn(&mut MemoryAws)| {
        run_with(|fake| auto(fake, REGION, "auto", |_, _| {}), spoil)
    };
    let denied = spoiled(&|aws| aws.fail(status(), "AccessDeniedException", "no"));
    let odd = spoiled(&|aws| aws.answer(status(), json!({ "KeyId": arn })));
    for (run, code) in [
        (&denied, "AccessDeniedException"),
        (&odd, "UnexpectedAnswer"),
    ] {
        assert_eq!(run.unread.len(), 1);
        assert_eq!(run.unread[0].code, code);
        assert_eq!(run.inventory.keys[0].rotation, None);
        let kms = &run.spec(&cluster_path("auto"))["kms"];
        assert!(kms["forProvider"].get("enableKeyRotation").is_none());
    }
}

/// An add-on names the associations it owns by ARN. What each is for comes
/// from the cluster's; one that is not among them is left out, not guessed.
#[test]
fn an_addon_states_the_associations_it_owns() {
    let owner = format!("arn:aws:eks:{REGION}:{ACCOUNT}:addon/app/vpc-cni/1");
    let arn = |id: &str| format!("arn:aws:eks:{REGION}:{ACCOUNT}:podidentityassociation/app/{id}");
    let build = |fake: &mut Fake| {
        standard(fake, REGION, "app", |_, parts| {
            let mut cni = addon("vpc-cni", "v1.19.5-eksbuild.1");
            cni["podIdentityAssociations"] = json!([arn("a-1"), arn("a-2")]);
            parts.addons = vec![cni, addon("kube-proxy", "v1.32.3-eksbuild.7")];
            for (id, account) in [("a-1", "aws-node"), ("a-2", "aws-node-canary")] {
                let mut owned = association(id, "kube-system", account, &role_arn(ACCOUNT, "cni"));
                owned["ownerArn"] = json!(owner);
                parts.associations.push(owned);
            }
        });
        fake.role(
            ACCOUNT,
            "cni",
            pod_identity_trust(),
            &[aws_policy("AmazonEKS_CNI_Policy")],
            json!({}),
        );
    };
    let stated = |run: &Run, addon: &str| {
        run.spec(&cluster_path("app"))["addons"][addon]["forProvider"].clone()
    };
    let read = run(build);
    read.clean();
    assert_eq!(
        stated(&read, "vpcCni")["podIdentityAssociation"],
        json!([
            { "roleArn": role_arn(ACCOUNT, "cni"), "serviceAccount": "aws-node" },
            { "roleArn": role_arn(ACCOUNT, "cni"), "serviceAccount": "aws-node-canary" },
        ])
    );
    assert!(stated(&read, "kubeProxy")
        .get("podIdentityAssociation")
        .is_none());
    // The add-on's to import, not a PodIdentity's.
    assert_eq!(read.paths(), [cluster_path("app")]);

    let describe = eks_call("describe-pod-identity-association", REGION)
        .arg("--cluster-name", "app")
        .arg("--association-id", "a-2");
    let half = run_with(build, |aws| {
        aws.fail(describe, "AccessDeniedException", "no")
    });
    assert_eq!(half.unread.len(), 1);
    assert!(stated(&half, "vpcCni")
        .get("podIdentityAssociation")
        .is_none());
}

#[test]
fn access_entries_the_package_cannot_write_are_left_out_alone() {
    let run = run(|fake| {
        standard(fake, REGION, "app", |_, parts| {
            parts.entries.push(entry(
                &role_arn(ACCOUNT, "hybrid"),
                "HYBRID_LINUX",
                &[],
                &[],
            ));
            parts.entries.push(entry(
                &role_arn(ACCOUNT, "fargate"),
                "FARGATE_LINUX",
                &[],
                &[],
            ));
            parts.entries.push(entry(
                &format!("arn:aws:iam::{ACCOUNT}:user/alice"),
                "STANDARD",
                &["viewers"],
                &[
                    ("AmazonEKSViewPolicy", "namespace", &["a"]),
                    ("AmazonEKSEditPolicy", "cluster", &[]),
                ],
            ));
        });
        for name in ["hybrid", "fargate"] {
            fake.role(ACCOUNT, name, node_trust(), &[], json!({}));
        }
    });
    run.clean();
    assert!(run
        .misfit("eks:access-entry", &role_arn(ACCOUNT, "hybrid"))
        .contains("type HYBRID_LINUX"));
    // Their roles are in use whether or not the entry is imported.
    assert!(run
        .misfit("iam:role", "hybrid")
        .contains("it only has access to the cluster"));
    assert!(run.misfit("iam:role", "fargate").contains("the entry is for Fargate pods, and no Fargate profile that the scan read runs its pods as it"));
    // In principal order, whatever order AWS listed them in.
    assert_eq!(
        run.spec(&cluster_path("app"))["accessEntries"],
        json!([
            {
                "principalArn": "arn:aws:iam::123456789012:role/fargate",
                "type": "FARGATE_LINUX",
                "forProvider": { "tags": {} },
            },
            {
                "principalArn": "arn:aws:iam::123456789012:user/alice",
                "type": "STANDARD",
                "forProvider": { "tags": {} },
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
        .contains("not one AutoEKSCluster accepts in spec.accessEntries (STANDARD, EC2)"));
    assert!(auto_run
        .spec(&cluster_path("auto"))
        .get("accessEntries")
        .is_none());
}

fn run_auto_entry() -> Run {
    let run = run(|fake| {
        auto(fake, REGION, "auto", |_, parts| {
            parts
                .entries
                .push(entry(&role_arn(ACCOUNT, "linux"), "EC2_LINUX", &[], &[]))
        });
        fake.role(ACCOUNT, "linux", node_trust(), &[], json!({}));
    });
    run.clean();
    // The role of a node entry is read; here nothing generated can own it.
    assert_eq!(
        run.misfit("iam:role", "linux"),
        "nodes of the cluster auto use it, but AutoEKSCluster imports one node role, which is another, and no node group's manifest imports it"
    );
    run
}

#[test]
fn an_oidc_provider_is_imported_as_it_is() {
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
            (sts, &[THUMBPRINT]),
            &hops_tags("auto", "AutoEKSCluster", "auto", &[]),
        );
        auto(fake, REGION, "auto", |_, _| {});
        // Providers of other things, and of clusters that are gone.
        fake.oidc_provider(
            ACCOUNT,
            "https://token.actions.githubusercontent.com",
            (sts, &[THUMBPRINT]),
            &[],
        );
        fake.oidc_provider(ACCOUNT, &issuer(REGION, "gone"), (sts, &[THUMBPRINT]), &[]);
    });
    fitting.clean();
    assert_eq!(
        fitting.spec(&cluster_path("auto"))["oidc"],
        json!({
            "enabled": true,
            "externalName": arn("auto"),
            "forProvider": {
                "clientIdList": ["sts.amazonaws.com"],
                "thumbprintList": [THUMBPRINT],
                "tags": {
                    "Name": "auto",
                    "hops.ops.com.ai/autoekscluster": "auto",
                    "hops.ops.com.ai/managed": "true",
                },
            },
        })
    );
    assert!(matches!(
        fitting.state("iam:oidc-provider", &arn("gone")),
        Disposition::OutOfScope { reason } if reason.contains("no scanned cluster has this issuer")
    ));
    // The GitHub provider is not an EKS one: not read, not counted.
    assert_eq!(fitting.inventory.oidc_providers.len(), 2);

    // One nobody tagged, with a second client and another thumbprint: stated.
    let own = run(|fake| {
        fake.oidc_provider(
            ACCOUNT,
            &issuer(REGION, "app"),
            (
                &["sts.amazonaws.com", "kubernetes"],
                &["06b25927c42a721631c1efd9431e648fa62e1e39"],
            ),
            &[],
        );
        standard(fake, REGION, "app", |_, _| {});
    });
    own.clean();
    assert_eq!(
        own.spec(&cluster_path("app"))["oidc"]["forProvider"],
        json!({
            "clientIdList": ["sts.amazonaws.com", "kubernetes"],
            "thumbprintList": ["06b25927c42a721631c1efd9431e648fa62e1e39"],
            "tags": {},
        })
    );
    assert_eq!(
        adopted(own.state("iam:oidc-provider", &arn("app"))),
        ("EKSCluster/app", "spec.oidc")
    );
}

#[test]
fn addons_are_imported_one_by_one() {
    // The cluster with an EBS CSI add-on that uses `role`, CoreDNS with
    // values, kube-proxy with nothing, and one add-on the package has no field for.
    let with_ebs = |fake: &mut Fake, role: Option<&str>, provider: bool| {
        if provider {
            fake.oidc_provider(
                ACCOUNT,
                &issuer(REGION, "app"),
                (&["sts.amazonaws.com"], &[THUMBPRINT]),
                &[],
            );
        }
        let role = role.map(|role| role_arn(ACCOUNT, role));
        standard(fake, REGION, "app", move |_, parts| {
            let mut ebs = addon("aws-ebs-csi-driver", "v1.44.0-eksbuild.1");
            if let Some(role) = role {
                ebs["serviceAccountRoleArn"] = json!(role);
            }
            ebs["tags"] = json!({ "team": "storage" });
            let mut coredns = addon("coredns", "v1.11.4-eksbuild.10");
            coredns["configurationValues"] = json!("{\"computeType\":\"Fargate\"}");
            parts.addons = vec![
                ebs,
                coredns,
                addon("kube-proxy", "v1.33.0-eksbuild.2"),
                addon("adot", "v0.117.0-eksbuild.1"),
            ];
        });
    };
    // The driver's role, with one policy attached.
    let driver_role = |fake: &mut Fake, policy: String| {
        fake.role(
            ACCOUNT,
            "ebs-driver-role",
            irsa_trust(
                ACCOUNT,
                &issuer(REGION, "app"),
                "kube-system",
                "ebs-csi-controller-sa",
            ),
            &[policy],
            json!({}),
        );
    };
    let own_policy = || format!("arn:aws:iam::{ACCOUNT}:policy/ebs-driver");

    let fitting = run(|fake| {
        with_ebs(fake, Some("ebs-driver-role"), true);
        driver_role(fake, own_policy());
    });
    fitting.clean();
    let addons = &fitting.spec(&cluster_path("app"))["addons"];
    assert_eq!(addons["ebsCsi"]["version"], "v1.44.0-eksbuild.1");
    assert_eq!(
        addons["ebsCsi"]["forProvider"],
        json!({ "tags": { "team": "storage" } })
    );
    // Not the names Hops would have given: both are stated.
    assert_eq!(
        addons["ebsCsi"]["irsa"]["role"]["externalName"],
        "ebs-driver-role"
    );
    assert_eq!(
        addons["ebsCsi"]["irsa"]["policy"]["externalName"],
        "ebs-driver"
    );
    assert_eq!(
        addons["coredns"],
        json!({
            "enabled": true,
            "version": "v1.11.4-eksbuild.10",
            "configurationValues": "{\"computeType\":\"Fargate\"}",
            "forProvider": { "tags": {} },
        })
    );
    // Installed by hand, without tags or values: nothing to state but that.
    assert_eq!(
        addons["kubeProxy"],
        json!({ "enabled": true, "version": "v1.33.0-eksbuild.2", "forProvider": { "tags": {} } })
    );
    assert_eq!(addons["vpcCni"], json!({ "enabled": false }));
    assert_eq!(
        adopted(fitting.state("iam:role", "ebs-driver-role")),
        ("EKSCluster/app", "spec.addons.ebsCsi.irsa.role")
    );
    assert_eq!(
        adopted(fitting.state("iam:policy", "ebs-driver")),
        ("EKSCluster/app", "spec.addons.ebsCsi.irsa.policy")
    );
    assert_eq!(
        addons["additional"],
        json!([{ "name": "adot", "version": "v0.117.0-eksbuild.1", "forProvider": { "tags": {} } }])
    );
    assert_eq!(
        adopted(fitting.state("eks:addon", "app/adot")),
        ("EKSCluster/app", "spec.addons.additional")
    );

    // An add-on by name carries all it has, its role as an ARN; one whose
    // name or version cannot be written is left out alone.
    let by_name = run(|fake| {
        standard(fake, REGION, "app", |_, parts| {
            let mut s3 = addon("aws-mountpoint-s3-csi-driver", "v2.0.0-eksbuild.1");
            s3["serviceAccountRoleArn"] = json!(role_arn(ACCOUNT, "s3-csi"));
            s3["configurationValues"] = json!("{\"node\":{}}");
            s3["tags"] = json!({ "team": "storage", "aws:cloudformation:stack-name": "x" });
            let mut unread = addon("adot", "");
            unread["addonVersion"] = json!("");
            parts.addons = vec![
                s3,
                addon("Acme_agent-X", "v1"),
                addon(&"a".repeat(64), "v1"),
                unread,
            ];
        });
        fake.role(ACCOUNT, "s3-csi", pod_identity_trust(), &[], json!({}));
    });
    by_name.clean();
    let addons = &by_name.spec(&cluster_path("app"))["addons"];
    assert_eq!(
        addons["additional"],
        json!([
            { "name": "Acme_agent-X", "version": "v1", "forProvider": { "tags": {} } },
            {
                "name": "aws-mountpoint-s3-csi-driver",
                "version": "v2.0.0-eksbuild.1",
                "configurationValues": "{\"node\":{}}",
                "forProvider": { "tags": { "team": "storage" }, "serviceAccountRoleArn": role_arn(ACCOUNT, "s3-csi") },
            },
        ])
    );
    assert!(by_name
        .misfit("eks:addon", &format!("app/{}", "a".repeat(64)))
        .contains("63 at most"));
    assert!(by_name
        .misfit("eks:addon", "app/adot")
        .contains("its version could not be read"));
    // Without one, the field is not written.
    assert!(
        run(|fake| standard(fake, REGION, "app", |_, _| {})).spec(&cluster_path("app"))["addons"]
            .get("additional")
            .is_none()
    );

    // CoreDNS without values: the empty value replaces the package's Fargate ones.
    let plain_dns = run(|fake| {
        standard(fake, REGION, "app", |_, parts| {
            parts.addons.push(addon("coredns", "v1.11.4-eksbuild.10"))
        })
    });
    plain_dns.clean();
    assert_eq!(
        plain_dns.spec(&cluster_path("app"))["addons"]["coredns"]["forProvider"],
        json!({ "configurationValues": "", "tags": {} })
    );

    // A driver whose role the nested IRSA would change by importing it is
    // imported without that IRSA, its role stated by ARN: with who imports
    // the role.
    let cases: Vec<(&str, &str, Change)> = vec![
        (
            // EKSCluster renders the nested one only with an OIDC provider.
            "ebs-driver-role",
            "IRSA/app-aws-ebs-csi-driver",
            Box::new(move |fake| {
                with_ebs(fake, Some("ebs-driver-role"), false);
                driver_role(fake, own_policy());
            }),
        ),
        (
            // The usual setup: AWS's policy and no other. The nested one
            // always renders a policy.
            "ebs-driver-role",
            "IRSA/app-aws-ebs-csi-driver",
            Box::new(move |fake| {
                with_ebs(fake, Some("ebs-driver-role"), true);
                driver_role(fake, aws_policy("service-role/AmazonEBSCSIDriverPolicy"));
            }),
        ),
        // The cluster has that role already.
        (
            "app-node",
            "EKSCluster/app",
            Box::new(move |fake| with_ebs(fake, Some("app-node"), true)),
        ),
        // It gets the node role's permissions.
        ("", "", Box::new(move |fake| with_ebs(fake, None, true))),
    ];
    for (role, owner, build) in cases {
        let run = run(build);
        run.clean();
        let mut expected = json!({
            "enabled": true,
            "version": "v1.44.0-eksbuild.1",
            "irsa": { "enabled": false },
            "forProvider": { "tags": { "team": "storage" } },
        });
        if !role.is_empty() {
            expected["forProvider"]["serviceAccountRoleArn"] = json!(role_arn(ACCOUNT, role));
        }
        assert_eq!(run.spec(&cluster_path("app"))["addons"]["ebsCsi"], expected);
        assert_eq!(
            adopted(run.state("eks:addon", "app/aws-ebs-csi-driver")),
            ("EKSCluster/app", "spec.addons.ebsCsi")
        );
        if !owner.is_empty() {
            assert_eq!(adopted(run.state("iam:role", role)).0, owner);
        }
        assert_eq!(
            adopted(run.state("iam:role", "app-node")),
            ("EKSCluster/app", "spec.iam.nodeRole")
        );
    }

    // AutoEKSCluster takes any add-on by its name, those of the five too. It
    // renders no role for one, and an IRSA then does.
    let on_auto = run(|fake| {
        auto(fake, REGION, "auto", |_, parts| {
            let mut ebs = addon("aws-ebs-csi-driver", "v2");
            ebs["serviceAccountRoleArn"] = json!(role_arn(ACCOUNT, "ebs-driver-role"));
            parts.addons = vec![addon("coredns", "v1"), ebs, addon(&"a".repeat(64), "v1")];
        });
        let trust = irsa_trust(
            ACCOUNT,
            &issuer(REGION, "auto"),
            "kube-system",
            "ebs-csi-controller-sa",
        );
        fake.role(
            ACCOUNT,
            "ebs-driver-role",
            trust,
            &[own_policy()],
            json!({}),
        );
    });
    on_auto.clean();
    assert_eq!(
        on_auto.spec(&cluster_path("auto"))["addons"],
        json!({ "additional": [
            {
                "name": "aws-ebs-csi-driver",
                "version": "v2",
                "forProvider": { "tags": {}, "serviceAccountRoleArn": role_arn(ACCOUNT, "ebs-driver-role") },
            },
            { "name": "coredns", "version": "v1", "forProvider": { "tags": {} } },
        ] })
    );
    assert_eq!(
        adopted(on_auto.state("eks:addon", "auto/coredns")),
        ("AutoEKSCluster/auto", "spec.addons.additional")
    );
    assert!(on_auto
        .misfit("eks:addon", &format!("auto/{}", "a".repeat(64)))
        .contains("spec.addons.additional of AutoEKSCluster accepts"));
    assert_eq!(
        adopted(on_auto.state("iam:role", "ebs-driver-role")).0,
        "IRSA/auto-aws-ebs-csi-driver"
    );
}

// ---- the roles of add-ons, and what else clusters name ----

/// A standard cluster `app` whose CNI plugin has the role `cni`, with `trust`
/// and `attached`. The account's own policy among them is `cni-metrics`.
fn with_cni_role(fake: &mut Fake, trust: Value, attached: &[String], extra: Value) {
    standard(fake, REGION, "app", |_, parts| {
        parts.addons.push(cni_with(&role_arn(ACCOUNT, "cni")))
    });
    fake.role(ACCOUNT, "cni", trust, attached, extra);
}

fn cni_with(role: &str) -> Value {
    let mut cni = addon("vpc-cni", "v1.19.5-eksbuild.1");
    cni["serviceAccountRoleArn"] = json!(role);
    cni
}

fn cni_trust() -> Value {
    irsa_trust(ACCOUNT, &issuer(REGION, "app"), "kube-system", "aws-node")
}

fn own_policy(name: &str) -> String {
    format!("arn:aws:iam::{ACCOUNT}:policy/{name}")
}

fn irsa_path(cluster: &str, addon: &str) -> String {
    format!("clusters/{ACCOUNT}/{REGION}/{cluster}/irsas/{addon}.yaml")
}

#[test]
fn the_role_of_an_addon_becomes_an_irsa() {
    let document = json!({ "Version": "2012-10-17", "Statement": [{ "Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*" }] });
    let inline = json!({ "Version": "2012-10-17", "Statement": [{ "Effect": "Allow", "Action": "ec2:Describe*", "Resource": "*" }] });
    let read = run(|fake| {
        let mut extra = role_tags(&[("team".to_string(), "network".to_string())]);
        extra["Description"] = json!("The CNI plugin");
        let attached = [
            own_policy("net/cni-metrics"),
            aws_policy("AmazonEKS_CNI_Policy"),
        ];
        with_cni_role(fake, cni_trust(), &attached, extra);
        fake.described_policy(
            ACCOUNT,
            "net/cni-metrics",
            Some("Metrics"),
            document.clone(),
            &[],
        );
        fake.inline_policy(ACCOUNT, "cni", "2024", inline.clone());
    });
    read.clean();
    // The cluster only states the role, as it does any other.
    let cni = &read.spec(&cluster_path("app"))["addons"]["vpcCni"];
    assert_eq!(
        cni["forProvider"]["serviceAccountRoleArn"],
        role_arn(ACCOUNT, "cni")
    );
    let manifest = read.document(&irsa_path("app", "vpc-cni"));
    assert_eq!(
        (&manifest["kind"], &manifest["metadata"]["name"]),
        (&json!("IRSA"), &json!("app-vpc-cni"))
    );
    assert_eq!(
        manifest["spec"],
        json!({
            "managementPolicies": ["Observe"],
            "providerConfigRef": { "name": "default", "kind": "ProviderConfig" },
            "accountId": ACCOUNT,
            "clusterName": "app",
            "oidc": issuer(REGION, "app").trim_start_matches("https://"),
            "serviceAccount": { "name": "aws-node", "namespace": "kube-system" },
            "role": {
                "nameOverride": "app-vpc-cni",
                "externalName": "cni",
                "forProvider": {
                    "assumeRolePolicy": cni_trust().to_string(),
                    "description": "The CNI plugin",
                    "tags": { "team": "network" },
                    // Everything the role has, and not only what IRSA renders.
                    "managedPolicyArns": [own_policy("net/cni-metrics"), aws_policy("AmazonEKS_CNI_Policy")],
                    "inlinePolicy": [{ "name": "2024", "policy": inline.to_string() }],
                },
            },
            "policy": {
                "nameOverride": "app-vpc-cni",
                "externalName": "cni-metrics",
                "document": document.to_string(),
                "forProvider": { "path": "/net/", "description": "Metrics", "tags": {} },
            },
        })
    );
    assert_eq!(
        adopted(read.state("iam:role", "cni")),
        ("IRSA/app-vpc-cni", "spec.role")
    );
    assert_eq!(
        adopted(read.state("iam:policy", "cni-metrics")),
        ("IRSA/app-vpc-cni", "spec.policy")
    );

    // One that Hops made keeps its name, and says nothing of what it has not.
    // IAM answers a single statement or subject without its list.
    let made = run(|fake| {
        let mut trust = cni_trust();
        trust["Statement"] = trust["Statement"][0].clone();
        with_cni_role(
            fake,
            trust,
            &[own_policy("app-cni")],
            role_tags(&hops_tags("app-cni", "IRSA", "cni", &[])),
        );
    });
    made.clean();
    let manifest = made.document(&irsa_path("app", "vpc-cni"));
    assert_eq!(manifest["metadata"]["name"], "cni");
    let role = &manifest["spec"]["role"]["forProvider"];
    assert!(
        role.get("managedPolicyArns").is_none() && role.get("inlinePolicy").is_none(),
        "{role}"
    );
}

#[test]
fn an_addon_role_that_is_not_an_irsas_is_a_misfit_that_says_who_uses_it() {
    let issuer = issuer(REGION, "app")
        .trim_start_matches("https://")
        .to_string();
    let subject = format!("{issuer}:sub");
    let trust = |change: &dyn Fn(&mut Value)| {
        let mut trust = cni_trust();
        change(&mut trust["Statement"]);
        trust
    };
    let own = || vec![own_policy("cni-metrics")];
    let another = irsa_trust(
        ACCOUNT,
        "https://oidc.eks.us-west-2.amazonaws.com/id/OTHER",
        "kube-system",
        "aws-node",
    );
    let wildcard = json!({ "StringLike": { &subject: "system:serviceaccount:kube-system:*" } });
    let two = json!({ "StringEquals": { &subject: ["system:serviceaccount:a:b", "system:serviceaccount:a:c"] } });
    let provider = "its trust policy is not one statement for arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-west-2.amazonaws.com/id/";
    let one_account = "its trust policy does not name one service account, and an IRSA is for one";
    let cases: Vec<(Value, Vec<String>, String)> = vec![
        (pod_identity_trust(), own(), provider.to_string()),
        (another, own(), provider.to_string()),
        (
            trust(&|statements| {
                let more = statements[0].clone();
                statements.as_array_mut().unwrap().push(more);
            }),
            own(),
            provider.to_string(),
        ),
        (
            trust(&|statements| statements[0]["Principal"]["AWS"] = json!("*")),
            own(),
            provider.to_string(),
        ),
        (
            trust(&|statements| statements[0]["Condition"] = wildcard.clone()),
            own(),
            one_account.to_string(),
        ),
        (
            trust(&|statements| statements[0]["Condition"] = two.clone()),
            own(),
            one_account.to_string(),
        ),
        (
            trust(&|statements| statements[0]["Condition"] = json!({})),
            own(),
            one_account.to_string(),
        ),
    ];
    for (trust, attached, fragment) in cases {
        let read = run(|fake| with_cni_role(fake, trust.clone(), &attached, json!({})));
        read.clean();
        assert_eq!(read.paths(), [cluster_path("app")], "{trust}");
        let reason = read.misfit("iam:role", "cni");
        assert!(
            reason.starts_with("it is the service account role of the add-on app/vpc-cni, and no manifest imports it: "),
            "{reason}"
        );
        assert!(
            reason.contains(&fragment),
            "{fragment:?} missing from {reason:?}"
        );
        // Its policy is in use too.
        for policy in attached.iter().filter(|arn| arn.contains(ACCOUNT)) {
            assert_eq!(
                read.misfit("iam:policy", policy),
                "it is attached to the role cni, and no manifest imports either of them"
            );
        }
    }

    // What was not read is not guessed.
    let build = |fake: &mut Fake| with_cni_role(fake, cni_trust(), &own(), json!({}));
    let unlisted = run_with(build, |aws| {
        aws.fail(
            iam_call("list-attached-role-policies", "cni"),
            "AccessDenied",
            "no",
        )
    });
    assert!(unlisted
        .misfit("iam:role", "cni")
        .contains("the policies attached to it could not be read"));
}

/// Without a policy to import, an IRSA is the role alone: with every policy
/// it has, and nothing attached that it has not.
#[test]
fn a_role_with_only_policies_of_others_is_imported_without_one() {
    let role_of = |run: &Run, path: &str| {
        let spec = run.spec(path);
        assert_eq!(spec["policy"], json!({ "enabled": false }));
        spec["role"].clone()
    };
    let path = irsa_path("app", "vpc-cni");
    let import = |stated: Value| {
        let mut role = json!({
            "nameOverride": "app-vpc-cni",
            "externalName": "cni",
            "forProvider": { "assumeRolePolicy": cni_trust().to_string(), "tags": {} },
        });
        for (field, value) in stated.as_object().unwrap() {
            role["forProvider"][field] = value.clone();
        }
        role
    };

    // One that AWS manages, two of them, and none at all.
    let [one, two] = ["AmazonEKS_CNI_Policy", "CloudWatchAgentServerPolicy"].map(aws_policy);
    for (attached, stated) in [
        (vec![one.clone()], json!({ "managedPolicyArns": [one] })),
        (
            vec![two.clone(), one.clone()],
            json!({ "managedPolicyArns": [one, two] }),
        ),
        (vec![], json!({})),
    ] {
        let read = run(|fake| with_cni_role(fake, cni_trust(), &attached, json!({})));
        read.clean();
        assert_eq!(role_of(&read, &path), import(stated));
        assert_eq!(
            adopted(read.state("iam:role", "cni")),
            ("IRSA/app-vpc-cni", "spec.role")
        );
        assert_eq!(read.count("iam:policy"), 0);
        all_accounted_for(&read);
    }

    // Only an inline policy.
    let inline = json!({ "Version": "2012-10-17", "Statement": [] });
    let read = run(|fake| {
        with_cni_role(fake, cni_trust(), &[], json!({}));
        fake.inline_policy(ACCOUNT, "cni", "more", inline.clone());
    });
    read.clean();
    assert_eq!(
        role_of(&read, &path),
        import(json!({ "inlinePolicy": [{ "name": "more", "policy": inline.to_string() }] }))
    );

    // Two roles with one policy: it is imported once, with the first.
    let shared = run(|fake| {
        let own = [own_policy("cni-metrics")];
        with_cni_role(fake, cni_trust(), &own, json!({}));
        standard(fake, REGION, "web", |_, parts| {
            parts.addons.push(cni_with(&role_arn(ACCOUNT, "web-cni")))
        });
        fake.role(
            ACCOUNT,
            "web-cni",
            irsa_trust(ACCOUNT, &issuer(REGION, "web"), "kube-system", "aws-node"),
            &own,
            json!({}),
        );
    });
    shared.clean();
    assert_eq!(
        adopted(shared.state("iam:policy", "cni-metrics")),
        ("IRSA/app-vpc-cni", "spec.policy")
    );
    assert_eq!(
        adopted(shared.state("iam:role", "web-cni")),
        ("IRSA/web-vpc-cni", "spec.role")
    );
    let second = role_of(&shared, &irsa_path("web", "vpc-cni"));
    assert_eq!(
        second["forProvider"]["managedPolicyArns"],
        json!([own_policy("cni-metrics")])
    );
    all_accounted_for(&shared);

    // A policy that could not be read is stated by ARN, and is a misfit.
    let build =
        |fake: &mut Fake| with_cni_role(fake, cni_trust(), &[own_policy("cni-metrics")], json!({}));
    let unread = run_with(build, |aws| {
        aws.fail(
            policy_call("get-policy", "cni-metrics"),
            "AccessDenied",
            "no",
        )
    });
    assert_eq!(
        role_of(&unread, &path),
        import(json!({ "managedPolicyArns": [own_policy("cni-metrics")] }))
    );
    let reason = unread.misfit("iam:policy", &own_policy("cni-metrics"));
    assert!(
        reason.starts_with("it is attached to the role cni, whose manifest does not render it"),
        "{reason}"
    );
    all_accounted_for(&unread);
}

#[test]
fn an_addon_role_has_one_owner() {
    let own = || [own_policy("cni-metrics")];

    // Two add-ons with one role: one IRSA, of the cluster its trust is for.
    let shared = run(|fake| {
        standard(fake, REGION, "aaa", |_, parts| {
            parts.addons.push(cni_with(&role_arn(ACCOUNT, "cni")))
        });
        with_cni_role(fake, cni_trust(), &own(), json!({}));
    });
    shared.clean();
    assert_eq!(
        shared.paths(),
        [
            cluster_path("aaa"),
            cluster_path("app"),
            irsa_path("app", "vpc-cni")
        ]
    );
    assert_eq!(
        adopted(shared.state("iam:role", "cni")).0,
        "IRSA/app-vpc-cni"
    );
    let unfit = run(|fake| {
        standard(fake, REGION, "aaa", |_, parts| {
            parts.addons.push(cni_with(&role_arn(ACCOUNT, "cni")))
        });
        with_cni_role(fake, pod_identity_trust(), &[], json!({}));
    });
    assert!(unfit
        .misfit("iam:role", "cni")
        .starts_with("it is the service account role of the add-on aaa/vpc-cni, app/vpc-cni, "));

    // One that a cluster, a node group or a pod identity owns stays theirs.
    let nodes = run(|fake| {
        standard(fake, REGION, "app", |_, parts| {
            parts.addons.push(cni_with(&role_arn(ACCOUNT, "app-node")))
        })
    });
    nodes.clean();
    assert_eq!(
        adopted(nodes.state("iam:role", "app-node")).0,
        "EKSCluster/app"
    );
    let pods = run(|fake| {
        standard(fake, REGION, "app", |_, parts| {
            parts.addons.push(cni_with(&role_arn(ACCOUNT, "cni")));
            parts.associations.push(association(
                "a-1",
                "kube-system",
                "aws-node",
                &role_arn(ACCOUNT, "cni"),
            ));
        });
        fake.role(ACCOUNT, "cni", cni_trust(), &own(), json!({}));
    });
    pods.clean();
    assert_eq!(
        adopted(pods.state("iam:role", "cni")).0,
        "PodIdentity/app-kube-system-aws-node"
    );
    for run in [&nodes, &pods] {
        assert!(
            run.paths().iter().all(|path| !path.contains("/irsas/")),
            "{:?}",
            run.paths()
        );
    }

    // The cluster need not fit for its add-on's role to.
    let alone = run(|fake| {
        with_cni_role(fake, cni_trust(), &own(), json!({}));
        fake.role(ACCOUNT, "app-controlplane", cluster_trust(), &[], json!({}));
    });
    alone.clean();
    assert_eq!(
        alone.misfit("eks:addon", "app/vpc-cni"),
        "its cluster app does not fit EKSCluster"
    );
    assert_eq!(alone.paths(), [irsa_path("app", "vpc-cni")]);
}

// ---- Fargate profiles ----

/// A role as EKSCluster renders one for a Fargate profile of the cluster `app`.
fn fargate_role(fake: &mut Fake, name: &str) -> String {
    let trust = fargate_trust(ACCOUNT, REGION, "app");
    fake.role(
        ACCOUNT,
        name,
        trust,
        &[aws_policy("AmazonEKSFargatePodExecutionRolePolicy")],
        json!({}),
    );
    role_arn(ACCOUNT, name)
}

fn whole_namespace(namespace: &str) -> [(&str, Value); 1] {
    [(namespace, Value::Null)]
}

/// What an import states for a role as [`fargate_role`] makes it.
fn fargate_role_import(name: &str) -> Value {
    json!({ "externalName": name, "forProvider": stated_role(fargate_trust(ACCOUNT, REGION, "app"), json!({})) })
}

#[test]
fn every_fargate_profile_of_a_cluster_is_imported_with_what_is_its_own() {
    let run = run(|fake| {
        let (pods, jobs) = (
            fargate_role(fake, "app-fargate"),
            fargate_role(fake, "jobs-pods"),
        );
        standard(fake, REGION, "app", |_, parts| {
            let labelled = [
                ("jobs", json!({ "tier": "batch" })),
                ("jobs-*", Value::Null),
            ];
            let mut bootstrap = profile(
                "bootstrap",
                &pods,
                &["subnet-a", "subnet-b"],
                &whole_namespace("kube-system"),
            );
            bootstrap["tags"] = json!({ "team": "core", "aws:cloudformation:stack-name": "app" });
            parts.profiles = vec![
                profile("web", &pods, &["subnet-a"], &whole_namespace("web")),
                profile("Jobs_2", &jobs, &["subnet-c"], &labelled),
                bootstrap,
            ];
        });
    });
    run.clean();
    assert_eq!(run.paths(), [cluster_path("app")]);
    // The one Hops names first, then by name; a role with the first profile
    // that has it, and named again by no other that shares the first's.
    assert_eq!(
        run.spec(&cluster_path("app"))["fargate"],
        json!({
            "enabled": true,
            "profileName": "bootstrap",
            "selectors": [{ "namespace": "kube-system" }],
            "subnetIds": ["subnet-a", "subnet-b"],
            "forProvider": { "tags": { "team": "core" } },
            "podExecutionRole": fargate_role_import("app-fargate"),
            "additional": [
                {
                    "name": "Jobs_2",
                    "selectors": [{ "namespace": "jobs", "labels": { "tier": "batch" } }, { "namespace": "jobs-*" }],
                    "subnetIds": ["subnet-c"],
                    "forProvider": { "tags": {} },
                    "podExecutionRole": fargate_role_import("jobs-pods"),
                },
                {
                    "name": "web",
                    "selectors": [{ "namespace": "web" }],
                    "subnetIds": ["subnet-a"],
                    "forProvider": { "tags": {} },
                },
            ],
        })
    );
    let (one, more) = ("spec.fargate", "spec.fargate.additional");
    for (name, path) in [
        ("app/bootstrap", one),
        ("app/Jobs_2", more),
        ("app/web", more),
    ] {
        assert_eq!(
            adopted(run.state("eks:fargate-profile", name)),
            ("EKSCluster/app", path),
            "{name}"
        );
    }
    for (name, path) in [("app-fargate", one), ("jobs-pods", more)] {
        assert_eq!(
            adopted(run.state("iam:role", name)),
            (
                "EKSCluster/app",
                format!("{path}.podExecutionRole").as_str()
            ),
            "{name}"
        );
    }

    // Without one there is nothing to switch on.
    let none = self::run(|fake| standard(fake, REGION, "app", |_, _| {}));
    assert_eq!(
        none.spec(&cluster_path("app"))["fargate"],
        json!({ "enabled": false })
    );
    assert_eq!(
        none.spec(&cluster_path("app"))["karpenter"],
        json!({ "enabled": false })
    );
}

#[test]
fn the_role_of_a_fargate_profile_that_cannot_be_imported_is_stated_by_arn() {
    let long = "q".repeat(52);
    let run = run(|fake| {
        let shared = fargate_role(fake, "shared-pods");
        fake.role(
            ACCOUNT,
            "bare-pods",
            fargate_trust(ACCOUNT, REGION, "app"),
            &[],
            json!({}),
        );
        let (slow, slower) = (
            fargate_role(fake, "slow-pods"),
            fargate_role(fake, "app-fargate-pods"),
        );
        standard(fake, REGION, "app", |_, parts| {
            parts.profiles = vec![
                profile(
                    "a",
                    &role_arn(ACCOUNT, "bare-pods"),
                    &["subnet-a"],
                    &whole_namespace("a"),
                ),
                profile("b", &shared, &["subnet-a"], &whole_namespace("b")),
                profile("c", &shared, &["subnet-a"], &whole_namespace("c")),
                // EKSCluster names a Role `<cluster>-fargate-<profile>`.
                profile(&long, &slow, &["subnet-a"], &whole_namespace("q")),
                profile(
                    "z",
                    "arn:aws:iam::999999999999:role/elsewhere",
                    &["subnet-a"],
                    &whole_namespace("z"),
                ),
            ];
        });
        // Another cluster whose pods run as the same role.
        standard(fake, REGION, "web", |_, parts| {
            parts.profiles = vec![
                profile("pods", &slower, &["subnet-a"], &whole_namespace("a")),
                profile("same", &shared, &["subnet-a"], &whole_namespace("b")),
            ];
        });
    });
    run.clean();
    let fargate = &run.spec(&cluster_path("app"))["fargate"];
    assert_eq!(
        fargate["podExecutionRole"],
        json!({ "arn": role_arn(ACCOUNT, "bare-pods") })
    );
    let more: Vec<(&Value, &Value)> = fargate["additional"]
        .as_array()
        .unwrap()
        .iter()
        .map(|one| (&one["name"], &one["podExecutionRole"]))
        .collect();
    let by_arn = |arn: &str| json!({ "arn": arn });
    let shared = role_arn(ACCOUNT, "shared-pods");
    assert_eq!(
        more,
        [
            (&json!("b"), &fargate_role_import("shared-pods")),
            (&json!("c"), &by_arn(&shared)),
            (&json!(long), &by_arn(&role_arn(ACCOUNT, "slow-pods"))),
            (
                &json!("z"),
                &by_arn("arn:aws:iam::999999999999:role/elsewhere")
            ),
        ]
    );
    assert_eq!(
        run.spec(&cluster_path("web"))["fargate"]["additional"][0]["podExecutionRole"],
        by_arn(&shared)
    );
    // Every profile is imported whatever its role; a role that is not says why.
    for name in ["app/a", "app/b", "app/c", "app/z", "web/pods", "web/same"] {
        adopted(run.state("eks:fargate-profile", name));
    }
    assert_eq!(
        adopted(run.state("iam:role", "shared-pods")).0,
        "EKSCluster/app"
    );
    let bare = run.misfit("iam:role", "bare-pods");
    assert!(
        bare.contains(
            "the pods of the Fargate profile app/a run as it, and the profile states it by ARN"
        ),
        "{bare}"
    );
    assert!(
        bare.contains("does not have the policy AmazonEKSFargatePodExecutionRolePolicy attached"),
        "{bare}"
    );
    assert!(run
        .misfit("iam:role", "slow-pods")
        .contains("which is taken or has more than 63 characters"));
    let elsewhere = run.state("iam:role", "arn:aws:iam::999999999999:role/elsewhere");
    assert!(matches!(
        elsewhere,
        Disposition::Misfit { .. } | Disposition::OutOfScope { .. }
    ));
    all_accounted_for(&run);
}

#[test]
fn a_fargate_profile_that_does_not_fit_is_a_misfit_alone() {
    let run = run(|fake| {
        let pods = fargate_role(fake, "app-fargate");
        let (dotted, going) = (
            fargate_role(fake, "dotted-pods"),
            fargate_role(fake, "going-pods"),
        );
        standard(fake, REGION, "app", |_, parts| {
            let of =
                |name: &str, role: &str| profile(name, role, &["subnet-a"], &whole_namespace("a"));
            let mut unread = of("unread", &pods);
            unread["subnets"] = json!([]);
            let mut leaving = of("leaving", &going);
            leaving["status"] = json!("DELETING");
            // `a-b` and `A_B` are two profiles and one Kubernetes object.
            parts.profiles = vec![
                of("a-b", &pods),
                of("A_B", &pods),
                of("trailing-", &dotted),
                unread,
                leaving,
            ];
        });
    });
    run.clean();
    let fargate = &run.spec(&cluster_path("app"))["fargate"];
    assert_eq!(fargate["profileName"], "A_B");
    assert!(fargate.get("additional").is_none(), "{fargate}");
    for (name, fragment) in [
        ("app/a-b", "would name its FargateProfile resource app-a-b, and another object in the namespace is already named that"),
        ("app/trailing-", "its name \"trailing-\" does not begin and end with a letter or digit"),
        ("app/unread", "its pod execution role, subnets or selectors could not be read"),
    ] {
        let reason = run.misfit("eks:fargate-profile", name);
        assert!(reason.contains(fragment), "{fragment:?} missing from {reason:?}");
    }
    // The role of a profile that runs is in use; of one that does not it is not.
    assert!(run.misfit("iam:role", "dotted-pods").contains("the pods of the Fargate profile app/trailing- run as it, and that profile does not fit EKSCluster"));
    assert!(reason(run.state("eks:fargate-profile", "app/leaving"))
        .contains("its status is DELETING; only active Fargate profiles are imported"));
    assert!(matches!(
        run.state("eks:fargate-profile", "app/leaving"),
        Disposition::OutOfScope { .. }
    ));
    assert!(matches!(
        run.state("iam:role", "going-pods"),
        Disposition::OutOfScope { .. }
    ));
    all_accounted_for(&run);
}

/// Two clusters in one namespace whose profiles would get one object name.
#[test]
fn fargate_profiles_of_two_clusters_never_share_an_object_name() {
    let run = run(|fake| {
        let (one, two) = (fargate_role(fake, "one"), fargate_role(fake, "two"));
        let of = |name: &str, role: &str| profile(name, role, &["subnet-a"], &whole_namespace("a"));
        standard(fake, REGION, "app", |_, parts| {
            parts.profiles = vec![of("web-x", &one)]
        });
        standard(fake, REGION, "app-web", |_, parts| {
            parts.profiles = vec![of("x", &two)]
        });
    });
    run.clean();
    adopted(run.state("eks:fargate-profile", "app/web-x"));
    assert!(run
        .misfit("eks:fargate-profile", "app-web/x")
        .contains("FargateProfile resource app-web-x, and another object"));
    all_accounted_for(&run);
}

#[test]
fn an_auto_mode_cluster_has_no_import_for_a_fargate_profile() {
    let run = run(|fake| {
        let pods = fargate_role(fake, "pods");
        auto(fake, REGION, "auto", |_, parts| {
            parts.profiles = vec![profile(
                "jobs",
                &pods,
                &["subnet-a"],
                &whole_namespace("jobs"),
            )];
            parts.entries.push(entry(&pods, "FARGATE_LINUX", &[], &[]));
        });
    });
    run.clean();
    adopted(run.state("eks:cluster", "auto"));
    let spec = run.spec(&cluster_path("auto"));
    assert!(spec.get("fargate").is_none() && spec.get("karpenter").is_none());
    assert!(run
        .misfit("eks:fargate-profile", "auto/jobs")
        .contains("AutoEKSCluster renders none"));
    assert_eq!(
        run.misfit("iam:role", "pods"),
        "the pods of the Fargate profile auto/jobs run as it, and AutoEKSCluster renders neither"
    );
    assert!(run
        .misfit("eks:access-entry", &role_arn(ACCOUNT, "pods"))
        .contains("type FARGATE_LINUX"));
    all_accounted_for(&run);
}

#[test]
fn unread_fargate_profiles_are_never_taken_for_absent() {
    let of_cluster =
        |operation: &str, name: &str| eks_call(operation, REGION).arg("--cluster-name", name);
    let build = |fake: &mut Fake| {
        let pods = fargate_role(fake, "app-fargate");
        standard(fake, REGION, "app", |_, parts| {
            parts.profiles = ["a", "b"]
                .map(|name| profile(name, &pods, &["subnet-a"], &whole_namespace(name)))
                .to_vec();
        });
    };
    let list = run_with(build, |aws| {
        aws.fail(
            of_cluster("list-fargate-profiles", "app"),
            "AccessDeniedException",
            "no",
        )
    });
    assert_eq!(list.unread.len(), 1);
    assert_eq!(list.inventory.clusters[0].unread, ["Fargate profiles"]);
    assert!(list
        .misfit("eks:cluster", "app")
        .contains("the scan could not read its Fargate profiles"));

    let describe = of_cluster("describe-fargate-profile", "app").arg("--fargate-profile-name", "a");
    let one = run_with(build, |aws| {
        aws.fail(describe, "AccessDeniedException", "no")
    });
    assert!(one
        .misfit("eks:cluster", "app")
        .contains("the scan could not read its Fargate profiles"));
    // The one that was read, and its role, are in the ledger all the same.
    assert_eq!(
        one.misfit("eks:fargate-profile", "app/b"),
        "its cluster app does not fit EKSCluster"
    );
    assert!(one
        .misfit("iam:role", "app-fargate")
        .contains("its cluster app does not fit EKSCluster"));
    all_accounted_for(&one);

    // An AutoEKSCluster has no word for them, so it says nothing wrong.
    let auto_mode = run_with(
        |fake| auto(fake, REGION, "auto", |_, _| {}),
        |aws| {
            aws.fail(
                of_cluster("list-fargate-profiles", "auto"),
                "AccessDeniedException",
                "no",
            )
        },
    );
    assert_eq!(auto_mode.unread.len(), 1);
    assert_eq!(auto_mode.paths(), [cluster_path("auto")]);
}

// ---- Karpenter ----

const NAMES: [&str; 4] = [
    "instance-state-change",
    "rebalance",
    "scheduled-change",
    "spot-interruption",
];

fn queue_arn(name: &str) -> String {
    format!("arn:aws:sqs:{REGION}:{ACCOUNT}:{name}")
}

/// What Karpenter has in AWS for the cluster `app`, but its queue and rules:
/// the OIDC provider of the cluster, and a role with a policy that names
/// `queue`. The nodes run as the cluster's own node role.
fn controller(fake: &mut Fake, queue: &str) {
    let issuer = issuer(REGION, "app");
    fake.oidc_provider(
        ACCOUNT,
        &issuer,
        (&["sts.amazonaws.com"], &[THUMBPRINT]),
        &[],
    );
    fake.role(
        ACCOUNT,
        "app-karpenter",
        irsa_trust(ACCOUNT, &issuer, "ops", "karpenter"),
        &[own_policy("app-karpenter")],
        json!({}),
    );
    let policy = karpenter_policy(
        (ACCOUNT, REGION, "app"),
        &queue_arn(queue),
        &role_arn(ACCOUNT, "app-node"),
    );
    fake.policy(ACCOUNT, "app-karpenter", policy, &[]);
}

/// A queue as EKSCluster makes one.
fn interruptions(fake: &mut Fake, name: &str) -> String {
    let arn = queue_arn(name);
    let attributes = json!({ "MessageRetentionPeriod": "300", "Policy": queue_policy(&arn) });
    fake.queue(
        (ACCOUNT, REGION, name),
        attributes,
        json!({ "team": "core" }),
    )
}

fn spot_events() -> Value {
    pattern("aws.ec2", "EC2 Spot Instance Interruption Warning")
}

/// The queues and rules that no chain ties to a cluster are never asked
/// about: any call without an answer would be an unread one.
#[test]
fn what_karpenter_has_is_found_from_its_service_account() {
    let run = run(|fake| {
        standard(fake, REGION, "app", |_, _| {});
        controller(fake, "app");
        let queue = interruptions(fake, "app");
        fake.rule(
            (ACCOUNT, REGION, "app-karpenter-rebalance"),
            pattern("aws.ec2", "EC2 Instance Rebalance Recommendation"),
            vec![to("q", &queue)],
            &[],
        );
        spot_role(fake, ACCOUNT);
        // Not Karpenter's: a role of another service account that may receive
        // from a queue of its own.
        fake.role(
            ACCOUNT,
            "orders",
            irsa_trust(ACCOUNT, &issuer(REGION, "app"), "shop", "orders"),
            &[own_policy("orders")],
            json!({}),
        );
        fake.policy(
            ACCOUNT,
            "orders",
            karpenter_policy((ACCOUNT, REGION, "app"), &queue_arn("orders"), "*"),
            &[],
        );
    });
    run.clean();
    assert_eq!(
        run.paths(),
        [cluster_path("app"), irsa_path("app", "shop.orders")]
    );
    let karpenter = &run.inventory.clusters[0].karpenter;
    assert_eq!(karpenter.role_arns, [role_arn(ACCOUNT, "app-karpenter")]);
    assert_eq!(karpenter.queue_arns, [queue_arn("app")]);
    assert_eq!(karpenter.node_role_arns, [role_arn(ACCOUNT, "app-node")]);
    let spec = &run.spec(&cluster_path("app"))["karpenter"];
    let issuer = issuer(REGION, "app");
    let policy = karpenter_policy(
        (ACCOUNT, REGION, "app"),
        &queue_arn("app"),
        &role_arn(ACCOUNT, "app-node"),
    );
    let off = json!({ "enabled": false });
    assert_eq!(
        *spec,
        json!({
            "enabled": true,
            "release": off,
            "namespace": "ops",
            "irsa": {
                "role": {
                    "externalName": "app-karpenter",
                    "forProvider": stated_role(irsa_trust(ACCOUNT, &issuer, "ops", "karpenter"), json!({})),
                },
                "policy": { "externalName": "app-karpenter", "forProvider": { "policy": policy.to_string(), "tags": {} } },
            },
            "interruptionQueue": {
                "name": "app",
                "externalName": format!("https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/app"),
                "forProvider": { "messageRetentionSeconds": 300, "tags": { "team": "core" } },
                "policy": { "forProvider": { "policy": serde_json::from_str::<Value>(queue_policy(&queue_arn("app")).as_str().unwrap()).unwrap().to_string() } },
                "rules": {
                    "instance-state-change": off,
                    "rebalance": {
                        "externalName": "app-karpenter-rebalance",
                        "forProvider": {
                            "eventPattern": "{\"source\":[\"aws.ec2\"],\"detail-type\":[\"EC2 Instance Rebalance Recommendation\"]}",
                            "tags": {},
                        },
                        "target": { "forProvider": { "targetId": "q" } },
                    },
                    "scheduled-change": off,
                    "spot-interruption": off,
                },
            },
            "spotServiceLinkedRole": { "forProvider": { "description": "Default EC2 Spot Service Linked Role", "tags": {} } },
        })
    );
    let xr = "EKSCluster/app";
    for (kind, name, path) in [
        ("iam:role", "app-karpenter", "spec.karpenter.irsa.role"),
        ("iam:policy", "app-karpenter", "spec.karpenter.irsa.policy"),
        ("iam:role", "app-node", "spec.iam.nodeRole"),
        (
            "iam:role",
            "AWSServiceRoleForEC2Spot",
            "spec.karpenter.spotServiceLinkedRole",
        ),
        ("sqs:queue", "app", "spec.karpenter.interruptionQueue"),
        (
            "events:rule",
            "app-karpenter-rebalance",
            "spec.karpenter.interruptionQueue.rules.rebalance",
        ),
    ] {
        assert_eq!(adopted(run.state(kind, name)), (xr, path), "{kind} {name}");
    }
    assert_eq!((run.count("sqs:queue"), run.count("events:rule")), (1, 1));
    all_accounted_for(&run);

    // Without a controller the role of EC2 Spot is nothing of the cluster's.
    let spot_alone = self::run(|fake| {
        standard(fake, REGION, "app", |_, _| {});
        spot_role(fake, ACCOUNT);
    });
    spot_alone.clean();
    let named = |entry: &crate::commands::scan::core::Entry| {
        entry.resource.id.contains("AWSServiceRoleForEC2Spot")
    };
    assert!(!spot_alone.out.ledger.entries.iter().any(named));
}

/// EKSCluster attaches one policy to the controller's role. What else the
/// role has is stated on it.
#[test]
fn the_nested_role_of_karpenter_states_all_it_has() {
    let inline = json!({ "Version": "2012-10-17", "Statement": [] });
    let attached = [
        own_policy("app-karpenter"),
        aws_policy("AmazonSSMReadOnlyAccess"),
    ];
    let run = run(|fake| {
        standard(fake, REGION, "app", |_, _| {});
        controller(fake, "app");
        fake.role(
            ACCOUNT,
            "app-karpenter",
            irsa_trust(ACCOUNT, &issuer(REGION, "app"), "ops", "karpenter"),
            &attached,
            json!({}),
        );
        fake.inline_policy(ACCOUNT, "app-karpenter", "more", inline.clone());
    });
    run.clean();
    assert_eq!(
        adopted(run.state("iam:role", "app-karpenter")),
        ("EKSCluster/app", "spec.karpenter.irsa.role")
    );
    let stated = &run.spec(&cluster_path("app"))["karpenter"]["irsa"]["role"]["forProvider"];
    assert_eq!(stated["managedPolicyArns"], json!(attached));
    assert_eq!(
        stated["inlinePolicy"],
        json!([{ "name": "more", "policy": inline.to_string() }])
    );
}

#[test]
fn only_a_whole_arn_that_karpenter_is_allowed_ties_a_queue_or_a_role() {
    let statement = |effect: &str, action: Value, resource: Value| json!({ "Effect": effect, "Action": action, "Resource": resource });
    let tied = |statements: Vec<Value>| {
        let run = run(|fake| {
            standard(fake, REGION, "app", |_, _| {});
            controller(fake, "app");
            fake.policy(
                ACCOUNT,
                "app-karpenter",
                json!({ "Version": "2012-10-17", "Statement": statements }),
                &[],
            );
            interruptions(fake, "app");
        });
        run.clean();
        let karpenter = &run.inventory.clusters[0].karpenter;
        (
            karpenter.queue_arns.clone(),
            karpenter.node_role_arns.clone(),
        )
    };
    let (queue, node) = (queue_arn("app"), role_arn(ACCOUNT, "app-node"));
    let both = (vec![queue.clone()], vec![node.clone()]);
    let none = (vec![], vec![]);
    assert_eq!(
        tied(vec![
            statement("Allow", json!("SQS:ReceiveMessage"), json!(queue)),
            statement("Allow", json!(["iam:PassRole"]), json!([node]))
        ]),
        both
    );
    assert_eq!(
        tied(vec![
            statement("Allow", json!("sqs:*"), json!([queue])),
            statement("Allow", json!("iam:*"), json!(node))
        ]),
        both
    );
    assert_eq!(
        tied(vec![statement("Allow", json!("*"), json!([queue, node]))]),
        both
    );
    for statements in [
        vec![statement("Deny", json!("*"), json!([queue, node]))],
        vec![statement(
            "Allow",
            json!(["sqs:SendMessage", "iam:GetRole", "sqs:ReceiveMessages"]),
            json!([queue, node]),
        )],
        // Each action on the other's resource.
        vec![
            statement("Allow", json!("sqs:ReceiveMessage"), json!(node)),
            statement("Allow", json!("iam:PassRole"), json!(queue)),
        ],
        vec![statement("Allow", json!("*"), json!("*"))],
        vec![statement(
            "Allow",
            json!("*"),
            json!([
                format!("{queue}*"),
                format!("arn:aws:iam::{ACCOUNT}:role/*"),
                format!("arn:aws:iam::{ACCOUNT}:policy/app-karpenter")
            ]),
        )],
        vec![json!({ "Effect": "Allow", "NotAction": "s3:*", "NotResource": queue })],
        vec![],
    ] {
        assert_eq!(tied(statements.clone()), none, "{statements:?}");
    }
}

/// Which roles count as the controller's: those the cluster's own service
/// account `karpenter` gets.
#[test]
fn karpenters_role_is_the_one_its_service_account_gets() {
    let trust = |statement: Value| json!({ "Version": "2012-10-17", "Statement": statement });
    let issuer_of = |name: &str| issuer(REGION, name);
    let base = |namespace: &str, account: &str| {
        irsa_trust(ACCOUNT, &issuer_of("app"), namespace, account)["Statement"][0].clone()
    };
    let like = || {
        let mut statement = base("kube-system", "karpenter");
        statement["Condition"] = json!({ "StringLike": statement["Condition"]["StringEquals"] });
        statement
    };
    // Whether it is Karpenter's, and whether it is a service account's at all.
    let cases = [
        (
            trust(json!([base("kube-system", "karpenter")])),
            (true, true),
        ),
        (trust(base("any", "karpenter")), (true, true)),
        (
            trust(json!([node_trust()["Statement"][0], like()])),
            (true, true),
        ),
        (
            trust(json!([base("karpenter", "karpenter-webhook")])),
            (false, true),
        ),
        (trust(json!([base("karpenter", "*")])), (false, true)),
        (
            irsa_trust(ACCOUNT, &issuer_of("web"), "kube-system", "karpenter"),
            (false, false),
        ),
        (
            irsa_trust(
                "999999999999",
                &issuer_of("app"),
                "kube-system",
                "karpenter",
            ),
            (false, false),
        ),
        (node_trust(), (false, false)),
        (Value::Null, (false, false)),
    ];
    let found = |trust: &Value| {
        let run = run(|fake| {
            standard(fake, REGION, "app", |_, _| {});
            fake.role(ACCOUNT, "controller", trust.clone(), &[], json!({}));
        });
        run.clean();
        let cluster = &run.inventory.clusters[0];
        let found = !cluster.service_account_role_arns.is_empty();
        // Nothing else names it, so otherwise it is not read and in no count.
        assert_eq!(
            run.inventory
                .roles
                .iter()
                .any(|role| role.name == "controller"),
            found,
            "{trust}"
        );
        assert_eq!(
            run.out
                .ledger
                .entries
                .iter()
                .any(|entry| entry.resource.name.as_deref() == Some("controller")),
            found,
            "{trust}"
        );
        (!cluster.karpenter.role_arns.is_empty(), found)
    };
    for (trust, expected) in cases {
        assert_eq!(found(&trust), expected, "{trust}");
    }
    let mut refused = base("kube-system", "karpenter");
    refused["Effect"] = json!("Deny");
    assert_eq!(found(&trust(refused)), (false, false));
}

/// Any role the trust policy of which is for the cluster's service accounts
/// is in the count, whoever uses it: imported when it is for one of them.
#[test]
fn the_role_of_any_service_account_becomes_an_irsa_or_a_misfit() {
    let trust = |namespace: &str, account: &str| {
        irsa_trust(ACCOUNT, &issuer(REGION, "app"), namespace, account)
    };
    let run = run(|fake| {
        standard(fake, REGION, "app", |_, _| {});
        // One Hops made, one it did not, and a second for the same account.
        fake.role(
            ACCOUNT,
            "app-orders",
            trust("shop", "orders"),
            &[own_policy("app-orders")],
            role_tags(&hops_tags("app-orders", "IRSA", "orders", &[])),
        );
        fake.role(
            ACCOUNT,
            "exporter",
            trust("reports", "exporter.v2"),
            &[aws_policy("AmazonS3ReadOnlyAccess")],
            json!({}),
        );
        fake.role(
            ACCOUNT,
            "exporter-old",
            trust("reports", "exporter.v2"),
            &[],
            json!({}),
        );
        let mut many = trust("shop", "a");
        many["Statement"][0]["Condition"]["StringEquals"] = json!({ format!("{}:aud", issuer(REGION, "app").trim_start_matches("https://")): "sts.amazonaws.com" });
        fake.role(ACCOUNT, "anyone", many, &[own_policy("anyone")], json!({}));
        // Not this cluster's.
        fake.role(
            ACCOUNT,
            "ci",
            irsa_trust(ACCOUNT, "https://token.actions.example", "a", "b"),
            &[],
            json!({}),
        );
    });
    run.clean();
    let (orders, exporter) = (
        irsa_path("app", "shop.orders"),
        irsa_path("app", "reports.exporter.v2"),
    );
    let old = irsa_path("app", "app-reports-exporter-v2-er-old");
    assert_eq!(
        run.paths(),
        [
            cluster_path("app"),
            orders.clone(),
            exporter.clone(),
            old.clone()
        ]
    );
    assert_eq!(run.document(&orders)["metadata"]["name"], "orders");
    assert_eq!(
        run.document(&exporter)["metadata"]["name"],
        "app-reports-exporter-v2"
    );
    assert_eq!(
        run.document(&old)["metadata"]["name"],
        "app-reports-exporter-v2-er-old"
    );
    assert_eq!(
        run.spec(&exporter)["serviceAccount"],
        json!({ "name": "exporter.v2", "namespace": "reports" })
    );
    assert_eq!(
        run.spec(&exporter)["role"]["forProvider"]["managedPolicyArns"],
        json!([aws_policy("AmazonS3ReadOnlyAccess")])
    );
    assert_eq!(
        adopted(run.state("iam:role", "app-orders")),
        ("IRSA/orders", "spec.role")
    );
    assert_eq!(
        adopted(run.state("iam:policy", "app-orders")),
        ("IRSA/orders", "spec.policy")
    );
    assert_eq!(
        adopted(run.state("iam:role", "exporter-old")),
        ("IRSA/app-reports-exporter-v2-er-old", "spec.role")
    );
    let reason = run.misfit("iam:role", "anyone");
    assert!(
        reason.starts_with("it is a role for service accounts of the cluster app, and no manifest imports it: its trust policy does not name one"),
        "{reason}"
    );
    assert!(run
        .misfit("iam:policy", "anyone")
        .contains("no manifest imports either of them"));
    assert!(run.inventory.roles.iter().all(|role| role.name != "ci"));
    all_accounted_for(&run);
}

#[test]
fn a_controller_with_a_pod_identity_leaves_its_role_to_that_import() {
    let run = run(|fake| {
        let policy = karpenter_policy(
            (ACCOUNT, REGION, "app"),
            &queue_arn("app-events"),
            &role_arn(ACCOUNT, "app-node"),
        );
        pod_role(fake, "karpenter-pods", "karpenter-pods", &[]);
        fake.inline_policy(ACCOUNT, "karpenter-pods", "controller", policy);
        let queue = interruptions(fake, "app-events");
        fake.rule(
            (ACCOUNT, REGION, "spot"),
            spot_events(),
            vec![to("q", &queue)],
            &[],
        );
        standard(fake, REGION, "app", |_, parts| {
            parts.associations.push(association(
                "a-1",
                "karpenter",
                "karpenter",
                &role_arn(ACCOUNT, "karpenter-pods"),
            ));
        });
    });
    run.clean();
    assert!(adopted(run.state("iam:role", "karpenter-pods"))
        .0
        .starts_with("PodIdentity/"));
    let karpenter = &run.spec(&cluster_path("app"))["karpenter"];
    assert_eq!(
        (&karpenter["enabled"], &karpenter["irsa"]),
        (&json!(true), &json!({ "enabled": false }))
    );
    assert!(karpenter.get("namespace").is_none());
    // The account has no Spot role: nothing to import.
    assert_eq!(
        karpenter["spotServiceLinkedRole"],
        json!({ "enabled": false })
    );
    assert_eq!(karpenter["interruptionQueue"]["name"], "app-events");
    assert_eq!(
        adopted(run.state("events:rule", "spot")).1,
        "spec.karpenter.interruptionQueue.rules.spot-interruption"
    );
    all_accounted_for(&run);
}

/// A controller role the nested IRSA cannot import: without the cluster's
/// OIDC provider EKSCluster renders none.
#[test]
fn a_controller_role_the_cluster_cannot_import_gets_an_irsa_or_says_why() {
    let with_role = |provider: bool, attached: &[String]| {
        run(|fake| {
            standard(fake, REGION, "app", |_, _| {});
            if provider {
                fake.oidc_provider(
                    ACCOUNT,
                    &issuer(REGION, "app"),
                    (&["sts.amazonaws.com"], &[THUMBPRINT]),
                    &[],
                );
            }
            fake.role(
                ACCOUNT,
                "controller",
                irsa_trust(ACCOUNT, &issuer(REGION, "app"), "ops", "karpenter"),
                attached,
                json!({}),
            );
        })
    };
    let alone = with_role(false, &[own_policy("controller")]);
    alone.clean();
    assert_eq!(
        adopted(alone.state("iam:role", "controller")).0,
        "IRSA/app-karpenter-controller"
    );
    assert_eq!(
        alone.paths(),
        [
            cluster_path("app"),
            irsa_path("app", "karpenter-controller")
        ]
    );
    assert_eq!(
        alone.spec(&cluster_path("app"))["karpenter"],
        json!({ "enabled": false })
    );

    // Both of two: one nested, one by itself.
    let two = run(|fake| {
        standard(fake, REGION, "app", |_, _| {});
        controller(fake, "app");
        interruptions(fake, "app");
        fake.role(
            ACCOUNT,
            "canary",
            irsa_trust(ACCOUNT, &issuer(REGION, "app"), "canary", "karpenter"),
            &[own_policy("canary")],
            json!({}),
        );
    });
    two.clean();
    assert_eq!(
        adopted(two.state("iam:role", "app-karpenter")).0,
        "EKSCluster/app"
    );
    assert_eq!(
        adopted(two.state("iam:role", "canary")).0,
        "IRSA/app-karpenter-controller"
    );
    all_accounted_for(&two);

    // The nested one always renders a policy, and this role has none.
    let managed = with_role(true, &[aws_policy("AmazonEC2FullAccess")]);
    managed.clean();
    assert_eq!(
        adopted(managed.state("iam:role", "controller")).0,
        "IRSA/app-karpenter-controller"
    );
    assert_eq!(
        managed.spec(&irsa_path("app", "karpenter-controller"))["policy"],
        json!({ "enabled": false })
    );
    all_accounted_for(&managed);

    let odd = run(|fake| {
        standard(fake, REGION, "app", |_, _| {});
        fake.role(
            ACCOUNT,
            "2024",
            irsa_trust(ACCOUNT, &issuer(REGION, "app"), "ops", "karpenter"),
            &[],
            json!({}),
        );
    });
    odd.clean();
    assert!(odd
        .misfit("iam:role", "2024")
        .starts_with("it is the role of Karpenter's service account in the cluster app, and no manifest imports it: its name reads as a number"));
    all_accounted_for(&odd);
}

#[test]
fn a_queue_states_what_the_provider_would_plan_otherwise_and_no_more() {
    let import_of = |attributes: Value| {
        let run = run(|fake| {
            standard(fake, REGION, "app", |_, _| {});
            controller(fake, "app");
            fake.queue((ACCOUNT, REGION, "app"), attributes, json!({}));
        });
        run.clean();
        all_accounted_for(&run);
        run.spec(&cluster_path("app"))["karpenter"]["interruptionQueue"].clone()
    };
    // A queue made with SQS's defaults: the package's retention is another.
    let plain = import_of(json!({}));
    assert_eq!(
        plain["forProvider"],
        json!({ "messageRetentionSeconds": 345600, "tags": {} })
    );
    assert_eq!(plain["policy"], json!({ "enabled": false }));
    assert_eq!(
        plain["rules"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(name, rule)| (name.as_str(), &rule["enabled"]))
            .collect::<Vec<_>>(),
        NAMES.map(|name| (name, &json!(false)))
    );

    let other = import_of(json!({
        "DelaySeconds": "5",
        "VisibilityTimeout": "0",
        "ReceiveMessageWaitTimeSeconds": "20",
        "MaximumMessageSize": "1024",
        "KmsMasterKeyId": "alias/aws/sqs",
        "SqsManagedSseEnabled": "false",
    }));
    assert_eq!(
        other["forProvider"],
        json!({
            "messageRetentionSeconds": 345600,
            "delaySeconds": 5,
            "visibilityTimeoutSeconds": 0,
            "receiveWaitTimeSeconds": 20,
            "maxMessageSize": 1024,
            "kmsMasterKeyId": "alias/aws/sqs",
            "tags": {},
        })
    );
}

#[test]
fn a_queue_that_cannot_be_imported_is_a_misfit_with_its_rules() {
    let sqs = |operation: &str| {
        AwsCall::new("sqs", operation)
            .account(ACCOUNT)
            .region(REGION)
    };
    let url = format!("https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/app");
    let build = |fake: &mut Fake| {
        standard(fake, REGION, "app", |_, _| {});
        controller(fake, "app");
        let queue = interruptions(fake, "app");
        fake.rule(
            (ACCOUNT, REGION, "spot"),
            spot_events(),
            vec![to("q", &queue)],
            &[],
        );
    };
    for call in [
        sqs("get-queue-url").arg("--queue-name", "app"),
        sqs("get-queue-attributes")
            .arg("--queue-url", &url)
            .arg("--attribute-names", "All"),
        sqs("list-queue-tags").arg("--queue-url", &url),
    ] {
        let denied = run_with(build, |aws| aws.fail(call, "AccessDenied", "no"));
        assert_eq!(denied.unread.len(), 1);
        let reason = denied.misfit("sqs:queue", "app");
        assert!(reason.contains("Karpenter in the cluster app"), "{reason}");
        assert!(reason.contains("could not be read"), "{reason}");
        assert!(denied
            .misfit("events:rule", "spot")
            .contains("the queue it sends to is not imported either"));
        // The rest of Karpenter is what it was.
        let karpenter = &denied.spec(&cluster_path("app"))["karpenter"];
        assert_eq!(karpenter["interruptionQueue"], json!({ "enabled": false }));
        assert_eq!(
            adopted(denied.state("iam:role", "app-karpenter")).0,
            "EKSCluster/app"
        );
        all_accounted_for(&denied);
    }

    // A policy may name a queue that is no more.
    let gone = run_with(build, |aws| {
        aws.fail(
            sqs("get-queue-url").arg("--queue-name", "app"),
            "AWS.SimpleQueueService.NonExistentQueue",
            "no such queue",
        );
    });
    assert_eq!(gone.count("sqs:queue"), 0);
    assert!(gone.inventory.gone.contains(&queue_arn("app")));
    assert_eq!(
        gone.spec(&cluster_path("app"))["karpenter"]["interruptionQueue"],
        json!({ "enabled": false })
    );

    // One in another region: Karpenter reads only its own, so it is not asked for.
    let elsewhere = format!("arn:aws:sqs:{OTHER_REGION}:{ACCOUNT}:app");
    let far = run(|fake| {
        standard(fake, REGION, "app", |_, _| {});
        controller(fake, "app");
        fake.policy(
            ACCOUNT,
            "app-karpenter",
            karpenter_policy((ACCOUNT, REGION, "app"), &elsewhere, "*"),
            &[],
        );
    });
    far.clean();
    assert!(far
        .misfit("sqs:queue", &elsewhere)
        .contains("Karpenter in the cluster app"));
    all_accounted_for(&far);
}

/// One cluster has one interruption queue in EKSCluster, and one queue has
/// one manifest.
#[test]
fn a_second_queue_and_a_second_cluster_say_who_has_it() {
    let two_queues = run(|fake| {
        standard(fake, REGION, "app", |_, _| {});
        controller(fake, "app");
        let statements = json!([{ "Effect": "Allow", "Action": "sqs:ReceiveMessage", "Resource": [queue_arn("aaa"), queue_arn("app")] }]);
        fake.policy(
            ACCOUNT,
            "app-karpenter",
            json!({ "Version": "2012-10-17", "Statement": statements }),
            &[],
        );
        let (other, own) = (interruptions(fake, "aaa"), interruptions(fake, "app"));
        fake.rule(
            (ACCOUNT, REGION, "both"),
            spot_events(),
            vec![to("aaa", &other), to("app", &own)],
            &[],
        );
        fake.rule(
            (ACCOUNT, REGION, "other"),
            spot_events(),
            vec![to("aaa", &other)],
            &[],
        );
    });
    two_queues.clean();
    // The one Hops would name, whatever sorts first.
    assert_eq!(
        adopted(two_queues.state("sqs:queue", "app")).0,
        "EKSCluster/app"
    );
    assert!(two_queues
        .misfit("sqs:queue", "aaa")
        .contains("EKSCluster renders one interruption queue, and that is app"));
    adopted(two_queues.state("events:rule", "both"));
    assert!(two_queues
        .misfit("events:rule", "other")
        .contains("the queue it sends to is not imported either"));
    // Where the rule sends besides is a target nothing imports.
    let reason = two_queues.misfit("events:target", "default/both/aaa");
    assert!(reason.starts_with(&format!("it sends the events of the rule both to {}, and EKSCluster renders one target for a rule", queue_arn("aaa"))), "{reason}");
    // One of a rule that is not imported is that rule's.
    assert_eq!(two_queues.count("events:target"), 1);
    let rules = &two_queues.spec(&cluster_path("app"))["karpenter"]["interruptionQueue"]["rules"];
    assert_eq!(
        rules["spot-interruption"]["target"]["forProvider"],
        json!({ "targetId": "app" })
    );
    all_accounted_for(&two_queues);

    let two_clusters = run(|fake| {
        standard(fake, REGION, "app", |_, _| {});
        standard(fake, REGION, "web", |_, _| {});
        controller(fake, "app");
        let issuer = issuer(REGION, "web");
        fake.oidc_provider(
            ACCOUNT,
            &issuer,
            (&["sts.amazonaws.com"], &[THUMBPRINT]),
            &[],
        );
        fake.role(
            ACCOUNT,
            "web-karpenter",
            irsa_trust(ACCOUNT, &issuer, "ops", "karpenter"),
            &[own_policy("web-karpenter")],
            json!({}),
        );
        fake.policy(
            ACCOUNT,
            "web-karpenter",
            karpenter_policy(
                (ACCOUNT, REGION, "web"),
                &queue_arn("app"),
                &role_arn(ACCOUNT, "web-node"),
            ),
            &[],
        );
        interruptions(fake, "app");
        spot_role(fake, ACCOUNT);
    });
    two_clusters.clean();
    for (kind, name) in [
        ("sqs:queue", "app"),
        ("iam:role", "AWSServiceRoleForEC2Spot"),
    ] {
        assert_eq!(
            adopted(two_clusters.state(kind, name)).0,
            "EKSCluster/app",
            "{name}"
        );
        assert_eq!(two_clusters.count("sqs:queue"), 1);
    }
    let web = &two_clusters.spec(&cluster_path("web"))["karpenter"];
    let off = json!({ "enabled": false });
    assert_eq!(
        (&web["interruptionQueue"], &web["spotServiceLinkedRole"]),
        (&off, &off)
    );
    assert_eq!(
        adopted(two_clusters.state("iam:role", "web-karpenter")).0,
        "EKSCluster/web"
    );
    all_accounted_for(&two_clusters);
}

#[test]
fn a_rule_is_known_by_its_event_pattern_and_stated_as_it_is() {
    let run = run(|fake| {
        standard(fake, REGION, "app", |_, _| {});
        controller(fake, "app");
        let queue = interruptions(fake, "app");
        let mut rule = |name: &str, extra: Value, targets: Vec<Value>| {
            fake.rule(
                (ACCOUNT, REGION, name),
                extra,
                targets,
                &[("team".to_string(), "core".to_string())],
            );
        };
        // The keys in another order are the same pattern.
        let mut spot = json!({ "EventPattern": "{\"detail-type\":[\"EC2 Spot Instance Interruption Warning\"],\"source\":[\"aws.ec2\"]}" });
        spot["State"] = json!("DISABLED");
        spot["Description"] = json!("off: \"yes\"");
        rule("Alpha.Rule_1", spot, vec![to("q", &queue)]);
        // A second of the same, one of another shape, and one on a schedule.
        rule(
            "beta",
            spot_events(),
            vec![
                to("q", &queue),
                to("log", "arn:aws:logs:us-west-2:123456789012:log-group:x"),
            ],
        );
        rule(
            "rebalance",
            pattern("custom", "EC2 Instance Rebalance Recommendation"),
            vec![to("q", &queue)],
        );
        let mut target = to("q", &queue);
        target["Input"] = json!("{\"kind\":\"tick\"}");
        target["RoleArn"] = json!(role_arn(ACCOUNT, "events"));
        rule(
            "tick",
            json!({ "ScheduleExpression": "rate(1 hour)", "RoleArn": role_arn(ACCOUNT, "events") }),
            vec![target],
        );
    });
    run.clean();
    let rules = run.spec(&cluster_path("app"))["karpenter"]["interruptionQueue"]["rules"]
        .as_object()
        .unwrap();
    let on: Vec<(&str, &Value)> = rules
        .iter()
        .filter(|(_, rule)| rule.get("externalName").is_some())
        .map(|(name, rule)| (name.as_str(), &rule["externalName"]))
        .collect();
    // A name of the composition's is never given to a rule that is not that one.
    let own = on
        .iter()
        .find(|(_, name)| **name == json!("rebalance"))
        .unwrap()
        .0;
    assert_ne!(own, "rebalance");
    assert_eq!(rules["rebalance"], json!({ "enabled": false }));
    assert_eq!(on.len(), 4);
    assert_eq!(
        rules["spot-interruption"],
        json!({
            "externalName": "Alpha.Rule_1",
            "forProvider": {
                "eventPattern": "{\"detail-type\":[\"EC2 Spot Instance Interruption Warning\"],\"source\":[\"aws.ec2\"]}",
                "description": "off: \"yes\"",
                "state": "DISABLED",
                "tags": { "team": "core" },
            },
            "target": { "forProvider": { "targetId": "q" } },
        })
    );
    assert_eq!(
        rules["tick"],
        json!({
            "externalName": "tick",
            "forProvider": { "scheduleExpression": "rate(1 hour)", "roleArn": role_arn(ACCOUNT, "events"), "tags": { "team": "core" } },
            "target": { "forProvider": { "targetId": "q", "input": "{\"kind\":\"tick\"}", "roleArn": role_arn(ACCOUNT, "events") } },
        })
    );
    // The role events are sent with is in use, and no manifest has one for it.
    assert!(run
        .misfit("iam:role", "events")
        .contains("the rule states it by ARN, and no Hops package renders a role for a rule"));
    all_accounted_for(&run);

    let events = |operation: &str| {
        AwsCall::new("events", operation)
            .account(ACCOUNT)
            .region(REGION)
    };
    let arn = format!("arn:aws:events:{REGION}:{ACCOUNT}:rule/spot");
    for call in [
        events("describe-rule").arg("--name", "spot"),
        events("list-targets-by-rule").arg("--rule", "spot"),
        events("list-tags-for-resource").arg("--resource-arn", &arn),
    ] {
        let denied = run_with(
            |fake| {
                standard(fake, REGION, "app", |_, _| {});
                controller(fake, "app");
                let queue = interruptions(fake, "app");
                fake.rule(
                    (ACCOUNT, REGION, "spot"),
                    spot_events(),
                    vec![to("q", &queue)],
                    &[],
                );
            },
            |aws| aws.fail(call, "AccessDeniedException", "no"),
        );
        assert_eq!(denied.unread.len(), 1);
        assert_eq!(
            denied.misfit("events:rule", "spot"),
            "the rule, its targets or its tags could not be read"
        );
        adopted(denied.state("sqs:queue", "app"));
        all_accounted_for(&denied);
    }
}

/// What a queue names is in use too: its key, and where its messages go that
/// it could not deliver.
#[test]
fn the_key_and_the_dead_letter_queue_of_a_queue_are_in_the_ledger() {
    let key = format!("arn:aws:kms:{REGION}:{ACCOUNT}:key/{KEY_ID}");
    let failed = queue_arn("failed");
    let run = run(|fake| {
        standard(fake, REGION, "app", |_, _| {});
        controller(fake, "app");
        let redrive = json!({ "deadLetterTargetArn": failed, "maxReceiveCount": 3 });
        fake.queue(
            (ACCOUNT, REGION, "app"),
            json!({ "KmsMasterKeyId": KEY_ID, "RedrivePolicy": redrive.to_string() }),
            json!({}),
        );
    });
    run.clean();
    adopted(run.state("sqs:queue", "app"));
    assert_eq!(
        run.spec(&cluster_path("app"))["karpenter"]["interruptionQueue"]["forProvider"]
            ["kmsMasterKeyId"],
        KEY_ID
    );
    assert!(run
        .misfit("kms:key", &key)
        .contains("no Hops package renders a key for a queue"));
    assert!(run
        .misfit("sqs:queue", "failed")
        .contains("it takes the messages that queue could not deliver"));
    all_accounted_for(&run);
}

/// The nodes Karpenter starts need no access entry the scan can see.
#[test]
fn the_role_of_karpenters_nodes_is_the_clusters_before_a_node_groups() {
    let node_group = |parts: &mut Parts| {
        parts.nodegroups = vec![nodegroup(
            "main",
            &role_arn(ACCOUNT, "app-group"),
            "ON_DEMAND",
        )]
    };
    let build = |fake: &mut Fake, change: &dyn Fn(&mut Value, &mut Parts)| {
        controller(fake, "app");
        interruptions(fake, "app");
        let nodes = role_arn(ACCOUNT, "karpenter-nodes");
        fake.policy(
            ACCOUNT,
            "app-karpenter",
            karpenter_policy((ACCOUNT, REGION, "app"), &queue_arn("app"), &nodes),
            &[],
        );
        for name in ["karpenter-nodes", "app-group"] {
            fake.role(
                ACCOUNT,
                name,
                node_trust(),
                &standard_node_policies(),
                json!({}),
            );
        }
        standard(fake, REGION, "app", |cluster, parts| {
            parts.entries.clear();
            node_group(parts);
            change(cluster, parts);
        });
    };
    // Mapped in the aws-auth ConfigMap, where the scan does not look.
    let config_map = run(|fake| {
        build(fake, &|cluster, _| {
            cluster["accessConfig"]["authenticationMode"] = json!("API_AND_CONFIG_MAP")
        })
    });
    config_map.clean();
    assert_eq!(
        adopted(config_map.state("iam:role", "karpenter-nodes")),
        ("EKSCluster/app", "spec.iam.nodeRole")
    );
    assert_eq!(
        config_map.spec(&cluster_path("app"))["iam"]["nodeRole"]["accessEntry"],
        json!({ "enabled": false })
    );
    assert!(adopted(config_map.state("iam:role", "app-group"))
        .0
        .starts_with("EKSNodeGroup/"));
    all_accounted_for(&config_map);

    // With entries for both, the one that nothing else can import.
    let entries = run(|fake| {
        build(fake, &|_, parts| {
            parts.entries = ["app-group", "karpenter-nodes"]
                .map(|name| entry(&role_arn(ACCOUNT, name), "EC2_LINUX", &[], &[]))
                .to_vec();
        })
    });
    entries.clean();
    assert_eq!(
        adopted(entries.state("iam:role", "karpenter-nodes")),
        ("EKSCluster/app", "spec.iam.nodeRole")
    );
    assert!(adopted(entries.state("iam:role", "app-group"))
        .0
        .starts_with("EKSNodeGroup/"));
    all_accounted_for(&entries);

    // One that does not fit is a misfit, and the node group's is the cluster's.
    let bare = run(|fake| {
        build(fake, &|cluster, _| {
            cluster["accessConfig"]["authenticationMode"] = json!("API_AND_CONFIG_MAP")
        });
        fake.role(ACCOUNT, "karpenter-nodes", node_trust(), &[], json!({}));
    });
    bare.clean();
    assert!(bare
        .misfit("iam:role", "karpenter-nodes")
        .contains("AmazonEKSWorkerNodePolicy"));
    assert_eq!(
        adopted(bare.state("iam:role", "app-group")),
        ("EKSCluster/app", "spec.iam.nodeRole")
    );
    all_accounted_for(&bare);
}

/// Karpenter installed next to Auto Mode, and one in a cluster that does not
/// fit: nothing of it is dropped.
#[test]
fn karpenter_of_a_cluster_that_cannot_import_it_is_still_in_the_ledger() {
    let auto_mode = run(|fake| {
        auto(fake, REGION, "app", |_, _| {});
        controller(fake, "app");
        let queue = interruptions(fake, "app");
        fake.rule(
            (ACCOUNT, REGION, "spot"),
            spot_events(),
            vec![to("q", &queue)],
            &[],
        );
        spot_role(fake, ACCOUNT);
    });
    auto_mode.clean();
    assert_eq!(
        adopted(auto_mode.state("iam:role", "app-karpenter")).0,
        "IRSA/app-karpenter-controller"
    );
    assert!(auto_mode
        .misfit("sqs:queue", "app")
        .contains("AutoEKSCluster renders no interruption queue"));
    auto_mode.misfit("events:rule", "spot");
    let spot = reason(auto_mode.state("iam:role", "AWSServiceRoleForEC2Spot"));
    assert!(spot.contains("service-linked role"), "{spot}");
    assert!(matches!(
        auto_mode.state("iam:role", "AWSServiceRoleForEC2Spot"),
        Disposition::OutOfScope { .. }
    ));
    all_accounted_for(&auto_mode);

    let unfit = run(|fake| {
        standard(fake, REGION, "app", |_, _| {});
        fake.role(ACCOUNT, "app-controlplane", cluster_trust(), &[], json!({}));
        controller(fake, "app");
        let queue = interruptions(fake, "app");
        fake.rule(
            (ACCOUNT, REGION, "spot"),
            spot_events(),
            vec![to("q", &queue)],
            &[],
        );
    });
    unfit.clean();
    unfit.misfit("eks:cluster", "app");
    assert!(unfit
        .misfit("sqs:queue", "app")
        .contains("its cluster app does not fit EKSCluster"));
    unfit.misfit("events:rule", "spot");
    all_accounted_for(&unfit);

    // One that is being deleted: nobody uses it any more.
    let going = run(|fake| {
        standard(fake, REGION, "app", |cluster, _| {
            cluster["status"] = json!("DELETING")
        });
        controller(fake, "app");
        let queue = interruptions(fake, "app");
        fake.rule(
            (ACCOUNT, REGION, "spot"),
            spot_events(),
            vec![to("q", &queue)],
            &[],
        );
    });
    going.clean();
    assert_eq!(
        going.out.ledger.counts().1,
        0,
        "{:?}",
        going.out.ledger.entries
    );
    all_accounted_for(&going);
}

/// An account whose roles cannot be listed: Karpenter is not found, which
/// the failed read says, and the cluster is imported as before.
#[test]
fn an_unread_list_of_roles_is_reported_and_hides_only_karpenter() {
    let run = run_with(
        |fake| {
            standard(fake, REGION, "app", |_, _| {});
            controller(fake, "app");
            interruptions(fake, "app");
        },
        |aws| {
            aws.fail(
                AwsCall::new("iam", "list-roles").account(ACCOUNT),
                "AccessDenied",
                "no",
            )
        },
    );
    assert_eq!(run.unread.len(), 1);
    assert!(
        run.unread[0].call.starts_with("iam list-roles"),
        "{}",
        run.unread[0].call
    );
    adopted(run.state("eks:cluster", "app"));
    assert_eq!((run.count("sqs:queue"), run.count("events:rule")), (0, 0));
}

/// Every role, key, queue, rule, launch template and customer managed policy
/// that the inventory names has one ledger entry, and so has every Fargate
/// profile.
#[track_caller]
fn all_accounted_for(run: &Run) {
    let ids: Vec<(&str, &str)> = run
        .out
        .ledger
        .entries
        .iter()
        .map(|entry| (entry.resource.kind.as_str(), entry.resource.id.as_str()))
        .collect();
    let mut named: Vec<(&str, String)> = Vec::new();
    for cluster in &run.inventory.clusters {
        named.extend(
            run.inventory
                .references(cluster)
                .into_iter()
                .map(|one| (one.kind, one.id.to_string())),
        );
        named.extend(
            cluster
                .fargate_profiles
                .iter()
                .map(|profile| ("eks:fargate-profile", profile.arn.clone())),
        );
    }
    for role in &run.inventory.roles {
        let boundary = role.permissions_boundary.iter();
        let own = role
            .attached_policies
            .iter()
            .flatten()
            .chain(boundary)
            .filter(|arn| !arn.contains(":iam::aws:"));
        named.extend(own.map(|arn| ("iam:policy", arn.clone())));
    }
    assert!(!named.is_empty());
    for (kind, id) in named {
        let entries = ids
            .iter()
            .filter(|(entry, of)| *entry == kind && *of == id)
            .count();
        let expected = if run.inventory.gone.contains(&id) {
            0
        } else {
            1
        };
        assert_eq!(entries, expected, "{kind} {id}");
    }
}

#[test]
fn everything_a_cluster_names_is_in_the_ledger_once() {
    let mut aws = synth::acme();
    demo_with_edge_cases(&mut aws);
    for run in [demo_run(), demo_run_on(&aws)] {
        run.clean();
        assert!(run.inventory.gone.is_empty());
        all_accounted_for(&run);
    }

    // The ones that are out of an import's reach.
    let run = demo_run();
    let reason_of = |kind: &str, name: &str| run.misfit(kind, name).to_string();
    assert_eq!(
        reason_of("ec2:launch-template", "lt-0d3v9pu0000000001"),
        "the node group dev/gpu refers to it, and no manifest imports it: the scan does not read launch templates, and EKSNodeGroup states the one a node group uses by id"
    );
    assert_eq!(
        reason_of("iam:role", "lab-admin"),
        "an access entry of the cluster lab refers to it, and no manifest imports it: it only has access to the cluster, and no Hops package renders such a role"
    );
    assert_eq!(
        reason_of("iam:role", "orders-reader"),
        "the pod identity association storefront/storefront/checkout refers to it, and no manifest imports it: the association's own role assumes it in turn, and PodIdentity only states its ARN"
    );
    assert!(reason_of("iam:role", "data-vpc-cni")
        .starts_with("the add-on data/vpc-cni refers to it, and no manifest imports it: it has the role through a pod identity association that it creates and removes itself"));
    assert_eq!(
        reason_of("kms:key", "arn:aws:kms:eu-west-1:555555555555:key/0b9a8c7d-6e5f-4d3c-8b2a-1f0e9d8c7b6a"),
        "the cluster lab encrypts its secrets with it and states it by ARN, without importing it: it is a key of another account or region"
    );
    // Identity Center's, with the permission set.
    match run.state(
        "iam:role",
        "AWSReservedSSO_AdministratorAccess_1f2e3d4c5b6a7980",
    ) {
        Disposition::OutOfScope { reason } => {
            assert!(reason.contains("from a permission set"), "{reason}")
        }
        other => panic!("expected out of scope, found {other:?}"),
    }
}

#[test]
fn what_cannot_be_read_is_counted_and_what_is_gone_is_not() {
    let key = format!("arn:aws:kms:{REGION}:{ACCOUNT}:key/{KEY_ID}");
    let build = |fake: &mut Fake| {
        standard(fake, REGION, "app", |cluster, parts| {
            encrypt(
                cluster,
                &format!("arn:aws:kms:{REGION}:{ACCOUNT}:key/{KEY_ID}"),
            );
            parts.addons.push(cni_with(&role_arn(ACCOUNT, "cni")));
            parts
                .nodegroups
                .push(nodegroup("ng", &role_arn(ACCOUNT, "ng"), "ON_DEMAND"));
        });
    };
    let reads = || {
        let describe = AwsCall::new("kms", "describe-key")
            .account(ACCOUNT)
            .region(REGION)
            .arg(
                "--key-id",
                &format!("arn:aws:kms:{REGION}:{ACCOUNT}:key/{KEY_ID}"),
            );
        [
            iam_call("get-role", "cni"),
            iam_call("get-role", "ng"),
            describe,
        ]
    };
    let denied = run_with(build, |aws| {
        for read in reads() {
            aws.fail(read, "AccessDeniedException", "no");
        }
    });
    assert_eq!(denied.unread.len(), 3);
    all_accounted_for(&denied);
    assert_eq!(
        denied.misfit("iam:role", "cni"),
        "the add-on app/vpc-cni refers to it, and no manifest imports it: it could not be read, or belongs to another account"
    );
    assert!(denied
        .misfit("iam:role", "ng")
        .starts_with("the node group app/ng refers to it"));
    assert!(denied
        .misfit("kms:key", &key)
        .ends_with("it could not be read"));

    let gone = run_with(build, |aws| {
        let [cni, ng, key] = reads();
        aws.fail(cni, "NoSuchEntity", "no");
        aws.fail(ng, "NoSuchEntity", "no");
        aws.fail(key, "NotFoundException", "no");
    });
    // Still told: the cluster names what is not there.
    assert_eq!(gone.unread.len(), 3);
    assert_eq!(gone.inventory.gone.len(), 3);
    all_accounted_for(&gone);
    assert_eq!((gone.count("iam:role"), gone.count("kms:key")), (2, 0));
}

#[test]
fn what_a_running_cluster_shares_with_a_stopped_one_is_in_use() {
    let read = run(|fake| {
        // The first in order is on its way out, and names most the other
        // has, and one role of its own.
        let admins = entry(&role_arn(ACCOUNT, "zadmins"), "STANDARD", &[], &[]);
        standard(fake, REGION, "aaa", |cluster, parts| {
            cluster["status"] = json!("DELETING");
            cluster["roleArn"] = json!(role_arn(ACCOUNT, "app-controlplane"));
            parts.addons.push(cni_with(&role_arn(ACCOUNT, "cni")));
            let mut dns = addon("coredns", "v1");
            dns["serviceAccountRoleArn"] = json!(role_arn(ACCOUNT, "aaa-dns"));
            parts.addons.push(dns);
            parts.entries.push(admins.clone());
        });
        standard(fake, REGION, "app", |_, parts| {
            parts.addons.push(cni_with(&role_arn(ACCOUNT, "cni")));
            parts.entries.push(admins);
        });
        fake.role(
            ACCOUNT,
            "cni",
            cni_trust(),
            &[own_policy("cni-metrics")],
            json!({}),
        );
        let dns = irsa_trust(ACCOUNT, &issuer(REGION, "aaa"), "kube-system", "coredns");
        fake.role(ACCOUNT, "aaa-dns", dns, &[own_policy("shared")], json!({}));
        fake.role(
            ACCOUNT,
            "zadmins",
            node_trust(),
            &[own_policy("shared")],
            json!({}),
        );
        // Nodes of a group that failed to start, with a role of their own.
        standard(fake, OTHER_REGION, "late", |_, parts| {
            let mut failed = nodegroup("ng", &role_arn(ACCOUNT, "ng"), "ON_DEMAND");
            failed["status"] = json!("CREATE_FAILED");
            failed["launchTemplate"] = json!({ "id": "lt-1", "name": "ng", "version": "1" });
            parts.nodegroups.push(failed);
        });
        fake.role(
            ACCOUNT,
            "ng",
            node_trust(),
            &[own_policy("ng-logs")],
            json!({}),
        );
    });
    read.clean();
    all_accounted_for(&read);
    assert_eq!(
        adopted(read.state("iam:role", "app-controlplane")).0,
        "EKSCluster/app"
    );
    assert_eq!(adopted(read.state("iam:role", "cni")).0, "IRSA/app-vpc-cni");
    // Nothing imports these, but they are in use all the same.
    assert!(read
        .misfit("iam:role", "zadmins")
        .starts_with("an access entry of the cluster app refers to it"));
    assert_eq!(
        read.misfit("iam:policy", "shared"),
        "it is attached to the role zadmins, and no manifest imports either of them"
    );
    // The stopped cluster's alone, and the failed node group's.
    for (kind, name, because) in [
        ("iam:role", "aaa-node", "its cluster aaa is not running"),
        ("iam:role", "aaa-dns", "its cluster aaa is not running"),
        (
            "iam:role",
            "ng",
            "the node group late/ng that uses it is not running",
        ),
        (
            "ec2:launch-template",
            "lt-1",
            "the node group late/ng that uses it is not running",
        ),
        (
            "iam:policy",
            "ng-logs",
            "it is attached to the role ng, which is out of scope too",
        ),
    ] {
        match read.state(kind, name) {
            Disposition::OutOfScope { reason } => assert_eq!(reason, because),
            other => panic!("{kind} {name} should be out of scope, found {other:?}"),
        }
    }
}

#[test]
fn what_is_outside_the_organization_is_out_of_scope() {
    let theirs = format!("arn:aws:kms:{REGION}:000000000009:key/{KEY_ID}");
    let run = run(|fake| standard(fake, REGION, "app", |cluster, _| encrypt(cluster, &theirs)));
    run.clean();
    // Without the organization's accounts nobody can tell.
    assert!(run
        .misfit("kms:key", &theirs)
        .contains("it is a key of another account or region"));

    let map_in = |accounts: &[&str]| {
        let accounts = accounts.iter().map(|id| domains::organization::Account {
            id: id.to_string(),
            ..Default::default()
        });
        let mut inventory = domains::Inventory::default();
        inventory.organization.accounts = accounts.collect();
        inventory.eks =
            serde_json::from_value(serde_json::to_value(&run.inventory).unwrap()).unwrap();
        let mut out = MapCtx::new("acme", "default", "default");
        map(&inventory, &mut out);
        entry_of(&out.ledger.entries, "kms:key", &theirs).clone()
    };
    assert!(matches!(
        map_in(&[ACCOUNT, "000000000009"]),
        Disposition::Misfit { .. }
    ));
    match map_in(&[ACCOUNT]) {
        Disposition::OutOfScope { reason } => assert_eq!(
            reason,
            "the cluster app refers to it, but it is in the account 000000000009, which is not in the organization"
        ),
        other => panic!("expected out of scope, found {other:?}"),
    }
}

/// The provider removes a service account role that is not stated, and the
/// add-on then has the node role's permissions.
#[test]
fn every_addon_states_its_service_account_role() {
    let arn = |addon: &str| role_arn(ACCOUNT, &format!("irsa-{addon}"));
    for (key, name) in [
        ("vpcCni", "vpc-cni"),
        ("coredns", "coredns"),
        ("kubeProxy", "kube-proxy"),
        ("podIdentityAgent", "eks-pod-identity-agent"),
        ("ebsCsi", "aws-ebs-csi-driver"),
        ("additional", "metrics-server"),
    ] {
        let with_role = |role: Option<String>| {
            let run = run_with(
                |fake| {
                    standard(fake, REGION, "app", |_, parts| {
                        let mut one = addon(name, "v1");
                        if let Some(role) = role {
                            one["serviceAccountRoleArn"] = json!(role);
                        }
                        parts.addons = vec![one];
                    })
                },
                |_| {},
            );
            let setting = &run.spec(&cluster_path("app"))["addons"][key];
            let setting = if key == "additional" {
                &setting[0]
            } else {
                setting
            };
            setting["forProvider"].clone()
        };
        assert_eq!(
            with_role(Some(arn(name)))["serviceAccountRoleArn"],
            arn(name),
            "{name}"
        );
        // Without one, the field is not written.
        for none in [None, Some(String::new())] {
            assert!(
                with_role(none).get("serviceAccountRoleArn").is_none(),
                "{name}"
            );
        }
    }
}

#[test]
fn node_groups_the_package_cannot_express_are_misfits() {
    let cases: Vec<(&str, fn(&mut Value))> = vec![
        (
            "launch template whose id and name could not be read",
            |group| group["launchTemplate"] = json!({}),
        ),
        ("capacity type could not be read", |group| {
            group.as_object_mut().unwrap().remove("capacityType");
        }),
        ("scaling configuration could not be read", |group| {
            group.as_object_mut().unwrap().remove("scalingConfig");
        }),
        ("maximum size is 0", |group| {
            group["scalingConfig"] = json!({ "minSize": 0, "maxSize": 0, "desiredSize": 0 })
        }),
        ("subnets or node role could not be read", |group| {
            group["subnets"] = json!([])
        }),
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
        assert!(
            reason.contains(fragment),
            "{fragment:?} missing from {reason:?}"
        );
        assert_eq!(run.paths(), [cluster_path("app")]);
    }

    // Known by name alone, a launch template is referred to by name.
    let by_name = run(|fake| {
        standard(fake, REGION, "app", |_, parts| {
            let mut group = hops_nodegroup("ng", "app-ng", "app-node");
            group["launchTemplate"] = json!({ "name": "my-template", "version": "1" });
            parts.nodegroups.push(group);
        })
    });
    by_name.clean();
    let path = format!("clusters/{ACCOUNT}/{REGION}/app/node-groups/ng.yaml");
    assert_eq!(
        by_name.spec(&path)["nodeGroup"]["forProvider"]["launchTemplate"],
        json!({ "name": "my-template", "version": "1" })
    );

    // A name the template would write as a number.
    let numbered = run(|fake| {
        standard(fake, REGION, "app", |_, parts| {
            parts
                .nodegroups
                .push(hops_nodegroup("2024", "app-ng", "app-node"))
        })
    });
    numbered.clean();
    let reason = numbered.misfit("eks:nodegroup", "app/2024");
    assert!(
        reason.contains("eks-node-group functions/render/300-node-group.yaml.gotmpl:18"),
        "{reason}"
    );

    let creating = run(|fake| {
        standard(fake, REGION, "app", |_, parts| {
            let mut group = hops_nodegroup("ng", "app-ng", "app-node");
            group["status"] = json!("CREATING");
            parts.nodegroups.push(group);
        })
    });
    assert!(matches!(
        creating.state("eks:nodegroup", "app/ng"),
        Disposition::OutOfScope { .. }
    ));
}

/// The template writes `nodeGroup.updateConfig` from a spec that has no
/// update strategy, and no warm pool at all.
#[test]
fn a_node_group_states_its_update_strategy_and_warm_pool() {
    let run = run(|fake| {
        standard(fake, REGION, "app", |_, parts| {
            let group = |name: &str, update: Value, pool: Value| {
                let mut group = hops_nodegroup(name, &format!("app-{name}"), "app-node");
                group["updateConfig"] = update;
                group["warmPoolConfig"] = pool;
                group
            };
            parts.nodegroups = vec![
                group(
                    "minimal",
                    json!({ "maxUnavailablePercentage": 50, "updateStrategy": "MINIMAL" }),
                    Value::Null,
                ),
                group("empty", json!({}), Value::Null),
                group(
                    "cold",
                    json!({ "maxUnavailable": 2 }),
                    json!({ "enabled": false }),
                ),
                group(
                    "warm",
                    json!({ "maxUnavailable": 2 }),
                    json!({ "enabled": true, "minSize": 0, "poolState": "HIBERNATED" }),
                ),
            ];
        })
    });
    run.clean();
    let group = |name: &str| {
        &run.spec(&format!(
            "clusters/{ACCOUNT}/{REGION}/app/node-groups/{name}.yaml"
        ))["nodeGroup"]
    };
    let minimal = group("minimal");
    assert_eq!(
        minimal["forProvider"]["updateConfig"],
        json!({ "maxUnavailablePercentage": 50, "updateStrategy": "MINIMAL" })
    );
    // Said once: the spec's own field cannot say it.
    assert!(
        minimal.get("updateConfig").is_none()
            && minimal["forProvider"].get("warmPoolConfig").is_none()
    );
    let empty = group("empty");
    assert!(
        empty.get("updateConfig").is_none() && empty["forProvider"].get("updateConfig").is_none()
    );
    // The provider holds a block for a warm pool that is switched off.
    let off = group("cold");
    assert_eq!(off["updateConfig"], json!({ "maxUnavailable": 2 }));
    assert_eq!(off["forProvider"]["warmPoolConfig"], json!({}));
    assert_eq!(
        group("warm")["forProvider"]["warmPoolConfig"],
        json!({ "minSize": 0, "poolState": "HIBERNATED" })
    );
}

#[test]
fn a_node_group_spec_carries_what_is_live() {
    let boundary = "arn:aws:iam::123456789012:policy/boundary";
    let odd_trust = || {
        trust(
            "ec2.amazonaws.com",
            json!(["sts:AssumeRole", "sts:TagSession"]),
        )
    };
    let run = run(|fake| {
        standard(fake, REGION, "app", |_, parts| {
            // The least EKS returns, made by hand on a role of its own.
            let mut bare = nodegroup("bare", &role_arn(ACCOUNT, "bare-nodes"), "ON_DEMAND");
            for key in [
                "instanceTypes",
                "amiType",
                "releaseVersion",
                "version",
                "diskSize",
                "labels",
                "updateConfig",
            ] {
                bare.as_object_mut().unwrap().remove(key);
            }
            // Everything the package can carry.
            let mut full = hops_nodegroup("full", "edge", "Shared.Nodes");
            full["capacityType"] = json!("SPOT");
            full["remoteAccess"] =
                json!({ "ec2SshKey": "ops", "sourceSecurityGroups": ["sg-0123456789abcdef0"] });
            full["taints"] = json!([{ "key": "spot", "effect": "PREFER_NO_SCHEDULE" }]);
            full["tags"]["team"] = json!("a");
            let again = hops_nodegroup("again", "app-again", "Shared.Nodes");
            // What the XRD's enums and the template's unquoted values cannot
            // carry, under a name EKS allows and Kubernetes does not.
            let mut odd = nodegroup(
                "Spot_Batch",
                &role_arn(ACCOUNT, "app-node"),
                "CAPACITY_BLOCK",
            );
            odd["taints"] = json!([{ "key": "gpu", "value": "true", "effect": "NO_SCHEDULE" }]);
            odd["releaseVersion"] = json!("20250519");
            parts.nodegroups = vec![bare, full, again, odd];
        });
        // A name that is not a Kubernetes name, with a permissions boundary.
        fake.role(
            ACCOUNT,
            "Shared.Nodes",
            node_trust(),
            &[],
            json!({
                "Tags": tag_list(&[("team".to_string(), "a".to_string())]),
                "PermissionsBoundary": { "PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": boundary },
            }),
        );
        // Not the trust policy the package writes: stated all the same.
        fake.role(ACCOUNT, "bare-nodes", odd_trust(), &[], json!({}));
    });
    run.clean();
    let path = |name: &str| format!("clusters/{ACCOUNT}/{REGION}/app/node-groups/{name}.yaml");

    // Named after its cluster, since it carries no Hops tag.
    assert_eq!(run.document(&path("bare"))["metadata"]["name"], "app-bare");
    assert_eq!(
        run.spec(&path("bare"))["nodeGroup"],
        json!({
            "name": "app-bare",
            "externalName": "bare",
            "capacityType": "ON_DEMAND",
            "scaling": { "minSize": 2, "desiredSize": 3, "maxSize": 6 },
            "forProvider": { "tags": {} },
        })
    );
    assert_eq!(
        run.spec(&path("bare"))["nodeRole"],
        json!({
            "create": false,
            "arn": "arn:aws:iam::123456789012:role/bare-nodes",
            "externalName": "bare-nodes",
            "forProvider": stated_role(odd_trust(), json!({})),
        })
    );
    assert!(run.spec(&path("bare")).get("tags").is_none());
    assert_eq!(
        adopted(run.state("iam:role", "bare-nodes")),
        ("EKSNodeGroup/app-bare", "spec.nodeRole")
    );

    let full = run.spec(&path("full"));
    assert_eq!(
        adopted(run.state("eks:nodegroup", "app/full")).0,
        "EKSNodeGroup/edge"
    );
    assert_eq!(full["nodeGroup"]["name"], "edge");
    assert_eq!(
        full["nodeGroup"]["forProvider"],
        json!({
            "tags": {
                "Name": "full",
                "hops.ops.com.ai/eksnodegroup": "edge",
                "hops.ops.com.ai/managed": "true",
                "team": "a",
            },
            "version": "1.33",
            "updateConfig": { "maxUnavailable": 1, "updateStrategy": "DEFAULT" },
        })
    );
    assert_eq!(full["nodeGroup"]["capacityType"], "SPOT");
    assert_eq!(
        full["nodeGroup"]["remoteAccess"],
        json!({ "ec2SshKey": "ops", "sourceSecurityGroupIds": ["sg-0123456789abcdef0"] })
    );
    assert_eq!(
        full["nodeGroup"]["taints"],
        json!([{ "key": "spot", "effect": "PREFER_NO_SCHEDULE" }])
    );
    // Never `nodeGroup.version`: the template would write it as a number.
    assert!(full["nodeGroup"].get("version").is_none());

    // The first node group that uses a role nothing else owns imports it;
    // the next refers to it.
    assert_eq!(
        run.spec(&path("again"))["nodeRole"],
        json!({
            "create": false,
            "arn": "arn:aws:iam::123456789012:role/Shared.Nodes",
            "externalName": "Shared.Nodes",
            "forProvider": {
                "assumeRolePolicy": node_trust().to_string(),
                "tags": { "team": "a" },
                "permissionsBoundary": boundary,
            },
        })
    );
    assert_eq!(
        full["nodeRole"],
        json!({ "create": false, "arn": "arn:aws:iam::123456789012:role/Shared.Nodes" })
    );
    assert_eq!(
        adopted(run.state("iam:role", "Shared.Nodes")),
        ("EKSNodeGroup/app-again", "spec.nodeRole")
    );

    // The import keeps the real name; the manifest and the managed resource
    // get one Kubernetes accepts.
    let odd = run.spec(&path("Spot_Batch"));
    assert_eq!(odd["nodeGroup"]["name"], "app-spot-batch");
    assert_eq!(odd["nodeGroup"]["externalName"], "Spot_Batch");
    assert_eq!(
        odd["nodeGroup"]["forProvider"],
        json!({
            "tags": {},
            "version": "1.33",
            "capacityType": "CAPACITY_BLOCK",
            "taint": [{ "key": "gpu", "value": "true", "effect": "NO_SCHEDULE" }],
            "releaseVersion": "20250519",
            "updateConfig": { "maxUnavailable": 1, "updateStrategy": "DEFAULT" },
        })
    );
    for key in ["capacityType", "taints", "releaseVersion"] {
        assert!(odd["nodeGroup"].get(key).is_none(), "{key}");
    }
    // The cluster owns its node role.
    assert_eq!(
        odd["nodeRole"],
        json!({ "create": false, "arn": "arn:aws:iam::123456789012:role/app-node" })
    );
}

#[test]
fn pod_identities_the_package_cannot_express_are_misfits() {
    let boundary = "arn:aws:iam::123456789012:policy/boundary";
    let run = run(|fake| {
        standard(fake, REGION, "app", |_, parts| {
            parts.associations = vec![
                association(
                    "a-3",
                    "team",
                    "elsewhere",
                    "arn:aws:iam::999999999999:role/remote",
                ),
                association("a-4", "team", "node", &role_arn(ACCOUNT, "app-node")),
                association(
                    "a-5",
                    "123",
                    "numeric-namespace",
                    &role_arn(ACCOUNT, "numeric"),
                ),
                association("a-6", "team", "fine", &role_arn(ACCOUNT, "Fine_Role")),
                association("a-7", "team", "by-hand", &role_arn(ACCOUNT, "by-hand")),
                association("a-8", "team", "same-name", &role_arn(ACCOUNT, "same-name")),
                association("a-9", "team", "taken", &role_arn(ACCOUNT, "taken")),
            ];
        });
        pod_role(fake, "numeric", "numeric", &[]);
        // Made by the PodIdentity "fine", under a name that is not a
        // Kubernetes name, with a permissions boundary.
        fake.role(
            ACCOUNT,
            "Fine_Role",
            pod_identity_trust(),
            &[],
            json!({
                "Tags": tag_list(&hops_tags("fine-role", "PodIdentity", "fine", &[])),
                "PermissionsBoundary": { "PermissionsBoundaryArn": boundary },
            }),
        );
        // Made by hand: no tags, and a trust policy without sts:TagSession.
        fake.role(
            ACCOUNT,
            "by-hand",
            trust("pods.eks.amazonaws.com", json!("sts:AssumeRole")),
            &[],
            json!({}),
        );
        // Carries the name of the PodIdentity before it.
        pod_role(fake, "same-name", "fine", &[]);
        // Its Role would be named app-node, as the cluster's node role is.
        pod_role(fake, "taken", "node", &[]);
    });
    run.clean();
    let misfit = |service_account: &str| {
        run.misfit(
            "eks:pod-identity-association",
            &format!("app/team/{service_account}"),
        )
    };
    assert!(misfit("elsewhere").contains("belongs to another account"));
    assert!(misfit("node").contains("also used by a cluster or node group"));
    assert_eq!(
        misfit("taken"),
        "PodIdentity would name its Role resource app-node, and another object in the namespace is already named app-node"
    );
    let numeric = run.misfit("eks:pod-identity-association", "app/123/numeric-namespace");
    assert!(
        numeric.contains("reads as a number or keyword in YAML"),
        "{numeric}"
    );
    assert!(
        numeric.contains(
            "pod-identity functions/render/200-pod-identity-association.yaml.gotmpl:33 and :39"
        ),
        "{numeric}"
    );
    // Each role is accounted for once, with the reason of its association.
    assert!(run.misfit("iam:role", "taken").contains("does not fit"));
    assert_eq!(
        adopted(run.state("iam:role", "app-node")).0,
        "EKSCluster/app"
    );

    // The one Hops made: no policies, so none are written.
    let path = |service_account: &str| {
        format!("clusters/{ACCOUNT}/{REGION}/app/pod-identities/team.{service_account}.yaml")
    };
    assert_eq!(
        run.document(&path("fine")),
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
                "role": {
                    "externalName": "Fine_Role",
                    "forProvider": {
                        "assumeRolePolicy": pod_identity_trust().to_string(),
                        "tags": {
                            "Name": "fine-role",
                            "hops.ops.com.ai/managed": "true",
                            "hops.ops.com.ai/podidentity": "fine",
                        },
                        "permissionsBoundary": boundary,
                    },
                },
                "association": { "externalName": "a-6", "forProvider": { "tags": {} } },
            },
        })
    );
    // The one made by hand is named after its cluster, namespace and
    // service account, and states the role as it is.
    let by_hand = run.document(&path("by-hand"));
    assert_eq!(by_hand["metadata"]["name"], "app-team-by-hand");
    assert_eq!(
        by_hand["spec"]["role"],
        json!({
            "externalName": "by-hand",
            "forProvider": stated_role(trust("pods.eks.amazonaws.com", json!("sts:AssumeRole")), json!({})),
        })
    );
    // A second role with one Hops name gets a manifest name of its own.
    let same_name = run.document(&path("same-name"));
    assert_ne!(same_name["metadata"]["name"], "fine");
    assert!(same_name["metadata"]["name"]
        .as_str()
        .unwrap()
        .starts_with("fine-"));
    assert_eq!(adopted(run.state("iam:role", "same-name")).1, "spec.role");
    assert_eq!(run.out.manifests.len(), 4);
}

/// The associations of one cluster that share a role are one PodIdentity: the
/// first by namespace and service account is its `serviceAccount`, whatever
/// the order of their ids, and each states what is its own.
#[test]
fn a_role_several_associations_of_a_cluster_share_is_one_podidentity() {
    let run = demo_run();
    let document =
        run.document("clusters/data-prod/eu-west-1/data/pod-identities/exports.exporter.yaml");
    assert_eq!(
        document,
        &json!({
            "apiVersion": "aws.hops.ops.com.ai/v1alpha1",
            "kind": "PodIdentity",
            "metadata": { "name": "data-exports-exporter", "namespace": "default" },
            "spec": {
                "managementPolicies": ["Observe"],
                "providerConfigRef": { "name": "data-prod", "kind": "ProviderConfig" },
                "region": "eu-west-1",
                "clusterName": "data",
                "serviceAccount": { "name": "exporter", "namespace": "exports" },
                "association": {
                    "externalName": "a-0data6exporter",
                    "forProvider": { "tags": {} },
                },
                "additionalServiceAccounts": [
                    {
                        "name": "importer",
                        "namespace": "exports",
                        "association": {
                            "externalName": "a-0data5importer",
                            // Without the tag that is AWS's own.
                            "forProvider": { "tags": { "team": "data" }, "disableSessionTags": true },
                        },
                    },
                    {
                        "name": "scheduler",
                        "namespace": "exports",
                        "association": {
                            "externalName": "a-0data4scheduler",
                            "forProvider": {
                                "tags": {},
                                "disableSessionTags": true,
                                "policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:ListBucket\",\"Resource\":\"*\"}]}",
                            },
                        },
                    },
                ],
                "role": {
                    "externalName": "data-exports",
                    "forProvider": stated_role(pod_identity_trust(), json!({ "team": "data" })),
                },
                "managedPolicyArns": ["arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"],
            },
        })
    );
    let xr = "PodIdentity/data-exports-exporter";
    for (kind, name, path) in [
        ("iam:role", "data-exports", "spec.role"),
        (
            "eks:pod-identity-association",
            "data/exports/exporter",
            "spec.association",
        ),
        (
            "eks:pod-identity-association",
            "data/exports/importer",
            "spec.additionalServiceAccounts[0]",
        ),
        (
            "eks:pod-identity-association",
            "data/exports/scheduler",
            "spec.additionalServiceAccounts[1]",
        ),
    ] {
        assert_eq!(adopted(run.state(kind, name)), (xr, path), "{name}");
    }
}

/// What one PodIdentity cannot state together stays out as a whole: no
/// association of the role is imported without the others.
#[test]
fn a_role_shared_beyond_one_podidentity_is_a_misfit() {
    let shared = |id: &str, account: &str, role: &str| {
        association(id, "team", account, &role_arn(ACCOUNT, role))
    };
    let run = run(|fake| {
        standard(fake, REGION, "app", |_, parts| {
            let mut owned = shared("a-1", "driver", "with-addon");
            owned["ownerArn"] = json!(format!("arn:aws:eks:{REGION}:{ACCOUNT}:addon/app/driver/1"));
            parts.associations = vec![
                owned,
                shared("a-2", "by-hand", "with-addon"),
                shared("a-3", "here", "two-clusters"),
                shared("a-4", "here-too", "two-clusters"),
                shared("a-5", "fine", "keyword"),
                shared("a-6", "on", "keyword"),
                shared("a-7", "one", "app-node"),
                shared("a-8", "two", "app-node"),
                shared("a-9", "one-taken", "taken"),
                shared("a-10", "two-taken", "taken"),
            ];
        });
        standard(fake, OTHER_REGION, "other", |_, parts| {
            parts.associations = vec![shared("a-11", "there", "two-clusters")];
        });
        for role in ["with-addon", "two-clusters", "keyword"] {
            pod_role(fake, role, role, &[]);
        }
        // Its Role would be named app-node, as the cluster's node role is.
        pod_role(fake, "taken", "node", &[]);
    });
    run.clean();
    // Two clusters and nothing else.
    assert_eq!(run.out.manifests.len(), 2, "{:?}", run.paths());

    let two_clusters = format!("its role two-clusters serves pod identity associations of 2 clusters (app in {REGION}, other in {OTHER_REGION}); a PodIdentity states those of one cluster (spec.clusterName), and two manifests would then own one role");
    let keyword = "of the 2 associations that share its role, a-6's namespace or service account reads as a number or keyword in YAML";
    let addon = format!("its role with-addon is also given out by an association that belongs to arn:aws:eks:{REGION}:{ACCOUNT}:addon/app/driver/1; ");
    for (names, role, expected) in [
        (vec!["app/team/by-hand"], "with-addon", addon.as_str()),
        (
            vec!["app/team/here", "app/team/here-too", "other/team/there"],
            "two-clusters",
            two_clusters.as_str(),
        ),
        (vec!["app/team/fine", "app/team/on"], "keyword", keyword),
        (
            vec!["app/team/one-taken", "app/team/two-taken"],
            "taken",
            "PodIdentity would name its Role resource app-node, and",
        ),
    ] {
        for name in names {
            let reason = run.misfit("eks:pod-identity-association", name);
            assert!(reason.starts_with(expected), "{name}: {reason}");
        }
        let reason = run.misfit("iam:role", role);
        assert!(reason.contains(expected), "{role}: {reason}");
    }
    // The cluster has its node role, and the associations stay out.
    for name in ["app/team/one", "app/team/two"] {
        let reason = run.misfit("eks:pod-identity-association", name);
        assert!(
            reason.contains("also used by a cluster or node group"),
            "{reason}"
        );
    }
    assert_eq!(
        adopted(run.state("iam:role", "app-node")).0,
        "EKSCluster/app"
    );
    // The add-on's own is the add-on's business, shared or not.
    assert!(
        matches!(run.state("eks:pod-identity-association", "app/team/driver"), Disposition::OutOfScope { reason } if reason.contains("addon/app/driver"))
    );
}

#[test]
fn unreadable_inline_policies_are_not_written_as_none() {
    let run = run_with(
        |fake| {
            standard(fake, REGION, "app", |_, parts| {
                parts.associations.push(association(
                    "a-1",
                    "team",
                    "app",
                    &role_arn(ACCOUNT, "pod"),
                ))
            });
            pod_role(fake, "pod", "app-pod", &[aws_policy("ReadOnlyAccess")]);
        },
        |aws| aws.fail(iam_call("list-role-policies", "pod"), "AccessDenied", "no"),
    );
    assert_eq!(run.unread.len(), 1);
    let spec = run.spec(&format!(
        "clusters/{ACCOUNT}/{REGION}/app/pod-identities/team.app.yaml"
    ));
    assert!(spec.get("inlinePolicy").is_none());
    assert!(spec["role"]["forProvider"].get("inlinePolicy").is_none());
    assert_eq!(
        spec["managedPolicyArns"],
        json!(["arn:aws:iam::aws:policy/ReadOnlyAccess"])
    );
}

#[test]
fn an_inline_policy_name_yaml_would_misread_is_stated_whole() {
    let document = json!({ "Version": "2012-10-17", "Statement": [{ "Effect": "Allow", "Action": "s3:Get*", "Resource": "*" }] });
    let run = run(|fake| {
        standard(fake, REGION, "app", |_, parts| {
            parts
                .associations
                .push(association("a-1", "team", "app", &role_arn(ACCOUNT, "pod")))
        });
        pod_role(fake, "pod", "app-pod", &[]);
        fake.inline_policy(ACCOUNT, "pod", "2024", document.clone());
    });
    run.clean();
    let spec = run.spec(&format!(
        "clusters/{ACCOUNT}/{REGION}/app/pod-identities/team.app.yaml"
    ));
    // The template writes each name unquoted.
    assert!(spec.get("inlinePolicy").is_none());
    assert_eq!(
        spec["role"]["forProvider"]["inlinePolicy"],
        json!([{ "name": "2024", "policy": document.to_string() }])
    );
}

#[test]
fn a_role_path_is_what_its_arn_holds_between_role_and_name() {
    assert_eq!(role_path("arn:aws:iam::123456789012:role/app-node"), "/");
    assert_eq!(
        role_path("arn:aws:iam::123456789012:role/platform/app-node"),
        "/platform/"
    );
    assert_eq!(
        role_path("arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/eu-west-1/AWSReservedSSO_Admin_0a1b"),
        "/aws-reserved/sso.amazonaws.com/eu-west-1/"
    );
    // Not a role ARN: no path to state.
    for arn in [
        "",
        "app-node",
        "arn:aws:iam::123456789012:user/platform/alice",
        "arn:aws:iam::123456789012:role",
    ] {
        assert_eq!(role_path(arn), "/", "{arn}");
    }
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
        .filter(|call| {
            ["eks", "iam", "kms", "sqs", "events", "ec2"].contains(&call.service.as_str())
        })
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
    assert_eq!(
        used.len(),
        OPERATIONS.len(),
        "unused: {:?}",
        OPERATIONS
            .iter()
            .filter(|op| !used.contains(*op))
            .collect::<Vec<_>>()
    );
    // Nothing is read twice.
    let mut seen = std::collections::BTreeSet::new();
    for call in &mine {
        assert!(seen.insert(call.transcript_path()), "{call} was made twice");
    }
}

/// The rotation of a key is one read, allowed by its name; nothing that
/// changes it is.
#[test]
fn only_the_read_of_a_keys_rotation_is_allowed() {
    use crate::commands::scan::aws::ensure_read_only;
    assert_eq!(ensure_read_only("kms", "get-key-rotation-status"), Ok(()));
    for operation in [
        "enable-key-rotation",
        "disable-key-rotation",
        "rotate-key-on-demand",
        "get-key-policy",
        "get-parameters-for-import",
    ] {
        assert_eq!(
            ensure_read_only("kms", operation).unwrap_err().code,
            "NotReadOnly",
            "{operation}"
        );
    }
}

/// A queue is read by its settings and tags. A message is taken from whoever
/// it was for when it is received, so that is refused twice: as no read by its
/// name, and by its own. Nothing that sends to a queue or changes one or a
/// rule is allowed either.
#[test]
fn no_message_is_read_and_no_queue_or_rule_is_changed() {
    use crate::commands::scan::aws::ensure_read_only;
    for (service, operation) in OPERATIONS
        .iter()
        .filter(|(service, _)| ["sqs", "events"].contains(service))
    {
        assert_eq!(
            ensure_read_only(service, operation),
            Ok(()),
            "{service} {operation}"
        );
    }
    for operation in [
        "receive-message",
        "send-message",
        "send-message-batch",
        "delete-message",
        "delete-message-batch",
        "change-message-visibility",
        "purge-queue",
        "start-message-move-task",
        "cancel-message-move-task",
        "create-queue",
        "delete-queue",
        "set-queue-attributes",
        "tag-queue",
        "untag-queue",
        "add-permission",
        "remove-permission",
    ] {
        assert!(!OPERATIONS.contains(&("sqs", operation)), "{operation}");
        assert_eq!(
            ensure_read_only("sqs", operation).unwrap_err().code,
            "NotReadOnly",
            "{operation}"
        );
    }
    for operation in [
        "put-events",
        "put-rule",
        "put-targets",
        "remove-targets",
        "delete-rule",
        "enable-rule",
        "disable-rule",
        "tag-resource",
        "start-replay",
        "test-event-pattern",
    ] {
        assert_eq!(
            ensure_read_only("events", operation).unwrap_err().code,
            "NotReadOnly",
            "{operation}"
        );
    }
    for operation in ["create-fargate-profile", "delete-fargate-profile"] {
        assert_eq!(
            ensure_read_only("eks", operation).unwrap_err().code,
            "NotReadOnly",
            "{operation}"
        );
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
    assert_eq!(
        run.paths(),
        [format!("clusters/{ACCOUNT}/{OTHER_REGION}/app.yaml")]
    );
}

#[test]
fn paths_stay_inside_the_output_directory() {
    // EKS does not allow these names; the scan does not rely on that.
    let run = run(|fake| {
        standard(fake, REGION, "app", |_, parts| {
            let mut escape = hops_nodegroup("../../escape", "app-escape", "app-node");
            escape["tags"]["Name"] = json!("escape");
            parts.nodegroups.push(escape);
            parts.associations.push(association(
                "a-1",
                "..",
                "/etc/passwd",
                &role_arn(ACCOUNT, "pod"),
            ));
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
        assert!(
            path.components()
                .all(|part| matches!(part, std::path::Component::Normal(_))),
            "{path:?}"
        );
    }
}
