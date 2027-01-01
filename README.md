# hops-cli

`hops-cli` is a Rust CLI for Crossplane development and XR lifecycle workflows.

## Overview

This tool supports five related workflows:

- Importing existing application repositories into the Hops GitOps delivery contract
- Local cluster setup on colima or kind
- Configuration package install/uninstall against the connected cluster
- Scanning an existing AWS organization into observe-only manifests and a report
- XR observe/manage/adopt/orphan and cross-control-plane migration workflows

For local development, it can also:

- Install and manage a local cluster backend (colima or kind)
- Start a local k8s cluster with Crossplane installed via Helm
- Install the Kubernetes and Helm Crossplane providers
- Deploy an in-cluster OCI registry (`crossplane-system/registry`)
- Build and publish Crossplane configuration packages from an XRD project
- Run a Kubernetes-shaped GitOps workbench for a project and its worktrees

## Installation

### Using ubi

1. **Install ubi:**  
   Ensure you have ubi installed by running:
   ```bash
   curl --silent --location \
    https://raw.githubusercontent.com/houseabsolute/ubi/master/bootstrap/bootstrap-ubi.sh |
    sh

   mkdir -p ~/.ubi/bin
   echo 'export PATH="$HOME/.ubi/bin:$PATH"' >> ~/.zshrc  # or your preferred shell profile
   ```
2. **Install vnext with ubi:**  
   ```bash
   ubi --project hops-ops/hops-cli --in /usr/local/bin --rename-exe hops
   ```

Install a specific version:

```bash
ubi --project hops-ops/hops-cli --tag vx.x.x --in /usr/local/bin/ --rename-exe hops
```

See "Releases" for available versions and changenotes.

## Prerequisites

- macOS
- [Rust/Cargo](https://www.rust-lang.org/tools/install)
- [Homebrew](https://brew.sh/)
- `docker` CLI
- `kubectl`
- `helm`
- `up` (Upbound CLI, used by `up project build`)
- `aws` CLI v2 (used by `local aws` to export profile credentials, and by `scan` for every read)

Note: `hops-cli local install` installs the selected backend (`colima` or `kind`) through Homebrew.

## Build

```bash
cargo build
```

If you want static OpenSSL vendoring:

```bash
cargo build --features vendored
```

## Usage

```bash
hops --help
hops import --help
hops local --help
hops config --help
hops secrets --help
hops validate --help
hops scan --help
hops xr --help
hops ai --help
```

Install the bundled Hops skills into the current repository for either
supported agent client:

```bash
hops ai codex
hops ai claude
```

Both commands install the general `hops` skill and the focused `hops-import`
skill. Existing files are preserved; pass `--force` only when replacing a
locally customized installed copy is intentional.

## Import an existing application

Run `hops import` from an existing GitHub repository to add the application
delivery files without changing its source code:

```bash
hops import
```

Preview the exact generated state before changing an existing repository:

```bash
hops import --dry-run
```

Dry-run classifies importer-owned paths as `CREATE`, `UPDATE`, or `UNCHANGED`
and prints the complete proposed content for creates and updates. It does not
write files, require `gh` or `vnext`, or configure a deploy key.

The command adds two independent Helm charts:

- `.gitops/deploy` for the application workload deployed by Argo CD
- `.gitops/promote` for rendering the Argo CD `Application` committed to an
  environment repository

The deploy chart contains a Kubernetes `Deployment` and `Service` by default.
For a Knative Serving application, select a Knative Service instead:

```bash
hops import --knative-service
```

The Knative deploy chart defaults to `minScale: 0`, configurable in its
generated values file. Import intentionally leaves `.gitops/local` alone until
the application's local development runtime has been selected explicitly.

It also adds workflows that calculate and push vNext tags, publish the
application image, promote `v*.*.*` releases to staging, and promote pull
requests labeled `preview` to the preview environment. Existing `./Dockerfile`
repositories use `workflows-containers`; repositories without one use the
pinned Railpack fallback. Image tags and promotion are ordered so an
environment is never updated before its image has been published.

To pilot an application through pull-request previews before enabling releases,
generate only the deploy and promotion charts, image publisher, and preview
workflow:

```bash
hops import --preview-only
```

Preview-only imports do not add main-branch versioning or staging promotion and
do not require a vNext deploy key. They still require the GitHub App credentials
described below to write the preview environment repository.

Preview handling is split across two workflows. An unprivileged `pull_request`
workflow publishes the exact same-repository PR head using only read access to
the repository and write access to packages. A separate `pull_request_target`
workflow loaded from the protected base branch waits for that immutable image,
then exposes GitHub App credentials only to promotion or cleanup. The privileged
workflow must therefore be present on the repository's default branch before a
preview can be promoted.

By default, `origin` supplies the GitHub `OWNER/REPO`, and the environment
repositories are `OWNER/OWNER-staging-env` and `OWNER/OWNER-preview-envs`.
The importer reads the default branch from `origin/HEAD`, falling back to the
checked-out branch. Override those choices when needed:

```bash
hops import ./service \
  --staging-repository example/platform-staging-env \
  --preview-repository example/platform-preview-envs \
  --branch trunk \
  --project example-nonprod
```

The importer uses `vnext generate-deploy-key` to create the repository's
`DEPLOY_KEY` secret and corresponding write-enabled deploy key. This requires
authenticated `gh` and `vnext` CLIs. Use `--skip-deploy-key` for offline
scaffolding or tests, then run the printed vNext command later. Existing
importer-owned files cause the command to stop before writing anything; use
`--force` to replace only those known paths.

Promotions authenticate with a GitHub App. The application repository must
receive the Actions secrets `GH_APP_ID` and `GH_APP_KEY`, and that App must be
installed with write access to the selected staging and preview repositories.

## Scan an existing AWS organization

`hops scan` reads an existing AWS organization and writes Hops manifests
(Crossplane composite resources, XRs) that import what it found, together with a
report. Every manifest is observe-only: its `managementPolicies` is `[Observe]`.
The command changes nothing in AWS, and it applies nothing to a cluster.

Try it on the built-in made-up organization first. This needs no AWS access:

```bash
hops scan --demo --name acme --output acme-demo
```

Open `acme-demo/report/report.md`. It says what was adopted, what did not fit and
why, and what could not be read. `acme-demo/README.md` is written for whoever
commits and applies the files.

What is read, by the name `--only` uses for it:

| Part | What is read | Written as |
|---|---|---|
| always | The organization, its units, accounts, policies and delegated administrators | `Foundation` |
| `identity_center` | IAM Identity Center users, groups, memberships, permission sets and account assignments | `Foundation` |
| `ipam` | IPAMs with their scopes, pools and CIDRs, and RAM resource shares | `Foundation` or `IPAM` |
| `network` | VPCs, subnets, route tables, gateways, elastic IPs, flow logs, VPC endpoints and transit gateway attachments | `Foundation` or `Network` |
| `eks` | EKS clusters, node groups, Fargate profiles, add-ons, access entries and pod identities, with the IAM roles and KMS keys they use | `EKSCluster`, `AutoEKSCluster`, `EKSNodeGroup`, `PodIdentity`, `IRSA` |
| `ecr` | Pull-through cache rules, repository creation templates and the registry scanning configuration | `ECRRegistryCache` |
| `security` | Account and organization settings for the security score | nothing |

### How reading only is enforced

The scan runs the `aws` CLI. Before each call, `src/commands/scan/aws.rs` checks
the operation and refuses it, without starting a process, unless all of this holds:

- its name starts with `describe-`, `list-`, `get-`, `batch-get-` or `search-`, or it
  is `cloudtrail lookup-events`;
- it is not on a list of denied operations: ones that are named like reads but return
  secrets, credentials or stored data;
- a part of the scan has registered it.

99 operations pass this check. That is the number of distinct entries in the
`OPERATIONS` lists under `src/commands/scan/`, and every report prints it. One of
them, `cloudtrail lookup-events`, is used only by `hops scan check mutations`.

The denied list means that the scan never reads:

- secret values in Secrets Manager, or parameter values in SSM Parameter Store
- objects in S3, messages in SQS queues, or the code of Lambda functions
- login tokens for ECR and EKS, session tokens from STS, or the SSH public keys of IAM
  users

One call is outside the check: `sts assume-role`, which the scan makes to enter member
accounts with `--member-role`. It changes nothing in AWS, and it passes the AWS-managed
`ReadOnlyAccess` policy as session policy, so that the session is read-only even when
the role is an administrator. Credentials given with `--profile` or `--account-profile`
are not capped in this way. The check of the operation applies to them all the same.

### What access it needs

Run the scan with credentials for the organization's **management account**. A member
account that is a delegated administrator of the organization works too; the management
account is then entered like any other, so it needs the member role or a profile. From
any other member account AWS does not list the organization's accounts: the scan stops,
writes nothing, and says which account to use. An AWS account that is in no organization
can be scanned by itself.

The scan looks into every active account. It enters an account through the first of
these that applies:

1. the AWS CLI profile given for it with `--account-profile`
2. the scan's own credentials, for the account they belong to
3. the role named by `--member-role`

`--member-role` takes a role name, not an ARN. A role of that name has to exist in each
member account and trust the identity that scans. The generated Foundation names the
same role as the one the control plane will use later, or `OrganizationAccountAccessRole`
when the scan was given none.

An account that cannot be entered does not stop the scan. The failed reads are listed in
the report under "Could not read", what is in the account is in none of the counts, and
its security checks are undecided. The same goes for any single read that AWS refuses.
The scan stops only when AWS does not say who the caller is, or when a member account may
not list the organization's accounts.

### Scan for real

```bash
# 1) Read AWS, and keep every answer in acme-recording
hops scan \
  --profile acme-management \
  --member-role AcmeReadOnly \
  --region us-east-1 --region eu-west-1 \
  --name acme \
  --output acme-org \
  --record acme-recording

# 2) Scan the recording instead of AWS, for example with another flag added
hops scan --replay acme-recording --output acme-org-replayed
```

Notes:

- `--output` and `--record` have to be empty or not exist, and `--record` cannot be inside
  `--output`. This is checked before anything is read. A scan that stopped with an error can
  leave files in `--record`: delete them, or name another directory.
- A recording keeps the flags it was made with, in `scan-flags.json`. A replay takes
  `--region`, `--only`, `--name`, `--namespace` and `--provider-config` from there when they
  are left out, and always the member role. A `--region` or `--only` that differs from the
  recording's is refused; another name, namespace or provider config is used as given.
- A recording from before `scan-flags.json` replays too, and the scan says that it is one.
  Give it the same `--region` and `--only` flags as the scan that made it. Without its
  `--region` flags, the replay finds no regional resources.
- A recording holds every AWS answer: account e-mail addresses, Identity Center users,
  policies. Keep it out of Git. The credentials of assumed roles are not in it.

### Flags

| Flag | Default | What it is for |
|---|---|---|
| `--output <DIR>` | `hops-scan` | Directory to write into; must be empty or not exist |
| `--profile <PROFILE>` | what the `aws` CLI picks | AWS CLI profile for the management account |
| `--region <REGION>` | every region enabled in each account | Region to scan for regional resources; repeatable |
| `--member-role <ROLE>` | none | Role to assume in member accounts, capped at `ReadOnlyAccess` |
| `--account-profile <ACCOUNT_ID=PROFILE>` | none | AWS CLI profile for one member account; repeatable |
| `--record <DIR>` | none | Also save every AWS answer to this directory, which must be empty or not exist |
| `--replay <DIR>` | none | Read the answers from such a directory instead of AWS, with the flags it was recorded with |
| `--demo` | off | Scan the built-in made-up organization. Its regions are fixed: `--region` is ignored |
| `--only <PART>` | every part | Scan only this part; repeatable. The names are in the table above. The report and the generated README say which parts were left out |
| `--concurrency <N>` | `8` | How many AWS reads to keep in flight at once, 1 to 64 |
| `--name <NAME>` | `foundation` | Name of the generated Foundation, and of its file |
| `--namespace <NAMESPACE>` | `default` | Namespace of the generated manifests |
| `--provider-config <NAME>` | `default` | AWS ProviderConfig the generated Foundation uses |
| `--plan` | off | Run the plan check after the scan |
| `--packages-dir <DIR>` | none | Directory with one checkout per Hops package, for `--plan` |
| `--package <DIR>` | none | One package checkout that replaces the one under `--packages-dir` for the kinds it defines; repeatable, for `--plan` |
| `--terraform-state <FILE>` | none | Terraform state that manages some of what is scanned; repeatable |
| `--pricing <FILE>` | none | Rates for the price at the end of the report |

`--demo` and `--replay` cannot be combined with each other, nor with `--profile`,
`--member-role`, `--account-profile` or `--record`.

### What it writes

```text
acme-org/
  README.md                 what was adopted, what to install, the order to apply in
  .gitignore                leaves out report/
  foundation/acme.yaml      the organization and what else the Foundation holds
  ipams/                    IPAMs that are not in the Foundation
  networks/                 VPCs that are not in the Foundation
  clusters/                 EKS clusters, with their node groups, pod identities and IRSA roles
  registry-caches/          ECR pull-through caches
  report/
    report.md               start here
    report.json             the same, for programs
    inventory.json          everything that was read
    plan.md                 with --plan
    leave-terraform.md      with --terraform-state
    pricing.example.yaml    without --pricing
```

The last four directories before `report/` are grouped by account and region, and are
only there when something is in them.

`report/` is git-ignored because it names the identity that scanned, holds everything
that was read whether adopted or not, carries the time of the scan, and is written anew
by every scan. Leave it where it is all the same: `hops scan check` reads it.

Every resource the scan saw is in one of three states:

- **Adopted**: an observe-only import of it is in one of the files.
- **Did not fit**: it is of a kind Hops models, but it is in none of the files. The
  report gives the reason.
- **Out of scope**: it was left alone on purpose, for example because AWS made it and
  nobody can change it. The report gives the reason.

The percentage in the report is adopted / (adopted + did not fit). What is out of scope,
and what could not be read, is in neither number. After a scan with `--only` it is a
percentage of the parts scanned, and says so.

Adopted means that an import was written. It does not mean that the import is exact. That
is what the plan check is for.

### Check the plan

`--plan` renders the generated files after the scan, with the Hops packages, and compares
every rendered import with what the scan read. It works on a recording too, so AWS does
not have to be read again:

```bash
hops scan \
  --replay acme-recording \
  --output acme-plan \
  --plan --packages-dir ~/hops-packages
```

It needs:

- a running Docker daemon that has, or can pull, the images of the composition functions
- the `crossplane` CLI (v2.5.1 works; one that is too old is refused)
- the Hops packages: `--packages-dir` with one checkout per package, `--package` for
  single ones, or both. Nothing is fetched, so check out the versions your control plane
  has.

A missing tool or package directory is reported before the scan starts.

A resource counts as **proven** when every rendered resource that imports it is
observe-only, finds the live resource, and would change nothing on it if it were managed.
The proven percentage is proven / (adopted + did not fit). Whatever the check cannot
establish counts as not proven. The result is in `report/plan.md`; the command succeeds
whatever the result is.

With `--plan`, the generated README also lists the packages, providers and functions that
the files need, and every field a file sets that a package does not define. Without it,
that section says "Not verified".

The plan check does not prove:

- anything about other versions of the packages than the ones it was given
- that the AWS providers behave as assumed: it goes by rules taken from one provider
  version, and asks no cluster
- anything about what the packages create outside AWS, such as Helm releases. It lists
  those and does not judge them.

### Check on a throwaway cluster

`scripts/scan-check.sh` in this repository applies the files to a kind cluster of its own,
lets the AWS providers observe, and then asks CloudTrail whether anything was written. It
needs `kind`, `helm`, `kubectl`, `docker` and `hops` on `PATH` (or `HOPS=<binary>`).

```bash
CHECK="$PWD/acme-check.kubeconfig"   # an absolute path, to a file of its own

# 1) Make the cluster, with every provider stopped. Reaches no AWS.
scripts/scan-check.sh up --kubeconfig "$CHECK" --output acme-org \
  --suffix acme --packages-dir ~/hops-packages

# 2) Apply the files and look at what they compose. Reaches no AWS.
scripts/scan-check.sh offline --kubeconfig "$CHECK" --output acme-org

# 3) Give the providers credentials, let them observe, stop them, ask CloudTrail
scripts/scan-check.sh run --kubeconfig "$CHECK" --output acme-org \
  --credentials acme-read-only.ini --member-role AcmeReadOnly \
  --region us-east-1 --region eu-west-1 \
  -- --profile acme-management

# 4) Delete the cluster and its kubeconfig
scripts/scan-check.sh down --kubeconfig "$CHECK"
```

The steps are also commands, in this order: `hops scan check install`, `apply`, `start`
(from here the cluster reads AWS), `cluster`, `stop` and `mutations`. They add their
results to `report/`: `apply.md`, `cluster.md` and `mutations.md`.

**It only touches its own cluster.** `hops scan check` refuses a context whose name does
not start with `kind-hops-scan-check`, the default kubeconfig, and an API server that is
not on this machine.

**Give it read-only credentials that expire.** `--credentials` names an AWS credentials
file. `[default]` is for the management account. A section named after an account id is for
that account:

```ini
[default]
aws_access_key_id = ...
aws_secret_access_key = ...
aws_session_token = ...

[222222222222]
aws_access_key_id = ...
aws_secret_access_key = ...
aws_session_token = ...
```

Accounts without a section are entered through `--member-role`, assumed from `[default]`.
The providers cannot cap that session as the scan does: it has everything the role allows.
Name a role that is read-only itself.

**What the results mean.**

- `offline` runs no provider, so nothing is observed and its figure is 0. It shows what the
  files compose, and whether all of it is observe-only.
- `cluster` fails when an AWS resource is not observe-only, or when the cluster could not
  be read. It does not fail when a resource differs from what is live: read
  `report/cluster.md`.
- `mutations` looks for writes in CloudTrail, in every scanned account, and fails when the
  scan or the check made one. It also fails when it could not read an account and region
  in full, so it needs a way into the member accounts. The script passes it the
  `--member-role` you give; the flags after `--` are for it alone, for example `--profile`,
  `--account-profile`, or another `--member-role` for it to use instead. Writes by another
  Crossplane or Terraform are listed and not counted.
- `mutations` looks in the region of global services and in every region that has a scanned
  resource. Name the other regions you scanned with `--region`.
- CloudTrail can take about 15 minutes to hold an event. The script waits for that. By hand,
  pass `--wait` to `hops scan check mutations`; read too early, the check fails.
- `run` asks about the time since `run` began. To cover the scan too, pass the time the scan
  began with `--since 2026-01-31T09:00:00Z`.

If Docker stops in the middle of `run`, the cluster comes back with the credentials in it
when Docker does. Run `down` as soon as Docker is back. How much memory Docker needs with
every AWS provider running has not been measured.

### Leave Terraform

When Terraform manages some of what is scanned, give the scan its state:

```bash
terraform state pull > network.tfstate

hops scan \
  --replay acme-recording \
  --output acme-terraform \
  --terraform-state network.tfstate
```

The scan reads a state file (format 4, written by Terraform 0.12 and later and by
OpenTofu), or what `terraform show -json` prints. It runs no Terraform and contacts no
backend. State can hold secrets in plain text. The scan keeps only what identifies a
resource, such as ids, ARNs, names and Terraform addresses, and its errors do not quote
values.

`report/leave-terraform.md` then says, for each state file:

- which resources the generated files take over
- the steps that make Terraform forget those without destroying them: `removed` blocks for
  Terraform and OpenTofu 1.7 and later, or `terraform state rm` commands
- what stays in Terraform, and why

Nothing in it has been run. Without `--plan`, "taken over" only means that an import was
written. Scan with `--plan` before you use the steps: then only proven resources are handed
over.

### Security score and price

The report has a security score, from settings such as root MFA, the password policy,
CloudTrail and GuardDuty. It is passed / (passed + failed), with one result per check and
account. A check that could not be decided is in neither number. Where a check belongs to a
control of the CIS AWS Foundations Benchmark v3.0.0 or of AWS Security Hub, the report names
it. The score has no effect on the manifests.

The report ends with what a move to managed mode is counted in: accounts, networks,
clusters and so on. With `--pricing <FILE>` it also states a fixed price, which is a base
fee plus each count times its rate. Without the flag the price is not set, and the scan
writes `report/pricing.example.yaml` as a template to fill in.

### Scan again

The files carry no date. The same organization, scanned again with the same flags and the
same version of `hops`, gives the same files byte for byte unless something in AWS changed;
only `report/` differs. So a new scan is a diff: scan into an empty directory, replace the
committed files with the result, remove the files the new scan no longer writes, and
`git diff` shows what changed in AWS.

A VPC can move between the Foundation and a file of its own under `networks/`. Take both
changes together, and make sure that everything in the old place is `[Observe]` before you
remove it: removing an XR that is allowed to delete can delete the VPC. The generated README
says more about this, and about how to move a file from observe-only to managed.

### Limits

- A scan is a snapshot. An organization changes while it is read and afterwards, and none of
  that is in the files.
- The files use fields that, when this was written, only unreleased versions of the
  Foundation, Identity Center, Network, ECRRegistryCache and EKS packages (PodIdentity and
  IRSA among them) had. A control plane with older packages drops or ignores such fields.
  Scan with `--plan` and the packages of your control plane: the generated README then names
  the fields. Do not apply files that the packages do not fit.
- An IAM role that several EKS pod identity associations share fits when all of them are in
  one cluster: one `PodIdentity` holds the role and every service account. It does not fit,
  and neither do its associations, when they are in more than one cluster or when an add-on
  owns one of them.
- Some things are in no count at all, neither adopted nor "did not fit":
  - services the scan does not read, such as S3 buckets
  - security groups other than the ingress rules of a cluster's own group, and log groups
  - IAM roles for service accounts of a cluster the scan did not read, or in another
    account than the cluster
  - access control attributes, applications and trusted token issuers of Identity Center
  - what lives inside a cluster, such as NodePools, Helm releases and StorageClasses
  - regions and accounts that were not scanned, and whatever a failed read would have shown
- Without `--region`, the regions are looked up in `us-east-1`. That works only in AWS's
  commercial partition; name the regions in GovCloud and China. An EKS cluster there does
  not fit in any case.
- The files hold data about people: account e-mail addresses, Identity Center users, and
  whatever is in tags and names. The generated README lists where. Search the files before
  you share the repository.

## Local GitOps workbench

The local workbench has two Kubernetes-shaped resources:

- **Cluster** describes the machine's durable local control plane and its shared
  Crossplane resources.
- **Environment** describes the applications that should run for one checkout
  or worktree. Environment definitions are independent of the Cluster, so a
  worktree can be added or removed without editing `cluster.yaml`.

Keep the canonical files together under `.gitops/local/`:

```text
project/
  .gitops/local/cluster.yaml
  .gitops/local/environment.yaml
  .gitops/local/cluster/
    registry/        # local package registry
    providers/       # Provider, ProviderConfig, and runtime config
    configurations/  # Crossplane Configuration packages
    functions/       # Crossplane Function packages
    platform/        # namespaces and other platform resources
    shared/          # resources shared by all Environments
    rbac/            # cluster-level access for local packages
  apps/api/.gitops/local/       # editable local workload chart
  apps/api/.gitops/deploy/      # cloud workload chart
  apps/api/.gitops/promote/     # cloud promotion chart (not local input)
  apps/ui/.gitops/test-users/   # optional explicit local deploy
```

### Cluster definition

`cluster.yaml` must contain exactly one `hops.local/v1alpha1` `Cluster`:

```yaml
apiVersion: hops.local/v1alpha1
kind: Cluster
metadata:
  name: project-dev
spec:
  clusterProvider: kind
  dockerProvider: dory
  # Relative to .gitops/local/cluster.yaml. ../.. is the project root.
  mountRoot: ../..
  # Optional; defaults to localhost. A leading dot is accepted and normalized.
  localDomain: hops.localhost
  # Optional shared namespaces whose Cluster-owned HTTPRoutes need browser access.
  browserIngress:
    namespaces:
      - platform-auth
  manifests:
    path: .gitops/local/cluster
  controlPlane:
    crossplane:
      chart: crossplane-stable/crossplane
      version: "2.4.0"
```

`mountRoot` is the smallest project/meta directory that contains the
worktrees. For kind, that exact host path is mounted into the node. An existing
kind Cluster with a different exact mount path fails with explicit
recreate/reset guidance; Hops never silently deletes it.

`localDomain` is the trusted local hostname suffix injected into every local
Helm deploy. It must be `localhost` or a subdomain ending in `.localhost`.
Omitting it preserves the default `<service>.<environment>.localhost` shape;
for example, `hops.localhost` lets a chart render
`<service>.<environment>.hops.localhost`.

`browserIngress.namespaces` explicitly bounds discovery of HTTPRoutes created
by Cluster-owned manifests or composites outside Environment namespaces. Hops
registers those route hostnames through the same Dory Gateway path and records
them under Cluster ownership. Omit the field when the Cluster has no shared
browser endpoints.

### Environment definition

An Environment is reusable from a checkout:

```yaml
apiVersion: hops.local/v1alpha1
kind: Environment
metadata:
  # Template identity. The runtime name defaults from the checkout/worktree.
  name: local
spec:
  clusterRef:
    name: project-dev
  # Resolved from the checkout containing this Environment file.
  root: .
  values:
    local: true
    preview: false
  deploys:
    # Every path is a complete, explicit renderer input.
    - path: apps/api/.gitops/local
      type: helm
    - path: apps/ui/.gitops/local
      type: helm
    # A second deploy can use another chart from the same application.
    - path: apps/ui/.gitops/test-users
      type: helm
    # Raw Kubernetes YAML; recurse only when requested.
    - path: platform/manifests
      type: k8s
      recursive: true
    # A directory containing kustomization.yaml.
    - path: platform/overlays/local
      type: kustomize
```

Environment values are merged with deploy-specific values for Helm deploys. The
local controller injects the immutable runtime values `local: true`, the
Cluster `localDomain`, the Environment name/namespace, and the resolved source
path/type. Raw Kubernetes and Kustomize directories are already rendered
inputs; they do not consume Helm values or get silently Helm-templated, but they
do receive the common namespace, labels, and ownership pipeline. The runtime
name defaults to the basename of the checkout/worktree containing
`.gitops/local/environment.yaml`, and the namespace defaults to that runtime
name. This makes the committed Environment a reusable template: copied
worktrees do not need YAML edits. `--name` and `--namespace` remain explicit
overrides.

`type` is required and must be `helm`, `k8s`, or `kustomize`:

- `helm` requires `Chart.yaml` and renders with Helm values.
- `k8s` applies YAML files directly; `recursive` defaults to `false`.
- `kustomize` runs the directory's `kustomization.yaml`.

Each local workload chart is deliberately separate from its cloud chart:

- `.gitops/local` is the editable, source-mounted development workload.
- `.gitops/deploy` is the cloud deployment workload.
- `.gitops/promote` is rendered by cloud promotion tooling and is not selected
  by local reconciliation unless explicitly named as a deploy path.
- `.gitops/test-users` (or another explicit renderer directory) is an optional
  independent deploy, useful for local identities and fixtures.

### Start the Cluster controller

From a project or meta root:

```bash
# Creates or reconnects the machine Cluster.
hops local up

# One reconcile for CI/scripts; do not enter the watcher.
hops local up --once
```

`hops local up` is the machine Cluster entry point; `gitops cluster` remains an
advanced entry to the same controller. It:

1. Validates the Cluster, providers, paths, and manifest identities before
   touching the backend.
2. Starts or resumes the declared kind, Colima, or Dory backend.
3. Waits for the API and nodes, ensures local registry trust, and installs the
   pinned Crossplane Helm seed. This Helm seed is the one intentional
   prerequisite outside the file-owned tree because it creates the APIs needed
   by the remaining manifests.
4. Applies the Cluster tree, retries manifests while their CRDs register, and
   waits for Crossplane packages to report Installed and Healthy. It records
   a last-known-good inventory of exact object identities and content revisions.
5. If local Vault sync is configured, waits for Vault to become Ready before
   syncing secrets. It then reconciles the **enabled** catalog Environments.
6. Keeps one foreground watcher for the Cluster tree, enabled Environments,
   and their explicitly selected renderer directories. A failed first boot
   returns a bounded error instead of reporting a ready watcher.

The controller lock is stored under
`~/.hops/local/clusters/<cluster>/controller.lock`. A second process cannot
become a competing watcher. Conflicts for an existing backend are rejected
rather than implicitly adopted. If the backend itself was deleted, Hops
discards obsolete inventory and stale ownership before recreating it. Catalog
entries and their enabled selections persist across `down`/`up` and backend
recreation; `hops local env disable NAME` also works before a new durable
Environment registration exists. Disabling an Environment deletes its
namespace when the ownership snapshot records the matching namespace UID and
the namespace still has that Environment's Hops ownership labels; a shared or
unproven namespace is retained. A still running controller process must be
stopped first. If the backend is still
running but an exact matching lock records a dead process, Hops serializes the
handoff and recovers that lock automatically. Live owners, malformed locks,
and locks for a different definition or context still fail closed.

### Add a worktree

Put the worktree under the configured `mountRoot`, ensure it contains its
`.gitops/local/environment.yaml`, and give the worktree directory the desired
runtime name. Discover and enable it explicitly:

```bash
git worktree add .worktrees/feature-auth feature/auth

hops local env discover .worktrees/feature-auth
hops local env enable feature-auth
```

If a newly created meta-repo worktree has not populated its nested repositories
yet, the controller reports that Environment as pending instead of blocking the
Cluster or pruning its previous ownership. Creation of the missing local deploy
directories triggers reconciliation automatically.

For a targeted one-shot workflow, reconcile an Environment
directly. This does not start a second watcher when the Cluster controller
already owns the backend:

```bash
hops local gitops environment ./.gitops/local/environment.yaml --once
```

### What is watched and what happens on deletion

The watcher uses a short debounce and reacts to:

- Cluster YAML under `.gitops/local/cluster/`
- enabled Environment definitions from the local catalog
- referenced explicit deploy directories (Helm, raw Kubernetes, or Kustomize)
- `.gitops/test-users` or other explicitly selected renderer directories
- `.gitops/promote` paths when a promotion chart is explicitly selected

Ordinary application source changes are handled by the development process in
the pod through the mounted source tree; they do not require a Helm reconcile.

### Browser ingress with Gateway API

An Environment exposes browser-facing HTTPS names by applying ordinary Gateway
API `HTTPRoute` resources. Hops discovers their `spec.hostnames` and Gateway
parent references; no extra Environment fields or Hops-specific ingress
objects are required. Shared Cluster components use the same route contract and
declare their owning namespaces through `Cluster.spec.browserIngress`.

Local Helm charts compose route names from the protected values injected by
Hops. The application owns any service prefix, including choosing no prefix for
its canonical gateway:

```yaml
spec:
  hostnames:
    - {{ printf "%s.%s" .Values.environment.name .Values.localDomain | quote }}
```

With `clusterProvider: kind` and `dockerProvider: dory`, Hops reserves nodePort
`30080` when it creates the cluster. Configure the shared Istio Gateway to use
that port declaratively. Istio supports a GatewayClass defaults ConfigMap, so a
local cluster can include this next to its other cluster manifests:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: local-istio-gateway-defaults
  namespace: istio-system
  labels:
    gateway.istio.io/defaults-for-class: istio
data:
  service: |
    spec:
      type: NodePort
      ports:
        - name: http
          port: 80
          nodePort: 30080
```

Environment reconciliation also reconciles browser access through Dory. Status
only observes the resulting pods and ingress state:

```bash
hops local gitops environment .gitops/local/environment.yaml --once
hops local status --name feature-auth
```

Environment reconciliation finds the controller-created Service by its standard
`gateway.networking.k8s.io/gateway-name` label, verifies the reserved NodePort,
and reconciles every route hostname through Dory's custom-domain API. Multiple
hostnames, shared Cluster routes, and worktree Environments share the cluster
Gateway. Duplicate hostnames across ingress owners fail instead of silently
stealing a route. Cluster down removes Cluster-owned Dory registrations along
with the Environment registrations it already owns.
`local status` never changes provider selection, host-access processes, or
ingress registrations.

The normal result has no visible port:

```text
https://feature-auth.hops.localhost
https://console.feature-auth.hops.localhost
```

Dory owns trusted local TLS and standard ports 80/443; Istio owns routing inside
Kubernetes. Cert-stack is therefore unnecessary for this host-only edge. There
is no app-specific host file entry, local proxy process, or visible port.

Environment and Cluster `--down` remove only the Dory custom domains recorded
for the affected Environment. They do not remove another worktree's routes.

Direct host access to Kubernetes Service FQDNs is an explicit compatibility
and debugging mode. It modifies local DNS configuration and maintains
per-Service kubectl port-forwards, so normal Gateway API browser workflows do
not enable it:

```bash
hops local dns --name feature-auth
hops local dns --name feature-auth --down
```

The first command enables or repairs that Environment's direct Service access;
the second removes only that optional access while leaving ingress and the
Environment running.

Every successful Cluster pass atomically updates its inventory. A removed
Cluster manifest is pruned only by its recorded API version, kind, namespace,
and name. A removed Environment definition is pruned only from its durable
ownership snapshot and then unregistered. Removing a chart while the
Environment still exists is a reconcile error, not permission to delete the
whole Environment. Invalid changes retain the previous last-known-good state.

Environment cleanup is explicit and exact:

```bash
hops local gitops environment --name feature-auth --down
hops local gitops cluster --down
```

Environment `--down` deletes only its recorded namespaced objects and removes
its local registration. Cluster `--down` stops the backend and source-delivery
runtimes while preserving the inventory/snapshots for a later restart.

### Desired state versus local state

Committed YAML is the desired state. Hops keeps only runtime coordination data
under `~/.hops/local/`, including:

```text
clusters/<cluster>/controller.lock
clusters/<cluster>/cluster-inventory.json
clusters/<cluster>/environments/<environment>.json
```

These files contain ownership and identity metadata, not rendered secret
values, worktree inventories, restart counters, or source-generation values.

### GitOps and standalone local setup are separate modes

`hops local start` remains valid for the non-GitOps use case: prepare a local
control plane imperatively, then use plain `hops local aws`, `hops config
install`, or `hops provider install` to bootstrap an AWS/cloud environment.
That mode is intentionally separate from `hops local gitops cluster`; do not
run both owners against the same backend. When a running GitOps controller owns
a Cluster, `hops config install` and `hops local aws` reject the conflicting
owner, and `hops provider install` refuses only a Provider in that controller's
inventory (its next reconcile would revert the install). A controller lock whose
process is no longer running owns nothing.

`hops provider install --path` (or `--repo` without `--version`) builds the
package from source. When a Provider for the package already exists it is
patched in place; otherwise a new Provider is created from the local build.

Provider credential commands have a deliberate secret boundary. For example:

```bash
hops local aws --profile my-profile --gitops ./.gitops/local/cluster
```

This writes the non-secret AWS Provider, runtime config, and ProviderConfig
files, while applying only the live credential Secret. The Cluster watcher
then owns the non-secret resources. GitHub and Zitadel currently have partial
`--gitops` writers; Cloudflare and Listmonk remain imperative. Local
`secretSync` is parsed as configuration but is not an active sync mechanism
yet.

The controller does not create or infer secrets, namespaces, or shared-resource
ownership from names alone.

## Command Areas

`hops-cli` is organized into a few command groups:

- `local`
  - Manage a local control plane (colima, kind, or dory backend), install providers, and bootstrap AWS or GitHub provider auth.
- `config`
  - Build, install, reload, and uninstall Crossplane configuration packages against the connected cluster.
- `secrets`
  - Initialize secrets config, encrypt and decrypt local secrets, and sync repo-managed secrets to AWS Secrets Manager, GitHub repository secrets, or Vault KV.
- `validate`
  - Generate configuration manifests from Upbound-format XRD projects for validation workflows.
- `scan`
  - Read an existing AWS organization and write observe-only Hops manifests for it, with a report. Changes nothing in AWS.
- `xr`
  - Observe existing XR-backed infrastructure and render adoption, management, or orphaning manifests.

Microservice scaffolding previously available as `hops service` now lives in the standalone **distributed** CLI (`distributed` / `distributed_cli`).

## Secrets

`hops secrets init` sets up local secrets directories, `.sops.yaml`, and `.hops.yaml` so plaintext secrets can be encrypted locally and synced to AWS Secrets Manager, GitHub repository secrets, or Vault KV.

Typical layout:

```text
secrets/
  aws/
  github/
    _shared/
secrets-encrypted/
  aws/
  github/
```

Typical config:

```yaml
secrets:
  plaintext_dir: secrets
  encrypted_dir: secrets-encrypted
  aws:
    path: aws
    region: us-east-2
    tags:
      hops.ops.com.ai/secret: "true"
  github:
    owner: hops-ops
    path: github
    shared_secrets:
      path: _shared
      repos:
        - repo-a
        - repo-b
  vault:
    path: vault
    address: http://127.0.0.1:8200
    mount: secret
    version: v2
    token_env: VAULT_TOKEN
    kube:
      enabled: true
      namespace: vault
      service: vault
      local_port: 8200
```

Encrypt and decrypt operate from the configured roots:

```bash
hops secrets encrypt
hops secrets decrypt
```

To bind a repository to one AWS identity, optionally add:

```yaml
secrets:
  aws:
    profile: platform-staging
    account_id: "123456789012"
    region: us-east-2
```

`profile` takes precedence over `AWS_PROFILE` and `AWS_DEFAULT_PROFILE` for
SOPS encrypt/decrypt, AWS list, and AWS sync. Hops passes the profile to SOPS
and removes ambient static/web-identity credentials from that subprocess so
they cannot override it. Both fields are optional; without either field,
existing SOPS behavior and AWS environment/default credential selection remain
unchanged. With only `account_id`, the existing environment/default profile
selection is used. Quote account IDs to preserve any leading zeroes.

When `account_id` is set, STS must return that caller account before SOPS
produces any output or AWS list/sync proceeds. `--yes` does not bypass this
check, including during cleanup. Encrypt/decrypt account checks require AWS
CLI access and a valid login; for SSO profiles, use
`aws sso login --profile platform-staging`.

`.sops.yaml` still selects the encryption keys, and existing encrypted files
still select their stored keys. Hops does not rewrite recipients or ciphertext
to apply a profile. A repository binding requires explicit `aws_profile`
settings in SOPS creation rules and ciphertext metadata to match the selected
profile (or be omitted/empty); conflicts stop before output is created. This
includes all creation rules, so multi-profile SOPS configurations should keep
their existing SOPS configuration without opting into a repo-wide binding.
The expected account identifies the caller, not the owner of a KMS key; normal
cross-account KMS access and SOPS key roles remain possible.

AWS sync reads from `<plaintext_dir>/<aws.path>`:

```bash
hops secrets sync aws
```

AWS rules:

- A `.json` file becomes one AWS Secrets Manager secret with the JSON object stored as-is.
- A directory containing plain files rolls up into one AWS secret. Each filename becomes a key in the JSON object.
- A `.env` file is parsed into key/value pairs and stored as one JSON secret.
- A directory containing a `.env` file merges those parsed key/value pairs into that directory's rolled-up JSON secret.
- Secret names are derived from the path relative to the AWS root.
- `--cleanup` only works when syncing the full configured AWS root.
- `hops.ops.com.ai/secret=true` is always applied to repo-managed AWS secrets.

Examples:

- `secrets/aws/app.json` -> AWS secret `app`
- `secrets/aws/github/token` and `secrets/aws/github/owner` -> AWS secret `github`
- `secrets/aws/slack/.env` with `WEBHOOK_URL=...` -> AWS secret `slack`

GitHub sync reads from `<plaintext_dir>/<github.path>`:

```bash
hops secrets sync github
```

GitHub rules:

- Each GitHub secret remains a separate GitHub secret. There is no AWS-style roll-up into a single JSON secret.
- A raw file becomes one GitHub secret.
- A `.json` file becomes multiple GitHub secrets, one per top-level key.
- A `.env` file becomes multiple GitHub secrets, one per `KEY=value` entry.
- Repo-specific secrets come from repo-named paths like `secrets/github/repo-a/...` or `secrets/github/repo-a.json`.
- Shared GitHub secrets come from `secrets/github/_shared/...` and fan out to the repos listed in `secrets.github.shared_secrets.repos` or passed with `--repo`.
- If a shared secret and a repo-specific secret have the same final name, the repo-specific value wins for that repo.
- GitHub secret names are normalized by the CLI to a stable format before syncing.
- Sync only writes. A secret removed from the local tree stays in every repository it was synced to until it is deleted there.
- `--cleanup` lists each target repository's Actions secrets after syncing and offers to delete the ones that are not in the local tree. It only works when syncing the full configured GitHub root.
- GitHub secrets carry no ownership marker, unlike the AWS tags, so `--cleanup` cannot tell a secret hops once synced from one set by hand or by another tool. Every deletion is confirmed individually with a default of "no"; `--yes` does not skip these prompts, and nothing is deleted without a terminal.
- `--cleanup` only looks at repository Actions secrets. Environment, organization, Dependabot and Codespaces secrets are never touched.

Examples:

- `secrets/github/repo-a/NPM_TOKEN` -> GitHub secret `NPM_TOKEN` in `repo-a`
- `secrets/github/repo-a/actions.json` with `{"SLACK_WEBHOOK":"..."}` -> GitHub secret `SLACK_WEBHOOK` in `repo-a`
- `secrets/github/repo-a/.env` with `NPM_TOKEN=...` -> GitHub secret `NPM_TOKEN` in `repo-a`
- `secrets/github/_shared/ORG_TOKEN` -> synced to every configured shared target repo

To remove a shared secret from every target repository, delete its file, encrypt, then run:

```bash
hops secrets sync github --cleanup
```

Vault sync reads only untracked, gitignored files below
`<plaintext_dir>/<vault.path>`:

```bash
export VAULT_TOKEN=root # local development only
hops secrets sync vault --no-port-forward --yes
```

Vault rules:

- A `.json` object becomes one KV path; nested JSON values are stored as JSON strings.
- Plain files in a directory roll up to one KV path keyed by filename.
- A `.env` file rolls up to its directory's KV path as key/value properties.
- Paths are relative to the configured Vault root; `path_prefix` optionally prepends a remote prefix.
- KV v1 and v2 are supported. Unchanged maps are skipped and unspecified remote paths are never pruned.
- The writer token is read only from `VAULT_TOKEN` (or `token_env`) and values are sent in the HTTP request body, never command arguments or logs.
- Every input is validated before Vault is contacted. Symlinks, traversal, tracked files, non-ignored files, collisions, invalid paths, binary input, and oversized batches fail closed.
- When an unreachable address is loopback and `kube.enabled` is true, Hops opens a quiet `kubectl port-forward`. Remote addresses never fall back implicitly; pass `--port-forward` to request that override explicitly, or `--no-port-forward` to require the configured address.

Examples:

- `secrets/vault/sample-app/stripe/.env` -> KV `sample-app/stripe`
- `secrets/vault/sample-app/oidc.json` -> KV `sample-app/oidc`

## Create a Local Control Plane (standalone mode)

The following is the separate non-GitOps workflow. Use it when the local
control plane is being used imperatively to bootstrap an AWS/cloud environment,
or when no `gitops cluster` controller owns the backend.

```bash
# 1) Install/select the cluster and Docker providers.
hops local install --cluster-provider kind --docker-provider dory

# 2) Start local k8s + Crossplane + providers + local registry
hops local start

# 3) Configure AWS provider-family + ProviderConfig from your AWS profile
hops local aws --profile <aws-profile>

# 4) Configure GitHub provider + ProviderConfig from your gh auth login
hops local github --owner <org-or-user>

# 5) Configure Zitadel provider + ProviderConfig from the AuthStack PAT Secret
hops local zitadel --source-context pat-local --domain auth.ops.com.ai

# 6) Install a Crossplane configuration package from an Upbound-format XRD project
hops config install --repo hops-ops/aws-auto-eks-cluster --version v0.11.0
```

### Cluster and Docker providers

`hops local` separates Kubernetes node provisioning from the Docker engine:

- **colima** — a VM running dockerd + k3s. macOS/Linux; supports `--cpus`,
  `--memory`, `--disk`, and `hops local resize`.
- **kind** — cluster nodes as docker containers on any reachable docker
  daemon: Docker Desktop, colima's dockerd, or CI runners. No VM of its own,
  so sizing flags don't apply (size the docker daemon instead); requires
  kind >= v0.27.
- **dory** — [dory](https://augani.github.io/dory) stock app: shared Apple
  Silicon engine + product k3s. Enable Kubernetes **in the Dory app** (hops
  does not fork Dory or call `dory k8s enable`). Package installs use the same
  **in-cluster** `registry:2` as other backends (Crossplane pulls
  `registry.crossplane-system.svc.cluster.local:5000`). Docker push uses the
  k3s **NodePort** on the engine docker bridge (`{dory-k8s-ip}:30500`) because
  dockerd runs *inside* the engine — Mac `localhost` is the wrong plane. The
  VM is sized in the Dory app, so hops sizing flags don't apply.
- **orbstack** — [OrbStack](https://orbstack.dev)'s built-in single-node k3s
  (context `orbstack`). Memory goes back to macOS when idle, any Mac path
  works as a `hostPath` at the same path, and Istio runs in ambient mode.
  `--cluster-provider orbstack` implies `--docker-provider orbstack`. See
  [Using OrbStack](#using-orbstack).

Select both dimensions explicitly:

```bash
hops local start --cluster-provider kind --docker-provider dory --cluster-name hops
```

The chosen pair is persisted to `~/.hops/local/providers.json` on a successful
start, so later commands can target the same cluster without repeating flags.

Unless `--context` is given, kubectl commands automatically use the backend's
kubeconfig context (`colima`, `kind-hops`, `hops-dory`, or `orbstack`),
regardless of your current-context.

#### Using OrbStack

```bash
brew install --cask orbstack        # or: hops local install --cluster-provider orbstack
hops local start --cluster-provider orbstack
```

`hops local start` runs `orb start k8s`, which enables OrbStack's Kubernetes and
starts OrbStack if needed without restarting its other containers. OrbStack
switches the kubeconfig current-context to `orbstack` when the cluster comes
up, so hops switches it back to the context you had. `hops local destroy` runs
`orb delete k8s` (cluster data is deleted and Kubernetes is disabled).

k3s runs on OrbStack's dockerd, which resolves `*.svc.cluster.local`, so
packages are pushed to and pulled from
`registry.crossplane-system.svc.cluster.local:5000`. The only node wiring is
listing that registry in `~/.orbstack/config/docker.json` `insecure-registries`
(it serves a self-signed certificate). That step runs once and restarts the
engine. `hops local up` with the orbstack provider also points istio-cni at
the k3s CNI paths (`/var/lib/rancher/k3s/...`), which ambient capture needs.

The VM is sized with `orb config set cpu <n>` / `orb config set memory_mib
<mib>` (a ceiling; unused memory is returned to macOS), so hops sizing flags
don't apply. To reach `*.k8s.orb.local` and Service domains from the Mac, allow
**Local Network** access for your terminal and for your browser's helper
process in System Settings → Privacy & Security.

#### Using dory

Stock Dory only (brew cask / [Dory.app](https://augani.github.io/dory)). No hops
fork of Dory required.

```bash
# 1. Open Dory.app — engine healthy (not "needs attention")
# 2. Enable Kubernetes in the app; wait until the cluster is running
#    (product container is usually named dory-k8s)
# 3. Bootstrap Crossplane + local package registry
hops local start --cluster-provider dory --docker-provider dory
```

On start/activate, hops:

- merges stock `~/.kube/dory-config` into `~/.kube/config` as context **`hops-dory`**
  (override with `--dory-name <name>` or `HOPS_DORY_NAME`; persisted in `~/.hops/local/dory-name`)
- runs `kubectl config use-context hops-dory`
- creates/uses a docker context of the same name → `unix://$HOME/.dory/dory.sock`

`--dory-name` is intentionally **not** `--name`. Workspace GitOps uses `--name`
for the Kubernetes namespace.

So you should **not** need:

```bash
export KUBECONFIG=$HOME/.kube/dory-config
export DOCKER_HOST=unix://$HOME/.dory/dory.sock
```

```bash
hops local start --cluster-provider dory --docker-provider dory
hops local start --cluster-provider dory --docker-provider dory --dory-name mine
hops local gitops environment ./.gitops/local/environment.yaml --name alice

kubectl get nodes          # context hops-dory
docker info                # context hops-dory
hops local doctor
hops local github -o hops-ops
hops config install --path … --cluster-provider dory --docker-provider dory
```

Alternatively, use kind on Dory's docker socket (no product k3s):

```bash
docker context use dory   # product context from Dory.app
hops local start --cluster-provider kind --docker-provider dory --cluster-name hops
```

**CI:** `.github/workflows/on-pr-dory-smoke.yaml` runs on a **self-hosted**
Apple Silicon Mac labeled `hops-dory` (opt-in with PR label `test-dory` or
`workflow_dispatch`). Stock Dory only — no fork build, no Colima sock.
Offline runner → job waits. The session is **env-only** so your desktop
defaults never change: `DOCKER_HOST=unix://$HOME/.dory/dory.sock`, a
job-private `KUBECONFIG`, and `HOPS_DORY_DESKTOP=0` (hops skips
`use-context` / docker context switching). No `destroy`/`stop` of
`dory-k8s`. After start/doctor/registry, it path-installs the in-repo
fixture `tests/fixtures/config-smoke` (`hops config install --path …`) and
applies a namespaced ConfigMap XR under `hops-ci`. See the workflow header
for runner setup.

#### Dory architecture (why troubleshooting is different)

Two network planes matter. Mixing them up is the usual failure mode.

| Plane | Who | Where | Role |
|-------|-----|--------|------|
| **Engine Docker** | `docker` CLI via `~/.dory/dory.sock` | Linux VM (dockerd) | build/push images |
| **Cluster** | kubectl / Crossplane pods | k3s inside `dory-k8s` | run control plane + pull packages |

Package registry model (same idea as colima/kind, adapted to Dory):

- **Pull (Crossplane):** in-cluster Service  
  `registry.crossplane-system.svc.cluster.local:5000` over **HTTPS**
- **Push (docker on the engine):** k3s **NodePort** on the docker bridge  
  `{dory-k8s-ip}:30500` (not Mac `localhost:30500`)
- **TLS:** hops generates a self-signed CA/server cert (`Secret hops-local-registry-tls`)
  and patches Crossplane to trust that CA. Plain HTTP fails package unpack
  (`http: server gave HTTP response to HTTPS client`).

Do **not** put `host.dory.internal` in Crossplane package refs. That name exists
on the **node** `/etc/hosts`, not in pod CoreDNS, and is the wrong plane for
Crossplane's package manager.

#### Dory troubleshooting

**Engine won't start / thrash / `HV_BAD_ARGUMENT` (big Macs)**

The failure we hit in practice: on a **large laptop** (e.g. **128 GB** host
RAM), Dory's UI **Recommended** / host-scaled default for guest engine memory
was **~half of host RAM → 64 GB** (`DORYD_MEMORY_MB=65536`). That is not
"you need 64 GB of containers" — it is an aggressive ceiling. On Apple Silicon,
Hypervisor.framework often rejects creating a VM that large
(`HV_BAD_ARGUMENT`), so the engine never stays healthy and the UI looks broken
even though a **4 GB** engine works fine.

```bash
# Pin sane resources (4 GiB / 4 CPUs is enough for hops local)
defaults write com.pythonxi.Dory dory.engineMemoryMB -int 4096
defaults write com.pythonxi.Dory dory.engineCPUCount -int 4

# Confirm the LaunchAgent is not still on 65536:
launchctl print "gui/$(id -u)/dev.dory.doryd" 2>/dev/null | grep DORYD_MEMORY
# Live engine cmdline should show --mem-mb 4096, not 65536:
ps aux | grep 'dory-hv engine' | grep -v grep
```

In the Dory app **Resources** panel: set memory to **~4 GB** (8 GB is usually
fine too). **Do not apply Recommended** if it offers tens of GB on a high-RAM
Mac.

Then fully restart the engine (quit Dory, ensure no thrashing `doryd`/`dory-hv`,
reopen or `dory engine wake`). Once guest RAM is modest, the rest of hops local
is ordinary.

**Docker socket path**

Stock Docker API socket is:

```text
unix://$HOME/.dory/dory.sock
```

There is no `~/.dory/engine.sock` for the host Docker API. hops uses `dory.sock`
only. Prefer the docker context hops creates (`hops-dory`) over manual
`DOCKER_HOST`.

**Kubernetes missing / `no dory-k8s container`**

k3s is product-owned. hops does not run `dory k8s enable`.

1. Install the Kubernetes component if needed: `dory component install kubernetes`
2. Enable Kubernetes in the Dory app UI
3. Wait until a `dory-k8s` container is running: `docker ps` (with context hops-dory)
4. Re-run `hops local start --cluster-provider dory --docker-provider dory`

**`k ctx` has no dory / hops-dory entry**

Stock Dory writes `~/.kube/dory-config` (context often named `default`). hops
merges that into `~/.kube/config` as **`hops-dory`** on activate/start. If the
merge is missing:

```bash
hops local doctor --cluster-provider dory --docker-provider dory
kubectl config get-contexts   # expect hops-dory
kubectl config use-context hops-dory
```

**Configuration Installed=False / HTTPS error**

```text
http: server gave HTTP response to HTTPS client
```

Crossplane always pulls packages with HTTPS. The local registry must be TLS
(hops sets this up). If you have an old HTTP-only registry Deployment:

```bash
kubectl -n crossplane-system delete deploy registry
kubectl -n crossplane-system delete secret hops-local-registry-tls
hops local start --cluster-provider dory --docker-provider dory
```

**docker push to localhost:30500 fails (connection refused / HTTPS to HTTP)**

With the docker context pointed at Dory, **`localhost` is the engine VM**, not
the Mac. hops pushes to `{dory-k8s container IP}:30500` and marks the engine
docker bridge as an insecure registry for that self-signed TLS endpoint.
Check:

```bash
docker context show          # hops-dory
hops local doctor            # "package push registry reachable (…:30500)"
```

Do not rely on Mac `kubectl port-forward` for engine-side `docker push`.

**Engine docker broken after daemon.json / dockerd kill**

Prefer Dory's own recovery:

```bash
dory repair dockerd --apply
dory engine wake
dory readiness
```

Avoid raw `kill` of dockerd inside the guest unless you are prepared to wait for
`dory repair` / LaunchAgent recovery (`live-restore` helps but is not magic).

**Useful diagnostics**

```bash
dory doctor
dory readiness
hops local doctor --cluster-provider dory --docker-provider dory
docker context show
kubectl config current-context
kubectl get configuration,provider -A
kubectl -n crossplane-system get deploy,svc,secret | grep -E 'registry|crossplane|hops-local'
```

### Local provider setup and auth

`hops local aws`, `hops local github`, and `hops local zitadel` install the provider package and bootstrap auth into a local control plane. The exception is `--refresh`, which updates credentials only.

#### AWS auth

`hops local aws` installs the AWS provider package and uses your AWS CLI configuration to generate credentials for it.

```bash
# Use an explicit AWS profile
hops local aws --profile hops

# Refresh only the Secret credentials without re-applying the Provider or ProviderConfig
hops local aws --profile hops --refresh
```

How it works:

- Resolves the profile in this order: `--profile`, `AWS_PROFILE`, `AWS_DEFAULT_PROFILE`, then interactive prompt.
- Runs `aws configure export-credentials --format process`.
- If the selected profile needs AWS SSO login, it runs `aws sso login --profile <profile>` and retries once.
- Applies the AWS provider package unless `--refresh` is used.
- Writes the generated credentials into a Kubernetes Secret, defaulting to `default/aws-creds`.
- Applies an AWS `ProviderConfig` named `default` unless `--refresh` is used.
- Supports overrides for namespace, Secret name, ProviderConfig name, provider name, and provider package.

#### GitHub auth

`hops local github` installs the GitHub provider package and uses your GitHub CLI login to generate credentials for it.

```bash
# Use an explicit owner
hops local github --owner hops-ops

# Refresh only the Secret credentials without re-applying the Provider or ProviderConfig
hops local github --owner hops-ops --refresh
```

How it works:

- Resolves the owner in this order: `--owner`, `GH_OWNER`, `GITHUB_OWNER`, then interactive prompt.
- Uses your current `gh auth token`.
- If `gh` is not authenticated, it runs `gh auth login` and retries once.
- Applies the GitHub provider package unless `--refresh` is used.
- Writes the generated credentials into a Kubernetes Secret, defaulting to `default/github-creds`.
- Applies a GitHub `ProviderConfig` named `default` unless `--refresh` is used.
- Supports overrides for namespace, Secret name, ProviderConfig name, provider name, and provider package.

#### Zitadel auth

`hops local zitadel` installs the Zitadel provider package and creates a Zitadel `ProviderConfig` for consumer stacks that need to author Zitadel resources from the local control plane.

```bash
# Read the AuthStack iam-admin PAT from a target cluster and create default/zitadel-credentials + ProviderConfig/default
hops local zitadel --source-context pat-local --domain auth.ops.com.ai

# Use an explicit token instead of reading the target cluster Secret
ZITADEL_ACCESS_TOKEN=<pat> hops local zitadel --domain auth.ops.com.ai

# Refresh only the Secret credentials without re-applying the Provider or ProviderConfig
hops local zitadel --source-context pat-local --domain auth.ops.com.ai --refresh
```

How it works:

- Resolves the access token in this order: `--access-token`, `ZITADEL_ACCESS_TOKEN`, then the source cluster Secret.
- Defaults the source Secret to `pat-local/zitadel/iam-admin-pat` key `pat`.
- Writes the generated credentials JSON into a Kubernetes Secret, defaulting to `default/zitadel-credentials`.
- Applies a Zitadel `ProviderConfig` named `default` unless `--refresh` is used.
- Supports overrides for namespace, Secret name, ProviderConfig name, provider name, provider package, source context, source namespace, source Secret, source key, domain, port, and `insecure`.

## Config packages

`config install` and `config uninstall` operate on the currently connected Kubernetes cluster.

There are two different `config install` modes:

- Source-build mode via `--path` or `--repo` builds an Upbound-format XRD project locally, pushes the package through the local registry flow, and is intended for a local control plane started with `hops local start`.
- Remote-package mode via `--repo ... --version ...` skips the build and applies a pinned package reference directly, so it can work against non-local connected clusters too.

Common install flows:

```bash
# Build from the current directory when it is an Upbound-format XRD project
hops config install

# Build from an explicit local Upbound-format XRD project path
hops config install --path /path/to/project

# Install from a GitHub repo; interactive TTY runs ask whether to build from source
# or use a published version
hops config install --repo hops-ops/aws-auto-eks-cluster

# Force a source reload before re-applying
hops config install --repo hops-ops/aws-auto-eks-cluster --reload

# Set spec.skipDependencyResolution=true on the generated Configuration
hops config install --path /path/to/project --skip-dependency-resolution

# Apply a pinned remote package directly from ghcr.io
hops config install --repo hops-ops/aws-auto-eks-cluster --version v0.11.0
```

Common uninstall flows:

```bash
# Remove by explicit configuration name
hops config uninstall --name hops-ops-aws-auto-eks-cluster

# Remove by repo slug
hops config uninstall --repo hops-ops/aws-auto-eks-cluster

# Remove configurations derived from local build artifacts
hops config uninstall --path /path/to/project
```

Notes:

- `--reload` only applies to source installs: `--path` or `--repo` without `--version`.
- `--skip-dependency-resolution` sets `spec.skipDependencyResolution=true` on the generated `Configuration`.
- `config install --repo ...` now prompts in interactive terminals to choose between cloning/building from source or applying a published package version. Published-version prompts suggest the latest discovered tag by default and still accept arbitrary tags such as `pr-<gitsha>`.
- Non-interactive `config install --repo ...` keeps the previous default behavior and builds from source.
- `config install --repo ... --version ...` skips clone/build and applies the remote package directly.
- `config uninstall --repo ...` uses the cached `_output/*.uppkg` package identity when available. Without cached artifacts, it assumes the published OCI package is `ghcr.io/<org>/<repo>`.

## Commands

- `local install`
  - Runs `brew install colima`.
- `local reset`
  - Runs `colima kubernetes reset`.
- `local start [--bootstrap]`
  - Brings up the selected backend cluster (colima / kind / dory)
  - If Crossplane, k8s+helm providers, and the package registry are already
    Healthy/Available, skips helm repo update/upgrade and bootstrap reapply
    (fast resume). Pass `--bootstrap` to force a full helm upgrade + reapply.
  - Cold path: installs Crossplane, applies `bootstrap/` DRCs/providers/PCs,
    deploys the local HTTPS package registry, wires node/engine registry trust
- `local stop`
  - Runs `colima stop`.
- `local destroy`
  - Runs `colima delete --force`.
- `local uninstall`
  - Prompts for confirmation, then runs `brew uninstall colima`.
- `config install [--path <PATH>] [--reload]`
  - Targets the currently connected Kubernetes cluster
  - Source-build mode intended for a local control plane because it depends on the local registry flow
  - Runs `up project build` in `PATH` (defaults to current directory)
  - Loads generated `.uppkg` artifacts from `<PATH>/_output`
  - Pushes package images to the backend-specific registry endpoint selected by the CLI: `127.0.0.1:30500` when Docker runs locally, or `{dory-k8s-ip}:30500` for Dory
  - Applies Crossplane `Configuration` resources pointing at `registry.crossplane-system.svc.cluster.local:5000/...`
  - Supports `--skip-dependency-resolution`
- `config install --repo <org/repo> [--reload]`
  - Interactive terminals prompt for install mode: source build or published version
  - Published-version installs suggest the latest discovered tag by default and accept custom tags such as `pr-<gitsha>`
  - Non-interactive runs and `--reload` continue to use the source-build flow
  - Source-build mode is intended for a local control plane because it depends on the local registry flow
  - Source builds use local repo cache at `~/.hops/local/repo-cache/<org>/<repo>`
  - Source builds clone on first use, then fetch/pull on subsequent runs
  - Source builds run the same build/load/push/apply flow as `--path`
- `--reload`
  - Forces source-based config install (`--path` or `--repo` without `--version`) to delete existing `ConfigurationRevision` resources and matching `Function`/`FunctionRevision` package resources from the same sources, then re-apply the `Configuration`
  - Useful when re-running a config and you want Crossplane to re-create the current revision from source
- `config install --repo <org/repo> --version <tag>`
  - Remote-package mode that can target any connected cluster
  - Skips clone/build and applies `Configuration` with package `ghcr.io/<org>/<repo>:<tag>`
  - Uses configuration name `<org>-<package>` (for example `hops-ops-aws-auto-eks-cluster`)
  - Does not support `--reload`
  - Supports `--skip-dependency-resolution`
- `config uninstall --name <configuration-name>`
  - Deletes the target `Configuration`
  - Waits for package lock reconciliation
  - Prunes orphaned `Configuration`/`Function`/`Provider` packages and revisions no longer present in lock
  - Prunes orphaned `ImageConfig` rewrites for removed render functions
- `config uninstall --repo <org/repo>`
  - Uses package identity from cached `_output/*.uppkg` artifacts when available, so the repository and packaged OCI names may differ
  - Without cached artifacts, assumes the published OCI package is `ghcr.io/<org>/<repo>`
  - If cached repo exists at `~/.hops/local/repo-cache/<org>/<repo>`, also derives source hints from it for additional package pruning
- `config uninstall --path <PATH>`
  - Derives target configuration names from `<PATH>/_output/*.uppkg` image tags
  - Also derives package sources from those artifacts and prunes matching package resources (including Functions) if they remain
- `local aws [--profile <AWS_PROFILE>]`
  - Exports temporary AWS credentials with `aws configure export-credentials --format process`
  - Uses profile resolution order: `--profile` -> `AWS_PROFILE` -> `AWS_DEFAULT_PROFILE` -> interactive prompt
  - If AWS SSO token is missing/expired, runs `aws sso login --profile <profile>` and retries once
  - Applies `xpkg.crossplane.io/crossplane-contrib/provider-family-aws:v2.4.0`
  - Waits for `providerconfigs.aws.m.upbound.io` CRD to exist
  - Applies a Secret (`aws-creds`) and AWS `ProviderConfig` (`default`) in namespace `default`
  - `--refresh` updates only the Secret credentials and skips Provider/ProviderConfig apply
  - Supports overrides via `--namespace`, `--secret-name`, `--provider-config-name`, `--provider-name`, and `--provider-package`
- `local github [--owner <ORG_OR_USER>]`
  - Exports your current GitHub CLI token with `gh auth token`
  - Uses owner resolution order: `--owner` -> `GH_OWNER` -> `GITHUB_OWNER` -> interactive prompt with your authenticated `gh` login as the default
  - If GitHub CLI is not authenticated, runs `gh auth login` and retries once
  - Applies `xpkg.crossplane.io/crossplane-contrib/provider-upjet-github:v0.19.0`
  - Waits for `providerconfigs.github.m.upbound.io` CRD to exist
  - Applies a Secret (`github-creds`) and GitHub `ProviderConfig` (`default`) in namespace `default`
  - `--refresh` updates only the Secret credentials and skips Provider/ProviderConfig apply
  - Supports overrides via `--namespace`, `--secret-name`, `--provider-config-name`, `--provider-name`, and `--provider-package`
- `validate generate-configuration [--path <PATH>] [--api-path <APIS_PATH>]`
  - Reads `<PATH>/upbound.yaml` and writes `<APIS_PATH>/configuration.yaml`
  - Auto-detects `--api-path` via `apis/*/definition.yaml` when omitted
  - Ensures `apis/**/configuration.yaml` is present in `<PATH>/.gitignore` (unless `--no-gitignore-update`)
- `scan [--profile <PROFILE>] [--member-role <ROLE>] [--region <REGION>]... [--output <DIR>]`
  - Reads an existing AWS organization from its management account and writes observe-only manifests and a report
  - `--demo` scans a built-in made-up organization; `--record <DIR>` and `--replay <DIR>` save and reuse the AWS answers
  - Every flag is listed under [Scan an existing AWS organization](#scan-an-existing-aws-organization)
- `scan check <install|apply|start|cluster|stop|mutations>`
  - Applies a scan's output to a disposable kind cluster, checks what it adopts, and asks CloudTrail for writes
  - Refuses a context whose name does not start with `kind-hops-scan-check`
  - `scripts/scan-check.sh` makes the cluster and runs the steps in order
- `xr observe --kind <KIND> --name <NAME> --namespace <NAMESPACE> --aws-region <REGION>`
  - Generates an observe-only XR manifest for an existing resource
  - Loads the live XR from the cluster when present
  - Enriches the manifest with live AWS discovery for supported XR kinds such as `AutoEKSCluster` and `Network`
  - Supports `--output` and `--apply`
- `xr adopt --kind <KIND> --name <NAME> --namespace <NAMESPACE>`
  - Lists managed resources that belong to the XR and renders metadata patches needed for adoption
  - For `AutoEKSCluster`, uses the composite-specific label `hops.ops.com.ai/autoekscluster=<name>`
  - Only emits patches for resources whose external name is missing or blank and can be resolved for that kind
  - Supports `--apply`, `--output`, and `--recursive`
- `xr manage --kind <KIND> --name <NAME> --namespace <NAMESPACE>`
  - Generates the final managed XR manifest from an observed or adopted XR already in the cluster
  - Supports `--output` and `--apply`
- `xr orphan --kind <KIND> --name <NAME> --namespace <NAMESPACE>`
  - Renders managed-resource patches that remove `Delete` from management policies
  - Supports `--apply` and `--output`
- `xr migrate --kind <KIND> --name <NAME> --source-context <CONTEXT> --source-namespace <NAMESPACE> --target-context <CONTEXT> --target-namespace <NAMESPACE>`
  - Recursively compares the source and target XR composition graphs
  - Requires the target XR and its composed resources to be observe-only
  - Copies existing `crossplane.io/external-name` identities to matching target managed resources
  - Supports status-gated graphs by reporting source resources not rendered in the target as deferred
  - Plans without changing either cluster by default; `--apply` patches only the target
  - Never orphans, deletes, or changes management policies on the source XR

## XR workflow

Typical reclaim flow:

```bash
# 1) Observe the existing resource into an XR manifest
hops xr observe --kind AutoEKSCluster --name pat-local --namespace default --aws-region us-east-2 --output observed.yaml

# 2) Apply the observe XR if desired
kubectl apply -f observed.yaml

# 3) Render and apply adoption patches for the next set of managed resources
hops xr adopt --kind AutoEKSCluster --name pat-local --namespace default --apply

# 4) Repeat adopt until no more patches are needed, or use --recursive
hops xr adopt --kind AutoEKSCluster --name pat-local --namespace default --recursive --apply

# 5) Convert the XR into a managed manifest
hops xr manage --kind AutoEKSCluster --name pat-local --namespace default --output managed.yaml
```

Notes:

- `xr adopt` only patches resources it can identify for the selected XR kind.
- A blank `crossplane.io/external-name` is treated as missing.
- `AutoEKSCluster` adoption currently resolves identities for supported managed kinds such as IAM attachments and KMS keys.

### Cross-control-plane migration staging

Create the same XR in the target control plane with
`managementPolicies: [Observe, LateInitialize]`, and wait for its composition
graph to render. Then inspect the migration plan:

```bash
hops xr migrate \
  --kind RegistryCache \
  --name production \
  --source-context kind-hops-aws-bootstrap \
  --source-namespace default \
  --target-context arn:aws:eks:us-east-2:065328823520:cluster/production \
  --target-namespace production
```

The command matches recursively composed managed resources by their composition
path, API group, and kind. A status-gated target may initially be a strict
subset of the source; source-only resources are reported as `DEFER` until an
earlier identity patch lets the target render them. Apply the verified identity
patches with `--apply`, wait for the graph to expand, and repeat until
`deferred: 0`. The command still fails if the target has a resource absent from
the source, a source external name is missing, the target allows creation or
mutation, or a target already has a different external name. This command
stages adoption only; source orphaning and target promotion remain separate,
explicit cutover steps.

## Logging

Set `LOG_LEVEL` to control output (default: `info`):

```bash
LOG_LEVEL=debug hops local start
```

## Development

```bash
cargo test
```

### Local JSON contract (v1)

`hops local status --all --json` and `hops local env list --json` emit a single
`schema_version: 1` document. Canonical examples are in
`tests/fixtures/local-json/v1/`. Text output is unchanged when `--json` is absent.
Status reports only the recorded machine context, never the ambient current
context. Workspace bindings that differ are `context_mismatch`; missing context,
absent record, unreachable cluster, empty resources (`not_found`), malformed JSON,
and degraded readiness remain distinct. RBAC denials are `forbidden`; missing
resource types are `unavailable`, distinct from an empty successful query
(`not_found`). An unknown `--name` fails before health queries or JSON output. `--check --json` prints the document
before returning nonzero when readiness is not established.

Catalog entries include stable `id`, template `name`, `runtime_name`, `source`,
`enabled`, and a safe `last_error` code (`reconciliation_failed`) rather than raw
subprocess output. Use the **stable ID** as the positional selector for
`hops local env enable <id>` or `hops local env disable <id>`; template names can
be ambiguous across worktrees. Disable unregisters and prunes resources.

Both documents cap records at 256 and UTF-8 stdout at 1,048,576 bytes including
the newline. Catalog order is ID; workspace order is namespace then Environment
path. `truncation.records_omitted` counts every omitted record. Oversized fixed
envelopes fail with a bounded error instead of emitting partial JSON. Read modes
never reconcile, activate, or heal resources. JSON action output is not provided;
action callers should reread catalog and status after a successful command.
