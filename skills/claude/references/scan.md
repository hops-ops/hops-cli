# Scan an existing AWS organization

## Overview

`hops scan` reads an existing AWS organization and writes Hops manifests (Crossplane
XRs) that import what it found, with a report. Every manifest is observe-only
(`managementPolicies: ["Observe"]`). The command changes nothing in AWS and applies
nothing to a cluster.

Use it when somebody has AWS accounts and wants to know what Hops can adopt. For one
XR that is already in a cluster, use the [XR workflow](xr-workflow.md) instead.

## Rules when you run it for somebody

- Start with `--demo`. It needs no AWS access and shows the real output shapes.
- Before a real scan, ask which AWS profile, which member role and which regions to
  use. Do not try profiles or roles to see which ones work.
- Ask before you run `hops scan check start` or `scripts/scan-check.sh run`: they put
  AWS credentials into a cluster.
- Never change `managementPolicies` in a generated file unless you were asked to.
  `[Observe]` is what keeps the files read-only.
- Treat the output, a `--record` directory and Terraform state as confidential. The
  first two hold account e-mails and Identity Center users. Terraform state can hold
  secrets in plain text.
- Report "adopted" as "an import was written". Say "exact" or "proven" only from
  `report/plan.md` or `report/cluster.md`.
- Always report the "Did not fit" and "Could not read" sections of `report/report.md`
  together with the percentage.

## Quick start

```bash
# 1. The built-in made-up organization. No AWS access.
hops scan --demo --name acme --output acme-demo

# 2. A real scan, from the management account. Only reads AWS.
hops scan \
  --profile acme-management \
  --member-role AcmeReadOnly \
  --region us-east-1 --region eu-west-1 \
  --name acme \
  --output acme-org \
  --record acme-recording

# 3. The same scan again from the recording. No AWS access.
hops scan --replay acme-recording --output acme-org-replayed
```

Read `report/report.md` in the output directory first.

- `--output` and `--record` must be empty or not exist, and `--record` cannot be inside
  `--output`. This is checked before anything is read. A scan that stopped with an error
  can leave files in `--record`: use a new directory for the next try.
- A recording keeps its flags in `scan-flags.json`. A replay takes `--region`, `--only`,
  `--name`, `--namespace` and `--provider-config` from there when they are left out, and
  always the member role. A `--region` or `--only` that differs is refused, with the flag
  named. Another name, namespace or provider config is used as given.
- A recording without `scan-flags.json` is from an older version. The scan warns, and the
  replay needs the same `--region` and `--only` flags as the recorded scan. Without them
  the missing answers are listed as `NotRecorded` under "Could not read".

## What it can and cannot do in AWS

The scan runs the `aws` CLI. `src/commands/scan/aws.rs` checks every operation before
the process is started, and refuses it unless all of this holds:

1. Its name starts with `describe-`, `list-`, `get-`, `batch-get-` or `search-`, or it
   is `cloudtrail lookup-events`.
2. It is not on the denied list (below).
3. A part of the scan has registered it.

99 operations pass. That is the number of distinct entries in the `OPERATIONS` lists
under `src/commands/scan/`, and every report prints it. One of them, `cloudtrail
lookup-events`, is used only by `hops scan check mutations`.

`sts assume-role` is the one call outside this check. The scan makes it for
`--member-role`, and passes the AWS-managed `ReadOnlyAccess` policy as session policy,
so the session is read-only whatever the role allows.

Denied, although their names look like reads:

| Service | Operations |
|---------|------------|
| Secrets Manager | `get-secret-value`, `batch-get-secret-value` |
| SSM | `get-parameter`, `get-parameters`, `get-parameters-by-path` |
| S3 | `get-object` |
| SQS | `receive-message` |
| Lambda | `get-function` |
| ECR | `get-authorization-token`, `get-login-password` |
| STS | `get-session-token`, `get-federation-token` |
| EKS | `get-token` |
| IAM | `get-ssh-public-key` |

Credentials from `--profile` and `--account-profile` are used as they are, without the
`ReadOnlyAccess` cap. The operation check still applies to them.

## Access

- `aws` CLI v2 on PATH. `--demo` and `--replay` do not need it.
- Run it with credentials for the organization's **management account**. Without
  `--profile`, the `aws` CLI picks the credentials as it always does.
  A member account that is a delegated administrator of the organization works too. The
  management account is then entered like any other: it needs the member role or a profile.
  From any other member account the scan stops, writes nothing, and names the management
  account to use.
- Every ACTIVE account of the organization is read. When the caller is in no
  organization, only the caller's own account is.
- An account is reached through its `--account-profile`, else the caller's own
  credentials if it is the caller's account, else `--member-role`.
- `--member-role` is a role name, not an ARN. The role must exist in each member
  account and trust the caller. The generated Foundation names the same role as the
  one the control plane assumes later (`OrganizationAccountAccessRole` when none was
  given).
- An account that cannot be reached does not stop the scan. Its reads are listed under
  "Could not read", its resources are in no count, and its security checks are
  undecided. The account itself is still imported from the organization's list.
- Two things stop the scan: a failed `sts get-caller-identity`, and a member account that
  may not list the organization's accounts.

## Flags

| Flag | Default | Purpose |
|------|---------|---------|
| `--output <DIR>` | `hops-scan` | Directory to write into; must be empty or not exist |
| `--profile <PROFILE>` | the `aws` CLI's own choice | Profile for the management account |
| `--region <REGION>` | every region enabled in each account | Region to scan (repeatable) |
| `--member-role <ROLE>` | none | Role to assume in member accounts, capped at `ReadOnlyAccess` |
| `--account-profile <ID=PROFILE>` | none | Profile for one member account (repeatable) |
| `--record <DIR>` | none | Also save every AWS answer; must be empty or not exist |
| `--replay <DIR>` | none | Read answers from a recording instead of AWS, with the flags it was made with |
| `--demo` | off | Scan a built-in made-up organization; ignores `--region` |
| `--only <PART>` | every part | `identity_center`, `ipam`, `network`, `eks`, `ecr`, `security` (repeatable); the organization is always read |
| `--concurrency <N>` | `8` | AWS reads in flight at once, 1 to 64 |
| `--name <NAME>` | `foundation` | Name of the generated Foundation |
| `--namespace <NS>` | `default` | Namespace of the generated manifests |
| `--provider-config <NAME>` | `default` | AWS ProviderConfig the Foundation uses |
| `--plan` | off | Run the plan check after the scan |
| `--packages-dir <DIR>` | none | One checkout per Hops package, for `--plan` |
| `--package <DIR>` | none | One checkout that replaces the kinds it defines (repeatable), for `--plan` |
| `--terraform-state <FILE>` | none | State that manages some of what is scanned (repeatable) |
| `--pricing <FILE>` | none | Rates for the price section |

`--demo` and `--replay` cannot be combined with each other or with `--profile`,
`--member-role`, `--account-profile` or `--record`.

With `--only`, the report and the generated README name the parts that were left out, and
the percentages are of the parts scanned. In `report/report.json`, `summary.partial` is
true and `coverage` has `leftOutByOnly` for each part. Say so when you report a percentage.

## Output

```text
acme-org/
  README.md                 what was adopted, what to install, order to apply in
  .gitignore                leaves out report/
  foundation/<name>.yaml    organization, accounts, Identity Center, IPAM, some networks
  ipams/                    IPAMs that did not go into the Foundation
  networks/                 VPCs that did not go into the Foundation
  clusters/                 EKS clusters; node groups, pod identities, IRSA roles below each
  registry-caches/          ECR pull-through caches
  report/
    report.md               read this first
    report.json             the same, for programs
    inventory.json          everything that was read
    plan.md                 with --plan
    leave-terraform.md      with --terraform-state
    pricing.example.yaml    without --pricing
```

Below `ipams/`, `networks/`, `clusters/` and `registry-caches/`, files are grouped by
account name and region. A directory is there only when something is in it.

`report/` is git-ignored: it names the identity that scanned, holds everything that was
read, and changes with every scan. Leave it in place, because `hops scan check` reads
`report/report.json` and `report/inventory.json`.

Every resource the scan saw is in exactly one of these states:

| State | Meaning |
|-------|---------|
| Adopted | An observe-only import of it is in a generated file |
| Did not fit | Hops models this kind, but this resource is in no file; the report says why |
| Out of scope | Seen and left alone on purpose; the report says why |

The percentage is adopted / (adopted + did not fit). Out-of-scope resources and failed
reads are in neither number. "Adopted" does not mean that the import is exact.

## Plan check (`--plan`)

```bash
hops scan --replay acme-recording --output acme-plan \
  --plan --packages-dir ~/hops-packages
```

- Renders every generated file with the Hops packages and compares each rendered
  import with what the scan read. Reads no cluster and makes no AWS call of its own.
- Needs a running Docker daemon and a `crossplane` CLI (v2.5.1 works; one that is too
  old is refused). A missing tool is reported before the scan starts.
- Fetches no package. `--packages-dir` holds one checkout per package, at the versions
  the control plane has. `--package` replaces one of them, for example with a branch.
- **Proven** means: every rendered resource that imports it is `["Observe"]`, finds the
  live resource, and would change nothing on it. The proven percentage is
  proven / (adopted + did not fit).
- Anything it cannot establish counts as not proven.
- It proves nothing about other package versions, and is not confirmed against a real
  cluster. Kubernetes objects and Helm releases are listed, not judged.
- The command succeeds whatever the result. Read `report/plan.md`.
- With `--plan`, the generated README and the report also say which packages, providers
  and functions the files need. Without it they say "Not verified".

## Check on a throwaway cluster

`scripts/scan-check.sh`, in the hops-cli repository, applies the files to a new kind
cluster, lets the AWS providers observe, and then asks CloudTrail for writes. It needs
`kind`, `helm`, `kubectl`, `docker` and `hops` on PATH.

```bash
CHECK="$PWD/acme-check.kubeconfig"   # absolute, and a new file

# Reaches no AWS
scripts/scan-check.sh up --kubeconfig "$CHECK" --output acme-org \
  --suffix acme --packages-dir ~/hops-packages
scripts/scan-check.sh offline --kubeconfig "$CHECK" --output acme-org

# Gives the cluster credentials, and reads AWS
scripts/scan-check.sh run --kubeconfig "$CHECK" --output acme-org \
  --credentials acme-read-only.ini --member-role AcmeReadOnly \
  --region us-east-1 --region eu-west-1 \
  -- --profile acme-management

scripts/scan-check.sh down --kubeconfig "$CHECK"
```

The script calls these steps, which also work on their own:

| `hops scan check` | What it does |
|-------------------|--------------|
| `install` | Installs functions, providers (stopped) and the packages |
| `apply` | Applies the files; writes `report/apply.md` |
| `start` | Gives the providers credentials and starts them; from here the cluster reads AWS |
| `cluster` | Checks every composed resource; writes `report/cluster.md` |
| `stop` | Stops the providers and deletes the credentials Secret |
| `mutations` | Asks CloudTrail for writes; writes `report/mutations.md` |

- **Only its own cluster.** The context name must start with `kind-hops-scan-check`, the
  kubeconfig must not be `~/.kube/config`, and the API server must be on this machine.
- **Credentials.** `--credentials` is an AWS credentials file: `[default]` for the
  management account, `[222222222222]` for a member account. Use read-only credentials
  of a session that expires. `--member-role` is assumed from `[default]` with
  **everything that role allows**: unlike in the scan, nothing caps it. Name a
  read-only role.
- **The member role is used twice.** The providers assume it, and `mutations` reads
  CloudTrail in the member accounts through it. Give `--member-role` again after `--` only
  to have `mutations` use another role. Without a role or `--account-profile` those
  accounts are not read and the check fails.
- **`cluster` fails** when an AWS resource is not observe-only or the cluster could not
  be read. It does not fail on differences: read `report/cluster.md`.
- **`mutations` fails** when it finds a write by the scan or the check, when an account
  and region could not be read in full, or when it was read too early. CloudTrail can
  take about 15 minutes to hold an event; `--wait` (which the script passes) waits.
  Writes by other Crossplane or Terraform installations are listed, not counted.
  Regions without a scanned resource are only looked at when named with `--region`.
- `offline` runs no provider, so nothing is observed and its figure is 0. It shows what
  the files compose and whether all of it is observe-only.
- `run` looks at the time since `run` began. Pass `--since YYYY-MM-DDTHH:MM:SSZ` with
  the time the scan began to cover the scan too.
- If Docker stops during `run`, the cluster comes back with credentials in it. Run
  `down` as soon as Docker is back.

## Leaving Terraform (`--terraform-state`)

```bash
terraform state pull > network.tfstate
hops scan --replay acme-recording --output acme-terraform \
  --terraform-state network.tfstate
```

- Accepts a state file (format 4), or the output of `terraform state pull` or
  `terraform show -json`. The scan never runs Terraform and never contacts a backend.
- Only what identifies a resource is kept: ids, ARNs, names, addresses, types. Other
  attributes, secrets included, are not kept, and errors do not quote values.
- `report/leave-terraform.md` lists, per state file, what the generated files take over,
  the `removed` blocks (Terraform or OpenTofu 1.7 and later) or `terraform state rm`
  commands that make Terraform forget it without destroying it, and what stays and why.
- None of those steps has been run. Without `--plan`, "taken over" means only that an
  import was written. Add `--plan` before anybody uses the steps: then only resources
  that were proven are handed over.

## Security score and price

- The report has a security score: passed / (passed + failed) over one result per check
  and account. A check that could not be decided is in neither number. The checks name
  their CIS AWS Foundations Benchmark v3.0.0 and Security Hub control where they have
  one. The score has no effect on the manifests.
- The report ends with counts for the move to managed mode. With `--pricing <FILE>` it
  also states a fixed price: base fee + each count × its rate. Without it, fill in
  `report/pricing.example.yaml` and scan again.

## Scanning again

The same organization, flags and `hops` version give the same files byte for byte,
except `report/`, unless something in AWS changed. So a new scan is a diff:

1. Scan into a new, empty directory.
2. Replace the committed files with the result. Remove files the new scan no longer
   writes.
3. `git diff` shows what changed in AWS.

A VPC can move between the Foundation and its own file under `networks/`. Take both
changes together. Two files that import the same VPC are a mistake, and removing an XR
that is allowed to delete can delete the VPC: make sure the old one is `[Observe]`
before it goes.

## Limits

- **A scan is a snapshot.** Changes made in AWS during or after the scan are not in it.
- **Unreleased packages.** The files use fields that, when this was written, only
  unreleased versions of the Foundation, Identity Center, Network, ECRRegistryCache and
  EKS packages (PodIdentity and IRSA among them) have. Scan with `--plan` against the
  packages of your control plane; the generated README then names every field a package
  does not define. Do not apply files a package does not fit.
- **Shared pod identity roles.** A role that several associations of one cluster share is
  one `PodIdentity`: the first service account is `serviceAccount`, the others are
  `additionalServiceAccounts`. A role with associations in more than one cluster, or with
  one that an add-on owns, does not fit, and neither do its associations.
- **In no count at all:**
  - services the scan does not read, such as S3 buckets
  - security groups other than the ingress rules of a cluster's own group, and log groups
  - IAM roles for service accounts of a cluster the scan did not read, or in another
    account than the cluster
  - Identity Center access control attributes, applications and trusted token issuers
  - what lives inside a cluster (NodePools, Helm releases, StorageClasses)
  - regions and accounts that were not scanned, and every read that failed
- **Partitions.** Without `--region`, regions are looked up in `us-east-1`, which works
  only in the commercial partition. EKS clusters in another partition do not fit.
- **People's data.** The files hold account e-mails, Identity Center users and tags.
  Search them before you share the repository.
