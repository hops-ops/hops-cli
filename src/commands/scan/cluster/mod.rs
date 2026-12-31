//! `hops scan check`: the proof that a scan's output, applied to a real
//! control plane, adopts what it scanned and changes nothing.
//!
//! The offline plan check (`verify`) predicts it from the scan's own
//! reading of AWS. This asks the two things that actually know: a cluster
//! whose providers observed the live resources, and CloudTrail.
//!
//! The steps, each a subcommand, in the order `scripts/scan-check.sh` runs
//! them against the disposable kind cluster it makes:
//! - `install`: functions, providers with their controllers stopped, and
//!   the packages the scan's XRs need (`install`). Reaches no AWS.
//! - `apply`: the generated manifests, server-side (`apply`). Crossplane
//!   composes; with no provider running, nothing is observed and nothing
//!   can reach AWS.
//! - `start`: the credentials Secret, the provider configs, and the AWS
//!   providers' controllers (`install::start`). From here to `stop` the
//!   cluster reads AWS. Adds to `report/check-starts.json` which accounts
//!   the providers were given credentials for and the access key ids of
//!   those credentials, never the secret parts.
//! - `cluster`: the check itself (`check`): every composed managed
//!   resource, whether it is observe-only, what its provider observed,
//!   whether anything it sets differs or anything it leaves out would
//!   change, and where that is not what the scan read. Writes
//!   `report/cluster.md` and `report/cluster.json`; fails when a resource of
//!   an AWS provider is not observe-only, and, with no report, when a kind
//!   could not be read.
//! - `stop`: the controllers, off again, and the credentials Secret deleted.
//!   Fails unless it then looked for both and found neither.
//! - `mutations`: CloudTrail's write events for the window, by the
//!   identities the scan and the check used (`mutations`): principals,
//!   session names and the access keys `start` recorded. Writes
//!   `report/mutations.md` and `report/mutations.json`; fails on any. A
//!   write by anyone else with the same provider software is listed, and
//!   is not one.
//!
//! # Assumptions
//! - The cluster is one this check's harness made and nobody else uses:
//!   `kube::Kubectl` refuses any other (a context not named
//!   `kind-hops-scan-check...`, the default kubeconfig, an API server that
//!   is not on this machine), and every step names its kubeconfig and
//!   context explicitly.
//! - A connection to that cluster may drop at any call: a call that got no
//!   answer is made again for a bounded time (`kube`), and what could not
//!   be read by then fails the step.
//! - `--output` is a directory `hops scan` wrote and nobody edited: the
//!   manifests it lists in `report/report.json`, and `report/inventory.json`.
//! - Only `mutations` talks to AWS from this process, through the scan's
//!   own read-only `AwsReader`. Only `start` reads the credentials file.

pub(super) mod apply;
mod check;
pub(super) mod install;
mod kube;
pub mod limits;
mod mutations;

pub use self::mutations::OPERATIONS;

use self::kube::{Cluster, Kubectl};
use super::aws::{AwsReader, LiveAws, LiveAwsConfig, ReplayAws};
use super::domains::{Inventory, Scope};
use super::verify::packages::{read_yaml, Packages};
use clap::{Args, Subcommand};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::error::Error;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Args, Debug)]
pub struct CheckArgs {
    #[command(subcommand)]
    step: Step,
}

/// The cluster a step runs against. Both are required: nothing is taken
/// from the default kubeconfig or the current context.
#[derive(Args, Debug)]
struct Target {
    /// Kubeconfig of the check cluster: a file of its own, never the default one
    #[arg(long, value_name = "FILE")]
    kubeconfig: PathBuf,

    /// Context of the check cluster; its name must start with kind-hops-scan-check
    #[arg(long)]
    context: String,
}

#[derive(Subcommand, Debug)]
enum Step {
    /// Install functions, providers (stopped) and the packages the scan's XRs need
    Install {
        #[command(flatten)]
        target: Target,
        /// Directory `hops scan` wrote
        #[arg(long, value_name = "DIR")]
        output: PathBuf,
        /// Directory holding one checkout per Hops package
        #[arg(long, value_name = "DIR")]
        packages_dir: Option<PathBuf>,
        /// A package checkout that replaces, for the kinds its XRDs define,
        /// the one under --packages-dir (repeatable)
        #[arg(long = "package", value_name = "DIR")]
        packages: Vec<PathBuf>,
    },
    /// Apply the scan's generated manifests, server-side
    Apply {
        #[command(flatten)]
        target: Target,
        /// Directory `hops scan` wrote
        #[arg(long, value_name = "DIR")]
        output: PathBuf,
    },
    /// Give the AWS providers credentials and start them. From here the cluster reads AWS.
    Start {
        #[command(flatten)]
        target: Target,
        /// Directory `hops scan` wrote
        #[arg(long, value_name = "DIR")]
        output: PathBuf,
        /// AWS credentials file (INI): [default] for the account the scan
        /// ran in, and a section named after an account id for credentials
        /// of that account. Without [default] the run is without the
        /// management account, and its resources are reported as not
        /// checked. Its contents are never printed.
        #[arg(long, value_name = "FILE")]
        credentials: PathBuf,
        /// Role the providers assume, from [default], in accounts with no
        /// section of their own. The session has all that role allows:
        /// name a read-only role.
        #[arg(long)]
        member_role: Option<String>,
    },
    /// Stop the AWS providers and delete the credentials Secret
    Stop {
        #[command(flatten)]
        target: Target,
    },
    /// Check every managed resource the applied XRs composed
    Cluster {
        #[command(flatten)]
        target: Target,
        /// Directory `hops scan` wrote
        #[arg(long, value_name = "DIR")]
        output: PathBuf,
        /// Read again every 30 seconds until the outcome has not changed
        /// for a minute and a half and every resource was reconciled, for
        /// at most this long
        #[arg(long, value_name = "MINUTES", default_value_t = 0)]
        settle_minutes: u64,
    },
    /// Ask CloudTrail for writes by the scan's and the check's identities
    Mutations(MutationArgs),
}

#[derive(Args, Debug)]
struct MutationArgs {
    /// Directory `hops scan` wrote
    #[arg(long, value_name = "DIR")]
    output: PathBuf,

    /// Start of the window, UTC: YYYY-MM-DDTHH:MM:SSZ (before the scan, or before `start`)
    #[arg(long)]
    start: String,

    /// End of the window, UTC: YYYY-MM-DDTHH:MM:SSZ (after `stop`)
    #[arg(long)]
    end: String,

    /// Sleep until every event of the window can be expected in CloudTrail
    #[arg(long)]
    wait: bool,

    /// Region to read (repeatable): every region the scan read. The region
    /// of global services and every region of a scanned resource are always read.
    #[arg(long = "region")]
    regions: Vec<String>,

    /// Another identity to look for (repeatable): a full ARN, or the name
    /// of a role, user or session
    #[arg(long = "principal", value_name = "ARN_OR_NAME")]
    principals: Vec<String>,

    /// Another access key id to look for (repeatable). Those of the
    /// credentials given to `start` are recorded and looked for without it.
    #[arg(long = "access-key", value_name = "ID")]
    access_keys: Vec<String>,

    /// AWS CLI profile for the organization's management account
    #[arg(long)]
    profile: Option<String>,

    /// Role to assume in member accounts, capped at ReadOnlyAccess
    #[arg(long)]
    member_role: Option<String>,

    /// AWS CLI profile for one member account, as ACCOUNT_ID=PROFILE (repeatable)
    #[arg(long = "account-profile", value_name = "ACCOUNT_ID=PROFILE")]
    account_profiles: Vec<String>,

    /// Also save every AWS answer to this directory, for --replay
    #[arg(long, value_name = "DIR")]
    record: Option<PathBuf>,

    /// Read answers from a directory saved by --record instead of AWS
    #[arg(long, value_name = "DIR", conflicts_with_all = ["profile", "member_role", "account_profiles", "record", "wait"])]
    replay: Option<PathBuf>,
}

/// What `hops scan` wrote, as far as this check reads it.
pub struct ScanOutput {
    /// Each generated manifest: its path under the output directory, and the XR.
    pub manifests: Vec<(String, Value)>,
    pub inventory: Inventory,
    /// `report/report.json`: the ledger, and the plan check when there was one.
    pub report: Value,
}

impl ScanOutput {
    pub fn load(root: &Path) -> Result<Self, String> {
        let read = |name: &str| -> Result<Value, String> {
            let path = root.join("report").join(name);
            let text = fs::read_to_string(&path).map_err(|error| {
                format!(
                    "cannot read {}: {error}; --output must be a directory `hops scan` wrote",
                    path.display()
                )
            })?;
            serde_json::from_str(&text)
                .map_err(|error| format!("cannot parse {}: {error}", path.display()))
        };
        let report = read("report.json")?;
        let inventory = serde_json::from_value(read("inventory.json")?).map_err(|error| {
            format!(
                "{}/report/inventory.json is not a scan's inventory: {error}",
                root.display()
            )
        })?;
        let files = report["files"]
            .as_array()
            .ok_or_else(|| format!("{}/report/report.json lists no files", root.display()))?;
        let mut manifests = Vec::new();
        for file in files {
            let file = file.as_str().unwrap_or_default();
            // Only what is under the output directory is read.
            let inside = !file.is_empty()
                && Path::new(file)
                    .components()
                    .all(|part| matches!(part, Component::Normal(_)));
            if !inside {
                return Err(format!(
                    "{}/report/report.json lists `{file}`, which is not a path under it",
                    root.display()
                ));
            }
            manifests.push((file.to_string(), read_yaml(&root.join(file))?));
        }
        Ok(Self {
            manifests,
            inventory,
            report,
        })
    }

    fn accounts(&self) -> Vec<String> {
        Scope {
            caller: &self.inventory.caller,
            organization: &self.inventory.organization,
            ipam: None,
        }
        .accounts()
    }
}

fn write(path: &Path, text: &str) -> Result<(), String> {
    fs::write(path, text).map_err(|error| format!("cannot write {}: {error}", path.display()))
}

const SETTLE_INTERVAL: Duration = Duration::from_secs(30);
/// Reads in a row that must agree: a minute and a half without a change.
const SETTLED_READS: u32 = 3;

fn cluster_step(target: &Target, output: &Path, settle_minutes: u64) -> Result<(), Box<dyn Error>> {
    let scan = ScanOutput::load(output)?;
    let cluster = Kubectl::new(&target.kubeconfig, &target.context)?;
    let deadline = std::time::Instant::now() + Duration::from_secs(settle_minutes * 60);
    let written = output.join("report").join("cluster.md");
    let read = || {
        check::check(&cluster, &scan).map_err(|error| {
            format!("the cluster was not read in full, so nothing was checked, and {} is not from this run if it is there: {error}", written.display())
        })
    };
    let mut report = read()?;
    // Compositions compose in passes (Crossplane looks at an XR again when
    // something it composed changes, and every minute), and providers
    // observe as they go: the outcome is read once it has not moved for
    // longer than that minute.
    let mut unchanged = 0;
    while std::time::Instant::now() < deadline {
        let waiting = report.outcomes.get("not-observed").copied().unwrap_or(0);
        // With no provider running, nothing will ever be reconciled.
        if unchanged >= SETTLED_READS && (waiting == 0 || report.provider_pods.is_empty()) {
            break;
        }
        log::info!(
            "{} managed resources, {waiting} not reconciled yet; reading again in {}s",
            report.resources.len(),
            SETTLE_INTERVAL.as_secs()
        );
        std::thread::sleep(SETTLE_INTERVAL);
        let next = read()?;
        let same =
            next.outcomes == report.outcomes && next.resources.len() == report.resources.len();
        unchanged = if same { unchanged + 1 } else { 0 };
        report = next;
    }

    let dir = output.join("report");
    write(&dir.join("cluster.md"), &report.markdown())?;
    write(
        &dir.join("cluster.json"),
        &(serde_json::to_string_pretty(&report)? + "\n"),
    )?;
    log::info!("Cluster check: {}", report.headline.sentence());
    log::info!("Wrote {}", dir.join("cluster.md").display());
    let not_observe_only: Vec<String> = report
        .not_observe_only()
        .map(|finding| {
            format!(
                "{} {} under {} ({})",
                finding.kind, finding.name, finding.owner, finding.detail
            )
        })
        .collect();
    if !not_observe_only.is_empty() {
        return Err(format!(
            "{} managed resources of AWS providers are not observe-only:\n  {}",
            not_observe_only.len(),
            not_observe_only.join("\n  ")
        )
        .into());
    }
    Ok(())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn mutations_step(args: &MutationArgs) -> Result<(), Box<dyn Error>> {
    let scan = ScanOutput::load(&args.output)?;
    let caller = &scan.inventory.caller;
    let partition = caller
        .arn
        .split(':')
        .nth(1)
        .filter(|partition| !partition.is_empty())
        .unwrap_or("aws");
    // The global region, every region a scanned resource is in, and the ones given.
    let mut regions = BTreeSet::from([mutations::global_region(partition).to_string()]);
    regions.extend(args.regions.iter().cloned());
    regions.extend(
        check::ledger(&scan.report)
            .into_iter()
            .filter_map(|entry| entry.resource.region),
    );
    let mut identities = mutations::Identities::of_scan(&caller.arn);
    identities
        .principals
        .extend(args.principals.iter().cloned());
    identities
        .access_keys
        .extend(args.access_keys.iter().map(|id| mutations::AccessKey {
            id: id.clone(),
            given: "with --access-key".to_string(),
        }));
    // What `start` gave the providers. One made after the window cannot
    // have written in it.
    let end = mutations::parse_time(&args.end).ok_or_else(|| {
        format!(
            "--end {}: expected a UTC time as YYYY-MM-DDTHH:MM:SSZ",
            args.end
        )
    })?;
    let starts = mutations::starts(&args.output.join("report").join(mutations::STARTS_FILE))?;
    let credentials = mutations::given(&starts, end, &mut identities);
    let query = mutations::Query {
        credentials,
        accounts: scan.accounts(),
        regions: regions.into_iter().collect(),
        start: args.start.clone(),
        end: args.end.clone(),
        identities,
    };

    let wait = mutations::seconds_until_delivered(end, now());
    if args.wait && wait > 0 {
        log::info!(
            "Waiting {} minutes: CloudTrail can take about {} minutes to hold an event",
            wait.div_ceil(60),
            mutations::DELIVERY_DELAY_MINUTES
        );
        std::thread::sleep(Duration::from_secs(wait));
    }

    let aws: Box<dyn AwsReader> = match &args.replay {
        Some(root) if !root.is_dir() => {
            return Err(format!("--replay {} is not a directory", root.display()).into())
        }
        Some(root) => Box::new(ReplayAws::new(root.clone())),
        None => {
            let mut account_profiles = HashMap::new();
            for pair in &args.account_profiles {
                let (account, profile) = pair
                    .split_once('=')
                    .filter(|(account, profile)| !account.is_empty() && !profile.is_empty())
                    .ok_or_else(|| {
                        format!("--account-profile wants ACCOUNT_ID=PROFILE, got `{pair}`")
                    })?;
                account_profiles.insert(account.to_string(), profile.to_string());
            }
            Box::new(LiveAws::new(LiveAwsConfig {
                profile: args.profile.clone(),
                account_profiles,
                member_role: args.member_role.clone(),
                record: args.record.clone(),
            }))
        }
    };
    log::info!(
        "Reading CloudTrail write events in {} accounts and {} regions",
        query.accounts.len(),
        query.regions.len()
    );
    let report = mutations::lookup(aws.as_ref(), &query, now())?;
    let dir = args.output.join("report");
    write(&dir.join("mutations.md"), &report.markdown())?;
    write(
        &dir.join("mutations.json"),
        &(serde_json::to_string_pretty(&report)? + "\n"),
    )?;
    log::info!("Mutation check: {}", report.sentence());
    log::info!("Wrote {}", dir.join("mutations.md").display());
    if !report.proven() {
        return Err(format!(
            "the mutation check did not prove that nothing was changed: {} write events by the scan's or the check's identities ({} by others with the same provider software do not count), {} account-regions not read in full{}; see {}",
            report.events.len(),
            report.by_others(),
            report.unread().count(),
            if report.read_too_early_by_minutes > 0 { ", read too early" } else { "" },
            dir.join("mutations.md").display()
        )
        .into());
    }
    Ok(())
}

pub fn run(args: &CheckArgs) -> Result<(), Box<dyn Error>> {
    match &args.step {
        Step::Install {
            target,
            output,
            packages_dir,
            packages,
        } => {
            if packages_dir.is_none() && packages.is_empty() {
                return Err("install needs the Hops packages: pass --packages-dir <dir> (one checkout per package), --package <dir> (repeatable), or both".into());
            }
            let scan = ScanOutput::load(output)?;
            let packages = Packages::discover_with(packages_dir.as_deref(), packages)?;
            let cluster = Kubectl::new(&target.kubeconfig, &target.context)?;
            install::install(&cluster, &packages, &scan)?;
        }
        Step::Apply { target, output } => {
            let scan = ScanOutput::load(output)?;
            let cluster = Kubectl::new(&target.kubeconfig, &target.context)?;
            let report = apply::apply(&cluster, &scan);
            write(&output.join("report").join("apply.md"), &report.markdown())?;
            let refused: Vec<String> = report
                .refused()
                .map(|file| {
                    format!(
                        "{}: {}",
                        file.file,
                        file.refused.as_deref().unwrap_or_default()
                    )
                })
                .collect();
            if !refused.is_empty() {
                return Err(format!(
                    "{} of {} manifests were not applied:\n  {}",
                    refused.len(),
                    report.files.len(),
                    refused.join("\n  ")
                )
                .into());
            }
            log::info!(
                "Applied {} manifests to {}",
                report.files.len(),
                cluster.context()
            );
        }
        Step::Start {
            target,
            output,
            credentials,
            member_role,
        } => {
            let scan = ScanOutput::load(output)?;
            let cluster = Kubectl::new(&target.kubeconfig, &target.context)?;
            let starts = output.join("report").join(mutations::STARTS_FILE);
            install::start(
                &cluster,
                &scan,
                credentials,
                member_role.as_deref(),
                &starts,
                now(),
            )?;
        }
        Step::Stop { target } => {
            let cluster = Kubectl::new(&target.kubeconfig, &target.context)?;
            install::stop(&cluster)?;
        }
        Step::Cluster {
            target,
            output,
            settle_minutes,
        } => cluster_step(target, output, *settle_minutes)?,
        Step::Mutations(args) => mutations_step(args)?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scan::verify::testing::demo;
    use crate::commands::scan::{report, write_output};

    #[test]
    fn a_scan_output_is_read_back_as_it_was_written() {
        let result = demo();
        let root = std::env::temp_dir().join(format!("hops-scan-check-{}", uuid::Uuid::new_v4()));
        write_output(&root, &result).unwrap();
        let scan = ScanOutput::load(&root).unwrap();
        assert_eq!(scan.manifests.len(), result.manifests.len());
        for ((path, document), manifest) in scan.manifests.iter().zip(&result.manifests) {
            assert_eq!((path, document), (&manifest.path, &manifest.document));
        }
        assert_eq!(scan.report, report::json(&result));
        assert_eq!(scan.inventory.caller.arn, result.inventory.caller.arn);
        assert_eq!(
            serde_json::to_value(&scan.inventory).unwrap(),
            serde_json::to_value(&result.inventory).unwrap()
        );
        // Every account of the demo organization is asked about.
        assert!(scan.accounts().contains(&"222222222222".to_string()));
        assert!(scan.accounts().len() > 2);

        // Whatever the totals: this share of 524 was read back as another number.
        let report_path = root.join("report/report.json");
        let mut others = scan.report.clone();
        others["summary"]["adoptionPercent"] = serde_json::json!(report::adoption_percent(502, 22));
        fs::write(&report_path, others.to_string()).unwrap();
        assert_eq!(ScanOutput::load(&root).unwrap().report, others);

        // A report that points outside the directory is refused, not followed.
        for outside in ["../other/foundation.yaml", "/etc/hosts", ""] {
            let mut tampered = scan.report.clone();
            tampered["files"] = serde_json::json!([outside]);
            fs::write(&report_path, tampered.to_string()).unwrap();
            let error = ScanOutput::load(&root).err().unwrap();
            assert!(error.contains("which is not a path under it"), "{error}");
        }
        fs::remove_dir_all(&root).unwrap();
        assert!(ScanOutput::load(&root)
            .err()
            .unwrap()
            .contains("--output must be a directory `hops scan` wrote"));
    }
}
