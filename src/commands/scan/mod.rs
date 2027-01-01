//! `hops scan` reads an existing AWS organization and writes the Hops
//! manifests that adopt it as observe-only imports, plus a report of what did
//! not fit.
//!
//! The scan only reads. See `aws.rs` for how that is enforced.

mod aws;
mod cluster;
mod core;
mod domains;
mod pricing;
mod readme;
mod report;
mod requirements;
mod synth;
mod tfstate;
mod verify;

#[cfg(test)]
mod tests;

use self::aws::{AwsCall, AwsReader, LiveAws, LiveAwsConfig, ReplayAws, ScanFlags};
use self::core::{observe_only, Ctx, Manifest, MapCtx, Unread};
use self::domains::{Caller, Inventory, Scope};
use clap::{Args, Subcommand};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

/// `hops scan`: the scan itself, or one of its subcommands.
#[derive(Args, Debug)]
#[command(args_conflicts_with_subcommands = true)]
pub struct ScanCli {
    #[command(subcommand)]
    command: Option<ScanCommand>,

    #[command(flatten)]
    scan: ScanArgs,
}

#[derive(Subcommand, Debug)]
enum ScanCommand {
    /// Check a scan's output in a disposable cluster: applied observe-only,
    /// it must adopt what was scanned and change nothing
    Check(cluster::CheckArgs),
}

pub fn run_cli(cli: &ScanCli) -> Result<(), Box<dyn Error>> {
    match &cli.command {
        Some(ScanCommand::Check(args)) => cluster::run(args),
        None => run(&cli.scan),
    }
}

#[derive(Args, Debug)]
pub struct ScanArgs {
    /// Directory to write the generated repository into. It must be empty,
    /// or not exist.
    #[arg(long, default_value = "hops-scan")]
    pub output: PathBuf,

    /// AWS CLI profile for the organization's management account
    #[arg(long)]
    pub profile: Option<String>,

    /// Region to scan for regional resources (repeatable). Without it, every
    /// region enabled in each account is scanned.
    #[arg(long = "region")]
    pub regions: Vec<String>,

    /// Role to assume in member accounts. The session is capped at the
    /// AWS-managed ReadOnlyAccess policy, whatever the role allows.
    #[arg(long)]
    pub member_role: Option<String>,

    /// AWS CLI profile for one member account, as ACCOUNT_ID=PROFILE (repeatable)
    #[arg(long = "account-profile", value_name = "ACCOUNT_ID=PROFILE")]
    pub account_profiles: Vec<String>,

    /// Also save every AWS answer to this directory, for --replay. It must
    /// be empty, or not exist.
    #[arg(long, value_name = "DIR")]
    pub record: Option<PathBuf>,

    /// Read answers from a directory saved by --record instead of AWS.
    /// --region, --only, --name, --namespace and --provider-config are the
    /// recorded scan's when left out; another --region or --only is refused.
    #[arg(long, value_name = "DIR", conflicts_with_all = ["profile", "member_role", "account_profiles", "record", "demo"])]
    pub replay: Option<PathBuf>,

    /// Scan a built-in made-up organization. Needs no AWS access. Its regions
    /// are fixed: --region is ignored.
    #[arg(long, conflicts_with_all = ["profile", "member_role", "account_profiles", "record"])]
    pub demo: bool,

    /// Scan only these parts (repeatable): identity_center, ipam, network,
    /// eks, ecr, security. The organization is always read.
    #[arg(long = "only", value_name = "PART")]
    pub only: Vec<String>,

    /// How many AWS reads to keep in flight at once. 1 reads one at a time.
    #[arg(long, value_name = "N", default_value_t = DEFAULT_CONCURRENCY, value_parser = clap::value_parser!(u8).range(1..=MAX_CONCURRENCY))]
    pub concurrency: u8,

    /// Name of the generated Foundation [default: foundation]
    #[arg(long)]
    pub name: Option<String>,

    /// Namespace of the generated manifests [default: default]
    #[arg(long)]
    pub namespace: Option<String>,

    /// Name of the AWS ProviderConfig the generated Foundation uses [default: default]
    #[arg(long)]
    pub provider_config: Option<String>,

    /// After the scan, render the generated manifests with the Hops packages
    /// and check that each import plans no change. Reads no AWS and no
    /// cluster; needs the `crossplane` CLI, Docker, and --packages-dir or
    /// --package.
    #[arg(long)]
    pub plan: bool,

    /// Directory holding one checkout per Hops package, for --plan. Nothing
    /// is fetched: without it, only the --package checkouts are used.
    #[arg(long, value_name = "DIR", requires = "plan")]
    pub packages_dir: Option<PathBuf>,

    /// A package checkout that replaces, for exactly the kinds its XRDs
    /// define, the one under --packages-dir (repeatable)
    #[arg(long = "package", value_name = "DIR", requires = "plan")]
    pub packages: Vec<PathBuf>,

    /// A Terraform state file that manages some of what is scanned
    /// (repeatable): a state file as Terraform or OpenTofu writes it, or as
    /// `terraform state pull` or `terraform show -json` prints it. The scan
    /// then writes report/leave-terraform.md: what the generated files take
    /// over from Terraform, the steps that make Terraform forget those
    /// without destroying them, and what stays in Terraform and why.
    #[arg(long = "terraform-state", value_name = "FILE")]
    pub terraform_state: Vec<PathBuf>,

    /// A pricing file (YAML): a currency, an optional base fee and a rate
    /// for each unit the scan counts. With it the report ends with the
    /// fixed price to move to managed mode; without it the report lists
    /// what was counted, says the price is not set, and the scan writes a
    /// template to fill in as report/pricing.example.yaml.
    #[arg(long, value_name = "FILE")]
    pub pricing: Option<PathBuf>,
}

/// Everything one scan produced, before it is written anywhere.
pub(crate) struct ScanResult {
    pub inventory: Inventory,
    /// The parts `--only` asked for: see [`ScanOptions::only`].
    pub only: Vec<String>,
    pub manifests: Vec<Manifest>,
    pub ledger: core::Ledger,
    pub unread: Vec<Unread>,
    /// What the owner should know before applying that is not the fate of
    /// one resource, for the report's Notes. Any domain may add its own.
    pub notes: Vec<String>,
    /// The plan check, when `--plan` asked for it.
    pub plan: Option<verify::PlanReport>,
    /// What becomes of the resources Terraform manages, when
    /// `--terraform-state` gave its state.
    pub terraform: Option<tfstate::LeavePlan>,
    /// The rates of `--pricing`, when it gave them.
    pub pricing: Option<pricing::Pricing>,
    /// What the files need installed, when `--plan` gave the packages to
    /// work it out from.
    pub requirements: Option<requirements::Requirements>,
}

pub(crate) struct ScanOptions<'a> {
    pub name: &'a str,
    pub namespace: &'a str,
    pub provider_config: &'a str,
    pub regions: Vec<String>,
    /// Domains to scan besides the organization. Empty means all of them.
    pub only: Vec<String>,
}

/// Each read in flight is one `aws` process, and AWS throttles an account
/// that is asked too much at once.
const DEFAULT_CONCURRENCY: u8 = 8;
const MAX_CONCURRENCY: i64 = 64;

const DOMAIN_NAMES: &[&str] = &[
    "identity_center",
    "ipam",
    "network",
    "eks",
    "ecr",
    "security",
];

/// Whether `--only` (empty when it was not given) asks for the part called `name`.
fn wanted(only: &[String], name: &str) -> bool {
    only.is_empty() || only.iter().any(|only| only == name)
}

fn refuse_unknown_parts(only: &[String]) -> Result<(), String> {
    match only
        .iter()
        .find(|name| !DOMAIN_NAMES.contains(&name.as_str()))
    {
        Some(unknown) => Err(format!(
            "--only {unknown}: choose from {}",
            DOMAIN_NAMES.join(", ")
        )),
        None => Ok(()),
    }
}

/// Fails when `dir`, given with `flag`, is there and holds anything.
fn refuse_used(dir: &Path, flag: &str) -> Result<(), Box<dyn Error>> {
    if dir.exists() && fs::read_dir(dir)?.next().is_some() {
        return Err(format!(
            "{} already exists and is not empty; pass a new {flag} directory",
            dir.display()
        )
        .into());
    }
    Ok(())
}

/// The flags this scan runs with. A replay takes what it was not given from
/// its recording. It has to read what the recorded scan read, or it finds
/// less than is there and only the unread answers show it: another
/// `--region` or `--only` is refused. Another name is not: no read depends
/// on what the files are called.
fn flags(args: &ScanArgs, recorded: Option<&ScanFlags>) -> Result<ScanFlags, String> {
    let list = |flag: &str,
                given: &[String],
                recorded: Option<&Vec<String>>|
     -> Result<Vec<String>, String> {
        let Some(recorded) = recorded else {
            return Ok(given.to_vec());
        };
        let set = |values: &[String]| values.iter().cloned().collect::<BTreeSet<_>>();
        if given.is_empty() || set(given) == set(recorded) {
            return Ok(recorded.clone());
        }
        let spelled = |values: &[String]| {
            values
                .iter()
                .map(|value| format!("{flag} {value}"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let made = if recorded.is_empty() {
            format!("without {flag}")
        } else {
            format!("with {}", spelled(recorded))
        };
        Err(format!(
            "{flag} differs: the recording was made {made}, and this replay has {}; leave {flag} out to replay what was recorded",
            spelled(given)
        ))
    };
    let name = |given: &Option<String>, recorded: Option<&String>, default: &str| -> String {
        given
            .as_ref()
            .or(recorded)
            .map_or(default, String::as_str)
            .to_string()
    };
    Ok(ScanFlags {
        regions: list(
            "--region",
            &args.regions,
            recorded.map(|flags| &flags.regions),
        )?,
        only: list("--only", &args.only, recorded.map(|flags| &flags.only))?,
        name: name(&args.name, recorded.map(|flags| &flags.name), "foundation"),
        namespace: name(
            &args.namespace,
            recorded.map(|flags| &flags.namespace),
            "default",
        ),
        provider_config: name(
            &args.provider_config,
            recorded.map(|flags| &flags.provider_config),
            "default",
        ),
    })
}

pub fn run(args: &ScanArgs) -> Result<(), Box<dyn Error>> {
    refuse_unknown_parts(&args.only)?;

    // Before the scan: a directory that is in use should not cost a scan.
    refuse_used(&args.output, "--output")?;
    if let Some(record) = &args.record {
        // What an earlier scan left there would be replayed as this one's.
        refuse_used(record, "--record")?;
        // The recording would be in the way when the output is written.
        if std::path::absolute(record)?.starts_with(std::path::absolute(&args.output)?) {
            return Err(format!(
                "--record {} is inside --output {}; pass a directory outside it",
                record.display(),
                args.output.display()
            )
            .into());
        }
    }

    let concurrency = usize::from(args.concurrency);

    // Before the scan: a file that is not Terraform state should not cost a scan.
    let terraform = match args.terraform_state.is_empty() {
        true => None,
        // As text: the error names the file and what is wrong with it.
        false => Some(tfstate::load(&args.terraform_state).map_err(|error| error.to_string())?),
    };

    // Before the scan: a pricing file that is wrong should not cost a scan.
    let pricing = args.pricing.as_deref().map(pricing::load).transpose()?;

    // Before the scan: a missing tool or package should not cost a scan.
    let checker = match args.plan {
        true if args.packages_dir.is_none() && args.packages.is_empty() => {
            return Err("--plan needs the Hops packages to render with: pass --packages-dir <dir> (one checkout per package), --package <dir> (repeatable), or both".into());
        }
        true => Some(verify::Checker::new(
            args.packages_dir.as_deref(),
            &args.packages,
        )?),
        false => None,
    };
    // The packages a --package took the place of: what the files need that
    // those lack is how a newer version is told to be needed.
    let replaced = match &args.packages_dir {
        Some(dir) if checker.is_some() && !args.packages.is_empty() => {
            Some(verify::packages::Packages::discover(dir)?)
        }
        _ => None,
    };

    let recorded = match &args.replay {
        Some(root) if !root.is_dir() => {
            return Err(format!("--replay {} is not a directory", root.display()).into())
        }
        Some(root) => {
            let recorded = aws::recorded_flags(root)?;
            if recorded.is_none() {
                log::warn!(
                    "{} is from before recordings kept their flags: unless this replay is given the --region and --only flags it was made with, it finds less than is there",
                    root.display()
                );
            }
            recorded
        }
        None => None,
    };
    let flags = flags(args, recorded.as_ref())?;
    // Those of a recording as well.
    refuse_unknown_parts(&flags.only)?;
    let options = ScanOptions {
        only: flags.only.clone(),
        name: &flags.name,
        namespace: &flags.namespace,
        provider_config: &flags.provider_config,
        regions: flags.regions.clone(),
    };

    let mut result = if args.demo {
        // The made-up organization only has answers for these regions.
        let options = ScanOptions {
            regions: synth::DEMO_REGIONS
                .iter()
                .map(|region| region.to_string())
                .collect(),
            ..options
        };
        scan_with(&synth::acme(), &options, concurrency)?
    } else if let Some(root) = &args.replay {
        scan_with(&ReplayAws::new(root.clone()), &options, concurrency)?
    } else {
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
        if let Some(root) = &args.record {
            aws::record_member_role(root, args.member_role.as_deref())?;
            aws::record_flags(root, &flags)?;
        }
        let live = LiveAws::new(LiveAwsConfig {
            profile: args.profile.clone(),
            account_profiles,
            member_role: args.member_role.clone(),
            record: args.record.clone(),
        });
        scan_with(&live, &options, concurrency).map_err(|error| match &args.record {
            // The same command, given again, is refused for it.
            Some(root) => format!(
                "{error}. {} holds this failed attempt: delete it before you scan into it again",
                root.display()
            )
            .into(),
            None => error,
        })?
    };

    if let Some(checker) = &checker {
        log::info!(
            "Rendering {} generated manifests to check their plan",
            result.manifests.len()
        );
        let plan = checker.check(&result);
        result.requirements = Some(requirements::of(
            checker.packages(),
            replaced.as_ref(),
            &result.manifests,
            &plan.composed_xrs,
        ));
        result.plan = Some(plan);
    }
    result.pricing = pricing;
    // After the plan check: only what it proved exact is handed over.
    if let Some(terraform) = &terraform {
        result.terraform = Some(terraform.leave_plan(&result.ledger, result.plan.as_ref()));
    }

    write_output(&args.output, &result)?;

    let (adopted, misfit, out_of_scope) = result.ledger.counts();
    log::info!(
        "Scanned {} resources: {adopted} adopted, {misfit} did not fit, {out_of_scope} out of scope",
        result.ledger.entries.len()
    );
    if !result.unread.is_empty() {
        log::warn!(
            "{} AWS reads got no answer; see the report for what the scan could not see",
            result.unread.len()
        );
    }
    if let Some(plan) = &result.plan {
        log::info!("Plan check: {}", report::plan_sentence(&result, plan));
    }
    if let Some(terraform) = &result.terraform {
        let summary = terraform.summary();
        log::info!(
            "Terraform state: {} of {} managed AWS resources are taken over, {} stay; see {}/report/leave-terraform.md",
            summary.taken_over,
            summary.managed,
            summary.stay,
            args.output.display()
        );
    }
    log::info!("Wrote {}", args.output.display());
    log::info!(
        "Read {}/report/report.md first; {}/README.md is for whoever commits the files",
        args.output.display(),
        args.output.display()
    );
    Ok(())
}

/// A scan as `hops scan` runs it when not told how many reads to keep in flight.
#[cfg(test)]
pub(crate) fn scan(
    aws: &dyn AwsReader,
    options: &ScanOptions,
) -> Result<ScanResult, Box<dyn Error>> {
    scan_with(aws, options, usize::from(DEFAULT_CONCURRENCY))
}

/// Scans with up to `concurrency` reads in flight. The result does not depend
/// on `concurrency`: 1 makes the same reads one at a time.
pub(crate) fn scan_with(
    aws: &dyn AwsReader,
    options: &ScanOptions,
    concurrency: usize,
) -> Result<ScanResult, Box<dyn Error>> {
    // Without an identity nothing else is trustworthy, so this one read is fatal.
    let identity = aws
        .call(&AwsCall::new("sts", "get-caller-identity"))
        .map_err(|error| format!("could not identify the AWS caller: {error}"))?;
    let caller = Caller {
        account: identity["Account"].as_str().unwrap_or_default().to_string(),
        arn: identity["Arn"].as_str().unwrap_or_default().to_string(),
    };

    let ctx = Ctx::new(aws, options.regions.clone()).concurrency(concurrency);
    // First and on its own: every other domain asks which accounts there are.
    let organization = domains::organization::collect(&ctx);
    let scope = Scope {
        caller: &caller,
        organization: &organization,
        ipam: None,
    };
    // From a member account AWS says which organization it is in and no more.
    // The scan would find nothing, not even what is in that account, and the
    // refused reads alone would not say why.
    if organization.present
        && organization.accounts.is_empty()
        && caller.account != organization.management_account_id
    {
        let refused = ctx
            .unread()
            .into_iter()
            .find(|unread| unread.call.starts_with("organizations list-"));
        return Err(format!(
            "account {} is a member account of organization {}, and could not list the organization's accounts{}. Nothing was scanned. Run the scan with credentials for the management account, {}, or for a member account that is a delegated administrator of the organization",
            caller.account,
            organization.id,
            refused.map_or(String::new(), |unread| format!(" ({}: {} {})", unread.call, unread.code, unread.message.trim_end_matches('.'))),
            organization.management_account_id
        )
        .into());
    }
    let wanted = |name: &str| wanted(&options.only, name);
    // A domain that is not wanted reads nothing and keeps an empty inventory,
    // which its `map` turns into nothing.
    macro_rules! collect {
        ($domain:ident, $ctx:expr, $scope:expr) => {
            if wanted(stringify!($domain)) {
                domains::$domain::collect($ctx, $scope)
            } else {
                Default::default()
            }
        };
    }
    let (mut identity_center, mut ipam, mut network) = Default::default();
    let (mut eks, mut ecr, mut security) = Default::default();
    // The domains are read side by side, each into its own inventory. Listed
    // in the order their failed reads are reported in.
    let domains: Vec<Box<dyn FnOnce(&Ctx) + Send + '_>> = vec![
        Box::new(|ctx: &Ctx| identity_center = collect!(identity_center, ctx, &scope)),
        // Network asks which IPAM pool a range came from, so it is read after
        // IPAM. It is the only domain that asks; one that starts to belongs
        // in this task too.
        Box::new(|ctx: &Ctx| {
            ipam = collect!(ipam, ctx, &scope);
            let scope = Scope {
                ipam: wanted("ipam").then_some(&ipam),
                ..scope
            };
            network = collect!(network, ctx, &scope);
        }),
        Box::new(|ctx: &Ctx| eks = collect!(eks, ctx, &scope)),
        Box::new(|ctx: &Ctx| ecr = collect!(ecr, ctx, &scope)),
        Box::new(|ctx: &Ctx| security = collect!(security, ctx, &scope)),
    ];
    ctx.for_each_parallel(domains, |ctx, domain| domain(ctx));
    let inventory = Inventory {
        caller,
        organization,
        identity_center,
        ipam,
        network,
        eks,
        ecr,
        security,
    };

    let mut out = MapCtx::new(options.name, options.namespace, options.provider_config);
    out.foundation
        .insert("managementPolicies".to_string(), observe_only());
    out.foundation.insert(
        "providerConfigRef".to_string(),
        json!({ "name": options.provider_config, "kind": "ProviderConfig" }),
    );
    // Organization first: it names the accounts every other domain refers to.
    domains::organization::map(&inventory, &mut out);
    domains::identity_center::map(&inventory, &mut out);
    domains::ipam::map(&inventory, &mut out);
    domains::network::map(&inventory, &mut out);
    domains::eks::map(&inventory, &mut out);
    domains::ecr::map(&inventory, &mut out);
    domains::security::map(&inventory, &mut out);

    let mut manifests = Vec::new();
    // A Foundation with nothing but its own defaults adopts nothing; skip it.
    if out.foundation.len() > 2 {
        manifests.push(Manifest {
            path: format!("foundation/{}.yaml", out.name),
            document: json!({
                "apiVersion": "aws.hops.ops.com.ai/v1alpha1",
                "kind": "Foundation",
                "metadata": { "name": out.name, "namespace": out.namespace },
                "spec": Value::Object(out.foundation),
            }),
        });
    }
    manifests.extend(out.manifests);

    let mut notes: Vec<String> = domains::organization::member_role_note(&inventory.organization)
        .into_iter()
        .collect();
    notes.extend(domains::organization::own_role_note(
        &inventory.organization,
    ));
    notes.extend(domains::organization::access_role_note(
        &inventory.organization,
    ));
    notes.extend(cluster::limits::notes(&out.ledger));
    Ok(ScanResult {
        inventory,
        only: options.only.clone(),
        manifests,
        ledger: out.ledger,
        unread: ctx.unread(),
        notes,
        plan: None,
        terraform: None,
        pricing: None,
        requirements: None,
    })
}

/// Text kubectl takes for something else when it stands unquoted, and
/// serde_yaml writes unquoted: kubectl reads YAML 1.1, where `no` is false
/// and `1_000` is 1000. True as well of some text that is no number (`1_a`):
/// quotes it did not need do no harm.
fn misread_by_kubectl(text: &str) -> bool {
    let word = ["y", "n", "yes", "no", "on", "off"].contains(&text.to_ascii_lowercase().as_str());
    let number = text
        .trim_start_matches(['+', '-', '.', '_'])
        .starts_with(|ch: char| ch.is_ascii_digit())
        && text
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() || "oOxX_.+-".contains(ch));
    // Another base, by its prefix alone: an id in hex can hold `0b` anywhere.
    let unsigned = text.trim_start_matches(['+', '-']);
    let binary = ["0b", "0B"]
        .iter()
        .filter_map(|prefix| unsigned.strip_prefix(prefix))
        .any(|rest| rest.chars().all(|ch| "01+-".contains(ch)));
    word || (number
        && (text.contains('_')
            || binary
            || unsigned.starts_with("0O")
            || unsigned.starts_with("0X")))
}

/// `document` as YAML that kubectl reads as `document`. serde_yaml cannot be
/// told to quote a text, so one it has to quote goes in behind a mark that
/// makes it do so (`@` begins no plain text), and the mark is taken out again.
fn yaml(document: &Value) -> Result<String, serde_yaml::Error> {
    fn marked(value: &Value, mark: &str) -> Value {
        let text = |text: &String| {
            if misread_by_kubectl(text) {
                format!("{mark}{text}")
            } else {
                text.clone()
            }
        };
        match value {
            Value::String(value) => Value::String(text(value)),
            Value::Array(items) => items.iter().map(|item| marked(item, mark)).collect(),
            Value::Object(fields) => fields
                .iter()
                .map(|(key, value)| (text(key), marked(value, mark)))
                .collect(),
            other => other.clone(),
        }
    }
    // Made up anew, so nothing that AWS holds can contain it.
    let mark = format!("@{}@", uuid::Uuid::new_v4());
    Ok(serde_yaml::to_string(&marked(document, &mark))?.replace(&mark, ""))
}

fn write_output(root: &Path, result: &ScanResult) -> Result<(), Box<dyn Error>> {
    // Never mix a new scan into an older one: a stale manifest left behind
    // would look like part of this scan's answer.
    refuse_used(root, "--output")?;
    for manifest in &result.manifests {
        let path = root.join(&manifest.path);
        fs::create_dir_all(path.parent().unwrap_or(root))?;
        fs::write(path, yaml(&manifest.document)?)?;
    }
    // Next to the manifests, for whoever commits them. Neither is a
    // manifest: `report.json` does not list them under `files`.
    fs::create_dir_all(root)?;
    fs::write(root.join("README.md"), readme::markdown(result))?;
    fs::write(root.join(".gitignore"), readme::GITIGNORE)?;
    let report_dir = root.join("report");
    fs::create_dir_all(&report_dir)?;
    if result.pricing.is_none() {
        fs::write(
            report_dir.join(report::PRICING_TEMPLATE),
            pricing::template(),
        )?;
    }
    fs::write(report_dir.join("report.md"), report::markdown(result))?;
    fs::write(
        report_dir.join("report.json"),
        serde_json::to_string_pretty(&report::json(result))? + "\n",
    )?;
    if let Some(plan) = &result.plan {
        let note =
            report::left_out_note(result).map_or(String::new(), |note| format!("{note}\n\n"));
        fs::write(report_dir.join("plan.md"), note + &plan.markdown())?;
    }
    if let Some(terraform) = &result.terraform {
        fs::write(report_dir.join("leave-terraform.md"), terraform.markdown())?;
    }
    fs::write(
        report_dir.join("inventory.json"),
        serde_json::to_string_pretty(&result.inventory)? + "\n",
    )?;
    Ok(())
}
