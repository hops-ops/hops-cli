use clap::{Parser, Subcommand};
use std::error::Error;
mod commands;
mod logging;

#[derive(Parser, Debug)]
#[command(version, about = "hops CLI", long_about = None)]
struct Args {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Add Hops GitOps charts and delivery workflows to an existing repository
    Import(commands::import::ImportArgs),
    /// Manage the local control plane environment
    Local(commands::local::LocalArgs),
    /// Bootstrap durable AuthStack secrets in AWS Secrets Manager
    Auth(commands::auth::AuthArgs),
    /// Manage repo secrets with SOPS and AWS Secrets Manager
    Secrets(commands::secrets::SecretsArgs),
    /// Manage non-secret config (e.g. GitHub Actions repo variables) declaratively
    Vars(commands::vars::VarsArgs),
    /// Manage Crossplane configuration packages in the connected cluster
    Config(commands::config::ConfigArgs),
    /// Manage Crossplane provider packages in the connected cluster
    Provider(commands::provider::ProviderArgs),
    /// Manage validation helpers for Crossplane projects
    Validate(commands::validate::ValidateArgs),
    /// Read an existing AWS organization and write observe-only Hops manifests for it
    Scan(commands::scan::ScanCli),
    /// Manage XR lifecycle and cross-control-plane migration workflows
    Xr(commands::xr::XrArgs),
    /// Install AI agent skills and configuration (Claude Code, Codex)
    Ai(commands::ai::AiArgs),
}

fn main() -> Result<(), Box<dyn Error>> {
    logging::init_logging().expect("Failed to initialize logging");
    log::debug!("Starting hops CLI...");

    let args = Args::parse();
    log::debug!("Command line args: {:?}", args);

    match &args.command {
        Some(Commands::Import(import_args)) => {
            commands::import::run(import_args)?;
        }
        Some(Commands::Local(local_args)) => {
            commands::local::run(local_args)?;
        }
        Some(Commands::Auth(auth_args)) => {
            commands::auth::run(auth_args)?;
        }
        Some(Commands::Secrets(secrets_args)) => {
            commands::secrets::run(secrets_args)?;
        }
        Some(Commands::Vars(vars_args)) => {
            commands::vars::run(vars_args)?;
        }
        Some(Commands::Config(config_args)) => {
            commands::config::run(config_args)?;
        }
        Some(Commands::Provider(provider_args)) => {
            commands::provider::run(provider_args)?;
        }
        Some(Commands::Validate(validate_args)) => {
            commands::validate::run(validate_args)?;
        }
        Some(Commands::Scan(scan_args)) => {
            commands::scan::run_cli(scan_args)?;
        }
        Some(Commands::Xr(xr_args)) => {
            commands::xr::run(xr_args)?;
        }
        Some(Commands::Ai(ai_args)) => {
            commands::ai::run(ai_args)?;
        }
        None => {
            log::info!("No command specified, use --help for usage information");
        }
    }

    Ok(())
}
