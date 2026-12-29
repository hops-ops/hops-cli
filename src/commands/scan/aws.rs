//! Read-only access to AWS for `hops scan`.
//!
//! Every AWS read goes through [`AwsReader`]. There are three backends:
//! [`LiveAws`] shells out to the `aws` CLI, [`ReplayAws`] reads a directory
//! recorded by an earlier scan, and [`MemoryAws`] holds responses in memory
//! (tests and `--demo`). Record and replay share one file layout, so a scan
//! can be developed and tested with no AWS access at all.
//!
//! Assumptions worth knowing:
//! - The `aws` CLI aggregates pages itself, so one call returns the full list.
//! - AWS API errors are data, not failures: an `AccessDenied` on one call must
//!   not abort the scan, it must show up in the report as something unread.
//! - Nothing here may change AWS. [`ensure_read_only`] is checked before any
//!   process is spawned, and member-account sessions are additionally capped
//!   with the AWS-managed `ReadOnlyAccess` policy.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Operation prefixes that never mutate AWS state.
const READ_PREFIXES: &[&str] = &["describe-", "list-", "get-", "batch-get-", "search-", "lookup-"];

/// Reads that return secret material or mint credentials. Never allowed, even
/// though their names look read-only.
const DENIED_READS: &[(&str, &str)] = &[
    ("secretsmanager", "get-secret-value"),
    ("secretsmanager", "batch-get-secret-value"),
    ("ssm", "get-parameter"),
    ("ssm", "get-parameters"),
    ("ssm", "get-parameters-by-path"),
    ("s3api", "get-object"),
    ("ecr", "get-authorization-token"),
    ("ecr", "get-login-password"),
    ("sts", "get-session-token"),
    ("sts", "get-federation-token"),
    ("lambda", "get-function"),
    ("iam", "get-ssh-public-key"),
    ("eks", "get-token"),
];

/// One AWS CLI invocation: `aws <service> <operation> <args...>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwsCall {
    /// Target account id. `None` means the account of the caller's own credentials.
    pub account: Option<String>,
    /// Target region. `None` for global services.
    pub region: Option<String>,
    pub service: String,
    pub operation: String,
    #[serde(default)]
    pub args: Vec<String>,
}

impl AwsCall {
    pub fn new(service: &str, operation: &str) -> Self {
        Self {
            account: None,
            region: None,
            service: service.to_string(),
            operation: operation.to_string(),
            args: Vec::new(),
        }
    }

    pub fn account(mut self, account: &str) -> Self {
        self.account = Some(account.to_string());
        self
    }

    pub fn region(mut self, region: &str) -> Self {
        self.region = Some(region.to_string());
        self
    }

    /// Adds `--flag value`.
    pub fn arg(mut self, flag: &str, value: &str) -> Self {
        self.args.push(flag.to_string());
        self.args.push(value.to_string());
        self
    }

    /// Path of this call's transcript file, relative to the transcript root.
    /// Stable across machines: it depends only on the call itself.
    pub fn transcript_path(&self) -> PathBuf {
        let account = self.account.as_deref().unwrap_or("_caller");
        let region = self.region.as_deref().unwrap_or("_global");
        let file = if self.args.is_empty() {
            format!("{}.{}.json", self.service, self.operation)
        } else {
            let digest = Sha256::digest(self.args.join("\u{1f}").as_bytes());
            let hex: String = digest.iter().take(6).map(|b| format!("{b:02x}")).collect();
            format!("{}.{}.{}.json", self.service, self.operation, hex)
        };
        PathBuf::from(account).join(region).join(file)
    }
}

impl fmt::Display for AwsCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.service, self.operation)?;
        if !self.args.is_empty() {
            write!(f, " {}", self.args.join(" "))?;
        }
        if let Some(account) = &self.account {
            write!(f, " [account {account}]")?;
        }
        if let Some(region) = &self.region {
            write!(f, " [{region}]")?;
        }
        Ok(())
    }
}

/// An error answer from AWS (or from the reader itself), kept as data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwsError {
    /// AWS error code (`AccessDeniedException`, ...) or one of the reader's own:
    /// `NotReadOnly`, `NotRecorded`, `NoCredentials`, `CliError`.
    pub code: String,
    pub message: String,
}

impl AwsError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
        }
    }
}

impl fmt::Display for AwsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for AwsError {}

pub trait AwsReader: Send + Sync {
    fn call(&self, call: &AwsCall) -> Result<Value, AwsError>;
}

/// Refuses anything that is not a known, registered, read-only operation.
///
/// Two independent conditions must hold: the operation name has a read-only
/// prefix and is not a secret-bearing read, and a scan domain has registered
/// it. The first protects against a careless registration, the second keeps
/// the full list of calls a scan can make reviewable in one place per domain.
pub fn ensure_read_only(service: &str, operation: &str) -> Result<(), AwsError> {
    let refuse = |why: &str| {
        Err(AwsError::new(
            "NotReadOnly",
            format!("refused `aws {service} {operation}`: {why}"),
        ))
    };
    if !READ_PREFIXES.iter().any(|prefix| operation.starts_with(prefix)) {
        return refuse("operation name is not read-only");
    }
    if DENIED_READS.contains(&(service, operation)) {
        return refuse("operation returns secret material");
    }
    if !super::domains::operations().any(|(s, o)| s == service && o == operation) {
        return refuse("operation is not registered by any scan domain");
    }
    Ok(())
}

/// How [`LiveAws`] reaches accounts other than the caller's own.
#[derive(Clone, Debug, Default)]
pub struct LiveAwsConfig {
    /// AWS CLI profile for the caller (normally the management account).
    pub profile: Option<String>,
    /// Account id -> AWS CLI profile.
    pub account_profiles: HashMap<String, String>,
    /// Role name to assume in member accounts that have no profile.
    pub member_role: Option<String>,
    /// When set, every answer is also written here in transcript layout.
    pub record: Option<PathBuf>,
}

struct SessionCredentials {
    access_key_id: String,
    secret_access_key: String,
    session_token: String,
    obtained: Instant,
}

enum Credentials {
    Profile(Option<String>),
    Session(String, String, String),
}

pub struct LiveAws {
    config: LiveAwsConfig,
    caller: Mutex<Option<(String, String)>>, // (account id, partition)
    sessions: Mutex<HashMap<String, SessionCredentials>>,
}

/// Assumed-role sessions last one hour; refresh with a margin.
const SESSION_REFRESH_AFTER: Duration = Duration::from_secs(45 * 60);

impl LiveAws {
    pub fn new(config: LiveAwsConfig) -> Self {
        Self {
            config,
            caller: Mutex::new(None),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    fn caller(&self) -> Result<(String, String), AwsError> {
        if let Some(caller) = self.caller.lock().unwrap().clone() {
            return Ok(caller);
        }
        let identity = self.call(&AwsCall::new("sts", "get-caller-identity"))?;
        let account = identity["Account"].as_str().unwrap_or_default().to_string();
        // arn:<partition>:sts::<account>:...
        let partition = identity["Arn"]
            .as_str()
            .and_then(|arn| arn.split(':').nth(1))
            .unwrap_or("aws")
            .to_string();
        if account.is_empty() {
            return Err(AwsError::new(
                "CliError",
                "sts get-caller-identity returned no Account",
            ));
        }
        *self.caller.lock().unwrap() = Some((account.clone(), partition.clone()));
        Ok((account, partition))
    }

    fn credentials_for(&self, call: &AwsCall) -> Result<Credentials, AwsError> {
        let Some(account) = call.account.as_deref() else {
            return Ok(Credentials::Profile(self.config.profile.clone()));
        };
        if let Some(profile) = self.config.account_profiles.get(account) {
            return Ok(Credentials::Profile(Some(profile.clone())));
        }
        let (own_account, partition) = self.caller()?;
        if account == own_account {
            return Ok(Credentials::Profile(self.config.profile.clone()));
        }
        let Some(role) = self.config.member_role.as_deref() else {
            return Err(AwsError::new(
                "NoCredentials",
                format!(
                    "no way to read account {account}: pass --member-role <role name> or --account-profile {account}=<profile>"
                ),
            ));
        };

        let mut sessions = self.sessions.lock().unwrap();
        let fresh = sessions
            .get(account)
            .is_some_and(|session| session.obtained.elapsed() < SESSION_REFRESH_AFTER);
        if !fresh {
            // AssumeRole is the one call outside the allowlist. It changes
            // nothing in AWS, and the session policy caps the session at
            // ReadOnlyAccess whatever the role itself allows.
            let role_arn = format!("arn:{partition}:iam::{account}:role/{role}");
            let policy = format!("arn={}", read_only_policy_arn(&partition));
            let answer = run_aws(
                &Credentials::Profile(self.config.profile.clone()),
                None,
                &[
                    "sts",
                    "assume-role",
                    "--role-arn",
                    &role_arn,
                    "--role-session-name",
                    "hops-scan",
                    "--policy-arns",
                    &policy,
                    "--duration-seconds",
                    "3600",
                ],
            )?;
            let field = |name: &str| -> Result<String, AwsError> {
                answer["Credentials"][name]
                    .as_str()
                    .map(str::to_string)
                    .ok_or_else(|| AwsError::new("CliError", format!("assume-role answer has no {name}")))
            };
            sessions.insert(
                account.to_string(),
                SessionCredentials {
                    access_key_id: field("AccessKeyId")?,
                    secret_access_key: field("SecretAccessKey")?,
                    session_token: field("SessionToken")?,
                    obtained: Instant::now(),
                },
            );
        }
        let session = &sessions[account];
        Ok(Credentials::Session(
            session.access_key_id.clone(),
            session.secret_access_key.clone(),
            session.session_token.clone(),
        ))
    }
}

pub fn read_only_policy_arn(partition: &str) -> String {
    format!("arn:{partition}:iam::aws:policy/ReadOnlyAccess")
}

impl AwsReader for LiveAws {
    fn call(&self, call: &AwsCall) -> Result<Value, AwsError> {
        ensure_read_only(&call.service, &call.operation)?;
        let result = self.credentials_for(call).and_then(|credentials| {
            let mut args: Vec<&str> = vec![&call.service, &call.operation];
            args.extend(call.args.iter().map(String::as_str));
            run_aws(&credentials, call.region.as_deref(), &args)
        });
        if let Some(root) = &self.config.record {
            // A transcript that cannot be written is a failed recording, and a
            // recording with holes is worse than none: say so loudly.
            if let Err(err) = write_transcript(root, call, &result) {
                return Err(AwsError::new(
                    "CliError",
                    format!("could not record {call}: {err}"),
                ));
            }
        }
        result
    }
}

fn run_aws(credentials: &Credentials, region: Option<&str>, args: &[&str]) -> Result<Value, AwsError> {
    let mut command = Command::new("aws");
    command.args(args).args(["--output", "json", "--no-cli-pager"]);
    if let Some(region) = region {
        command.args(["--region", region]);
    }
    command.env("AWS_PAGER", "");
    command.env("AWS_RETRY_MODE", "adaptive");
    command.env("AWS_MAX_ATTEMPTS", "8");
    match credentials {
        Credentials::Profile(Some(profile)) => {
            command.args(["--profile", profile]);
        }
        Credentials::Profile(None) => {}
        Credentials::Session(key, secret, token) => {
            command.env_remove("AWS_PROFILE");
            command.env("AWS_ACCESS_KEY_ID", key);
            command.env("AWS_SECRET_ACCESS_KEY", secret);
            command.env("AWS_SESSION_TOKEN", token);
        }
    }
    log::debug!("Running: aws {}", args.join(" "));
    let output = command
        .output()
        .map_err(|err| AwsError::new("CliError", format!("could not run the aws CLI: {err}")))?;
    if !output.status.success() {
        return Err(parse_cli_error(&String::from_utf8_lossy(&output.stderr)));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.trim().is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_str(&stdout)
        .map_err(|err| AwsError::new("CliError", format!("aws CLI printed invalid JSON: {err}")))
}

/// `An error occurred (AccessDenied) when calling the X operation: message`
pub fn parse_cli_error(stderr: &str) -> AwsError {
    let text = stderr.trim();
    if let Some(start) = text.find("An error occurred (") {
        let rest = &text[start + "An error occurred (".len()..];
        if let Some(end) = rest.find(')') {
            let code = &rest[..end];
            let message = rest[end..]
                .split_once(": ")
                .map(|(_, message)| message.trim())
                .unwrap_or("");
            return AwsError::new(code, message);
        }
    }
    AwsError::new("CliError", text)
}

#[derive(Serialize, Deserialize)]
struct Transcript {
    call: AwsCall,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    response: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<AwsError>,
}

pub fn write_transcript(
    root: &Path,
    call: &AwsCall,
    result: &Result<Value, AwsError>,
) -> std::io::Result<()> {
    let path = root.join(call.transcript_path());
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let transcript = Transcript {
        call: call.clone(),
        response: result.as_ref().ok().cloned(),
        error: result.as_ref().err().cloned(),
    };
    let text = serde_json::to_string_pretty(&transcript).map_err(std::io::Error::other)?;
    fs::write(path, text + "\n")
}

/// Answers from a directory written by `--record` (or by a fixture generator).
pub struct ReplayAws {
    root: PathBuf,
}

impl ReplayAws {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }
}

impl AwsReader for ReplayAws {
    fn call(&self, call: &AwsCall) -> Result<Value, AwsError> {
        ensure_read_only(&call.service, &call.operation)?;
        let path = self.root.join(call.transcript_path());
        let text = fs::read_to_string(&path).map_err(|_| {
            AwsError::new(
                "NotRecorded",
                format!("no recorded answer at {}", path.display()),
            )
        })?;
        let transcript: Transcript = serde_json::from_str(&text).map_err(|err| {
            AwsError::new("CliError", format!("{} is not a transcript: {err}", path.display()))
        })?;
        match (transcript.response, transcript.error) {
            (_, Some(error)) => Err(error),
            (Some(response), None) => Ok(response),
            (None, None) => Ok(json!({})),
        }
    }
}

/// Answers held in memory, keyed like transcripts.
#[derive(Default)]
pub struct MemoryAws {
    answers: HashMap<PathBuf, (AwsCall, Result<Value, AwsError>)>,
    /// When set, a call with no answer gets an empty answer ("nothing there")
    /// instead of `NotRecorded`. Made-up organizations set this so one
    /// domain's test data does not have to answer every other domain's reads.
    pub quiet: bool,
}

impl MemoryAws {
    pub fn answer(&mut self, call: AwsCall, response: Value) {
        self.answers.insert(call.transcript_path(), (call, Ok(response)));
    }

    pub fn fail(&mut self, call: AwsCall, code: &str, message: &str) {
        self.answers
            .insert(call.transcript_path(), (call, Err(AwsError::new(code, message))));
    }

    /// Writes every answer as a transcript directory, usable with `--replay`.
    pub fn dump(&self, root: &Path) -> std::io::Result<()> {
        for (call, result) in self.answers.values() {
            write_transcript(root, call, result)?;
        }
        Ok(())
    }
}

impl AwsReader for MemoryAws {
    fn call(&self, call: &AwsCall) -> Result<Value, AwsError> {
        ensure_read_only(&call.service, &call.operation)?;
        match self.answers.get(&call.transcript_path()) {
            Some((_, result)) => result.clone(),
            None if self.quiet => Ok(json!({})),
            None => Err(AwsError::new("NotRecorded", format!("no answer for {call}"))),
        }
    }
}
