//! The command line: clap types and one orchestration function per command.

mod console;
mod context;
mod credential_process;
mod doctor;
mod env;
mod exec;
mod generate;
mod list;
mod login;
mod logout;
mod select;
mod setup;
mod status;
mod sync;
mod target;
mod whoami;

use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::PathBuf;

use clap::error::ErrorKind;
use clap::parser::ValueSource;
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::filter_fn;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

use crate::error::{Error, Result};
use crate::profiles;
use context::Context;

const GLOBAL: &str = "Global options";

/// Short-lived AWS credentials through IAM Identity Center.
///
/// gac logs you in, keeps native sso-session profiles in ~/.aws/config in step with your
/// account and role assignments, and shares its token cache with the AWS CLI and SDKs.
#[derive(Debug, Parser)]
#[command(
    name = "gac-redux",
    bin_name = "gac",
    version,
    arg_required_else_help = true,
    max_term_width = 100
)]
pub struct Cli {
    /// The [sso-session] to use, overriding the session of the [default] profile.
    // `run` keeps the value only when typed on the command line: clap counts an env value as the
    // flag being given, so --profile and --all would conflict with an exported GAC_REDUX_SESSION.
    // Context reads GAC_REDUX_SESSION itself; `env` is here for the help text.
    #[arg(
        long,
        global = true,
        env = "GAC_REDUX_SESSION",
        hide_env_values = true,
        allow_hyphen_values = true,
        value_name = "NAME",
        help_heading = GLOBAL
    )]
    session: Option<String>,

    /// Never prompt; fail with a hint instead.
    #[arg(long, global = true, help_heading = GLOBAL)]
    no_input: bool,

    /// Log to stderr: -v for debug, -vv for trace. Secrets are never logged.
    #[arg(short, long, global = true, action = clap::ArgAction::Count, help_heading = GLOBAL)]
    verbose: u8,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create an [sso-session], or reuse one `aws configure sso` already wrote.
    Setup(SetupArgs),
    /// Sign in to IAM Identity Center and write the shared token cache.
    Login(LoginArgs),
    /// Revoke the session; delete its token and the AWS CLI's SSO role credentials.
    Logout(LogoutArgs),
    /// Pick the account and role of the [default] profile from a list.
    Select(SelectArgs),
    /// Show sessions, token and registration expiry, and managed blocks. No secrets.
    Status(StatusArgs),
    /// Write a profile per account and role into a managed block.
    Sync(SyncArgs),
    /// List the accounts and roles you can use.
    List(ListArgs),
    /// Show the account and role AWS tools use now, and why. Reads only local files.
    Whoami(WhoamiArgs),
    /// Run a command with a role's credentials in its environment.
    Exec(ExecArgs),
    /// Print a role's credentials as shell exports, e.g. `eval "$(gac env)"`.
    Env(EnvArgs),
    /// Open the AWS console signed in as a role.
    Console(ConsoleArgs),
    /// Print credentials as `credential_process` JSON, for process-mode profiles.
    CredentialProcess(CredentialProcessArgs),
    /// Check the AWS files and caches; --fix applies the mechanical fixes.
    Doctor(DoctorArgs),
    /// Print a shell completion script, e.g. `source <(gac completions zsh)`.
    Completions(CompletionsArgs),
    /// Write the man pages into a directory. Used to build the release archives.
    #[command(hide = true)]
    Man(ManArgs),
}

#[derive(Debug, Args)]
struct SetupArgs {
    /// The access portal start URL, e.g. `https://my-portal.awsapps.com/start`.
    #[arg(long, value_name = "URL")]
    start_url: Option<String>,

    /// The region of the Identity Center instance.
    #[arg(long, value_name = "REGION")]
    region: Option<String>,
}

#[derive(Debug, Default, Args)]
struct LoginArgs {
    /// Log in for the session of this profile; legacy inline-SSO profiles work too.
    #[arg(short, long, value_name = "NAME")]
    profile: Option<String>,

    /// Use the device code flow (default over SSH).
    #[arg(long, conflicts_with = "pkce")]
    device_code: bool,

    /// Use the browser PKCE flow even over SSH.
    #[arg(long)]
    pkce: bool,

    /// Print the sign-in link instead of opening a browser.
    #[arg(long)]
    no_browser: bool,

    /// Listen for the PKCE redirect on this port instead of a random one.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u16).range(1..))]
    port: Option<u16>,
}

#[derive(Debug, Args)]
struct LogoutArgs {
    /// Log out of the session of this profile.
    #[arg(short, long, value_name = "NAME", conflicts_with = "all")]
    profile: Option<String>,

    /// Log out of every configured session and legacy profile.
    #[arg(long)]
    all: bool,
}

#[derive(Debug, Args)]
struct SelectArgs {
    /// Choose without the list, by account name or id, e.g. `payments-prod/ReadOnly`.
    #[arg(value_name = "ACCOUNT/ROLE", conflicts_with = "clear")]
    target: Option<String>,

    /// Take the account and role out of [default] again.
    #[arg(long)]
    clear: bool,

    /// Let gac manage a [default] section you wrote, without asking.
    #[arg(long)]
    adopt: bool,

    /// Print the name of the chosen role's profile instead of writing [default].
    #[arg(long, conflicts_with_all = ["clear", "adopt"])]
    print: bool,
}

#[derive(Debug, Args)]
struct WhoamiArgs {
    /// Describe this profile instead of the one the environment or [default] picks.
    #[arg(short, long, value_name = "NAME")]
    profile: Option<String>,

    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct StatusArgs {
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)] // one per independent flag, as clap parses them
struct SyncArgs {
    /// Write native SSO profiles (`sso`), or `credential_process` profiles for tools without SSO support (`process`) [default: sso]
    #[arg(long, value_enum, value_name = "MODE")]
    mode: Option<profiles::Mode>,

    /// Profile-name template using `{account}`, `{account_id}`, `{role}` and `{session}` [default: `{account}/{role}`]
    #[arg(long, value_name = "TEMPLATE")]
    name: Option<String>,

    /// Only sync ACCOUNT/ROLE pairs matching this glob (repeatable).
    #[arg(long, value_name = "GLOB")]
    include: Vec<String>,

    /// Skip ACCOUNT/ROLE pairs matching this glob (repeatable; wins over --include).
    #[arg(long, value_name = "GLOB")]
    exclude: Vec<String>,

    /// Set `region` in every synced profile.
    #[arg(long, value_name = "REGION")]
    region: Option<String>,

    /// Also write a profile that assumes a role from each synced profile matching a glob, as `SOURCE=ROLE_ARN`; `{account_id}` is the source's account (repeatable)
    #[arg(long, value_name = "SOURCE=ROLE_ARN")]
    chain: Vec<String>,

    /// Forget the settings stored in the block and start from the defaults.
    #[arg(long)]
    reset: bool,

    /// Fetch accounts and roles from the portal even if the inventory cache is fresh.
    #[arg(long)]
    refresh: bool,

    /// Print the change as a diff and write nothing.
    #[arg(long)]
    dry_run: bool,

    /// Delete the session's block and its profiles. A session `gac setup` wrote into the block stays.
    #[arg(
        long,
        conflicts_with_all = ["mode", "name", "include", "exclude", "region", "chain", "reset", "refresh"]
    )]
    remove: bool,
}

#[derive(Debug, Args)]
struct ListArgs {
    /// Print JSON.
    #[arg(long)]
    json: bool,

    /// Fetch from the portal even if the inventory cache is fresh.
    #[arg(long)]
    refresh: bool,
}

#[derive(Debug, Args)]
#[command(
    after_help = "The role is ACCOUNT/ROLE, else that of --profile, AWS_PROFILE or the [default] profile.\nThe command gets AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN,\nAWS_CREDENTIAL_EXPIRATION and, when known, AWS_REGION; AWS_PROFILE is unset.\nExits with the command's exit code."
)]
struct ExecArgs {
    /// Use the account and role of this profile.
    #[arg(short, long, value_name = "NAME", conflicts_with = "target")]
    profile: Option<String>,

    /// Set `AWS_REGION` and `AWS_DEFAULT_REGION` to this region.
    #[arg(long, value_name = "REGION")]
    region: Option<String>,

    /// Run even inside another `gac exec`.
    #[arg(long)]
    force: bool,

    /// The account and role, by account name or id, e.g. `payments-prod/ReadOnly`.
    #[arg(value_name = "ACCOUNT/ROLE")]
    target: Option<String>,

    /// The command and its arguments, after `--`.
    #[arg(last = true, required = true, value_name = "COMMAND")]
    command: Vec<OsString>,
}

#[derive(Debug, Args)]
#[command(
    after_help = "The role is ACCOUNT/ROLE, else that of --profile, AWS_PROFILE or the [default] profile.\nOver SSH the link is printed instead of opened. It signs in once, within 15 minutes."
)]
struct ConsoleArgs {
    /// Use the account and role of this profile.
    #[arg(short, long, value_name = "NAME", conflicts_with = "target")]
    profile: Option<String>,

    /// Open the console in this region.
    #[arg(long, value_name = "REGION")]
    region: Option<String>,

    /// The console page: a URL, or a path such as `s3/home`.
    #[arg(long, value_name = "PAGE")]
    destination: Option<String>,

    /// Print the sign-in link to stdout instead of opening a browser.
    #[arg(long)]
    print: bool,

    /// The account and role, by account name or id, e.g. `payments-prod/ReadOnly`.
    #[arg(value_name = "ACCOUNT/ROLE")]
    target: Option<String>,
}

#[derive(Debug, Args)]
#[command(
    after_help = "The role is ACCOUNT/ROLE, else that of --profile, AWS_PROFILE or the [default] profile.\nThe variables are those `gac exec` sets. Load them with `eval \"$(gac env)\"`, in fish with\n`gac env --format fish | source`, in PowerShell with `gac env --format powershell | Out-String | Invoke-Expression`."
)]
struct EnvArgs {
    /// Use the account and role of this profile.
    #[arg(short, long, value_name = "NAME", conflicts_with_all = ["target", "unset"])]
    profile: Option<String>,

    /// Set `AWS_REGION` and `AWS_DEFAULT_REGION` to this region.
    #[arg(long, value_name = "REGION", conflicts_with = "unset")]
    region: Option<String>,

    /// The shell to print for, or JSON.
    #[arg(long, value_enum, default_value = "sh")]
    format: env::Format,

    /// Print the commands that clear the credentials again. Needs no login.
    #[arg(long)]
    unset: bool,

    /// The account and role, by account name or id, e.g. `payments-prod/ReadOnly`.
    #[arg(value_name = "ACCOUNT/ROLE", conflicts_with = "unset")]
    target: Option<String>,
}

#[derive(Debug, Args)]
struct CredentialProcessArgs {
    /// The account id.
    #[arg(long, value_name = "ID")]
    account_id: String,

    /// The role name.
    #[arg(long, allow_hyphen_values = true, value_name = "ROLE")]
    role_name: String,
}

#[derive(Debug, Args)]
struct DoctorArgs {
    /// Print JSON.
    #[arg(long)]
    json: bool,

    /// Apply the fixes that are mechanical, then check again. A fix to lines you wrote shows its diff and asks first.
    #[arg(long)]
    fix: bool,

    /// With --fix, apply the fixes to lines you wrote without asking.
    #[arg(long, requires = "fix")]
    yes: bool,
}

#[derive(Debug, Args)]
struct CompletionsArgs {
    /// The shell to complete for.
    #[arg(value_enum)]
    shell: clap_complete::Shell,
}

#[derive(Debug, Args)]
struct ManArgs {
    /// The directory to write `gac.1` and the `gac-COMMAND.1` pages into.
    #[arg(value_name = "DIR")]
    dir: PathBuf,
}

/// Parses `args`, runs the command, and returns its outcome. Usage errors exit inside clap
/// with code 2.
pub fn run<I, T>(args: I) -> Result<()>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let mut cmd = Cli::command();
    let matches = match cmd.try_get_matches_from_mut(&args) {
        Ok(matches) => matches,
        // Bare `gac` asks for help rather than misusing a command, so it prints the help to
        // stdout and exits 0, as `gac --help` does.
        Err(err)
            if args.len() <= 1
                && err.kind() == ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand =>
        {
            return cmd
                .print_help()
                .map_err(|err| Error::io("could not print the help", err));
        }
        Err(err) => err.exit(),
    };
    let mut cli = Cli::from_arg_matches(&matches).unwrap_or_else(|err| err.format(&mut cmd).exit());
    if matches.value_source("session") != Some(ValueSource::CommandLine) {
        cli.session = None;
    } else if let Some((name, other)) = cli.command.session_conflict() {
        let sub = cmd
            .find_subcommand_mut(name)
            .expect("the subcommand exists");
        sub.error(
            ErrorKind::ArgumentConflict,
            format!("the argument '--session <NAME>' cannot be used with '{other}'"),
        )
        .exit();
    }
    init_tracing(cli.verbose);
    match &cli.command {
        Command::Completions(args) => return generate::completions(args),
        Command::Man(args) => return generate::man(args),
        _ => {}
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| Error::io("could not start the async runtime", err))?;
    runtime.block_on(async {
        tokio::select! {
            result = dispatch(cli) => result,
            _ = tokio::signal::ctrl_c() => Err(Error::Interrupted),
        }
    })
}

impl Command {
    /// The subcommand and its flag that a typed `--session` conflicts with, if one is given.
    fn session_conflict(&self) -> Option<(&'static str, &'static str)> {
        match self {
            Command::Login(LoginArgs {
                profile: Some(_), ..
            }) => Some(("login", "--profile <NAME>")),
            Command::Logout(LogoutArgs {
                profile: Some(_), ..
            }) => Some(("logout", "--profile <NAME>")),
            Command::Logout(LogoutArgs { all: true, .. }) => Some(("logout", "--all")),
            Command::Select(SelectArgs { clear: true, .. }) => Some(("select", "--clear")),
            Command::Exec(ExecArgs {
                profile: Some(_), ..
            }) => Some(("exec", "--profile <NAME>")),
            Command::Env(EnvArgs {
                profile: Some(_), ..
            }) => Some(("env", "--profile <NAME>")),
            Command::Env(EnvArgs { unset: true, .. }) => Some(("env", "--unset")),
            Command::Console(ConsoleArgs {
                profile: Some(_), ..
            }) => Some(("console", "--profile <NAME>")),
            _ => None,
        }
    }
}

async fn dispatch(cli: Cli) -> Result<()> {
    let ctx = Context::new(cli.session.as_deref(), cli.no_input)?;
    if ctx.typed_session().is_some() {
        match &cli.command {
            Command::Whoami(_) => {
                return Err(Error::usage("`gac whoami` does not take --session").with_hint(
                    "it reports the active profile; pass --profile NAME to inspect another profile",
                ));
            }
            Command::Status(_) => {
                return Err(Error::usage("`gac status` does not take --session")
                    .with_hint("gac status always shows every configured session"));
            }
            Command::Doctor(_) => {
                return Err(Error::usage("`gac doctor` does not take --session")
                    .with_hint("gac doctor always checks every configured session"));
            }
            _ => {}
        }
    }
    match cli.command {
        Command::Setup(args) => setup::run(&ctx, args).await,
        Command::Login(args) => login::run(&ctx, args).await,
        Command::Logout(args) => logout::run(&ctx, args).await,
        Command::Select(args) => select::run(&ctx, args).await,
        Command::Status(args) => status::run(&ctx, args).await,
        Command::Sync(args) => sync::run(&ctx, args).await,
        Command::List(args) => list::run(&ctx, args).await,
        Command::Whoami(args) => whoami::run(&ctx, args).await,
        Command::Exec(args) => exec::run(&ctx, args).await,
        Command::Env(args) => env::run(&ctx, args).await,
        Command::Console(args) => console::run(&ctx, args).await,
        Command::CredentialProcess(args) => credential_process::run(&ctx, args).await,
        Command::Doctor(args) => doctor::run(&ctx, args).await,
        Command::Completions(_) | Command::Man(_) => unreachable!("handled before the runtime"),
    }
}

fn init_tracing(verbose: u8) {
    let default = match verbose {
        0 => "gac_redux=warn",
        1 => "gac_redux=debug",
        _ => {
            "gac_redux=trace,aws_config=debug,aws_smithy_runtime=debug,aws_sdk_sso=debug,aws_sdk_ssooidc=debug"
        }
    };
    let filter =
        EnvFilter::try_from_env("GAC_REDUX_LOG").unwrap_or_else(|_| EnvFilter::new(default));
    let ansi = std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(filter_fn(|meta| !is_raw_dependency_trace(meta)))
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_ansi(ansi)
                .without_time(),
        )
        .try_init();
}

/// Whether an event or span is a dependency's trace output. At trace the HTTP and SDK crates
/// print raw requests and responses, which carry tokens and credentials, so it is dropped
/// whatever `GAC_REDUX_LOG` asks for. gac's own trace output never holds a secret.
fn is_raw_dependency_trace(meta: &tracing::Metadata<'_>) -> bool {
    let target = meta.target();
    *meta.level() == tracing::Level::TRACE
        && target != "gac_redux"
        && !target.starts_with("gac_redux::")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_line_is_well_formed() {
        Cli::command().debug_assert();
    }

    /// Every command, flag, argument, value and environment variable that
    /// docs/compatibility.md keeps stable across 1.x. A change to this snapshot is a change to
    /// that promise: additions are fine, anything else needs a deprecation.
    #[test]
    fn the_stable_command_line() {
        use std::fmt::Write as _;

        fn describe(arg: &clap::Arg) -> String {
            let values = arg
                .get_value_names()
                .unwrap_or_default()
                .iter()
                .map(|name| format!("<{name}>"))
                .collect::<Vec<_>>()
                .join(" ");
            let mut line = if arg.is_positional() {
                if arg.is_last_set() {
                    format!("-- {values}...")
                } else {
                    values
                }
            } else {
                let flag = match (arg.get_short(), arg.get_long()) {
                    (Some(short), Some(long)) => format!("-{short}, --{long}"),
                    (None, Some(long)) => format!("--{long}"),
                    (Some(short), None) => format!("-{short}"),
                    (None, None) => unreachable!("a flag has a name"),
                };
                if arg.get_num_args().is_some_and(|n| n.takes_values()) {
                    format!("{flag} {values}")
                } else {
                    flag
                }
            };
            let possible: Vec<_> = arg
                .get_possible_values()
                .iter()
                .filter(|value| !value.is_hide_set())
                .map(|value| value.get_name().to_owned())
                .collect();
            if !possible.is_empty() {
                let _ = write!(line, " {{{}}}", possible.join(", "));
            }
            if let Some(env) = arg.get_env() {
                let _ = write!(line, " [env: {}]", env.to_string_lossy());
            }
            line
        }

        let mut cmd = Cli::command();
        cmd.build();
        let mut out = String::from("gac\n");
        for arg in cmd.get_arguments().filter(|arg| !arg.is_hide_set()) {
            let _ = writeln!(out, "  {}", describe(arg));
        }
        for sub in cmd
            .get_subcommands()
            .filter(|sub| !sub.is_hide_set() && sub.get_name() != "help")
        {
            let _ = writeln!(out, "gac {}", sub.get_name());
            for arg in sub
                .get_arguments()
                .filter(|arg| !arg.is_hide_set() && !arg.is_global_set())
                .filter(|arg| arg.get_id() != "help")
            {
                let _ = writeln!(out, "  {}", describe(arg));
            }
        }
        insta::assert_snapshot!(out);
    }

    #[test]
    fn credential_process_accepts_hyphen_prefixed_role_names() {
        let cli = Cli::try_parse_from([
            "gac",
            "credential-process",
            "--session",
            "corp",
            "--account-id",
            "111122223333",
            "--role-name",
            "--Admin",
        ])
        .unwrap();
        assert_eq!(cli.session.as_deref(), Some("corp"));
        let Command::CredentialProcess(args) = cli.command else {
            panic!("expected credential-process");
        };
        assert_eq!(args.role_name, "--Admin");
    }
}
