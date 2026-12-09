//! The AWS checks behind `gac doctor`. They only read; what `--fix` can repair they hand back as
//! [`Action`]s.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;

use jiff::Timestamp;

use crate::auth::token::{SsoCache, TokenState, TokenStore};
use crate::aws_files::default_block::{self, Found};
use crate::aws_files::{AwsFiles, AwsPaths, guards, managed_block};
use crate::doctor::Report;
use crate::doctor::fix::Action;
use crate::fsx;

/// Everything the checks look at, gathered up front so they stay pure.
#[derive(Debug)]
pub struct Inputs<'a> {
    pub paths: &'a AwsPaths,
    pub files: Result<&'a AwsFiles, String>,
    pub home_var: Option<OsString>,
    pub userprofile_var: Option<OsString>,
    pub now: Timestamp,
    /// The service's error when the refresh of an expired token failed, by session name. The
    /// caller tries the refresh first, since only the service knows whether the refresh token
    /// still works.
    pub refresh_failures: &'a BTreeMap<String, String>,
    /// The variables from [`RENAMED_VARS`] that are set under their old names.
    pub old_vars: Vec<&'static str>,
}

/// Environment variables renamed with the project: (old name, current name).
pub const RENAMED_VARS: [(&str, &str); 2] = [
    ("GAC_SESSION", "GAC_REDUX_SESSION"),
    ("GAC_LOG", "GAC_REDUX_LOG"),
];

/// The report, and the actions that repair the findings marked fixable.
#[derive(Debug, Default)]
pub struct Diagnosis {
    pub report: Report,
    pub actions: Vec<Action>,
}

pub fn run(inputs: &Inputs<'_>) -> Diagnosis {
    let mut report = Report::default();
    let mut actions = Vec::new();
    check_home(&mut report, inputs);
    check_modes(&mut report, &mut actions, inputs.paths);
    match &inputs.files {
        Ok(files) => {
            let files = *files;
            let config = inputs.paths.config_file();
            if config.exists() {
                report.ok("config", format!("{} parses", config.display()));
            } else {
                report.ok("config", format!("{} does not exist yet", config.display()));
            }
            check_mixed_credentials(&mut report, inputs.paths, files);
            check_sessions(&mut report, &mut actions, inputs, files);
            check_legacy(&mut report, &mut actions, files);
            check_blocks(&mut report, &mut actions, files);
            check_default(&mut report, files);
        }
        Err(err) => report.fail(
            "config",
            err.clone(),
            "correct the file; gac and the AWS SDKs read it with the same parser",
        ),
    }
    check_older_release(&mut report, &mut actions, inputs);
    Diagnosis { report, actions }
}

/// What a release from before the rename to gac-redux left behind. gac still reads all of it.
fn check_older_release(report: &mut Report, actions: &mut Vec<Action>, inputs: &Inputs<'_>) {
    const CHECK: &str = "older-release";
    let blocks = inputs
        .files
        .as_ref()
        .ok()
        .and_then(|files| managed_block::scan(files.config_text()).ok())
        .unwrap_or_default();
    for block in blocks.iter().filter(|b| b.legacy) {
        let session = &block.header.session;
        report.warn_fixable(
            CHECK,
            format!("the gac block for session `{session}` has the `# BEGIN gac sync` markers from before the rename"),
            "replace them with `# BEGIN gac-redux sync` markers, or run `gac sync`",
        );
        actions.push(Action::RenameMarkers {
            session: session.clone(),
        });
    }
    let legacy_dir = inputs.paths.legacy_state_dir();
    if legacy_dir.is_dir() {
        report.warn_fixable(
            CHECK,
            format!(
                "{} is left from before the rename; {} replaced it",
                legacy_dir.display(),
                inputs.paths.state_dir().display()
            ),
            format!("delete {}", legacy_dir.display()),
        );
        actions.push(Action::RemoveDir { path: legacy_dir });
    }
    for old in &inputs.old_vars {
        let current = RENAMED_VARS
            .iter()
            .find(|(name, _)| name == old)
            .map_or("", |(_, current)| current);
        report.warn(
            CHECK,
            format!("{old} is set, but gac reads {current} now"),
            format!("rename {old} to {current} where you set it"),
        );
    }
    if !report.findings.iter().any(|f| f.check == CHECK) {
        report.ok(CHECK, "nothing left from a release before the rename");
    }
}

fn check_home(report: &mut Report, inputs: &Inputs<'_>) {
    match (&inputs.home_var, &inputs.userprofile_var) {
        (Some(home), Some(profile))
            if !home.is_empty() && !profile.is_empty() && home != profile =>
        {
            report.warn(
                "home",
                format!(
                    "HOME ({}) and USERPROFILE ({}) differ: the AWS CLI on Windows uses USERPROFILE and the Rust SDK uses HOME, so they can read different ~/.aws directories",
                    home.to_string_lossy(),
                    profile.to_string_lossy()
                ),
                "point HOME and USERPROFILE at the same directory",
            );
        }
        _ => report.ok(
            "home",
            format!("AWS files are under {}", inputs.paths.home().display()),
        ),
    }
}

/// `true` when group or others can read or write.
fn too_open(mode: u32) -> bool {
    mode & 0o077 != 0
}

fn check_modes(report: &mut Report, actions: &mut Vec<Action>, paths: &AwsPaths) {
    let mut private = |path: &Path, mode: u32, problem: &str| {
        if let Some(current) = fsx::mode(path).filter(|m| too_open(*m)) {
            report.warn_fixable(
                "file-modes",
                format!("{} is {current:o}: {problem}", path.display()),
                format!("chmod {mode:o} {}", path.display()),
            );
            actions.push(Action::Chmod {
                path: path.to_owned(),
                mode,
            });
            return;
        }
        if let Some(trustees) = fsx::windows_loose_trustees(path).filter(|t| !t.is_empty()) {
            report.warn(
                "file-modes",
                format!(
                    "{} grants access to {}: {problem}",
                    path.display(),
                    trustees.join(", ")
                ),
                format!(
                    "icacls \"{}\" /inheritance:r /grant:r \"%USERNAME%:(F)\" \"SYSTEM:(F)\" \"*S-1-5-32-544:(F)\"",
                    path.display()
                ),
            );
        }
    };
    private(paths.credentials_file(), 0o600, "other users can read it");
    for dir in [
        paths.sso_cache_dir(),
        paths.cli_cache_dir(),
        paths.state_dir(),
    ] {
        private(&dir, 0o700, "other users can list it");
    }
    for file in json_files(&paths.sso_cache_dir()) {
        private(
            &file,
            0o600,
            "it holds a portal session other users can read",
        );
    }
    for file in json_files(&paths.cli_cache_dir()) {
        private(
            &file,
            0o600,
            "it holds cached role credentials other users can read",
        );
    }
    if !report.findings.iter().any(|f| f.check == "file-modes") {
        report.ok("file-modes", "credentials and caches are private");
    }
}

fn json_files(dir: &Path) -> Vec<std::path::PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<_> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    files
}

fn check_mixed_credentials(report: &mut Report, paths: &AwsPaths, files: &AwsFiles) {
    let collisions = guards::collisions(files);
    if collisions.is_empty() {
        report.ok(
            "mixed-credentials",
            "no profile mixes static keys with SSO, process or role settings",
        );
    }
    for collision in collisions {
        report.fail(
            "mixed-credentials",
            format!(
                "profile `{name}` has static keys in {creds}, but its config section sets {key}; the SDKs ignore the keys, and with no SSO token every lookup fails",
                name = collision.profile,
                creds = paths.credentials_file().display(),
                key = collision.resolving_key
            ),
            format!(
                "delete the [{name}] section from {creds}, or move the keys to a profile name without SSO, process or role settings",
                name = collision.profile,
                creds = paths.credentials_file().display()
            ),
        );
    }
}

fn check_sessions(
    report: &mut Report,
    actions: &mut Vec<Action>,
    inputs: &Inputs<'_>,
    files: &AwsFiles,
) {
    let store = SsoCache::new(inputs.paths.sso_cache_dir());
    let legacy_urls: Vec<String> = files
        .legacy_sso_profiles()
        .into_iter()
        .map(|p| p.start_url.to_string())
        .collect();
    let names = files.session_names();
    if names.is_empty() {
        report.warn(
            "sessions",
            "no [sso-session] is configured",
            "run `gac setup`",
        );
    }
    for name in names {
        let session = match name.parse().and_then(|n| files.sso_session(&n)) {
            Ok(session) => session,
            Err(err) => {
                report.fail(
                    "sessions",
                    format!("[sso-session {name}]: {err}"),
                    err.hint().unwrap_or_default(),
                );
                continue;
            }
        };
        if session.scopes.is_empty() {
            actions.push(Action::AddScopes {
                session: name.to_owned(),
            });
            report.warn_fixable(
                "sessions",
                format!("[sso-session {name}] has no sso_registration_scopes, so logins get no refresh token"),
                format!("add `sso_registration_scopes = sso:account:access` to [sso-session {name}]"),
            );
        }
        let login = format!("run `gac login --session {name}`");
        match store.load(name) {
            Ok(None) => report.warn(
                "sessions",
                format!("session `{name}` is not logged in"),
                login,
            ),
            Err(err) => report.warn("sessions", format!("session `{name}`: {err}"), login),
            Ok(Some(token)) => match token.state(inputs.now) {
                TokenState::Expired if !token.is_refreshable(inputs.now) => report.warn(
                    "sessions",
                    format!(
                        "session `{name}`: the token expired at {} and cannot be refreshed",
                        token.expires_at
                    ),
                    login,
                ),
                TokenState::Expired => match inputs.refresh_failures.get(name) {
                    Some(err) => report.warn(
                        "sessions",
                        format!(
                            "session `{name}`: the token expired at {} and could not be refreshed: {err}",
                            token.expires_at
                        ),
                        login,
                    ),
                    None => report.ok(
                        "sessions",
                        format!(
                            "session `{name}`: the token expired at {}; the next use tries to refresh it",
                            token.expires_at
                        ),
                    ),
                },
                TokenState::RefreshDue => report.ok(
                    "sessions",
                    format!("session `{name}`: the token refreshes on next use"),
                ),
                TokenState::Valid => report.ok(
                    "sessions",
                    format!("session `{name}`: logged in until {}", token.expires_at),
                ),
            },
        }

        let url_keyed = store.path(session.start_url.as_str());
        if url_keyed.exists() && !legacy_urls.contains(&session.start_url.to_string()) {
            report.warn(
                "sessions",
                format!(
                    "{} is a token keyed by the start URL of session `{name}`; sso-session profiles never read it (another tool wrote it)",
                    url_keyed.display()
                ),
                format!("delete {}", url_keyed.display()),
            );
        }
    }
}

fn check_legacy(report: &mut Report, actions: &mut Vec<Action>, files: &AwsFiles) {
    for profile in files.legacy_sso_profiles() {
        actions.push(Action::MoveLegacy {
            profile: profile.profile.clone(),
        });
        report.warn_fixable(
            "legacy-profiles",
            format!(
                "profile `{}` sets sso_start_url inline: a legacy profile with a fixed session and no token refresh",
                profile.profile
            ),
            format!(
                "move sso_start_url and sso_region into an [sso-session NAME] section, then set `sso_session = NAME` in [profile {}]",
                profile.profile
            ),
        );
    }
}

fn check_default(report: &mut Report, files: &AwsFiles) {
    let section = match default_block::find(files.config_text()) {
        Err(err) => {
            report.fail(
                "default-profile",
                format!("gac cannot tell which [default] to use: {err}"),
                "leave one [default] section, and repair or delete broken `# BEGIN gac-redux default` / `# END gac-redux default` lines by hand",
            );
            return;
        }
        Ok(Found::Absent) => {
            report.ok("default-profile", "no [default] profile");
            return;
        }
        Ok(Found::HandWritten(_)) => {
            report.ok(
                "default-profile",
                "[default] is yours; `gac select` can manage it",
            );
            return;
        }
        Ok(Found::Managed(section)) => section,
    };
    match section.get(default_block::SESSION_KEY) {
        Some(session) if !files.has_session(session) => report.warn(
            "default-profile",
            format!("[default] uses session `{session}`, which has no [sso-session] section"),
            "run `gac select` to pick an account and role of a configured session",
        ),
        _ => match (
            section.get(default_block::ACCOUNT_KEY),
            section.get(default_block::ROLE_KEY),
        ) {
            (Some(account), Some(role)) => report.ok(
                "default-profile",
                format!("[default] uses account {account}, role {role}"),
            ),
            _ => report.ok("default-profile", "[default] names no account or role"),
        },
    }
}

fn check_blocks(report: &mut Report, actions: &mut Vec<Action>, files: &AwsFiles) {
    match managed_block::scan(files.config_text()) {
        Err(err) => report.fail(
            "managed-blocks",
            format!("the gac markers in the config file are broken: {err}"),
            "repair or delete the `# BEGIN gac-redux` / `# END gac-redux` lines by hand; gac will not write until they are fixed",
        ),
        Ok(blocks) => {
            let mut orphaned = false;
            for block in &blocks {
                let session = &block.header.session;
                if !files.has_session(session) {
                    orphaned = true;
                    report.warn_fixable(
                        "managed-blocks",
                        format!("the gac block for session `{session}` has no [sso-session] section, so its profiles cannot resolve"),
                        format!("delete the gac block for session `{session}`, then run `gac setup --session {session}` if you still use it"),
                    );
                    actions.push(Action::RemoveBlock {
                        session: session.clone(),
                    });
                }
            }
            if !orphaned {
                let summary = match blocks.len() {
                    0 => "no gac blocks yet".to_owned(),
                    1 => "1 gac block, well formed".to_owned(),
                    n => format!("{n} gac blocks, all well formed"),
                };
                report.ok("managed-blocks", summary);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor::Level;

    #[tokio::test]
    async fn flags_mixed_credentials_legacy_and_orphaned_blocks() {
        let home = tempfile::tempdir().unwrap();
        let paths = AwsPaths::from_vars(|name| {
            (name == "HOME" || name == "USERPROFILE").then(|| home.path().into())
        })
        .unwrap();
        let config = "\
[sso-session corp]
sso_start_url = https://corp.awsapps.com/start
sso_region = us-east-1

[profile dev]
sso_session = corp

[profile old]
sso_start_url = https://old.awsapps.com/start
sso_region = us-east-1

# BEGIN gac-redux sync session=gone mode=sso
# END gac-redux sync session=gone
";
        let files = AwsFiles::parse(config.into(), "[dev]\naws_access_key_id = AKIA\n")
            .await
            .unwrap();
        let Diagnosis { report, actions } = run(&Inputs {
            paths: &paths,
            files: Ok(&files),
            home_var: None,
            userprofile_var: None,
            now: Timestamp::now(),
            refresh_failures: &BTreeMap::new(),
            old_vars: Vec::new(),
        });
        let level_of = |check: &str, needle: &str| {
            report
                .findings
                .iter()
                .find(|f| f.check == check && f.message.contains(needle))
                .map(|f| f.level)
        };
        assert_eq!(
            level_of("mixed-credentials", "profile `dev`"),
            Some(Level::Fail)
        );
        assert_eq!(
            level_of("sessions", "no sso_registration_scopes"),
            Some(Level::Warn)
        );
        assert_eq!(level_of("sessions", "not logged in"), Some(Level::Warn));
        assert_eq!(
            level_of("legacy-profiles", "profile `old`"),
            Some(Level::Warn)
        );
        assert_eq!(
            level_of("managed-blocks", "session `gone`"),
            Some(Level::Warn)
        );
        assert!(report.has_failures());
        assert_eq!(
            actions,
            [
                Action::AddScopes {
                    session: "corp".into()
                },
                Action::MoveLegacy {
                    profile: "old".into()
                },
                Action::RemoveBlock {
                    session: "gone".into()
                },
            ]
        );
        assert_eq!(
            report.findings.iter().filter(|f| f.fixable).count(),
            actions.len(),
            "every action has a fixable finding"
        );
    }

    #[test]
    fn reports_a_home_mismatch() {
        let home = tempfile::tempdir().unwrap();
        let paths = AwsPaths::from_vars(|name| {
            (name == "HOME" || name == "USERPROFILE").then(|| home.path().into())
        })
        .unwrap();
        let report = run(&Inputs {
            paths: &paths,
            files: Err("cannot parse".into()),
            home_var: Some("/a".into()),
            userprofile_var: Some("/b".into()),
            now: Timestamp::now(),
            refresh_failures: &BTreeMap::new(),
            old_vars: Vec::new(),
        })
        .report;
        assert_eq!(report.findings[0].check, "home");
        assert_eq!(report.findings[0].level, Level::Warn);
        assert!(report.has_failures(), "an unparsable config fails");
    }

    #[cfg(windows)]
    #[test]
    fn warns_on_loose_windows_acl_for_secret_cache() {
        let home = tempfile::tempdir().unwrap();
        let home_str = home.path().to_str().unwrap();
        let paths = AwsPaths::from_vars(|name| {
            (name == "HOME" || name == "USERPROFILE").then(|| home_str.into())
        })
        .unwrap();
        let token = paths.sso_cache_dir().join("token.json");
        fsx::write_atomic(&token, b"{}", fsx::ModePolicy::Private).unwrap();
        let status = std::process::Command::new("icacls")
            .arg(&token)
            .args(["/grant", "*S-1-1-0:R"])
            .status()
            .unwrap();
        assert!(status.success(), "icacls /grant failed: {status}");

        let report = run(&Inputs {
            paths: &paths,
            files: Err("unused".into()),
            home_var: None,
            userprofile_var: None,
            now: Timestamp::now(),
            refresh_failures: &BTreeMap::new(),
            old_vars: Vec::new(),
        })
        .report;
        assert!(
            report.findings.iter().any(|f| {
                f.check == "file-modes" && f.level == Level::Warn && f.message.contains("Everyone")
            }),
            "expected a Windows ACL warning for Everyone: {:?}",
            report.findings
        );
    }
}
