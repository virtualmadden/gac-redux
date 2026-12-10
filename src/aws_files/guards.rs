//! The mixed-credentials rule. botocore and the Rust SDK resolve SSO, process and role settings
//! before static keys in the same profile: with a token the keys are silently ignored, and
//! without one the lookup fails hard even though valid keys are in the file. So static keys and
//! resolving settings must never share a profile name, and gac must never create that layout.

use aws_config::profile::Profile;

use crate::aws_files::read::AwsFiles;

/// Config keys that make a profile resolve through SSO, a process or a role.
pub const RESOLVING_KEYS: &[&str] = &[
    "sso_session",
    "sso_start_url",
    "credential_process",
    "role_arn",
    "web_identity_token_file",
    "login_session",
];

const STATIC_KEYS: &[&str] = &["aws_access_key_id", "aws_secret_access_key"];

/// The first resolving key a profile sets, if any.
pub fn resolving_key(profile: &Profile) -> Option<&'static str> {
    RESOLVING_KEYS
        .iter()
        .copied()
        .find(|key| profile.get(key).is_some())
}

/// A key that gets a profile credentials other than through `sso_session`: any other resolving
/// key, or a static key. `gac select` must not add an SSO account and role beside one.
pub fn non_sso_credential_key(profile: &Profile) -> Option<&'static str> {
    RESOLVING_KEYS
        .iter()
        .chain(STATIC_KEYS)
        .copied()
        .filter(|key| *key != "sso_session")
        .find(|key| profile.get(key).is_some())
}

pub fn has_static_keys(profile: &Profile) -> bool {
    STATIC_KEYS.iter().any(|key| profile.get(key).is_some())
}

/// A profile that mixes credentials today: static keys in the credentials file under a name
/// whose config section resolves through something else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collision {
    pub profile: String,
    pub resolving_key: &'static str,
}

pub fn collisions(files: &AwsFiles) -> Vec<Collision> {
    let mut found: Vec<Collision> = files
        .config_profile_names()
        .into_iter()
        .filter_map(|name| {
            let config = files.config_profile(name)?;
            let key = resolving_key(config)?;
            let mixed = has_static_keys(config)
                || files.credentials_profile(name).is_some_and(has_static_keys);
            mixed.then(|| Collision {
                profile: name.to_owned(),
                resolving_key: key,
            })
        })
        .collect();
    found.sort_by(|a, b| a.profile.cmp(&b.profile));
    found
}

/// Why a profile name cannot be written into a sync block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameConflict {
    /// `default` is reserved for `[default]`, which `gac select` owns; writing `[profile default]`
    /// is treated inconsistently across AWS SDKs and breaks `default_block::find`.
    DefaultProfile,
    /// The credentials file has a section with this name. Writing an SSO profile would create
    /// mixed credentials when it holds keys, and a confusing merge when it does not.
    CredentialsSection,
    /// The config file already defines this profile outside the block being written.
    ConfigProfile,
}

impl NameConflict {
    pub fn describe(self) -> &'static str {
        match self {
            Self::DefaultProfile => {
                "`default` is reserved for the [default] section (`gac select` manages it)"
            }
            Self::CredentialsSection => {
                "the credentials file has a section with this name; an SSO profile there would hide its keys"
            }
            Self::ConfigProfile => {
                "the config file already defines this profile outside this block"
            }
        }
    }
}

/// Checks a name for a sync block. `outside_block` is the config parsed without the block
/// being replaced.
pub fn sync_conflict(
    name: &str,
    outside_block: &AwsFiles,
    files: &AwsFiles,
) -> Option<NameConflict> {
    if name == "default" {
        Some(NameConflict::DefaultProfile)
    } else if files.credentials_profile(name).is_some() {
        Some(NameConflict::CredentialsSection)
    } else if outside_block.config_profile(name).is_some() {
        Some(NameConflict::ConfigProfile)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn finds_mixed_credentials() {
        let config = "\
[profile dev]
sso_session = corp
[profile inline]
sso_session = corp
aws_access_key_id = AKIAEXAMPLE
[profile proc]
credential_process = /bin/true
[profile plain]
region = us-east-1
";
        let credentials = "\
[dev]
aws_access_key_id = AKIAEXAMPLE
aws_secret_access_key = x
[proc]
aws_access_key_id = AKIAEXAMPLE
[plain]
aws_access_key_id = AKIAEXAMPLE
";
        let files = AwsFiles::parse(config.to_owned(), credentials)
            .await
            .unwrap();
        assert_eq!(
            collisions(&files),
            [
                Collision {
                    profile: "dev".into(),
                    resolving_key: "sso_session"
                },
                Collision {
                    profile: "inline".into(),
                    resolving_key: "sso_session"
                },
                Collision {
                    profile: "proc".into(),
                    resolving_key: "credential_process"
                },
            ]
        );
    }

    #[tokio::test]
    async fn refuses_names_that_exist_elsewhere() {
        let files = AwsFiles::parse(
            "[profile mine]\nregion = x\n".into(),
            "[keys]\nregion = x\n",
        )
        .await
        .unwrap();
        assert_eq!(
            sync_conflict("default", &files, &files),
            Some(NameConflict::DefaultProfile)
        );
        assert_eq!(
            sync_conflict("keys", &files, &files),
            Some(NameConflict::CredentialsSection)
        );
        assert_eq!(
            sync_conflict("mine", &files, &files),
            Some(NameConflict::ConfigProfile)
        );
        assert_eq!(sync_conflict("fresh", &files, &files), None);
    }
}
