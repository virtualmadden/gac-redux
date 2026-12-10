//! The library error type. Each kind maps to one process exit code.

use std::io;
use std::path::Path;

use aws_sdk_ssooidc::error::{ProvideErrorMetadata, SdkError};

use crate::ui;

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Exit codes shared by every command.
pub mod exit {
    pub const ERROR: u8 = 1;
    pub const USAGE: u8 = 2;
    pub const LOGIN_REQUIRED: u8 = 3;
    /// `gac exec` could not run the command, as a shell reports it.
    pub const CANNOT_EXECUTE: u8 = 126;
    pub const COMMAND_NOT_FOUND: u8 = 127;
    pub const INTERRUPTED: u8 = 130;
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The command line or the environment does not say enough to proceed.
    #[error("{message}")]
    Usage {
        message: String,
        hint: Option<String>,
    },

    /// No usable SSO token: the user has to log in.
    #[error("not logged in to {target}: {reason}")]
    LoginRequired {
        /// What needs a login, such as "session `corp`".
        target: String,
        /// The `gac login` arguments that fix it, such as `--session corp`.
        login_args: String,
        reason: String,
    },

    #[error("interrupted")]
    Interrupted,

    /// AWS configuration that gac cannot use as it stands.
    #[error("{message}")]
    Config {
        message: String,
        hint: Option<String>,
    },

    /// A login flow that did not complete.
    #[error("{message}")]
    Login {
        message: String,
        hint: Option<String>,
    },

    #[error("{operation} failed: {message}")]
    Service {
        operation: &'static str,
        message: String,
    },

    /// An AWS endpoint that never answered: no network, a proxy in the way, or a timeout.
    #[error("{operation} failed: could not reach the endpoint: {reason}")]
    Unreachable {
        operation: &'static str,
        reason: String,
    },

    /// The command `gac exec` was given could not be started.
    #[error("could not run `{command}`")]
    Spawn {
        command: String,
        #[source]
        source: io::Error,
    },

    #[error("{context}")]
    Io {
        context: String,
        #[source]
        source: io::Error,
    },
}

impl Error {
    pub fn usage(message: impl Into<String>) -> Self {
        Self::Usage {
            message: message.into(),
            hint: None,
        }
    }

    pub fn config(message: impl Into<String>) -> Self {
        Self::Config {
            message: message.into(),
            hint: None,
        }
    }

    pub fn login(message: impl Into<String>) -> Self {
        Self::Login {
            message: message.into(),
            hint: None,
        }
    }

    pub fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    pub fn io_at(action: &str, path: &Path, source: io::Error) -> Self {
        Self::io(format!("could not {action} {}", path.display()), source)
    }

    /// Attaches a `help:` hint. Kinds without a hint slot are returned unchanged.
    #[must_use]
    pub fn with_hint(mut self, text: impl Into<String>) -> Self {
        match &mut self {
            Self::Usage { hint, .. } | Self::Config { hint, .. } | Self::Login { hint, .. } => {
                *hint = Some(text.into());
            }
            _ => {}
        }
        self
    }

    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Usage { .. } => exit::USAGE,
            Self::LoginRequired { .. } => exit::LOGIN_REQUIRED,
            Self::Interrupted => exit::INTERRUPTED,
            Self::Spawn { source, .. } if source.kind() == io::ErrorKind::NotFound => {
                exit::COMMAND_NOT_FOUND
            }
            Self::Spawn { .. } => exit::CANNOT_EXECUTE,
            _ => exit::ERROR,
        }
    }

    pub fn hint(&self) -> Option<String> {
        match self {
            Self::Usage { hint, .. } | Self::Config { hint, .. } | Self::Login { hint, .. } => {
                hint.clone()
            }
            Self::LoginRequired { login_args, .. } => Some(format!("run `gac login {login_args}`")),
            Self::Unreachable { .. } => {
                Some("check the network and HTTPS_PROXY, then run the command again".to_owned())
            }
            _ => None,
        }
    }
}

/// Converts an SDK error into [`Error::Service`], keeping the service's error code and message,
/// or into [`Error::Unreachable`] when the request never got an answer. Never formats raw HTTP
/// response bodies so secrets in a malformed response cannot leak to stderr.
pub(crate) fn service<E, R>(operation: &'static str, err: &SdkError<E, R>) -> Error
where
    E: ProvideErrorMetadata + std::error::Error + 'static,
    R: std::fmt::Debug,
{
    if matches!(
        err,
        SdkError::DispatchFailure(_) | SdkError::TimeoutError(_)
    ) {
        // The innermost cause, such as "Connection refused (os error 61)"; the outer layers
        // repeat it inside the SDK's debug output.
        let mut cause: &dyn std::error::Error = err;
        while let Some(source) = cause.source() {
            cause = source;
        }
        return Error::Unreachable {
            operation,
            reason: ui::sanitize_terminal(&cause.to_string()),
        };
    }
    let message = match (err.code(), err.message()) {
        (Some(code), Some(message)) => format!(
            "{}: {}",
            ui::sanitize_terminal(code),
            ui::sanitize_terminal(message)
        ),
        (Some(code), None) => ui::sanitize_terminal(code),
        (None, Some(message)) => ui::sanitize_terminal(message),
        (None, None) => match err {
            SdkError::ResponseError(_) => "the service returned an unreadable response".to_owned(),
            SdkError::ConstructionFailure(_) => "could not build the request".to_owned(),
            _ => "the service returned an error".to_owned(),
        },
    };
    Error::Service { operation, message }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct DummyErr;

    impl std::fmt::Display for DummyErr {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("dummy")
        }
    }

    impl std::error::Error for DummyErr {}

    impl ProvideErrorMetadata for DummyErr {
        fn meta(&self) -> &aws_sdk_ssooidc::error::ErrorMetadata {
            static META: std::sync::OnceLock<aws_sdk_ssooidc::error::ErrorMetadata> =
                std::sync::OnceLock::new();
            META.get_or_init(|| aws_sdk_ssooidc::error::ErrorMetadata::builder().build())
        }
    }

    #[test]
    fn service_error_never_leaks_raw_response_body() {
        let raw = "Bearer super-secret-access-token-12345";
        let sdk_err: SdkError<DummyErr, &str> =
            SdkError::response_error(io::Error::other("bad json"), raw);
        let err = service("CreateToken", &sdk_err);
        let rendered = err.to_string();
        assert!(!rendered.contains("super-secret"), "{rendered}");
        assert!(rendered.contains("unreadable response"), "{rendered}");
    }
}
