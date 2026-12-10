//! Terminal interaction. stdout carries only the data a command was asked for; prompts, URLs,
//! notices and progress go to stderr. Nothing here knows about AWS.

pub mod browser;
pub mod prompt;

use std::io::{self, IsTerminal, Write};

use serde::Serialize;

use crate::error::{Error, Result};

/// Whether prompts are allowed: both stdin and stderr are terminals and `--no-input` is off.
pub fn can_prompt(no_input: bool) -> bool {
    !no_input && io::stdin().is_terminal() && io::stderr().is_terminal()
}

/// A line for the person at the terminal.
pub fn notice(message: impl AsRef<str>) {
    let _ = writeln!(io::stderr().lock(), "{}", message.as_ref());
}

/// A warning for the person at the terminal.
pub fn warn(message: impl AsRef<str>) {
    let _ = writeln!(io::stderr().lock(), "warning: {}", message.as_ref());
}

/// Writes requested data to stdout. A closed pipe (`gac list | head`) is not an error.
pub fn output(text: impl AsRef<str>) -> Result<()> {
    let mut stdout = io::stdout().lock();
    match stdout
        .write_all(text.as_ref().as_bytes())
        .and_then(|()| stdout.flush())
    {
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        other => other.map_err(|err| Error::io("could not write to stdout", err)),
    }
}

/// `--json` output: pretty-printed, with a final newline.
pub fn json(value: &impl Serialize) -> String {
    let mut json = serde_json::to_string_pretty(value).expect("serializing plain data cannot fail");
    json.push('\n');
    json
}

/// Escapes control characters and Unicode bidirectional formatting overrides so remote strings
/// (account names, device codes, OAuth/AWS errors) cannot spoof or inject into terminal output.
pub fn sanitize_terminal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_control() || is_bidi_control(ch) {
            out.extend(ch.escape_debug());
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_terminal_escapes_controls_and_bidi_overrides() {
        assert_eq!(sanitize_terminal("payments-prod"), "payments-prod");
        assert_eq!(
            sanitize_terminal("prod\x1b[31m\r\n\u{202E}evil\u{2066}"),
            r"prod\u{1b}[31m\r\n\u{202e}evil\u{2066}"
        );
    }
}
