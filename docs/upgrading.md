# Upgrading to 1.0

Upgrading from any 0.x release of `gac-redux` needs nothing more than installing the new version.
No 0.x release removed or renamed a command, a flag or a `--json` field, and every release reads
the files an earlier one wrote. From 1.0 on, [compatibility.md](compatibility.md) says what stays
stable.

## From the `gac` pre-release

Before 0.2.0-beta.1 the project was called `gac`, and it could only be built from source. The
command is still `gac`, but the rest was renamed. The 0.6.x releases migrated those files
automatically; from 1.0 on, migrate them by hand (or upgrade through 0.6.2 and run
`gac doctor --fix` first):

| Before | Now | What to do |
|---|---|---|
| The `gac` crate | The `gac-redux` package | Install `gac-redux` (see the [README](../README.md#install)), then `cargo uninstall gac` |
| `GAC_SESSION` | `GAC_REDUX_SESSION` | Rename it where you set it; gac ignores the old name |
| `GAC_LOG` | `GAC_REDUX_LOG` | The same |
| `# BEGIN gac sync` / `# END gac sync` markers | `# BEGIN gac-redux sync` / `# END gac-redux sync` | Delete the old block from `~/.aws/config` and run `gac sync` |
| `~/.aws/gac/` | `~/.aws/gac-redux/` | Delete `~/.aws/gac/`, which holds only caches |

## Changes in behavior during 0.x

None of these needs a change on your side, but a script may notice them.

| Release | Change |
|---|---|
| 0.3.0 | `syncBlock.mode` in `gac status --json` reports the block's real mode. It said `sso` for every block before. |
| 0.4.0 | At a terminal, a command that needs a login offers to sign in instead of exiting with code `3`. Without a terminal, with `--no-input`, and always in `gac credential-process`, it still exits with `3`. |
| 0.5.1 | `gac status` and `gac doctor` try to refresh an expired token, as the next AWS command would, so they can reach the network. When the refresh fails, `token.refreshable` is `false` and `token.refreshError` has the service's error. |
| 0.5.2 | `gac` with no arguments prints its help to stdout and exits with `0`. It printed to stderr and exited with `2` before. |
| 0.6.0 | `fetchedAt` in `gac list --json` has no fractional seconds, like every other timestamp. `gac sync --remove` deletes a sync block, and `gac doctor` gained the `older-release` check. |
| 0.6.1 | A call to AWS gives up after 60 seconds, retries included, and exits with `1`; one attempt waits at most 20 seconds. An endpoint that accepted the connection and never answered made gac hang before. `gac select` exits with `1` and writes nothing when the config file's `[default]` sets `role_arn`, `credential_process`, `web_identity_token_file`, `sso_start_url`, `login_session` or static keys. It added the account and role beside them before, and AWS commands kept using the other credentials. |
| Unreleased | Removed the pre-rename `gac` compatibility shims (`# BEGIN gac sync` markers, `~/.aws/gac/` auto-migration, `GAC_SESSION`/`GAC_LOG`, and the `older-release` check in `gac doctor`). `gac whoami --json` now omits `session` for legacy inline-SSO profiles instead of emitting `"profile \`NAME\`"`. Session names reject `%` and a leading `-`. Explicitly passing `--session` to `gac whoami`, `gac status`, `gac doctor` or `gac env --unset` exits with `2` (`GAC_REDUX_SESSION` in the environment is still ignored by those commands). `gac sync` skips profiles named `default` instead of writing `[profile default]`. `gac doctor` also checks `~/.aws/cli/cache` on Unix and warns on loose Windows ACLs for secret files and cache directories. |
