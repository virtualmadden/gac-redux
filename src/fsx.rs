//! File discipline: atomic writes, private modes and advisory locks. Nothing here knows about AWS.
//!
//! Every write goes to a temp file in the destination directory, is fsynced, renamed over the
//! target and followed by an fsync of the directory. A symlinked config file is resolved first so
//! a dotfile manager's link survives; a symlinked secret file is replaced, never followed. Modes
//! are kept, and secret files are never looser than 0600.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::{Error, Result};

/// How the mode of a written file is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModePolicy {
    /// A secret: 0600 when new; an existing mode is kept but never looser than 0600.
    Private,
    /// A user-owned file such as `~/.aws/config`: an existing mode is kept as it is; 0600 when new.
    Keep,
}

/// Reads a file, or returns `None` when it does not exist.
pub fn read_optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(Error::io_at("read", path, err)),
    }
}

/// Reads a UTF-8 text file, or returns `None` when it does not exist.
pub fn read_text_optional(path: &Path) -> Result<Option<String>> {
    read_optional(path)?
        .map(|bytes| {
            String::from_utf8(bytes).map_err(|err| {
                Error::io_at(
                    "read",
                    path,
                    io::Error::new(io::ErrorKind::InvalidData, err),
                )
            })
        })
        .transpose()
}

/// Deletes a file. Returns whether it existed.
pub fn remove_if_exists(path: &Path) -> Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(Error::io_at("delete", path, err)),
    }
}

/// Creates a directory and its missing parents with mode 0700. An existing directory is left as
/// it is.
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .map_err(|err| Error::io_at("create directory", path, err))
}

/// The permission bits of a non-symlink file or directory, where the platform has them.
/// Returns `None` for symlinks so `doctor --fix` never `chmod`s a symlink's target.
#[cfg(unix)]
pub fn mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    Some(meta.permissions().mode() & 0o7777)
}

/// The permission bits of a file, where the platform has them.
#[cfg(not(unix))]
pub fn mode(_path: &Path) -> Option<u32> {
    None
}

/// Sets the permission bits of a file or directory. A no-op where the platform has none.
// Only Unix can fail, but callers handle both alike.
#[cfg_attr(not(unix), allow(clippy::unnecessary_wraps))]
pub fn set_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|err| Error::io_at("change the mode of", path, err))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

/// On Windows, returns any Allow-ACE trustees on `path` beyond the current user, `SYSTEM`, and
/// `Administrators`. Returns `None` on non-Windows platforms or when the ACL cannot be inspected.
#[cfg(windows)]
pub fn windows_loose_trustees(path: &Path) -> Option<Vec<String>> {
    if !path.exists() {
        return None;
    }
    let current_sid = current_windows_user_sid()?;
    let icacls = windows_system_exe("icacls.exe")?;
    let dir = tempfile::tempdir().ok()?;
    let saved = dir.path().join("acl");
    let status = std::process::Command::new(icacls)
        .arg(path)
        .arg("/save")
        .arg(&saved)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .ok()?;
    if !status.success() {
        return None;
    }
    let bytes = fs::read(&saved).ok()?;
    let sddl = decode_icacls_save(&bytes)?;
    Some(loose_sddl_trustees(&sddl, Some(current_sid)))
}

/// On non-Windows platforms, Windows ACL inspection is not applicable.
#[cfg(not(windows))]
pub fn windows_loose_trustees(_path: &Path) -> Option<Vec<String>> {
    None
}

/// Resolves a Windows built-in tool under `%SystemRoot%\System32` so an untrusted working
/// directory or `PATH` entry cannot hijack it.
#[cfg(windows)]
fn windows_system_exe(name: &str) -> Option<PathBuf> {
    let root = std::env::var_os("SystemRoot").filter(|v| !v.is_empty())?;
    let path = PathBuf::from(root).join("System32").join(name);
    path.is_file().then_some(path)
}

#[cfg(windows)]
fn current_windows_user_sid() -> Option<&'static str> {
    static SID: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    SID.get_or_init(|| {
        let whoami = windows_system_exe("whoami.exe")?;
        let output = std::process::Command::new(whoami)
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        parse_whoami_sid(&String::from_utf8_lossy(&output.stdout))
    })
    .as_deref()
}

/// Extracts the user SID from `whoami /user /fo csv /nh` output (`"DOMAIN\user","S-1-5-21-..."`).
#[cfg(any(windows, test))]
fn parse_whoami_sid(csv: &str) -> Option<String> {
    let line = csv.lines().find(|l| !l.trim().is_empty())?.trim();
    let (_, raw_sid) = line.rsplit_once(',')?;
    let sid = raw_sid.trim().trim_matches('"');
    sid.starts_with("S-1-").then(|| sid.to_owned())
}

/// Decodes the UTF-16LE file written by `icacls <path> /save <file>` and returns its SDDL line.
#[cfg(any(windows, test))]
fn decode_icacls_save(bytes: &[u8]) -> Option<String> {
    let text = if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect();
        String::from_utf16(&units).ok()?
    } else if bytes.len() >= 2 && bytes.len().is_multiple_of(2) && bytes[1] == 0 {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect();
        String::from_utf16(&units).ok()?
    } else {
        std::str::from_utf8(bytes).ok()?.to_owned()
    };
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let _path_line = lines.next()?;
    lines.next().map(str::to_owned)
}

/// Parses an SDDL string's DACL and returns Allow-ACE trustees beyond the current user, `SYSTEM`,
/// `Administrators`, and owner pseudo-trustees.
#[cfg(any(windows, test))]
fn loose_sddl_trustees(sddl: &str, current_user_sid: Option<&str>) -> Vec<String> {
    let Some(after_d) = sddl.find("D:").map(|i| &sddl[i + 2..]) else {
        return Vec::new();
    };
    // The DACL ends where the SACL (`S:`) begins, if one is present.
    let dacl = after_d.split("S:").next().unwrap_or(after_d);
    let mut loose = Vec::new();
    let mut rest = dacl;
    while let Some(open) = rest.find('(') {
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find(')') else {
            break;
        };
        let ace = &after_open[..close];
        rest = &after_open[close + 1..];
        let parts: Vec<&str> = ace.split(';').collect();
        if parts.len() < 6 {
            continue;
        }
        let ace_type = parts[0];
        let sid = parts[5].trim();
        // Only Allow ACEs grant access; Deny ACEs restrict it.
        if !matches!(ace_type, "A" | "OA") || sid.is_empty() {
            continue;
        }
        if is_private_windows_trustee(sid, current_user_sid) {
            continue;
        }
        let label = display_sddl_trustee(sid);
        if !loose.contains(&label) {
            loose.push(label);
        }
    }
    loose
}

#[cfg(any(windows, test))]
fn is_private_windows_trustee(sid: &str, current_user_sid: Option<&str>) -> bool {
    if matches!(
        sid,
        "SY" | "S-1-5-18"
            | "BA"
            | "S-1-5-32-544"
            | "LA"
            | "CO"
            | "S-1-3-0"
            | "OW"
            | "S-1-3-4"
            | "PS"
            | "S-1-5-10"
    ) {
        return true;
    }
    current_user_sid.is_some_and(|me| sid.eq_ignore_ascii_case(me))
}

#[cfg(any(windows, test))]
fn display_sddl_trustee(sid: &str) -> String {
    match sid {
        "WD" | "S-1-1-0" => "Everyone".to_owned(),
        "BU" | "S-1-5-32-545" => "BUILTIN\\Users".to_owned(),
        "AU" | "S-1-5-11" => "Authenticated Users".to_owned(),
        "AN" | "S-1-5-7" => "Anonymous".to_owned(),
        "IU" | "S-1-5-4" => "Interactive".to_owned(),
        other => other.to_owned(),
    }
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
}

/// The file a write to `path` should land in: the target of a symlink (including a dangling
/// dotfile symlink), otherwise `path` itself.
fn resolve_target(path: &Path) -> Result<PathBuf> {
    let mut current = path.to_path_buf();
    for _ in 0..40 {
        if !is_symlink(&current) {
            return Ok(current);
        }
        let target = fs::read_link(&current)
            .map_err(|err| Error::io_at("resolve symlink", &current, err))?;
        current = if target.is_absolute() {
            target
        } else {
            current
                .parent()
                .map_or_else(|| target.clone(), |parent| parent.join(&target))
        };
    }
    Err(Error::io_at(
        "resolve symlink",
        path,
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many levels of symbolic links",
        ),
    ))
}

/// Atomically replaces `path` with `contents`. A symlink at `path` is followed for
/// [`ModePolicy::Keep`], so a dotfile manager's link survives. For [`ModePolicy::Private`] it is
/// replaced by a regular file: a planted link must not send a secret somewhere else.
pub fn write_atomic(path: &Path, contents: &[u8], policy: ModePolicy) -> Result<()> {
    let target = match policy {
        ModePolicy::Keep => resolve_target(path)?,
        ModePolicy::Private => path.to_path_buf(),
    };
    let dir = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_dir(dir)?;

    let existing_mode = if is_symlink(&target) {
        tracing::debug!(path = %target.display(), "replacing a symlink with a private file");
        None
    } else {
        mode(&target)
    };
    let mut tmp = tempfile::Builder::new()
        .prefix(".gac-redux-")
        .suffix(".tmp")
        .tempfile_in(dir)
        .map_err(|err| Error::io_at("create a temp file in", dir, err))?;
    tmp.write_all(contents)
        .map_err(|err| Error::io_at("write", tmp.path(), err))?;
    apply_mode(tmp.as_file(), existing_mode, policy)
        .map_err(|err| Error::io_at("set permissions on", tmp.path(), err))?;
    tmp.as_file()
        .sync_all()
        .map_err(|err| Error::io_at("sync", tmp.path(), err))?;
    persist(tmp, &target)?;
    sync_dir(dir);
    Ok(())
}

#[cfg(unix)]
fn apply_mode(file: &File, existing: Option<u32>, policy: ModePolicy) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = match (policy, existing) {
        (ModePolicy::Keep, Some(existing)) => existing,
        (ModePolicy::Private | ModePolicy::Keep, _) => 0o600,
    };
    file.set_permissions(fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)] // mirrors the fallible unix signature the caller uses
fn apply_mode(_file: &File, _existing: Option<u32>, _policy: ModePolicy) -> io::Result<()> {
    // Windows has no POSIX modes; files inherit the user profile's ACLs, as with the AWS CLI.
    Ok(())
}

fn persist(tmp: tempfile::NamedTempFile, target: &Path) -> Result<()> {
    // Windows refuses to replace a file another process holds open; retry briefly.
    let attempts = if cfg!(windows) { 10 } else { 1 };
    let mut tmp = tmp;
    for attempt in 1..=attempts {
        match tmp.persist(target) {
            Ok(_) => return Ok(()),
            Err(err)
                if attempt < attempts && err.error.kind() == io::ErrorKind::PermissionDenied =>
            {
                tmp = err.file;
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(err) => return Err(Error::io_at("replace", target, err.error)),
        }
    }
    unreachable!("the final attempt always returns")
}

#[cfg(unix)]
fn sync_dir(dir: &Path) {
    // Durability of the rename. A failure here cannot undo the write, so it is not an error.
    if let Ok(handle) = File::open(dir) {
        let _ = handle.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) {}

/// An exclusive advisory lock on a sidecar file, released on drop.
#[derive(Debug)]
pub struct FileLock {
    file: File,
}

impl FileLock {
    /// Waits for the lock, polling so a stuck holder surfaces as an error instead of a hang.
    /// Refuses to follow a symlink or lock a non-regular file.
    pub async fn acquire(path: &Path, timeout: Duration) -> Result<Self> {
        if let Some(dir) = path.parent() {
            ensure_private_dir(dir)?;
        }
        match fs::symlink_metadata(path) {
            Ok(meta) if !meta.file_type().is_file() => {
                return Err(Error::io_at(
                    "open lock file",
                    path,
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "lock path is not a regular file",
                    ),
                ));
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(Error::io_at("inspect lock file", path, err)),
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(path)
            .map_err(|err| Error::io_at("open lock file", path, err))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let opened = file
                .metadata()
                .map_err(|err| Error::io_at("inspect lock file", path, err))?;
            let on_disk = fs::symlink_metadata(path)
                .map_err(|err| Error::io_at("inspect lock file", path, err))?;
            if !opened.file_type().is_file()
                || !on_disk.file_type().is_file()
                || opened.dev() != on_disk.dev()
                || opened.ino() != on_disk.ino()
            {
                return Err(Error::io_at(
                    "open lock file",
                    path,
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "lock path changed or is not a regular file",
                    ),
                ));
            }
        }

        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { file }),
                Err(TryLockError::WouldBlock) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(Error::io_at(
                        "acquire lock",
                        path,
                        io::Error::new(io::ErrorKind::TimedOut, "another gac process holds it"),
                    ));
                }
                Err(TryLockError::Error(err)) => return Err(Error::io_at("lock", path, err)),
            }
        }
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_new_files_privately_and_replaces_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/dir/file.json");
        write_atomic(&path, b"one", ModePolicy::Private).unwrap();
        write_atomic(&path, b"two", ModePolicy::Private).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        let leftovers: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(leftovers, ["file.json"]);
        #[cfg(unix)]
        {
            assert_eq!(mode(&path), Some(0o600));
            assert_eq!(mode(path.parent().unwrap()), Some(0o700));
        }
    }

    #[cfg(unix)]
    #[test]
    fn keeps_modes_but_never_loosens_secrets() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config");
        fs::write(&config, "x").unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o644)).unwrap();
        write_atomic(&config, b"y", ModePolicy::Keep).unwrap();
        assert_eq!(mode(&config), Some(0o644));

        let secret = dir.path().join("secret");
        fs::write(&secret, "x").unwrap();
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
        write_atomic(&secret, b"y", ModePolicy::Private).unwrap();
        assert_eq!(mode(&secret), Some(0o600));

        // ModePolicy::Private restores 0o600 even if the old file lacked owner bits.
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o044)).unwrap();
        write_atomic(&secret, b"z", ModePolicy::Private).unwrap();
        assert_eq!(mode(&secret), Some(0o600));

        // mode() ignores symlinks so `doctor --fix` does not chmod symlink targets.
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&config, &link).unwrap();
        assert_eq!(mode(&link), None);
    }

    #[cfg(unix)]
    #[test]
    fn writes_through_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real-config");
        fs::write(&real, "old").unwrap();
        let link = dir.path().join("config");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        write_atomic(&link, b"new", ModePolicy::Keep).unwrap();
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&real).unwrap(), b"new");

        // A dangling symlink (e.g., dotfiles not yet populated) still creates its target.
        let dangling_target = dir.path().join("dotfiles/aws-config");
        let dangling_link = dir.path().join("dangling");
        std::os::unix::fs::symlink(&dangling_target, &dangling_link).unwrap();
        write_atomic(&dangling_link, b"created", ModePolicy::Keep).unwrap();
        assert!(
            fs::symlink_metadata(&dangling_link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&dangling_target).unwrap(), b"created");
    }

    #[cfg(unix)]
    #[test]
    fn replaces_symlinks_to_secrets_instead_of_following_them() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        fs::write(&outside, "untouched").unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o644)).unwrap();
        let cache = dir.path().join("cache");
        fs::create_dir(&cache).unwrap();
        let link = cache.join("token.json");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        write_atomic(&link, b"secret", ModePolicy::Private).unwrap();

        assert_eq!(fs::read(&outside).unwrap(), b"untouched");
        assert_eq!(mode(&outside), Some(0o644));
        let meta = fs::symlink_metadata(&link).unwrap();
        assert!(meta.file_type().is_file(), "the link is now a regular file");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&link).unwrap(), b"secret");
    }

    #[tokio::test]
    async fn locks_are_exclusive_until_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.lock");
        let held = FileLock::acquire(&path, Duration::from_secs(1))
            .await
            .unwrap();
        let err = FileLock::acquire(&path, Duration::from_millis(120))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("acquire lock"), "{err}");
        drop(held);
        FileLock::acquire(&path, Duration::from_secs(1))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn lock_refuses_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, "untouched").unwrap();
        let link = dir.path().join("x.lock");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = FileLock::acquire(&link, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("open lock file"), "{err}");
    }

    #[test]
    fn parse_whoami_sid_extracts_the_sid() {
        assert_eq!(
            parse_whoami_sid("\"DESKTOP\\alice\",\"S-1-5-21-100-200-300-1001\"\r\n").as_deref(),
            Some("S-1-5-21-100-200-300-1001")
        );
        assert_eq!(parse_whoami_sid("unexpected output"), None);
    }

    #[test]
    fn decode_icacls_save_reads_utf16le_with_bom() {
        let content = "token.json\r\nD:PAI(A;;FA;;;SY)(A;;FA;;;BA)\r\n";
        let mut bytes = vec![0xFF, 0xFE];
        for unit in content.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(
            decode_icacls_save(&bytes).as_deref(),
            Some("D:PAI(A;;FA;;;SY)(A;;FA;;;BA)")
        );
    }

    #[test]
    fn loose_sddl_trustees_allows_owner_system_and_admins_only() {
        let me = "S-1-5-21-100-200-300-1001";
        let private = format!(
            "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;LA)(A;OICI;FA;;;{me})(A;OICIIO;FA;;;CO)(D;;FA;;;WD)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)"
        );
        assert_eq!(
            loose_sddl_trustees(&private, Some(me)),
            Vec::<String>::new()
        );

        let loose = format!(
            "D:AI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{me})(A;;FR;;;WD)(A;;FR;;;BU)(A;;FR;;;S-1-5-21-100-200-300-1002)"
        );
        assert_eq!(
            loose_sddl_trustees(&loose, Some(me)),
            vec!["Everyone", "BUILTIN\\Users", "S-1-5-21-100-200-300-1002"]
        );
    }
}
