use std::fs::{self, DirBuilder};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use ureq::http::Uri;

use crate::{Audit, git};

pub(super) fn scan<W: Write>(
    input: &str,
    timeout: u64,
    max_bytes: Option<u64>,
    audit: &mut Audit<W>,
) -> Result<()> {
    let url = validate(input)?;
    let token = match std::env::var("BASSET_GIT_TOKEN") {
        Ok(value) if !value.is_empty() => Some(value),
        Ok(_) | Err(std::env::VarError::NotPresent) => None,
        Err(_) => anyhow::bail!("BASSET_GIT_TOKEN must be UTF-8"),
    };
    ensure!(
        token.as_ref().is_none_or(|token| !input.contains(token)),
        "Git URL must not contain the token"
    );
    let _signals = InterruptGuard::install()?;
    let temp = TempClone::new()?;
    let mut child = clone_command(&url, &temp.0, token.as_deref())
        .spawn()
        .context("starting Git clone")?;
    let started = Instant::now();
    let mut sampled = started;
    loop {
        if let Some(limit) = max_bytes.filter(|_| sampled.elapsed() >= SAMPLE_EVERY) {
            sampled = Instant::now();
            if let Err(error) = check_clone_size(&temp.0, limit) {
                stop_child(&mut child);
                return Err(error);
            }
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                ensure!(status.success(), "HTTPS Git clone failed");
                if let Some(limit) = max_bytes {
                    check_clone_size(&temp.0, limit)?;
                }
                break;
            }
            Ok(None)
                if !interrupt_pending()
                    && !crate::deadline::expired()
                    && started.elapsed() < Duration::from_secs(timeout) =>
            {
                std::thread::sleep(Duration::from_millis(25));
            }
            Ok(None) => {
                stop_child(&mut child);
                ensure!(!interrupt_pending(), "HTTPS Git clone interrupted");
                crate::deadline::check()?;
                anyhow::bail!("HTTPS Git clone timed out");
            }
            Err(error) => {
                stop_child(&mut child);
                return Err(error).context("waiting for Git clone");
            }
        }
    }
    let result = git::scan_remote(&temp.0, &url.to_string(), audit);
    ensure!(!interrupt_pending(), "HTTPS Git scan interrupted");
    result
}

const SAMPLE_EVERY: Duration = Duration::from_millis(200);

/// Apparent bytes of the regular files in the clone directory, links not followed. A file that
/// vanishes mid-walk (Git renames its temporaries) is skipped; any other failure means "unknown".
fn clone_bytes(dir: &Path) -> Result<u64> {
    let unreadable = "clone storage could not be measured";
    let mut total = 0u64;
    for entry in walkdir::WalkDir::new(dir).follow_links(false) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error)
                if error
                    .io_error()
                    .is_some_and(|e| e.kind() == ErrorKind::NotFound) =>
            {
                continue;
            }
            Err(_) => anyhow::bail!(unreadable),
        };
        match entry.metadata() {
            Ok(metadata) if metadata.is_file() => total = total.saturating_add(metadata.len()),
            Ok(_) => {}
            Err(error)
                if error
                    .io_error()
                    .is_some_and(|e| e.kind() == ErrorKind::NotFound) => {}
            Err(_) => anyhow::bail!(unreadable),
        }
    }
    Ok(total)
}

fn check_clone_size(dir: &Path, limit: u64) -> Result<()> {
    ensure!(
        clone_bytes(dir)? <= limit,
        "HTTPS Git clone exceeded --max-clone-bytes"
    );
    Ok(())
}

pub(super) fn stop_child(child: &mut Child) {
    #[cfg(unix)]
    // SAFETY: an isolated Git child starts a process group with its PID as the group ID.
    unsafe {
        libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL);
    }
    #[cfg(windows)]
    if let Some(system) = std::env::var_os("SYSTEMROOT") {
        let _ = Command::new(PathBuf::from(system).join("System32").join("taskkill.exe"))
            .args(["/F", "/T", "/PID", &child.id().to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

pub(crate) fn interrupt_pending() -> bool {
    INTERRUPTED.load(Ordering::Relaxed)
}

#[cfg(unix)]
pub(crate) struct InterruptGuard(libc::sighandler_t, libc::sighandler_t);

#[cfg(unix)]
impl InterruptGuard {
    pub(crate) fn install() -> Result<Self> {
        extern "C" fn interrupt(_: libc::c_int) {
            INTERRUPTED.store(true, Ordering::Relaxed);
        }
        // SAFETY: the handler is static and only sets a lock-free atomic flag.
        unsafe {
            let previous_int =
                libc::signal(libc::SIGINT, interrupt as *const () as libc::sighandler_t);
            ensure!(
                previous_int != libc::SIG_ERR,
                "installing Git interrupt handler failed"
            );
            let previous_term =
                libc::signal(libc::SIGTERM, interrupt as *const () as libc::sighandler_t);
            if previous_term == libc::SIG_ERR {
                libc::signal(libc::SIGINT, previous_int);
                anyhow::bail!("installing Git termination handler failed");
            }
            Ok(Self(previous_int, previous_term))
        }
    }
}

#[cfg(unix)]
impl Drop for InterruptGuard {
    fn drop(&mut self) {
        // SAFETY: restore exactly the dispositions returned by signal when installed.
        unsafe {
            libc::signal(libc::SIGINT, self.0);
            libc::signal(libc::SIGTERM, self.1);
        }
    }
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetConsoleCtrlHandler(handler: extern "system" fn(u32) -> i32, add: i32) -> i32;
}

#[cfg(windows)]
extern "system" fn console_interrupt(event: u32) -> i32 {
    if !matches!(event, 0 | 1) {
        return 0;
    } // Ctrl+C / Ctrl+Break
    INTERRUPTED.store(true, Ordering::Relaxed);
    1
}

#[cfg(windows)]
pub(crate) struct InterruptGuard;

#[cfg(windows)]
impl InterruptGuard {
    pub(crate) fn install() -> Result<Self> {
        // SAFETY: the static callback only sets a lock-free atomic flag.
        ensure!(
            unsafe { SetConsoleCtrlHandler(console_interrupt, 1) } != 0,
            "installing Git interrupt handler failed"
        );
        Ok(Self)
    }
}

#[cfg(windows)]
impl Drop for InterruptGuard {
    fn drop(&mut self) {
        // SAFETY: remove the same valid static callback that was installed.
        unsafe {
            SetConsoleCtrlHandler(console_interrupt, 0);
        }
    }
}

pub(super) fn validate(url: &str) -> Result<Uri> {
    let invalid = "expected an HTTPS Git URL without credentials, query or fragment";
    ensure!(
        !url.contains(['?', '#', '\\']) && !url.bytes().any(|b| b.is_ascii_whitespace()),
        invalid
    );
    let uri = url.parse::<Uri>().map_err(|_| anyhow::anyhow!(invalid))?;
    ensure!(
        uri.scheme_str() == Some("https")
            && uri.authority().is_some_and(|authority| {
                !authority.as_str().contains('@')
                    && !authority.host().is_empty()
                    && authority
                        .host()
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b".-_[]:".contains(&byte))
            }),
        invalid
    );
    Ok(uri)
}

/// Variables every child needs to run and to find its own configuration, on any platform.
const BASE_ENV: [&str; 9] = [
    "PATH",
    "HOME",
    "USERPROFILE",
    "SYSTEMROOT",
    "WINDIR",
    "TEMP",
    "TMP",
    "TMPDIR",
    "LANG",
];

/// Drop the inherited environment and pass back `BASE_ENV` plus `extra`, so a child never sees the
/// HMAC key, connector tokens or any other credential that happens to be in ours.
pub(crate) fn minimal_env(command: &mut Command, extra: &[&str]) {
    command.env_clear();
    for name in BASE_ENV.iter().chain(extra) {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
}

pub(super) fn isolated_git() -> Command {
    let mut command = Command::new("git");
    command.env_clear();
    for name in ["PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_TERMINAL_PROMPT", "0");
    command
}

pub(super) fn isolate_process(command: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0000_0200); // CREATE_NEW_PROCESS_GROUP
    }
}

pub(super) fn clone_command(url: &Uri, destination: &Path, token: Option<&str>) -> Command {
    let mut command = isolated_git();
    isolate_process(&mut command);
    command
        .current_dir(destination)
        .env(
            "GIT_CEILING_DIRECTORIES",
            destination.parent().unwrap_or(destination),
        )
        .env("GIT_ALLOW_PROTOCOL", "https")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "http.followRedirects=false",
            "-c",
            "credential.helper=",
            "clone",
            "--bare",
            "--no-recurse-submodules",
            "--template=",
            "--",
        ])
        .arg(url.to_string())
        .arg(destination)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(token) = token {
        let basic = STANDARD.encode(format!("x-access-token:{token}"));
        command
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", format!("http.{url}.extraHeader"))
            .env(
                "GIT_CONFIG_VALUE_0",
                format!("Authorization: Basic {basic}"),
            );
    }
    command
}

pub(super) struct TempClone(PathBuf);

impl TempClone {
    pub(super) fn new() -> Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::path::absolute(std::env::temp_dir())
            .context("resolving temporary Git directory")?;
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        for _ in 0..128 {
            let serial = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = root.join(format!("basset-git-{}-{serial}", std::process::id()));
            match builder.create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error).context("creating temporary Git directory"),
            }
        }
        anyhow::bail!("could not reserve a temporary Git directory")
    }
}

impl Drop for TempClone {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clone_accepts_only_https_and_keeps_auth_out_of_argv() {
        for url in [
            "http://example.invalid/repo",
            "ssh://example.invalid/repo",
            "file:///repo",
            "https://name:private@example.invalid/repo",
            "https://example.invalid/repo?token=private",
            "https://*.example.invalid/repo",
        ] {
            assert!(validate(url).is_err_and(|error| !error.to_string().contains("private")));
        }
        let url = validate("https://example.invalid/repo.git").unwrap();
        let temp = TempClone::new().unwrap();
        let path = temp.0.clone();
        let token = "synthetic-read-token";
        let command = clone_command(&url, &path, Some(token));
        let args: Vec<_> = command
            .get_args()
            .map(|arg| arg.to_string_lossy())
            .collect();
        assert!(args.iter().any(|arg| arg == "--bare"));
        assert!(args.iter().any(|arg| arg == "http.followRedirects=false"));
        assert!(!args.iter().any(|arg| arg.contains(token)));
        let config: std::collections::HashMap<_, _> = command
            .get_envs()
            .filter_map(|(key, value)| Some((key.to_str()?, value?.to_str()?)))
            .collect();
        assert_eq!(config["GIT_ALLOW_PROTOCOL"], "https");
        assert_eq!(
            config["GIT_CONFIG_KEY_0"],
            "http.https://example.invalid/repo.git.extraHeader"
        );
        assert!(config["GIT_CONFIG_VALUE_0"].starts_with("Authorization: Basic "));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        drop(temp);
        assert!(!path.exists());
    }
}
