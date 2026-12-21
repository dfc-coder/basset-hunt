//! `basset install-hook`: writes a Git pre-commit hook that runs `basset staged .`.
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};

const MARKER: &str =
    "# basset-hook: installed by `basset install-hook`; delete this file to uninstall";

fn quote(path: &str) -> String {
    format!("'{}'", path.replace('\'', "'\\''"))
}

/// The hook prefers the binary that installed it, falls back to `basset` on PATH and blocks the commit
/// when neither exists, so a missing scanner never lets a credential through unnoticed.
fn script(binary: &str) -> String {
    format!(
        "#!/bin/sh\n{MARKER}\nBASSET={}\n\
         [ -x \"$BASSET\" ] || BASSET=$(command -v basset) || {{ echo \"basset: binary not found; run basset install-hook again or commit with --no-verify\" >&2; exit 1; }}\n\
         exec \"$BASSET\" staged .\n",
        quote(binary)
    )
}

fn hooks_dir(repo: &Path) -> Result<PathBuf> {
    let output = crate::git::git(repo)
        .args(["rev-parse", "--path-format=absolute", "--git-path", "hooks"])
        .output()
        .context("starting Git")?;
    ensure!(
        output.status.success(),
        "{} is not a Git repository",
        repo.display()
    );
    let path = String::from_utf8(output.stdout).context("hooks path is not UTF-8")?;
    Ok(PathBuf::from(path.trim_end_matches('\n')))
}

/// Installs the hook and returns its path. A pre-commit hook that Basset did not write is never replaced.
pub fn install(repo: &Path) -> Result<PathBuf> {
    let directory = hooks_dir(repo)?;
    let hook = directory.join("pre-commit");
    match fs::read(&hook) {
        Ok(existing) => ensure!(
            String::from_utf8_lossy(&existing).contains(MARKER),
            "a pre-commit hook already exists at {}; add `basset staged .` to it, or remove it and run install-hook again",
            hook.display()
        ),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("reading the existing pre-commit hook"),
    }
    let binary = std::env::current_exe().context("finding the basset binary")?;
    let binary = binary
        .to_str()
        .filter(|path| !path.contains('\n'))
        .context("binary path cannot be written into a hook")?;
    fs::create_dir_all(&directory).context("creating the hooks directory")?;
    let temporary = directory.join("pre-commit.basset-tmp");
    fs::write(&temporary, script(binary)).context("writing the hook")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o755))
            .context("making the hook executable")?;
    }
    fs::rename(&temporary, &hook).context("installing the hook")?;
    Ok(hook)
}
