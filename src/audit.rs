use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc;
use std::thread;

use anyhow::{Context, Result, ensure};

use crate::{Audit, Location, git, inputs, report};

pub(crate) fn scan<W: std::io::Write>(repo: &Path, audit: &mut Audit<W>, _threads: usize) -> Result<()> {
    let root = fs::canonicalize(repo).context("resolving repository path")?;
    ensure!(root.is_dir(), "audit requires a local Git worktree");

    if scan_worktree_scopes(&root, audit).is_err() {
        audit.disk_incomplete = true;
        audit.staged_incomplete = true;
        let location = Location {
            source: "worktree",
            path: "Git worktree",
            revision: None,
            blob: None,
        };
        audit.skip(&location, "Git worktree scope failed")?;
    }
    audit.scope_details.push(format!(
        "Disk scope: {}",
        if audit.disk_incomplete {
            "INCOMPLETE"
        } else {
            "COMPLETE"
        }
    ));
    audit.scope_details.push(format!(
        "Staged scope: {} (changes relative to HEAD, not the entire index)",
        if audit.staged_incomplete {
            "INCOMPLETE"
        } else {
            "COMPLETE"
        }
    ));

    let shallow = match git::shallow(&root) {
        Ok(shallow) => shallow,
        Err(_) => {
            history_unavailable(audit, "Git history status unavailable")?;
            true
        }
    };
    if shallow {
        audit.history_incomplete = true;
        let location = Location {
            source: "history",
            path: ".env",
            revision: None,
            blob: None,
        };
        audit.skip(&location, "local Git history is shallow")?;
    }
    let mut evidence = report::Skip::default();
    if git::environment_history(&root, |found| {
        let commit = found.commit.chars().take(7).collect::<String>();
        evidence.record(|| format!("{} @ {commit}", found.path));
        Ok(())
    })
    .is_err()
    {
        history_unavailable(audit, "Git .env path query failed")?;
    }
    if evidence.count == 0 {
        audit.scope_details.push(if audit.history_incomplete {
            "History path evidence: INCOMPLETE (absence is not established)".to_owned()
        } else {
            "History path evidence: no .env paths in reachable local commits".to_owned()
        });
    } else {
        audit.scope_details.push(format!(
            "History path evidence: {} commit/path records{}",
            evidence.count,
            examples(&evidence)
        ));
    }
    audit.scope_details.push(format!(
        "History scope: {}",
        if audit.history_incomplete {
            "INCOMPLETE"
        } else {
            "COMPLETE"
        }
    ));
    Ok(())
}

fn scan_worktree_scopes<W: std::io::Write>(root: &Path, audit: &mut Audit<W>) -> Result<()> {
    let mut ignored = report::Skip::default();
    paths(
        &root,
        &[
            "ls-files",
            "--others",
            "--ignored",
            "--exclude-per-directory=.gitignore",
            "--directory",
            "-z",
        ],
        false,
        |path| {
            ignored.record(|| path_string(path).unwrap_or_else(|_| "<non-UTF-8 path>".to_owned()));
            Ok(())
        },
    )?;
    audit.note_not_read("git-ignored untracked path", ignored.count);

    let mut tracked_ignored = report::Skip::default();
    paths(
        &root,
        &[
            "ls-files",
            "--cached",
            "--ignored",
            "--exclude-per-directory=.gitignore",
            "-z",
        ],
        false,
        |path| {
            tracked_ignored
                .record(|| path_string(path).unwrap_or_else(|_| "<non-UTF-8 path>".to_owned()));
            Ok(())
        },
    )?;

    let mut candidates = BTreeMap::new();
    paths(
        &root,
        &[
            "ls-files",
            "--cached",
            "--others",
            "--exclude-per-directory=.gitignore",
            "--deduplicate",
            "-t",
            "-z",
        ],
        true,
        |record| {
            let tracked = record[0] != b'?';
            let path = path_string(&record[2..])?;
            candidates.insert(path, tracked);
            Ok(())
        },
    )?;

    let staged_files = match git::staged_files(&root) {
        Ok(files) => files,
        Err(_) => {
            staged_unavailable(audit)?;
            Vec::new()
        }
    };
    let mut staged = BTreeMap::new();
    for file in staged_files {
        let path = path_string(file.path.as_bytes())?;
        candidates.entry(path.clone()).or_insert(true);
        staged.insert(path, file.oid);
    }

    audit.scope_details.push(format!(
        "Git-ignored untracked paths omitted: {}{}",
        ignored.count,
        examples(&ignored)
    ));
    audit.scope_details.push(format!(
        "Tracked paths matching .gitignore (still scanned): {}{}",
        tracked_ignored.count,
        examples(&tracked_ignored)
    ));
    scan_inputs(&root, candidates, staged, audit)
}

fn scan_inputs<W: std::io::Write>(
    root: &Path,
    candidates: BTreeMap<String, bool>,
    mut staged: BTreeMap<String, String>,
    audit: &mut Audit<W>,
) -> Result<()> {
    let (disk_jobs_tx, disk_jobs_rx) = mpsc::sync_channel::<(String, bool)>(1);
    let (staged_jobs_tx, staged_jobs_rx) = mpsc::sync_channel::<(String, String)>(1);
    let (disk_results_tx, disk_results_rx) = mpsc::sync_channel(1);
    let (staged_results_tx, staged_results_rx) = mpsc::sync_channel(1);
    let mut staged_reader = if staged.is_empty() {
        None
    } else {
        match git::StagedBlobReader::open(root) {
            Ok(reader) => Some(reader),
            Err(_) => {
                staged_unavailable(audit)?;
                staged.clear();
                None
            }
        }
    };
    let limit = audit.limit;

    let result = thread::scope(|scope| {
        let disk_root = root.to_owned();
        let disk_worker = scope.spawn(move || {
            while let Ok((path, tracked)) = disk_jobs_rx.recv() {
                let value = read_disk(&disk_root, &path, tracked, limit);
                if disk_results_tx.send((path, value)).is_err() {
                    break;
                }
            }
        });
        let staged_worker = scope.spawn(move || {
            while let Ok((path, oid)) = staged_jobs_rx.recv() {
                let Some(reader) = staged_reader.as_mut() else {
                    break;
                };
                let value = reader
                    .read(&oid, limit)
                    .map(|bytes| bytes.map_or(StagedContent::TooLarge, StagedContent::Bytes));
                if staged_results_tx.send((path, value)).is_err() {
                    break;
                }
            }
        });

        let run = (|| {
            for (path, tracked) in candidates {
                let relative = PathBuf::from(&path);
                let disk = if tracked || !inputs::is_generated_path(&relative) {
                    disk_jobs_tx
                        .send((path.clone(), tracked))
                        .context("worktree reader stopped")?;
                    true
                } else {
                    audit.note_not_read("generated item", 1);
                    false
                };
                let oid = staged.get(&path).cloned();
                if let Some(oid) = &oid {
                    staged_jobs_tx
                        .send((path.clone(), oid.clone()))
                        .context("index reader stopped")?;
                }

                let disk_value = if disk {
                    Some(disk_results_rx.recv().context("worktree reader stopped")?.1)
                } else {
                    None
                };
                let staged_value = if oid.is_some() {
                    Some(staged_results_rx.recv().context("index reader stopped")?.1)
                } else {
                    None
                };
                scan_pair(&path, oid.as_deref(), disk_value, staged_value, audit)?;
            }
            Ok(())
        })();

        drop(disk_jobs_tx);
        drop(staged_jobs_tx);
        drop(disk_results_rx);
        drop(staged_results_rx);
        disk_worker
            .join()
            .map_err(|_| anyhow::anyhow!("worktree reader panicked"))?;
        staged_worker
            .join()
            .map_err(|_| anyhow::anyhow!("index reader panicked"))?;
        run
    });
    result
}

fn scan_pair<W: std::io::Write>(
    path: &str,
    oid: Option<&str>,
    disk: Option<Result<DiskContent>>,
    staged: Option<Result<StagedContent>>,
    audit: &mut Audit<W>,
) -> Result<()> {
    let disk = disk.transpose();
    let staged = staged.transpose();
    let disk_error = disk
        .as_ref()
        .err()
        .map(|error| anyhow::anyhow!("{error:#}"));
    let staged_error = staged
        .as_ref()
        .err()
        .map(|error| anyhow::anyhow!("{error:#}"));
    let disk = disk.ok().flatten();
    let staged = staged.ok().flatten();

    if let (
        Some(DiskContent::Bytes(disk_bytes)),
        Some(StagedContent::Bytes(staged_bytes)),
        Some(oid),
    ) = (&disk, &staged, oid)
        && disk_bytes == staged_bytes
    {
        let location = Location {
            source: "worktree",
            path,
            revision: None,
            blob: Some(oid),
        };
        scan_bytes(location, disk_bytes, "disk, staged", audit)?;
    } else {
        if let Some(disk) = disk {
            scan_disk_content(path, disk, audit)?;
        }
        if let Some(staged) = staged {
            scan_staged_content(
                path,
                oid.expect("staged result has its blob"),
                staged,
                audit,
            )?;
        }
    }
    audit.scope = None;
    if let Some(error) = disk_error {
        audit.disk_incomplete = true;
        return Err(error);
    }
    if let Some(error) = staged_error {
        audit.staged_incomplete = true;
        return Err(error);
    }
    Ok(())
}

fn scan_disk_content<W: std::io::Write>(
    path: &str,
    content: DiskContent,
    audit: &mut Audit<W>,
) -> Result<()> {
    let location = Location {
        source: "worktree",
        path,
        revision: None,
        blob: None,
    };
    match content {
        DiskContent::Bytes(bytes) => scan_bytes(location, &bytes, "disk", audit),
        DiskContent::TooLarge => {
            audit.disk_incomplete = true;
            audit.skip(&location, "file exceeds --max-bytes")
        }
        DiskContent::Skipped(reason) => {
            audit.note_not_read(reason, 1);
            Ok(())
        }
    }
}

fn scan_staged_content<W: std::io::Write>(
    path: &str,
    oid: &str,
    content: StagedContent,
    audit: &mut Audit<W>,
) -> Result<()> {
    let location = Location {
        source: "staged",
        path,
        revision: None,
        blob: Some(oid),
    };
    match content {
        StagedContent::Bytes(bytes) => scan_bytes(location, &bytes, "staged", audit),
        StagedContent::TooLarge => {
            audit.staged_incomplete = true;
            audit.skip(&location, "Git blob exceeds --max-bytes")
        }
    }
}

fn scan_bytes<W: std::io::Write>(
    location: Location<'_>,
    bytes: &[u8],
    scope: &'static str,
    audit: &mut Audit<W>,
) -> Result<()> {
    audit.scope = Some(scope);
    let incomplete = audit.incomplete;
    let result = audit.document(location, bytes);
    if audit.incomplete > incomplete {
        if scope.contains("disk") {
            audit.disk_incomplete = true;
        }
        if scope.contains("staged") {
            audit.staged_incomplete = true;
        }
    }
    audit.scope = None;
    result
}

fn read_disk(root: &Path, path: &str, tracked: bool, limit: u64) -> Result<DiskContent> {
    let file = root.join(path);
    let metadata = match fs::symlink_metadata(&file) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && tracked => {
            return Ok(DiskContent::Skipped("tracked file absent from worktree"));
        }
        Err(error) => return Err(error).context("checking worktree file"),
    };
    if metadata.file_type().is_symlink() {
        return Ok(DiskContent::Skipped("symbolic link"));
    }
    if !metadata.is_file() {
        return Ok(DiskContent::Skipped("non-regular Git path"));
    }
    if metadata.len() > limit {
        return Ok(DiskContent::TooLarge);
    }
    match inputs::bounded(open_worktree_file(&file)?, limit)? {
        Some(bytes) => Ok(DiskContent::Bytes(bytes)),
        None => Ok(DiskContent::TooLarge),
    }
}

fn open_worktree_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    options.open(path).context("opening worktree file")
}

enum DiskContent {
    Bytes(Vec<u8>),
    TooLarge,
    Skipped(&'static str),
}
enum StagedContent {
    Bytes(Vec<u8>),
    TooLarge,
}

fn paths(
    repo: &Path,
    args: &[&str],
    tagged: bool,
    mut visit: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let mut child = git::git(repo)
        .args(args)
        .stdout(Stdio::piped())
        .spawn()
        .context("starting Git path query")?;
    let mut reader = BufReader::new(child.stdout.take().context("missing Git output")?);
    let mut entry = Vec::new();
    let result = loop {
        entry.clear();
        let count = reader.read_until(0, &mut entry)?;
        if count == 0 {
            break Ok(());
        }
        ensure!(
            entry.last() == Some(&0),
            "Git path output is not NUL terminated"
        );
        entry.pop();
        let path = if tagged {
            ensure!(entry.get(1) == Some(&b' '), "invalid tagged Git path");
            &entry[2..]
        } else {
            entry.as_slice()
        };
        if let Err(error) = visit(if tagged { entry.as_slice() } else { path }) {
            break Err(error);
        }
    };
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    result?;
    ensure!(status.success(), "Git {} failed", args[0]);
    Ok(())
}

fn path_string(path: &[u8]) -> Result<String> {
    let path = std::str::from_utf8(path).context("Git path is not UTF-8")?;
    let relative = Path::new(path);
    ensure!(
        !relative.is_absolute()
            && relative
                .components()
                .all(|part| matches!(part, Component::Normal(_))),
        "Git returned a path outside the worktree"
    );
    Ok(normalize_git_path(path, cfg!(windows)))
}

fn normalize_git_path(path: &str, windows: bool) -> String {
    if windows {
        path.replace('\\', "/")
    } else {
        path.to_owned()
    }
}

fn history_unavailable<W: std::io::Write>(
    audit: &mut Audit<W>,
    reason: &'static str,
) -> Result<()> {
    audit.history_incomplete = true;
    let location = Location {
        source: "history",
        path: ".env",
        revision: None,
        blob: None,
    };
    audit.skip(&location, reason)
}

fn staged_unavailable<W: std::io::Write>(audit: &mut Audit<W>) -> Result<()> {
    audit.staged_incomplete = true;
    let location = Location {
        source: "staged",
        path: "Git index",
        revision: None,
        blob: None,
    };
    audit.skip(&location, "staged Git data unavailable")
}

fn examples(paths: &report::Skip) -> String {
    if paths.examples.is_empty() {
        return String::new();
    }
    let examples = paths
        .examples
        .iter()
        .map(|path| report::escape(path))
        .collect::<Vec<_>>()
        .join(", ");
    format!(" (e.g. {examples})")
}
