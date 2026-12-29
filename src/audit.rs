use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Component, Path};
use std::process::Stdio;
use std::sync::Mutex;

use anyhow::{Context, Result, ensure};

use crate::{
    Analysis, Audit, Location, WorkerContext, analyze_document, archive, confine, decode, git,
    inputs, report,
    scan_pool::{Limits, PendingResults, ScanPool},
};

pub(crate) fn scan<W: std::io::Write>(
    repo: &Path,
    audit: &mut Audit<W>,
    threads: usize,
) -> Result<()> {
    let root = fs::canonicalize(repo).context("resolving repository path")?;
    ensure!(root.is_dir(), "audit requires a local Git worktree");

    if let Err(error) = scan_worktree_scopes(&root, audit, threads) {
        audit.state.disk_incomplete = true;
        audit.state.staged_incomplete = true;
        let location = Location {
            source: "worktree",
            path: "Git worktree",
            revision: None,
            blob: None,
        };
        // The text report names the skip but not its cause, and `audit` has no other output.
        eprintln!(
            "basset: Git worktree scope failed: {}",
            report::escape(&format!("{error:#}"))
        );
        audit.skip(&location, "Git worktree scope failed")?;
    }
    audit.state.scope_details.push(format!(
        "Disk scope: {}",
        if audit.state.disk_incomplete {
            "INCOMPLETE"
        } else {
            "COMPLETE"
        }
    ));
    audit.state.scope_details.push(format!(
        "Staged scope: {} (changes relative to HEAD, not the entire index)",
        if audit.state.staged_incomplete {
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
        audit.state.history_incomplete = true;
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
        audit
            .state
            .scope_details
            .push(if audit.state.history_incomplete {
                "History path evidence: INCOMPLETE (absence is not established)".to_owned()
            } else {
                "History path evidence: no .env paths in reachable local commits".to_owned()
            });
    } else {
        audit.state.scope_details.push(format!(
            "History path evidence: {} commit/path records{}",
            evidence.count,
            examples(&evidence)
        ));
    }
    audit.state.scope_details.push(format!(
        "History scope: {}",
        if audit.state.history_incomplete {
            "INCOMPLETE"
        } else {
            "COMPLETE"
        }
    ));
    // A deadline that expired inside a scope step was recorded as a skip; make the whole scan fail.
    crate::deadline::check()?;
    Ok(())
}

fn scan_worktree_scopes<W: std::io::Write>(
    root: &Path,
    audit: &mut Audit<W>,
    threads: usize,
) -> Result<()> {
    let mut ignored = report::Skip::default();
    paths(
        root,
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
        root,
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
        root,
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
            if std::str::from_utf8(&record[2..]).is_err() {
                audit.state.disk_incomplete = true;
                let location = Location {
                    source: "worktree",
                    path: "<non-utf8-path>",
                    revision: None,
                    blob: None,
                };
                return audit.skip(&location, "Git path is not UTF-8");
            }
            let path = path_string(&record[2..])?;
            candidates.insert(path, tracked);
            Ok(())
        },
    )?;

    let staged_files = match git::staged_files(root) {
        Ok(staged_files) => staged_files,
        Err(_) => {
            staged_unavailable(audit)?;
            git::Staged {
                files: Vec::new(),
                non_utf8: Vec::new(),
            }
        }
    };
    for oid in &staged_files.non_utf8 {
        audit.state.staged_incomplete = true;
        let location = Location {
            source: "staged",
            path: "<non-utf8-path>",
            revision: None,
            blob: Some(oid),
        };
        audit.skip(&location, "Git path is not UTF-8")?;
    }
    let mut staged = BTreeMap::new();
    for file in staged_files.files {
        let path = path_string(file.path.as_bytes())?;
        candidates.entry(path.clone()).or_insert(true);
        staged.insert(path, file.oid);
    }

    audit.state.scope_details.push(format!(
        "Git-ignored untracked paths omitted: {}{}",
        ignored.count,
        examples(&ignored)
    ));
    audit.state.scope_details.push(format!(
        "Tracked paths matching .gitignore (still scanned): {}{}",
        tracked_ignored.count,
        examples(&tracked_ignored)
    ));
    scan_inputs(root, candidates, staged, audit, threads)
}

struct AuditJob {
    sequence: usize,
    path: String,
    tracked: bool,
    disk: bool,
    oid: Option<String>,
}

struct AuditResult {
    sequence: usize,
    path: String,
    oid: Option<String>,
    shared: bool,
    disk: Option<Result<DiskContent>>,
    staged: Option<Result<StagedContent>>,
}

const MAX_AUDIT_IN_FLIGHT_BYTES: u64 = 64 * 1024 * 1024;

fn scan_inputs<W: std::io::Write>(
    root: &Path,
    candidates: BTreeMap<String, bool>,
    staged: BTreeMap<String, String>,
    audit: &mut Audit<W>,
    threads: usize,
) -> Result<()> {
    let Some(pool) = ScanPool::new(threads) else {
        return scan_inputs_sequential(root, candidates, staged, audit);
    };
    scan_inputs_parallel(root, candidates, staged, audit, threads, &pool)
}

/// Detection for one document, kept with its bytes. An archive is left for the audit to open.
fn analyze(content: &mut ScannedBytes, path: &str, context: &WorkerContext) -> Result<()> {
    if context.max_archive_depth > 0 && archive::detect(&content.bytes).is_some() {
        return Ok(());
    }
    let mut decode_bytes_left = decode::MAX_DECODED_BYTES;
    content.analysis = Some(analyze_document(
        &context.engine,
        path,
        &content.bytes,
        None,
        context.max_decode_depth,
        &mut decode_bytes_left,
        &context.safelist_rule_ids,
    )?);
    Ok(())
}

fn same_line_endings(disk: &[u8], staged: &[u8]) -> bool {
    if disk == staged {
        return true;
    }
    if staged.contains(&b'\r') || !is_text(disk) || !is_text(staged) {
        return false;
    }
    normalized_line_endings(disk).eq(staged.iter().copied())
}

fn is_text(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|text| {
        text.chars()
            .all(|character| !character.is_control() || matches!(character, '\t' | '\n' | '\r'))
    })
}

fn normalized_line_endings(bytes: &[u8]) -> impl Iterator<Item = u8> + '_ {
    bytes.iter().enumerate().filter_map(move |(index, &byte)| {
        (byte != b'\r' || bytes.get(index + 1) != Some(&b'\n')).then_some(byte)
    })
}

fn shared_scanned_content(
    disk: &Option<Result<DiskContent>>,
    staged: &Option<Result<StagedContent>>,
) -> bool {
    matches!(
        (disk.as_ref(), staged.as_ref()),
        (Some(Ok(DiskContent::Bytes(disk))), Some(Ok(StagedContent::Bytes(staged))))
            if same_line_endings(&disk.bytes, &staged.bytes)
    )
}

fn read_staged(
    reader: Option<&Mutex<git::StagedBlobReader>>,
    oid: &str,
    limit: u64,
) -> Result<StagedContent> {
    let reader = reader.context("staged blob reader unavailable")?;
    let bytes = reader
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .read(oid, limit)?;
    Ok(bytes.map_or(StagedContent::TooLarge, |bytes| {
        StagedContent::Bytes(ScannedBytes {
            bytes,
            analysis: None,
        })
    }))
}

/// Reads and analyzes both copies of one path. Used as is by the sequential and parallel scans.
fn process_audit_job(
    root: &Path,
    job: AuditJob,
    staged_reader: Option<&Mutex<git::StagedBlobReader>>,
    context: &WorkerContext,
) -> AuditResult {
    let mut disk = job
        .disk
        .then(|| read_disk(root, &job.path, job.tracked, context.max_bytes));
    let mut staged = job
        .oid
        .as_deref()
        .map(|oid| read_staged(staged_reader, oid, context.max_bytes));
    let shared = shared_scanned_content(&disk, &staged);
    if let Some(Ok(DiskContent::Bytes(content))) = &mut disk
        && let Err(error) = analyze(content, &job.path, context)
    {
        disk = Some(Err(error));
        if shared {
            staged = Some(Err(anyhow::anyhow!(
                "shared worktree/index analysis failed"
            )));
        }
    }
    if !shared
        && let Some(Ok(StagedContent::Bytes(content))) = &mut staged
        && let Err(error) = analyze(content, &job.path, context)
    {
        staged = Some(Err(error));
    }
    AuditResult {
        sequence: job.sequence,
        path: job.path,
        oid: job.oid,
        shared,
        disk,
        staged,
    }
}

/// The reader for staged blobs. When it cannot open, the scan goes on without them and says so.
fn open_staged_reader<W: std::io::Write>(
    root: &Path,
    staged: &mut BTreeMap<String, String>,
    audit: &mut Audit<W>,
) -> Result<Option<Mutex<git::StagedBlobReader>>> {
    if staged.is_empty() {
        return Ok(None);
    }
    match git::StagedBlobReader::open(root) {
        Ok(reader) => Ok(Some(Mutex::new(reader))),
        Err(_) => {
            staged_unavailable(audit)?;
            staged.clear();
            Ok(None)
        }
    }
}

/// The next candidate with something to read: its worktree copy unless generated, and its staged blob.
fn next_job(
    candidates: &mut impl Iterator<Item = (String, bool)>,
    staged: &mut BTreeMap<String, String>,
    generated_skipped: &mut u64,
    sequence: usize,
) -> Option<AuditJob> {
    candidates.find_map(|(path, tracked)| {
        let disk = tracked || !inputs::is_generated_path(Path::new(&path));
        *generated_skipped += u64::from(!disk);
        let oid = staged.remove(&path);
        (disk || oid.is_some()).then_some(AuditJob {
            sequence,
            path,
            tracked,
            disk,
            oid,
        })
    })
}

fn scan_inputs_parallel<W: std::io::Write>(
    root: &Path,
    candidates: BTreeMap<String, bool>,
    mut staged: BTreeMap<String, String>,
    audit: &mut Audit<W>,
    threads: usize,
    pool: &ScanPool,
) -> Result<()> {
    let staged_reader = open_staged_reader(root, &mut staged, audit)?;
    let context = audit.worker_context();
    let mut candidates = candidates.into_iter();
    let mut sequence = 0usize;
    let mut generated_skipped = 0u64;
    let mut next_sequence = 0usize;
    let result = pool.run_ordered(
        Limits {
            window: 4 * threads,
            budget: MAX_AUDIT_IN_FLIGHT_BYTES,
        },
        || {
            crate::deadline::check()?;
            let Some(job) = next_job(
                &mut candidates,
                &mut staged,
                &mut generated_skipped,
                sequence,
            ) else {
                return Ok(None);
            };
            sequence += 1;
            let sources = u64::from(job.disk) + u64::from(job.oid.is_some());
            let reserve = sources.saturating_mul(context.max_bytes.saturating_add(
                if context.max_decode_depth > 0 {
                    decode::MAX_DECODED_BYTES as u64
                } else {
                    0
                },
            ));
            Ok(Some((job, reserve)))
        },
        |job| {
            let sequence = job.sequence;
            let path = job.path.clone();
            let oid = job.oid.clone();
            let disk_requested = job.disk;
            let staged_requested = job.oid.is_some();
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                process_audit_job(root, job, staged_reader.as_ref(), &context)
            })) {
                Ok(result) => result,
                Err(_) => AuditResult {
                    sequence,
                    path,
                    oid,
                    shared: false,
                    disk: disk_requested.then(|| Err(anyhow::anyhow!("audit worker panicked"))),
                    staged: staged_requested.then(|| Err(anyhow::anyhow!("audit worker panicked"))),
                },
            }
        },
        |result| {
            ensure!(
                result.sequence == next_sequence,
                "audit results were emitted out of order"
            );
            next_sequence += 1;
            scan_pair(result, audit)
        },
        PendingResults::Discard,
    );
    audit.note_not_read("generated item", generated_skipped);
    result
}

fn scan_inputs_sequential<W: std::io::Write>(
    root: &Path,
    candidates: BTreeMap<String, bool>,
    mut staged: BTreeMap<String, String>,
    audit: &mut Audit<W>,
) -> Result<()> {
    let staged_reader = open_staged_reader(root, &mut staged, audit)?;
    let context = audit.worker_context();
    let mut candidates = candidates.into_iter();
    let mut generated_skipped = 0u64;
    let result =
        std::iter::from_fn(|| next_job(&mut candidates, &mut staged, &mut generated_skipped, 0))
            .try_for_each(|job| {
                crate::deadline::check()?;
                scan_pair(
                    process_audit_job(root, job, staged_reader.as_ref(), &context),
                    audit,
                )
            });
    audit.note_not_read("generated item", generated_skipped);
    result
}

fn scan_pair<W: std::io::Write>(result: AuditResult, audit: &mut Audit<W>) -> Result<()> {
    let AuditResult {
        path,
        oid,
        shared,
        disk,
        staged,
        ..
    } = result;
    let (path, oid) = (path.as_str(), oid.as_deref());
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
    let mut disk = disk.ok().flatten();
    let staged = staged.ok().flatten();

    if let (Some(DiskContent::Bytes(disk_bytes)), Some(StagedContent::Bytes(_)), Some(oid)) =
        (&mut disk, &staged, oid)
        && shared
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
    audit.state.scope = None;
    if let Some(error) = disk_error {
        audit.state.disk_incomplete = true;
        return Err(error);
    }
    if let Some(error) = staged_error {
        audit.state.staged_incomplete = true;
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
        DiskContent::Bytes(mut bytes) => scan_bytes(location, &mut bytes, "disk", audit),
        DiskContent::TooLarge => {
            audit.state.disk_incomplete = true;
            audit.skip(&location, "file exceeds --max-bytes")
        }
        DiskContent::Unverifiable => {
            audit.state.disk_incomplete = true;
            audit.skip(&location, confine::ESCAPED)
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
        StagedContent::Bytes(mut bytes) => scan_bytes(location, &mut bytes, "staged", audit),
        StagedContent::TooLarge => {
            audit.state.staged_incomplete = true;
            audit.skip(&location, "Git blob exceeds --max-bytes")
        }
    }
}

fn scan_bytes<W: std::io::Write>(
    location: Location<'_>,
    content: &mut ScannedBytes,
    scope: &'static str,
    audit: &mut Audit<W>,
) -> Result<()> {
    audit.state.scope = Some(scope);
    let incomplete = audit.state.incomplete;
    let result = match content.analysis.take() {
        Some(analysis) => audit.emit_worker_analysis(&location, Some(&content.bytes), analysis),
        None => audit.document(location, &content.bytes),
    };
    if audit.state.incomplete > incomplete {
        if scope.contains("disk") {
            audit.state.disk_incomplete = true;
        }
        if scope.contains("staged") {
            audit.state.staged_incomplete = true;
        }
    }
    audit.state.scope = None;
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
    // Open one component at a time, so a link swapped in after Git listed the file cannot lead the read out of the worktree.
    let file = match confine::open_file(root, Path::new(path), &metadata) {
        Ok(file) => file,
        Err(confine::Failure::Escaped) => return Ok(DiskContent::Unverifiable),
        Err(confine::Failure::Unreadable) => anyhow::bail!("opening worktree file"),
    };
    match inputs::bounded(file, limit)? {
        Some(bytes) => Ok(DiskContent::Bytes(ScannedBytes {
            bytes,
            analysis: None,
        })),
        None => Ok(DiskContent::TooLarge),
    }
}

struct ScannedBytes {
    bytes: Vec<u8>,
    analysis: Option<Analysis>,
}

enum DiskContent {
    Bytes(ScannedBytes),
    TooLarge,
    /// Could not be opened inside the worktree: not read, and the disk scope is incomplete.
    Unverifiable,
    Skipped(&'static str),
}
enum StagedContent {
    Bytes(ScannedBytes),
    TooLarge,
}

fn paths(
    repo: &Path,
    args: &[&str],
    tagged: bool,
    mut visit: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let mut command = git::git(repo);
    command.args(args).stdout(Stdio::piped());
    let mut child =
        git::process::Process::spawn(&mut command, false).context("starting Git path query")?;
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
        child.kill();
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
    audit.state.history_incomplete = true;
    let location = Location {
        source: "history",
        path: ".env",
        revision: None,
        blob: None,
    };
    audit.skip(&location, reason)
}

fn staged_unavailable<W: std::io::Write>(audit: &mut Audit<W>) -> Result<()> {
    audit.state.staged_incomplete = true;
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
