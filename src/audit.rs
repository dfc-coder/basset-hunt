use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Component, Path};
use std::process::Stdio;
use std::sync::{Arc, Mutex, mpsc::{self, Receiver, SyncSender}};
use std::thread;

use anyhow::{Context, Result, ensure};

use crate::{Analysis, Audit, Location, WorkerContext, analyze_document, archive, confine, decode, git, inputs, report};

pub(crate) fn scan<W: std::io::Write>(repo: &Path, audit: &mut Audit<W>, threads: usize) -> Result<()> {
    let root = fs::canonicalize(repo).context("resolving repository path")?;
    ensure!(root.is_dir(), "audit requires a local Git worktree");

    if scan_worktree_scopes(&root, audit, threads).is_err() {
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
    // A deadline that expired inside a scope step was recorded as a skip; make the whole scan fail.
    crate::deadline::check()?;
    Ok(())
}

fn scan_worktree_scopes<W: std::io::Write>(root: &Path, audit: &mut Audit<W>, threads: usize) -> Result<()> {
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
    scan_inputs(&root, candidates, staged, audit, threads)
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
    if threads <= 1 {
        return scan_inputs_sequential(root, candidates, staged, audit);
    }
    scan_inputs_parallel(root, candidates, staged, audit, threads)
}

fn analyze_bytes(bytes: &[u8], path: &str, context: &WorkerContext) -> Result<Option<Analysis>> {
    if context.max_archive_depth > 0 && archive::detect(bytes).is_some() {
        return Ok(None);
    }
    let mut decode_bytes_left = decode::MAX_DECODED_BYTES;
    analyze_document(
        &context.engine, path, bytes, None, context.max_decode_depth,
        &mut decode_bytes_left, &context.safelist_rule_ids,
    ).map(Some)
}

fn analyze_disk_content(content: DiskContent, path: &str, context: &WorkerContext) -> Result<DiskContent> {
    match content {
        DiskContent::Bytes(mut content) => {
            content.analysis = analyze_bytes(&content.bytes, path, context)?;
            Ok(DiskContent::Bytes(content))
        }
        other => Ok(other),
    }
}

fn analyze_staged_content(content: StagedContent, path: &str, context: &WorkerContext) -> Result<StagedContent> {
    match content {
        StagedContent::Bytes(mut content) => {
            content.analysis = analyze_bytes(&content.bytes, path, context)?;
            Ok(StagedContent::Bytes(content))
        }
        other => Ok(other),
    }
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

fn process_audit_job(
    root: &Path,
    job: AuditJob,
    staged_reader: Option<&Mutex<git::StagedBlobReader>>,
    context: &WorkerContext,
) -> AuditResult {
    let mut disk = job.disk.then(|| read_disk(root, &job.path, job.tracked, context.max_bytes));
    let mut staged = job.oid.as_ref().map(|oid| {
        let Some(reader) = staged_reader else {
            return Err(anyhow::anyhow!("staged blob reader unavailable"));
        };
        let bytes = reader.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
            .read(oid, context.max_bytes)?;
        Ok(bytes.map_or(StagedContent::TooLarge, |bytes| {
            StagedContent::Bytes(ScannedBytes { bytes, analysis: None })
        }))
    });
    let shared = shared_scanned_content(&disk, &staged);
    if shared {
        let analysis = match disk.as_ref() {
            Some(Ok(DiskContent::Bytes(content))) => analyze_bytes(&content.bytes, &job.path, context),
            _ => unreachable!("equal disk and staged content must be present"),
        };
        match analysis {
            Ok(analysis) => {
                if let Some(Ok(DiskContent::Bytes(content))) = &mut disk {
                    content.analysis = analysis;
                }
            }
            Err(error) => {
                disk = Some(Err(error));
                staged = Some(Err(anyhow::anyhow!("shared worktree/index analysis failed")));
            }
        }
    } else {
        disk = disk.map(|content| content.and_then(|content| analyze_disk_content(content, &job.path, context)));
        staged = staged.map(|content| content.and_then(|content| analyze_staged_content(content, &job.path, context)));
    }
    AuditResult { sequence: job.sequence, path: job.path, oid: job.oid, shared, disk, staged }
}

fn audit_worker_loop(
    jobs: Arc<Mutex<Receiver<AuditJob>>>,
    results: SyncSender<AuditResult>,
    root: &Path,
    staged_reader: Option<Arc<Mutex<git::StagedBlobReader>>>,
    context: &WorkerContext,
) {
    loop {
        let received = jobs.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).recv();
        let Ok(job) = received else { return; };
        let sequence = job.sequence;
        let path = job.path.clone();
        let oid = job.oid.clone();
        let disk_requested = job.disk;
        let staged_requested = job.oid.is_some();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            process_audit_job(root, job, staged_reader.as_deref(), context)
        }));
        let result = match result {
            Ok(result) => result,
            Err(_) => AuditResult {
                sequence,
                path,
                oid,
                shared: false,
                disk: disk_requested.then(|| Err(anyhow::anyhow!("audit worker panicked"))),
                staged: staged_requested.then(|| Err(anyhow::anyhow!("audit worker panicked"))),
            },
        };
        if results.send(result).is_err() { return; }
    }
}

fn receive_audit_result<W: std::io::Write>(
    results: &Receiver<AuditResult>,
    pending: &mut BTreeMap<usize, AuditResult>,
    sizes: &mut BTreeMap<usize, u64>,
    next: &mut usize,
    received: &mut usize,
    pending_bytes: &mut u64,
    audit: &mut Audit<W>,
) -> Result<()> {
    let result = results.recv().context("audit worker results closed unexpectedly")?;
    *received += 1;
    pending.insert(result.sequence, result);
    while let Some(result) = pending.remove(next) {
        let size = sizes.remove(next).context("missing in-flight audit size")?;
        *pending_bytes = (*pending_bytes).checked_sub(size).context("invalid audit in-flight byte count")?;
        scan_pair(&result.path, result.oid.as_deref(), result.shared, result.disk, result.staged, audit)?;
        *next += 1;
    }
    Ok(())
}

fn scan_inputs_parallel<W: std::io::Write>(
    root: &Path,
    candidates: BTreeMap<String, bool>,
    mut staged: BTreeMap<String, String>,
    audit: &mut Audit<W>,
    threads: usize,
) -> Result<()> {
    let staged_reader = if staged.is_empty() {
        None
    } else {
        match git::StagedBlobReader::open(root) {
            Ok(reader) => Some(Arc::new(Mutex::new(reader))),
            Err(_) => {
                staged_unavailable(audit)?;
                staged.clear();
                None
            }
        }
    };
    let context = audit.worker_context();
    let mut fallback_candidates = Some(candidates);
    let window = 4 * threads;
    let result = thread::scope(|scope| -> Result<bool> {
        let (jobs_tx, jobs_rx) = mpsc::sync_channel::<AuditJob>(window);
        let (results_tx, results_rx) = mpsc::sync_channel::<AuditResult>(window);
        let jobs_rx = Arc::new(Mutex::new(jobs_rx));
        let mut workers = 0;
        for index in 0..threads {
            let jobs_rx = Arc::clone(&jobs_rx);
            let results_tx = results_tx.clone();
            let root = root.to_owned();
            let reader = staged_reader.clone();
            let context = &context;
            if thread::Builder::new().name(format!("basset-audit-{index}")).spawn_scoped(scope, move || {
                audit_worker_loop(jobs_rx, results_tx, &root, reader, context);
            }).is_ok() {
                workers += 1;
            }
        }
        drop(results_tx);
        if workers == 0 {
            drop(jobs_tx);
            return Ok(false);
        }

        let window = 4 * workers;
        let mut candidates = fallback_candidates.take().context("candidate list unavailable")?.into_iter();
        let mut jobs_tx = Some(jobs_tx);
        let mut pending = BTreeMap::new();
        let mut sizes = BTreeMap::new();
        let mut pending_bytes = 0u64;
        let mut next = 0usize;
        let mut sent = 0usize;
        let mut received = 0usize;
        let mut failure = None;

        'dispatch: loop {
            if let Err(error) = crate::deadline::check() {
                failure = Some(error);
                break;
            }
            let job = loop {
                let Some((path, tracked)) = candidates.next() else { break None; };
                let disk = tracked || !inputs::is_generated_path(Path::new(&path));
                if !disk { audit.note_not_read("generated item", 1); }
                let oid = staged.remove(&path);
                if disk || oid.is_some() {
                    break Some(AuditJob { sequence: sent, path, tracked, disk, oid });
                }
            };
            let Some(job) = job else { break; };
            let sources = u64::from(job.disk) + u64::from(job.oid.is_some());
            let reserve = sources.saturating_mul(context.max_bytes.saturating_add(
                if context.max_decode_depth > 0 { decode::MAX_DECODED_BYTES as u64 } else { 0 },
            ));
            while sent - next >= window
                || (pending_bytes > 0 && pending_bytes.saturating_add(reserve) > MAX_AUDIT_IN_FLIGHT_BYTES)
            {
                if let Err(error) = receive_audit_result(&results_rx, &mut pending, &mut sizes,
                    &mut next, &mut received, &mut pending_bytes, audit) {
                    failure = Some(error);
                    break;
                }
            }
            if failure.is_some() { break 'dispatch; }
            let Some(sender) = jobs_tx.as_ref() else {
                failure = Some(anyhow::anyhow!("audit worker input channel closed unexpectedly"));
                break;
            };
            if sender.send(job).is_err() {
                failure = Some(anyhow::anyhow!("audit worker input channel closed unexpectedly"));
                break;
            }
            sizes.insert(sent, reserve);
            pending_bytes = pending_bytes.saturating_add(reserve);
            sent += 1;
        }

        drop(jobs_tx.take());
        while received < sent && failure.is_none() {
            if let Err(error) = receive_audit_result(&results_rx, &mut pending, &mut sizes,
                &mut next, &mut received, &mut pending_bytes, audit) {
                failure = Some(error);
            }
        }
        if let Some(error) = failure {
            while received < sent {
                if results_rx.recv().is_err() { break; }
                received += 1;
            }
            return Err(error);
        }
        Ok(true)
    })?;
    if !result {
        drop(staged_reader);
        return scan_inputs_sequential(
            root,
            fallback_candidates.take().context("candidate list unavailable")?,
            staged,
            audit,
        );
    }
    Ok(())
}

fn scan_inputs_sequential<W: std::io::Write>(
    root: &Path,
    candidates: BTreeMap<String, bool>,
    mut staged: BTreeMap<String, String>,
    audit: &mut Audit<W>,
) -> Result<()> {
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
    for (path, tracked) in candidates {
        crate::deadline::check()?;
        let disk = if tracked || !inputs::is_generated_path(Path::new(&path)) {
            Some(read_disk(root, &path, tracked, audit.limit))
        } else {
            audit.note_not_read("generated item", 1);
            None
        };
        let oid = staged.remove(&path);
        let staged_value = oid.as_deref().map(|oid| {
            staged_reader.as_mut().context("staged reader unavailable")?.read(oid, audit.limit)
                .map(|bytes| bytes.map_or(StagedContent::TooLarge, |bytes| {
                    StagedContent::Bytes(ScannedBytes { bytes, analysis: None })
                }))
        });
        let shared = shared_scanned_content(&disk, &staged_value);
        scan_pair(&path, oid.as_deref(), shared, disk, staged_value, audit)?;
    }
    Ok(())
}

fn scan_pair<W: std::io::Write>(
    path: &str,
    oid: Option<&str>,
    shared: bool,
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
    let mut disk = disk.ok().flatten();
    let staged = staged.ok().flatten();

    if let (
        Some(DiskContent::Bytes(disk_bytes)),
        Some(StagedContent::Bytes(_)),
        Some(oid),
    ) = (&mut disk, &staged, oid)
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
        DiskContent::Bytes(mut bytes) => scan_bytes(location, &mut bytes, "disk", audit),
        DiskContent::TooLarge => {
            audit.disk_incomplete = true;
            audit.skip(&location, "file exceeds --max-bytes")
        }
        DiskContent::Unverifiable => {
            audit.disk_incomplete = true;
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
            audit.staged_incomplete = true;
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
    audit.scope = Some(scope);
    let incomplete = audit.incomplete;
    let result = match content.analysis.take() {
        Some(analysis) => audit.emit_worker_analysis(&location, Some(&content.bytes), analysis),
        None => audit.document(location, &content.bytes),
    };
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
    // Open one component at a time, so a link swapped in after Git listed the file cannot lead the read out of the worktree.
    let file = match confine::open_file(root, Path::new(path), &metadata) {
        Ok(file) => file,
        Err(confine::Failure::Escaped) => return Ok(DiskContent::Unverifiable),
        Err(confine::Failure::Unreadable) => anyhow::bail!("opening worktree file"),
    };
    match inputs::bounded(file, limit)? {
        Some(bytes) => Ok(DiskContent::Bytes(ScannedBytes { bytes, analysis: None })),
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
    let mut child = git::process::Process::spawn(&mut command, false).context("starting Git path query")?;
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
