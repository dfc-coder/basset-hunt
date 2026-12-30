use std::cell::{Cell, RefCell};
use std::fs::Metadata;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use walkdir::{DirEntry, WalkDir};

use crate::{
    Analysis, Audit, Location, WorkerContext, analyze_document, archive, confine, decode,
    report::Skip,
    scan_pool::{Limits, PendingResults, ScanPool},
};

pub fn bounded(input: impl Read, limit: u64) -> Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    input.take(limit + 1).read_to_end(&mut bytes)?;
    Ok((bytes.len() as u64 <= limit).then_some(bytes))
}

pub fn stream<W: Write>(input: impl Read, loc: Location<'_>, audit: &mut Audit<W>) -> Result<()> {
    match bounded(input, audit.config.limit)? {
        Some(bytes) => audit.document(loc, &bytes),
        None => audit.skip(&loc, "document exceeds --max-bytes"),
    }
}

pub fn files<W: Write>(root: &Path, audit: &mut Audit<W>, threads: usize) -> Result<()> {
    let metadata = root.symlink_metadata()?;
    ensure!(
        metadata.is_dir() || metadata.is_file(),
        "input must be a regular file or directory"
    );

    let counts = WalkCounts::default();
    let mut walker = walk_entries(root, &counts);
    process_files(&mut walker, root, &counts, audit, threads)?;
    record_walk_counts(&counts, audit);
    Ok(())
}

const MAX_IN_FLIGHT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Default)]
struct WalkCounts {
    git: Cell<u64>,
    generated: Cell<u64>,
    links: Cell<u64>,
    special: Cell<u64>,
    /// Entries the walk could not list or stat. The scan goes on and ends incomplete.
    unreadable: RefCell<Skip>,
    /// Files whose path cannot be shown as text. Same outcome.
    non_utf8: RefCell<Skip>,
}

struct FileJob {
    /// Directory the scan was authorized on, and this file's path below it.
    base: PathBuf,
    relative: PathBuf,
    /// Metadata taken when the file was classified; the opened file must be the same one.
    metadata: Metadata,
    display: String,
    size: u64,
}

enum FileOutput {
    Skipped(&'static str),
    Archive(Vec<u8>),
    Analyzed {
        bytes: Option<Vec<u8>>,
        analysis: Analysis,
    },
}

struct JobResult {
    job: FileJob,
    output: FileOutput,
}

fn walk_entries<'a>(
    root: &'a Path,
    counts: &'a WalkCounts,
) -> impl Iterator<Item = walkdir::Result<DirEntry>> + 'a {
    WalkDir::new(root)
        .follow_links(false)
        .follow_root_links(false)
        .into_iter()
        .filter_entry(move |entry| {
            let is_git = entry.file_name() == ".git";
            counts.git.set(counts.git.get() + u64::from(is_git));
            let excluded_generated_dir = entry.depth() > 0
                && entry.file_type().is_dir()
                && is_generated_dir(entry.file_name());
            counts
                .generated
                .set(counts.generated.get() + u64::from(excluded_generated_dir));
            !is_git && !excluded_generated_dir
        })
}

fn next_file<I>(walker: &mut I, root: &Path, counts: &WalkCounts) -> Result<Option<FileJob>>
where
    I: Iterator<Item = walkdir::Result<DirEntry>>,
{
    loop {
        crate::deadline::check()?;
        let Some(entry) = walker.next() else {
            return Ok(None);
        };
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                counts.unreadable.borrow_mut().record(|| {
                    error
                        .path()
                        .map_or_else(String::new, |path| path.to_string_lossy().into_owned())
                });
                continue;
            }
        };
        let kind = entry.file_type();
        if !kind.is_file() {
            counts
                .links
                .set(counts.links.get() + u64::from(kind.is_symlink()));
            counts
                .special
                .set(counts.special.get() + u64::from(!kind.is_symlink() && !kind.is_dir()));
            continue;
        }
        let Some(display) = entry.path().to_str().map(str::to_owned) else {
            counts
                .non_utf8
                .borrow_mut()
                .record(|| entry.path().to_string_lossy().into_owned());
            continue;
        };
        if entry.depth() > 0 && is_generated_file(entry.path()) {
            counts.generated.set(counts.generated.get() + 1);
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            counts.unreadable.borrow_mut().record(|| display.clone());
            continue;
        };
        // A single file is opened from its parent directory, by its own name.
        let (base, relative) = match entry.path().strip_prefix(root) {
            Ok(relative) if !relative.as_os_str().is_empty() => {
                (root.to_path_buf(), relative.to_path_buf())
            }
            _ => {
                let parent = root
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty());
                (
                    parent.unwrap_or(Path::new(".")).to_path_buf(),
                    PathBuf::from(root.file_name().context("input has no file name")?),
                )
            }
        };
        return Ok(Some(FileJob {
            base,
            relative,
            size: metadata.len(),
            metadata,
            display,
        }));
    }
}

fn record_walk_counts<W: Write>(counts: &WalkCounts, audit: &mut Audit<W>) {
    audit.note_not_read(".git item", counts.git.get());
    audit.note_not_read("generated item", counts.generated.get());
    audit.note_not_read("special file", counts.special.get());
    audit.note_not_read("symbolic link", counts.links.get());
    record_skipped(
        counts.unreadable.take(),
        "directory or file could not be listed",
        audit,
    );
    record_skipped(counts.non_utf8.take(), "file name is not UTF-8", audit);
}

/// Counts the entries the walk set aside as inputs not analyzed, which makes the scan incomplete.
fn record_skipped<W: Write>(skipped: Skip, reason: &'static str, audit: &mut Audit<W>) {
    if skipped.count == 0 {
        return;
    }
    audit.state.incomplete += skipped.count;
    let total = audit.state.skipped.entry(reason).or_default();
    total.count += skipped.count;
    total.examples = skipped.examples;
}

/// Reported when a file cannot be opened or read; the scan continues and ends incomplete.
const UNREADABLE: &str = "file could not be read";

fn process_sequential<I, W>(
    walker: &mut I,
    root: &Path,
    counts: &WalkCounts,
    audit: &mut Audit<W>,
) -> Result<()>
where
    I: Iterator<Item = walkdir::Result<DirEntry>>,
    W: Write,
{
    let context = audit.worker_context();
    while let Some(job) = next_file(walker, root, counts)? {
        let output = analyze_file(&job, &context);
        emit_result(JobResult { job, output }, audit)?;
    }
    Ok(())
}

/// Reads and analyzes one file. What cannot be read or analyzed is a skip, the same in both modes.
fn analyze_file(job: &FileJob, context: &WorkerContext) -> FileOutput {
    let skip = FileOutput::Skipped;
    if job.size > context.max_bytes {
        return skip("file exceeds --max-bytes");
    }
    let file = match confine::open_file(&job.base, &job.relative, &job.metadata) {
        Ok(file) => file,
        Err(confine::Failure::Escaped) => return skip(confine::ESCAPED),
        Err(confine::Failure::Unreadable) => return skip(UNREADABLE),
    };
    let bytes = match bounded(file, context.max_bytes) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return skip("document exceeds --max-bytes"),
        Err(_) => return skip(UNREADABLE),
    };
    if context.max_archive_depth > 0 && archive::detect(&bytes).is_some() {
        return FileOutput::Archive(bytes);
    }
    let mut decode_bytes_left = decode::MAX_DECODED_BYTES;
    let Ok(analysis) = analyze_document(
        &context.engine,
        &job.display,
        &bytes,
        None,
        context.max_decode_depth,
        &mut decode_bytes_left,
        &context.safelist_rule_ids,
    ) else {
        return skip(UNREADABLE);
    };
    let bytes = analysis.has_hits().then_some(bytes);
    FileOutput::Analyzed { bytes, analysis }
}

fn emit_result<W: Write>(result: JobResult, audit: &mut Audit<W>) -> Result<()> {
    let loc = Location {
        source: "filesystem",
        path: &result.job.display,
        revision: None,
        blob: None,
    };
    match result.output {
        FileOutput::Skipped(reason) => audit.skip(&loc, reason),
        FileOutput::Archive(bytes) => audit.document(loc, &bytes),
        FileOutput::Analyzed { bytes, analysis } => {
            audit.emit_worker_analysis(&loc, bytes.as_deref(), analysis)
        }
    }
}

/// Scans on the worker pool, or in order on this thread when there is no pool to use.
fn process_files<I, W>(
    walker: &mut I,
    root: &Path,
    counts: &WalkCounts,
    audit: &mut Audit<W>,
    threads: usize,
) -> Result<()>
where
    I: Iterator<Item = walkdir::Result<DirEntry>>,
    W: Write,
{
    let Some(pool) = ScanPool::new(threads) else {
        return process_sequential(walker, root, counts, audit);
    };
    let context = audit.worker_context();
    pool.run_ordered(
        Limits {
            window: 4 * threads,
            budget: MAX_IN_FLIGHT_BYTES,
        },
        || {
            let Some(job) = next_file(walker, root, counts)? else {
                return Ok(None);
            };
            let reservation = if job.size > context.max_bytes {
                0
            } else {
                job.size.saturating_add(if context.max_decode_depth > 0 {
                    decode::MAX_DECODED_BYTES as u64
                } else {
                    0
                })
            };
            Ok(Some((job, reservation)))
        },
        |job| {
            let output = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                analyze_file(&job, &context)
            }))
            .unwrap_or(FileOutput::Skipped("filesystem worker panicked"));
            (job, output)
        },
        |(job, output)| emit_result(JobResult { job, output }, audit),
        PendingResults::Emit,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    source: String,
    path: String,
    revision: Option<String>,
    content: String,
}

pub(crate) fn is_generated_dir(name: &std::ffi::OsStr) -> bool {
    [
        ".cache",
        ".next",
        ".nuxt",
        ".turbo",
        "__pycache__",
        ".venv",
        "build",
        "coverage",
        "dist",
        "node_modules",
        "target",
        "venv",
    ]
    .iter()
    .any(|excluded| name == *excluded)
}

pub(crate) fn is_generated_file(path: &Path) -> bool {
    const EXTENSIONS: &[&str] = &[
        "a", "class", "d", "dll", "dylib", "exe", "o", "pyc", "rlib", "rmeta", "so",
    ];
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            EXTENSIONS
                .iter()
                .any(|excluded| extension.eq_ignore_ascii_case(excluded))
        })
}

pub(crate) fn is_generated_path(path: &Path) -> bool {
    path.parent().is_some_and(|parent| {
        parent
            .components()
            .any(|component| is_generated_dir(component.as_os_str()))
    }) || is_generated_file(path)
}

pub fn records<W: Write>(mut input: impl BufRead, audit: &mut Audit<W>) -> Result<()> {
    let mut number = 0u64;
    // A JSON escape can represent one content byte with six wire bytes.
    let wire_limit = 6 * audit.config.limit + 65536;
    let mut line = Vec::new();
    loop {
        line.clear();
        if (&mut input)
            .take(wire_limit + 1)
            .read_until(b'\n', &mut line)?
            == 0
        {
            break;
        }
        number += 1;
        ensure!(
            line.len() as u64 <= wire_limit,
            "export record {number} exceeds wire limit"
        );
        let doc: Document = serde_json::from_slice(&line)
            .map_err(|_| anyhow::anyhow!("invalid export record {number}"))?;
        ensure!(
            !doc.source.is_empty() && !doc.path.is_empty(),
            "missing location at record {number}"
        );
        let loc = Location {
            source: &doc.source,
            path: &doc.path,
            revision: doc.revision.as_deref(),
            blob: None,
        };
        if doc.content.len() as u64 > audit.config.limit {
            audit.skip(&loc, "record exceeds --max-bytes")?;
        } else {
            audit.document(loc, doc.content.as_bytes())?;
        }
    }
    Ok(())
}
