use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::ops::RangeInclusive;
use std::path::Path;
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
use std::str;

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};

use crate::{Audit, Location};

pub(crate) fn git(repo: &Path) -> Command {
    Repository::from(repo).command()
}

#[derive(Clone, Copy)]
struct Repository<'a> {
    path: &'a Path,
    remote: bool,
}

impl<'a> From<&'a Path> for Repository<'a> {
    fn from(path: &'a Path) -> Self {
        Self {
            path,
            remote: false,
        }
    }
}

impl Repository<'_> {
    fn command(self) -> Command {
        let mut cmd = if self.remote {
            crate::git_url::isolated_git()
        } else {
            let mut cmd = Command::new("git");
            // GIT_INDEX_FILE: a hook run by `git commit -a` or `commit <path>` is pointed at a temporary index.
            crate::git_url::minimal_env(
                &mut cmd,
                &["XDG_CONFIG_HOME", "GIT_INDEX_FILE", "PROGRAMDATA"],
            );
            cmd
        };
        cmd.arg("-C")
            .arg(self.path)
            .args(["--no-pager", "--no-replace-objects"])
            .env("GIT_LITERAL_PATHSPECS", "1")
            .args([
                "-c",
                "core.fsmonitor=false",
                "-c",
                "log.showSignature=false",
            ])
            .env("GIT_ALLOW_PROTOCOL", "")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .stderr(Stdio::null())
            .stdin(Stdio::null())
            .stdout(Stdio::piped());
        cmd
    }

    fn spawn(self, args: &[&str], stdin: Stdio) -> Result<process::Process> {
        self.spawn_with_pathspecs(args, stdin, true)
    }

    fn spawn_with_pathspecs(
        self,
        args: &[&str],
        stdin: Stdio,
        literal: bool,
    ) -> Result<process::Process> {
        let mut command = self.command();
        command.args(args).stdin(stdin);
        if !literal {
            command.env_remove("GIT_LITERAL_PATHSPECS");
        }
        process::Process::spawn(&mut command, self.remote).context("starting Git")
    }
}

fn metadata<'a, T>(
    repo: impl Into<Repository<'a>>,
    args: &[&str],
    consume: impl FnOnce(BufReader<ChildStdout>) -> Result<T>,
) -> Result<T> {
    let mut child = repo.into().spawn(args, Stdio::null())?;
    let reader = BufReader::new(child.stdout.take().context("missing Git stdout")?);
    let result = consume(reader);
    if result.is_err() {
        child.kill();
    }
    let status = child.wait();
    let value = result?;
    ensure!(status?.success(), "Git {} failed", args[0]);
    Ok(value)
}

struct Objects {
    child: process::Process,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Objects {
    fn open(repo: Repository<'_>) -> Result<Self> {
        let mut child = repo.spawn(&["cat-file", "--batch-command"], Stdio::piped())?;
        let input = child.stdin.take().context("missing object input")?;
        let output = BufReader::new(child.stdout.take().context("missing object output")?);
        Ok(Self {
            child,
            input,
            output,
        })
    }

    fn query(&mut self, action: &str, oid: &str) -> Result<u64> {
        writeln!(self.input, "{action} {oid}")?;
        self.input.flush()?;
        let mut header = String::new();
        self.output.read_line(&mut header)?;
        let mut fields = header.split_whitespace();
        ensure!(
            fields.next() == Some(oid) && fields.next() == Some("blob"),
            "missing local Git blob"
        );
        Ok(fields.next().context("missing blob size")?.parse()?)
    }

    fn read(&mut self, oid: &str, limit: u64) -> Result<Option<Vec<u8>>> {
        let size = self.query("info", oid)?;
        if size > limit {
            return Ok(None);
        }
        ensure!(
            self.query("contents", oid)? == size,
            "inconsistent Git blob size"
        );
        let mut bytes = vec![0; usize::try_from(size)?];
        self.output.read_exact(&mut bytes)?;
        let mut newline = [0u8];
        self.output.read_exact(&mut newline)?;
        ensure!(newline == *b"\n", "invalid Git object framing");
        Ok(Some(bytes))
    }

    fn scan<W: Write>(&mut self, oid: &str, loc: Location<'_>, audit: &mut Audit<W>) -> Result<()> {
        match self.read(oid, audit.config.limit)? {
            Some(bytes) => audit.document(loc, &bytes),
            None => audit.skip(&loc, "Git blob exceeds --max-bytes"),
        }
    }

    fn scan_added<W: Write>(
        &mut self,
        oid: &str,
        loc: Location<'_>,
        added: &[RangeInclusive<usize>],
        audit: &mut Audit<W>,
    ) -> Result<()> {
        let size = self.query("info", oid)?;
        if size > audit.config.limit {
            return audit.skip(&loc, "Git blob exceeds --max-bytes");
        }
        ensure!(
            self.query("contents", oid)? == size,
            "inconsistent Git object size"
        );
        let mut bytes = vec![0; usize::try_from(size)?];
        self.output.read_exact(&mut bytes)?;
        let mut newline = [0u8];
        self.output.read_exact(&mut newline)?;
        ensure!(newline == *b"\n", "invalid Git object framing");
        if bytes.contains(&0) {
            return audit.skip(&loc, "binary Git blob has no line map");
        }
        audit.document_added_lines(loc, &bytes, added)
    }
}

impl Drop for Objects {
    fn drop(&mut self) {
        self.child.kill();
        let _ = self.child.wait();
    }
}

fn is_oid(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|c| c.is_ascii_hexdigit())
}

struct History<'a, W> {
    repo: Repository<'a>,
    source: &'a str,
    objects: Objects,
    /// Versions already scanned, as `seen_key`s.
    seen: HashSet<[u8; 16]>,
    audit: &'a mut Audit<W>,
}

/// A file version's identity in 16 bytes, so the set of versions seen stays small on long histories.
fn seen_key(oid: &str, path: &str) -> [u8; 16] {
    let digest = Sha256::new()
        .chain_update(oid)
        .chain_update([0])
        .chain_update(path)
        .finalize();
    let mut key = [0; 16];
    key.copy_from_slice(&digest[..16]);
    key
}

const RAW_FLAGS: [&str; 9] = [
    "--raw",
    "-z",
    "--no-abbrev",
    "--no-renames",
    "--no-relative",
    "--no-ext-diff",
    "--no-textconv",
    "--ignore-submodules=all",
    "--root",
];
const COMMIT_MARK: u8 = 1;

fn walk_changes(
    repo: Repository<'_>,
    staged: bool,
    pathspec: Option<&str>,
    mut visit: impl FnMut(&str, &[u8], Option<&str>) -> Result<()>,
) -> Result<()> {
    let mut args = vec!["diff", "--cached"];
    if !staged {
        args = vec![
            "log",
            "--all",
            "--reverse",
            "--topo-order",
            "-m",
            "--format=%x01%H",
            "--no-show-signature",
            "--no-color",
        ];
    }
    args.extend(RAW_FLAGS);
    if pathspec.is_some() {
        args.push("--full-history");
    }
    args.push("--");
    if let Some(pathspec) = pathspec {
        args.push(pathspec);
    }
    let mut child = repo.spawn_with_pathspecs(&args, Stdio::null(), pathspec.is_none())?;
    let reader = BufReader::new(child.stdout.take().context("missing Git stdout")?);
    let result = (|| {
        let mut fields = reader.split(0);
        let mut revision: Option<String> = None;
        while let Some(header) = fields.next() {
            let header = header?;
            let header = header.strip_prefix(b"\n").unwrap_or(&header);
            if header.is_empty() {
                continue;
            }
            if let Some(oid) = header.strip_prefix(&[COMMIT_MARK]) {
                let oid = str::from_utf8(oid)?;
                ensure!(is_oid(oid), "invalid commit ID");
                revision = Some(oid.to_owned());
                continue;
            }
            ensure!(staged || revision.is_some(), "missing Git commit ID");
            let name = fields.next().context("missing Git path")??;
            visit(str::from_utf8(header)?, &name, revision.as_deref())?;
        }
        Ok(())
    })();
    if result.is_err() {
        child.kill();
    }
    let status = child.wait()?;
    result?;
    ensure!(status.success(), "Git {} failed", args[0]);
    Ok(())
}

/// A file version a change lists. A path that is not UTF-8 cannot be a label, so the blob is
/// reported on its own and the caller records that it was not read.
enum Change {
    File { path: String, oid: String },
    NonUtf8Path { oid: String },
}

fn parse_change(header: &str, name: &[u8]) -> Result<Option<Change>> {
    let parts: Vec<_> = header.split_whitespace().collect();
    ensure!(
        parts.len() == 5 && parts[0].starts_with(':'),
        "invalid Git change header"
    );
    ensure!(parts[4] != "U", "unmerged Git index");
    if !matches!(parts[1], "100644" | "100755") {
        return Ok(None);
    }
    let oid = parts[3];
    ensure!(is_oid(oid), "invalid blob ID");
    let oid = oid.to_owned();
    Ok(Some(match str::from_utf8(name) {
        Ok(path) => Change::File {
            path: path.to_owned(),
            oid,
        },
        Err(_) => Change::NonUtf8Path { oid },
    }))
}

pub(crate) struct StagedFile {
    pub(crate) path: String,
    pub(crate) oid: String,
}

pub(crate) struct Staged {
    pub(crate) files: Vec<StagedFile>,
    /// Blobs staged under a path that is not UTF-8. They are not in `files`.
    pub(crate) non_utf8: Vec<String>,
}

pub(crate) fn staged_files(repo: &Path) -> Result<Staged> {
    let mut staged = Staged {
        files: Vec::new(),
        non_utf8: Vec::new(),
    };
    walk_changes(Repository::from(repo), true, None, |header, name, _| {
        match parse_change(header, name)? {
            Some(Change::File { path, oid }) => staged.files.push(StagedFile { path, oid }),
            Some(Change::NonUtf8Path { oid }) => staged.non_utf8.push(oid),
            None => {}
        }
        Ok(())
    })?;
    staged
        .files
        .sort_by(|left, right| left.path.cmp(&right.path));
    Ok(staged)
}

pub(crate) struct HistoryPath {
    pub(crate) path: String,
    pub(crate) commit: String,
}

pub(crate) fn environment_history(
    repo: &Path,
    mut visit: impl FnMut(HistoryPath) -> Result<()>,
) -> Result<()> {
    walk_changes(
        Repository::from(repo),
        false,
        Some(":(glob)**/.env"),
        |header, name, revision| {
            let path = match parse_change(header, name)? {
                Some(Change::File { path, .. }) => path,
                Some(Change::NonUtf8Path { .. }) => bail!("Git path is not UTF-8"),
                None => return Ok(()),
            };
            if Path::new(&path).file_name().and_then(|name| name.to_str()) == Some(".env") {
                visit(HistoryPath {
                    path,
                    commit: revision.context("missing Git commit ID")?.to_owned(),
                })?;
            }
            Ok(())
        },
    )
}

pub(crate) fn shallow(repo: &Path) -> Result<bool> {
    metadata(
        repo,
        &["rev-parse", "--is-shallow-repository"],
        |mut reader| {
            let mut answer = String::new();
            reader.read_line(&mut answer)?;
            match answer.trim() {
                "true" => Ok(true),
                "false" => Ok(false),
                _ => anyhow::bail!("invalid shallow-repository status"),
            }
        },
    )
}

pub(crate) struct StagedBlobReader(Objects);

impl StagedBlobReader {
    pub(crate) fn open(repo: &Path) -> Result<Self> {
        Ok(Self(Objects::open(Repository::from(repo))?))
    }

    pub(crate) fn read(&mut self, oid: &str, limit: u64) -> Result<Option<Vec<u8>>> {
        self.0.read(oid, limit)
    }
}

impl<W: Write> History<'_, W> {
    /// Scans the index (`staged`) or every commit reachable from any ref, in one Git process.
    fn changes(&mut self, staged: bool) -> Result<()> {
        let repo = self.repo;
        walk_changes(repo, staged, None, |header, name, revision| {
            self.change(header, name, revision)
        })
    }

    fn change(&mut self, header: &str, name: &[u8], revision: Option<&str>) -> Result<()> {
        let (path, oid) = match parse_change(header, name)? {
            Some(Change::File { path, oid }) => (path, oid),
            Some(Change::NonUtf8Path { oid }) => {
                let loc = Location {
                    source: self.source,
                    path: "<non-utf8-path>",
                    revision,
                    blob: Some(&oid),
                };
                return self.audit.skip(&loc, "Git path is not UTF-8");
            }
            None => return Ok(()),
        };
        if !self.seen.insert(seen_key(&oid, &path)) {
            return Ok(());
        }
        let loc = Location {
            source: self.source,
            path: &path,
            revision,
            blob: Some(&oid),
        };
        self.objects.scan(&oid, loc, self.audit)
    }
}

mod combined;
mod metadata;
pub(crate) mod process;
mod range;
pub(crate) use range::scan as scan_range;

pub fn scan<W: Write>(repo: &Path, staged: bool, audit: &mut Audit<W>) -> Result<()> {
    let label = repo.canonicalize()?.to_string_lossy().into_owned();
    scan_labeled(repo.into(), &label, staged, audit)
}

pub(crate) fn scan_remote<W: Write>(path: &Path, label: &str, audit: &mut Audit<W>) -> Result<()> {
    scan_labeled(Repository { path, remote: true }, label, false, audit)
}

fn scan_labeled<W: Write>(
    repo: Repository<'_>,
    label: &str,
    staged: bool,
    audit: &mut Audit<W>,
) -> Result<()> {
    let mut history = History {
        repo,
        source: label,
        objects: Objects::open(repo)?,
        seen: HashSet::new(),
        audit,
    };
    if staged {
        return history.changes(true);
    }
    metadata(
        repo,
        &["rev-parse", "--is-shallow-repository"],
        |mut reader| {
            let mut answer = String::new();
            reader.read_line(&mut answer)?;
            ensure!(
                answer.trim() == "false",
                "history requires a full local clone"
            );
            Ok(())
        },
    )?;
    history.changes(false)?;
    metadata::scan(repo, label, &["--all"], &mut *history.audit)?;
    annotate_report(repo, "HEAD", true, history.audit);
    Ok(())
}

/// What the text report adds for Git scans: presence in `rev` and the dates of the commits it names.
/// `whole_blobs` says the scan read every blob whole. A version missing from `rev` is only gone
/// when nothing was skipped or baselined: a skipped or baselined copy in `rev` was never recorded.
fn annotate_report<W: Write>(
    repo: Repository<'_>,
    rev: &str,
    whole_blobs: bool,
    audit: &mut Audit<W>,
) {
    let whole_blobs = audit.has_whole_blob_safety(whole_blobs);
    mark_presence(repo, rev, whole_blobs, audit);
    let Some(collector) = audit.state.report.as_mut() else {
        return;
    };
    let commits = collector.dated_commits();
    // Without dates the report still names the commits.
    if let Ok(dates) = commit_dates(repo, commits) {
        collector.set_dates(&dates);
    }
}

/// Commit dates for `commits` from a single Git process.
fn commit_dates(repo: Repository<'_>, commits: Vec<String>) -> Result<HashMap<String, String>> {
    let mut child = repo.spawn(
        &[
            "log",
            "--no-walk=unsorted",
            "--stdin",
            "--no-show-signature",
            "--format=%H %cs",
        ],
        Stdio::piped(),
    )?;
    let mut input = child.stdin.take().context("missing Git input")?;
    let output = child.stdout.take().context("missing Git output")?;
    // Written on its own thread so a full output pipe cannot block the input.
    let writer = std::thread::spawn(move || {
        commits
            .iter()
            .try_for_each(|commit| writeln!(input, "{commit}"))
    });
    let mut dates = HashMap::new();
    for line in BufReader::new(output).lines() {
        if let Some((commit, date)) = line?.split_once(' ') {
            dates.insert(commit.to_owned(), date.to_owned());
        }
    }
    let status = child.wait()?;
    let _ = writer.join();
    ensure!(status.success(), "Git log failed");
    Ok(dates)
}

/// For the text report: marks which credentials still have a file version in the tree of `rev`
/// and counts the submodules that tree holds but the scan cannot read. A tree that cannot be
/// read leaves presence `unknown` and never changes the exit code.
fn mark_presence<W: Write>(
    repo: Repository<'_>,
    rev: &str,
    whole_blobs: bool,
    audit: &mut Audit<W>,
) {
    let Some(collector) = audit.state.report.as_mut() else {
        return;
    };
    collector.index_versions();
    let mut submodules = 0u64;
    let read = metadata(
        repo,
        &["ls-tree", "-r", "-z", "--full-tree", rev, "--"],
        |reader| {
            for record in reader.split(0) {
                let record = record?;
                let tab = record
                    .iter()
                    .position(|&byte| byte == b'\t')
                    .context("invalid tree entry")?;
                let mut fields = str::from_utf8(&record[..tab])?.split(' ');
                let (mode, oid) = (fields.next(), fields.nth(1));
                if mode == Some("160000") {
                    submodules += 1;
                } else if let (Some(oid), Ok(path)) = (oid, str::from_utf8(&record[tab + 1..])) {
                    collector.mark_in_tree(path, oid);
                }
            }
            Ok(())
        },
    );
    collector.finish_presence(read.is_ok() && whole_blobs);
    if read.is_ok() {
        audit.note_not_read("submodule", submodules);
    }
}
