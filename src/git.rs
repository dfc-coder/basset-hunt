use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::ops::RangeInclusive;
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::str;

use anyhow::{Context, Result, ensure};

use crate::{Audit, Location};

pub(crate) fn git(repo: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo).args(["--no-pager", "--no-replace-objects"])
        .env("GIT_LITERAL_PATHSPECS", "1")
        .args(["-c", "core.fsmonitor=false", "-c", "log.showSignature=false"])
        .env_remove("BASSET_HMAC_KEY").env_remove("CREDCHECK_HMAC_KEY")
        .env("GIT_ALLOW_PROTOCOL", "").env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0").env("GIT_OPTIONAL_LOCKS", "0")
        .stderr(Stdio::null()).stdin(Stdio::null()).stdout(Stdio::piped());
    cmd
}

fn metadata<T>(repo: &Path, args: &[&str], consume: impl FnOnce(BufReader<ChildStdout>) -> Result<T>) -> Result<T> {
    let mut child = git(repo).args(args).spawn().context("starting Git")?;
    let reader = BufReader::new(child.stdout.take().context("missing Git stdout")?);
    let result = consume(reader);
    if result.is_err() { let _ = child.kill(); }
    let status = child.wait()?;
    let value = result?;
    ensure!(status.success(), "Git {} failed", args[0]);
    Ok(value)
}

struct Objects {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Objects {
    fn open(repo: &Path) -> Result<Self> {
        let mut child = git(repo).args(["cat-file", "--batch-command"]).stdin(Stdio::piped()).spawn()?;
        let input = child.stdin.take().context("missing object input")?;
        let output = BufReader::new(child.stdout.take().context("missing object output")?);
        Ok(Self { child, input, output })
    }

    fn query(&mut self, action: &str, oid: &str) -> Result<u64> {
        writeln!(self.input, "{action} {oid}")?;
        self.input.flush()?;
        let mut header = String::new();
        self.output.read_line(&mut header)?;
        let mut fields = header.split_whitespace();
        ensure!(fields.next() == Some(oid) && fields.next() == Some("blob"), "missing local Git blob");
        Ok(fields.next().context("missing blob size")?.parse()?)
    }

    fn scan<W: Write>(&mut self, oid: &str, loc: Location<'_>, audit: &mut Audit<W>) -> Result<()> {
        let size = self.query("info", oid)?;
        if size > audit.limit { return audit.skip(&loc, "Git blob exceeds --max-bytes"); }
        ensure!(self.query("contents", oid)? == size, "inconsistent Git blob size");
        let mut bytes = vec![0; usize::try_from(size)?];
        self.output.read_exact(&mut bytes)?;
        let mut newline = [0u8];
        self.output.read_exact(&mut newline)?;
        ensure!(newline == [b'\n'], "invalid Git object framing");
        audit.document(loc, &bytes)
    }

    fn scan_added<W: Write>(&mut self, oid: &str, loc: Location<'_>, added: &[RangeInclusive<usize>], audit: &mut Audit<W>) -> Result<()> {
        let size = self.query("info", oid)?;
        if size > audit.limit { return audit.skip(&loc, "Git blob exceeds --max-bytes"); }
        ensure!(self.query("contents", oid)? == size, "inconsistent Git object size");
        let mut bytes = vec![0; usize::try_from(size)?];
        self.output.read_exact(&mut bytes)?;
        let mut newline = [0u8];
        self.output.read_exact(&mut newline)?;
        ensure!(newline == [b'\n'], "invalid Git object framing");
        if bytes.contains(&0) { return audit.skip(&loc, "binary Git blob has no line map"); }
        audit.document_added_lines(loc, &bytes, added)
    }
}

impl Drop for Objects {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn is_oid(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|c| c.is_ascii_hexdigit())
}

struct History<'a, W> {
    repo: &'a Path,
    source: &'a str,
    objects: Objects,
    seen: HashSet<(String, String)>,
    audit: &'a mut Audit<W>,
}

const RAW_FLAGS: [&str; 9] = ["--raw", "-z", "--no-abbrev", "--no-renames", "--no-relative",
    "--no-ext-diff", "--no-textconv", "--ignore-submodules=all", "--root"];
const COMMIT_MARK: u8 = 1;

impl<W: Write> History<'_, W> {
    /// Scans the index (`staged`) or every commit reachable from any ref, in one Git process.
    fn changes(&mut self, staged: bool) -> Result<()> {
        let mut args = vec!["diff", "--cached"];
        if !staged {
            args = vec!["log", "--all", "--reverse", "--topo-order", "-m", "--format=%x01%H",
                "--no-show-signature", "--no-color"];
        }
        args.extend(RAW_FLAGS);
        args.push("--");
        metadata(self.repo, &args, |reader| {
            let mut fields = reader.split(0);
            let mut revision: Option<String> = None;
            while let Some(header) = fields.next() {
                let header = header?;
                let header = header.strip_prefix(b"\n").unwrap_or(&header);
                if header.is_empty() { continue; }
                if let Some(oid) = header.strip_prefix(&[COMMIT_MARK]) {
                    let oid = str::from_utf8(oid)?;
                    ensure!(is_oid(oid), "invalid commit ID");
                    revision = Some(oid.to_owned());
                    continue;
                }
                ensure!(staged || revision.is_some(), "missing Git commit ID");
                let name = fields.next().context("missing Git path")??;
                self.change(str::from_utf8(header)?, &name, revision.as_deref())?;
            }
            Ok(())
        })
    }

    fn change(&mut self, header: &str, name: &[u8], revision: Option<&str>) -> Result<()> {
        let parts: Vec<_> = header.split_whitespace().collect();
        ensure!(parts.len() == 5 && parts[0].starts_with(':'), "invalid Git change header");
        ensure!(parts[4] != "U", "unmerged Git index");
        if !matches!(parts[1], "100644" | "100755") { return Ok(()); }
        let oid = parts[3];
        ensure!(is_oid(oid), "invalid blob ID");
        let path = str::from_utf8(name).context("Git path is not UTF-8")?;
        if !self.seen.insert((oid.to_owned(), path.to_owned())) { return Ok(()); }
        let loc = Location { source: self.source, path, revision, blob: Some(oid) };
        self.objects.scan(oid, loc, self.audit)
    }
}

mod combined;
mod metadata;
mod range;
pub(crate) use range::scan as scan_range;

pub fn scan<W: Write>(repo: &Path, staged: bool, audit: &mut Audit<W>) -> Result<()> {
    let label = repo.canonicalize()?.to_string_lossy().into_owned();
    let mut history = History { repo, source: &label, objects: Objects::open(repo)?, seen: HashSet::new(), audit };
    if staged { return history.changes(true); }
    metadata(repo, &["rev-parse", "--is-shallow-repository"], |mut reader| {
        let mut answer = String::new();
        reader.read_line(&mut answer)?;
        ensure!(answer.trim() == "false", "history requires a full local clone");
        Ok(())
    })?;
    history.changes(false)?;
    metadata::scan(repo, &label, &["--all"], &mut *history.audit)?;
    annotate_report(repo, "HEAD", true, history.audit);
    Ok(())
}

/// What the text report adds for Git scans: presence in `rev` and the dates of the commits it names.
/// `whole_blobs` says the scan read every blob whole. A version missing from `rev` is only gone
/// when nothing was skipped or baselined: a skipped or baselined copy in `rev` was never recorded.
fn annotate_report<W: Write>(repo: &Path, rev: &str, whole_blobs: bool, audit: &mut Audit<W>) {
    let whole_blobs = whole_blobs && audit.incomplete == 0 && audit.baselined == 0;
    mark_presence(repo, rev, whole_blobs, audit);
    let Some(collector) = audit.report.as_mut() else { return };
    let commits = collector.dated_commits();
    // Without dates the report still names the commits.
    if let Ok(dates) = commit_dates(repo, commits) {
        collector.set_dates(&dates);
    }
}

/// Commit dates for `commits` from a single Git process.
fn commit_dates(repo: &Path, commits: Vec<String>) -> Result<HashMap<String, String>> {
    let mut child = git(repo)
        .args(["log", "--no-walk=unsorted", "--stdin", "--no-show-signature", "--format=%H %cs"])
        .stdin(Stdio::piped()).spawn().context("starting Git")?;
    let mut input = child.stdin.take().context("missing Git input")?;
    let output = child.stdout.take().context("missing Git output")?;
    // Written on its own thread so a full output pipe cannot block the input.
    let writer = std::thread::spawn(move || {
        commits.iter().try_for_each(|commit| writeln!(input, "{commit}"))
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
fn mark_presence<W: Write>(repo: &Path, rev: &str, whole_blobs: bool, audit: &mut Audit<W>) {
    let Some(collector) = audit.report.as_mut() else { return };
    collector.index_versions();
    let mut submodules = 0u64;
    let read = metadata(repo, &["ls-tree", "-r", "-z", "--full-tree", rev, "--"], |reader| {
        for record in reader.split(0) {
            let record = record?;
            let tab = record.iter().position(|&byte| byte == b'\t').context("invalid tree entry")?;
            let mut fields = str::from_utf8(&record[..tab])?.split(' ');
            let (mode, oid) = (fields.next(), fields.nth(1));
            if mode == Some("160000") {
                submodules += 1;
            } else if let (Some(oid), Ok(path)) = (oid, str::from_utf8(&record[tab + 1..])) {
                collector.mark_in_tree(path, oid);
            }
        }
        Ok(())
    });
    collector.finish_presence(read.is_ok() && whole_blobs);
    if read.is_ok() {
        audit.note_not_read("submodule", submodules);
    }
}
