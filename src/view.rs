//! Reads one Basset SARIF report for `basset view`. Nothing is shown before the whole document is validated.

use std::fs::{self, File};
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::Deserialize;
use serde_json::{Deserializer, Map, Value};

pub(crate) mod project;

pub(crate) const MAX_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const MAX_RESULTS: usize = 1_000;
const SARIF_VERSION: &str = "2.1.0";
const DRIVER_NAME: &str = "Basset";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExecutionStatus {
    Complete,
    Incomplete,
    Unknown,
}

#[derive(Debug)]
pub(crate) struct Report {
    pub(crate) execution: ExecutionStatus,
    pub(crate) results: Vec<Value>,
}

pub(crate) fn run(path: &Path) -> Result<()> {
    ensure!(
        io_terminal(),
        "basset view requires an interactive terminal (stdin and stdout must be TTYs)"
    );
    let jq = find_tool("jq")?;
    let gum = find_tool("gum")?;
    let report = read_report(path)?;
    let projection = project::project_with_jq(&report, &jq)?;
    println!(
        "Scan: {} — {} occurrence(s)",
        execution_label(projection.execution),
        projection.occurrences.len()
    );
    if projection.occurrences.is_empty() {
        return Ok(());
    }

    let rows: Vec<String> = projection
        .occurrences
        .iter()
        .map(project::format_row)
        .collect();
    loop {
        let selected = run_gum_filter(&gum, &rows)?;
        let Some(selected) = selected else { break };
        let Some(occurrence) = rows
            .iter()
            .position(|row| row == &selected)
            .and_then(|index| projection.occurrences.get(index))
        else {
            bail!("gum filter returned an unknown selection");
        };
        run_gum_pager(&gum, &project::format_detail(occurrence))?;
    }
    Ok(())
}

fn execution_label(status: ExecutionStatus) -> &'static str {
    match status {
        ExecutionStatus::Complete => "Complete",
        ExecutionStatus::Incomplete => "Incomplete",
        ExecutionStatus::Unknown => "Unknown",
    }
}

fn io_terminal() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// Find only an executable addressed by an absolute PATH entry outside the current checkout.
fn find_tool(name: &str) -> Result<PathBuf> {
    let cwd = std::env::current_dir()
        .context("cannot determine current directory")?
        .canonicalize()?;
    let checkout = cwd
        .ancestors()
        .find(|path| path.join(".git").exists())
        .unwrap_or(&cwd);
    let path = std::env::var_os("PATH");
    let entries = path.as_deref().map(std::env::split_paths);
    for entry in entries.into_iter().flatten() {
        if !entry.is_absolute() {
            continue;
        }
        for candidate_name in tool_names(name) {
            let Ok(candidate) = entry.join(candidate_name).canonicalize() else {
                continue;
            };
            if candidate.starts_with(checkout) || !candidate.is_file() || !is_executable(&candidate)
            {
                continue;
            }
            return Ok(candidate);
        }
    }
    bail!(
        "{name} is required by basset view; install it and ensure it is on PATH outside the checkout"
    )
}

#[cfg(windows)]
fn tool_names(name: &str) -> Vec<String> {
    vec![format!("{name}.exe"), name.to_owned()]
}

#[cfg(not(windows))]
fn tool_names(name: &str) -> Vec<String> {
    vec![name.to_owned()]
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|metadata| metadata.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

fn run_gum_filter(gum: &Path, rows: &[String]) -> Result<Option<String>> {
    let mut child = Command::new(gum)
        .args([
            "filter",
            "--limit=1",
            "--placeholder=Search rules, locations, or verification state…",
        ])
        .env_remove("GUM_FILTER_INPUT_DELIMITER")
        .env_remove("GUM_FILTER_OUTPUT_DELIMITER")
        .env_remove("GUM_FILTER_HEADER")
        .env_remove("GUM_FILTER_VALUE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .context("cannot start gum filter")?;
    let input = rows.join("\n");
    let mut stdin = child
        .stdin
        .take()
        .context("gum filter stdin is unavailable")?;
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child
        .wait_with_output()
        .context("cannot read gum filter output")?;
    let _ = writer.join();
    if output.status.code() == Some(130) {
        return Ok(None);
    }
    ensure!(output.status.success(), "gum filter failed");
    let selected =
        String::from_utf8(output.stdout).context("gum filter returned non-text output")?;
    let selected = selected.trim_end_matches(['\r', '\n']);
    Ok((!selected.is_empty()).then(|| selected.to_owned()))
}

fn run_gum_pager(gum: &Path, detail: &str) -> Result<()> {
    let mut child = Command::new(gum)
        .args(["pager", "--soft-wrap"])
        .env_remove("GUM_PAGER_TIMEOUT")
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .context("cannot start gum pager")?;
    let mut stdin = child
        .stdin
        .take()
        .context("gum pager stdin is unavailable")?;
    let input = detail.to_owned();
    // Keyboard input comes from the terminal, so the content can be written on a separate thread.
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let status = child.wait().context("cannot wait for gum pager")?;
    let _ = writer.join();
    ensure!(status.success(), "gum pager failed");
    Ok(())
}

pub(crate) fn read_report(path: &Path) -> Result<Report> {
    parse_report(&read_artifact(path)?)
}

pub(crate) fn read_artifact(path: &Path) -> Result<Vec<u8>> {
    let file = open_regular_file(path)?;
    let mut bytes = Vec::new();
    // One byte past the limit is enough to tell an oversized file from one that fits exactly.
    file.take(MAX_ARTIFACT_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("cannot read {path:?}"))?;
    ensure!(
        bytes.len() as u64 <= MAX_ARTIFACT_BYTES,
        "artifact exceeds the 16 MiB limit"
    );
    Ok(bytes)
}

/// Opens a local regular file. The path check only skips obvious non-files; the handle check is the authority.
fn open_regular_file(path: &Path) -> Result<File> {
    reject_remote(path)?;
    let metadata = fs::metadata(path).with_context(|| format!("cannot read {path:?}"))?;
    ensure!(metadata.is_file(), "{path:?} is not a regular file");
    let file = open_without_blocking(path).with_context(|| format!("cannot read {path:?}"))?;
    let handle = file
        .metadata()
        .with_context(|| format!("cannot read {path:?}"))?;
    ensure!(handle.is_file(), "{path:?} is not a regular file");
    Ok(file)
}

/// O_NONBLOCK makes opening a FIFO return at once instead of waiting for a writer.
/// O_NOCTTY keeps an opened terminal from becoming the controlling terminal.
#[cfg(unix)]
fn open_without_blocking(path: &Path) -> std::io::Result<File> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;

    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
}

#[cfg(not(unix))]
fn open_without_blocking(path: &Path) -> std::io::Result<File> {
    File::open(path)
}

/// Rejects URLs and UNC-style paths (`\\`, `//`, mixed separators) before any filesystem access.
fn reject_remote(path: &Path) -> Result<()> {
    let text = path.to_string_lossy();
    ensure!(
        !is_remote(&text),
        "remote inputs are not supported; pass a local file"
    );
    Ok(())
}

fn is_remote(text: &str) -> bool {
    if text.find("://").is_some_and(|end| is_scheme(&text[..end])) {
        return true;
    }
    let normalized = text.replace('/', r"\");
    match normalized.strip_prefix(r"\\") {
        // `\\?\C:\...` is a local drive path with the extended-length prefix.
        Some(rest) => !rest.strip_prefix(r"?\").is_some_and(has_drive_letter),
        None => false,
    }
}

fn has_drive_letter(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Two characters minimum keeps Windows drive letters such as `C://` out of the check.
fn is_scheme(text: &str) -> bool {
    let mut chars = text.chars();
    text.len() >= 2
        && chars
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

pub(crate) fn parse_report(bytes: &[u8]) -> Result<Report> {
    let mut deserializer = Deserializer::from_slice(bytes);
    let document = Value::deserialize(&mut deserializer).map_err(json_error)?;
    deserializer.end().map_err(|_| {
        anyhow!("unexpected data after the JSON document; expected exactly one document")
    })?;
    into_report(document)
}

// Parser messages can quote report content, so only the position is kept.
fn json_error(error: serde_json::Error) -> anyhow::Error {
    if error.is_eof() {
        anyhow!("truncated or empty JSON document")
    } else {
        anyhow!(
            "invalid JSON at line {} column {}",
            error.line(),
            error.column()
        )
    }
}

fn into_report(document: Value) -> Result<Report> {
    let Value::Object(mut root) = document else {
        bail!("document is not a SARIF {SARIF_VERSION} log");
    };
    ensure!(
        root.get("version").and_then(Value::as_str) == Some(SARIF_VERSION),
        "document is not a SARIF {SARIF_VERSION} log"
    );
    let Some(Value::Array(runs)) = root.remove("runs") else {
        bail!("SARIF document has no runs array");
    };
    let [run] = <[Value; 1]>::try_from(runs)
        .map_err(|runs| anyhow!("expected exactly one SARIF run, found {}", runs.len()))?;
    let Value::Object(mut run) = run else {
        bail!("SARIF run is not an object");
    };
    let driver = run
        .get("tool")
        .and_then(|tool| tool.pointer("/driver/name"))
        .and_then(Value::as_str);
    ensure!(
        driver == Some(DRIVER_NAME),
        "SARIF run was not produced by Basset"
    );
    let Some(Value::Array(results)) = run.remove("results") else {
        bail!("SARIF run has no results array");
    };
    ensure!(
        results.len() <= MAX_RESULTS,
        "artifact has more than {MAX_RESULTS} results"
    );
    for (index, result) in results.iter().enumerate() {
        validate_result(result)
            .with_context(|| format!("result {} is not a Basset occurrence", index + 1))?;
    }
    Ok(Report {
        execution: execution_status(&run),
        results,
    })
}

/// Checks only the fields the viewer reads. Unknown properties are ignored, not shown.
fn validate_result(result: &Value) -> Result<()> {
    let result = result.as_object().context("occurrence is not an object")?;
    let rule_id = result.get("ruleId").and_then(Value::as_str);
    ensure!(
        rule_id.is_some_and(|id| !id.is_empty()),
        "ruleId must be a non-empty string"
    );
    let locations = result
        .get("locations")
        .and_then(Value::as_array)
        .context("locations must be an array")?;
    // One location per occurrence keeps every recorded location visible; a second one would be dropped.
    let [location] = locations.as_slice() else {
        bail!("expected exactly one location, found {}", locations.len());
    };
    match (
        location.get("physicalLocation"),
        location.get("logicalLocations"),
    ) {
        (Some(physical), None) => ensure!(
            physical
                .pointer("/artifactLocation/uri")
                .is_some_and(Value::is_string),
            "physicalLocation needs artifactLocation.uri"
        ),
        (None, Some(logical)) => {
            let entries = logical.as_array().map(Vec::as_slice).unwrap_or_default();
            ensure!(
                matches!(entries, [entry] if entry.get("fullyQualifiedName").is_some_and(Value::is_string)),
                "logicalLocations needs one entry with fullyQualifiedName"
            );
        }
        _ => bail!("location needs exactly one of physicalLocation or logicalLocations"),
    }
    if let Some(properties) = result.get("properties") {
        ensure!(properties.is_object(), "properties must be an object");
    }
    Ok(())
}

fn execution_status(run: &Map<String, Value>) -> ExecutionStatus {
    match run
        .get("invocations")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
    {
        Some([invocation]) => match invocation
            .get("executionSuccessful")
            .and_then(Value::as_bool)
        {
            Some(true) => ExecutionStatus::Complete,
            Some(false) => ExecutionStatus::Incomplete,
            None => ExecutionStatus::Unknown,
        },
        _ => ExecutionStatus::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, DirBuilder, File, OpenOptions};
    use std::io::{ErrorKind, Write};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use serde_json::{Value, json};

    use super::{
        ExecutionStatus, MAX_ARTIFACT_BYTES, MAX_RESULTS, open_regular_file, parse_report,
        read_report, reject_remote, run_gum_filter, run_gum_pager,
    };

    /// A private directory under the temp directory. It is created atomically and removed with its contents.
    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new() -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            for attempt in 0..100u32 {
                let path = std::env::temp_dir().join(format!(
                    "basset-view-{}-{nanos}-{attempt}",
                    std::process::id()
                ));
                match new_private_dir(&path) {
                    Ok(()) => return Self(path),
                    // An existing name, even a symlink, is never reused: the create call does not follow it.
                    Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("create scratch directory: {error}"),
                }
            }
            panic!("no free scratch directory name");
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            create_new(&path)
                .expect("create scratch file")
                .write_all(bytes)
                .expect("write scratch file");
            path
        }

        #[cfg(unix)]
        fn executable(&self, name: &str, script: &str) -> PathBuf {
            use std::os::unix::fs::PermissionsExt;

            let path = self.file(name, script.as_bytes());
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("make script executable");
            path
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn new_private_dir(path: &Path) -> std::io::Result<()> {
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(path)
    }

    /// Fails when the name exists, including as a symlink, so fixtures never write through one.
    fn create_new(path: &Path) -> std::io::Result<File> {
        OpenOptions::new().write(true).create_new(true).open(path)
    }

    fn result(rule: &str, index: usize) -> Value {
        json!({
            "ruleId": rule,
            "level": "warning",
            "message": { "text": "Potential secret detected." },
            "locations": [{ "physicalLocation": {
                "artifactLocation": { "uri": format!("dir/a{index}.txt"), "uriBaseId": "%SRCROOT%" },
                "region": { "startLine": 1, "startColumn": 1 }
            } }],
            "partialFingerprints": { "primaryLocationLineHash": "sha256:00" },
            "properties": { "commit": null }
        })
    }

    fn run(results: Value) -> Value {
        json!({
            "tool": { "driver": { "name": "Basset", "version": "1.0.2", "rules": [] } },
            "originalUriBaseIds": { "%SRCROOT%": { "uri": "file:///repo/" } },
            "results": results
        })
    }

    fn sarif(runs: Value) -> Value {
        json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": runs
        })
    }

    fn valid_document() -> Value {
        let mut run = run(json!([result("aws-key", 1)]));
        run["invocations"] = json!([{ "executionSuccessful": true }]);
        sarif(json!([run]))
    }

    fn bytes_of(document: &Value) -> Vec<u8> {
        serde_json::to_vec(document).expect("serialize fixture")
    }

    fn rejection(document: &Value) -> String {
        format!(
            "{:#}",
            parse_report(&bytes_of(document)).expect_err("document must be rejected")
        )
    }

    fn at<'a>(document: &'a mut Value, pointer: &str) -> &'a mut Value {
        document.pointer_mut(pointer).expect("fixture pointer")
    }

    #[test]
    fn complete_and_incomplete_runs_keep_every_result_in_order() {
        let found = vec![result("github-pat", 1), result("aws-key", 2)];
        let mut complete = sarif(json!([run(json!(found))]));
        complete["runs"][0]["invocations"] = json!([{ "executionSuccessful": true }]);
        let report = parse_report(&bytes_of(&complete)).expect("complete report");
        assert_eq!(report.execution, ExecutionStatus::Complete);
        assert_eq!(report.results, found);

        let mut partial = sarif(json!([run(json!(found))]));
        partial["runs"][0]["invocations"] = json!([{ "executionSuccessful": false }]);
        let report = parse_report(&bytes_of(&partial)).expect("partial report");
        assert_eq!(report.execution, ExecutionStatus::Incomplete);
        assert_eq!(report.results, found);
    }

    #[test]
    fn zero_results_are_labelled_by_status_and_never_read_as_clean() {
        let statuses = [
            (
                Some(json!([{ "executionSuccessful": true }])),
                ExecutionStatus::Complete,
            ),
            (
                Some(json!([{ "executionSuccessful": false }])),
                ExecutionStatus::Incomplete,
            ),
            (None, ExecutionStatus::Unknown),
        ];
        for (invocations, expected) in statuses {
            let mut run = run(json!([]));
            if let Some(invocations) = invocations {
                run["invocations"] = invocations;
            }
            let report = parse_report(&bytes_of(&sarif(json!([run])))).expect("empty report");
            assert_eq!(report.execution, expected);
            assert!(report.results.is_empty());
        }
    }

    #[test]
    fn absent_ambiguous_or_non_boolean_execution_metadata_is_unknown() {
        let cases = [
            json!([]),
            json!([{ "executionSuccessful": true }, { "executionSuccessful": false }]),
            json!([{ "executionSuccessful": "true" }]),
            json!([{ "exitCode": 0 }]),
            json!({ "executionSuccessful": true }),
        ];
        for invocations in cases {
            let mut run = run(json!([result("aws-key", 1)]));
            run["invocations"] = invocations.clone();
            let report =
                parse_report(&bytes_of(&sarif(json!([run])))).expect("report with unknown status");
            assert_eq!(report.execution, ExecutionStatus::Unknown, "{invocations}");
            assert_eq!(report.results.len(), 1);
        }
    }

    #[cfg(unix)]
    #[test]
    fn gum_tools_receive_only_sanitized_rows_and_projected_detail() {
        let scratch = ScratchDir::new();
        let filter = scratch.executable(
            "gum-filter",
            "#!/bin/sh\n[ \"$1\" = filter ] || exit 20\nIFS= read -r first || exit 21\nIFS= read -r second || [ -n \"$second\" ] || exit 22\n[ \"$first\" = '0001 [Not verified] aws-key — config/a.env:1:1' ] || exit 23\n[ \"$second\" = '0002 [Not verified] aws-key — config/a.env:1:1' ] || exit 24\nprintf '%s\\n' \"$second\"\n",
        );
        let rows = [
            "0001 [Not verified] aws-key — config/a.env:1:1".to_owned(),
            "0002 [Not verified] aws-key — config/a.env:1:1".to_owned(),
        ];
        assert_eq!(
            run_gum_filter(&filter, &rows).expect("filter selection"),
            Some(rows[1].clone())
        );

        let pager = scratch.executable(
            "gum-pager",
            "#!/bin/sh\n[ \"$1\" = pager ] || exit 25\n[ \"$2\" = --soft-wrap ] || exit 26\n[ \"$#\" -eq 2 ] || exit 27\ncat > \"$0.out\"\n",
        );
        let detail = "Rule: aws-key\nLocation: message:7\nCommit: deadbeef";
        run_gum_pager(&pager, detail).expect("pager runs");
        let received =
            fs::read_to_string(scratch.path().join("gum-pager.out")).expect("pager output");
        assert_eq!(received, detail, "detail must arrive on stdin, not argv");
    }

    #[cfg(unix)]
    #[test]
    fn gum_cancel_is_normal_and_child_failures_are_reported() {
        let scratch = ScratchDir::new();
        let cancel = scratch.executable("gum-cancel", "#!/bin/sh\nexit 130\n");
        assert_eq!(
            run_gum_filter(&cancel, &["safe row".to_owned()]).expect("cancel"),
            None
        );

        let fail = scratch.executable("gum-fail", "#!/bin/sh\nexit 9\n");
        assert!(run_gum_filter(&fail, &["safe row".to_owned()]).is_err());
        assert!(run_gum_pager(&fail, "safe detail").is_err());
    }

    #[test]
    fn directories_are_rejected_without_reading_them() {
        let scratch = ScratchDir::new();
        let error = format!(
            "{:#}",
            read_report(scratch.path()).expect_err("directory must be rejected")
        );
        assert!(error.contains("regular file"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn fifo_is_rejected_without_waiting_for_a_writer() {
        let scratch = ScratchDir::new();
        let fifo = scratch.path().join("fifo");
        let status = Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(status.success());

        let (sender, receiver) = mpsc::channel();
        let path = fifo.clone();
        thread::spawn(move || {
            let outcome = read_report(&path).err().map(|error| format!("{error:#}"));
            let _ = sender.send(outcome);
        });
        let outcome = receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("reading a FIFO must not block waiting for a writer");
        let error = outcome.expect("FIFO must be rejected");
        assert!(error.contains("regular file"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn artifact_descriptor_is_nonblocking_and_regular() {
        use std::os::unix::io::AsRawFd;

        let scratch = ScratchDir::new();
        let path = scratch.file("nonblocking.sarif", &bytes_of(&valid_document()));
        let file = open_regular_file(&path).expect("regular file opens");
        // SAFETY: the descriptor is owned by `file`, which stays alive for the whole call.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0, "F_GETFL failed");
        assert_ne!(
            flags & libc::O_NONBLOCK,
            0,
            "artifact descriptor must be O_NONBLOCK"
        );
        assert!(file.metadata().expect("handle metadata").is_file());
    }

    #[test]
    fn unc_and_remote_paths_are_rejected_on_every_platform() {
        let inputs = [
            r"\\server\share\basset.sarif",
            "//server/share/basset.sarif",
            r"\/server\share/basset.sarif",
            r"/\server/share/basset.sarif",
            r"\\?\UNC\server\share\basset.sarif",
            "//?/UNC/server/share/basset.sarif",
            r"\\.\pipe\basset",
            "//./COM1",
            "https://example.test/basset.sarif",
            "file:///tmp/basset.sarif",
            "ssh://host/basset.sarif",
        ];
        for input in inputs {
            assert!(
                reject_remote(Path::new(input)).is_err(),
                "{input} was accepted"
            );
        }
    }

    #[test]
    fn local_drive_and_relative_paths_are_not_rejected() {
        let inputs = [
            r"C:\basset.sarif",
            "C:/basset.sarif",
            "C://basset.sarif",
            r"\\?\C:\basset.sarif",
            "//?/c:/basset.sarif",
            "/tmp/basset.sarif",
            "relative/basset.sarif",
        ];
        for input in inputs {
            assert!(
                reject_remote(Path::new(input)).is_ok(),
                "{input} was rejected"
            );
        }
    }

    #[test]
    fn remote_inputs_fail_before_any_filesystem_access() {
        for input in [
            "//server/share/basset.sarif",
            "https://example.test/basset.sarif",
        ] {
            let error = format!(
                "{:#}",
                read_report(Path::new(input)).expect_err("remote input must be rejected")
            );
            assert!(error.contains("local file"), "{input}: {error}");
            assert!(
                !error.contains("cannot read"),
                "{input} reached the filesystem: {error}"
            );
        }
    }

    #[test]
    fn missing_input_error_escapes_the_path_it_names() {
        let path = std::env::temp_dir().join("basset-view-missing\n\u{202e}.sarif");
        let error = format!(
            "{:#}",
            read_report(&path).expect_err("missing file must be rejected")
        );
        assert!(!error.contains('\n'), "{error:?}");
        assert!(!error.contains('\u{202e}'), "{error:?}");
        assert!(error.contains("\\n"), "{error:?}");
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_artifact_is_a_sanitized_error() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = ScratchDir::new();
        let file = scratch.file("unreadable.sarif", &bytes_of(&valid_document()));
        fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).expect("chmod scratch file");
        if File::open(&file).is_ok() {
            // Privileged users read files whatever the mode bits say; there is nothing to refuse.
            return;
        }
        let error = format!(
            "{:#}",
            read_report(&file).expect_err("unreadable file must be rejected")
        );
        assert!(error.contains("cannot read"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn scratch_directory_is_private_and_not_a_symlink() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = ScratchDir::new();
        let metadata = fs::symlink_metadata(scratch.path()).expect("scratch metadata");
        assert!(metadata.is_dir());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn fixtures_are_never_created_through_preexisting_symlinks() {
        let scratch = ScratchDir::new();
        let target = scratch.path().join("target.sarif");
        let link = scratch.path().join("link.sarif");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");
        assert!(
            create_new(&link).is_err(),
            "fixture must not follow an existing symlink"
        );
        assert!(!target.exists(), "symlink target must stay untouched");
    }

    #[test]
    fn byte_limit_accepts_exactly_16_mib_and_rejects_one_more_byte() {
        assert_eq!(MAX_ARTIFACT_BYTES, 16 * 1024 * 1024);
        let scratch = ScratchDir::new();
        let mut exact = bytes_of(&valid_document());
        exact.resize(MAX_ARTIFACT_BYTES as usize, b' ');
        let file = scratch.file("exact-limit.sarif", &exact);
        let report = read_report(&file).expect("16 MiB artifact is within the limit");
        assert_eq!(report.results.len(), 1);

        let mut over = exact;
        over.push(b' ');
        let file = scratch.file("over-limit.sarif", &over);
        let error = format!(
            "{:#}",
            read_report(&file).expect_err("16 MiB + 1 byte must be rejected")
        );
        assert!(error.contains("16 MiB"), "{error}");
    }

    fn results_fixture(count: usize) -> Vec<Value> {
        (1..=count).map(|index| result("aws-key", index)).collect()
    }

    #[test]
    fn result_limit_accepts_exactly_1000_results_and_rejects_1001() {
        assert_eq!(MAX_RESULTS, 1_000);
        let mut run_1000 = run(json!(results_fixture(1_000)));
        run_1000["invocations"] = json!([{ "executionSuccessful": true }]);
        let report = parse_report(&bytes_of(&sarif(json!([run_1000]))))
            .expect("1000 results are within the limit");
        assert_eq!(report.results.len(), 1_000);
        assert_eq!(report.results.last(), Some(&result("aws-key", 1_000)));

        let mut run_1001 = run(json!(results_fixture(1_001)));
        run_1001["invocations"] = json!([{ "executionSuccessful": true }]);
        let error = rejection(&sarif(json!([run_1001])));
        assert!(error.contains("1000 results"), "{error}");
    }

    #[test]
    fn malformed_truncated_concatenated_and_jsonl_inputs_are_rejected() {
        let valid = bytes_of(&valid_document());
        let truncated = valid[..valid.len() / 2].to_vec();
        let concatenated = [valid.clone(), valid.clone()].concat();
        let jsonl = [valid.clone(), b"\n".to_vec(), valid.clone(), b"\n".to_vec()].concat();
        let cases = [
            ("malformed", b"{\"version\":".to_vec()),
            ("truncated", truncated),
            ("concatenated", concatenated),
            ("jsonl", jsonl),
            ("empty", Vec::new()),
        ];
        for (label, input) in cases {
            assert!(parse_report(&input).is_err(), "{label} was accepted");
        }
    }

    #[test]
    fn single_document_may_be_followed_by_whitespace() {
        let mut input = bytes_of(&valid_document());
        input.extend_from_slice(b"\n\r\n  ");
        assert_eq!(
            parse_report(&input)
                .expect("whitespace is allowed")
                .results
                .len(),
            1
        );
    }

    #[test]
    fn nesting_beyond_the_parser_depth_is_rejected_without_recursing_unbounded() {
        let deep = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
        assert!(parse_report(deep.as_bytes()).is_err());
    }

    #[test]
    fn wrong_version_driver_or_run_count_is_rejected() {
        let mut version = valid_document();
        version["version"] = json!("2.0.0");
        assert!(rejection(&version).contains("2.1.0"));

        let mut missing_version = valid_document();
        missing_version
            .as_object_mut()
            .expect("object")
            .remove("version");
        assert!(rejection(&missing_version).contains("2.1.0"));

        let mut other_driver = valid_document();
        other_driver["runs"][0]["tool"]["driver"]["name"] = json!("Semgrep");
        assert!(rejection(&other_driver).contains("Basset"));

        let mut missing_driver = valid_document();
        missing_driver["runs"][0]["tool"]
            .as_object_mut()
            .expect("tool")
            .remove("driver");
        assert!(rejection(&missing_driver).contains("Basset"));

        let mut two_runs = valid_document();
        let run_copy = two_runs["runs"][0].clone();
        two_runs["runs"]
            .as_array_mut()
            .expect("runs")
            .push(run_copy);
        assert!(rejection(&two_runs).contains("exactly one"));

        let mut no_runs = valid_document();
        no_runs["runs"] = json!([]);
        assert!(rejection(&no_runs).contains("exactly one"));
    }

    #[test]
    fn missing_or_bad_results_are_rejected() {
        let mut missing = valid_document();
        missing["runs"][0]
            .as_object_mut()
            .expect("run")
            .remove("results");
        assert!(rejection(&missing).contains("results"));

        let mut not_array = valid_document();
        not_array["runs"][0]["results"] = json!({});
        assert!(rejection(&not_array).contains("results"));

        let mut bad_last = valid_document();
        let mut results = results_fixture(2);
        results.push(json!("not an occurrence"));
        bad_last["runs"][0]["results"] = json!(results);
        assert!(rejection(&bad_last).contains("result 3"));

        let mut missing_rule = valid_document();
        at(&mut missing_rule, "/runs/0/results/0")
            .as_object_mut()
            .expect("result")
            .remove("ruleId");
        assert!(rejection(&missing_rule).contains("result 1"));

        let mut empty_rule = valid_document();
        *at(&mut empty_rule, "/runs/0/results/0/ruleId") = json!("");
        assert!(rejection(&empty_rule).contains("result 1"));

        let mut numeric_rule = valid_document();
        *at(&mut numeric_rule, "/runs/0/results/0/ruleId") = json!(7);
        assert!(rejection(&numeric_rule).contains("result 1"));

        let mut no_locations = valid_document();
        *at(&mut no_locations, "/runs/0/results/0/locations") = json!([]);
        assert!(rejection(&no_locations).contains("result 1"));

        let mut two_locations = valid_document();
        let location = at(&mut two_locations, "/runs/0/results/0/locations/0").clone();
        at(&mut two_locations, "/runs/0/results/0/locations")
            .as_array_mut()
            .expect("locations")
            .push(location);
        assert!(rejection(&two_locations).contains("exactly one location"));

        let mut neither = valid_document();
        *at(&mut neither, "/runs/0/results/0/locations/0") = json!({ "message": {} });
        assert!(rejection(&neither).contains("result 1"));

        let mut both = valid_document();
        let location = at(&mut both, "/runs/0/results/0/locations/0");
        location["logicalLocations"] = json!([{ "fullyQualifiedName": "x", "kind": "member" }]);
        assert!(rejection(&both).contains("result 1"));

        let mut no_uri = valid_document();
        at(
            &mut no_uri,
            "/runs/0/results/0/locations/0/physicalLocation/artifactLocation",
        )
        .as_object_mut()
        .expect("artifact location")
        .remove("uri");
        assert!(rejection(&no_uri).contains("result 1"));

        let mut bad_properties = valid_document();
        *at(&mut bad_properties, "/runs/0/results/0/properties") = json!("text");
        assert!(rejection(&bad_properties).contains("result 1"));
    }

    #[test]
    fn logical_location_is_accepted_for_commit_metadata() {
        let mut document = valid_document();
        let location = at(&mut document, "/runs/0/results/0/locations/0");
        *location = json!({ "logicalLocations": [{
            "name": "message",
            "fullyQualifiedName": "0123456789abcdef0123456789abcdef01234567:message",
            "kind": "member"
        }] });
        let report = parse_report(&bytes_of(&document)).expect("logical location is valid");
        assert_eq!(report.results.len(), 1);
    }

    #[test]
    fn parser_and_validation_errors_never_echo_report_content() {
        const SENTINEL: &str = "BASSET-SENTINEL-7f3a";
        let inputs = [
            format!(r#"{{"version":"{SENTINEL}","runs":[]}}"#),
            format!(
                r#"{{"version":"2.1.0","runs":[{{"tool":{{"driver":{{"name":"{SENTINEL}"}}}},"results":[]}}]}}"#
            ),
            format!(
                r#"{{"version":"2.1.0","runs":[{{"tool":{{"driver":{{"name":"Basset"}}}},"results":["{SENTINEL}" 1]}}]}}"#
            ),
            format!(
                r#"{{"version":"2.1.0","runs":[{{"tool":{{"driver":{{"name":"Basset"}}}},"results":{{"x":"{SENTINEL}"}}}}]}}"#
            ),
            format!(
                r#"{{"version":"2.1.0","runs":[{{"tool":{{"driver":{{"name":"Basset"}}}},"results":[{{"ruleId":5,"message":{{"text":"{SENTINEL}"}}}}]}}]}}"#
            ),
            format!(
                r#"{{"version":"2.1.0","runs":[{{"tool":{{"driver":{{"name":"Basset"}}}},"results":[]}}]}} {SENTINEL}"#
            ),
        ];
        for input in inputs {
            let error = format!(
                "{:#}",
                parse_report(input.as_bytes()).expect_err("input must be rejected")
            );
            assert!(!error.contains(SENTINEL), "{error}");
        }
    }
}
