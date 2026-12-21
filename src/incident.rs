use std::fs::{self, OpenOptions};
use std::path::Path;

use anyhow::{Context, Result, anyhow, ensure};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::detect::{Confidence, Detector};
use crate::{evidence, sarif, view};

fn screened(detector: &Detector, text: &str) -> Result<()> {
    ensure!(
        detector.scan("", text.as_bytes())?.is_empty(),
        "incident text contains a credential"
    );
    Ok(())
}

fn check_status(status: &str) -> Result<()> {
    ensure!(
        matches!(status, "open" | "in_progress" | "resolved"),
        "invalid incident status"
    );
    Ok(())
}

const SCHEMA_VERSION: i64 = 2;

/// Brings the database up to `SCHEMA_VERSION`, keeping every row and history entry.
fn migrate(connection: &mut Connection) -> Result<()> {
    // Immediate, and the version read again inside it, so two processes cannot both migrate.
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = transaction.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version < 1 {
        transaction.execute_batch(
            "CREATE TABLE incidents (
                id INTEGER PRIMARY KEY,
                key TEXT UNIQUE NOT NULL,
                rule TEXT NOT NULL,
                location TEXT NOT NULL,
                line INTEGER,
                column INTEGER,
                commit_oid TEXT,
                field TEXT,
                status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'resolved')),
                owner TEXT,
                notes TEXT,
                first_seen INTEGER NOT NULL,
                last_seen INTEGER NOT NULL
            );
            CREATE TABLE history (
                id INTEGER PRIMARY KEY,
                incident_id INTEGER NOT NULL REFERENCES incidents(id),
                at INTEGER NOT NULL,
                field TEXT NOT NULL,
                old TEXT,
                new TEXT
            );",
        )?;
    }
    if version < 2 {
        // Import times are renamed so they cannot be mistaken for the new detection times.
        transaction.execute_batch(
            "ALTER TABLE incidents RENAME COLUMN first_seen TO first_imported;
             ALTER TABLE incidents RENAME COLUMN last_seen TO last_imported;
             ALTER TABLE incidents ADD COLUMN origin TEXT;
             ALTER TABLE incidents ADD COLUMN identity TEXT;
             ALTER TABLE incidents ADD COLUMN first_detected INTEGER;
             ALTER TABLE incidents ADD COLUMN last_detected INTEGER;",
        )?;
    }
    transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    transaction.commit()?;
    Ok(())
}

fn database(path: &Path, create: bool) -> Result<Connection> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => ensure!(
            metadata.file_type().is_file(),
            "database must be a regular file"
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !create => {
            return Err(error).with_context(|| format!("database {path:?} does not exist"));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            options
                .open(path)
                .with_context(|| format!("cannot create database {path:?}"))?;
        }
        Err(error) => {
            return Err(error).with_context(|| format!("cannot inspect database {path:?}"));
        }
    }
    let mut connection =
        Connection::open(path).with_context(|| format!("cannot open database {path:?}"))?;
    connection.busy_timeout(std::time::Duration::from_secs(5))?;
    connection.pragma_update(None, "foreign_keys", "ON")?;
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    ensure!(
        version <= SCHEMA_VERSION,
        "database schema version {version} is newer than supported"
    );
    if version < SCHEMA_VERSION {
        migrate(&mut connection)?;
    }
    Ok(connection)
}

fn string_at<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer).and_then(Value::as_str)
}

fn valid_token(text: &str, max: usize) -> bool {
    !text.is_empty()
        && text.len() <= max
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn optional_string(value: &Value, pointer: &str) -> Option<String> {
    string_at(value, pointer).map(str::to_owned)
}

fn sqlite_int(value: Option<u64>) -> Result<Option<i64>> {
    value
        .map(i64::try_from)
        .transpose()
        .context("number exceeds SQLite integer range")
}

fn location(result: &Value) -> String {
    let loc = &result["locations"][0];
    string_at(loc, "/physicalLocation/artifactLocation/uri")
        .or_else(|| string_at(loc, "/logicalLocations/0/name"))
        .or_else(|| string_at(loc, "/logicalLocations/0/fullyQualifiedName"))
        .unwrap_or("")
        .to_owned()
}

/// One occurrence from a report, before it is checked and stored.
struct Finding {
    key: String,
    rule: String,
    location: String,
    line: Option<i64>,
    column: Option<i64>,
    commit: Option<String>,
    field: Option<String>,
    /// Where the scan read it from: the repository or source named by the report.
    origin: Option<String>,
    /// The inventory fingerprint, only when a trusted inventory matched the credential.
    identity: Option<String>,
}

impl Finding {
    fn check(&self, detector: &Detector) -> Result<()> {
        ensure!(valid_token(&self.rule, 256), "invalid rule ID");
        if let Some(commit) = &self.commit {
            ensure!(valid_token(commit, 128), "invalid commit ID");
        }
        if let Some(identity) = &self.identity {
            ensure!(
                identity.len() == 64
                    && identity
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "invalid inventory fingerprint"
            );
        }
        let texts = [
            Some(&self.rule),
            Some(&self.location),
            self.commit.as_ref(),
            self.field.as_ref(),
            self.origin.as_ref(),
        ];
        texts
            .into_iter()
            .flatten()
            .try_for_each(|text| screened(detector, text))
    }
}

/// The position (rule, path, line, column) alone is not enough: the origin keeps two repositories
/// apart, and the identity keeps a credential replaced in place from hiding behind the old one.
fn incident_key(position: &str, origin: Option<&str>, identity: Option<&str>) -> Result<String> {
    let digest = Sha256::digest(serde_json::to_vec(&(
        "basset/incident/v1",
        position,
        origin,
        identity,
    ))?);
    Ok(format!("sha256:{}", hex::encode(digest)))
}

/// The repository path a SARIF root URI names, written as the JSON Lines `source` writes it.
/// The default root (`file:///`) names nothing.
fn origin_from_uri(uri: &str) -> Option<String> {
    let path = uri
        .strip_prefix("file://")?
        .trim_end_matches('/')
        .as_bytes();
    let mut bytes = Vec::with_capacity(path.len());
    let mut index = 0;
    while index < path.len() {
        let escaped = (path[index] == b'%')
            .then(|| path.get(index + 1..index + 3))
            .flatten()
            .and_then(|hex| u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok());
        match escaped {
            Some(byte) => {
                bytes.push(byte);
                index += 3;
            }
            None => {
                bytes.push(path[index]);
                index += 1;
            }
        }
    }
    let path = String::from_utf8(bytes)
        .ok()
        .filter(|path| !path.is_empty())?;
    // A Windows path travels with forward slashes: `/C:/repo`, or `//?/C:/repo` once canonicalized.
    Some(if path.starts_with("//") {
        path.replace('/', "\\")
    } else if path.starts_with('/') && path.as_bytes().get(2) == Some(&b':') {
        path[1..].replace('/', "\\")
    } else {
        path
    })
}

/// A SARIF result is identified by its location fingerprint; one without it is skipped, not guessed.
fn sarif_findings(bytes: &[u8], document: &Value) -> Result<(Vec<Finding>, usize)> {
    let origin =
        string_at(document, "/runs/0/originalUriBaseIds/%SRCROOT%/uri").and_then(origin_from_uri);
    let mut findings = Vec::new();
    let mut skipped = 0;
    for result in view::parse_report(bytes)?.results {
        // `position` is what Basset writes since it names the finding as JSON Lines does; reports
        // from before only have the location fingerprint, which is the same for ASCII text outside archives.
        let Some(key) = string_at(&result, "/properties/position")
            .or_else(|| string_at(&result, "/partialFingerprints/primaryLocationLineHash"))
        else {
            skipped += 1;
            continue;
        };
        ensure!(
            key.strip_prefix("sha256:")
                .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())),
            "invalid location fingerprint"
        );
        let line = result
            .pointer("/locations/0/physicalLocation/region/startLine")
            .or_else(|| result.pointer("/properties/line"))
            .and_then(Value::as_u64);
        let column = result
            .pointer("/locations/0/physicalLocation/region/startColumn")
            .and_then(Value::as_u64);
        // Written by the scan only when the trusted inventory matched, as in JSON Lines.
        let identity = optional_string(&result, "/properties/identity");
        findings.push(Finding {
            key: incident_key(key, origin.as_deref(), identity.as_deref())?,
            rule: string_at(&result, "/ruleId")
                .context("report result has no rule ID")?
                .to_owned(),
            location: location(&result),
            line: sqlite_int(line)?,
            column: sqlite_int(column)?,
            commit: optional_string(&result, "/properties/commit"),
            field: optional_string(&result, "/properties/field"),
            origin: origin.clone(),
            identity,
        });
    }
    Ok((findings, skipped))
}

/// Findings as the scan prints them, one JSON object per line.
fn jsonl_findings(bytes: &[u8]) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();
    for (index, line) in bytes.split(|byte| *byte == b'\n').enumerate() {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        ensure!(
            findings.len() < view::MAX_RESULTS,
            "report has more than {} findings",
            view::MAX_RESULTS
        );
        let number = index + 1;
        let row: Value =
            serde_json::from_slice(line).map_err(|_| anyhow!("line {number} is not JSON"))?;
        findings.push(
            jsonl_finding(&row)
                .with_context(|| format!("line {number} is not a Basset finding"))?,
        );
    }
    Ok(findings)
}

fn jsonl_finding(row: &Value) -> Result<Finding> {
    let rule = string_at(row, "/detector").context("no detector")?;
    let path = string_at(row, "/location/path").context("no path")?;
    let origin = string_at(row, "/location/source").context("no source")?;
    let line = row.get("line").and_then(Value::as_u64).context("no line")?;
    let column = row
        .get("column")
        .and_then(Value::as_u64)
        .context("no column")?;
    // The credential is named only when the trusted inventory matched it; nothing is inferred otherwise.
    let identity = row
        .get("inventory")
        .is_some_and(Value::is_object)
        .then(|| optional_string(row, "/fingerprint"))
        .flatten();
    // Same position and rule: the identity the baseline already uses.
    let position = sarif::location_fingerprint(
        rule,
        path,
        string_at(row, "/archive_entry"),
        usize::try_from(line)?,
        usize::try_from(column)?,
    )?;
    Ok(Finding {
        key: incident_key(&position, Some(origin), identity.as_deref())?,
        rule: rule.to_owned(),
        location: path.to_owned(),
        line: sqlite_int(Some(line))?,
        column: sqlite_int(Some(column))?,
        commit: optional_string(row, "/location/revision"),
        field: optional_string(row, "/field"),
        origin: Some(origin.to_owned()),
        identity,
    })
}

/// Reads the report as SARIF when it is one and as JSON Lines otherwise.
fn read_findings(report_path: &Path) -> Result<(Vec<Finding>, usize)> {
    let bytes = view::read_artifact(report_path)?;
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(document) if document.get("runs").is_some() => sarif_findings(&bytes, &document),
        _ => Ok((jsonl_findings(&bytes)?, 0)),
    }
}

pub(crate) fn import(path: &Path, report_path: &Path, detected_at: Option<u64>) -> Result<()> {
    let (findings, skipped) = read_findings(report_path)?;
    let (detector, _) = Detector::from_bundled(None, Confidence::Medium)?;
    for finding in &findings {
        finding.check(&detector)?;
    }
    let now = i64::try_from(evidence::now()?).context("timestamp exceeds SQLite integer range")?;
    let detected_at = sqlite_int(detected_at)?;
    ensure!(
        detected_at.is_none_or(|at| at <= now),
        "detection time is in the future"
    );
    let mut connection = database(path, true)?;
    let transaction = connection.transaction()?;
    let (mut created, mut known) = (0, 0);
    for finding in findings {
        let exists: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM incidents WHERE key = ?1)",
            [&finding.key],
            |row| row.get(0),
        )?;
        // A report that predates what the database already holds must not move its dates back or forward.
        transaction.execute(
            "INSERT INTO incidents (key, rule, location, line, column, commit_oid, field, origin, identity,
                                    first_detected, last_detected, first_imported, last_imported)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10, ?11, ?11)
             ON CONFLICT(key) DO UPDATE SET
                last_imported = excluded.last_imported,
                first_detected = min(coalesce(first_detected, excluded.first_detected),
                                     coalesce(excluded.first_detected, first_detected)),
                last_detected = max(coalesce(last_detected, excluded.last_detected),
                                    coalesce(excluded.last_detected, last_detected))",
            params![
                finding.key,
                finding.rule,
                finding.location,
                finding.line,
                finding.column,
                finding.commit,
                finding.field,
                finding.origin,
                finding.identity,
                detected_at,
                now
            ],
        )?;
        // A resolved incident stays resolved: a history scan lists old exposures for as long as the
        // commits exist. `last_detected` records the sighting; reopening is up to `update`.
        if exists {
            known += 1;
            continue;
        }
        transaction.execute(
            "INSERT INTO history (incident_id, at, field, old, new) VALUES (?1, ?2, 'status', NULL, 'open')",
            params![transaction.last_insert_rowid(), now],
        )?;
        created += 1;
    }
    transaction.commit()?;
    println!("created {created}, known {known}, skipped {skipped}");
    Ok(())
}

pub(crate) fn update(
    path: &Path,
    id: i64,
    status: Option<String>,
    notes: Option<String>,
) -> Result<()> {
    ensure!(
        status.is_some() || notes.is_some(),
        "at least one incident field must be given"
    );
    if let Some(status) = &status {
        check_status(status)?;
    }
    if let Some(notes) = &notes {
        ensure!(notes.len() <= 2000, "incident notes exceed 2000 bytes");
        ensure!(
            !notes.chars().any(|ch| ch.is_control() && ch != '\n'),
            "incident notes contain a control character"
        );
        let (detector, _) = Detector::from_bundled(None, Confidence::Medium)?;
        screened(&detector, notes)?;
    }
    let notes = notes.map(|value| (!value.is_empty()).then_some(value));
    let mut connection = database(path, false)?;
    let transaction = connection.transaction()?;
    let current = transaction
        .query_row(
            "SELECT status, notes FROM incidents WHERE id = ?1",
            [id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
        )
        .optional()?
        .ok_or_else(|| anyhow::anyhow!("incident {id} not found"))?;
    let now = i64::try_from(evidence::now()?).context("timestamp exceeds SQLite integer range")?;
    let mut changed = false;
    for (field, old, new) in [
        ("status", Some(current.0), status.map(Some)),
        ("notes", current.1, notes),
    ] {
        let Some(new) = new else { continue };
        if old == new {
            continue;
        }
        transaction.execute(
            match field {
                "status" => "UPDATE incidents SET status = ?1 WHERE id = ?2",
                _ => "UPDATE incidents SET notes = ?1 WHERE id = ?2",
            },
            params![new, id],
        )?;
        transaction.execute(
            "INSERT INTO history (incident_id, at, field, old, new) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, now, field, old, new],
        )?;
        changed = true;
    }
    transaction.commit()?;
    println!("{}", if changed { "updated" } else { "no changes" });
    Ok(())
}

pub(crate) fn list(path: &Path, status: Option<String>) -> Result<()> {
    if let Some(status) = &status {
        check_status(status)?;
    }
    let connection = database(path, false)?;
    let mut statement = connection.prepare(
        "SELECT id, status, rule, location, line, origin FROM incidents
         WHERE (?1 IS NULL OR status = ?1) ORDER BY id",
    )?;
    let rows = statement.query_map([status.as_deref()], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            cell(row.get_ref(1)?),
            cell(row.get_ref(2)?),
            cell(row.get_ref(3)?),
            row.get::<_, Option<i64>>(4)?,
            cell(row.get_ref(5)?),
        ))
    })?;
    for row in rows {
        let (id, status, rule, location, line, origin) = row?;
        let location = line.map_or(location.clone(), |line| format!("{location}:{line}"));
        println!("{id}  {status}  {rule}  {location}  {origin}");
    }
    Ok(())
}

/// What `show` prints, as (label, column). Dates are Unix seconds; a missing value prints as `-`.
const SHOWN: [(&str, &str); 15] = [
    ("status", "status"),
    ("owner", "owner"),
    ("rule", "rule"),
    ("location", "location"),
    ("line", "line"),
    ("column", "column"),
    ("commit", "commit_oid"),
    ("field", "field"),
    ("origin", "origin"),
    ("identity", "identity"),
    ("first_detected", "first_detected"),
    ("last_detected", "last_detected"),
    ("first_imported", "first_imported"),
    ("last_imported", "last_imported"),
    ("notes", "notes"),
];

fn cell(value: ValueRef<'_>) -> String {
    match value {
        ValueRef::Integer(number) => number.to_string(),
        ValueRef::Text(text) => crate::report::escape(&String::from_utf8_lossy(text)),
        _ => "-".to_owned(),
    }
}

pub(crate) fn show(path: &Path, id: i64) -> Result<()> {
    let connection = database(path, false)?;
    let columns: Vec<_> = SHOWN.iter().map(|(_, column)| *column).collect();
    let lines = connection
        .query_row(
            &format!("SELECT {} FROM incidents WHERE id = ?1", columns.join(", ")),
            [id],
            |row| {
                SHOWN
                    .iter()
                    .enumerate()
                    .map(|(index, (label, _))| {
                        let value = row.get_ref(index)?;
                        // Assignment left the workflow; only a value stored by an older version is shown.
                        let hidden = *label == "owner" && value == ValueRef::Null;
                        Ok((!hidden).then(|| format!("{label}: {}", cell(value))))
                    })
                    .collect::<rusqlite::Result<Vec<_>>>()
            },
        )
        .optional()?
        .ok_or_else(|| anyhow::anyhow!("incident {id} not found"))?;
    println!("id: {id}");
    for line in lines.into_iter().flatten() {
        println!("{line}");
    }
    // The same inventory identity at other places: one credential, several locations.
    let mut related = connection.prepare(
        "SELECT id, status, origin, location, line FROM incidents
         WHERE identity = (SELECT identity FROM incidents WHERE id = ?1) AND id <> ?1 ORDER BY id",
    )?;
    let others = related.query_map([id], |row| {
        Ok(format!(
            "also at: {} {} {} {}:{}",
            cell(row.get_ref(0)?),
            cell(row.get_ref(1)?),
            cell(row.get_ref(2)?),
            cell(row.get_ref(3)?),
            cell(row.get_ref(4)?)
        ))
    })?;
    for other in others {
        println!("{}", other?);
    }
    let mut statement = connection
        .prepare("SELECT at, field, old, new FROM history WHERE incident_id = ?1 ORDER BY id")?;
    let rows = statement.query_map([id], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, Option<String>>(3)?,
        ))
    })?;
    for row in rows {
        let (at, field, old, new) = row?;
        let old = old
            .as_deref()
            .map(crate::report::escape)
            .unwrap_or_default();
        let new = new
            .as_deref()
            .map(crate::report::escape)
            .unwrap_or_default();
        println!("{at} {} {old} -> {new}", crate::report::escape(&field));
    }
    Ok(())
}
