use std::fs::{self, OpenOptions};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

use crate::detect::{Confidence, Detector};
use crate::{evidence, view};

fn screened(detector: &Detector, text: &str) -> Result<()> {
    ensure!(
        detector.scan("", text.as_bytes())?.is_empty(),
        "incident text contains a credential"
    );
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
    let connection =
        Connection::open(path).with_context(|| format!("cannot open database {path:?}"))?;
    connection.busy_timeout(std::time::Duration::from_secs(5))?;
    connection.pragma_update(None, "foreign_keys", "ON")?;
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    ensure!(
        version <= 1,
        "database schema version {version} is newer than supported"
    );
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS incidents (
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
        CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY,
            incident_id INTEGER NOT NULL REFERENCES incidents(id),
            at INTEGER NOT NULL,
            field TEXT NOT NULL,
            old TEXT,
            new TEXT
        );
        PRAGMA user_version = 1;",
    )?;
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

fn location(result: &Value) -> String {
    let loc = &result["locations"][0];
    string_at(loc, "/physicalLocation/artifactLocation/uri")
        .or_else(|| string_at(loc, "/logicalLocations/0/name"))
        .or_else(|| string_at(loc, "/logicalLocations/0/fullyQualifiedName"))
        .unwrap_or("")
        .to_owned()
}

pub(crate) fn import(path: &Path, report_path: &Path) -> Result<()> {
    let report = view::read_report(report_path)?;
    let (detector, _) = Detector::from_bundled(None, Confidence::Medium)?;
    let mut connection = database(path, true)?;
    let transaction = connection.transaction()?;
    let now = i64::try_from(evidence::now()?).context("timestamp exceeds SQLite integer range")?;
    let mut created = 0;
    let mut known = 0;
    let mut skipped = 0;
    for result in report.results {
        let Some(key) = string_at(&result, "/partialFingerprints/primaryLocationLineHash") else {
            skipped += 1;
            continue;
        };
        ensure!(
            key.strip_prefix("sha256:")
                .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())),
            "invalid location fingerprint"
        );
        let rule = string_at(&result, "/ruleId").context("report result has no rule ID")?;
        ensure!(valid_token(rule, 256), "invalid rule ID");
        let commit = optional_string(&result, "/properties/commit");
        if let Some(commit) = &commit {
            ensure!(valid_token(commit, 128), "invalid commit ID");
        }
        let loc = location(&result);
        let line = result
            .pointer("/locations/0/physicalLocation/region/startLine")
            .and_then(Value::as_u64)
            .or_else(|| result.pointer("/properties/line").and_then(Value::as_u64))
            .map(i64::try_from)
            .transpose()
            .context("line exceeds SQLite integer range")?;
        let column = result
            .pointer("/locations/0/physicalLocation/region/startColumn")
            .and_then(Value::as_u64)
            .map(i64::try_from)
            .transpose()
            .context("column exceeds SQLite integer range")?;
        let field = optional_string(&result, "/properties/field");
        for text in std::iter::once(rule)
            .chain(std::iter::once(loc.as_str()))
            .chain(commit.as_deref())
            .chain(field.as_deref())
        {
            screened(&detector, text)?;
        }
        let exists: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM incidents WHERE key = ?1)",
            [key],
            |row| row.get(0),
        )?;
        transaction.execute(
            "INSERT INTO incidents (key, rule, location, line, column, commit_oid, field, first_seen, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)
             ON CONFLICT(key) DO UPDATE SET last_seen = excluded.last_seen",
            params![key, rule, loc, line, column, commit, field, now],
        )?;
        if !exists {
            let id = transaction.last_insert_rowid();
            transaction.execute(
                "INSERT INTO history (incident_id, at, field, old, new) VALUES (?1, ?2, 'status', NULL, 'open')",
                params![id, now],
            )?;
            created += 1;
        } else {
            known += 1;
        }
    }
    transaction.commit()?;
    println!("created {created}, known {known}, skipped {skipped}");
    Ok(())
}

pub(crate) fn update(
    path: &Path,
    id: i64,
    status: Option<String>,
    owner: Option<String>,
    notes: Option<String>,
) -> Result<()> {
    ensure!(
        status.is_some() || owner.is_some() || notes.is_some(),
        "at least one incident field must be given"
    );
    if let Some(status) = &status {
        ensure!(
            matches!(status.as_str(), "open" | "in_progress" | "resolved"),
            "invalid incident status"
        );
    }
    if let Some(owner) = &owner {
        ensure!(
            owner.chars().count() <= 100,
            "incident owner exceeds 100 characters"
        );
        ensure!(
            !owner.chars().any(char::is_control),
            "incident owner contains a control character"
        );
    }
    if let Some(notes) = &notes {
        ensure!(notes.len() <= 2000, "incident notes exceed 2000 bytes");
        ensure!(
            !notes.chars().any(|ch| ch.is_control() && ch != '\n'),
            "incident notes contain a control character"
        );
    }
    let (detector, _) = Detector::from_bundled(None, Confidence::Medium)?;
    for text in owner.iter().chain(notes.iter()) {
        screened(&detector, text)?;
    }
    let owner = owner.map(|value| (!value.is_empty()).then_some(value));
    let notes = notes.map(|value| (!value.is_empty()).then_some(value));
    let mut connection = database(path, false)?;
    let transaction = connection.transaction()?;
    let current = transaction
        .query_row(
            "SELECT status, owner, notes FROM incidents WHERE id = ?1",
            [id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| anyhow::anyhow!("incident {id} not found"))?;
    let now = i64::try_from(evidence::now()?).context("timestamp exceeds SQLite integer range")?;
    let mut changed = false;
    for (field, old, new) in [
        ("status", Some(current.0), status.map(Some)),
        ("owner", current.1, owner),
        ("notes", current.2, notes),
    ] {
        let Some(new) = new else { continue };
        if old == new {
            continue;
        }
        transaction.execute(
            match field {
                "status" => "UPDATE incidents SET status = ?1 WHERE id = ?2",
                "owner" => "UPDATE incidents SET owner = ?1 WHERE id = ?2",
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
        ensure!(
            matches!(status.as_str(), "open" | "in_progress" | "resolved"),
            "invalid incident status"
        );
    }
    let connection = database(path, false)?;
    let mut statement = connection.prepare(
        "SELECT id, status, owner, rule, location, line FROM incidents
         WHERE (?1 IS NULL OR status = ?1) ORDER BY id",
    )?;
    let rows = statement.query_map([status.as_deref()], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, Option<i64>>(5)?,
        ))
    })?;
    for row in rows {
        let (id, status, owner, rule, location, line) = row?;
        let owner = owner
            .as_deref()
            .map(crate::report::escape)
            .unwrap_or_else(|| "-".to_owned());
        let location = crate::report::escape(&location);
        let location = line.map_or(location.clone(), |line| format!("{location}:{line}"));
        println!(
            "{id}  {}  {owner}  {}  {location}",
            crate::report::escape(&status),
            crate::report::escape(&rule)
        );
    }
    Ok(())
}

pub(crate) fn show(path: &Path, id: i64) -> Result<()> {
    let connection = database(path, false)?;
    let incident = connection
        .query_row(
            "SELECT status, owner, rule, location, line, column, commit_oid, field,
                    first_seen, last_seen, notes FROM incidents WHERE id = ?1",
            [id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, Option<String>>(7)?,
                    row.get::<_, i64>(8)?,
                    row.get::<_, i64>(9)?,
                    row.get::<_, Option<String>>(10)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| anyhow::anyhow!("incident {id} not found"))?;
    let text = |value: Option<&str>| {
        value
            .map(crate::report::escape)
            .unwrap_or_else(|| "-".to_owned())
    };
    println!("id: {id}");
    println!("status: {}", crate::report::escape(&incident.0));
    println!("owner: {}", text(incident.1.as_deref()));
    println!("rule: {}", crate::report::escape(&incident.2));
    println!("location: {}", crate::report::escape(&incident.3));
    println!(
        "line: {}",
        incident.4.map_or_else(|| "-".to_owned(), |v| v.to_string())
    );
    println!(
        "column: {}",
        incident.5.map_or_else(|| "-".to_owned(), |v| v.to_string())
    );
    println!("commit: {}", text(incident.6.as_deref()));
    println!("field: {}", text(incident.7.as_deref()));
    println!("first_seen: {}", incident.8);
    println!("last_seen: {}", incident.9);
    println!("notes: {}", text(incident.10.as_deref()));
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
