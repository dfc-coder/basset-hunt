//! Commit metadata (message, notes, identities) scanned as logical documents.

use std::io::{BufRead, Write};

use anyhow::{Result, ensure};

use super::{Repository, is_oid, metadata};
use crate::{Audit, Location};

const COMMIT_MARK: u8 = 1;
const FIELD_SEPARATOR: u8 = 0x1f;
const FORMAT: &str = "--format=%x01%H%x1f%an <%ae>%x1f%cn <%ce>%x1f%N%x1f%B";

/// Scans the metadata of every commit selected by `selection` with one Git process.
pub(super) fn scan<W: Write>(
    repo: Repository<'_>,
    source: &str,
    selection: &[&str],
    audit: &mut Audit<W>,
) -> Result<()> {
    let mut args = vec![
        "log",
        "-z",
        "--reverse",
        "--topo-order",
        "--no-show-signature",
        "--no-color",
        "--notes=*",
        FORMAT,
    ];
    args.extend(selection);
    args.push("--");
    let limit = usize::try_from(audit.config.limit).unwrap_or(usize::MAX);
    metadata(repo, &args, |mut reader| {
        while let Some((record, oversized)) = read_record(&mut reader, limit)? {
            let record = record.strip_prefix(&[COMMIT_MARK]).unwrap_or(&record);
            let mut fields = record.splitn(5, |&byte| byte == FIELD_SEPARATOR);
            let oid = std::str::from_utf8(fields.next().unwrap_or_default())?;
            ensure!(is_oid(oid), "invalid commit ID");
            let author = fields.next().unwrap_or_default();
            let committer = fields.next().unwrap_or_default();
            let notes = fields.next().unwrap_or_default();
            let message = fields.next().unwrap_or_default();
            if oversized {
                let path = format!("{oid}:metadata");
                let loc = Location {
                    source,
                    path: &path,
                    revision: Some(oid),
                    blob: None,
                };
                audit.skip(&loc, "commit metadata exceeds --max-bytes")?;
                continue;
            }
            document(audit, source, oid, "author", author)?;
            document(audit, source, oid, "committer", committer)?;
            document(audit, source, oid, "notes", notes)?;
            document(audit, source, oid, "message", message)?;
        }
        Ok(())
    })
}

fn document<W: Write>(
    audit: &mut Audit<W>,
    source: &str,
    oid: &str,
    field: &'static str,
    text: &[u8],
) -> Result<()> {
    if text.iter().all(u8::is_ascii_whitespace) {
        return Ok(());
    }
    let path = format!("{oid}:{field}");
    let loc = Location {
        source,
        path: &path,
        revision: Some(oid),
        blob: None,
    };
    audit.state.field = Some(field);
    let result = audit.document(loc, text);
    audit.state.field = None;
    result
}

/// Reads up to the next NUL, keeping at most `max` bytes; the flag reports truncation.
fn read_record(reader: &mut impl BufRead, max: usize) -> Result<Option<(Vec<u8>, bool)>> {
    let mut data = Vec::new();
    let mut oversized = false;
    let mut any = false;
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            return Ok(any.then_some((data, oversized)));
        }
        any = true;
        let end = buffer.iter().position(|&byte| byte == 0);
        let chunk = &buffer[..end.unwrap_or(buffer.len())];
        let room = max.saturating_sub(data.len());
        oversized |= chunk.len() > room;
        data.extend_from_slice(&chunk[..chunk.len().min(room)]);
        let used = chunk.len() + usize::from(end.is_some());
        reader.consume(used);
        if end.is_some() {
            return Ok(Some((data, oversized)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::read_record;
    use std::io::Cursor;

    #[test]
    fn records_are_nul_separated_and_bounded() {
        let mut input = Cursor::new(b"one\0two-is-long\0tail".to_vec());
        assert_eq!(
            read_record(&mut input, 100).unwrap(),
            Some((b"one".to_vec(), false))
        );
        assert_eq!(
            read_record(&mut input, 4).unwrap(),
            Some((b"two-".to_vec(), true))
        );
        assert_eq!(
            read_record(&mut input, 100).unwrap(),
            Some((b"tail".to_vec(), false))
        );
        assert_eq!(read_record(&mut input, 100).unwrap(), None);
    }

    #[test]
    fn fuzz_record_reader_respects_its_limit() {
        use std::time::Duration;
        let seeds = vec![b"a\0b\0\0c".to_vec(), vec![b'x'; 300], b"\0".to_vec()];
        crate::fuzz_util::run(
            "git::metadata records",
            5,
            &seeds,
            Duration::from_secs(1),
            |input| {
                let mut reader = std::io::Cursor::new(input);
                while let Ok(Some((data, _))) = read_record(&mut reader, 64) {
                    assert!(data.len() <= 64);
                }
            },
        );
    }
}
