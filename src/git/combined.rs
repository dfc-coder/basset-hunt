//! Combined diffs (`git diff-tree --cc`) of merge commits.
//!
//! A line of the merge result counts as added only when it is absent from every
//! parent, that is, when every parent column carries `+`.

use std::io::BufRead;
use std::ops::RangeInclusive;

use anyhow::{Context, Result, ensure};

use super::is_oid;
use super::range::parse_range;

const MAX_PARENTS: usize = 128;
const MAX_HUNKS: usize = 100_000;
const MAX_HEADER_BYTES: usize = 256;

/// Parses one raw `--cc` record such as `::100644 100644 100644 <oid> <oid> <oid> MM`.
/// Returns the merged mode and blob, or `None` when the merge deletes the path.
pub(super) fn parse_combined_raw(header: &str, parents: usize) -> Result<Option<(String, String)>> {
    ensure!(
        header.bytes().take_while(|&byte| byte == b':').count() == parents,
        "unexpected parent count"
    );
    let parts: Vec<&str> = header.split_whitespace().collect();
    ensure!(
        parts.len() == 2 * parents + 3,
        "invalid combined change header"
    );
    let new_mode = parts[parents];
    let new_oid = parts[2 * parents + 1];
    ensure!(
        parts[2 * parents + 2].len() == parents,
        "invalid combined change status"
    );
    if new_mode == "000000" {
        return Ok(None);
    }
    ensure!(is_oid(new_oid), "invalid merged blob ID");
    Ok(Some((new_mode.to_owned(), new_oid.to_owned())))
}

/// Added line ranges of the merge result in a `--cc -p --unified=0` patch for one path.
pub(super) fn parse_combined_ranges(
    reader: &mut impl BufRead,
    parents: usize,
    max_bytes: u64,
) -> Result<Vec<RangeInclusive<usize>>> {
    ensure!(
        (2..=MAX_PARENTS).contains(&parents),
        "unexpected parent count"
    );
    let marker = "@".repeat(parents + 1);
    let limit = max_bytes
        .saturating_mul(4)
        .saturating_add(65536)
        .saturating_add(MAX_HUNKS as u64 * MAX_HEADER_BYTES as u64);
    let mut added: Vec<RangeInclusive<usize>> = Vec::new();
    let (mut in_hunk, mut saw_hunk, mut hunks) = (false, false, 0usize);
    let (mut new_line, mut new_left, mut total) = (0usize, 0usize, 0u64);
    let mut line = Vec::new();
    loop {
        line.clear();
        let count = reader.read_until(b'\n', &mut line)?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .context("diff size overflow")?;
        ensure!(total <= limit, "diff exceeds range parsing limit");
        let line = line.strip_suffix(b"\n").unwrap_or(&line);
        if line.starts_with(b"Binary files ") || line.starts_with(b"GIT binary patch") {
            anyhow::bail!("binary diff has no line map");
        }
        if line.starts_with(marker.as_bytes()) && line.get(marker.len()) == Some(&b' ') {
            ensure!(!in_hunk || new_left == 0, "truncated diff hunk");
            hunks += 1;
            ensure!(hunks <= MAX_HUNKS, "too many diff hunks");
            ensure!(line.len() <= MAX_HEADER_BYTES, "diff hunk header too large");
            (new_line, new_left) = parse_header(&line[marker.len() + 1..], &marker, parents)?;
            in_hunk = true;
            saw_hunk = true;
            continue;
        }
        if !in_hunk || line.starts_with(b"\\") {
            continue;
        }
        ensure!(line.len() >= parents, "malformed diff hunk");
        let prefix = &line[..parents];
        ensure!(
            prefix.iter().all(|byte| matches!(byte, b' ' | b'+' | b'-')),
            "malformed diff hunk"
        );
        if prefix.contains(&b'-') {
            continue; // removed from a parent: not part of the result
        }
        ensure!(new_left > 0, "diff hunk longer than its header");
        new_left -= 1;
        if prefix.iter().all(|&byte| byte == b'+') {
            match added.last_mut() {
                Some(last) if *last.end() + 1 == new_line => *last = *last.start()..=new_line,
                _ => added.push(new_line..=new_line),
            }
        }
        new_line += 1;
    }
    ensure!(!in_hunk || new_left == 0, "truncated diff hunk");
    ensure!(saw_hunk, "changed text blob has no diff hunk");
    Ok(added)
}

/// `-a,b -c,d +e,f @@@ context` after the opening marker: returns `(e, f)`.
fn parse_header(body: &[u8], marker: &str, parents: usize) -> Result<(usize, usize)> {
    let closing = format!(" {marker}");
    let end = body
        .windows(closing.len())
        .position(|window| window == closing.as_bytes())
        .context("invalid diff hunk header")?;
    let ranges = std::str::from_utf8(&body[..end]).context("non-UTF-8 diff ranges")?;
    let mut ranges = ranges.split_whitespace();
    for _ in 0..parents {
        let (start, count) = parse_range(ranges.next().context("missing parent diff range")?, '-')?;
        ensure!(count == 0 || start > 0, "invalid parent diff line");
    }
    let (start, count) = parse_range(ranges.next().context("missing result diff range")?, '+')?;
    ensure!(ranges.next().is_none(), "invalid diff hunk header");
    ensure!(count == 0 || start > 0, "invalid result diff line");
    Ok((start, count))
}

#[cfg(test)]
mod tests {
    use super::{parse_combined_ranges, parse_combined_raw};
    use std::io::Cursor;

    const TWO_PARENTS: &[u8] = b"diff --cc f\nindex f4c4712,ed8445c..be7cd75\n--- a/f\n+++ b/f\n@@@ -2,1 -2,1 +2,2 @@@ on\n- MAIN\n -SIDE\n++RESOLVED-SECRET\n++extra\n";
    const THREE_PARENTS: &[u8] = b"diff --cc f\nindex be7cd75,c085089,bf483c1..41373b3\n--- a/f\n+++ b/f\n@@@@ -2,2 -2,1 -2,1 +2,1 @@@@ on\n-  RESOLVED-SECRET\n-  extra\n - B2\n  -B3\n+++OCTO-NEW\n";

    fn ranges(
        patch: &[u8],
        parents: usize,
    ) -> anyhow::Result<Vec<std::ops::RangeInclusive<usize>>> {
        parse_combined_ranges(&mut Cursor::new(patch.to_vec()), parents, 1024)
    }

    #[test]
    fn only_lines_added_against_every_parent_are_reported() {
        assert_eq!(ranges(TWO_PARENTS, 2).unwrap(), vec![2..=3]);
        assert_eq!(ranges(THREE_PARENTS, 3).unwrap(), vec![2..=2]);
    }

    #[test]
    fn lines_present_in_any_parent_are_not_added() {
        let imported = b"diff --cc f\nindex a,b..c\n--- a/f\n+++ b/f\n@@@ -1,0 -1,1 +1,2 @@@\n +imported\n++brand new\n";
        assert_eq!(ranges(imported, 2).unwrap(), vec![2..=2]);
        let only_imported = b"@@@ -1,0 -1,1 +1,1 @@@\n +imported\n";
        assert!(ranges(only_imported, 2).unwrap().is_empty());
    }

    #[test]
    fn separate_hunks_and_no_newline_markers_keep_line_numbers() {
        let patch = b"@@@ -1,1 -1,1 +1,1 @@@\n++first\n@@@ -5,1 -5,1 +9,2 @@@\n--gone\n++a\n\\ No newline at end of file\n++b\n";
        assert_eq!(ranges(patch, 2).unwrap(), vec![1..=1, 9..=10]);
    }

    #[test]
    fn malformed_or_truncated_diffs_are_errors() {
        assert!(
            ranges(b"@@ -1 +1 @@\n+x\n", 2).is_err(),
            "wrong marker for two parents"
        );
        assert!(
            ranges(b"@@@ -1,1 -1,1 +1,2 @@@\n++only one\n", 2).is_err(),
            "truncated hunk"
        );
        assert!(
            ranges(b"@@@ -1,1 -1,1 +1,1 @@@\n+x\n", 2).is_err(),
            "prefix shorter than parents"
        );
        assert!(
            ranges(b"@@@ -1,1 -1,1 +1,1 @@@\n?+x\n", 2).is_err(),
            "bad prefix character"
        );
        assert!(ranges(b"Binary files differ\n", 2).is_err());
        assert!(
            ranges(b"diff --cc f\nindex a,b..c\n", 2).is_err(),
            "no hunk at all"
        );
        assert!(parse_combined_ranges(&mut Cursor::new(vec![b'+'; 13 << 20]), 2, 1).is_err());
    }

    #[test]
    fn raw_records_expose_the_merged_blob() {
        let raw = b"::100644 100644 100644 f4c471257eaac2c2f9e51df50f39fc220e5c4f81 ed8445cc91c3fb2cb04319bdeeae0551f246e20d be7cd757fc597c46f6dd103939e3814df5e87b17 MM";
        let change = parse_combined_raw(std::str::from_utf8(raw).unwrap(), 2)
            .unwrap()
            .unwrap();
        assert_eq!(change.0, "100644");
        assert_eq!(change.1, "be7cd757fc597c46f6dd103939e3814df5e87b17");
        let octopus =
            "::: 100644 100644 100644 100644 a a a be7cd757fc597c46f6dd103939e3814df5e87b17 MMM";
        assert!(
            parse_combined_raw(octopus, 3).is_err(),
            "colons stick to the first mode"
        );
        let deleted = "::100644 100644 000000 f4c471257eaac2c2f9e51df50f39fc220e5c4f81 ed8445cc91c3fb2cb04319bdeeae0551f246e20d 0000000000000000000000000000000000000000 MD";
        assert!(parse_combined_raw(deleted, 2).unwrap().is_none());
        assert!(
            parse_combined_raw(
                raw.strip_suffix(b" MM")
                    .map(|s| std::str::from_utf8(s).unwrap())
                    .unwrap(),
                2
            )
            .is_err()
        );
        assert!(
            parse_combined_raw(std::str::from_utf8(raw).unwrap(), 3).is_err(),
            "parent count mismatch"
        );
    }

    #[test]
    fn fuzz_combined_parsers_never_panic() {
        use std::time::Duration;
        let seeds: Vec<Vec<u8>> = [
            "diff --cc f\nindex 1,2..3\n--- a/f\n+++ b/f\n@@@ -1,2 -1,2 +1,3 @@@\n  a\n++b\n +c\n",
            "@@@@ -1 -1 -1 +1,2 @@@@\n+++x\n",
            "::100644 100644 100644 0123456789012345678901234567890123456789 0123456789012345678901234567890123456789 0123456789012345678901234567890123456789 MM",
        ]
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();
        crate::fuzz_util::run(
            "git::combined",
            3,
            &seeds,
            Duration::from_secs(2),
            |input| {
                for parents in [2, 3, 5] {
                    let _ =
                        parse_combined_ranges(&mut std::io::Cursor::new(input), parents, 1 << 16);
                    let _ = parse_combined_raw(&String::from_utf8_lossy(input), parents);
                }
            },
        );
    }
}
