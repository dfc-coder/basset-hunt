use std::io::Read;

use anyhow::Result;
use flate2::read::MultiGzDecoder;

pub(crate) const MAX_EXPANDED_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_ENTRIES: usize = 10_000;

type ArchiveVisitor<'a> = dyn FnMut(Option<&str>, Vec<u8>, &mut Budget) -> Result<()> + 'a;

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Gzip,
    Tar,
    Zip,
}

/// Shared by a top-level document and everything expanded from it.
pub(crate) struct Budget {
    bytes_left: usize,
    entries_left: usize,
}

impl Budget {
    pub(crate) fn new() -> Self {
        Self::with_limits(MAX_EXPANDED_BYTES, MAX_ENTRIES)
    }

    pub(crate) fn with_limits(bytes_left: usize, entries_left: usize) -> Self {
        Self {
            bytes_left: bytes_left.min(MAX_EXPANDED_BYTES),
            entries_left: entries_left.min(MAX_ENTRIES),
        }
    }

    pub(crate) fn remaining(&self) -> (usize, usize) {
        (self.bytes_left, self.entries_left)
    }

    fn take_entry(&mut self) -> Result<(), &'static str> {
        self.entries_left = self
            .entries_left
            .checked_sub(1)
            .ok_or("archive entry limit")?;
        Ok(())
    }

    /// Reads at most the remaining expanded-bytes budget, never more.
    fn read(&mut self, source: impl Read) -> Result<Vec<u8>, &'static str> {
        let mut data = Vec::new();
        let read = source
            .take(self.bytes_left as u64 + 1)
            .read_to_end(&mut data);
        let exceeded = data.len() > self.bytes_left;
        self.bytes_left = self.bytes_left.saturating_sub(data.len());
        read.map_err(|_| "unreadable archive")?;
        if exceeded {
            return Err("expanded bytes limit");
        }
        Ok(data)
    }
}

pub(crate) fn detect(bytes: &[u8]) -> Option<Kind> {
    if bytes.starts_with(&[0x1f, 0x8b, 0x08]) {
        return Some(Kind::Gzip);
    }
    if bytes.starts_with(b"PK\x03\x04") {
        return Some(Kind::Zip);
    }
    (bytes.get(257..262) == Some(b"ustar")).then_some(Kind::Tar)
}

/// Calls `visit` for each entry held in memory. `Ok(Some(reason))` means the
/// expansion stopped early and the analysis is incomplete.
pub(crate) fn for_each(
    kind: Kind,
    bytes: &[u8],
    budget: &mut Budget,
    visit: &mut ArchiveVisitor<'_>,
) -> Result<Option<&'static str>> {
    match kind {
        Kind::Gzip => {
            if let Err(reason) = budget.take_entry() {
                return Ok(Some(reason));
            }
            match budget.read(MultiGzDecoder::new(bytes)) {
                Ok(data) => visit(None, data, budget)?,
                Err(reason) => return Ok(Some(reason)),
            }
        }
        Kind::Tar => return for_each_tar(bytes, budget, visit),
        Kind::Zip => return for_each_zip(bytes, budget, visit),
    }
    Ok(None)
}

/// File entries are read. Any other entry that carries data is read too and makes the walk
/// incomplete. Names are labels: nothing is written to disk.
fn for_each_tar(
    bytes: &[u8],
    budget: &mut Budget,
    visit: &mut ArchiveVisitor<'_>,
) -> Result<Option<&'static str>> {
    let mut archive = tar::Archive::new(bytes);
    // Reading on past the end marker makes appended data an entry or a read error, never skipped.
    archive.set_ignore_zeros(true);
    let Ok(entries) = archive.entries() else {
        return Ok(Some("unreadable archive"));
    };
    let mut flagged = None;
    for entry in entries {
        let Ok(mut entry) = entry else {
            return Ok(Some("unreadable archive"));
        };
        let kind = entry.header().entry_type();
        // Contiguous and GNU sparse entries are regular files (the reader expands sparse ones). A pax
        // global header only holds archive metadata, such as the commit id `git archive` records.
        let is_file = kind.is_file() || kind.is_contiguous() || kind.is_gnu_sparse();
        if !is_file && (entry.size() == 0 || kind.is_pax_global_extensions()) {
            continue;
        }
        if !is_file {
            // Links, directories and devices carry no data. When one declares some, other readers
            // parse those bytes as more entries, so they are scanned and the walk is incomplete.
            flagged = Some("tar entry type with data");
        }
        if let Err(reason) = budget.take_entry() {
            return Ok(Some(reason));
        }
        let name = entry.path().map(|path| path.to_string_lossy().into_owned());
        let Ok(name) = name else {
            return Ok(Some("unreadable archive"));
        };
        match budget.read(&mut entry) {
            Ok(data) => visit(Some(&name), data, budget)?,
            Err(reason) => return Ok(Some(reason)),
        }
    }
    Ok(flagged)
}

/// True when an end-of-central-directory record (22 bytes plus its comment) closes the input, so no
/// byte follows the archive. The zip reader finds that record from the end and ignores anything after.
fn ends_at_end_record(bytes: &[u8]) -> bool {
    const SIGNATURE: &[u8] = b"PK\x05\x06";
    let Some(last) = bytes.len().checked_sub(22) else {
        return false;
    };
    (0..=last.min(usize::from(u16::MAX))).any(|back| {
        let at = last - back;
        let comment = usize::from(u16::from_le_bytes([bytes[at + 20], bytes[at + 21]]));
        bytes[at..].starts_with(SIGNATURE) && at + 22 + comment == bytes.len()
    })
}

/// True when the listed entries account for every byte from the start of the input to the central
/// directory. Between one entry's data and the next header only a data descriptor (at most 24 bytes)
/// may sit. Data before the archive, a zip glued after another, or a local entry the directory does
/// not list would otherwise be skipped: the reader only follows the central directory.
fn entries_cover_the_data(archive: &mut zip::ZipArchive<std::io::Cursor<&[u8]>>) -> bool {
    const MAX_DESCRIPTOR: u64 = 24;
    if archive.offset() != 0 {
        return false;
    }
    let mut spans = Vec::with_capacity(archive.len());
    for index in 0..archive.len() {
        let Ok(entry) = archive.by_index_raw(index) else {
            return false;
        };
        let Some(data_start) = entry.data_start() else {
            return false;
        };
        let Some(end) = data_start.checked_add(entry.compressed_size()) else {
            return false;
        };
        spans.push((entry.header_start(), end));
    }
    spans.sort_unstable();
    let mut covered = 0;
    for (index, (start, end)) in spans.into_iter().enumerate() {
        let allowed_gap = if index == 0 { 0 } else { MAX_DESCRIPTOR };
        if start < covered || start - covered > allowed_gap {
            return false;
        }
        covered = end;
    }
    archive
        .central_directory_start()
        .checked_sub(covered)
        .is_some_and(|gap| gap <= MAX_DESCRIPTOR)
}

/// Encrypted or unsupported entries make the walk incomplete instead of silently clean.
fn for_each_zip(
    bytes: &[u8],
    budget: &mut Budget,
    visit: &mut ArchiveVisitor<'_>,
) -> Result<Option<&'static str>> {
    if !ends_at_end_record(bytes) {
        return Ok(Some("unreadable archive"));
    }
    let Ok(mut archive) = zip::ZipArchive::new(std::io::Cursor::new(bytes)) else {
        return Ok(Some("unreadable archive"));
    };
    if !entries_cover_the_data(&mut archive) {
        return Ok(Some("unreadable archive"));
    }
    for index in 0..archive.len() {
        let Ok(mut entry) = archive.by_index(index) else {
            return Ok(Some("unreadable archive"));
        };
        if !entry.is_file() {
            continue;
        }
        if let Err(reason) = budget.take_entry() {
            return Ok(Some(reason));
        }
        let Ok(name) = entry.name().map(|name| name.into_owned()) else {
            return Ok(Some("unreadable archive"));
        };
        match budget.read(&mut entry) {
            Ok(data) => visit(Some(&name), data, budget)?,
            Err(reason) => return Ok(Some(reason)),
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::{Budget, Kind, detect, for_each};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn detects_gzip_and_yields_decompressed_bytes() {
        let packed = gzip(b"synthetic payload");
        assert!(matches!(detect(&packed), Some(Kind::Gzip)));
        assert!(detect(b"plain text").is_none());
        let mut seen = Vec::new();
        let stop = for_each(
            Kind::Gzip,
            &packed,
            &mut Budget::new(),
            &mut |name, data, _| {
                assert!(name.is_none());
                seen.push(data);
                Ok(())
            },
        )
        .unwrap();
        assert!(stop.is_none());
        assert_eq!(seen, vec![b"synthetic payload".to_vec()]);
    }

    fn tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name.as_bytes());
            header.set_cksum();
            builder.append(&header, *data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    #[test]
    fn tar_entries_are_named_and_share_the_budget() {
        let packed = tar(&[
            ("a.txt", b"one"),
            ("../../etc/passwd", b"two"),
            ("dir/c.txt", b"three"),
        ]);
        assert!(matches!(detect(&packed), Some(Kind::Tar)));
        assert!(detect(&packed[..100]).is_none());

        let mut seen = Vec::new();
        let stop = for_each(
            Kind::Tar,
            &packed,
            &mut Budget::new(),
            &mut |name, data, _| {
                seen.push((name.map(str::to_owned), data));
                Ok(())
            },
        )
        .unwrap();
        assert!(stop.is_none());
        assert_eq!(
            seen,
            vec![
                (Some("a.txt".to_owned()), b"one".to_vec()),
                (Some("../../etc/passwd".to_owned()), b"two".to_vec()),
                (Some("dir/c.txt".to_owned()), b"three".to_vec()),
            ]
        );

        let mut few = Budget {
            bytes_left: 100,
            entries_left: 2,
        };
        let mut count = 0;
        let stop = for_each(Kind::Tar, &packed, &mut few, &mut |_, _, _| {
            count += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!((count, stop), (2, Some("archive entry limit")));

        let mut small = Budget {
            bytes_left: 4,
            entries_left: 10,
        };
        let stop = for_each(Kind::Tar, &packed, &mut small, &mut |_, _, _| Ok(())).unwrap();
        assert_eq!(stop, Some("expanded bytes limit"));
    }

    fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, data) in entries {
            writer.start_file(*name, options).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    #[test]
    fn zip_entries_are_named_skip_directories_and_share_the_budget() {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        writer.add_directory("dir/", options).unwrap();
        writer.start_file("dir/a.txt", options).unwrap();
        writer.write_all(b"one").unwrap();
        writer.start_file("../../etc/passwd", options).unwrap();
        writer.write_all(b"two").unwrap();
        let packed = writer.finish().unwrap().into_inner();
        assert!(matches!(detect(&packed), Some(Kind::Zip)));

        let mut seen = Vec::new();
        let stop = for_each(
            Kind::Zip,
            &packed,
            &mut Budget::new(),
            &mut |name, data, _| {
                seen.push((name.map(str::to_owned), data));
                Ok(())
            },
        )
        .unwrap();
        assert!(stop.is_none());
        assert_eq!(
            seen,
            vec![
                (Some("dir/a.txt".to_owned()), b"one".to_vec()),
                (Some("../../etc/passwd".to_owned()), b"two".to_vec()),
            ]
        );

        let mut few = Budget {
            bytes_left: 100,
            entries_left: 1,
        };
        let stop = for_each(Kind::Zip, &packed, &mut few, &mut |_, _, _| Ok(())).unwrap();
        assert_eq!(stop, Some("archive entry limit"));
        let mut small = Budget {
            bytes_left: 4,
            entries_left: 10,
        };
        let stop = for_each(Kind::Zip, &packed, &mut small, &mut |_, _, _| Ok(())).unwrap();
        assert_eq!(stop, Some("expanded bytes limit"));
    }

    #[test]
    fn corrupt_zip_is_unreadable_not_clean() {
        let mut packed = zip(&[("a.txt", b"hello hello hello")]);
        let len = packed.len();
        packed.truncate(len - 10);
        let stop = for_each(
            Kind::Zip,
            &packed,
            &mut Budget::new(),
            &mut |_, _, _| Ok(()),
        )
        .unwrap();
        assert_eq!(stop, Some("unreadable archive"));
    }

    #[test]
    fn tar_skips_links_and_directories() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut dir = tar::Header::new_gnu();
        dir.set_entry_type(tar::EntryType::Directory);
        dir.set_size(0);
        builder.append_data(&mut dir, "d/", &b""[..]).unwrap();
        let mut link = tar::Header::new_gnu();
        link.set_entry_type(tar::EntryType::Symlink);
        link.set_size(0);
        builder.append_link(&mut link, "l", "/etc/shadow").unwrap();
        let packed = builder.into_inner().unwrap();
        let mut names = 0;
        let stop = for_each(Kind::Tar, &packed, &mut Budget::new(), &mut |_, _, _| {
            names += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!((names, stop), (0, None));
    }

    fn walk(kind: Kind, packed: &[u8]) -> (Vec<u8>, Option<&'static str>) {
        let mut seen = Vec::new();
        let stop = for_each(kind, packed, &mut Budget::new(), &mut |_, data, _| {
            seen.extend_from_slice(&data);
            Ok(())
        })
        .unwrap();
        (seen, stop)
    }

    /// Bytes after the end of an archive are never silently skipped: they are scanned or the walk
    /// is incomplete. Otherwise a secret appended to a clean archive would exit 0.
    #[test]
    fn a_second_gzip_member_is_scanned_and_trailing_bytes_are_incomplete() {
        let both = [gzip(b"clean "), gzip(b"SECOND-MEMBER")].concat();
        assert_eq!(
            walk(Kind::Gzip, &both),
            (b"clean SECOND-MEMBER".to_vec(), None)
        );

        let trailing = [gzip(b"clean"), b"TRAILING-SECRET".to_vec()].concat();
        let (seen, stop) = walk(Kind::Gzip, &trailing);
        assert!(
            stop.is_some(),
            "bytes after the last member were skipped without a flag: {seen:?}"
        );
    }

    #[test]
    fn a_second_tar_is_scanned_and_trailing_bytes_are_incomplete() {
        let both = [tar(&[("a", b"clean")]), tar(&[("b", b"SECOND-TAR")])].concat();
        assert_eq!(walk(Kind::Tar, &both), (b"cleanSECOND-TAR".to_vec(), None));

        let trailing = [tar(&[("a", b"clean")]), b"TRAILING-SECRET".to_vec()].concat();
        let (seen, stop) = walk(Kind::Tar, &trailing);
        assert!(
            stop.is_some(),
            "bytes after the end marker were skipped without a flag: {seen:?}"
        );

        let padded = [tar(&[("a", b"clean")]), vec![0u8; 8192]].concat();
        assert_eq!(
            walk(Kind::Tar, &padded),
            (b"clean".to_vec(), None),
            "zero padding is normal"
        );
    }

    #[test]
    fn bytes_after_a_zip_are_incomplete() {
        let trailing = [zip(&[("a", b"clean")]), b"TRAILING-SECRET".to_vec()].concat();
        let (seen, stop) = walk(Kind::Zip, &trailing);
        assert!(
            stop.is_some(),
            "bytes after the zip were skipped without a flag: {seen:?}"
        );
    }

    fn tar_typed(kind: tar::EntryType, data: &[u8]) -> Vec<u8> {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(kind);
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_path("entry").unwrap();
        header.set_cksum();
        let mut builder = tar::Builder::new(Vec::new());
        builder.append(&header, data).unwrap();
        builder.into_inner().unwrap()
    }

    /// GNU tar and Python treat contiguous entries as regular files, so they hold data that must be
    /// read. Entries of other types carry no data; when one declares some anyway, GNU tar, bsdtar and
    /// Python read those bytes as more entries, so they are scanned as content and flagged.
    #[test]
    fn contiguous_entries_are_read_and_non_file_entries_with_data_are_scanned_and_flagged() {
        let contiguous = tar_typed(tar::EntryType::Continuous, b"CONTIGUOUS-DATA");
        assert_eq!(
            walk(Kind::Tar, &contiguous),
            (b"CONTIGUOUS-DATA".to_vec(), None)
        );

        for kind in [
            tar::EntryType::Symlink,
            tar::EntryType::Link,
            tar::EntryType::Directory,
            tar::EntryType::Fifo,
            tar::EntryType::new(b'Z'),
        ] {
            let carrier = tar_typed(kind, b"HIDDEN-DATA");
            assert_eq!(
                walk(Kind::Tar, &carrier),
                (b"HIDDEN-DATA".to_vec(), Some("tar entry type with data")),
                "{kind:?}"
            );
        }

        let empty_device = tar_typed(tar::EntryType::Char, b"");
        assert_eq!(
            walk(Kind::Tar, &empty_device),
            (Vec::new(), None),
            "devices carry no data"
        );
        let pax_global = tar_typed(
            tar::EntryType::XGlobalHeader,
            b"52 comment=git archive commit id\n",
        );
        assert_eq!(
            walk(Kind::Tar, &pax_global),
            (Vec::new(), None),
            "git archive writes one of these"
        );
    }

    /// Drops the first central-directory record, so the first local entry is no longer listed.
    fn unlist_first_entry(mut packed: Vec<u8>) -> Vec<u8> {
        let end = packed.len() - 22;
        let field = |bytes: &[u8], at: usize, width: usize| {
            bytes[at..at + width]
                .iter()
                .rev()
                .fold(0usize, |value, &byte| value << 8 | usize::from(byte))
        };
        let directory = field(&packed, end + 16, 4);
        let record = 46
            + field(&packed, directory + 28, 2)
            + field(&packed, directory + 30, 2)
            + field(&packed, directory + 32, 2);
        let count = (field(&packed, end + 10, 2) - 1) as u16;
        let size = (field(&packed, end + 12, 4) - record) as u32;
        packed[end + 8..end + 10].copy_from_slice(&count.to_le_bytes());
        packed[end + 10..end + 12].copy_from_slice(&count.to_le_bytes());
        packed[end + 12..end + 16].copy_from_slice(&size.to_le_bytes());
        packed.drain(directory..directory + record);
        packed
    }

    /// Every byte before the central directory belongs to a listed entry. A zip glued after another
    /// one, or a local entry the directory does not list, would otherwise never be read.
    #[test]
    fn zip_data_outside_the_listed_entries_is_incomplete() {
        let listed = zip(&[("a", b"clean"), ("b", b"also clean")]);
        assert_eq!(
            walk(Kind::Zip, &listed),
            (b"cleanalso clean".to_vec(), None)
        );

        let glued = [zip(&[("s", b"HIDDEN-FIRST-ZIP")]), zip(&[("c", b"clean")])].concat();
        let (seen, stop) = walk(Kind::Zip, &glued);
        assert_eq!(stop, Some("unreadable archive"), "{seen:?}");

        let unlisted = unlist_first_entry(zip(&[("s", b"UNLISTED-ENTRY"), ("c", b"clean")]));
        let (seen, stop) = walk(Kind::Zip, &unlisted);
        assert_eq!(stop, Some("unreadable archive"), "{seen:?}");
    }

    #[test]
    fn a_zip_comment_is_not_trailing_data() {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        writer.set_comment("an archive comment").unwrap();
        writer
            .start_file("a", zip::write::SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"clean").unwrap();
        let packed = writer.finish().unwrap().into_inner();
        assert_eq!(walk(Kind::Zip, &packed), (b"clean".to_vec(), None));
    }

    #[test]
    fn invalid_stream_and_exhausted_budget_stop_the_walk() {
        let mut broken = gzip(&[b'a'; 4096]);
        broken.truncate(12);
        let stop = for_each(Kind::Gzip, &broken, &mut Budget::new(), &mut |_, _, _| {
            Ok(())
        })
        .unwrap();
        assert_eq!(stop, Some("unreadable archive"));

        let mut small = Budget {
            bytes_left: 10,
            entries_left: 5,
        };
        let stop = for_each(
            Kind::Gzip,
            &gzip(&[b'a'; 100]),
            &mut small,
            &mut |_, _, _| Ok(()),
        )
        .unwrap();
        assert_eq!(stop, Some("expanded bytes limit"));

        let mut none = Budget {
            bytes_left: 100,
            entries_left: 0,
        };
        let stop = for_each(Kind::Gzip, &gzip(b"x"), &mut none, &mut |_, _, _| Ok(())).unwrap();
        assert_eq!(stop, Some("archive entry limit"));
    }

    #[test]
    fn fuzz_archives_never_panic_or_exceed_the_budget() {
        use std::time::Duration;
        let seeds = vec![
            gzip(b"hello GITHUB_TOKEN=abc"),
            tar(&[("a/b.txt", b"one"), ("c", b"two")]),
            zip(&[("x.txt", b"payload"), ("d/y", b"more")]),
            gzip(&tar(&[("n", b"nested")])),
        ];
        crate::fuzz_util::run(
            "archive::for_each",
            2,
            &seeds,
            Duration::from_secs(5),
            |input| {
                let Some(kind) = detect(input) else { return };
                let mut budget = Budget::new();
                let mut yielded = 0usize;
                let _ = for_each(kind, input, &mut budget, &mut |_, data, _| {
                    yielded += data.len();
                    Ok(())
                });
                assert!(yielded <= super::MAX_EXPANDED_BYTES);
            },
        );
    }
}
