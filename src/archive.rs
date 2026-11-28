use std::io::Read;

use anyhow::Result;
use flate2::read::GzDecoder;

pub(crate) const MAX_EXPANDED_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_ENTRIES: usize = 10_000;

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Gzip,
}

/// Shared by a top-level document and everything expanded from it.
pub(crate) struct Budget {
    bytes_left: usize,
    entries_left: usize,
}

impl Budget {
    pub(crate) fn new() -> Self {
        Self { bytes_left: MAX_EXPANDED_BYTES, entries_left: MAX_ENTRIES }
    }

    fn take_entry(&mut self) -> Result<(), &'static str> {
        self.entries_left = self.entries_left.checked_sub(1).ok_or("archive entry limit")?;
        Ok(())
    }

    /// Reads at most the remaining expanded-bytes budget, never more.
    fn read(&mut self, source: impl Read) -> Result<Vec<u8>, &'static str> {
        let mut data = Vec::new();
        source
            .take(self.bytes_left as u64 + 1)
            .read_to_end(&mut data)
            .map_err(|_| "unreadable archive")?;
        self.bytes_left = self.bytes_left.checked_sub(data.len()).ok_or("expanded bytes limit")?;
        Ok(data)
    }
}

pub(crate) fn detect(bytes: &[u8]) -> Option<Kind> {
    bytes.starts_with(&[0x1f, 0x8b, 0x08]).then_some(Kind::Gzip)
}

/// Calls `visit` for each entry held in memory. `Ok(Some(reason))` means the
/// expansion stopped early and the analysis is incomplete.
pub(crate) fn for_each(
    kind: Kind,
    bytes: &[u8],
    budget: &mut Budget,
    visit: &mut dyn FnMut(Option<&str>, Vec<u8>, &mut Budget) -> Result<()>,
) -> Result<Option<&'static str>> {
    match kind {
        Kind::Gzip => {
            if let Err(reason) = budget.take_entry() {
                return Ok(Some(reason));
            }
            match budget.read(GzDecoder::new(bytes)) {
                Ok(data) => visit(None, data, budget)?,
                Err(reason) => return Ok(Some(reason)),
            }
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
        let stop = for_each(Kind::Gzip, &packed, &mut Budget::new(), &mut |name, data, _| {
            assert!(name.is_none());
            seen.push(data);
            Ok(())
        })
        .unwrap();
        assert!(stop.is_none());
        assert_eq!(seen, vec![b"synthetic payload".to_vec()]);
    }

    #[test]
    fn invalid_stream_and_exhausted_budget_stop_the_walk() {
        let mut broken = gzip(&[b'a'; 4096]);
        broken.truncate(12);
        let stop = for_each(Kind::Gzip, &broken, &mut Budget::new(), &mut |_, _, _| Ok(())).unwrap();
        assert_eq!(stop, Some("unreadable archive"));

        let mut small = Budget { bytes_left: 10, entries_left: 5 };
        let stop = for_each(Kind::Gzip, &gzip(&[b'a'; 100]), &mut small, &mut |_, _, _| Ok(())).unwrap();
        assert_eq!(stop, Some("expanded bytes limit"));

        let mut none = Budget { bytes_left: 100, entries_left: 0 };
        let stop = for_each(Kind::Gzip, &gzip(b"x"), &mut none, &mut |_, _, _| Ok(())).unwrap();
        assert_eq!(stop, Some("archive entry limit"));
    }
}
