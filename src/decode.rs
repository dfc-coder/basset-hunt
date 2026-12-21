use std::ops::Range;

use base64::engine::general_purpose::{STANDARD_PAD_INDIFFERENT, URL_SAFE_PAD_INDIFFERENT};
use base64::{DecodeSliceError, Engine as _};

pub(crate) const MAX_DECODED_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_BASE64_SEGMENTS: usize = 4096;
const MIN_ENCODED_CHARS: usize = 16;
const MIN_PERCENT_CHARS: usize = 8;
// 14 chars plus `==` padding is the shortest candidate that reaches MIN_ENCODED_CHARS.
const MIN_BASE64_RUN: usize = MIN_ENCODED_CHARS - 2;
const SEPARATOR: u8 = b'\n';

pub(crate) struct Segment {
    pub(crate) decoded_range: Range<usize>,
    pub(crate) line: usize,
    pub(crate) column: usize,
    pub(crate) column_utf16: usize,
    pub(crate) input_start: usize,
    /// Encodings from the outermost to the innermost, e.g. `base64>hex`.
    pub(crate) chain: String,
}

pub(crate) struct Document {
    pub(crate) bytes: Vec<u8>,
    pub(crate) segments: Vec<Segment>,
    pub(crate) truncated: bool,
}

#[derive(Clone, Copy)]
struct Position {
    line: usize,
    column: usize,
    column_utf16: usize,
    utf8_remaining: u8,
}

impl Position {
    const START: Self = Self {
        line: 1,
        column: 1,
        column_utf16: 1,
        utf8_remaining: 0,
    };

    fn advance(&mut self, byte: u8) {
        if byte == b'\n' {
            self.line += 1;
            self.column = 1;
            self.column_utf16 = 1;
            self.utf8_remaining = 0;
        } else {
            self.column += 1;
            let width = if (0x80..=0xbf).contains(&byte) && self.utf8_remaining > 0 {
                self.utf8_remaining -= 1;
                0
            } else {
                self.utf8_remaining = match byte {
                    0xc2..=0xdf => 1,
                    0xe0..=0xef => 2,
                    0xf0..=0xf4 => 3,
                    _ => 0,
                };
                if (0xf0..=0xf4).contains(&byte) { 2 } else { 1 }
            };
            self.column_utf16 += width;
        }
    }
}

/// Decodes `input` into layers, each one decoded from the previous layer.
/// Segments report the position of the outermost encoded segment in `input`.
/// `byte_budget` is spent by every decoded byte and is shared by the caller
/// across everything expanded from one root document.
pub(crate) fn expand(input: &[u8], max_depth: u32, byte_budget: &mut usize) -> Vec<Document> {
    let mut layers: Vec<Document> = Vec::new();
    let mut bytes_left = *byte_budget;
    let mut segments_left = MAX_BASE64_SEGMENTS;
    let mut stopped_by_depth = max_depth > 0;
    for _ in 0..max_depth {
        let source = layers
            .last()
            .map_or(input, |parent| parent.bytes.as_slice());
        let mut layer = decode_with_limits(source, bytes_left, segments_left);
        if let Some(parent) = layers.last() {
            for segment in &mut layer.segments {
                let origin = parent
                    .segments
                    .iter()
                    .find(|origin| origin.decoded_range.contains(&segment.input_start));
                if let Some(origin) = origin {
                    segment.line = origin.line;
                    segment.column = origin.column;
                    segment.column_utf16 = origin.column_utf16;
                    segment.chain = format!("{}>{}", origin.chain, segment.chain);
                }
            }
        }
        bytes_left -= layer.bytes.len();
        segments_left -= layer.segments.len();
        let finished = layer.segments.is_empty() || layer.truncated;
        if !layer.segments.is_empty() || layer.truncated {
            layers.push(layer);
        }
        if finished {
            stopped_by_depth = false;
            break;
        }
    }
    // The depth limit hides whatever the last layer still encodes, so it counts as a limit like the
    // byte and segment budgets. The probe's output is dropped and spends no budget.
    if stopped_by_depth && let Some(last) = layers.last_mut() {
        let rest = decode_with_limits(&last.bytes, bytes_left, segments_left);
        last.truncated |= !rest.segments.is_empty() || rest.truncated;
    }
    *byte_budget = bytes_left;
    layers
}

struct DecodeBuilder<'a> {
    input: &'a [u8],
    byte_limit: usize,
    segment_limit: usize,
    candidates: usize,
    decoded_bytes: usize,
    scratch: Vec<u8>,
    document: Document,
    // Line/column are only needed for accepted segments, so they are computed
    // lazily and incrementally instead of tracking every input byte.
    cursor: Position,
    cursor_offset: usize,
}

impl DecodeBuilder<'_> {
    fn try_candidate(&mut self, start: usize, end: usize) -> bool {
        if end - start < MIN_ENCODED_CHARS {
            return true;
        }
        let remaining = self.byte_limit.saturating_sub(self.decoded_bytes);
        let output_limit = remaining.saturating_add(2);
        let estimate = base64::decoded_len_estimate(end - start);
        let output_len = estimate.min(output_limit);
        if self.scratch.len() < output_len {
            self.scratch.resize(output_len, 0);
        }

        let candidate = &self.input[start..end];
        let engine = if candidate.iter().any(|&byte| matches!(byte, b'-' | b'_')) {
            &URL_SAFE_PAD_INDIFFERENT
        } else {
            &STANDARD_PAD_INDIFFERENT
        };
        let decoded_len = match engine.decode_slice(candidate, &mut self.scratch[..output_len]) {
            Ok(decoded_len) => decoded_len,
            Err(DecodeSliceError::DecodeError(_)) => return true,
            Err(DecodeSliceError::OutputSliceTooSmall) => {
                self.document.truncated = true;
                return false;
            }
        };
        self.accept(decoded_len, start, "base64")
    }

    fn locate(&mut self, offset: usize) -> Position {
        if offset < self.cursor_offset {
            self.cursor = Position::START;
            self.cursor_offset = 0;
        }
        for &byte in &self.input[self.cursor_offset..offset] {
            self.cursor.advance(byte);
        }
        self.cursor_offset = offset;
        self.cursor
    }

    /// Stores `scratch[..decoded_len]` as a segment unless it is noise or over budget.
    fn accept(&mut self, decoded_len: usize, start: usize, kind: &str) -> bool {
        let separator = usize::from(!self.document.segments.is_empty());
        let remaining = self.byte_limit.saturating_sub(self.decoded_bytes);
        if decoded_len + separator > remaining {
            self.document.truncated = true;
            return false;
        }

        if !looks_like_text(&self.scratch[..decoded_len]) {
            return true;
        }
        if self.candidates == self.segment_limit {
            self.document.truncated = true;
            return false;
        }
        self.candidates += 1;
        let position = self.locate(start);

        if !self.document.segments.is_empty() {
            self.document.bytes.push(SEPARATOR);
        }
        let decoded_start = self.document.bytes.len();
        self.document
            .bytes
            .extend_from_slice(&self.scratch[..decoded_len]);
        self.document.segments.push(Segment {
            decoded_range: decoded_start..self.document.bytes.len(),
            line: position.line,
            column: position.column,
            column_utf16: position.column_utf16,
            input_start: start,
            chain: kind.to_owned(),
        });
        self.decoded_bytes += decoded_len + separator;
        true
    }
}

/// Hashes, fingerprints and identifiers are often valid Base64 but decode to
/// binary noise; only mostly-printable output can hold a detectable secret.
fn looks_like_text(bytes: &[u8]) -> bool {
    let printable = bytes
        .iter()
        .filter(|&&byte| matches!(byte, b'\n' | b'\r' | b'\t' | 0x20..=0x7e))
        .count();
    printable * 10 >= bytes.len() * 9
}

fn decode_with_limits(input: &[u8], byte_limit: usize, segment_limit: usize) -> Document {
    let mut builder = DecodeBuilder {
        input,
        byte_limit,
        segment_limit,
        candidates: 0,
        decoded_bytes: 0,
        scratch: Vec::new(),
        document: Document {
            bytes: Vec::new(),
            segments: Vec::new(),
            truncated: false,
        },
        cursor: Position::START,
        cursor_offset: 0,
    };
    for_each_run(
        input,
        MIN_BASE64_RUN,
        is_base64_byte,
        |run_start, run_end| {
            let padding_end = match trailing_padding(input, run_end) {
                Padding::None => run_end,
                Padding::Valid(end) => end,
                Padding::Invalid => return true,
            };
            if !builder.try_candidate(run_start, padding_end) {
                return false;
            }
            if input[run_start..run_end].contains(&b'/') {
                let mut component_start = run_start;
                for (offset, &byte) in input[run_start..run_end].iter().enumerate() {
                    if byte != b'/' {
                        continue;
                    }
                    let slash = run_start + offset;
                    if slash > component_start && !builder.try_candidate(component_start, slash) {
                        break;
                    }
                    component_start = slash + 1;
                }
                if builder.document.truncated {
                    return false;
                }
                if component_start < run_end && !builder.try_candidate(component_start, padding_end)
                {
                    return false;
                }
            }
            true
        },
    );

    if !builder.document.truncated {
        scan_hex(&mut builder);
    }
    if !builder.document.truncated {
        scan_percent(&mut builder);
    }
    builder.document
}

/// Percent candidates are whitespace/quote-delimited words with a valid `%XX` escape.
/// The scan jumps between `%` bytes instead of walking every word.
fn scan_percent(builder: &mut DecodeBuilder<'_>) {
    let input = builder.input;
    let delimiter = |byte: u8| byte.is_ascii_whitespace() || matches!(byte, b'"' | b'\'');
    let mut index = 0usize;
    while let Some(offset) = input[index..].iter().position(|&byte| byte == b'%') {
        let percent = index + offset;
        let start = input[..percent]
            .iter()
            .rposition(|&byte| delimiter(byte))
            .map_or(0, |i| i + 1);
        let start = start.max(index);
        let end = input[percent..]
            .iter()
            .position(|&byte| delimiter(byte))
            .map_or(input.len(), |i| percent + i);
        index = end;
        let word = &input[start..end];
        if word.len() < MIN_PERCENT_CHARS {
            continue;
        }
        if builder.scratch.len() < word.len() {
            builder.scratch.resize(word.len(), 0);
        }
        let mut decoded_len = 0;
        let mut escapes = 0;
        let mut cursor = 0;
        while cursor < word.len() {
            let escaped = match word[cursor..] {
                [b'%', high, low, ..] => {
                    hex_value(high).zip(hex_value(low)).map(|(h, l)| h << 4 | l)
                }
                _ => None,
            };
            builder.scratch[decoded_len] = escaped.unwrap_or(word[cursor]);
            decoded_len += 1;
            cursor += if escaped.is_some() { 3 } else { 1 };
            escapes += usize::from(escaped.is_some());
        }
        if escapes == 0 {
            continue;
        }
        if !builder.accept(decoded_len, start, "percent") {
            break;
        }
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    (byte as char).to_digit(16).map(|digit| digit as u8)
}

/// Hex candidates are whole alphanumeric words made only of hex digits.
fn scan_hex(builder: &mut DecodeBuilder<'_>) {
    let input = builder.input;
    for_each_run(
        input,
        MIN_ENCODED_CHARS,
        |byte| byte.is_ascii_hexdigit(),
        |start, end| {
            let digits = end - start;
            let bounded = (start == 0 || !input[start - 1].is_ascii_alphanumeric())
                && (end == input.len() || !input[end].is_ascii_alphanumeric());
            if !bounded || digits % 2 != 0 {
                return true;
            }
            let decoded_len = digits / 2;
            if builder.scratch.len() < decoded_len {
                builder.scratch.resize(decoded_len, 0);
            }
            if hex::decode_to_slice(&input[start..end], &mut builder.scratch[..decoded_len])
                .is_err()
            {
                return true;
            }
            builder.accept(decoded_len, start, "hex")
        },
    );
}

/// Calls `visit(start, end)` for every maximal run of `in_class` bytes that is at
/// least `min_len` long, stopping when it returns false. A run that long must
/// contain a position that is `min_len - 1` modulo `min_len`, so only those
/// positions are probed and most of the input is never read.
fn for_each_run(
    input: &[u8],
    min_len: usize,
    in_class: impl Fn(u8) -> bool,
    mut visit: impl FnMut(usize, usize) -> bool,
) {
    let mut probe = min_len - 1;
    while probe < input.len() {
        if !in_class(input[probe]) {
            probe += min_len;
            continue;
        }
        let mut start = probe;
        while start > 0 && in_class(input[start - 1]) {
            start -= 1;
        }
        let mut end = probe + 1;
        while end < input.len() && in_class(input[end]) {
            end += 1;
        }
        if end - start >= min_len && !visit(start, end) {
            return;
        }
        probe = end + (2 * min_len - 1 - end % min_len) % min_len;
    }
}

#[derive(Clone, Copy)]
enum Padding {
    None,
    Valid(usize),
    Invalid,
}

fn trailing_padding(input: &[u8], run_end: usize) -> Padding {
    let mut end = run_end;
    while end < input.len() && input[end] == b'=' {
        end += 1;
    }
    let count = end - run_end;
    if count == 0 || (end < input.len() && is_base64_byte(input[end])) {
        return Padding::None;
    }
    if count <= 2 {
        Padding::Valid(end)
    } else {
        Padding::Invalid
    }
}

fn is_base64_byte(byte: u8) -> bool {
    const TABLE: [bool; 256] = {
        let mut table = [false; 256];
        let mut byte = 0;
        while byte < 256 {
            let b = byte as u8;
            table[byte] = b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_');
            byte += 1;
        }
        table
    };
    TABLE[byte as usize]
}

#[cfg(test)]
mod tests {
    use super::{MAX_BASE64_SEGMENTS, MAX_DECODED_BYTES, decode_with_limits};
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE};

    fn base64_layer(input: &[u8]) -> super::Document {
        decode_with_limits(input, MAX_DECODED_BYTES, MAX_BASE64_SEGMENTS)
    }

    fn decoded(bytes: &[u8]) -> Vec<Vec<u8>> {
        let document = base64_layer(bytes);
        document
            .segments
            .iter()
            .map(|segment| document.bytes[segment.decoded_range.clone()].to_vec())
            .collect()
    }

    #[test]
    fn decodes_standard_and_url_safe_with_either_padding_form() {
        let standard = STANDARD.encode(b"synthetic token payload");
        let url_payload = b"\xfb\xff synthetic token payload";
        let url_safe = URL_SAFE.encode(url_payload);
        assert_eq!(
            decoded(standard.as_bytes()),
            vec![b"synthetic token payload".to_vec()]
        );
        assert_eq!(
            decoded(standard.trim_end_matches('=').as_bytes()),
            vec![b"synthetic token payload".to_vec()]
        );
        assert_eq!(decoded(url_safe.as_bytes()), vec![url_payload.to_vec()]);
        assert_eq!(
            decoded(url_safe.trim_end_matches('=').as_bytes()),
            vec![url_payload.to_vec()]
        );
    }

    #[test]
    fn finds_assignment_values_and_url_path_segments() {
        let standard = STANDARD.encode(b"synthetic token payload");
        let assignment = format!("TOKEN={standard}");
        let found = base64_layer(assignment.as_bytes());
        assert_eq!(found.segments.len(), 1);
        assert_eq!(found.segments[0].column, 7);

        let url_payload = URL_SAFE.encode(b"synthetic token payload");
        let path = format!("host/path/{url_payload}");
        let found = base64_layer(path.as_bytes());
        assert!(found.segments.iter().any(|segment| {
            found.bytes[segment.decoded_range.clone()] == *b"synthetic token payload"
                && segment.column == 11
        }));
    }

    #[test]
    fn maps_line_and_utf16_column_of_encoded_segment() {
        let encoded = STANDARD.encode(b"synthetic token payload");
        let input = format!("\u{1f600} TOKEN={encoded}");
        let found = base64_layer(input.as_bytes());
        let segment = &found.segments[0];
        assert_eq!(segment.line, 1);
        assert_eq!(segment.column, 12);
        assert_eq!(segment.column_utf16, 10);
    }

    #[test]
    fn rejects_short_or_malformed_candidates() {
        assert!(decoded(b"abcdefghijklmno").is_empty());
        assert!(decoded(b"abcdefghijklmnop====").is_empty());
        assert!(decoded(b"abcdefghijklmnop=== ").is_empty());
    }

    #[test]
    fn byte_and_segment_limits_mark_partial_results() {
        let token = STANDARD.encode(b"synthetic token payload");
        let input = format!("{token} {token}");
        let by_bytes = decode_with_limits(input.as_bytes(), 23, 10);
        assert_eq!(by_bytes.segments.len(), 1);
        assert!(by_bytes.truncated);

        let by_segments = decode_with_limits(input.as_bytes(), MAX_DECODED_BYTES, 1);
        assert_eq!(by_segments.segments.len(), 1);
        assert!(by_segments.truncated);
        assert_eq!(MAX_BASE64_SEGMENTS, 4096);
    }

    #[test]
    fn derived_document_keeps_separate_segment_ranges() {
        let first = STANDARD.encode(b"first synthetic payload");
        let second = STANDARD.encode(b"second synthetic payload");
        let document = base64_layer(format!("{first} {second}").as_bytes());
        assert_eq!(document.segments.len(), 2);
        assert_ne!(
            document.segments[0].decoded_range.end,
            document.segments[1].decoded_range.start
        );
        assert_eq!(
            document.bytes[document.segments[0].decoded_range.end],
            b'\n'
        );
        assert!(!document.truncated);
    }

    #[test]
    fn expands_nested_layers_with_chain_and_outer_position() {
        let inner = STANDARD.encode(b"synthetic token payload");
        let outer = STANDARD.encode(inner.as_bytes());
        let input = format!("line\nTOKEN={outer}");
        let layers = super::expand(input.as_bytes(), 5, &mut { MAX_DECODED_BYTES });
        assert_eq!(layers.len(), 2);
        let last = &layers[1].segments[0];
        assert_eq!(
            layers[1].bytes[last.decoded_range.clone()],
            *b"synthetic token payload"
        );
        assert_eq!((last.line, last.column), (2, 7));
        assert_eq!(last.chain, "base64>base64");
        assert_eq!(layers[0].segments[0].chain, "base64");
    }

    #[test]
    fn depth_limits_the_number_of_layers() {
        let inner = STANDARD.encode(b"synthetic token payload");
        let outer = STANDARD.encode(inner.as_bytes());
        assert!(super::expand(outer.as_bytes(), 0, &mut { MAX_DECODED_BYTES }).is_empty());
        assert_eq!(
            super::expand(outer.as_bytes(), 1, &mut { MAX_DECODED_BYTES }).len(),
            1
        );
    }

    /// Stopping at the depth limit while the last layer still holds an encoded segment leaves bytes
    /// unseen, so it must be flagged like any other limit. Depth 0 is an explicit opt-out.
    #[test]
    fn reaching_the_depth_limit_with_more_to_decode_is_flagged() {
        let inner = STANDARD.encode(b"synthetic token payload");
        let outer = STANDARD.encode(inner.as_bytes());
        let flagged = |depth| {
            super::expand(outer.as_bytes(), depth, &mut { MAX_DECODED_BYTES })
                .iter()
                .any(|layer| layer.truncated)
        };
        assert!(flagged(1), "one layer decoded and another is left");
        assert!(!flagged(2), "everything was decoded");
        assert!(!flagged(5));
        assert!(!flagged(0), "depth 0 turns decoding off on purpose");
        let flat = STANDARD.encode(b"synthetic token payload");
        assert!(
            !super::expand(flat.as_bytes(), 1, &mut { MAX_DECODED_BYTES })
                .iter()
                .any(|layer| layer.truncated)
        );
    }

    #[test]
    fn decodes_hex_words_and_nested_base64_then_hex() {
        let hex_token = hex::encode(b"synthetic token payload");
        let found = base64_layer(format!("KEY={hex_token}").as_bytes());
        assert_eq!(found.segments.len(), 1);
        assert_eq!(found.segments[0].chain, "hex");
        assert_eq!(found.segments[0].column, 5);

        let outer = STANDARD.encode(hex_token.as_bytes());
        let layers = super::expand(format!("x {outer}").as_bytes(), 5, &mut {
            MAX_DECODED_BYTES
        });
        assert_eq!(layers.len(), 2);
        assert_eq!(layers[1].segments[0].chain, "base64>hex");
        assert_eq!(layers[1].segments[0].column, 3);
    }

    #[test]
    fn ignores_odd_short_embedded_and_binary_hex() {
        assert!(base64_layer(b"abcdef012345678").segments.is_empty());
        assert!(
            base64_layer(format!("zz{}", hex::encode(b"synthetic payload")).as_bytes())
                .segments
                .iter()
                .all(|s| s.chain != "hex")
        );
        assert!(
            base64_layer(
                hex::encode([0xffu8, 0xfe, 0x00, 0x01, 0x80, 0x81, 0x90, 0x91]).as_bytes()
            )
            .segments
            .is_empty()
        );
    }

    #[test]
    fn decodes_percent_escapes_and_chains_with_base64() {
        let found = base64_layer(b"url=password%3Dsynthetic%20value&x=1 plain");
        assert_eq!(found.segments.len(), 1);
        assert_eq!(found.segments[0].chain, "percent");
        assert_eq!(found.segments[0].column, 1);
        assert_eq!(
            &found.bytes[found.segments[0].decoded_range.clone()],
            b"url=password=synthetic value&x=1"
        );

        let outer = STANDARD.encode(b"password%3Dsynthetic%20value");
        let layers = super::expand(format!("k {outer}").as_bytes(), 5, &mut {
            MAX_DECODED_BYTES
        });
        assert_eq!(layers[1].segments[0].chain, "base64>percent");
    }

    #[test]
    fn ignores_words_without_valid_escapes() {
        assert!(
            base64_layer(b"plain-text-without-escapes 100%")
                .segments
                .is_empty()
        );
        assert!(base64_layer(b"bad%zzescape%2 value").segments.is_empty());
    }

    #[test]
    fn fuzz_expand_never_panics_or_exceeds_the_budget() {
        use std::time::Duration;
        // Encoded at runtime so no token-shaped literal sits in the source: history scans key
        // findings by line and column, and any edit above would otherwise need new baseline entries.
        let token = STANDARD.encode(["ghp_", "0123456789abcdefghijklmnopqrstuvwxyz"].concat());
        let seeds: Vec<Vec<u8>> = [
            format!("TOKEN={token}\n"),
            "a=6768705f30313233343536373839616263646566676869\nb=%67%68%70%5f%41\n".to_owned(),
            "https://x.invalid/QUJDREVGR0hJSkxNTk9QUVJTVFVWV1hZWg/path?k=v&t=aGVsbG8gd29ybGQgaGVsbG8gd29ybGQ=".to_owned(),
            "\u{e9}\u{1F600} QUJD REVG ====  ----__ \r\n\t".to_owned(),
        ]
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();
        crate::fuzz_util::run(
            "decode::expand",
            1,
            &seeds,
            Duration::from_secs(2),
            |input| {
                let mut budget = 4096usize;
                let layers = super::expand(input, 4, &mut budget);
                let decoded: usize = layers.iter().map(|layer| layer.bytes.len()).sum();
                assert!(
                    decoded <= 4096,
                    "decoded {decoded} bytes against a 4096 budget"
                );
            },
        );
    }
}
