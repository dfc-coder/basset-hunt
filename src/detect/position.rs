#[derive(Clone, Copy)]
pub(super) struct Position {
    pub(super) line: usize,
    pub(super) col: usize,
    pub(super) col_utf16: usize,
}

pub(super) fn positions(input: &[u8], offsets: impl Iterator<Item = usize>) -> Vec<Position> {
    let mut queries: Vec<_> = offsets
        .enumerate()
        .map(|(slot, byte)| (byte, slot))
        .collect();
    if queries.is_empty() {
        return Vec::new();
    }
    queries.sort_unstable();
    let mut position = Position {
        line: 1,
        col: 1,
        col_utf16: 1,
    };
    let mut result = vec![position; queries.len()];
    let mut queries = queries.into_iter().peekable();
    let mut byte = 0;
    // Walk the input once so many matches on one non-ASCII line don't repeatedly decode its prefix.
    let mut step = |width, utf16, newline| {
        let end = byte + width;
        while let Some(&(target, slot)) = queries.peek() {
            if target >= end {
                break;
            }
            let extra = target - byte;
            result[slot] = Position {
                col: position.col + extra,
                // A UTF-8 prefix ending inside a scalar decodes as one replacement character.
                col_utf16: position.col_utf16 + usize::from(extra != 0),
                ..position
            };
            queries.next();
        }
        byte = end;
        if newline {
            position.line += 1;
            position.col = 1;
            position.col_utf16 = 1;
        } else {
            position.col += width;
            position.col_utf16 += utf16;
        }
        queries.peek().is_none()
    };
    for chunk in input.utf8_chunks() {
        for ch in chunk.valid().chars() {
            if step(ch.len_utf8(), ch.len_utf16(), ch == '\n') {
                return result;
            }
        }
        if !chunk.invalid().is_empty() && step(chunk.invalid().len(), 1, false) {
            return result;
        }
    }
    step(1, 1, false); // An exclusive match end may be exactly EOF.
    result
}
