//! Deterministic mutation fuzzing for the parsers that read untrusted bytes.
//! `BASSET_FUZZ_ITERS` raises the iteration count; `BASSET_FUZZ_SEED` changes the stream.

use std::time::{Duration, Instant};

pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) fn new(salt: u64) -> Self {
        let seed = std::env::var("BASSET_FUZZ_SEED")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1u64);
        Self(0x9E37_79B9_7F4A_7C15 ^ seed.wrapping_mul(0xD6E8_FEB8_6659_FD93) ^ salt)
    }

    pub(crate) fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub(crate) fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

const INTERESTING: &[&[u8]] = &[
    b"\x00",
    b"\xff",
    b"\n",
    b"\r\n",
    b"@@ -1 +1 @@\n",
    b"@@@ -1,2 -1 +1,3 @@@\n",
    b"18446744073709551615",
    b"-1",
    b"99999999999999999999",
    b"=",
    b"==",
    b"%",
    b"%zz",
    b"+/",
    b"-_",
    b"\xc3\xa9",
    b"\xf0\x9f\x98\x80",
    b"\xed\xa0\x80",
    b"ustar",
    b"PK\x03\x04",
    b"\x1f\x8b\x08",
    b"../",
    b"/",
];

pub(crate) fn mutate(rng: &mut Rng, seeds: &[Vec<u8>]) -> Vec<u8> {
    let mut data = seeds[rng.below(seeds.len())].clone();
    for _ in 0..1 + rng.below(6) {
        match rng.below(8) {
            0 if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] ^= 1 << rng.below(8);
            }
            1 if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] = rng.next() as u8;
            }
            2 => {
                let at = rng.below(data.len() + 1);
                let bytes = INTERESTING[rng.below(INTERESTING.len())];
                data.splice(at..at, bytes.iter().copied());
            }
            3 if !data.is_empty() => {
                let start = rng.below(data.len());
                let end = (start + 1 + rng.below(16)).min(data.len());
                data.drain(start..end);
            }
            4 => data.truncate(rng.below(data.len() + 1)),
            5 if !data.is_empty() => {
                let start = rng.below(data.len());
                let end = (start + 1 + rng.below(64)).min(data.len());
                let chunk = data[start..end].to_vec();
                let copies = 1 + rng.below(40);
                let at = rng.below(data.len() + 1);
                data.splice(at..at, chunk.repeat(copies));
            }
            6 => {
                let other = &seeds[rng.below(seeds.len())];
                if !other.is_empty() {
                    let start = rng.below(other.len());
                    let end = (start + 1 + rng.below(64)).min(other.len());
                    let at = rng.below(data.len() + 1);
                    data.splice(at..at, other[start..end].iter().copied());
                }
            }
            _ => {
                let at = rng.below(data.len() + 1);
                data.insert(at, rng.next() as u8);
            }
        }
        data.truncate(1 << 20);
    }
    data
}

/// Runs `target` on mutated inputs. Any panic or input slower than `limit` fails the test and
/// prints the input as hex so it can be turned into a regression test.
pub(crate) fn run(
    name: &str,
    salt: u64,
    seeds: &[Vec<u8>],
    limit: Duration,
    mut target: impl FnMut(&[u8]),
) {
    let iterations: usize = std::env::var("BASSET_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2_000);
    let mut rng = Rng::new(salt);
    for seed in seeds {
        target(seed);
    }
    for i in 0..iterations {
        let input = mutate(&mut rng, seeds);
        let started = Instant::now();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| target(&input)));
        assert!(
            outcome.is_ok(),
            "{name}: panic on iteration {i}, input hex {}",
            hex::encode(&input)
        );
        assert!(
            started.elapsed() < limit,
            "{name}: {:?} on iteration {i} (len {}), input hex {}",
            started.elapsed(),
            input.len(),
            hex::encode(&input)
        );
    }
}
