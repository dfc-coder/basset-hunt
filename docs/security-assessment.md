# Security assessment: Basset 1.0.2

Scope: the `basset` CLI, its release workflow, the GitHub Action, the pre-commit hook and the container image, at the commit that adds this file. Not in scope: the detection quality of third-party rule sets, GitHub's own infrastructure, and the contents of `vendor/secrets_scanner` beyond its dependency audit and the fuzzing below.

This is an engineering assessment with the evidence listed here. It is not a certification and does not claim OWASP compliance.

## Threat model

Basset is a local CLI, not a network service: there are no users, sessions, authentication or authorization to bypass. What matters:

| Trust boundary | Attacker-controlled | Asset at risk |
|---|---|---|
| Files, stdin, exports, archives, Git repositories being scanned | Every byte, names, repository config and attributes | The scanning host (code execution, file writes, memory/CPU), the credibility of a "clean" result |
| Custom `--rules` and `--baseline` files | Content, if taken from an untrusted branch | CPU/memory, suppressed findings |
| `--verify` network calls | Provider responses | The detected credential value |
| Release download (Action, manual install) | Network path to GitHub | The binary that will run in CI |
| CI workflows | Pull request content, third-party actions | Release integrity, tokens |

Abuse cases tested: decompression and nesting bombs, path traversal in archive names, hostile Git config/attributes, option injection through refs, catastrophic regexes, malformed diffs, evading detection by wrapping a secret, leaking a secret into output.

## Evidence

| Check | Result |
|---|---|
| Seeded mutation fuzzing of five parsers (decoder, gzip/zip/tar walker, unified diff, combined diff, record reader), 8 seeds x 500,000 iterations each, after the fixes | No panic, no input slower than the limit, no budget exceeded |
| Black-box hostile inputs against the binary (`tests/fuzz_cli.py`): 14 adversarial files, 9 hostile rule files, mutated archives, rules and baselines, 3 seeds x 300 iterations | Every run ended with exit 0/1/2 inside time and memory limits, no panic text, no files written, no secret in output |
| Decompression bomb (1 GiB of zeros in 1 MiB gzip) | Exit 2 (incomplete) in 0.09 s, 110 MB peak RSS |
| Hostile repository (`core.fsmonitor`, `core.pager`, diff/textconv/filter drivers, hooks path) scanned with `git`, `git-range`, `staged`, `fs` | No payload executed |
| Option-like refs (`--base=--output=...`, `-p`) and shell metacharacters | Rejected as invalid commit IDs, no file created |
| Four independent static reviews of the 1.0 change against its specs, each followed by reproduction of every finding | Found F6–F13; each was reproduced with a crafted input or test, fixed test-first and re-reviewed |
| Archive inputs that real tools produce: 147 zip/jar/whl files on a workstation, GNU tar in gnu, posix, ustar, v7 and oldgnu formats with links, hard links, directories and FIFOs, bsdtar, Python pax tars, `git archive` | No false "incomplete" from the F6–F10 checks |
| `cargo audit`, OSV-Scanner on `Cargo.lock` (re-run for 1.0.2) | No findings |
| Trivy (vulnerabilities, misconfiguration) | 2 MEDIUM in the vendored crate's own lockfile, fixed (see F3). For 1.0.2: 1 LOW, `DS-0026` (no `HEALTHCHECK`), not applicable to a container that runs one scan and exits |
| Semgrep `p/security-audit` on `src`, `tests`, `scripts`, workflows | 1 finding, fixed (F4); 0 findings for 1.0.2 |
| Gitleaks over all history at release time | 2 findings, both synthetic fixtures. A later scan found four; see the follow-up section below. Basset over its own history with the history baseline: 0 reported |
| Clippy | Style lints only (`type_complexity`, byte-string literals); no correctness or security lints |

## Follow-up verification for confidence filtering

The full test suite passed locally, including `cargo build --release --locked`, `cargo test --locked`, the vendored engine tests and sanitization check, IAM, benchmark gate/run/noise/action tests, end-to-end tests, 40 fuzz mutations, confidence-recall tests, strict OpenSpec validation, and the repository-history scan. The latter covered 953 documents: 141/141 findings were baselined, with `reported: 0` and `incomplete: 0`. CI run [46330171180](https://github.com/dfc-coder/basset-hunt/actions/runs/46330171180) also passed all jobs (Linux, Windows, container, benchmark and scan); its benchmark artifact matched the local noise block and non-time/non-RSS metrics.

Security scanner results and accepted temporary exceptions:

| Check | Result |
|---|---|
| Semgrep `p/security-audit` | 0 findings across 44 tracked files |
| `cargo audit` on the root `Cargo.lock` | 0 vulnerabilities |
| OSV-Scanner, recursive source scan | 5 advisories, all in `vendor/secrets_scanner/Cargo.lock`; none in the root lockfile |
| `cargo audit --file vendor/secrets_scanner/Cargo.lock` | 3 advisories (crossbeam-epoch, url and webpki-roots); its advisory database did not report the anyhow and rustix findings reported by OSV |
| Trivy, all severities | 0 dependency vulnerabilities; one LOW Dockerfile misconfiguration, `DS-0026` (no `HEALTHCHECK`), not applicable to this finite scan container |
| Gitleaks over Git history | 4 synthetic test/fuzz fixtures; no production credential was identified |

The five OSV findings are confined to the vendored crate's separate lockfile, which is not used to build the Basset binary. They are accepted temporarily because the vendor is expected to be removed; do not interpret this as a clean OSV result. Reassess them if that removal is deferred or the standalone vendor tests remain in use. The versions and advisories were: `anyhow 1.0.102` (RUSTSEC-2026-0190; fixed in 1.0.103), `crossbeam-epoch 0.9.18` (RUSTSEC-2026-0204; 0.9.20), `rustix 1.1.4` (RUSTSEC-2026-0486; 1.1.6), `url 2.5.8` (RUSTSEC-2026-0592; 2.5.9) and `webpki-roots 1.0.7` (RUSTSEC-2026-0381; 1.0.10). The `url` and `webpki-roots` versions are used by the optional updater feature, not the default standalone test build.

Gitleaks' four historical matches are in test or fuzz data at `tests/e2e.py:305`, `vendor/secrets_scanner/src/scanner/tests.rs:764`, `src/decode.rs:573` and `src/verify/providers.rs:121`. They are deliberately synthetic fixtures. No ignore rule was added, so Gitleaks continues to report them. `secure-check` therefore exits 1 because of the OSV and Gitleaks findings; this accepted exception does not mean every scanner returned clean.

## Confidence filtering and final local benchmark (unreleased)

This measurement uses local `develop` commit `b9c0e18`, not a published binary (the binary still reports version `1.0.2`). The default threshold is `medium`: 968 of 988 catalog rules are compiled; `--confidence low` compiles all 988 and `--confidence high` compiles 311. The benchmark used seed 1, Kingfisher 2.20.0, Gitleaks 8.30.1 and TruffleHog 3.100.1, without remote credential verification.

| Repository, fixed commit and scan mode | Basset locations | Kingfisher locations |
|---|---:|---:|
| `schollz/croc` (`91f07e7cecf0`, full Git history) | 0 | 0 |
| `rails/rails` (`3f290b759c8e`, snapshot) | 12 | 12 |
| `django/django` (`47fe39af56ec`, snapshot) | 1 | 2 |

These are unique path-and-line alert locations, not confirmed credentials or adjudicated false positives. On the synthetic corpus Basset found 52/52 positives (recall 1.0, precision 1.0, zero false positives); Kingfisher recall was 0.8269. The local run took 0.066 s for Basset and 0.065 s for Gitleaks; the gate permits up to 2× Gitleaks and passed. Timing is machine- and load-dependent. The `noise` block and all metrics other than time and peak RSS matched the `benchmark-report` artifact from [CI run 46330171180](https://github.com/dfc-coder/basset-hunt/actions/runs/46330171180), commit `f67657a`. No remote credential verification was performed.

Three retired Kingfisher rules (`kingfisher.credentials.1`, `kingfisher.smtp.1`, `kingfisher.jdbc.1`) were moved to `low` after inspecting the pinned noise corpus; the synthetic recall remained 52/52. At the default threshold those rules do not run. `--confidence low` includes them, but the placeholder safe-list still applies.

The safe-list only sees the captured value, never surrounding line context, and exempts `high`-confidence rules. Its URL category works only when a rule captures the complete credential URL on a reserved documentation host. It does not cover arbitrary documentation text, all placeholder conventions or contextual false positives. It can also discard real weak values such as `password`; there is no option to disable it. Counts from the three-repository corpus are limited evidence and do not establish a general false-positive rate.

## Findings

| ID | Severity | Finding | Status |
|---|---|---|---|
| F1 | High | A secret wrapped in 4 or more nested gzip layers (or one zip inside a zip at the depth limit) was scanned as raw compressed bytes and reported **clean** with `incomplete: 0`. An existing test even expected this. | Fixed: a nested archive that is not opened is reported as incomplete (exit 2), with a regression test. |
| F2 | Low | The decode byte budget did not count the 1-byte separator between segments, so decoded memory could exceed the budget by at most the segment cap. Found by fuzzing. | Fixed and covered by the fuzz test. |
| F3 | Medium | `rustls` 0.23.40 in `vendor/secrets_scanner/Cargo.lock` (two advisories; `cargo audit` and OSV did not report them, Trivy did). The published binary uses the root lockfile, which was already on 0.23.46. | Fixed: vendored lockfile updated, its 156 tests pass. |
| F4 | Low | `scripts/install.py` accepted `file://` URLs and followed redirects to any scheme. | Fixed: `file://` needs a test-only flag the Action never passes; redirects must stay on HTTPS. |
| F5 | Low | Workflows and the Action referenced third-party actions by mutable tag. | Fixed: pinned to commit SHAs with the tag in a comment. |
| F6 | High | Bytes the archive reader never reached were reported **clean**: a second gzip member (as written by `pigz` or by appending), a second tar after the end marker, and any data after a gzip, tar or zip. | Fixed in 1.0.2: every gzip member and every tar block is read; trailing data is incomplete (exit 2). |
| F7 | Medium | Reaching `--max-decode-depth` with another encoded layer left was silent, so eight Base64 layers exited 0. | Fixed in 1.0.2: incomplete (exit 2); `0` still turns decoding off on purpose. |
| F8 | Medium | Tar entries of type contiguous (`7`) and GNU sparse (`S`), which GNU tar and Python treat as files, were skipped. | Fixed in 1.0.2: read as files; unknown types with data are incomplete. |
| F9 | Medium | A zip glued after another zip, or a local entry the central directory does not list, was never read: the reader follows the last directory only. | Fixed in 1.0.2: listed entries must account for every byte before the directory, otherwise incomplete. |
| F10 | Medium | A tar link or directory that declares data hid whatever those bytes held. GNU tar, bsdtar, Python, Gitleaks and TruffleHog read them as more entries; Basset skipped them and exited 0. | Fixed in 1.0.2: the bytes are scanned (a hidden member is reported by name) and the scan is incomplete. |
| F11 | Low | The verification cache keyed AWS answers by key ID only, so a lone ID could inherit the answer computed for a document that also held its secret. | Fixed in 1.0.2: the cache key includes the secrets the answer depends on. |
| F12 | Medium | The PR workflow read the baseline from the PR's own checkout, so a fork could accept its own findings. | Mitigated in 1.0.2: fork PRs restore it from the base commit. Not an enforcement boundary: a fork runs its own copy of the workflow. |
| F13 | Low | The release workflow published after building and benchmarking, without running the tests. | Fixed in 1.0.2: publishing also needs the unit, vendored-engine and end-to-end tests. |

## OWASP Top 10 (2021) applied to this context

| Item | Assessment |
|---|---|
| A01 Broken Access Control | No access-control layer exists. The tool reads what the invoking user can read. Symlinks are not followed in `fs` (documented); they are skipped silently. The container needs a read-only mount. |
| A02 Cryptographic Failures | `--verify` uses TLS via rustls with certificate validation, fixed hosts, no redirects; credentials are never printed or hashed into output (tested with synthetic values, not proven for all paths). Baseline fingerprints cover location, not the secret value. |
| A03 Injection | Git is spawned without a shell, with literal pathspecs, `--no-ext-diff`, `--no-textconv`, `GIT_ALLOW_PROTOCOL=""` and object IDs validated before use. Tested with option-like and shell-like refs and a hostile repo. Rust `regex` has linear-time matching and size limits, so classic ReDoS does not apply; hostile rules finished in at most 3.6 s. |
| A04 Insecure Design | The main design risk was silent "clean" results. F1 and F6–F10 were exactly that and are fixed; the principle (anything not fully analyzed is exit 2) is covered by tests for limits, truncation, nesting, and unreadable archives. |
| A05 Security Misconfiguration | Workflows use least-privilege `permissions`; only the publish job gets `contents: write`. The container runs as non-root. SELinux hosts need an explicit option, documented. |
| A06 Vulnerable and Outdated Components | The release-time scans were clean after F3. A follow-up found five OSV advisories only in the separate vendored lockfile; the root lock remains clean. This is accepted temporarily pending vendor removal (see the follow-up verification above), not a clean result for every dependency scanner. |
| A07 Identification and Authentication Failures | Not applicable: no authentication. `--verify` sends provider credentials only to that provider. |
| A08 Software and Data Integrity Failures | The Action verifies SHA-256 before unpacking and fails without running the binary on a mismatch. Checksums come from the same origin as the archive, so they detect corruption and partial tampering, not a compromised release. Releases are not signed and have no provenance attestation. Actions are pinned to SHAs (F5). |
| A09 Security Logging and Monitoring Failures | Not applicable as a service. Errors name the reason without the secret. |
| A10 Server-Side Request Forgery | `--verify` is the only egress, to fixed official hosts, with no redirects, a 10 s timeout and per-host rate limits. No user-supplied URL is fetched. Proxy variables are honored, which is documented. |

Not applicable: OWASP API Security, LLM Top 10 and web ASVS chapters (no HTTP server, sessions or LLM). Mapping to ASVS or SAMM was not attempted.

## Live verification evidence

`--verify` was checked against the real services in three ways. None of them replaces a test of each provider with a real active and a real revoked credential.

| Check | Result |
|---|---|
| One made-up credential per provider (`scripts/probe-providers.py`, run by hand) | Every service rejected it as `inactive`; Azure gives `error` by design |
| OpenAI: one service-account key (`sk-svcacct-`) | `active` while valid, `inactive` after it was revoked |
| GitHub: one OAuth token (`gho_`) | `active`; not checked after revocation |
| Slack, Google, AWS, OpenRouter, Azure, probed by hand with made-up values | Slack `invalid_auth`, Google `400 API_KEY_INVALID`, AWS `InvalidClientTokenId`, OpenRouter `401`; Azure answered `401` to a made-up token and `302` without credentials, so its `203` refusal was never observed and Azure can confirm `active` only |

Defects found only by contact with the real services (all fixed in the 1.0.x line):

- A detector captured the newline after the secret, so Stripe, npm, Google and Anthropic keys were `unsupported` and never sent.
- A live key's large answer (a list of models) exceeded an 8 KiB body limit and became `error`, so an active key could not be reported `active`, and `--only-verified` dropped it.
- AWS can reject a valid secret that follows another one for the same key ID; the verifier now resubmits a mismatch once. This comes from TruffleHog's documented behavior and has not been reproduced with a live AWS key.

Not validated with a real credential: GitLab, Stripe, npm, Anthropic, Google, Slack, Azure and AWS; and any non-`svcacct` OpenAI key.

## Archive completeness compared

The F6–F10 inputs, each with one synthetic secret, run without live verification:

| Input | Basset 1.0.2 | Gitleaks 8.30.1 | TruffleHog 3.100.1 | Kingfisher 2.20.0 |
|---|---|---|---|---|
| gzip, tar, zip with the secret in the first entry (control) | found | found | found | found |
| Second gzip member | found | found | found | missed |
| Second tar after the end marker | found | missed | missed | missed |
| Data after a gzip or tar; zip glued after another zip | incomplete (exit 2) | missed | missed | missed |
| Contiguous or sparse tar entry | found | found | found | missed |
| Tar link or directory carrying a hidden member | found, incomplete | found | found | missed |
| Eight nested Base64 layers | incomplete (exit 2) | missed | missed | missed |

"Missed" means no finding and a result that looks clean; none of the other tools reported the scan as partial. This measures completeness on crafted inputs only. It says nothing about detection quality or speed: on a 6,500-commit repository and a 920 MB source tree, Basset was 10–15 times slower than Kingfisher and reported far more generic-rule findings that were not reviewed.

## What was not covered

- **Fuzzing is mutation-based and seeded, not coverage-guided.** No `cargo-fuzz` or nightly toolchain was available. Coverage-guided fuzzing (libFuzzer or AFL) would reach deeper states.
- **The vendored detection engine was audited for dependencies and exercised through the CLI**, not fuzzed on its own.
- **Live verification has few real credentials behind it**: see "Live verification evidence". Only OpenAI and GitHub were checked with real credentials; the other eight providers were checked with made-up ones.
- **No penetration test, no review of GitHub account or repository settings**, and no assessment of the macOS and arm64 builds beyond compilation and a smoke test.
- **Release provenance:** no signing, SLSA attestation or reproducible-build check.
- **`fs` skips symlinks silently**, so a secret reachable only through a symlink is not scanned. This is a documented choice and a possible evasion if you rely on `fs` alone.
- **Archive formats and metadata:** bzip2, xz, zstd, 7z and rar are scanned as raw bytes without being reported incomplete, and archive metadata (gzip header names and comments, zip comments, tar names and pax records) is not scanned.
- Unfixed Clippy style lints.

## Reproduce

```bash
cargo test --locked                                   # includes the parser fuzz tests (2,000 iterations each)
BASSET_FUZZ_SEED=7 BASSET_FUZZ_ITERS=500000 cargo test --release --locked fuzz
python3 tests/fuzz_cli.py target/release/basset 300
cargo audit; osv-scanner scan source --lockfile Cargo.lock; trivy fs --scanners vuln,misconfig .
semgrep scan --metrics=off --config p/security-audit src tests scripts .github
```
