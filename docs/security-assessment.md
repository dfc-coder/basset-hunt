# Security assessment: Basset 1.0.1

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
| `cargo audit`, OSV-Scanner on `Cargo.lock` | No findings |
| Trivy (vulnerabilities, misconfiguration) | 2 MEDIUM in the vendored crate's own lockfile, fixed (see F3); clean afterwards |
| Semgrep `p/security-audit` on `src`, `tests`, `scripts`, workflows | 1 finding, fixed (F4); clean afterwards |
| Gitleaks over all history | 1 finding: an old synthetic GitLab fixture, already in the baseline |
| Clippy | Style lints only (`type_complexity`, byte-string literals); no correctness or security lints |

## Findings

| ID | Severity | Finding | Status |
|---|---|---|---|
| F1 | High | A secret wrapped in 4 or more nested gzip layers (or one zip inside a zip at the depth limit) was scanned as raw compressed bytes and reported **clean** with `incomplete: 0`. An existing test even expected this. | Fixed: a nested archive that is not opened is reported as incomplete (exit 2), with a regression test. |
| F2 | Low | The decode byte budget did not count the 1-byte separator between segments, so decoded memory could exceed the budget by at most the segment cap. Found by fuzzing. | Fixed and covered by the fuzz test. |
| F3 | Medium | `rustls` 0.23.40 in `vendor/secrets_scanner/Cargo.lock` (two advisories; `cargo audit` and OSV did not report them, Trivy did). The published binary uses the root lockfile, which was already on 0.23.46. | Fixed: vendored lockfile updated, its 156 tests pass. |
| F4 | Low | `scripts/install.py` accepted `file://` URLs and followed redirects to any scheme. | Fixed: `file://` needs a test-only flag the Action never passes; redirects must stay on HTTPS. |
| F5 | Low | Workflows and the Action referenced third-party actions by mutable tag. | Fixed: pinned to commit SHAs with the tag in a comment. |

## OWASP Top 10 (2021) applied to this context

| Item | Assessment |
|---|---|
| A01 Broken Access Control | No access-control layer exists. The tool reads what the invoking user can read. Symlinks are not followed in `fs` (documented); they are skipped silently. The container needs a read-only mount. |
| A02 Cryptographic Failures | `--verify` uses TLS via rustls with certificate validation, fixed hosts, no redirects; credentials are never printed or hashed into output (tested with synthetic values, not proven for all paths). Baseline fingerprints cover location, not the secret value. |
| A03 Injection | Git is spawned without a shell, with literal pathspecs, `--no-ext-diff`, `--no-textconv`, `GIT_ALLOW_PROTOCOL=""` and object IDs validated before use. Tested with option-like and shell-like refs and a hostile repo. Rust `regex` has linear-time matching and size limits, so classic ReDoS does not apply; hostile rules finished in at most 3.6 s. |
| A04 Insecure Design | The main design risk was silent "clean" results. F1 was exactly that and is fixed; the principle (anything not fully analyzed is exit 2) is covered by tests for limits, truncation, nesting, and unreadable archives. |
| A05 Security Misconfiguration | Workflows use least-privilege `permissions`; only the publish job gets `contents: write`. The container runs as non-root. SELinux hosts need an explicit option, documented. |
| A06 Vulnerable and Outdated Components | `cargo audit`, OSV and Trivy are clean after F3. Two different databases disagreed, so one tool is not enough; re-run before each release. |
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

## What was not covered

- **Fuzzing is mutation-based and seeded, not coverage-guided.** No `cargo-fuzz` or nightly toolchain was available. Coverage-guided fuzzing (libFuzzer or AFL) would reach deeper states.
- **The vendored detection engine was audited for dependencies and exercised through the CLI**, not fuzzed on its own.
- **Live verification has few real credentials behind it**: see "Live verification evidence". Only OpenAI and GitHub were checked with real credentials; the other eight providers were checked with made-up ones.
- **No penetration test, no review of GitHub account or repository settings**, and no assessment of the macOS and arm64 builds beyond compilation and a smoke test.
- **Release provenance:** no signing, SLSA attestation or reproducible-build check.
- **`fs` skips symlinks silently**, so a secret reachable only through a symlink is not scanned. This is a documented choice and a possible evasion if you rely on `fs` alone.
- Unfixed Clippy style lints.

## Reproduce

```bash
cargo test --locked                                   # includes the parser fuzz tests (2,000 iterations each)
BASSET_FUZZ_SEED=7 BASSET_FUZZ_ITERS=500000 cargo test --release --locked fuzz
python3 tests/fuzz_cli.py target/release/basset 300
cargo audit; osv-scanner scan source --lockfile Cargo.lock; trivy fs --scanners vuln,misconfig .
semgrep scan --metrics=off --config p/security-audit src tests scripts .github
```
