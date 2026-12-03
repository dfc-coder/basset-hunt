# Basset Hunt

<p align="center"><img src="docs/animated_basset_hunt_pulse_trail.gif" alt="Basset Hunt: un basset hound olfateando una llave enterrada" width="100%"></p>

Basset Hunt (`basset`) is an open-source, offline command-line scanner that finds exposed credentials in files, staged changes and Git history.

## Mission

Help teams find a leaked credential before an attacker does, and tell them exactly where it is.

- Every finding names the detector, the credential type, the path and the line. It never prints the secret itself.
- It reads files, staged changes, pull-request ranges and full Git history, including commit messages and Base64, hex or archive-wrapped content.
- It runs locally and never touches the network unless you pass `--verify`.
- It says when it could not read everything (exit 2), instead of reporting a clean scan it did not finish.

## Vision

A leaked credential should be found in the pull request that introduces it, and be easy to tell apart from a harmless match.

- **Now:** fast detection with Basset's own rules (101 rules for 87 credential families, including cloud, CI and package registries, AI, payments, messaging, databases, private keys and connection strings; more families follow in batches), plus a check of whether each credential is still active, either live with the provider (`--verify`) or against your own inventory.
- **Next:** more providers for live verification and more sources to scan, such as GitHub and S3. See the [roadmap](docs/plan-de-actualizacion.md) (Español).

## How to use

### 1. Install

Pick one.

**Binary** (Linux, macOS, Windows). Check the SHA-256 before running it:

```bash
VERSION=v1.0.2
TARGET=x86_64-unknown-linux-gnu   # or aarch64-unknown-linux-gnu, x86_64-apple-darwin, aarch64-apple-darwin
NAME=basset-${VERSION#v}-$TARGET
curl -fsSLO https://github.com/dfc-coder/basset-hunt/releases/download/$VERSION/$NAME.tar.gz
curl -fsSLO https://github.com/dfc-coder/basset-hunt/releases/download/$VERSION/$NAME.tar.gz.sha256
sha256sum -c $NAME.tar.gz.sha256   # macOS: shasum -a 256 -c $NAME.tar.gz.sha256
tar xzf $NAME.tar.gz && ./$NAME/basset rules
```

On Windows, download `basset-<version>-x86_64-pc-windows-msvc.zip` and its `.sha256`, then compare with `Get-FileHash -Algorithm SHA256`.

**From source** (stable Rust with Cargo, Git 2.36+ for Git modes):

```bash
cargo install --path . --locked
```

**Container** (any OCI engine: Podman, Docker, Buildah). The recipe is `Containerfile`; it runs read-only, with no network, as a non-root user:

```bash
ENGINE=podman   # or docker
$ENGINE build -f Containerfile -t basset:local .
$ENGINE run --rm --network=none --read-only --user "$(id -u):$(id -g)" \
  -v "$PWD:/data:ro" basset:local git /data
```

With rootless Podman add `--userns=keep-id`. On SELinux hosts (Fedora, RHEL) add `--security-opt label=disable`.

### 2. Scan

```bash
basset fs ./service                                             # files and folders
basset staged ./service                                         # changes in the Git index
basset git ./service                                            # full Git history
basset git-range ./service --base origin/main --head HEAD       # only what a pull request adds
printf '%s\n' 'text to check' | basset stdin --name sample.env  # stdin
```

`git` and `git-range` need a full local clone, not a shallow one.

### 3. Read the result

In a terminal, `basset` prints an audit report: one entry per distinct credential, with the coverage of the scan first.

```text
Coverage: COMPLETE · 16 documents analyzed
Rules: 21 run (confidence medium or higher; --confidence low runs all)
6 occurrences in 1 credential · verification not requested (add --verify)

1  database.postgres-uri  Password inside a PostgreSQL connection URI
   url.credentials  Password in the userinfo part of a URL with any scheme
   Verification  not verified
   In HEAD       yes
   Host          loopback
   Seen          6 occurrences · 1 file · 3 commits
   First seen    289fbdd  2026-11-01
   Latest copy   997d405  2026-11-03
   Where         compose.yaml:4  (997d405)
                 compose.yaml:4  (997d405)
                 compose.yaml:4  (14a3ef8)
                 compose.yaml:4  (14a3ef8)
                 compose.yaml:4  (289fbdd)
                 +1 more
```

When stdout is redirected or piped (`basset git . > out.jsonl`), it prints JSON Lines instead: one finding per line, diagnostics on stderr. Choose explicitly with `--format text` or `--format jsonl`; scripts that parse the output should pass `--format jsonl`.

The report never prints the secret. How entries are grouped and what each line means is in the [reference](docs/reference.md#output-formats-and-the-audit-report).

| Exit | Meaning |
|---|---|
| 0 | No findings |
| 1 | One or more findings |
| 2 | Input, configuration or coverage error. Output can be partial |

Exit 2 wins over exit 1: if a scan found secrets but could not read everything, it exits 2 and still prints what it found.

### 4. Common options

| Option | What it does |
|---|---|
| `--confidence low\|medium\|high` | Lowest rule confidence to run (default `medium`) |
| `--format auto\|jsonl\|text\|sarif` | Output format. `auto` (default) is `text` in a terminal and `jsonl` otherwise; `sarif` is only for `git-range` |
| `--verify` | Ask the provider whether each credential is still active. **Sends the value to that provider only**. Do not use it on pull requests from forks |
| `--inventory FILE` | Check findings against your trusted credential inventory |
| `--results=verified` | Report only credentials confirmed active |
| `--baseline FILE` / `--write-baseline FILE` | Accept findings you already reviewed |
| `--rules FILE` | Add your own detection rules (TOML) |

Run `basset --help` for the full list.

### 5. Run it in CI

**GitHub Action** (scans the pull request, or the full history on push):

```yaml
on: [pull_request]
permissions:
  contents: read
jobs:
  secrets:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: dfc-coder/basset-hunt@v1.0.2
```

The job fails on findings (exit 1) and on incomplete analysis (exit 2). It needs only a read-only token.

**pre-commit** (blocks a commit that stages a credential; needs Rust installed):

```yaml
repos:
  - repo: https://github.com/dfc-coder/basset-hunt
    rev: v1.0.2
    hooks:
      - id: basset
```

### Review a pull-request artifact

For a pull-request run with a base/head range, download and extract the `basset-sarif` artifact from its GitHub Actions run. Install the optional terminal tools `jq` and `gum` (for example, `brew install jq gum`), then open the extracted report from any directory:

```bash
cd /path/to/extracted-artifact
basset view basset.sarif
```

The viewer accepts one local Basset SARIF 2.1.0 run, up to 16 MiB and 1,000 results. Its `Complete`, `Incomplete` or `Unknown` label describes the scan status recorded in the report; the viewer exits 0 when you close it, which does not mean the scan was clean. `Not verified` means no credential check was recorded, not that a credential is inactive. A push without a base/head range produces JSONL instead and does not create this artifact.

## Known limitations

- Live verification follows each provider's documentation. Only OpenAI and GitHub were also checked with real credentials. Anything ambiguous is reported as `error`, never `inactive`.
- Only zip, tar and gzip are opened. bzip2, xz, zstd, 7z and rar are scanned as raw bytes.
- `git-range` stops with exit 2 beyond 1,000 commits or 1,000 changed files, and reports a binary file that a commit only modifies as incomplete.
- Scanning is single-threaded. It is untested on very large monorepos.
- Baselines match by location. A secret that moves to another line shows up as new.
- The `internal-regression` corpus is synthetic and small. It checks known cases, not detection quality on real code or relative to other scanners.

More in the [reference](docs/reference.md).

## Documentation

- [Reference](docs/reference.md): every mode, option, archive and encoding rule, verification detail, inventory, baselines and benchmark.
- [Security assessment](docs/security-assessment.md): what was tested and what was not. It is not a certification or a claim of OWASP compliance.
- [Roadmap](docs/plan-de-actualizacion.md) (Español).

## Development

```bash
cargo build --release --locked
cargo test --locked
python3 tests/test_iam.py
python3 tests/e2e.py target/release/basset
```

## License

MIT for the project code. The detection rules are Basset's own; the catalogs they were written after, and their licenses, are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
