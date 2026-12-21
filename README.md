# Basset Hunt

<p align="center">
  <img src="docs/animated_basset_hunt_pulse_trail.gif" alt="Basset Hunt — a basset hound sniffing out a buried key" width="100%">
</p>

**Find exposed credentials before they become incidents.**

Basset Hunt is an open-source Rust CLI that detects exposed credentials in files, staged changes and Git history. It runs locally by default and reports the credential type and location without printing the detected value.

[Download the public beta (v0.2.0-beta.2)](https://github.com/dfc-coder/basset-hunt/releases/tag/v0.2.0-beta.2) · [Technical reference](docs/reference.md) · [Report a bug](https://github.com/dfc-coder/basset-hunt/issues)

## Install

Download the archive and its matching SHA-256 checksum from the [beta release](https://github.com/dfc-coder/basset-hunt/releases/tag/v0.2.0-beta.2).

| OS | Architectures |
| --- | --- |
| Linux (glibc 2.39+) | x86-64, ARM64 |
| macOS | Apple silicon, Intel |
| Windows | x86-64 |

Verify the checksum before extracting the archive: use `sha256sum -c <checksum-file>` on Linux, `shasum -a 256 -c <checksum-file>` on macOS, or compare the result of `Get-FileHash -Algorithm SHA256 <archive>` in Windows PowerShell with the checksum file.

Extract the archive and run `./basset --version` (Windows: `.\basset.exe --version`). No Rust installation or administrator access is needed for the prebuilt binaries. If the Linux binary is incompatible with your system, use a container or build from source; see the [installation reference](docs/reference.md#install). Do not disable system security protections to run the binary.

## Quick start

The examples assume `basset` is on your PATH. Otherwise use the path to the extracted executable.

```bash
basset fs ./my-project
basset audit ./my-project
basset staged ./my-project
basset git ./my-project
basset git-range ./my-project --base origin/main --head HEAD
```

Git history and range scans require a full local clone (Git 2.36+).

## What it detects

- Built-in detection rules for common credential families, including cloud keys, API tokens, private keys and database connection strings.
- Credentials in local files, staged changes, Git history, commit messages and supported encoded or compressed content.
- Optional live verification (`--verify`) or correlation against a trusted credential inventory. Live verification contacts the issuing provider; use it only for credentials you are authorized to verify, never in untrusted pull-request jobs.
- Human-readable terminal reports, JSON Lines and SARIF for Git range scans.

| Exit code | Meaning |
| --- | --- |
| 0 | Scan completed with no reported findings |
| 1 | One or more findings |
| 2 | Input, configuration or coverage error; results may be partial |

An incomplete scan is not a clean scan.

## Track incidents locally

Import a Basset SARIF or JSON Lines report into a local SQLite database and track findings with a status, notes and change history. Each incident keeps its origin and, when a trusted inventory matched, the credential's inventory identity. Reimporting a report, or the same finding from the other format, does not create duplicate incidents. The incident module does not make network requests or perform remediation.

See [incident management](docs/reference.md#track-findings-as-incidents) for the workflow and limitations.

## Prevent accidental commits

```bash
cd my-project
basset install-hook
```

The hook checks staged changes before committing and does not overwrite an existing foreign hook. Git's `--no-verify` bypasses local hooks, so pair it with CI.

## Check pull requests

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
      - uses: dfc-coder/basset-hunt@v0.2.0-beta.2
```

The job fails on reported findings or incomplete scans.

## Public beta

Basset Hunt is still experimental. Its real-world false-positive rate and detection coverage have not been established independently. It does not detect arbitrary passwords or every possible secret format. Use it alongside existing security controls, not as the only one.

Feedback on installation, detection quality and usability is welcome. Please never include real credentials, private source code or sensitive reports in public issues.

## Documentation

- [Changelog](CHANGELOG.md): changes in the public betas.
- [Technical reference](docs/reference.md): configuration, verification, baselines, containers and limitations.
- [Release notes and internal benchmark](https://github.com/dfc-coder/basset-hunt/releases/tag/v0.2.0-beta.2): synthetic regression results, not evidence of superiority over other scanners.
- [Development branch](https://github.com/dfc-coder/basset-hunt/tree/develop): unreleased work.
- [License](LICENSE) (MIT) and [third-party notices](THIRD_PARTY_NOTICES.md).
