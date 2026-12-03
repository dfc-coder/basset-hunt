# Basset Hunt

<p align="center"><img src="docs/animated_basset_hunt_pulse_trail.gif" alt="Basset Hunt: un basset hound olfateando una llave enterrada" width="100%"></p>

`basset` is an offline command-line scanner that finds exposed credentials (cloud keys, tokens, private keys, database passwords) in files, staged changes and Git history. It tells you the credential type, the file and the line, and never prints the secret itself. It runs offline unless you pass `--verify`, which asks the provider whether a credential is still active.

## 1. Install

Linux x86_64 (other systems, a container or a source build: [reference](docs/reference.md#install)):

```bash
VERSION=v2.0.0-rc.1
NAME=basset-${VERSION#v}-x86_64-unknown-linux-gnu
curl -fsSLO https://github.com/dfc-coder/basset-hunt/releases/download/$VERSION/$NAME.tar.gz
curl -fsSLO https://github.com/dfc-coder/basset-hunt/releases/download/$VERSION/$NAME.tar.gz.sha256
sha256sum -c $NAME.tar.gz.sha256 && tar xzf $NAME.tar.gz
sudo install $NAME/basset /usr/local/bin/
```

## 2. Scan

```bash
basset fs ./my-project                                     # files and folders
basset staged ./my-project                                 # what you are about to commit
basset git ./my-project                                    # the whole Git history (full clone)
basset git-range ./my-project --base origin/main --head HEAD   # what a pull request adds
```

Exit code `0` means nothing found, `1` means credentials found, `2` means it could not read everything (never treat 2 as clean).

## 3. Block secrets before they are committed

```bash
cd my-project
basset install-hook
```

From now on `git commit` is refused while a credential is staged. It never overwrites a pre-commit hook you already have, and `git commit --no-verify` skips it. To uninstall, delete `.git/hooks/pre-commit`.

## 4. Check every pull request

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
      - uses: dfc-coder/basset-hunt@v2.0.0-rc.1
```

The job fails when it finds a credential or cannot finish the scan.

## What to expect

In a terminal you get a short report (abridged here); piped or redirected, you get one JSON line per finding.

```text
Coverage: COMPLETE · 16 documents analyzed
1  database.postgres-uri  Password inside a PostgreSQL connection URI
   Where  compose.yaml:4  (997d405)
```

- It has 101 rules for 87 credential families: AWS, GCP, Azure, GitHub, GitLab, Stripe, OpenAI, Anthropic, Slack, database URLs, private keys and more. `basset rules --list` shows them.
- It does **not** detect generic passwords or random-looking keys with no known provider format.
- It has fewer rules than v1.0.2, and its false-positive rate on real code has not been measured. Use it as a safety net next to other controls, not as the only one.
- Baselines and SARIF files from v1.0.2 may need to be regenerated, because rule IDs changed.

## More

- [Reference](docs/reference.md): every option, live verification of credentials (`--verify`), baselines, custom rules, containers, the SARIF viewer and limitations.
- [Security assessment](docs/security-assessment.md) and [roadmap](docs/plan-de-actualizacion.md) (Español).
- Develop: `cargo build --release --locked && cargo test --locked`. License: MIT; the rules are Basset's own, see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
