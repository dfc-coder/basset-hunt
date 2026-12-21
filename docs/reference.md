# Basset Hunt: reference

Full technical reference. For a quick start see the [README](../README.md).

Basset Hunt is an open-source Rust CLI that detects exposed credentials in files, staged changes, and Git history, reports where they appear, and checks their status against a trusted inventory. Findings are JSON Lines with a detector ID, credential classification, path and line. Git findings include a repository, commit and blob. Optional owner inventory adds credential status, permissions and a rotation runbook.

## Install

Pick one. Every release ships a SHA-256 file per archive; verify it before running anything.

**Binary** (Linux, macOS and Windows, on x86_64 and arm64 except Windows):

```bash
VERSION=v0.2.0-beta.2
TARGET=x86_64-unknown-linux-gnu   # also aarch64-unknown-linux-gnu, x86_64-apple-darwin, aarch64-apple-darwin
NAME=basset-${VERSION#v}-$TARGET
curl -fsSLO https://github.com/dfc-coder/basset-hunt/releases/download/$VERSION/$NAME.tar.gz
curl -fsSLO https://github.com/dfc-coder/basset-hunt/releases/download/$VERSION/$NAME.tar.gz.sha256
sha256sum -c $NAME.tar.gz.sha256   # on macOS: shasum -a 256 -c $NAME.tar.gz.sha256
tar xzf $NAME.tar.gz && ./$NAME/basset rules
```

On Windows download `basset-<version>-x86_64-pc-windows-msvc.zip` and its `.sha256` the same way and compare with `Get-FileHash -Algorithm SHA256`.

**GitHub Action** (scans the pull request range, or the full history on a push, and keeps the SARIF as an artifact):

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
        with:
          baseline: .basset-baseline.json   # optional
```

The Action downloads the release named by `version` (it defaults to the Action's own release), verifies its SHA-256 and fails without running anything if it does not match. The job fails on findings (exit 1) and on incomplete analysis (exit 2). It needs only a read-only token, so it also works on pull requests from forks. A pull request scan writes SARIF to `basset.sarif`; a push scan prints JSON Lines. Inputs: `version`, `path`, `base`, `head`, `baseline`, `sarif-file`, `upload-artifact`, `artifact-name`.

**pre-commit** (blocks a commit that stages a credential; the finding is shown without its value):

```yaml
repos:
  - repo: https://github.com/dfc-coder/basset-hunt
    rev: v0.2.0-beta.2
    hooks:
      - id: basset
```

pre-commit builds the hook with Cargo the first time, so Rust must be installed.

**From source:** see Quick start.

## Quick start

Use stable Rust with Cargo (edition 2024), and Git 2.36 or newer for Git modes. The first build downloads crates. Local scan modes run locally; `s3` contacts AWS over HTTPS.

```bash
cargo build --release --locked
cargo install --path . --locked
basset rules
basset rules --list
basset fs ./service
basset audit ./service
basset git ./service
basset git-range ./service --base origin/main --head HEAD
basset staged ./service
printf '%s\n' 'ordinary configuration' | basset stdin --name deployment.env
```

`basset audit` scans tracked working-tree files and untracked files visible under repository `.gitignore` rules. Git-ignored untracked paths are left unopened and summarized; tracked files that match an ignore rule are still scanned. It does not apply personal global excludes or `.git/info/exclude`. Existing generated-artifact exclusions still apply to untracked files. Use `fs` to inspect Git-ignored files deliberately. The staged scope adds regular-file versions changed in the index relative to `HEAD`; it does not imply that the entire index was scanned. When an eligible disk file and staged blob have the same path and bytes, detection runs once and reports both scopes. The history scope reports only path/commit evidence for regular files named exactly `.env` in reachable local commits. It does not read historical blobs or establish that a current value was committed or pushed. Use `basset git` to inspect historical content. Shallow history or a failed scope makes the aggregate result incomplete (exit 2) without discarding available findings.

Git history mode requires a full local clone. It scans regular-file versions reachable from all local refs, including fetched branches, tags and detached HEAD. It reads raw blobs and scans each distinct (path, blob) once, including files later deleted. The revision is one commit containing that version, not necessarily the original introduction. Staged mode reads the changed index blobs even when the working copy differs. Submodules need their own scan. Git LFS pointer files contain only pointers; scan the materialized LFS assets separately.

`basset git-range` requires locally available base and head commits in a non-shallow repository. It fails incomplete on shallow history rather than treating a truncated history boundary as a root commit. It scans added lines in every commit reachable from head but not base, using full blob context to detect multiline secrets. A file a commit creates is scanned whole, so images, binaries and archives added in the range are inspected like in `basset git`. A binary file that a commit only modifies has no line map: it is reported as incomplete (exit 2) rather than skipped silently. Merge commits, including octopus merges, are scanned with a combined diff (`git diff-tree --cc`): only lines absent from every parent are reported, so a secret written while resolving a conflict is found while content merely imported from another branch is not. Such findings point to the merge commit and to the line in the merge result. Use `basset git` for a separate full-history audit. Range output follows `--format` (JSONL when piped, text in a terminal); `--format sarif` emits SARIF 2.1.0 with generic messages and location-only fingerprints, never matched values or inventory fingerprints. Result URIs are repository-relative; `%SRCROOT%` records the checkout's `file://` base URI, so protect SARIF artifacts if the local checkout path is sensitive. Partial SARIF retains available findings and marks the invocation unsuccessful.

## Output formats and the audit report

`--format auto|jsonl|text|sarif|html` is accepted by `fs`, `stdin`, `git`, `staged` and `git-range`; `audit` accepts only `auto` or `text` and always defaults to text. `auto`, the default, resolves to `text` when stdout is a terminal and to `jsonl` otherwise, so redirected or piped output, stderr and exit codes are the same as before. `sarif` is only valid for `git-range`. `records`, `rules`, `fingerprint`, `view` and `serve` reject an explicit `--format`. To get JSON Lines in a terminal, pass `--format jsonl`.

`--format html --output FILE` writes the coverage and one card per credential to a new HTML file, and stdout stays empty. The exit codes are the same as the text report's. `--output` is required with `html` and is rejected otherwise; `html` cannot be combined with `--write-baseline`. An existing `FILE` is never replaced: Basset exits 2 before scanning. The file is created readable only by its owner, has no script and loads nothing external, and shows the same facts as the text report. It never holds a credential value or a digest of one, but it does hold paths, entry names, commit IDs and rule names. Treat it as sensitive and share it only where those may go. It is also written when the scan is incomplete (exit 2), with the reasons in its coverage block.

`--verify` and `--inventory` work with the text report: each entry shows the strongest outcome among its occurrences (`active`, `inactive`, `error` or `unsupported`) with its source (`live` or `inventory`), and `not verified` when nothing was requested, which is not the same as `inactive`.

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

Reading it:

- **Coverage** comes first. `COMPLETE` or `INCOMPLETE`, the documents analyzed and, when incomplete, each reason with a count and up to three example paths. Exit 2 keeps its meaning and partial findings are still printed. `Not read` lists what was left out on purpose (symbolic links, `.git` items, submodules) without making the scan incomplete. `Rules` states how many rules ran.
- **One entry per credential**, grouped by the exact matched bytes of the current run. The grouping key lives only in memory and is never printed, logged or stored. A connection URL and the bare password inside it are different bytes, so they make two entries. When more than five rules match the same bytes the entry lists five and `+more detectors`.
- **Order**: verified active first, then credentials still in `HEAD`, then first appearance in scan order. It is not a severity ranking. The same input gives the same report; for `fs`, scan order is the order the filesystem lists directories.
- **Host class** (URL credentials only): `loopback`, `private network` (private, link-local and shared `100.64.0.0/10` ranges), `single-label name`, `public name` (a dotted name) or `public address`. A malformed or ambiguous host (for example `127.1`) shows no line. The user, password and host are never printed.
- **First seen / Latest copy** (`git` and `git-range`): scan order, not commit dates, and a file copy is preferred over a commit message; the date is the commit date when Git can give it. For `git-range`, `In HEAD` refers to `--head`.
- **In HEAD** (`git` and `git-range`): `yes` when a scanned file version is in the tree, `no` when no reported occurrence is (occurrences hidden by a safelist or a verification filter are not counted), and `unknown` when that cannot be established: more than 256 versions, a tree that could not be read, a scan that stopped early or skipped input (incomplete), a baseline that hid occurrences, or any `git-range` credential not found in the `--head` tree (a range reads only added lines). Never read `unknown` as absent.
- **Where** lists the five most recent locations and `+N more`; a credential found in decoded content says `via base64` (or the decoding chain), and commit metadata shows as `commit <short id> · message:<line>`.
- **Limits**: 10,000 entries (beyond that the run is `INCOMPLETE` with `report truncated`, totals stay exact), five locations per entry, and `256+` when distinct files or commits saturate. Paths and entry names are clipped to 512 bytes.
- **Untrusted text** from scanned content (paths, entry names, commit fields) is shown with controls, line breaks, bidirectional and invisible characters as visible escapes. The report holds paths, commit IDs and rule names but never values: protect it like the JSONL output.

Compatibility: `action.yml`, `.github/workflows/check.yml` and the example `Jenkinsfile` pin `--format jsonl`. That needs a `basset` that knows `--format` on `git`; an older binary exits 2.

### Open an HTML report in a browser

`basset serve FILE [--port N]` shows one HTML report written by `--format html` to the local browser. It reads the file once, listens on `127.0.0.1` only (`--port` defaults to a free port), prints the address and runs until interrupted. It never opens a browser by itself: open the printed URL. Only `GET /` is served; other paths get 404 and other methods 405. Requests must name `127.0.0.1:<port>` or `localhost:<port>` in `Host`, so a page on another site cannot read the report through a name that points at 127.0.0.1. Other hosts get 421. A request head that is not complete within 8 KiB and 5 seconds is closed without a reply, and a response not fully delivered within 10 seconds is cut off. A busy port exits 2 and names `--port`. `serve` accepts only a basset HTML report up to 64 MiB and rejects scan options. The report is served as-is, with a script-free policy and `no-store`, so it still contains the paths and identifiers described above.

```bash
basset fs . --format html --output report.html
basset serve report.html
```

## Detection and triage

Basset's own rules in `rules/*.toml` are compiled into the binary, with keyword routing, entropy checks and allowlists. Each rule names the reference rules it was written from in `informed_by`, and `bench/provenance.py` checks that it was not copied.

Rules have static confidence levels: `high`, `medium` or `low`. Scans run `medium` and `high` rules by default; use `--confidence low` to include every rule, or `--confidence high` to run only high-confidence rules. The bundled rules are all `medium` or `high`, so `--confidence low` runs the same rules as the default; a `--rules` file can add `low` rules.

`basset rules` reports `catalog_rules` (the full bundled catalog) and `compiled_rules` (rules active at the selected threshold). A binary whose catalog is empty refuses to start. `basset rules --list` prints the full catalog with each rule's confidence, regardless of `--confidence`.

### Automatic placeholder filtering

For `medium` and `low` rules, Basset silently drops captured values that look like placeholders: variable references or interpolations (`$VAR`, `${VAR}`, `$(...)`, `#{...}`, `{{...}}`, `%NAME%`, `@NAME@`, `<...>`); uppercase environment-variable names with `_` and no digits; whole marker words such as `password`, `sample` or `placeholder` in values up to 32 characters with no digits; a value made of one character repeated; and credentials captured as a full URL on reserved documentation hosts (`example.com`, `example.org`, `example.net` and their subdomains, or hosts under `.example`, `.test` or `.invalid`).

This can discard a real but weak, short value such as `password`. It never filters `high`-confidence findings—for example, a GitHub token remains reportable even inside a URL on `example.com`. The URL check only applies when a rule captures the whole URL; Basset does not inspect surrounding text. There is no option to disable placeholder filtering. A matching `medium` rule that captures `my-smtp-password` is filtered, while a `high`-confidence token is not.

```bash
basset fs ./service --confidence low
basset rules --confidence high
basset rules --list
```

Inline comments such as `gitleaks:allow` and `secrets-scanner:allow` never suppress Basset findings in any scan mode. The only marker Basset honors is `basset:ignore`, and only when the operator passes `--inline-ignore` (see below). Treat scanned content as untrusted; use the trusted inventory and the normal results filters for triage.

### Adding custom detection rules

Pass `--rules FILE` to add a TOML ruleset to the bundled catalog. The file is limited to 8 MiB; custom regexes, identifiers, capture groups and filters are validated before scanning. Empty or duplicate IDs—including collisions with bundled IDs—fail with exit 2. Invalid-rule diagnostics name the rule but do not echo its regex. The bundled catalog remains lazily compiled, while custom rules are checked before use.

```bash
basset git ./service --rules /secure/internal-rules.toml
```

Use Basset's rule format, with one or more `[[rules]]` entries (see `rules/*.toml` for examples). Global allowlists are rejected because an additive file must not suppress bundled findings; per-rule allowlists affect only their custom detector.

Stdout carries one JSON object per finding. Stderr carries coverage diagnostics. Match text and source lines are excluded. Paths, source names, owner labels and runbook references are included verbatim as JSON strings and should be suitable for the intended report audience. Put tokens and signed URLs in content, never in location or inventory metadata.

| Exit | Meaning |
|---|---|
| 0 | Scan completed with zero findings matching the selected filter |
| 1 | One or more findings matched the filter |
| 2 | Input, configuration or coverage error. Earlier output can be partial |

Exit 2 takes precedence over exit 1: a scan that finds secrets but could not fully read its input exits 2, never 1. Findings already found are still printed, and the stderr summary reports `reported`. A pipeline that treats 2 as an infrastructure failure must still read stdout.

### Commit metadata

`basset git` and `basset git-range` also scan what is not in any file: the commit message, git notes (from every `refs/notes/*`), and the author and committer name and email. Each field is scanned as its own document. A finding names the commit and the field (`message`, `notes`, `author` or `committer`), with `location.path` set to `<commit>:<field>` and `line` counted inside that field; it never includes the field's text. `git-range` only covers commits in the range. A commit whose metadata exceeds `--max-bytes` is reported as incomplete (exit 2).

```bash
basset git ./service
basset git-range ./service --base origin/main --head HEAD --format sarif
```

In SARIF, a metadata finding has a `logicalLocations` entry (`name` is the field, `fullyQualifiedName` is `<commit>:<field>`) and no `physicalLocation`; the line is in `properties.line`. Tools that only show results anchored to a file, GitHub code scanning among them, may not display these results, so keep the SARIF artifact too.

### Encoded content and archives

Basset also scans content hidden behind one or more encodings and inside archives, always in memory: nothing is ever extracted to disk, so an entry named `../../etc/passwd` is only a label in the finding.

```bash
basset fs ./image.tar                         # docker save, tar, tar.gz, zip, gzip
basset fs ./service --max-decode-depth 0      # skip Base64, hex and percent decoding
basset fs ./service --max-archive-depth 1     # open archives but not archives inside them
basset stdin --max-archive-depth 0 < image.tgz
```

- **Decoding:** Base64 (standard and URL-safe), hexadecimal and percent-encoding, nested up to `--max-decode-depth` layers (default 5, `0` disables). Stopping at that depth while the last layer still holds an encoded segment makes the scan incomplete (exit 2). Findings carry an `encoding` field such as `base64>hex` and point to the outermost encoded segment.
- **Archives:** zip, tar and gzip are detected by their content, not their extension, and may be nested up to `--max-archive-depth` levels (default 3, `0` disables). Findings carry `archive_entry`, for example `0a1b2c/layer.tar!app/config`. Directories, links and special files are skipped; a corrupt or unreadable archive makes the run incomplete.
- **Limits, shared by one top-level file and everything inside it:** 64 MiB of expanded bytes, 10,000 archive entries, and 8 MiB of decoded bytes (`--max-bytes` still caps each document). Reaching a limit keeps the findings already reported, marks the run incomplete and exits 2.
- **Uncompressed tar:** its entries are plain bytes, so the raw scan can still report a secret in it, without `archive_entry`, even when `--max-archive-depth 0` is set.
- **Git:** `basset git` opens archives stored in history. `basset git-range` reports an archive added in the range as incomplete instead.

### Live verification (`--verify`)

Local scan modes never touch the network unless explicitly requested; `basset s3` is itself an explicit remote source. With `--verify`, Basset asks the provider that issued each detected credential whether it still works. **The credential value is sent to that provider, and only to it**, over TLS with certificate validation.

```bash
basset git ./service --verify                    # add a verification field to each finding
basset git ./service --verify --results=verified # report only credentials that are live
basset git-range ./service --base origin/main --head HEAD --verify --format sarif
```

Each finding then carries `"verification": {"status": "active|inactive|error|unsupported", "source": "live|inventory"}`; SARIF keeps it under `properties.verification`. When the trusted inventory also matched the credential, SARIF carries its HMAC fingerprint under `properties.identity`, the value JSON Lines prints as `fingerprint`; treat such a SARIF file as private as the JSON Lines output. A live-`active` credential gets `status: "verified"` even if the owner inventory does not know it, and `--results=verified` (or `--only-verified`) keeps findings verified by the inventory or by live verification. It no longer needs `--inventory` when `--verify` is set. Without `--verify`, output is unchanged.

| Provider | Credentials verified | Request | Active / inactive |
|---|---|---|---|
| GitHub | `ghp_`, fine-grained and OAuth tokens | `GET api.github.com/user` | 200 / 401 |
| GitLab | personal access tokens on gitlab.com | `GET gitlab.com/api/v4/personal_access_tokens/self` | 200 / 401 |
| AWS | long-term access keys (`AKIA…`) | signed `sts:GetCallerIdentity` | 200 / `InvalidClientTokenId`, or no nearby secret signs |
| Slack | bot, user and legacy tokens | `POST slack.com/api/auth.test` | `ok:true` / `invalid_auth`, `token_revoked` and similar |
| Stripe | secret keys | `GET api.stripe.com/v1/balance` | 200 / 401 |
| Google | `AIza…` API keys | `GET generativelanguage.googleapis.com/v1beta/models` | 200 / `API_KEY_INVALID` |
| OpenAI | API keys | `GET api.openai.com/v1/models` | 200 / 401 |
| Anthropic | API keys (not admin keys) | `GET api.anthropic.com/v1/models` | 200 / 401 |
| npm | access tokens | `GET registry.npmjs.org/-/whoami` | 200 / 401 |
| Azure | Azure DevOps personal access tokens | `GET app.vssps.visualstudio.com/_apis/profile/profiles/me` | 200 / 203 (see below) |

Any other family, including Slack webhooks, Stripe publishable keys and Azure secrets that need a tenant or account, is `unsupported` and no request is made.

- **AWS needs two values.** The secret key is looked for as a 40-character string within 512 bytes of the key ID in the same document (at most three candidates, never pure hex). It is used only to sign: it is not sent. With no candidate the finding is `unsupported`. If every candidate is answered `SignatureDoesNotMatch`, the key ID exists but no string next to it is its secret, and the finding is `inactive`: that pair is not a working credential, although the key itself may still be live. Temporary `ASIA…` keys are `unsupported`.
- **Only a definite refusal is `inactive`.** Apart from the AWS pair case above, rate limits, 403s, other statuses, timeouts, network failures, redirects and bodies that do not parse are `error`, never `inactive`. Azure DevOps treats 401 as `error` because it is also what a valid token without profile scope gets. In practice treat Azure as able to confirm `active` tokens only. A Google key that is valid but not allowed to call this API is `error`.
- **Network policy.** Fixed official hosts, 10 s timeout, no redirects followed, at most 5 requests per second (burst 5) per host, and a value seen again in the same run is verified once. Errors carry no detail, so neither the credential nor a hash of it appears in stdout, stderr or SARIF. The standard proxy variables (`HTTPS_PROXY`, `ALL_PROXY`) are honored: the value travels inside the TLS tunnel to the provider.
- **Keep it out of untrusted jobs.** Verification contacts third parties with real credentials; do not enable it for pull requests from forks.
- **Not validated against live providers yet.** The requests follow each provider's documentation and are covered by contract tests against a local server, not by tests against the real services.

### Blast radius map (`--blast-radius`)

`--blast-radius` adds to `--verify` a map of what an **active** credential can reach, drawn in the HTML report. It needs `--verify` and `--format html --output FILE`; without them Basset exits 2 before it scans. Only GitHub tokens and AWS access keys are mapped; other providers show a note that nothing is mapped.

For GitHub it makes two kinds of read-only request: `GET /user` (login and the `X-OAuth-Scopes` header) and `GET /user/repos` for up to five pages of 100. The map shows at most 100 repositories, each with the highest permission the token reports, and says `100+` when more exist. Each listing is read up to 1 MiB: a GitHub page larger than that cannot be parsed, so its group shows `not determined`; a larger AWS listing shows `100+`. Fine-grained tokens send no scope header, so their scopes are not reported.

For AWS it signs three read-only calls with the key, sent to `sts.amazonaws.com`, `iam.amazonaws.com` and `s3.amazonaws.com`: `sts:GetCallerIdentity` (account and ARN), `iam:ListAttachedUserPolicies` (only when the ARN is an IAM user; a role or session shows `not determined`) and `s3:ListBuckets`. It lists names only. It does not evaluate policies, so an attached policy name does not say what the key may do.

A `not determined` group means the request was refused, timed out or could not be read; it does not mean the credential has no access.

The map shows what the provider lists for the credential, not its effective permissions. Use it only on credentials that belong to your organization. Account IDs, principal ARNs, repository, scope, policy and bucket names appear only in the HTML report, never in JSON Lines, text, SARIF or stderr, and the file is as sensitive as the `--format html` report (`0600`, paths and names inside).

```bash
basset fs . --verify --blast-radius --format html --output radius.html
```

### Accepting reviewed historical findings with a baseline

A baseline accepts only findings whose detector and location fingerprint match an entry. Generate one after reviewing the existing findings:

```bash
basset git ./service --write-baseline /secure/service-baseline.json
```

The command writes versioned JSON containing rule IDs and SHA-256 fingerprints of rule/path/line/column (hex digits grouped in blocks of four), never the detected value or a hash of it. Grouping avoids false positives when the baseline file itself is scanned. It overwrites the requested output path atomically. An incomplete scan exits 2 and does not write a partial baseline. Review and protect the baseline as owner-managed policy; do not treat it as a general ignore list.

Pass the file explicitly to apply it. For example, a pull-request range scan can use a reviewed baseline generated from the same repository:

```bash
basset git-range ./service --base origin/main --head HEAD \\
  --baseline /secure/service-baseline.json
```

Matched entries are omitted and counted as `baselined` in the stderr summary. New findings still appear and produce exit 1; an unreadable or invalid baseline produces exit 2 before scanning. A baseline committed inside the scanned repository is not applied automatically—only the path passed with `--baseline` is used. In a pull-request scan the author controls the checkout, so a baseline read from it lets the author accept their own findings. For pull requests from forks, restore the file from the base branch before scanning (`git checkout "$BASE_SHA" -- .basset-baseline.json`), as `.github/workflows/check.yml` does. This is not an enforcement boundary: a fork runs its own copy of the workflow and can remove that step, so treat a fork's baseline changes as part of the review.

Fingerprints are location-based, not value-based. Moving a finding to a different path or line makes it new; replacing a value at the exact same detector/path/line/column can still match the existing entry. Review baseline changes carefully, and regenerate it only from findings that have been explicitly accepted.

`--prune-baseline` (with `--baseline FILE`) removes the entries that matched no finding in this scan, so the file stops accumulating lines that moved or were fixed. It only removes: a new finding is still reported (exit 1) and is never added, because accepting a finding stays a human decision. The file is rewritten atomically, and only after a complete scan; an incomplete or failed scan leaves it untouched (exit 2). The number removed appears as `pruned` in the JSON summary and as `basset: removed N stale baseline entries` on stderr in text and HTML. It is refused (exit 2) for `stdin`, `records`, `git-range`, `staged`, `slack`, `jira` and `confluence`, which see only part of the content and would remove every entry outside it. Prune with the same paths, rules, `--confidence` and options used to create the baseline, and without `--allowlist` or `--inline-ignore`: whatever those hide never matches the baseline, so its entries would be removed. Keep the file in version control to restore anything removed by mistake.

Each raw document is capped at 8 MiB by default. Set `--max-bytes` to change it (maximum 256 MiB). Export records stream independently; raw stdin is one bounded document. Oversized documents and detector truncation mark the run incomplete. Directory scans include hidden files and inspect regular files only, skipping symlinks, `.git`, common generated/dependency directories (`.cache`, `.next`, `.nuxt`, `.turbo`, `__pycache__`, `.venv`, `build`, `coverage`, `dist`, `node_modules`, `target`, `venv`) and compiled artifacts (`.a`, `.class`, `.d`, `.dll`, `.dylib`, `.exe`, `.o`, `.pyc`, `.rlib`, `.rmeta`, `.so`). Exclusions are reported as not read; an explicitly supplied root file or directory is still scanned. `.gitignore` and `vendor` are not used as exclusion lists. Model weights are not decoded; see below for encoded content and archives. Use a stable local snapshot when scanning a concurrently changing directory.

`--threads <N>` (`fs` and `audit` only) sets the worker threads for local scans. It accepts 1 to 4; `0`, larger values and non-numeric input exit 2 before any file is read. Without it Basset uses the available cores, at most 4. `--threads 1` is the sequential path, and the output does not depend on the value.

### Hiding reviewed findings with an allowlist

Some findings are sample data that lives in files with real code, such as the fake PostgreSQL connection URLs in a test table. `--allowlist FILE` hides exactly those, without skipping the file. It works with every scan command (`fs`, `audit`, `git`, `git-range`, `staged`, `stdin`, `records`) and exits 2 with `rules` and `fingerprint`.

```toml
[[allowlists]]
targetRules = ["database.postgres-uri", "url.credentials"]
paths = ['(?:^|[/\\])src[/\\]report[/\\]host\.rs$']
regexTarget = "secret"
regexes = ['^postgres://u:p@']
```

```bash
basset audit . --allowlist ./basset-allowlist.toml
```

- An entry hides a finding only when **every** condition it declares matches (`paths`, `regexes`, `stopwords`); `condition = "OR"` makes any one enough. `targetRules` only narrows which rules the entry applies to, so an entry with just `targetRules` hides nothing. This is stricter than the bundled allowlist, whose default is `OR`.
- It applies to every rule, bundled or custom, and adds to the built-in policy instead of replacing it: dependencies, lockfiles and placeholder values are still skipped, and `.env` is still scanned.
- Paths are matched as Basset reports them (`./src/…` or absolute, depending on what you passed), so anchor with `(?:^|[/\\])` as above. `regexTarget` is `secret` (default), `match` or `line`.
- Hidden findings are counted: the text report adds `N occurrences hidden by --allowlist` and the JSON summary on stderr adds `allowlisted`. Without the option neither appears. A hit that the built-in policy already hides is not counted.
- `--write-baseline` cannot be combined with `--allowlist` (exit 2 before scanning): the baseline would omit what the allowlist hides.
- Unknown keys, invalid regular expressions, an unreadable file or one over 8 MiB exit 2 before any file is read.
- Like `--baseline`, only the path you pass is used; a file inside the scanned repository is never picked up. For pull requests from forks, restore it from the base branch before scanning, because its author could otherwise hide their own findings.

### Hiding one example line with a comment

`--inline-ignore` honors the text `basset:ignore` (in any comment style) on the line where a finding starts, or in a comment that starts with the marker on the line directly above it. It is off by default: without the option the marker has no effect, like `gitleaks:allow`.

```rust
const SAMPLE_DATABASE_URL: &str = "<a reviewed sample connection URL>"; // basset:ignore
```

or in a comment that starts with the marker on the line above it:

```rust
// basset:ignore
const SAMPLE_DATABASE_URL: &str = "<a reviewed sample connection URL>";
```

- Only the finding on that line (or on the line below a comment that starts with the marker) is hidden. A marker at the end of a code line, such as `#define X ... // basset:ignore`, hides that line only, never the next one. The same holds for a closed block comment followed by code, such as `/* basset:ignore */ x = 1;`.
- Hidden findings are counted: the text report adds `N occurrences hidden by inline ignore` and the JSON summary on stderr adds `inline_ignored`. Neither appears without the option.
- It works with the local and remote scan commands and is refused (exit 2) with `git-range`, the pull-request gate, because the author of a change controls the marker. Do not enable it in automated gates that scan content you do not control.

### Project defaults with `--config`

`--config FILE` reads the options a project repeats on every scan from one TOML file. Only that file is read: Basset never looks for a configuration inside the scanned content, so a repository cannot choose its own policy. In CI, pass a file from a trusted location, not one the pull request can edit.

```toml
# basset.toml
allowlist = "allow.toml"        # same format as --allowlist
baseline = "baseline.json"
rules = "rules.toml"
confidence = "medium"           # low | medium | high
threads = 4                     # fs and audit only, 1 to 4
max-bytes = 8388608
inline-ignore = false

[[allowlists]]                  # entries in the --allowlist format, added to `allowlist`
targetRules = ["github.pat"]
regexes = ['^ghp_example$']
```

- Every key is optional and unknown keys are rejected. The file is at most 1 MiB. A bad file exits 2 before any input is read.
- Relative paths resolve against the directory of the config file, not the current directory.
- An option given on the command line replaces the file's value. `--write-baseline` ignores the file's `baseline`.
- It applies to the scan commands. `rules`, `fingerprint`, `view`, `serve` and `install-hook` reject `--config`, and `audit` rejects a `baseline` in it like it rejects `--baseline`.
- What the file hides is counted like `--allowlist` and `--inline-ignore`. `inline-ignore = true` in the file makes `git-range` exit 2, the same as the flag.

### Migrating baselines to the own catalog

At repository commit `e3b96d7`, the new catalog still suppressed four findings from the old history baseline (47 entries) and none from the old vendor baseline (76 entries). To reproduce, scan a checkout at `e3b96d7` with the new binary and each file as it existed before regeneration:

```bash
old=$(mktemp -d)
for scope in history vendor; do
  git show "762d9c2^:bench/$scope-secrets.baseline.json" > "$old/$scope.json"
  basset git /path/to/e3b96d7-checkout --format jsonl --baseline "$old/$scope.json" > "$old/$scope.jsonl"
  # Exit 1 is expected here (unmatched findings); exit 2 means the measurement failed.
  jq -c 'select(has("baselined")) | {baselined}' "$old/$scope.jsonl"
done
```

To migrate your own baseline, generate a separate file with `basset git ./service --write-baseline /secure/service-new-baseline.json`. Review any new matches before replacing the old baseline; do not accept every match just to make CI pass. Keep baseline artifacts private if the location metadata is sensitive.

## Inventory-backed verification

`verified` means that the exact detected bytes match an HMAC-SHA-256 fingerprint whose trusted inventory record said **active** at `checked_at`. Basset Hunt does not authenticate with discovered values or contact issuers. A record can become outdated before it expires. Permissions are supplied by the owner. A provider credential ID or a masked suffix alone cannot establish this match.

Create the correlation key once, keep it in your secret manager, and inject it into both your inventory exporter and authorized scan jobs as `BASSET_HMAC_KEY` (64 hex characters). Existing installations can continue using `CREDCHECK_HMAC_KEY` as a fallback. For a disposable local demonstration:

```bash
export BASSET_HMAC_KEY="$(openssl rand -hex 32)"
```

The owner-side exporter computes HMAC over the exact credential bytes, without a trailing newline unless it belongs to the value. The `fingerprint` command accepts these bytes on stdin. Record the actual observation time from your credential management system. A minimal inventory is a JSON array:

```json
[
  {
    "fingerprint": "<64 lowercase hex characters from the owner exporter>",
    "state": "active",
    "checked_at": 1795600000,
    "owner": "payments-platform",
    "permissions": ["invoices:read"],
    "rotation_runbook": "runbooks/payments-api-key"
  }
]
```

```bash
basset git ./service --inventory /secure/credential-inventory.json --results=verified
basset fs ./assets --inventory /secure/credential-inventory.json --only-verified
```

Use an inventory file controlled independently of the scanned repository. Its integrity establishes the trust in status and permissions. States are `verified`, `inactive`, `revoked`, `stale` and `unknown`. All status records expire after 86,400 seconds by default (`--max-age-seconds`); future observations are also stale. Absent matches and path-only detections remain unknown. Without a correlation key, the scanner omits fingerprint values. Verified-only runs require both the inventory and key. Use the default all-results mode to gate new leaks, including secrets missing from inventory.

### Refresh AWS IAM status before a scan

The optional owner-side adapter queries the AWS control plane using a separate audit profile. It checks the account and reads key status for the IAM users named in a trusted provisioning manifest. At provisioning, bind each key ID to the HMAC of its **secret access key bytes**. A public ID alone must never be used as the verification fingerprint. The manifest has this structure:

```json
{
  "account": "123456789012",
  "keys": [{
    "iam_user": "release-bot",
    "key_id": "<provisioned access key ID>",
    "fingerprint": "<HMAC of the corresponding secret access key>",
    "owner": "release-engineering",
    "rotation_runbook": "runbooks/release-bot"
  }]
}
```

With Python 3.10+, AWS CLI v2 and a profile allowed to call `iam:ListAccessKeys` for the named users:

```bash
python3 adapters/refresh_iam.py /secure/aws-bindings.json /secure/aws-inventory.json --profile audit && \
  basset git ./service --inventory /secure/aws-inventory.json --only-verified
```

An active entry reflects AWS's response at the recorded time. Inactive and expired provider keys map to inactive. Missing IDs are omitted. Any API error aborts the refresh before replacing the inventory file. The adapter reports only provisioned bindings and uses owner-supplied permission labels. Coverage is limited to long-lived AWS IAM user keys whose secret material the detector captures. Other providers can produce the same inventory schema. See the [AWS command reference](https://docs.aws.amazon.com/cli/latest/reference/iam/list-access-keys.html).

## Source inputs

| Source | Supported input |
|---|---|
| Code, configs, mounted object storage, downloaded Hugging Face files | `basset fs PATH` |
| Repositories, locally available forks, gist clones, Hugging Face Git histories | `basset git PATH` per clone |
| A named remote Git repository | `basset git-url HTTPS_URL` |
| A container image already stored in the local engine | `basset image NAME[:TAG\|@DIGEST] [--engine docker\|podman]` |
| A named AWS S3 bucket prefix | `basset s3 s3://BUCKET[/PREFIX] [--region REGION] [--max-objects N]` |
| GitHub issue, PR and review-comment exports | Local JSON array with title, body or diff hunk. Use the jq adapter below |
| Gists | Local gist JSON with complete file content, or a local clone |
| Slack | `basset slack --query QUERY [--max-items N]` (text messages returned by search only) |
| Jira Cloud | `basset jira BASE_URL --jql JQL [--max-items N]` (issues and comments returned by search) |
| Confluence Cloud | `basset confluence BASE_URL --cql CQL [--max-items N]` (pages and comments returned by search) |
| Other exported objects | One JSON Lines record per document |

Use explicit exports for org-wide audits. The scanner consumes the local collection and does not crawl organizations, discover public forks or unreachable objects, or fetch attachments; an attachment is scanned only if the export includes it (zip, tar and gzip inside it are opened). Slack, Jira and Confluence connector coverage is limited to content returned by the explicit query; see query scope and limits below. Mount or materialize Hugging Face snapshot data as regular files; some cache layouts use symlinks.

```bash
set -o pipefail
jq -c -f adapters/github-discussions.jq issues.json | basset records
jq -c -f adapters/gists.jq gist.json | basset records
jq -c --arg path 'release/2026-11-01.json' -f adapters/slack-day.jq slack-day.json | basset records
```

Each record uses `source`, `path`, optional `revision` and string `content`. Malformed or oversized records produce exit 2. Lines and columns refer to the decoded document, so multiline messages and private keys retain their boundaries.

### S3 buckets

```bash
basset s3 s3://logs/app/ --region us-east-1
basset s3 s3://logs/app/ --max-objects 25000
```

The command scans only the named bucket and exact prefix. `--region` overrides `AWS_REGION`; credentials come only from `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, with optional `AWS_SESSION_TOKEN`. Missing credentials or region, an invalid bucket, and bucket names with dots exit 2 before a request. Basset uses the default AWS HTTPS virtual-hosted endpoint for that bucket and region. It does not support anonymous access, custom endpoints, AWS profiles, or buckets with dots. Grant the caller `s3:ListBucket` for the bucket (scoped to the prefix where possible) and `s3:GetObject` for the objects to read.

`ListObjectsV2` requests URL-encoded keys and follows opaque continuation tokens in key order. Objects are read sequentially in memory, never written to disk, and scanned at `s3://BUCKET/KEY`; supported archives use the normal archive limits. The default `--max-objects` is 10,000. If more unique objects remain, the first N are scanned, coverage is `INCOMPLETE`, and exit is 2. An object larger than `--max-bytes`, in `GLACIER` or `DEEP_ARCHIVE`, denied or otherwise unreadable is skipped and counted as incomplete. A denied listing scans no objects. Findings found before a later read failure remain in the report.

S3 requests use SigV4; the secret access key signs requests but is never sent. The isolated client uses a 30-second timeout, 15 requests per second with burst 5, disables redirects, retries HTTP 429 up to three times when `Retry-After` gives a safe wait (capped at 60 seconds), and does not retry HTTP 503. Listing response bodies are capped at 4 MiB; a malformed or oversized listing is incomplete. No concurrency is used.

The implementation was checked against local contract tests, not a live AWS account. Official AWS references consulted 2026-12-05: [ListObjectsV2](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectsV2.html), [SigV4 header signing](https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html), [GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html), and [S3 performance guidance](https://docs.aws.amazon.com/AmazonS3/latest/userguide/optimizing-performance.html).

### Slack, Jira and Confluence

```bash
export BASSET_SLACK_TOKEN='xoxp-…' # user token with search:read; bot tokens cannot search
basset slack --query '"production" after:2026-01-01' --max-items 1000

export BASSET_ATLASSIAN_EMAIL='operator@example.com'
export BASSET_ATLASSIAN_TOKEN='…'
basset jira https://example.atlassian.net --jql 'project = OPS ORDER BY created DESC'
basset confluence https://example.atlassian.net --cql 'type = comment AND text ~ "credential"'
```

Queries and credentials are required; missing or empty values exit 2 before a request. Credentials come only from `BASSET_SLACK_TOKEN`, or `BASSET_ATLASSIAN_EMAIL` and `BASSET_ATLASSIAN_TOKEN`. Query text is not echoed. Jira and Confluence accept only credential-free HTTPS standard `*.atlassian.net` Cloud sites on port 443. API requests do not follow redirects. Search pagination stays on the named origin; repeated links and more than 10,000 followed links make coverage incomplete. A search or comment page over 1 MiB is unreadable, and `--max-bytes` applies to each scanned document. Reports say coverage is limited to the query results; `--max-items` defaults to 1,000, must be positive, and reaching it with more results makes coverage `INCOMPLETE` and exit 2.

Slack uses only messages returned by the legacy `search.messages` API, up to 100 per page. Files and attachments are not read. Jira uses the Cloud `/rest/api/3/search/jql` API, scans summary, description (including code blocks) and every visible comment page; edit history and attachments are not read. Confluence searches with CQL and scans returned page/comment storage bodies only; it does not fan out to comments that did not match, and it does not read version history or attachments. Earlier findings remain when a later page fails.

The connectors were checked against local contract tests, not live services. Official references consulted 2026-12-05: Slack [search.messages](https://docs.slack.dev/reference/methods/search.messages/) (documented legacy GET and `search:read`); Jira [issue search](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-search/) and [issue comments](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-comments/); Confluence [content search](https://developer.atlassian.com/cloud/confluence/rest/v1/api-group-content/#api-wiki-rest-api-content-search-get) and [CQL](https://developer.atlassian.com/cloud/confluence/advanced-searching-using-cql/#type).

Preflight examples use no query or credentials and make no service calls; each exits 2 locally:

```bash
env -i PATH="$PATH" target/debug/basset slack
env -i PATH="$PATH" target/debug/basset jira https://example.atlassian.net
env -i PATH="$PATH" target/debug/basset confluence https://example.atlassian.net
```

### Remote Git repositories

```bash
basset git-url https://git.example.org/team/service.git
basset git-url https://git.example.org/team/service.git --clone-timeout 120 --format jsonl
```

`git-url` contacts only the named HTTPS host. Use the canonical clone URL: redirects, userinfo, queries and fragments are rejected. Local scan commands still work offline, and live credential verification is a separate opt-in (`--verify`).

For a private repository, set `BASSET_GIT_TOKEN` in the calling process environment using a read-only token. Basset passes the token only as a URL-scoped Git HTTP authorization header, with `x-access-token` as the Basic username. Do not put the token in the URL or command line. Git's system and global configuration and credential helpers are not used by the clone.

Basset makes a temporary bare clone and scans its branches and tags with the same detector as `basset git`. It does not fetch submodules or pull/merge request refs that are not reachable from those branches or tags. Findings name the HTTPS URL and repository-relative file rather than the temporary directory. The clone uses your temporary storage (there is no disk size cap) and is removed when the scan completes or fails. A rejected clone, partial scan or expired clone timeout is not clean: it exits 2. The default timeout is 600 seconds.

`--max-clone-bytes BYTES` stops a clone whose temporary directory grows past that many bytes (apparent size of its regular files, links not followed). The directory is measured about every 200 ms and once more when the clone ends, so the clone can overshoot between measurements and the limit is **not** a disk quota. If the size cannot be measured, the clone is stopped too. Either way the child is killed, the temporary directory is removed and the command exits 2 with no results, which is not a clean scan.

### Local container images

```bash
basset image my-app:latest
basset image my-app:latest --engine podman --max-image-bytes 8589934592
```

`image` uses the engine's `save` command. Docker uses its default local endpoint, ignoring `DOCKER_HOST` and `DOCKER_CONTEXT`. Podman runs locally on Linux and WSL2; remote connections and Podman Desktop on macOS or native Windows are not supported. Basset does not pull images. If the engine or image is missing, the command exits 2.

The scan reads the manifest, configuration (including environment variables and build history), and each layer. Files deleted by a later layer can still appear in an earlier one, reported as `layer!path`. Nothing is extracted to disk; directories, links and devices are not read.

Basset buffers one layer file at a time, up to `--max-bytes` (8 MiB by default), in addition to its normal archive and decode buffers. The expanded image has a separate `--max-image-bytes` cap (4 GiB by default) and a cap of 200,000 entries. An oversized file, a limit reached, or a partial export makes the scan `INCOMPLETE` (exit 2) without discarding earlier findings.

### Staying inside the scanned folder

`fs` and the disk part of `audit` open each file from the scanned folder, one path component at a time, without following links. If a folder is replaced by a link after the file list was built, or the file that opens is not the one that was listed (or is not a regular file), Basset does not read it: it reports `file left the scan root or changed before it was read`, marks the coverage INCOMPLETE, keeps the other results and exits 2. On Linux and macOS this uses `openat` with `O_NOFOLLOW` and compares the device and inode. On Windows each component is checked for a link or reparse point before and after opening, which is a narrower guarantee against a concurrent swap. Links that were already there are not followed and are counted as `symbolic link` under "Not read", as before.

### Limiting scan time with `--scan-timeout`

`--scan-timeout SECONDS` (1 to 31536000) sets one clock for the whole scan, from just before the first input is read to the end of the processing. It is not restarted per file or per child. It works with `fs`, `audit`, `staged`, `git`, `git-range`, `git-url` and `image`; with `stdin`, `records`, `s3`, `slack`, `jira`, `confluence`, `--verify` or any other command it exits 2 before doing anything, because those calls are not supervised.

When the clock runs out, Basset stops the Git or container-engine process it started (and its children), keeps the findings already reported, finishes the report as INCOMPLETE and exits 2; an incomplete scan is never shown as clean, and a baseline is not written or pruned from it. For `git-url`, `--clone-timeout` still limits the clone and the shorter of the two applies during it.

While `--scan-timeout` is set, Basset handles Ctrl-C itself: it stops the child process, finishes the report as incomplete and exits 2. The limit is cooperative: it is checked between files, documents and archive entries and while waiting for a child, so one very large file or one blocked operating-system call can overshoot it. Pair it with `--max-bytes` and `--max-image-bytes` to bound the work of one input.

### Environment of Git and container engines

`git`, `audit`, `staged`, `git-range`, `image` and the Git clone start their child process with an empty environment plus a short list, so the HMAC key, cloud or connector tokens and any other credential in your shell never reach it. (`BASSET_GIT_TOKEN` is used only to build the clone's URL-scoped authorization header; the variable itself is not passed.) Kept: `PATH`, `HOME`, `USERPROFILE`, `SYSTEMROOT`, `WINDIR`, `TEMP`, `TMP`, `TMPDIR`, `LANG`; for local Git also `XDG_CONFIG_HOME`, `PROGRAMDATA` and `GIT_INDEX_FILE` (a pre-commit hook run by `git commit -a` depends on it); for Docker `DOCKER_CONFIG`, `XDG_CONFIG_HOME`, `XDG_RUNTIME_DIR`, `APPDATA`, `LOCALAPPDATA`, `PROGRAMDATA`, `PROGRAMFILES`; for Podman `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`, `USER`, `LOGNAME`, `CONTAINERS_CONF`, `CONTAINERS_STORAGE_CONF`. The HTTPS clone keeps only `PATH`, `SYSTEMROOT`, `WINDIR`, `TEMP`, `TMP` and `TMPDIR`. Other Git variables such as `GIT_DIR`, `GIT_CONFIG_GLOBAL` and `GIT_CONFIG_SYSTEM` are not inherited. If an engine needs another variable, set it in its own configuration file.

## CI and containers

The included GitHub Actions workflow builds the scanner and runs integration tests on pushes and pull requests. Pushes retain the full-history scan; pull requests pass the event base/head SHAs to `git-range` and preserve SARIF as an artifact even when findings or incomplete analysis make the scan step fail. A separate job attempts code-scanning upload only for same-repository pull requests and holds `security-events: write`; forks receive no secrets or write permissions and keep the artifact fallback. Jenkins uses a preinstalled `basset` and a full clone. To enforce a gate across application repositories, install a separately reviewed scanner build in the runner. Keep the HMAC key and trusted inventory out of untrusted pull-request jobs. Default candidate detection works without either.

For a local pre-commit configuration after `cargo install --path .`:

```yaml
repos:
  - repo: local
    hooks:
      - id: basset
        name: Scan staged credentials
        entry: basset staged .
        language: system
        pass_filenames: false
        always_run: true
```

An installable Rust hook manifest is also included for a versioned repository.

Without the pre-commit framework, `basset install-hook [REPO]` writes `.git/hooks/pre-commit` (or the directory named by `core.hooksPath`) with a script that runs `basset staged .` using the binary that installed it, then `basset` from `PATH`. If neither exists the hook blocks the commit; `git commit --no-verify` skips it. A pre-commit hook that Basset did not write is never replaced (exit 2); running the command again over its own hook is safe. Scan options such as `--verify` are rejected. There is no uninstall command: delete the file.

```bash
ENGINE=podman   # or docker
$ENGINE build -f Containerfile -t basset:local .
$ENGINE run --rm --network=none --read-only --user "$(id -u):$(id -g)" \
  -v "$PWD:/data:ro" basset:local git /data
```

The `Containerfile` follows the OCI image format and builds the same with Podman, Buildah and Docker (`-f Containerfile`). For rootless Podman use `--userns=keep-id` with the user option to preserve host ownership. The runtime requires read access to the mounted files. On a host with SELinux enforcing (Fedora, RHEL) the mount is denied and Git reports "not a git repository"; add `--security-opt label=disable` to the run command for a read-only scan, or `:z` to the volume if you accept relabeling the directory.

### Review a pull-request artifact

For a pull-request run with a base/head range, download and extract the `basset-sarif` artifact from its GitHub Actions run. Install the optional terminal tools `jq` and `gum` (for example, `brew install jq gum`), then open the extracted report from any directory:

```bash
cd /path/to/extracted-artifact
basset view basset.sarif
```

The viewer accepts one local Basset SARIF 2.1.0 run, up to 16 MiB and 1,000 results. Its `Complete`, `Incomplete` or `Unknown` label describes the scan status recorded in the report; the viewer exits 0 when you close it, which does not mean the scan was clean. `Not verified` means no credential check was recorded, not that a credential is inactive. A push without a base/head range produces JSONL instead and does not create this artifact.

### Track findings as incidents

`basset incident --db FILE` keeps a local SQLite list of findings with a status, notes and a change history. `--db` is required and never searched for; the file is created owner-readable only on Unix. It makes no network request and runs no scan.

```bash
basset git-range . --base "$BASE" --head "$HEAD" --format sarif > basset.sarif
basset incident --db incidents.db import basset.sarif --detected-at 1795600000   # created N, known M, skipped K
basset incident --db incidents.db list [--status open|in_progress|resolved]
basset incident --db incidents.db show 1
basset incident --db incidents.db update 1 --status in_progress --notes "rotating"
```

`import` reads one of two formats: the SARIF report that `git-range --format sarif` writes (the one `basset view` reads), or JSON Lines from `--format jsonl` on `git`, `git-range`, `fs` and the other scan commands, for example `basset git . --format jsonl --inventory inventory.json > basset.jsonl`. HTML and text reports cannot be imported, and `basset audit`, which prints text only, has nothing to import. Importing the same report again never duplicates an incident or changes its status or notes.

Each incident keeps its origin: the repository or source the scan read, such as a repository path or `filesystem`. SARIF carries it as its source root and JSON Lines as `location.source`; a SARIF report without a source root has none. An incident is identified by its rule, origin, path, line and column (the position data the baseline already uses), so the same file and position in two repositories stay separate incidents, and the same finding arrives as one incident from either format. SARIF results without a location fingerprint are skipped and counted. SARIF carries the same position as `properties.position` (JSON Lines counts the column in bytes and SARIF's own region in UTF-16 units, and the location fingerprint leaves out the archive entry), so a finding is one incident in either format. A SARIF report written by an earlier version has only the location fingerprint, which names the same incident except for text before the match that is not ASCII, or a match inside an archive. `list` and `show` print the origin.

When a trusted inventory matched the credential (`--inventory`, with `BASSET_HMAC_KEY`), the finding carries the inventory's HMAC fingerprint (`fingerprint` in JSON Lines, `properties.identity` in SARIF) and the incident keeps it as its `identity`, so the same finding is one incident from either format; `show` then lists the other places where the same credential was found. That is the fingerprint Basset already prints and the inventory already holds, not a new one, and no other value derived from the credential is stored. Without an inventory match the identity stays empty, since nothing else can establish whose credential it is. A credential that is later matched to the inventory is recorded as a new incident rather than guessed to be an earlier one.

Dates are Unix seconds and come in two kinds. `first_imported` and `last_imported` are when you ran `import`. `first_detected` and `last_detected` are when the scan ran, which a report does not record, so you give it with `--detected-at` (it cannot be in the future); without it no detection date is kept. A later import only widens the detection dates, so importing an older report never moves them. A database made by an earlier version is upgraded the first time a command opens it, keeping its rows and history.

A report that no longer lists an incident never resolves it, complete or not: a scan may cover only part of the origin, and an incomplete one proves nothing. Resolve it yourself with `update --status resolved`; every status change is kept in the history, which `show` prints. A resolved incident also stays resolved when a later report lists it again, because a history scan finds old exposures for as long as their commits exist. The sighting moves `last_detected`; to reopen it, run `update --status open`.

An empty `--notes` clears the field. Findings are no longer assigned to owners: `--owner` is gone, and an owner stored by an earlier version stays in the database and in `show`. No credential value is stored: reports have none, and notes and imported text are rejected if Basset's detector finds a credential in them. That check covers the bundled rules only, so do not paste secrets into notes.

## Benchmark

`bench/run.py` runs only Basset, without remote verification, on a seeded synthetic corpus (`internal-regression`) covering plain files, encoded and archived data, and Git history. The release gate checks this corpus, the pinned noise baseline, and that Basset does not print secret values. Synthetic scores are not evidence of accuracy on real code. See [benchmark instructions](../bench/README.md) for reproduction and independent evaluation.

## Known limitations

- **Live verification follows each provider's documentation and was tested on a local server; only OpenAI and GitHub were also checked with real credentials.** Anything ambiguous is `error`, never `inactive`.
- **Only zip, tar and gzip are opened.** bzip2, xz, zstd, 7z and rar are scanned as raw bytes, which hides their contents, and Basset does not report them as incomplete. Bytes after the end of a gzip, tar or zip, and zip data that no listed entry accounts for, are not scanned and make the scan incomplete (exit 2). Tar links, directories or other non-file entries that carry data are scanned, because other tar readers treat those bytes as more entries, and also make the scan incomplete. Archive metadata is not scanned: gzip header names, comments and extra fields, zip entry and archive comments, and tar entry names and pax records; entry names only label findings.
- **Binary files a commit modifies are incomplete (exit 2).** A binary has no line map, so only files a range creates are scanned whole.
- **Range limits.** `git-range` stops with exit 2 beyond 1,000 commits or 1,000 changed files, and starts one Git process per commit; full-history scans use a single Git process.
- **Parallelism is limited.** Local `fs` and `audit` scans support up to four workers; very large monorepos have not been exhaustively evaluated.
- **Baselines are positional.** A secret that moves to another line reappears, and the same secret in many blob revisions needs one entry per location. In SARIF, two archive entries of one file at the same line and column share a location fingerprint.
- **SARIF for commit metadata has no file location** (see Commit metadata), so some viewers may not show those results.
- **Windows is covered by the end-to-end suite in CI. macOS and arm64 builds are compiled and smoke-tested** (they report the rule count) but do not run the end-to-end suite.
- **Limited catalog.** The bundled rules are written for Basset; some credential types are not detected, such as the generic high-entropy key, until more families ship. Rules whose provider publishes no example are checked only against examples written by this project.
- **Detection quality is not fully measured.** Precision on real repositories has not been measured with manual labels, so the false-positive rate of the new rules is unknown. Recall on provider-documented examples covers only the families whose provider publishes one.

## Development and license

```bash
cargo build --release --locked
cargo test --locked
python3 tests/test_iam.py
python3 tests/e2e.py target/release/basset
```

The Python integration suite generates synthetic values and exercises the compiled CLI. `Cargo.lock` is versioned; use `--locked` for reproducible builds, installs and tests. Update the lockfile intentionally when dependencies change.

Original project code is MIT-licensed. The detection rules are Basset's own; the catalogs they were written after, and their licenses, are listed in [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
