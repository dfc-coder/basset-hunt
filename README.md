# Basset Hunt

<p align="center"><img src="docs/animated_basset_hunt_pulse_trail.gif" alt="Basset Hunt: un basset hound olfateando una llave enterrada" width="100%"></p>

`basset` is an offline command-line scanner that finds exposed credentials (cloud keys, tokens, private keys, database passwords) in files, staged changes and Git history. It tells you the credential type, the file and the line, and never prints the secret itself. It runs offline unless you pass `--verify`, which asks the provider whether a credential is still active.

## 1. Install

Download the [public beta, 0.2.0-beta.1](https://github.com/dfc-coder/basset-hunt/releases/tag/v0.2.0-beta.1). You don't need Rust or administrator access. Basset runs in a terminal, not as a windowed app.

### 1. Download Basset for your computer

Pick **one** download and save it in **Downloads**.

| My computer | Download |
|---|---|
| Windows, 64-bit Intel or AMD | [Download for Windows][win] |
| Mac with an Apple chip (M1 or newer) | [Download for Apple silicon][mac-arm] |
| Mac with an Intel processor | [Download for Intel Mac][mac-intel] |
| Linux, 64-bit Intel or AMD | [Download for Linux x86-64][linux-intel] |
| Linux, ARM64 | [Download for Linux ARM64][linux-arm] |

**Linux only:** These downloads need glibc 2.39 or newer. To check, open Terminal and enter `getconf GNU_LIBC_VERSION`. If the number is lower than `2.39`, or the command doesn't show a glibc version, skip this download. Don't replace system libraries to run it.

Not sure? On Mac, open **Apple menu → About This Mac** and look for **Chip** or **Processor**. On Windows, go to **Settings → System → About** and look for **System type**; choose the Windows download if it says **x64-based processor**. On Linux, open **Terminal** and enter `uname -m`: `x86_64` means Intel or AMD; `aarch64` means ARM64.

### 2. Check the download

Save the matching check file in **Downloads**, next to the program you downloaded:

- **Windows:** [Windows check file][win-check]
- **Mac:** [Apple silicon check file][mac-arm-check] or [Intel Mac check file][mac-intel-check]
- **Linux:** [Intel/AMD check file][linux-intel-check] or [ARM64 check file][linux-arm-check]

Open a terminal in **Downloads**:

- **Windows:** Open Downloads in File Explorer. Click the address bar, type `powershell`, and press Enter.
- **Mac or Linux:** Open the Terminal app. Type `cd` followed by a space, drag the Downloads folder into the terminal, and press Enter.

Copy the command for your system and press Enter:

| System | Command | What to look for |
|---|---|---|
| Windows | `Get-FileHash -Algorithm SHA256 .\basset-0.2.0-beta.1-x86_64-pc-windows-msvc.zip` | Open the downloaded `.sha256` file with Notepad. The long code at the start must match the `Hash` in PowerShell (uppercase or lowercase doesn't matter). |
| Mac | `shasum -a 256 -c basset-0.2.0-beta.1-*.tar.gz.sha256` | The check must say `OK`. |
| Linux | `sha256sum -c basset-0.2.0-beta.1-*.tar.gz.sha256` | The check must say `OK`. |

If the check fails, **don't run the program**. Download the program and check file again, making sure both are for the same computer type. If Safari unpacked the download automatically, turn off **Open “safe” files after downloading** in **Safari → Settings → General**, then download it again.

### 3. Unpack and try it

1. In Downloads, right-click the ZIP on Windows and choose **Extract All**. On Mac, double-click the `.tar.gz`; on Linux, right-click it and choose **Extract Here**.
2. Open the new folder. It should contain `basset.exe` on Windows or `basset` on Mac and Linux. Open a terminal in that folder the same way as in step 2, using the new folder instead of Downloads.
3. Copy and run `.\basset.exe --version` in Windows PowerShell, or `./basset --version` on Mac or Linux. If you see `basset 0.2.0-beta.1`, you're ready. If your system blocks the program, leave its security protections on.

For a first scan, type `.\basset.exe fs` (Windows) or `./basset fs` (Mac or Linux), followed by a space. On Windows, right-click the folder you want to scan, choose **Copy as path**, and paste it into PowerShell. On Mac or Linux, drag the folder into the terminal. Press Enter. The scan runs locally.

The examples below call the program `basset`. If you haven't added it to your system's list of commands, use the full path to the program from the extracted folder. For other installation methods, see the [technical reference](docs/reference.md#install).

[win]: https://github.com/dfc-coder/basset-hunt/releases/download/v0.2.0-beta.1/basset-0.2.0-beta.1-x86_64-pc-windows-msvc.zip
[win-check]: https://github.com/dfc-coder/basset-hunt/releases/download/v0.2.0-beta.1/basset-0.2.0-beta.1-x86_64-pc-windows-msvc.zip.sha256
[mac-arm]: https://github.com/dfc-coder/basset-hunt/releases/download/v0.2.0-beta.1/basset-0.2.0-beta.1-aarch64-apple-darwin.tar.gz
[mac-arm-check]: https://github.com/dfc-coder/basset-hunt/releases/download/v0.2.0-beta.1/basset-0.2.0-beta.1-aarch64-apple-darwin.tar.gz.sha256
[mac-intel]: https://github.com/dfc-coder/basset-hunt/releases/download/v0.2.0-beta.1/basset-0.2.0-beta.1-x86_64-apple-darwin.tar.gz
[mac-intel-check]: https://github.com/dfc-coder/basset-hunt/releases/download/v0.2.0-beta.1/basset-0.2.0-beta.1-x86_64-apple-darwin.tar.gz.sha256
[linux-intel]: https://github.com/dfc-coder/basset-hunt/releases/download/v0.2.0-beta.1/basset-0.2.0-beta.1-x86_64-unknown-linux-gnu.tar.gz
[linux-intel-check]: https://github.com/dfc-coder/basset-hunt/releases/download/v0.2.0-beta.1/basset-0.2.0-beta.1-x86_64-unknown-linux-gnu.tar.gz.sha256
[linux-arm]: https://github.com/dfc-coder/basset-hunt/releases/download/v0.2.0-beta.1/basset-0.2.0-beta.1-aarch64-unknown-linux-gnu.tar.gz
[linux-arm-check]: https://github.com/dfc-coder/basset-hunt/releases/download/v0.2.0-beta.1/basset-0.2.0-beta.1-aarch64-unknown-linux-gnu.tar.gz.sha256

## 2. Scan

```bash
basset fs ./my-project                                     # all local files, including Git-ignored files
basset audit ./my-project                                  # Git-aware worktree scan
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
      - uses: dfc-coder/basset-hunt@v0.2.0-beta.1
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
- This is a beta: its false-positive rate on real code has not been measured. Use it as a safety net next to other controls, not as the only one.

## More

- [Reference](docs/reference.md): every option, live verification of credentials (`--verify`), baselines, custom rules, containers, the SARIF viewer and limitations.
- Develop: `cargo build --release --locked && cargo test --locked`. License: MIT; the rules are Basset's own, see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
