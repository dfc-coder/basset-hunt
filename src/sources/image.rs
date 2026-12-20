use std::cell::Cell;
use std::io::{self, Cursor, Read, Write};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, ensure};
use flate2::read::MultiGzDecoder;

use crate::archive::{self, Kind};
use crate::git::process::Process;
use crate::{Audit, Location};

pub(super) const DEFAULT_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_ENTRIES: usize = 200_000;
const BYTE_LIMIT: &str = "image expanded byte limit";

#[derive(Clone, Copy, clap::ValueEnum)]
pub(super) enum Engine {
    Docker,
    Podman,
}

pub(super) fn scan<W: Write>(
    name: &str,
    engine: Engine,
    max_bytes: u64,
    audit: &mut Audit<W>,
) -> Result<()> {
    ensure!(
        !name.is_empty() && !name.starts_with('-'),
        "expected a local image name, not an option"
    );
    let mut command = match engine {
        Engine::Docker => {
            let mut command = Command::new("docker");
            crate::git_url::minimal_env(
                &mut command,
                &[
                    "DOCKER_CONFIG",
                    "XDG_CONFIG_HOME",
                    "XDG_RUNTIME_DIR",
                    "APPDATA",
                    "LOCALAPPDATA",
                    "PROGRAMDATA",
                    "PROGRAMFILES",
                ],
            );
            command.args(["--context", "default"]);
            command
        }
        Engine::Podman => {
            ensure!(
                cfg!(target_os = "linux"),
                "local Podman is supported on Linux and WSL2"
            );
            let mut command = Command::new("podman");
            crate::git_url::minimal_env(
                &mut command,
                &[
                    "XDG_CONFIG_HOME",
                    "XDG_DATA_HOME",
                    "XDG_RUNTIME_DIR",
                    "DBUS_SESSION_BUS_ADDRESS",
                    "USER",
                    "LOGNAME",
                    "CONTAINERS_CONF",
                    "CONTAINERS_STORAGE_CONF",
                ],
            );
            command.arg("--remote=false");
            command
        }
    };
    command
        .args(["save", name])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = Process::spawn(&mut command, false).context("starting local image export")?;
    let output = child
        .stdout
        .take()
        .expect("local image export uses piped stdout");
    let result = scan_tar(io::BufReader::new(output), name, max_bytes, audit);
    if result.is_err() {
        child.kill();
    }
    let status = child.wait().context("waiting for local image export")?;
    if let Err(error) = result {
        if !status.success() && audit.state.documents == 0 {
            return Err(error.context("local image export failed"));
        }
        return Err(error);
    }
    ensure!(status.success(), "local image export failed");
    Ok(())
}

fn scan_tar<W: Write>(
    reader: impl Read,
    name: &str,
    max_bytes: u64,
    audit: &mut Audit<W>,
) -> Result<()> {
    let budget = Budget {
        bytes: Cell::new(max_bytes),
        entries: Cell::new(MAX_ENTRIES),
    };
    walk(reader, audit.config.limit, &budget, |path, item| {
        let loc = Location {
            source: name,
            path,
            revision: None,
            blob: None,
        };
        match item {
            Item::Document(data) => {
                let left = usize::try_from(budget.bytes.get()).unwrap_or(usize::MAX);
                let mut nested = archive::Budget::with_limits(left, budget.entries.get());
                let (before_bytes, before_entries) = nested.remaining();
                audit.document_with_budget(loc, &data, &mut nested)?;
                let (after_bytes, after_entries) = nested.remaining();
                budget.spend_bytes((before_bytes - after_bytes) as u64)?;
                budget
                    .entries
                    .set(budget.entries.get() - (before_entries - after_entries));
                Ok(())
            }
            Item::NotRead(kind) => {
                *audit.state.not_read.entry(kind).or_default() += 1;
                Ok(())
            }
            Item::TooLarge => {
                *audit
                    .state
                    .not_read
                    .entry("oversized image file")
                    .or_default() += 1;
                audit.skip(&loc, "image file exceeds --max-bytes")
            }
            Item::Incomplete(reason) => audit.skip(&loc, reason),
        }
    })
}

struct Budget {
    bytes: Cell<u64>,
    entries: Cell<usize>,
}

impl Budget {
    fn spend_bytes(&self, used: u64) -> Result<()> {
        self.bytes
            .set(self.bytes.get().checked_sub(used).context(BYTE_LIMIT)?);
        Ok(())
    }
}

enum Item {
    Document(Vec<u8>),
    NotRead(&'static str),
    TooLarge,
    Incomplete(&'static str),
}

// tar resolves GNU/PAX headers inside entries.next(). Bound those reads independently of files.
fn entries<R: Read>(
    reader: R,
    budget: &Budget,
    layer: bool,
    mut visit: impl FnMut(&mut tar::Entry<'_, Limited<'_, R>>) -> Result<()>,
) -> Result<()> {
    let allowance = Cell::new(u64::MAX);
    let mut archive = tar::Archive::new(Limited {
        reader,
        allowance: &allowance,
        expanded: &budget.bytes,
        layer,
    });
    archive.set_ignore_zeros(true);
    let mut entries = archive.entries()?;
    loop {
        let left = budget.entries.get();
        ensure!(left > 0, "image entry limit");
        allowance.set(1024 * 1024);
        let Some(entry) = entries.next() else {
            return Ok(());
        };
        let mut entry = entry.context("reading image tar entry")?;
        budget.entries.set(left - 1);
        allowance.set(u64::MAX);
        visit(&mut entry)?;
        let _ = io::copy(&mut entry, &mut io::sink()).context("draining image tar entry")?;
    }
}

struct Limited<'a, R> {
    reader: R,
    allowance: &'a Cell<u64>,
    expanded: &'a Cell<u64>,
    layer: bool,
}

impl<R: Read> Read for Limited<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let allowance = self.allowance.get();
        if allowance == 0 {
            return Err(io::Error::other("image tar metadata exceeds 1 MiB"));
        }
        let metadata = allowance != u64::MAX;
        // Outer layer payload is charged by its decoded reader, not a second time here.
        let charge = self.layer || metadata;
        let left = if charge {
            self.expanded.get()
        } else {
            u64::MAX
        };
        if left == 0 {
            return Err(io::Error::other(BYTE_LIMIT));
        }
        let n = (buf.len() as u64).min(allowance).min(left) as usize;
        let read = self.reader.read(&mut buf[..n])?;
        if metadata {
            self.allowance.set(allowance - read as u64);
        }
        if charge {
            self.expanded.set(self.expanded.get() - read as u64);
        }
        Ok(read)
    }
}

fn read_file(mut reader: impl Read, size: u64, limit: u64) -> Result<Item> {
    if size > limit {
        return Ok(Item::TooLarge);
    }
    let mut bytes = vec![0; usize::try_from(size)?];
    reader
        .read_exact(&mut bytes)
        .context("reading image file")?;
    Ok(Item::Document(bytes))
}

fn layer_entries(
    reader: impl Read,
    layer: &str,
    limit: u64,
    budget: &Budget,
    visit: &mut impl FnMut(&str, Item) -> Result<()>,
) -> Result<()> {
    entries(reader, budget, true, |entry| {
        let path = format!("{layer}!{}", String::from_utf8_lossy(&entry.path_bytes()));
        let kind = entry.header().entry_type();
        if !kind.is_file() && !kind.is_gnu_sparse() && !kind.is_contiguous() {
            return visit(&path, Item::NotRead("image tar entry"));
        }
        let size = entry.size();
        if kind.is_gnu_sparse() {
            budget.spend_bytes(
                entry
                    .header()
                    .size()?
                    .saturating_sub(entry.header().entry_size()?),
            )?;
        }
        visit(&path, read_file(entry, size, limit)?)
    })
}

fn walk(
    reader: impl Read,
    limit: u64,
    budget: &Budget,
    mut visit: impl FnMut(&str, Item) -> Result<()>,
) -> Result<()> {
    let mut present = false;
    entries(reader, budget, false, |outer| {
        let layer = String::from_utf8_lossy(&outer.path_bytes()).into_owned();
        let size = outer.size();
        if !outer.header().entry_type().is_file() {
            budget.spend_bytes(size)?;
            return visit(&layer, Item::NotRead("image tar entry"));
        }
        let mut prefix = Vec::with_capacity(512);
        outer
            .take(512)
            .read_to_end(&mut prefix)
            .context("reading image entry prefix")?;
        let empty_tar = prefix.len() == 512 && prefix.iter().all(|&byte| byte == 0);
        let kind = if empty_tar {
            Some(Kind::Tar)
        } else {
            archive::detect(&prefix)
        };
        let json = matches!(
            prefix.iter().find(|b| !b.is_ascii_whitespace()),
            Some(b'{' | b'[')
        );
        // Docker-format exports include a version marker alongside each layer.tar.
        let version = layer.ends_with("/VERSION") && matches!(prefix.as_slice(), b"1.0" | b"1.0\n");
        let input = Cursor::new(prefix).chain(outer);
        present |= matches!(kind, Some(Kind::Tar | Kind::Gzip)) || json;
        match kind {
            Some(Kind::Tar) => layer_entries(input, &layer, limit, budget, &mut visit),
            Some(Kind::Gzip) => layer_entries(
                MultiGzDecoder::new(input),
                &layer,
                limit,
                budget,
                &mut visit,
            ),
            _ => {
                budget.spend_bytes(size)?;
                if json || version {
                    visit(&layer, read_file(input, size, limit)?)
                } else {
                    visit(&layer, Item::Incomplete("unrecognized image tar entry"))
                }
            }
        }
    })?;
    ensure!(
        present,
        "image export contains no manifest, configuration or layer"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Confidence, Detector};

    fn append<W: Write>(tar: &mut tar::Builder<W>, path: &str, value: &[u8]) {
        let mut header = tar::Header::new_ustar();
        header.set_size(value.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, path, value).unwrap();
    }

    #[test]
    fn streams_docker_and_oci_layers_and_configuration() {
        let token = ["gh", "p_", "ABC123def456GHI789jkl012MNO345pqr678"].concat();
        let mut layer = tar::Builder::new(Vec::new());
        append(
            &mut layer,
            "app/.env",
            format!("TOKEN={token}\n").as_bytes(),
        );
        let layer = layer.into_inner().unwrap();
        let config = serde_json::json!({"config": {"Env": [format!("TOKEN={token}")]}}).to_string();
        for (layer_name, config_name) in [
            ("layer.tar", "config.json"),
            ("blobs/sha256/layer", "blobs/sha256/config"),
        ] {
            let mut packed = tar::Builder::new(Vec::new());
            let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            gzip.write_all(&layer).unwrap();
            let gzip = gzip.finish().unwrap();
            append(
                &mut packed,
                layer_name,
                if layer_name == "layer.tar" {
                    &layer
                } else {
                    &gzip
                },
            );
            if layer_name == "layer.tar" {
                append(&mut packed, "first/VERSION", b"1.0");
            }
            append(&mut packed, config_name, config.as_bytes());
            let (engine, _) = Detector::from_bundled(None, Confidence::Medium).unwrap();
            let mut audit = Audit {
                config: crate::scan::ScanConfig {
                    engine: std::sync::Arc::new(engine),
                    key: None,
                    inventory: Default::default(),
                    verified_only: false,
                    safelist_rule_ids: Default::default(),
                    blast_radius: false,
                    now: 0,
                    max_age: 0,
                    limit: 8192,
                    max_decode_depth: 0,
                    max_archive_depth: 3,
                },
                state: crate::scan::ScanState {
                    verifier: None,
                    decode_bytes_left: 0,
                    entry: None,
                    field: None,
                    out: Vec::new(),
                    sarif: None,
                    report: None,
                    baseline_writer: None,
                    baseline_filter: None,
                    baselined: 0,
                    documents: 0,
                    candidates: 0,
                    emitted: 0,
                    incomplete: 0,
                    skipped: Default::default(),
                    not_read: Default::default(),
                    scope_details: Vec::new(),
                    scope: None,
                    disk_incomplete: false,
                    staged_incomplete: false,
                    history_incomplete: false,
                },
            };
            scan_tar(
                &packed.into_inner().unwrap()[..],
                "fixture",
                DEFAULT_MAX_BYTES,
                &mut audit,
            )
            .unwrap();
            assert_eq!((audit.state.emitted, audit.state.incomplete), (2, 0));
            let output = String::from_utf8(audit.state.out).unwrap();
            assert!(!output.contains(&token));
            let paths: Vec<_> = output
                .lines()
                .map(|line| {
                    let row: serde_json::Value = serde_json::from_str(line).unwrap();
                    row["location"]["path"].as_str().unwrap().to_owned()
                })
                .collect();
            assert_eq!(
                paths,
                [format!("{layer_name}!app/.env"), config_name.to_owned()]
            );
        }
    }
}
