//! Project defaults read from the one file the operator names with `--config`.
//! Nothing here is discovered from scanned content, so a repository cannot pick its own policy.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, ensure};
use serde::Deserialize;

use crate::ConfidenceLevel;

/// Defaults for the options a project repeats on every scan; the command line always wins.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct Config {
    pub allowlist: Option<PathBuf>,
    pub baseline: Option<PathBuf>,
    pub rules: Option<PathBuf>,
    pub confidence: Option<ConfidenceLevel>,
    pub threads: Option<u8>,
    pub max_bytes: Option<u64>,
    pub inline_ignore: Option<bool>,
    /// Entries in the `--allowlist` format, kept as TOML so the allowlist loader validates them.
    pub allowlists: Option<toml::value::Array>,
}

impl Config {
    /// Load and validate `path`. Relative paths inside it resolve against the file's own directory.
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let text = crate::read_text_file(path, "--config", "config file", 1024 * 1024)?;
        let mut config: Self = toml::from_str(&text)
            .map_err(|error| anyhow!("invalid config file: {}", error.message()))?;
        ensure!(
            config.threads.is_none_or(|n| (1..=4).contains(&n)),
            "config threads must be from 1 to 4"
        );
        ensure!(
            config
                .max_bytes
                .is_none_or(|n| (1..=268_435_456).contains(&n)),
            "config max-bytes must be from 1 to 268435456"
        );
        let base = path.parent().unwrap_or(Path::new("."));
        for file in [
            &mut config.allowlist,
            &mut config.baseline,
            &mut config.rules,
        ]
        .into_iter()
        .flatten()
        {
            *file = base.join(&*file);
        }
        Ok(config)
    }

    /// The inline `[[allowlists]]` entries as allowlist-file text.
    pub(crate) fn inline_allowlist(&self) -> Result<Option<String>> {
        let Some(entries) = &self.allowlists else {
            return Ok(None);
        };
        let table = toml::Table::from_iter([(
            "allowlists".to_owned(),
            toml::Value::Array(entries.clone()),
        )]);
        toml::to_string(&table)
            .map(Some)
            .context("reading config allowlists")
    }
}
