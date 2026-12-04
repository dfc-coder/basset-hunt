//! The HTML report: one self-contained file with no script and no external resource.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result};

use super::{Entry, commit_text, escape, location_text, seen, verification_text};

/// The policy every report response carries: scripts and external loads are forbidden.
pub(crate) const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'";
/// The marker that identifies a Basset HTML report.
pub(crate) const GENERATOR: &str = "<meta name=\"generator\" content=\"basset-report\">";

/// Escapes text from scanned content for an HTML text node or a quoted attribute.
pub(crate) fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// One credential: its detectors, how often it was seen, and its most recent locations first.
fn card(index: usize, entry: &Entry) -> String {
    let mut detectors: String = entry
        .detectors
        .iter()
        .map(|detector| {
            format!("<li><code>{}</code> {}</li>", esc(&escape(&detector.id)), esc(&escape(&detector.description)))
        })
        .collect();
    if entry.more_detectors {
        detectors.push_str("<li>+more detectors</li>");
    }
    let mut locations: String = entry
        .recent
        .iter()
        .rev()
        .map(|location| format!("<li class=\"location\"><code>{}</code></li>", esc(&location_text(location))))
        .collect();
    let omitted = entry.occurrences - entry.recent.len() as u64;
    if omitted > 0 {
        locations.push_str(&format!("<li>+{omitted} more</li>"));
    }
    // The same rows, in the same order, as the text report.
    let mut facts = format!("<dt>Verification</dt><dd>{}</dd>", esc(&verification_text(entry)));
    if let Some(presence) = entry.in_head {
        facts.push_str(&format!("<dt>In HEAD</dt><dd>{}</dd>", presence.label()));
    }
    if let Some(host) = entry.host {
        facts.push_str(&format!("<dt>Host</dt><dd>{}</dd>", host.label()));
    }
    facts.push_str(&format!("<dt>Seen</dt><dd>{}</dd>", esc(&seen(entry))));
    if let Some(first) = entry.first.revision.as_deref() {
        let value = commit_text(first, entry.first_date.as_deref());
        facts.push_str(&format!("<dt>First seen</dt><dd>{}</dd>", esc(&value)));
    }
    if let Some(latest) = entry.latest_copy().and_then(|location| location.revision.as_deref()) {
        let value = commit_text(latest, entry.latest_date.as_deref());
        facts.push_str(&format!("<dt>Latest copy</dt><dd>{}</dd>", esc(&value)));
    }
    format!(
        "<section class=\"credential\">\n<h2>{index}</h2>\n<ul class=\"detectors\">{detectors}</ul>\n\
         <dl>{facts}</dl>\n<ul class=\"locations\">{locations}</ul>\n</section>\n"
    )
}

/// The whole document. `header` is the coverage block the text report opens with; `entries`
/// are in the order the text report lists them.
pub(crate) fn document(header: &str, entries: &[&Entry]) -> String {
    let cards: String = entries
        .iter()
        .enumerate()
        .map(|(index, entry)| card(index + 1, entry))
        .collect();
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"{CSP}\">\n{GENERATOR}\n\
         <title>Basset report</title>\n</head>\n<body>\n<h1>Basset report</h1>\n<pre>{}</pre>\n{cards}</body>\n</html>\n",
        esc(header)
    )
}

/// Creates `path` exclusively, readable by its owner only. A failed write leaves no partial file.
pub(crate) fn write(path: &Path, document: &str) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    if let Err(error) = file.write_all(document.as_bytes()) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(error).with_context(|| format!("writing {}", path.display()));
    }
    Ok(())
}
