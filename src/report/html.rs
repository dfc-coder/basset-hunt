//! The HTML report: one self-contained file with no script and no external resource.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result};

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

/// The whole document. `header` is the coverage block the text report opens with.
pub(crate) fn document(header: &str) -> String {
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n\
         <meta name=\"generator\" content=\"basset-report\">\n<title>Basset report</title>\n\
         </head>\n<body>\n<h1>Basset report</h1>\n<pre>{}</pre>\n</body>\n</html>\n",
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
