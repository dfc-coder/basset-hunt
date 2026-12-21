//! The HTML report: one self-contained file with no script and no external resource.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result};

use super::{Entry, commit_text, escape, location_text, seen, verification_text};
use crate::verify::{Group, GroupState, Radius};

/// The policy every report response carries: scripts and external loads are forbidden.
pub(crate) const CSP: &str = "default-src 'none'";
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

/// Names drawn per group; the rest are counted as `+N more`.
const MAP_NAMES: usize = 25;
const ROW: u32 = 24;
const NODE_HEIGHT: u32 = 18;
const PAD: u32 = 4;
/// x and width of the three columns: credential, groups, names.
const COLUMNS: [(u32, u32); 3] = [(8, 150), (210, 200), (460, 240)];

/// Rows a group takes: one per name drawn, plus one for the `+N more` node.
fn group_rows(group: &Group) -> u32 {
    let drawn = group.names.len().min(MAP_NAMES);
    let rows = drawn + usize::from(group.names.len() > MAP_NAMES);
    rows.max(1) as u32
}

fn group_label(group: &Group) -> String {
    match group.state {
        GroupState::Listed => format!("{}: {}", group.kind, group.names.len()),
        GroupState::Truncated => format!("{}: {}+", group.kind, group.names.len()),
        GroupState::NotReported => format!("{}: not reported", group.kind),
        GroupState::NotDetermined => format!("{}: not determined", group.kind),
    }
}

fn node(column: usize, y: u32, label: &str, class: &str, dashed: bool) -> String {
    let (x, width) = COLUMNS[column];
    let dash = if dashed {
        " stroke-dasharray=\"4 3\""
    } else {
        ""
    };
    format!(
        "<g class=\"{class}\"><title>{0}</title><rect x=\"{x}\" y=\"{y}\" width=\"{width}\" height=\"{NODE_HEIGHT}\" \
         rx=\"4\" fill=\"none\" stroke=\"currentColor\"{dash}/><text x=\"{1}\" y=\"{2}\" font-size=\"12\" \
         fill=\"currentColor\">{0}</text></g>\n",
        esc(label),
        x + 6,
        y + 13
    )
}

fn edge(from: usize, from_y: u32, to: usize, to_y: u32) -> String {
    let (start, width) = COLUMNS[from];
    let end = COLUMNS[to].0;
    format!(
        "<line x1=\"{}\" y1=\"{}\" x2=\"{end}\" y2=\"{}\" stroke=\"currentColor\"/>\n",
        start + width,
        from_y + NODE_HEIGHT / 2,
        to_y + NODE_HEIGHT / 2
    )
}

/// The radius as a static SVG in three columns: credential, groups and names.
fn radius_map(radius: &Radius) -> String {
    let total: u32 = radius.groups.iter().map(group_rows).sum::<u32>().max(1);
    let height = PAD * 2 + total * ROW;
    let credential_y = PAD + (total - 1) * ROW / 2;
    let mut body = node(0, credential_y, "credential", "credential", false);
    let mut row = 0;
    for group in &radius.groups {
        let group_y = PAD + row * ROW;
        let dashed = group.state == GroupState::NotDetermined;
        body.push_str(&edge(0, credential_y, 1, group_y));
        body.push_str(&node(1, group_y, &group_label(group), "group", dashed));
        for (index, name) in group.names.iter().take(MAP_NAMES).enumerate() {
            let name_y = PAD + (row + index as u32) * ROW;
            body.push_str(&edge(1, group_y, 2, name_y));
            body.push_str(&node(2, name_y, name, "name", false));
        }
        if group.names.len() > MAP_NAMES {
            let more_y = PAD + (row + MAP_NAMES as u32) * ROW;
            let more = format!("+{} more", group.names.len() - MAP_NAMES);
            body.push_str(&edge(1, group_y, 2, more_y));
            body.push_str(&node(2, more_y, &more, "more", false));
        }
        row += group_rows(group);
    }
    format!(
        "<svg role=\"img\" aria-label=\"Blast radius map\" width=\"680\" height=\"{height}\" viewBox=\"0 0 680 {height}\">\n{body}</svg>\n"
    )
}

/// The same facts as the map, as text, for screen readers and copy-paste.
fn radius_details(radius: &Radius) -> String {
    let mut items = String::new();
    if let Some(account) = &radius.account {
        items.push_str(&format!("<li>account: {}</li>", esc(account)));
    }
    for group in &radius.groups {
        let names: String = group
            .names
            .iter()
            .map(|name| format!("<li>{}</li>", esc(name)))
            .collect();
        items.push_str(&format!(
            "<li>{}<ul>{names}</ul></li>",
            esc(&group_label(group))
        ));
    }
    format!("<details><summary>Blast radius (text)</summary><ul>{items}</ul></details>\n")
}

/// The map of a mapped credential, or the reason there is none when `--blast-radius` was asked for.
fn radius_section(entry: &Entry, requested: bool) -> String {
    match (&entry.radius, requested) {
        (Some(radius), _) => format!("<figure>\n{}</figure>\n{}", radius_map(radius), radius_details(radius)),
        (None, true) if entry.verification == Some(("active", "inventory")) => {
            "<p class=\"no-map\">Blast radius not mapped: active by the inventory only, not checked live.</p>\n".to_owned()
        }
        (None, true) if entry.verification.is_some_and(|(outcome, _)| outcome == "active") => {
            "<p class=\"no-map\">Blast radius not mapped: no provider map covers this active credential.</p>\n".to_owned()
        }
        (None, true) => "<p class=\"no-map\">Blast radius not mapped: the credential is not verified active.</p>\n".to_owned(),
        (None, false) => String::new(),
    }
}

/// One credential: its detectors, how often it was seen, and its most recent locations first.
fn card(index: usize, entry: &Entry, requested: bool) -> String {
    let mut detectors: String = entry
        .detectors
        .iter()
        .map(|detector| {
            format!(
                "<li><code>{}</code> {}</li>",
                esc(&escape(&detector.id)),
                esc(&escape(&detector.description))
            )
        })
        .collect();
    if entry.more_detectors {
        detectors.push_str("<li>+more detectors</li>");
    }
    let mut locations: String = entry
        .recent
        .iter()
        .rev()
        .map(|location| {
            format!(
                "<li class=\"location\"><code>{}</code></li>",
                esc(&location_text(location))
            )
        })
        .collect();
    let omitted = entry.occurrences - entry.recent.len() as u64;
    if omitted > 0 {
        locations.push_str(&format!("<li>+{omitted} more</li>"));
    }
    // The same rows, in the same order, as the text report.
    let mut facts = format!(
        "<dt>Verification</dt><dd>{}</dd>",
        esc(&verification_text(entry))
    );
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
    if let Some(latest) = entry
        .latest_copy()
        .and_then(|location| location.revision.as_deref())
    {
        let value = commit_text(latest, entry.latest_date.as_deref());
        facts.push_str(&format!("<dt>Latest copy</dt><dd>{}</dd>", esc(&value)));
    }
    format!(
        "<section class=\"credential\">\n<h2>{index}</h2>\n<ul class=\"detectors\">{detectors}</ul>\n\
         <dl>{facts}</dl>\n<ul class=\"locations\">{locations}</ul>\n{radius}</section>\n",
        radius = radius_section(entry, requested)
    )
}

/// The whole document. `header` is the coverage block the text report opens with; `entries`
/// are in the order the text report lists them.
pub(crate) fn document(header: &str, entries: &[&Entry], requested: bool) -> String {
    let cards: String = entries
        .iter()
        .enumerate()
        .map(|(index, entry)| card(index + 1, entry, requested))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::{Group, GroupState, Radius};

    fn repos(count: usize) -> Vec<String> {
        (0..count)
            .map(|index| format!("org/repo-{index}"))
            .collect()
    }

    #[test]
    fn the_map_draws_25_names_and_marks_unknown_groups_without_color() {
        let many = Radius {
            account: None,
            groups: vec![Group {
                kind: "repositories",
                state: GroupState::Listed,
                names: repos(40),
            }],
        };
        let map = radius_map(&many);
        assert_eq!(map.matches("class=\"name\"").count(), 25);
        assert!(map.contains("+15 more"));

        let unknown = Radius {
            account: None,
            groups: vec![Group {
                kind: "buckets",
                state: GroupState::NotDetermined,
                names: Vec::new(),
            }],
        };
        let map = radius_map(&unknown);
        assert!(map.contains("buckets: not determined") && map.contains("stroke-dasharray"));
        assert_eq!(map.matches("class=\"name\"").count(), 0);

        let hostile = Radius {
            account: None,
            groups: vec![Group {
                kind: "repositories",
                state: GroupState::Listed,
                names: vec!["<img src=x onerror=alert(1)>".to_owned()],
            }],
        };
        let map = radius_map(&hostile);
        assert!(map.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(!map.contains("<img"));

        let small = Radius {
            account: None,
            groups: vec![
                Group {
                    kind: "repositories",
                    state: GroupState::Listed,
                    names: vec!["org/api".to_owned(), "org/web".to_owned()],
                },
                Group {
                    kind: "buckets",
                    state: GroupState::NotDetermined,
                    names: Vec::new(),
                },
            ],
        };
        let golden = r#"<svg role="img" aria-label="Blast radius map" width="680" height="80" viewBox="0 0 680 80">
<g class="credential"><title>credential</title><rect x="8" y="28" width="150" height="18" rx="4" fill="none" stroke="currentColor"/><text x="14" y="41" font-size="12" fill="currentColor">credential</text></g>
<line x1="158" y1="37" x2="210" y2="13" stroke="currentColor"/>
<g class="group"><title>repositories: 2</title><rect x="210" y="4" width="200" height="18" rx="4" fill="none" stroke="currentColor"/><text x="216" y="17" font-size="12" fill="currentColor">repositories: 2</text></g>
<line x1="410" y1="13" x2="460" y2="13" stroke="currentColor"/>
<g class="name"><title>org/api</title><rect x="460" y="4" width="240" height="18" rx="4" fill="none" stroke="currentColor"/><text x="466" y="17" font-size="12" fill="currentColor">org/api</text></g>
<line x1="410" y1="13" x2="460" y2="37" stroke="currentColor"/>
<g class="name"><title>org/web</title><rect x="460" y="28" width="240" height="18" rx="4" fill="none" stroke="currentColor"/><text x="466" y="41" font-size="12" fill="currentColor">org/web</text></g>
<line x1="158" y1="37" x2="210" y2="61" stroke="currentColor"/>
<g class="group"><title>buckets: not determined</title><rect x="210" y="52" width="200" height="18" rx="4" fill="none" stroke="currentColor" stroke-dasharray="4 3"/><text x="216" y="65" font-size="12" fill="currentColor">buckets: not determined</text></g>
</svg>
"#;
        assert_eq!(radius_map(&small), golden);
    }
}
