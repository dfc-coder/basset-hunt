mod archive;
mod audit;
mod baseline;
mod config;
mod confine;
mod deadline;
mod decode;
mod detect;
mod evidence;
mod git;
mod hook;
#[cfg(test)]
mod fuzz_util;
mod inputs;
mod report;
mod scan_pool;
mod safelist;
mod sarif;
mod serve;
#[path = "sources/git_url.rs"]
mod git_url;
#[path = "sources/image.rs"]
mod image;
#[path = "sources/http.rs"]
mod http;
#[path = "sources/s3.rs"]
mod s3;
#[path = "sources/slack.rs"]
mod slack;
#[path = "sources/jira.rs"]
mod jira;
#[path = "sources/confluence.rs"]
mod confluence;
mod verify;
mod view;

mod cli;
pub(crate) mod scan;

pub(crate) use scan::{Analysis, Audit, FindingMetadata, Location, WorkerContext, analyze_document};

pub fn entry_point() -> std::process::ExitCode {
    cli::entry_point()
}
pub(crate) use cli::{ConfidenceLevel, read_text_file};
#[cfg(test)]
pub(crate) use detect::{Confidence, Detector};
#[cfg(test)]
pub(crate) use scan::tests;
