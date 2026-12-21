mod archive;
mod audit;
mod baseline;
mod config;
mod confine;
#[path = "sources/confluence.rs"]
mod confluence;
mod deadline;
mod decode;
mod detect;
mod evidence;
#[cfg(test)]
mod fuzz_util;
mod git;
#[path = "sources/git_url.rs"]
mod git_url;
mod hook;
#[path = "sources/http.rs"]
mod http;
#[path = "sources/image.rs"]
mod image;
mod incident;
mod inputs;
#[path = "sources/jira.rs"]
mod jira;
mod report;
#[path = "sources/s3.rs"]
mod s3;
mod safelist;
mod sarif;
mod scan_pool;
mod serve;
#[path = "sources/slack.rs"]
mod slack;
mod verify;
mod view;

mod cli;
pub(crate) mod scan;

pub(crate) use scan::{
    Analysis, Audit, FindingMetadata, Location, WorkerContext, analyze_document,
};

pub fn entry_point() -> std::process::ExitCode {
    cli::entry_point()
}
pub(crate) use cli::{ConfidenceLevel, read_text_file};
#[cfg(test)]
pub(crate) use detect::{Confidence, Detector};
#[cfg(test)]
pub(crate) use scan::tests;
