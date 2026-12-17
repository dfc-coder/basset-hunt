//! `basset serve`: shows one HTML report to the local browser. Loopback only, one file, `GET /` only.

use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};

use crate::report::html::{CSP, GENERATOR};

const MAX_REPORT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_HEAD_BYTES: usize = 8 * 1024;
/// Time allowed to receive a complete request head, counted from the connection's start.
const HEAD_DEADLINE: Duration = Duration::from_secs(5);
/// Time allowed to deliver one whole response, so a client that stops reading cannot hold the server.
const RESPONSE_DEADLINE: Duration = Duration::from_secs(10);

pub(crate) fn run(path: &Path, port: Option<u16>) -> Result<()> {
    let report = load(path)?;
    let listener = bind(port)?;
    let address = listener.local_addr()?;
    let mut out = io::stdout().lock();
    writeln!(out, "http://{address}/")?;
    out.flush()?;
    serve(&listener, &report)
}

/// Reads the report once, so later requests never touch the file again.
fn load(path: &Path) -> Result<Vec<u8>> {
    // Checked before opening: opening a named pipe waits for a writer that may never come.
    let kind = std::fs::metadata(path).with_context(|| format!("opening {}", path.display()))?;
    ensure!(kind.is_file(), "{} is not a regular file", path.display());
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(MAX_REPORT_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_REPORT_BYTES,
        "{} exceeds 64 MiB",
        path.display()
    );
    let is_report = std::str::from_utf8(&bytes).is_ok_and(|text| text.contains(GENERATOR));
    ensure!(is_report, "{} is not a basset HTML report", path.display());
    Ok(bytes)
}

fn bind(port: Option<u16>) -> Result<TcpListener> {
    let port = port.unwrap_or(0);
    TcpListener::bind(("127.0.0.1", port)).map_err(|error| match error.kind() {
        ErrorKind::AddrInUse => {
            anyhow::anyhow!("port {port} is already in use; choose another with --port")
        }
        _ => anyhow::Error::new(error).context("binding 127.0.0.1"),
    })
}

fn serve(listener: &TcpListener, report: &[u8]) -> Result<()> {
    let port = listener.local_addr()?.port();
    for mut stream in listener.incoming().flatten() {
        // A connection that fails only ends itself; the next client is served as usual.
        let _ = handle(&mut stream, port, report);
    }
    Ok(())
}

fn handle(stream: &mut TcpStream, port: u16, report: &[u8]) -> io::Result<()> {
    // An incomplete head gets no reply at all: the connection just closes.
    let Some(head) = read_head(stream)? else {
        return Ok(());
    };
    let head = String::from_utf8_lossy(&head);
    if !host_allowed(&head, port) {
        return respond(stream, "421 Misdirected Request", &[]);
    }
    let mut parts = head.lines().next().unwrap_or_default().split(' ');
    match (parts.next(), parts.next()) {
        (Some("GET"), Some("/")) => respond(stream, "200 OK", report),
        (Some("GET"), Some(_)) => respond(stream, "404 Not Found", &[]),
        (Some(_), Some(_)) => respond(stream, "405 Method Not Allowed", &[]),
        _ => respond(stream, "400 Bad Request", &[]),
    }
}

/// Only the loopback names of this listener's own port reach the report. A page on another
/// site cannot read it by pointing its own name at 127.0.0.1.
fn host_allowed(head: &str, port: u16) -> bool {
    let hosts: Vec<&str> = head
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case("host"))
        .map(|(_, value)| value.trim())
        .collect();
    matches!(hosts.as_slice(), [host] if *host == format!("127.0.0.1:{port}") || *host == format!("localhost:{port}"))
}

/// Reads up to the end of the request head. `None` when the head is not complete within
/// `MAX_HEAD_BYTES` or `HEAD_DEADLINE`, or the client closed first.
fn read_head(stream: &mut TcpStream) -> io::Result<Option<Vec<u8>>> {
    let deadline = Instant::now() + HEAD_DEADLINE;
    let mut head = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if head.windows(4).any(|window| window == b"\r\n\r\n") {
            return Ok(Some(head));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let room = (MAX_HEAD_BYTES - head.len()).min(chunk.len());
        if remaining.is_zero() || room == 0 {
            return Ok(None);
        }
        stream.set_read_timeout(Some(remaining))?;
        let read = stream.read(&mut chunk[..room])?;
        if read == 0 {
            return Ok(None);
        }
        head.extend_from_slice(&chunk[..read]);
    }
}

fn respond(stream: &mut TcpStream, status: &str, body: &[u8]) -> io::Result<()> {
    let deadline = Instant::now() + RESPONSE_DEADLINE;
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Security-Policy: {CSP}\r\n\
         X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    write_until(stream, head.as_bytes(), deadline)?;
    write_until(stream, body, deadline)
}

/// Writes all of `bytes` before `deadline`. A per-call timeout would restart on every partial write.
fn write_until(stream: &mut TcpStream, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_write_timeout(Some(remaining))?;
        let written = stream.write(bytes)?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[written..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    use super::{bind, serve};
    use crate::report::html::GENERATOR;

    fn get(port: u16, host: &str, target: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        write!(stream, "GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n").expect("send");
        let mut reply = String::new();
        stream.read_to_string(&mut reply).expect("read reply");
        reply
    }

    #[test]
    fn serves_the_report_with_its_headers_and_nothing_else() {
        let report = format!("<html>{GENERATOR}</html>").into_bytes();
        let listener = bind(None).expect("bind a free loopback port");
        let port = listener.local_addr().expect("local address").port();
        std::thread::spawn(move || serve(&listener, &report));

        let reply = get(port, &format!("127.0.0.1:{port}"), "/");
        assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
        assert!(
            reply.contains("Content-Type: text/html; charset=utf-8\r\n"),
            "{reply}"
        );
        assert!(
            reply.contains("Content-Security-Policy: default-src 'none'"),
            "{reply}"
        );
        assert!(
            reply.contains("X-Content-Type-Options: nosniff\r\n"),
            "{reply}"
        );
        assert!(reply.contains("Cache-Control: no-store\r\n"), "{reply}");
        assert!(
            reply.ends_with(&format!("<html>{GENERATOR}</html>")),
            "{reply}"
        );

        let traversal = get(port, &format!("127.0.0.1:{port}"), "/../../etc/passwd");
        assert!(
            traversal.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "{traversal}"
        );

        let foreign = get(port, &format!("attacker.example:{port}"), "/");
        assert!(
            foreign.starts_with("HTTP/1.1 421 Misdirected Request\r\n"),
            "{foreign}"
        );
        assert!(!foreign.contains(GENERATOR), "{foreign}");
    }
}
