//! `basset serve`: shows one HTML report to the local browser. Loopback only, one file, `GET /` only.

use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;

use anyhow::{Context, Result, ensure};

use crate::report::html::{CSP, GENERATOR};

const MAX_REPORT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_HEAD_BYTES: usize = 8 * 1024;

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
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    ensure!(file.metadata()?.is_file(), "{} is not a regular file", path.display());
    let mut bytes = Vec::new();
    file.take(MAX_REPORT_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= MAX_REPORT_BYTES, "{} exceeds 64 MiB", path.display());
    let is_report = std::str::from_utf8(&bytes).is_ok_and(|text| text.contains(GENERATOR));
    ensure!(is_report, "{} is not a basset HTML report", path.display());
    Ok(bytes)
}

fn bind(port: Option<u16>) -> Result<TcpListener> {
    let port = port.unwrap_or(0);
    TcpListener::bind(("127.0.0.1", port)).map_err(|error| match error.kind() {
        ErrorKind::AddrInUse => anyhow::anyhow!("port {port} is already in use; choose another with --port"),
        _ => anyhow::Error::new(error).context("binding 127.0.0.1"),
    })
}

fn serve(listener: &TcpListener, report: &[u8]) -> Result<()> {
    for stream in listener.incoming() {
        // A connection that fails only ends itself; the next client is served as usual.
        if let Ok(mut stream) = stream {
            let _ = handle(&mut stream, report);
        }
    }
    Ok(())
}

fn handle(stream: &mut TcpStream, report: &[u8]) -> io::Result<()> {
    let head = read_head(stream)?;
    let line = head.split(|&byte| byte == b'\n').next().unwrap_or_default();
    let line = std::str::from_utf8(line).unwrap_or_default().trim_end();
    let mut parts = line.split(' ');
    match (parts.next(), parts.next()) {
        (Some("GET"), Some("/")) => respond(stream, "200 OK", report),
        (Some("GET"), Some(_)) => respond(stream, "404 Not Found", &[]),
        (Some(_), Some(_)) => respond(stream, "405 Method Not Allowed", &[]),
        _ => respond(stream, "400 Bad Request", &[]),
    }
}

/// Reads up to the end of the request head, or to the size limit, whichever comes first.
fn read_head(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    let mut chunk = [0u8; 1024];
    while head.len() < MAX_HEAD_BYTES && !head.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        head.extend_from_slice(&chunk[..read]);
    }
    Ok(head)
}

fn respond(stream: &mut TcpStream, status: &str, body: &[u8]) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Security-Policy: {CSP}\r\n\
         X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    use super::{bind, serve};
    use crate::report::html::GENERATOR;

    fn get(port: u16, target: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        write!(stream, "GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").expect("send");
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

        let reply = get(port, "/");
        assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
        assert!(reply.contains("Content-Type: text/html; charset=utf-8\r\n"), "{reply}");
        assert!(reply.contains("Content-Security-Policy: default-src 'none'"), "{reply}");
        assert!(reply.contains("X-Content-Type-Options: nosniff\r\n"), "{reply}");
        assert!(reply.contains("Cache-Control: no-store\r\n"), "{reply}");
        assert!(reply.ends_with(&format!("<html>{GENERATOR}</html>")), "{reply}");

        let traversal = get(port, "/../../etc/passwd");
        assert!(traversal.starts_with("HTTP/1.1 404 Not Found\r\n"), "{traversal}");
    }
}
