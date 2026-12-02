//! Loopback Time-Travel Debugger over a recorded WAL (`tts-box studio`).

mod api;

use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use tts_dx::wal_read::HeadlessHost;
use tts_wal::WalReader;

use api::Reply;

const HELP: &str = "\
usage: tts-studio [--listen=<addr:port>] [--allow-remote] <manifest> <db>

Serves a read-only Time-Travel Debugger for the WAL in <db>:
  GET  /                      the debugger page
  GET  /api/meta              actors, processes and turn counts
  GET  /api/turns             recorded turns (process=, offset=, limit=)
  GET  /api/state?seq=<n>     state before and after turn <n>, with the diff
  POST /api/fork              {\"seq\": <n>, \"msg\": <envelope>} run another message at turn <n>
  GET  /api/repro?seq=<n>     a tts test file that reproduces turn <n>

Flags:
  --listen=<addr:port>   Address to serve on (default 127.0.0.1:4319)
  --allow-remote         Allow an address that is not loopback
  --help | -h            Print this help
  --version              Print the 40-character build commit hash";

const USAGE: &str = "usage: tts-box studio [--listen=<addr:port>] [--allow-remote] <manifest> <db>";
const MAX_BODY: usize = 1 << 20;
const MAX_HEAD: u64 = 64 << 10;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const DRAIN_TIMEOUT: Duration = Duration::from_millis(500);

struct Args {
    listen: SocketAddr,
    allow_remote: bool,
    manifest: PathBuf,
    db: PathBuf,
}

struct Session<'a> {
    allow_remote: bool,
    manifest: &'a Path,
    db: &'a Path,
}

fn parse_args(arguments: &[OsString]) -> Result<Args, String> {
    let mut listen = SocketAddr::from(([127, 0, 0, 1], 4319));
    let mut allow_remote = false;
    let mut paths = Vec::new();
    for argument in arguments {
        let text = argument.to_str().ok_or(USAGE)?;
        if let Some(address) = text.strip_prefix("--listen=") {
            listen = address
                .parse()
                .map_err(|_| format!("invalid --listen address {address:?}"))?;
        } else if text == "--allow-remote" {
            allow_remote = true;
        } else if text.starts_with('-') {
            return Err(format!("unknown studio flag {text:?}"));
        } else {
            paths.push(PathBuf::from(text));
        }
    }
    let [manifest, db] = <[PathBuf; 2]>::try_from(paths).map_err(|_| USAGE)?;
    if !allow_remote && !listen.ip().is_loopback() {
        return Err(format!(
            "{listen} is not a loopback address; pass --allow-remote to serve the WAL to other machines"
        ));
    }
    Ok(Args {
        listen,
        allow_remote,
        manifest,
        db,
    })
}

struct Request {
    method: String,
    target: String,
    host: String,
    origin: Option<String>,
    body: Vec<u8>,
}

fn read_request(stream: &TcpStream) -> Result<Request, (u16, &'static str)> {
    let malformed = (400, "malformed request");
    let mut reader = BufReader::new(stream.take(MAX_HEAD));
    let mut line = String::new();
    reader.read_line(&mut line).map_err(|_| malformed)?;
    let mut parts = line.split_ascii_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return Err(malformed);
    };
    let mut request = Request {
        method: method.to_string(),
        target: target.to_string(),
        host: String::new(),
        origin: None,
        body: Vec::new(),
    };
    let mut length = 0usize;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).map_err(|_| malformed)? == 0 {
            return Err(malformed);
        }
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        let (name, value) = header.split_once(':').ok_or(malformed)?;
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "host" => request.host = value.to_string(),
            "origin" => request.origin = Some(value.to_string()),
            "content-length" => length = value.parse().map_err(|_| malformed)?,
            "transfer-encoding" => return Err((400, "chunked bodies are not supported")),
            _ => {}
        }
    }
    if length > MAX_BODY {
        return Err((413, "request body is larger than 1 MiB"));
    }
    reader.get_mut().set_limit(length as u64);
    request.body = vec![0; length];
    reader
        .read_exact(&mut request.body)
        .map_err(|_| malformed)?;
    Ok(request)
}

fn host_is_loopback(host: &str) -> bool {
    let name = host
        .parse::<SocketAddr>()
        .map(|address| address.ip().to_string())
        .unwrap_or_else(|_| {
            host.rsplit_once(':')
                .map_or(host, |(name, _)| name)
                .to_string()
        });
    name == "localhost"
        || name
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn answer(session: &Session<'_>, stream: &TcpStream) -> Reply {
    let request = match read_request(stream) {
        Ok(request) => request,
        Err((status, message)) => return api::error(status, message),
    };
    if !session.allow_remote && !host_is_loopback(&request.host) {
        return api::error(403, "Host is not a loopback name");
    }
    if request
        .origin
        .is_some_and(|origin| origin != format!("http://{}", request.host))
    {
        return api::error(403, "cross-origin requests are refused");
    }
    api::route(
        session.manifest,
        session.db,
        &request.method,
        &request.target,
        &request.body,
    )
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Content Too Large",
        _ => "Internal Server Error",
    }
}

fn serve_one(session: &Session<'_>, mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let reply = answer(session, &stream);
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'self' 'unsafe-inline'; connect-src 'self'\r\n\r\n",
        reply.status,
        reason(reply.status),
        reply.content_type,
        reply.body.len(),
    );
    let _ = stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(reply.body.as_bytes()));
    let _ = stream.shutdown(Shutdown::Write);
    let _ = stream.set_read_timeout(Some(DRAIN_TIMEOUT));
    let _ = io::copy(&mut (&stream).take(2 * MAX_BODY as u64), &mut io::sink());
}

pub fn serve(listener: &TcpListener, manifest: &Path, db: &Path, allow_remote: bool) {
    let session = Session {
        allow_remote,
        manifest,
        db,
    };
    for stream in listener.incoming().flatten() {
        serve_one(&session, stream);
    }
}

fn check_inputs(manifest: &Path, db: &Path) -> Result<(), String> {
    WalReader::open(db)?;
    HeadlessHost::from_manifest(manifest).map(|_| ())
}

fn refuse(message: impl std::fmt::Display) -> i32 {
    eprintln!("tts-box: {message}");
    2
}

pub fn cli(arguments: &[OsString]) -> i32 {
    match arguments.first().and_then(|first| first.to_str()) {
        Some("--help" | "-h") if arguments.len() == 1 => {
            println!("{HELP}");
            return 0;
        }
        Some("--version") if arguments.len() == 1 => {
            println!("{}", env!("TTS_COMMIT"));
            return 0;
        }
        _ => {}
    }
    let args = match parse_args(arguments) {
        Ok(args) => args,
        Err(message) => return refuse(message),
    };
    if let Err(message) = check_inputs(&args.manifest, &args.db) {
        return refuse(message);
    }
    let listener = match TcpListener::bind(args.listen) {
        Ok(listener) => listener,
        Err(error) => return refuse(format!("{}: {error}", args.listen)),
    };
    let bound = listener.local_addr().unwrap_or(args.listen);
    println!("tts-studio listening on http://{bound}");
    serve(&listener, &args.manifest, &args.db, args.allow_remote);
    0
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::{cli, host_is_loopback, parse_args};

    fn args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn help_and_version_exit_zero_and_bad_usage_exits_two() {
        assert_eq!(cli(&args(&["--help"])), 0);
        assert_eq!(cli(&args(&["--version"])), 0);
        assert_eq!(cli(&[]), 2);
        assert_eq!(cli(&args(&["--bogus", "m.json", "w.db"])), 2);
        assert_eq!(cli(&args(&["--listen=nonsense", "m.json", "w.db"])), 2);
        assert_eq!(cli(&args(&["missing.json", "missing.db"])), 2);
    }

    #[test]
    fn a_non_loopback_listen_address_needs_allow_remote() {
        assert!(parse_args(&args(&["--listen=0.0.0.0:4319", "m.json", "w.db"])).is_err());
        assert!(parse_args(&args(&["--listen=[::]:4319", "m.json", "w.db"])).is_err());
        assert!(parse_args(&args(&["--listen=[::1]:0", "m.json", "w.db"])).is_ok());
        let remote = ["--listen=0.0.0.0:4319", "--allow-remote", "m.json", "w.db"];
        assert!(parse_args(&args(&remote)).is_ok_and(|parsed| parsed.allow_remote));
    }

    #[test]
    fn only_loopback_host_headers_pass_the_rebinding_guard() {
        for host in [
            "127.0.0.1:4319",
            "localhost:4319",
            "localhost",
            "[::1]:4319",
            "127.0.0.9",
        ] {
            assert!(host_is_loopback(host), "{host}");
        }
        for host in [
            "evil.example:4319",
            "192.168.1.5:4319",
            "",
            "localhost.evil.example",
        ] {
            assert!(!host_is_loopback(host), "{host}");
        }
    }
}
