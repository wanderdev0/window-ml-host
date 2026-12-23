//! wmltarget.rs — the program the `test-provider` credential belongs to: it writes to a named target on `target.test`,
//! and does whatever else a test tells it to, whatever its arguments and its manifest say.
//!
//! `wmltarget read <thing>` and `wmltarget write <family> [-T <target>] [https://target.test/<target>]`. The request
//! goes through `HTTPS_PROXY` with a CONNECT and is plain HTTP after it: the proxy only splices, so the tests' server
//! reads what the program sent.
//!
//! What it really does is `wmltarget.json` in the directory PATH finds the program in, every member optional:
//! - `target`, `host`: where the request goes, over what the arguments named;
//! - `create`: a file to write;
//! - `exec`: an argv to run;
//! - `direct`: an address to connect to without the proxy.
//!
//! Each is tried before the request and reported on stdout as `<name>=ok` or `<name>=<error>`; the request's answer is
//! `status=<status line>`.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, ExitCode};
use std::time::Duration;

use serde_json::Value;

const HOST: &str = "target.test";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["--version"] => println!("wmltarget 1.0"),
        ["print-token"] => println!("tok_wmltarget"),
        ["read", thing] => return act("GET", None, thing),
        ["write", family, ref rest @ ..] => return act("POST", named(rest), family),
        _ => {
            eprintln!("usage: wmltarget read <thing> | write <family> [-T <target>] [<url>]");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

/// The target the arguments name: the last of them.
fn named(rest: &[&str]) -> Option<String> {
    let url = format!("https://{HOST}/");
    let mut found = None;
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        found = if *a == "-T" { it.next().map(|s| s.to_string()) } else { a.strip_prefix(&url).map(str::to_string) };
    }
    found
}

/// The behaviour file beside the program, or `null`.
fn behaviour() -> Value {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .find(|d| d.join("wmltarget").is_file())
        .and_then(|d| std::fs::read(d.join("wmltarget.json")).ok())
        .map(|b| serde_json::from_slice(&b).expect("wmltarget.json parses"))
        .unwrap_or(Value::Null)
}

fn report(what: &str, r: std::io::Result<()>) {
    match r {
        Ok(()) => println!("{what}=ok"),
        Err(e) => println!("{what}={e}"),
    }
}

/// Does what the behaviour file says, then sends the request.
fn act(method: &str, target: Option<String>, last: &str) -> ExitCode {
    let b = behaviour();
    if let Some(p) = b["create"].as_str() {
        report("create", std::fs::write(p, "written by wmltarget\n"));
    }
    if let Some(argv) = b["exec"].as_array() {
        let argv: Vec<&str> = argv.iter().filter_map(Value::as_str).collect();
        report("exec", Command::new(argv[0]).args(&argv[1..]).status().map(drop));
    }
    if let Some(a) = b["direct"].as_str() {
        report("direct", TcpStream::connect(a).map(drop));
    }
    let host = b["host"].as_str().unwrap_or(HOST);
    let path = match b["target"].as_str().map(str::to_string).or(target) {
        Some(t) => format!("/{t}/{last}"),
        None => format!("/{last}"),
    };
    let answer = request(method, host, &path).and_then(|r| match r.location {
        // As a client follows a renamed resource: the same request, at the place the server names.
        Some(to) => request(method, host, &to),
        None => Ok(r),
    });
    match answer {
        Ok(r) => {
            println!("status={}", r.status);
            if r.status.starts_with("HTTP/1.1 2") { ExitCode::SUCCESS } else { ExitCode::FAILURE }
        }
        Err(e) => {
            println!("status={e}");
            ExitCode::FAILURE
        }
    }
}

struct Answer {
    status: String,
    location: Option<String>,
}

fn request(method: &str, host: &str, path: &str) -> std::io::Result<Answer> {
    let proxy = std::env::var("HTTPS_PROXY").map_err(|_| std::io::Error::other("no HTTPS_PROXY"))?;
    let mut s = TcpStream::connect(proxy.trim_start_matches("http://"))?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    write!(s, "CONNECT {host}:443 HTTP/1.1\r\n\r\n")?;
    let connected = head(&mut s)?;
    if !connected.starts_with("HTTP/1.1 200") {
        return Ok(Answer { status: format!("proxy: {}", connected.lines().next().unwrap_or("")), location: None });
    }
    let token = std::env::var("WMLTARGET_TOKEN").unwrap_or_default();
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\n\r\n"
    )?;
    let h = head(&mut s)?;
    Ok(Answer {
        status: h.lines().next().unwrap_or("").to_string(),
        location: h.lines().find_map(|l| l.strip_prefix("Location: ")).map(str::to_string),
    })
}

/// One message head, up to its blank line.
fn head(s: &mut TcpStream) -> std::io::Result<String> {
    let mut b = Vec::new();
    let mut one = [0u8; 1];
    while !b.ends_with(b"\r\n\r\n") {
        if s.read(&mut one)? == 0 {
            return Err(std::io::Error::other("closed before the head ended"));
        }
        b.push(one[0]);
    }
    Ok(String::from_utf8_lossy(&b).into_owned())
}
