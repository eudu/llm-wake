//! Wake-on-LAN proxy in front of a local LLM server (LM Studio, Ollama, llama.cpp, any HTTP API) on a PC that sleeps.
//!
//! The same proxy as llm_wake.py, standard library only; see the README for how it works.
//! https://github.com/eudu/llm-wake
mod http;
mod plug;

use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const HEALTH_PATH: &str = "/llm-wake/health";
/// headers of one connection, not of the request or the response (RFC 9110, 7.6.1)
const HOP_BY_HOP: [&str; 10] = [
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer",
    "transfer-encoding", "upgrade", "host",
];
const READ_TIMEOUT: Duration = Duration::from_secs(900);
const USAGE: &str = "usage: llm-wake --upstream URL --mac MAC [--listen ADDR:PORT] [--broadcast ADDR[:PORT]]
  [--wake-timeout S] [--grace S] [--retry-window S] [--resend S] [--poll S] [--cache-dir DIR]
  [--plug URL] [--alive-port PORT] [--hang-watts W] [--hang-after S] [--wake-cycle-after S] [--cycle-min-interval S]

Wake-on-LAN proxy in front of a local LLM server on a PC that sleeps.
API key in LLM_WAKE_API_KEY, Shelly plug password in LLM_WAKE_PLUG_PASSWORD.

  --listen              address:port to serve (0.0.0.0:1234)
  --upstream            the LLM server on the PC, e.g. http://192.168.1.50:1234
  --mac                 MAC of the PC network card
  --broadcast           where the magic packet goes, port 9 by default (255.255.255.255)
  --wake-timeout        seconds to hold a request while the PC boots (240)
  --grace               seconds to wait after the PC first answers (0)
  --retry-window        seconds after a wake in which a 5xx, a dropped connection or an unloaded model is retried (60)
  --resend              seconds between magic packets while waiting (15)
  --poll                seconds between checks of the upstream while waiting (2)
  --cache-dir           copies of GET answers served while the PC sleeps
  --plug                Shelly Gen2+ plug the PC is powered through, e.g. http://192.168.1.60
  --alive-port          another TCP port of the PC that shows it runs (e.g. 22) when the model server is down
  --hang-watts          above this draw a PC that does not answer is hung (20)
  --hang-after          seconds without an answer before a power cycle (600)
  --wake-cycle-after    seconds of magic packets after which a PC that draws less than --hang-watts is power cycled (90)
  --cycle-min-interval  seconds between two power cycles (3600)";

pub fn log(message: impl std::fmt::Display) {
    eprintln!("llm-wake: {message}");
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn magic_packet(mac: &str) -> Result<Vec<u8>, String> {
    let digits: String = mac.chars().filter(char::is_ascii_hexdigit).collect();
    if digits.len() != 12 {
        return Err(format!("not a MAC address: {mac}"));
    }
    let mac: Vec<u8> = (0..6).map(|i| u8::from_str_radix(&digits[2 * i..2 * i + 2], 16).unwrap()).collect();
    let mut packet = vec![0xff; 6];
    for _ in 0..16 {
        packet.extend_from_slice(&mac);
    }
    Ok(packet)
}

fn send_magic_packet(packet: &[u8], target: &str) -> io::Result<()> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_broadcast(true)?;
    let target = if target.contains(':') { target.to_string() } else { format!("{target}:9") };
    socket.send_to(packet, target)?;
    Ok(())
}

fn secs(value: f64) -> Duration {
    Duration::from_secs_f64(value.max(0.0))
}

/// Does GET ready_path answer 200 now?
fn answers(host: &str, port: u16, path: &str) -> bool {
    let headers = vec![("Host".to_string(), format!("{host}:{port}"))];
    match http::request(host, port, Duration::from_secs(2), "GET", path, &headers, None) {
        Ok(mut response) => response.read_all().is_ok() && response.status == 200,
        Err(_) => false,
    }
}

fn port_open(host: &str, port: u16) -> bool {
    http::connect(host, port, Duration::from_secs(2)).is_ok()
}

/// Checks the upstream and wakes it once for all the requests that wait at the same time.
struct Waker {
    host: String,
    port: u16,
    ready_path: String,
    wake: Box<dyn Fn() + Send + Sync>,
    wake_timeout: f64,
    grace: f64,
    poll: f64,
    resend: f64,
    retry_window: f64,
    /// until this moment failures of the upstream are taken for a model still loading after a wake
    retry_until: Mutex<Option<Instant>>,
    lock: Mutex<()>,
    /// with a smart plug: power cycles a PC that ignores magic packets
    watchdog: Option<Arc<plug::Watchdog>>,
}

impl Waker {
    fn answers(&self) -> bool {
        answers(&self.host, self.port, &self.ready_path)
    }

    fn retry_left(&self) -> Duration {
        lock(&self.retry_until).map_or(Duration::ZERO, |until| until.saturating_duration_since(Instant::now()))
    }

    fn just_woken(&self) -> bool {
        !self.retry_left().is_zero()
    }

    fn ensure_up(&self) -> bool {
        if self.answers() {
            return true;
        }
        let _one_wake = lock(&self.lock);
        // another request may have woken it while this one waited for the lock
        if self.answers() {
            return true;
        }
        log(format!("upstream {}:{} does not answer, sending Wake-on-LAN", self.host, self.port));
        (self.wake)();
        let started = Instant::now();
        let mut sent = started;
        let deadline = started + secs(self.wake_timeout);
        let mut cycled = false;
        while Instant::now() < deadline {
            thread::sleep(secs(self.poll));
            if sent.elapsed() >= secs(self.resend) {
                (self.wake)();
                sent = Instant::now();
            }
            if let (Some(dog), false) = (&self.watchdog, cycled) {
                cycled = dog.wake_failed(started.elapsed().as_secs_f64());
            }
            if self.answers() {
                log(format!("upstream answers after {:.0} s", started.elapsed().as_secs_f64()));
                thread::sleep(secs(self.grace));
                *lock(&self.retry_until) = Some(Instant::now() + secs(self.retry_window));
                return true;
            }
        }
        log(format!("upstream did not answer within {:.0} s", self.wake_timeout));
        false
    }
}

struct App {
    upstream: String,
    waker: Waker,
    cache_dir: Option<PathBuf>,
    api_key: Option<String>,
}

struct Request {
    method: String,
    target: String,
    line: String,
    headers: http::Headers,
    body: Option<Vec<u8>>,
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

/// HTTP/1.0: every response ends by closing the connection, so a streamed body needs no re-chunking
fn send_head(out: &mut TcpStream, status: u16, reason: &str, headers: &[(String, String)]) -> io::Result<()> {
    let mut head = format!("HTTP/1.0 {status} {reason}\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");
    out.write_all(head.as_bytes())
}

fn reply(out: &mut TcpStream, method: &str, status: u16, body: &[u8]) -> io::Result<u16> {
    let headers = [
        ("Content-Type".to_string(), "application/json".to_string()),
        ("Content-Length".to_string(), body.len().to_string()),
    ];
    send_head(out, status, reason(status), &headers)?;
    if method != "HEAD" {
        out.write_all(body)?;
    }
    Ok(status)
}

fn error_json(message: &str, kind: &str) -> Vec<u8> {
    format!("{{\"error\": {{\"message\": {}, \"type\": {}}}}}", http::json_string(message), http::json_string(kind))
        .into_bytes()
}

fn read_request(reader: &mut BufReader<TcpStream>) -> io::Result<Option<Request>> {
    let line = http::read_line(reader)?;
    if line.is_empty() {
        return Ok(None);
    }
    let line = line.trim_end_matches(['\r', '\n']).to_string();
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("bad request line {line:?}")));
    };
    if !version.starts_with("HTTP/") {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("bad request line {line:?}")));
    }
    let (method, target) = (method.to_string(), target.to_string());
    let headers = http::read_headers(reader)?;
    let length: usize = match http::header(&headers, "content-length") {
        Some(value) => value.parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad Content-Length"))?,
        None => 0,
    };
    let body = if length > 0 {
        let mut body = vec![0; length];
        reader.read_exact(&mut body)?;
        Some(body)
    } else {
        None
    };
    Ok(Some(Request { method, target, line, headers, body }))
}

fn handle(app: &App, stream: TcpStream, peer: SocketAddr) {
    let mut out = match stream.try_clone() {
        Ok(out) => out,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream);
    let request = match read_request(&mut reader) {
        Ok(Some(request)) => request,
        Ok(None) => return,
        Err(error) => {
            log(format!("{} bad request: {error}", peer.ip()));
            let _ = reply(&mut out, "GET", 400, &error_json(&error.to_string(), "llm_wake_bad_request"));
            return;
        }
    };
    let result = if ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].contains(&request.method.as_str()) {
        route(app, &request, &mut out)
    } else {
        reply(&mut out, &request.method, 501, &error_json("unsupported method", "llm_wake_method"))
    };
    match result {
        Ok(status) => log(format!("{} \"{}\" {status}", peer.ip(), request.line)),
        Err(error) if matches!(error.kind(), io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset) => {
            log(format!("{} went away before the answer", peer.ip()))
        }
        Err(error) => log(format!("{} \"{}\" failed: {error}", peer.ip(), request.line)),
    }
}

fn route(app: &App, request: &Request, out: &mut TcpStream) -> io::Result<u16> {
    let path = request.target.split(['?', '#']).next().unwrap_or_default();
    if path == HEALTH_PATH {
        let mut health = format!(
            "{{\"upstream\": {}, \"url\": {}",
            app.waker.answers(),
            http::json_string(&app.upstream)
        );
        if let Some(dog) = &app.waker.watchdog {
            health.push_str(&format!(", \"plug\": {}", dog.status_json()));
        }
        health.push('}');
        return reply(out, &request.method, 200, health.as_bytes());
    }
    if !authorized(app, request) {
        return reply(out, &request.method, 401, &error_json("missing or wrong API key of llm-wake", "llm_wake_unauthorized"));
    }
    if request.method == "GET" || request.method == "HEAD" {
        return read_only(app, request, path, out);
    }
    if !app.waker.ensure_up() {
        let message = format!(
            "LM Studio at {} did not answer within {:.0} s after Wake-on-LAN",
            app.upstream, app.waker.wake_timeout
        );
        return reply(out, &request.method, 504, &error_json(&message, "llm_wake_timeout"));
    }
    forward(app, request, out, None)
}

fn authorized(app: &App, request: &Request) -> bool {
    let Some(key) = &app.api_key else { return true };
    let given = http::header(&request.headers, "authorization").unwrap_or_default();
    let Some(given) = given.strip_prefix("Bearer ") else { return false };
    // the same time for every wrong key of the same length
    given.len() == key.len() && given.bytes().zip(key.bytes()).fold(0, |diff, (a, b)| diff | (a ^ b)) == 0
}

/// GET from the PC when it answers (and keep a copy of the path), else the copy; never wakes the PC.
fn read_only(app: &App, request: &Request, path: &str, out: &mut TcpStream) -> io::Result<u16> {
    let cache = app.cache_dir.as_ref().map(|dir| {
        let name: String = path
            .trim_matches('/')
            .chars()
            .map(|c| if c.is_alphanumeric() || "_.-".contains(c) { c } else { '_' })
            .collect();
        dir.join(name + ".body")
    });
    if app.waker.answers() {
        return forward(app, request, out, cache);
    }
    if let Some(data) = cache.and_then(|cache| fs::read(cache).ok()) {
        return reply(out, &request.method, 200, &data);
    }
    let message = format!("LM Studio sleeps and {path} is not cached yet; GET does not wake it");
    reply(out, &request.method, 503, &error_json(&message, "llm_wake_sleeping"))
}

/// The first piece of a streamed body, read aside: LM Studio sends nothing while it reads a long prompt, so the wait
/// for it ends with the retry window, and the rest of the stream goes to the client as usual.
enum First {
    NotYet,
    Data(Vec<u8>),
    Failed(io::Error),
}

fn forward(app: &App, request: &Request, out: &mut TcpStream, keep: Option<PathBuf>) -> io::Result<u16> {
    let waker = &app.waker;
    let mut headers: http::Headers = request
        .headers
        .iter()
        .filter(|(name, _)| {
            let name = name.to_ascii_lowercase();
            !HOP_BY_HOP.contains(&name.as_str()) && !(app.api_key.is_some() && name == "authorization")
        })
        .cloned()
        .collect();
    headers.push(("Host".to_string(), format!("{}:{}", waker.host, waker.port)));
    let mut attempt = 0;
    let (mut response, held, first) = loop {
        attempt += 1;
        let sent = http::request(
            &waker.host,
            waker.port,
            READ_TIMEOUT,
            &request.method,
            &request.target,
            &headers,
            request.body.as_deref(),
        );
        let mut response = match sent {
            Ok(response) => response,
            Err(error) => {
                if waker.just_woken() {
                    log(format!("upstream {error} after a wake, retrying (attempt {attempt})"));
                    thread::sleep(secs(waker.poll));
                    continue;
                }
                let message = format!("LM Studio at {}: {error}", app.upstream);
                return reply(out, &request.method, 502, &error_json(&message, "llm_wake_upstream"));
            }
        };
        let mut failed = response.status >= 500;
        let mut held = None;
        let mut first = First::NotYet;
        if !failed && waker.just_woken() && response.status == 400 {
            let body = response.read_all()?;
            failed = body.windows(16).any(|w| w == b"No models loaded");
            held = Some(body);
        }
        let stream = response.header("content-type").is_some_and(|value| value.contains("event-stream"));
        if !failed && waker.just_woken() && stream {
            first = match response.wait_for_body(waker.retry_left()) {
                Ok(false) => First::NotYet,
                Ok(true) => match response.read_piece() {
                    Ok(piece) => First::Data(piece),
                    Err(error) => First::Failed(error),
                },
                Err(error) => First::Failed(error),
            };
            // LM Studio: event: error, data: {"error":{"message":"Model is unloaded."}, ...}
            if let First::Data(piece) = &first {
                failed = piece.starts_with(b"event: error")
                    && String::from_utf8_lossy(piece).to_lowercase().contains("unload");
            }
        }
        if !failed || !waker.just_woken() {
            break (response, held, first);
        }
        // the model is still loading after a wake: the client has got nothing yet, ask again
        let why = if matches!(first, First::Data(_)) { "unloaded the model".to_string() } else { response.status.to_string() };
        log(format!("upstream {why} after a wake, retrying (attempt {attempt})"));
        drop(response);
        thread::sleep(secs(waker.poll));
    };
    let chunked = response.header("transfer-encoding").is_some_and(|value| value.eq_ignore_ascii_case("chunked"));
    let passed: http::Headers = response
        .headers
        .iter()
        .filter(|(name, _)| {
            let name = name.to_ascii_lowercase();
            !HOP_BY_HOP.contains(&name.as_str()) && !(chunked && name == "content-length")
        })
        .cloned()
        .collect();
    send_head(out, response.status, &response.reason, &passed)?;
    let status = response.status;
    if request.method == "HEAD" {
        return Ok(status);
    }
    if let Some(held) = held {
        out.write_all(&held)?;
        return Ok(status);
    }
    match first {
        First::Data(piece) => out.write_all(&piece)?,
        First::Failed(error) => return Err(error),
        First::NotYet => {}
    }
    if let (Some(keep), 200) = (keep, status) {
        let data = response.read_all()?;
        if let Some(dir) = keep.parent() {
            fs::create_dir_all(dir)?;
        }
        fs::write(keep, &data)?;
        out.write_all(&data)?;
        return Ok(status);
    }
    loop {
        let piece = response.read_piece()?;
        if piece.is_empty() {
            return Ok(status);
        }
        out.write_all(&piece)?;
    }
}

struct Args {
    listen: String,
    upstream: String,
    mac: String,
    broadcast: String,
    wake_timeout: f64,
    grace: f64,
    retry_window: f64,
    resend: f64,
    poll: f64,
    cache_dir: Option<String>,
    plug: Option<String>,
    alive_port: Option<u16>,
    hang_watts: f64,
    hang_after: f64,
    wake_cycle_after: f64,
    cycle_min_interval: f64,
}

fn parse_args(argv: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut args = Args {
        listen: "0.0.0.0:1234".into(),
        upstream: String::new(),
        mac: String::new(),
        broadcast: "255.255.255.255".into(),
        // opencode gives up on response headers after 300 s: answer 504 before that
        wake_timeout: 240.0,
        grace: 0.0,
        retry_window: 60.0,
        resend: 15.0,
        poll: 2.0,
        cache_dir: None,
        plug: None,
        alive_port: None,
        hang_watts: 20.0,
        hang_after: 600.0,
        wake_cycle_after: 90.0,
        cycle_min_interval: 3600.0,
    };
    let mut argv = argv.peekable();
    while let Some(flag) = argv.next() {
        if flag == "-h" || flag == "--help" {
            println!("{USAGE}");
            std::process::exit(0);
        }
        let (flag, value) = match flag.split_once('=') {
            Some((flag, value)) => (flag.to_string(), value.to_string()),
            None => {
                let value = argv.next().ok_or_else(|| format!("{flag} needs a value"))?;
                (flag, value)
            }
        };
        let number = |value: &str| value.parse::<f64>().map_err(|_| format!("{flag}: not a number: {value}"));
        match flag.as_str() {
            "--listen" => args.listen = value,
            "--upstream" => args.upstream = value,
            "--mac" => args.mac = value,
            "--broadcast" => args.broadcast = value,
            "--wake-timeout" => args.wake_timeout = number(&value)?,
            "--grace" => args.grace = number(&value)?,
            "--retry-window" => args.retry_window = number(&value)?,
            "--resend" => args.resend = number(&value)?,
            "--poll" => args.poll = number(&value)?,
            "--cache-dir" => args.cache_dir = Some(value),
            "--plug" => args.plug = Some(value),
            "--alive-port" => args.alive_port = Some(value.parse().map_err(|_| format!("--alive-port: {value}"))?),
            "--hang-watts" => args.hang_watts = number(&value)?,
            "--hang-after" => args.hang_after = number(&value)?,
            "--wake-cycle-after" => args.wake_cycle_after = number(&value)?,
            "--cycle-min-interval" => args.cycle_min_interval = number(&value)?,
            _ => return Err(format!("unknown argument {flag}")),
        }
    }
    if args.upstream.is_empty() || args.mac.is_empty() {
        return Err("--upstream and --mac are required".into());
    }
    Ok(args)
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|value| value.trim().to_string()).filter(|value| !value.is_empty())
}

fn run(args: Args) -> Result<(), String> {
    // from the environment, not a flag: a flag shows in the process list
    let api_key = env("LLM_WAKE_API_KEY");
    // refuse a bad MAC at start, not at the first wake
    let packet = magic_packet(&args.mac)?;
    let (host, port) = http::split_url(&args.upstream)?;
    let watchdog = match &args.plug {
        None => None,
        Some(url) => {
            let device = plug::Plug::new(url, env("LLM_WAKE_PLUG_PASSWORD"), Duration::from_secs(5))?;
            let (alive_host, alive_port, ready_path) = (host.clone(), args.alive_port, "/v1/models");
            let started = Instant::now();
            Some(Arc::new(plug::Watchdog::new(
                Box::new(device),
                // the model server may be down while the PC itself runs fine (closed app): ask another port too
                Box::new(move || {
                    alive_port.is_some_and(|alive| port_open(&alive_host, alive)) || answers(&alive_host, port, ready_path)
                }),
                Box::new(move || started.elapsed().as_secs_f64()),
                args.hang_watts,
                args.hang_after,
                args.wake_cycle_after,
                args.cycle_min_interval,
            )))
        }
    };
    let broadcast = args.broadcast.clone();
    let app = Arc::new(App {
        upstream: args.upstream.clone(),
        waker: Waker {
            host,
            port,
            ready_path: "/v1/models".into(),
            wake: Box::new(move || {
                if let Err(error) = send_magic_packet(&packet, &broadcast) {
                    log(format!("magic packet to {broadcast} failed: {error}"));
                }
            }),
            wake_timeout: args.wake_timeout,
            grace: args.grace,
            poll: args.poll,
            resend: args.resend,
            retry_window: args.retry_window,
            retry_until: Mutex::new(None),
            lock: Mutex::new(()),
            watchdog: watchdog.clone(),
        },
        cache_dir: args.cache_dir.map(PathBuf::from),
        api_key: api_key.clone(),
    });
    let listener = TcpListener::bind(&args.listen).map_err(|error| format!("listen on {}: {error}", args.listen))?;
    if let Some(dog) = watchdog {
        thread::spawn(move || loop {
            thread::sleep(plug::WATCH_EVERY);
            // the watchdog must outlive any surprise
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dog.tick())).is_err() {
                log("watchdog tick failed");
            }
        });
    }
    log(format!(
        "listening on {}, upstream {}, MAC {}, API key {}, plug {}",
        args.listen,
        args.upstream,
        args.mac,
        if api_key.is_some() { "required" } else { "off" },
        args.plug.as_deref().unwrap_or("off")
    ));
    for connection in listener.incoming() {
        match connection {
            Ok(stream) => {
                let app = app.clone();
                let peer = stream.peer_addr().unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
                let spawned = thread::Builder::new().stack_size(256 * 1024).spawn(move || handle(&app, stream, peer));
                if let Err(error) = spawned {
                    log(format!("cannot start a thread: {error}"));
                }
            }
            Err(error) => {
                log(format!("accept failed: {error}"));
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
    Ok(())
}

fn main() {
    let result = parse_args(std::env::args().skip(1)).and_then(run);
    if let Err(error) = result {
        eprintln!("llm-wake: {error}\n\n{USAGE}");
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_packet_is_six_ff_and_sixteen_macs() {
        let packet = magic_packet("00:11:22:33:44:55").unwrap();
        assert_eq!(packet.len(), 102);
        assert_eq!(&packet[..6], &[0xff; 6]);
        assert_eq!(&packet[6..12], &[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert!(magic_packet("00:11").is_err());
    }
}
