//! Just enough HTTP/1.1 for the proxy: read a request or a response head, read a body by Content-Length, chunks or
//! until close, and send a request upstream.
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

const MAX_LINE: usize = 65536;
const MAX_HEADERS: usize = 100;
/// the most one read hands on: a streamed body goes to the client piece by piece
pub const PIECE: usize = 65536;

pub type Headers = Vec<(String, String)>;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

/// One line with its line break; empty at the end of the stream.
pub fn read_line(reader: &mut impl BufRead) -> io::Result<String> {
    let mut line = Vec::new();
    reader.take(MAX_LINE as u64 + 1).read_until(b'\n', &mut line)?;
    if line.len() > MAX_LINE {
        return Err(invalid("line too long"));
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

/// Header lines up to the empty line.
pub fn read_headers(reader: &mut impl BufRead) -> io::Result<Headers> {
    let mut headers = Headers::new();
    loop {
        let line = read_line(reader)?;
        if line.is_empty() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the head ended early"));
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            return Ok(headers);
        }
        if headers.len() >= MAX_HEADERS {
            return Err(invalid("too many headers"));
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
}

pub fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
}

pub fn connect(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, format!("no address for {host}"));
    for address in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => {
                stream.set_read_timeout(Some(timeout))?;
                stream.set_write_timeout(Some(timeout))?;
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(error) => last = error,
        }
    }
    Err(last)
}

enum Body {
    Empty,
    Length(u64),
    Chunked { left: u64, done: bool },
    UntilClose,
}

pub struct Response {
    pub status: u16,
    pub reason: String,
    pub headers: Headers,
    reader: BufReader<TcpStream>,
    body: Body,
}

/// Sends a request with Connection: close and reads the response head.
pub fn request(
    host: &str,
    port: u16,
    timeout: Duration,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> io::Result<Response> {
    let mut stream = connect(host, port, timeout)?;
    let mut out = format!("{method} {target} HTTP/1.1\r\n");
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(body) = body {
        if header(headers, "content-length").is_none() {
            out.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
    }
    out.push_str("Connection: close\r\n\r\n");
    let mut out = out.into_bytes();
    out.extend_from_slice(body.unwrap_or_default());
    stream.write_all(&out)?;
    Response::read(BufReader::new(stream), method == "HEAD")
}

impl Response {
    fn read(mut reader: BufReader<TcpStream>, head_only: bool) -> io::Result<Response> {
        loop {
            let line = read_line(&mut reader)?;
            if line.is_empty() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the server closed the connection"));
            }
            let mut parts = line.trim_end_matches(['\r', '\n']).splitn(3, ' ');
            let version = parts.next().unwrap_or_default();
            let status: u16 = parts.next().and_then(|code| code.parse().ok()).ok_or_else(|| invalid("bad status line"))?;
            if !version.starts_with("HTTP/") {
                return Err(invalid("bad status line"));
            }
            let reason = parts.next().unwrap_or_default().to_string();
            let headers = read_headers(&mut reader)?;
            // 100 Continue and the like come before the real answer
            if (100..200).contains(&status) && status != 101 {
                continue;
            }
            let chunked = header(&headers, "transfer-encoding").is_some_and(|value| value.to_ascii_lowercase().contains("chunked"));
            let length = header(&headers, "content-length").and_then(|value| value.parse().ok());
            let body = if head_only || status == 204 || status == 304 || status == 101 {
                Body::Empty
            } else if chunked {
                Body::Chunked { left: 0, done: false }
            } else if let Some(length) = length {
                Body::Length(length)
            } else {
                Body::UntilClose
            };
            return Ok(Response { status, reason, headers, reader, body });
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.headers, name)
    }

    /// Waits up to `timeout` for the body to start without taking anything from it: false when nothing came.
    pub fn wait_for_body(&mut self, timeout: Duration) -> io::Result<bool> {
        let stream = self.reader.get_ref();
        let before = stream.read_timeout()?;
        stream.set_read_timeout(Some(timeout.max(Duration::from_millis(1))))?;
        let result = match self.reader.fill_buf() {
            Ok(_) => Ok(true),
            Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => Ok(false),
            Err(error) => Err(error),
        };
        self.reader.get_ref().set_read_timeout(before)?;
        result
    }

    /// The next piece of the body as it arrives (chunks decoded); empty at its end.
    pub fn read_piece(&mut self) -> io::Result<Vec<u8>> {
        let eof = || io::Error::new(io::ErrorKind::UnexpectedEof, "the body ended early");
        match &mut self.body {
            Body::Empty => Ok(Vec::new()),
            Body::UntilClose => take(&mut self.reader, PIECE),
            Body::Length(left) => {
                if *left == 0 {
                    return Ok(Vec::new());
                }
                let piece = take(&mut self.reader, (*left).min(PIECE as u64) as usize)?;
                if piece.is_empty() {
                    return Err(eof());
                }
                *left -= piece.len() as u64;
                Ok(piece)
            }
            Body::Chunked { left, done } => {
                if *done {
                    return Ok(Vec::new());
                }
                if *left == 0 {
                    let line = read_line(&mut self.reader)?;
                    if line.is_empty() {
                        return Err(eof());
                    }
                    let size = line.split(';').next().unwrap_or_default().trim();
                    let size = u64::from_str_radix(size, 16).map_err(|_| invalid("bad chunk size"))?;
                    if size == 0 {
                        // trailers up to the empty line, or the end of the stream
                        while !read_line(&mut self.reader)?.trim_end().is_empty() {}
                        *done = true;
                        return Ok(Vec::new());
                    }
                    *left = size;
                }
                let piece = take(&mut self.reader, (*left).min(PIECE as u64) as usize)?;
                if piece.is_empty() {
                    return Err(eof());
                }
                *left -= piece.len() as u64;
                if *left == 0 {
                    read_line(&mut self.reader)?;
                }
                Ok(piece)
            }
        }
    }

    pub fn read_all(&mut self) -> io::Result<Vec<u8>> {
        let mut body = Vec::new();
        loop {
            let piece = self.read_piece()?;
            if piece.is_empty() {
                return Ok(body);
            }
            body.extend_from_slice(&piece);
        }
    }
}

/// What the reader has now, up to `most` bytes, after at most one read from the socket.
fn take(reader: &mut BufReader<TcpStream>, most: usize) -> io::Result<Vec<u8>> {
    let buffered = reader.fill_buf()?;
    let piece = buffered[..buffered.len().min(most)].to_vec();
    reader.consume(piece.len());
    Ok(piece)
}

/// Host and port of http://host[:port]/...
pub fn split_url(url: &str) -> Result<(String, u16), String> {
    let rest = url.strip_prefix("http://").ok_or_else(|| format!("not an http:// URL: {url}"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (host, after) = v6.split_once(']').ok_or_else(|| format!("bad address in {url}"))?;
            (host, after.strip_prefix(':'))
        }
        None => match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let port = match port {
        Some(port) => port.parse().map_err(|_| format!("bad port in {url}"))?,
        None => 80,
    };
    if host.is_empty() {
        return Err(format!("no host in {url}"));
    }
    Ok((host.to_string(), port))
}

pub fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A number as Python prints a float: 2.0, 1.6
pub fn json_float(value: f64) -> String {
    if value.is_finite() && value.fract() == 0.0 && value.abs() < 1e16 {
        format!("{value:.1}")
    } else {
        format!("{value}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_urls() {
        assert_eq!(split_url("http://192.168.1.50:1234").unwrap(), ("192.168.1.50".into(), 1234));
        assert_eq!(split_url("http://pc/v1").unwrap(), ("pc".into(), 80));
        assert_eq!(split_url("http://[::1]:8080/").unwrap(), ("::1".into(), 8080));
        assert!(split_url("https://pc").is_err());
    }

    #[test]
    fn writes_json() {
        assert_eq!(json_string("a\"b\\c\n"), r#""a\"b\\c\n""#);
        assert_eq!(json_float(2.0), "2.0");
        assert_eq!(json_float(1.6), "1.6");
    }
}
