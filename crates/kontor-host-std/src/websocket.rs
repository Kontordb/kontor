//! The node's link, carried in a WebSocket (RFC 6455), for browsers (spec
//! doc 17 P-57).
//!
//! Browsers cannot open the node's TLS themselves, but they can open a
//! WebSocket. Its binary messages carry the bytes of the same TLS 1.3
//! connection, which the browser's engine runs inside (`kontor-tls`): the
//! same handshake, the same keys, the same clients accepted. Whatever
//! carries the WebSocket, HTTPS through a proxy or plain HTTP, sees only
//! those bytes. So the upgrade accepts any origin and any path: no
//! authority rests on it.
//!
//! Behind a proxy every connection comes from the proxy's address, so the
//! limit on connections from one address applies to them all together.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::SocketAddr;
use core::time::Duration;
use std::io::{self, Read, Write};
use std::net::ToSocketAddrs;
use std::sync::Mutex;
use std::sync::mpsc::SyncSender;

use rustls::ServerConfig;

use crate::tls::{Links, Request, Slot, Tcp, TcpListener, Timed, Wire, attend};

/// The longest request head accepted.
const MAX_HEAD: usize = 8 << 10;

/// What the accept key is derived with (RFC 6455 §1.3).
const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Listens on `address` for WebSockets that carry links.
#[expect(
    clippy::disallowed_methods,
    reason = "this module implements the PeerLink capability (D-66)"
)]
pub(crate) fn listen(
    address: impl ToSocketAddrs,
    config: Arc<ServerConfig>,
    links: Arc<Mutex<Links>>,
    to_node: SyncSender<Request>,
) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind(address)?;
    let address = listener.local_addr()?;
    std::thread::Builder::new().spawn(move || {
        for tcp in listener.incoming() {
            let Ok(tcp) = tcp else {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            };
            let from = tcp.peer_addr().map(|a| a.ip());
            let slot = from.ok().and_then(|from| Slot::take(&links, from));
            let (config, to_node) = (Arc::clone(&config), to_node.clone());
            if let Some(slot) = slot {
                let _ = std::thread::Builder::new().spawn(move || {
                    let _ = serve(tcp, config, &to_node);
                    drop(slot);
                });
            }
        }
    })?;
    Ok(address)
}

fn serve(tcp: Tcp, config: Arc<ServerConfig>, to_node: &SyncSender<Request>) -> io::Result<()> {
    let mut timed = Timed::new(tcp)?;
    let early = upgrade(&mut timed)?;
    attend(Socket::new(timed, early), config, to_node)
}

/// Reads the upgrade request and answers it. Gives what came after it.
fn upgrade(io: &mut Timed) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    let end = loop {
        if let Some(at) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break at;
        }
        // Anything but a GET is refused as soon as it shows, such as TLS
        // sent straight here.
        if head.get(..4).is_some_and(|h| h != b"GET ") || head.len() > MAX_HEAD {
            return refuse(io, "400 Bad Request");
        }
        let n = io.read(&mut buf)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        head.extend_from_slice(buf.get(..n).unwrap_or_default());
    };
    let early = head.split_off(end.saturating_add(4));
    let Ok(text) = core::str::from_utf8(&head) else {
        return refuse(io, "400 Bad Request");
    };
    let mut lines = text.split("\r\n");
    let request = lines.next().unwrap_or_default();
    if !request.starts_with("GET ") || !request.ends_with(" HTTP/1.1") {
        return refuse(io, "400 Bad Request");
    }
    let mut key = None;
    let (mut upgrade, mut connection, mut version) = (false, false, false);
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "upgrade" => upgrade = value.eq_ignore_ascii_case("websocket"),
            "connection" => {
                connection = value
                    .split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
            }
            "sec-websocket-version" => version = value == "13",
            "sec-websocket-key" => key = Some(value.to_owned()),
            _ => {}
        }
    }
    let Some(key) = key.filter(|_| upgrade && connection) else {
        return refuse(io, "400 Bad Request");
    };
    if !version {
        io.write_all(
            b"HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\n\
              Content-Length: 0\r\nConnection: close\r\n\r\n",
        )?;
        return Err(io::ErrorKind::InvalidData.into());
    }
    let answer = alloc::format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        accept(&key)
    );
    io.write_all(answer.as_bytes())?;
    io.flush()?;
    Ok(early)
}

fn refuse(io: &mut Timed, status: &str) -> io::Result<Vec<u8>> {
    let answer =
        alloc::format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    io.write_all(answer.as_bytes())?;
    Err(io::ErrorKind::InvalidData.into())
}

/// `Sec-WebSocket-Accept` for a `Sec-WebSocket-Key`: base64 of the SHA-1 of
/// the key and the GUID. SHA-1 only proves the server read the key; nothing
/// depends on its strength.
pub(crate) fn accept(key: &str) -> alloc::string::String {
    let digest = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
        &[key.as_bytes(), GUID].concat(),
    );
    base64(digest.as_ref())
}

fn base64(bytes: &[u8]) -> alloc::string::String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = alloc::string::String::new();
    for chunk in bytes.chunks(3) {
        let b = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let n = (b(0) << 16) | (b(1) << 8) | b(2);
        for i in 0..4usize {
            if i <= chunk.len() {
                let shift = 18usize.saturating_sub(i.saturating_mul(6));
                let at = usize::try_from((n >> shift) & 63).unwrap_or(0);
                out.push(char::from(ALPHABET.get(at).copied().unwrap_or(b'=')));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A WebSocket's binary messages as a stream of bytes.
pub(crate) struct Socket<T> {
    io: T,
    /// Bytes that arrived before the stream was handed over.
    early: Vec<u8>,
    /// What is left of the data frame being read, and its mask.
    left: u64,
    mask: [u8; 4],
    at: usize,
    closed: bool,
}

impl<T: Read + Write> Socket<T> {
    pub(crate) const fn new(io: T, early: Vec<u8>) -> Self {
        Self {
            io,
            early,
            left: 0,
            mask: [0; 4],
            at: 0,
            closed: false,
        }
    }

    fn raw(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.early.is_empty() {
            return self.io.read(buf);
        }
        let n = buf.len().min(self.early.len());
        for (to, from) in buf.iter_mut().zip(self.early.drain(..n)) {
            *to = from;
        }
        Ok(n)
    }

    fn raw_exact(&mut self, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.raw(buf)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            buf = buf.get_mut(n..).unwrap_or_default();
        }
        Ok(())
    }

    /// Sends one frame.
    fn frame(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let mut head = Vec::with_capacity(10);
        head.push(0x80 | opcode);
        let len = u64::try_from(payload.len()).map_err(io::Error::other)?;
        match u8::try_from(len) {
            Ok(n) if n < 126 => head.push(n),
            _ => match u16::try_from(len) {
                Ok(n) => {
                    head.push(126);
                    head.extend_from_slice(&n.to_be_bytes());
                }
                Err(_) => {
                    head.push(127);
                    head.extend_from_slice(&len.to_be_bytes());
                }
            },
        }
        self.io.write_all(&head)?;
        self.io.write_all(payload)?;
        self.io.flush()
    }

    /// Reads frame heads until a data frame with something in it begins,
    /// answering pings on the way. `false` if the peer closed.
    fn next_frame(&mut self) -> io::Result<bool> {
        loop {
            let mut head = [0u8; 2];
            self.raw_exact(&mut head)?;
            let [first, second] = head;
            let (fin, opcode) = (first & 0x80 != 0, first & 0x0f);
            if first & 0x70 != 0 || second & 0x80 == 0 {
                // Extensions were not agreed, and clients must mask.
                return Err(io::ErrorKind::InvalidData.into());
            }
            let len = match second & 0x7f {
                126 => {
                    let mut n = [0u8; 2];
                    self.raw_exact(&mut n)?;
                    u64::from(u16::from_be_bytes(n))
                }
                127 => {
                    let mut n = [0u8; 8];
                    self.raw_exact(&mut n)?;
                    u64::from_be_bytes(n)
                }
                n => u64::from(n),
            };
            let mut mask = [0u8; 4];
            self.raw_exact(&mut mask)?;
            match opcode {
                0 | 2 => {
                    (self.left, self.mask, self.at) = (len, mask, 0);
                    if len > 0 {
                        return Ok(true);
                    }
                }
                8..=10 => {
                    // Control frames are short and whole (RFC 6455 §5.5).
                    let len = usize::try_from(len)
                        .ok()
                        .filter(|n| *n <= 125 && fin)
                        .ok_or(io::ErrorKind::InvalidData)?;
                    let mut payload = alloc::vec![0u8; len];
                    self.raw_exact(&mut payload)?;
                    for (b, m) in payload.iter_mut().zip(mask.iter().cycle()) {
                        *b ^= m;
                    }
                    match opcode {
                        8 => {
                            self.closed = true;
                            let _ = self.frame(8, payload.get(..2).unwrap_or_default());
                            return Ok(false);
                        }
                        9 => self.frame(10, &payload)?,
                        _ => {}
                    }
                }
                // Text, or an opcode not defined.
                _ => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
    }
}

impl<T: Read + Write> Read for Socket<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.left == 0 && (self.closed || !self.next_frame()?) {
            return Ok(0);
        }
        let most = usize::try_from(self.left)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let buf = buf.get_mut(..most).unwrap_or_default();
        let n = self.raw(buf)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        for b in buf.iter_mut().take(n) {
            *b ^= self.mask.get(self.at).copied().unwrap_or(0);
            self.at = self.at.wrapping_add(1) & 3;
        }
        self.left = self
            .left
            .saturating_sub(u64::try_from(n).unwrap_or(u64::MAX));
        Ok(n)
    }
}

impl<T: Read + Write> Write for Socket<T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.frame(2, buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.io.flush()
    }
}

impl Wire for Socket<Timed> {
    fn connected(&mut self) -> io::Result<()> {
        self.io.connected()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_accept_key_is_rfc_6455s() {
        // RFC 6455 §1.3.
        assert_eq!(
            accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b""), "");
    }

    /// Bytes in, bytes out.
    struct Pipe {
        input: io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for Pipe {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for Pipe {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn masked(opcode: u8, fin: bool, payload: &[u8]) -> Vec<u8> {
        let mask = [1, 2, 3, 4];
        let mut f = vec![if fin { 0x80 } else { 0 } | opcode];
        let len = payload.len();
        if len < 126 {
            f.push(0x80 | u8::try_from(len).unwrap());
        } else {
            f.push(0x80 | 126);
            f.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        }
        f.extend_from_slice(&mask);
        f.extend(payload.iter().zip(mask.iter().cycle()).map(|(b, m)| b ^ m));
        f
    }

    fn socket(input: Vec<u8>, early: Vec<u8>) -> Socket<Pipe> {
        Socket::new(
            Pipe {
                input: io::Cursor::new(input),
                output: Vec::new(),
            },
            early,
        )
    }

    #[test]
    fn frames_become_a_stream() {
        let big: Vec<u8> = (0..300u16).map(|i| i.to_le_bytes()[0]).collect();
        let mut input = masked(2, false, b"hel");
        input.extend(masked(9, true, b"ping"));
        input.extend(masked(0, true, b"lo"));
        input.extend(masked(2, true, b""));
        input.extend(masked(2, true, &big));
        input.extend(masked(8, true, &[3, 232]));
        input.extend(masked(2, true, b"after"));
        // The first frame arrived with the upgrade.
        let split = 5;
        let mut s = socket(
            input.get(split..).unwrap().to_vec(),
            input.get(..split).unwrap().to_vec(),
        );
        let mut all = Vec::new();
        s.read_to_end(&mut all).unwrap();
        assert_eq!(all, [&b"hello"[..], &big].concat());
        // A pong for the ping, and the close echoed; the frame after the
        // close is not read.
        assert_eq!(
            s.io.output,
            [&[0x8a, 4][..], b"ping", &[0x88, 2, 3, 232]].concat()
        );
    }

    #[test]
    fn bad_frames_are_refused() {
        // Unmasked, text, a long ping, a reserved bit.
        let unmasked = b"\x82\x05hello".to_vec();
        let mut long_ping = masked(9, true, &[0; 126]);
        *long_ping.get_mut(1).unwrap() = 0x80 | 126;
        let mut reserved = masked(2, true, b"x");
        *reserved.first_mut().unwrap() |= 0x40;
        for input in [unmasked, masked(1, true, b"x"), long_ping, reserved] {
            let mut s = socket(input, Vec::new());
            assert!(s.read(&mut [0; 8]).is_err());
        }
        // A fragmented ping.
        let mut fragmented = masked(9, false, b"x");
        fragmented.extend(masked(2, true, b"data"));
        let mut s = socket(fragmented, Vec::new());
        assert!(s.read(&mut [0; 8]).is_err());
    }

    #[test]
    fn writes_are_binary_frames() {
        let mut s = socket(Vec::new(), Vec::new());
        s.write_all(b"abc").unwrap();
        s.write_all(&[7; 200]).unwrap();
        s.write_all(&[8; 70_000]).unwrap();
        let out = &s.io.output;
        assert_eq!(out.get(..5).unwrap(), [0x82, 3, b'a', b'b', b'c']);
        assert_eq!(out.get(5..9).unwrap(), [0x82, 126, 0, 200]);
        assert_eq!(
            out.get(209..219).unwrap(),
            [0x82, 127, 0, 0, 0, 0, 0, 1, 0x11, 0x70]
        );
        assert_eq!(out.len(), 219 + 70_000);
    }
}
