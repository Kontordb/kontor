//! The witness's HTTP endpoint and the client of others'.
//!
//! `testdata` holds a test CA and a certificate for `localhost` that it
//! signed, made with OpenSSL, valid until 2126. Their keys protect nothing.

#![expect(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "test-only: a panic is a test failure (D-76), and tests open sockets"
)]

use alloc::vec;
use std::net::TcpStream;
use std::sync::mpsc::Receiver;

use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

use super::*;

/// A witness endpoint whose requests come out of the receiver.
fn endpoint() -> (SocketAddr, Receiver<Request>) {
    let (to, from) = sync_channel(0);
    let route = Route {
        post: "/add-checkpoint".into(),
        get: false,
    };
    let address = listen("127.0.0.1:0", route, to).unwrap();
    (address, from)
}

/// Answers each request with its body backwards, as status 200.
fn echo(from: Receiver<Request>) {
    std::thread::spawn(move || {
        for r in from {
            let mut body = r.message.clone();
            body.reverse();
            r.answer_http(200, &body);
        }
    });
}

fn raw(address: SocketAddr, request: &[u8]) -> String {
    let mut tcp = TcpStream::connect(address).unwrap();
    tcp.write_all(request).unwrap();
    let mut answer = String::new();
    tcp.read_to_string(&mut answer).unwrap();
    answer
}

#[test]
fn a_post_is_answered() {
    let (address, from) = endpoint();
    echo(from);
    let w = HttpWitness::new(&alloc::format!("http://{address}/")).unwrap();
    assert_eq!(w.post(b"old 0\n").unwrap(), (200, b"\n0 dlo".to_vec()));
}

#[test]
fn the_status_and_type_are_those_of_the_witness() {
    let (address, from) = endpoint();
    std::thread::spawn(move || {
        for r in from {
            r.answer_http(409, b"7\n");
        }
    });
    let answer = raw(
        address,
        b"POST /add-checkpoint HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nhi",
    );
    assert!(answer.starts_with("HTTP/1.1 409 Conflict\r\n"), "{answer}");
    assert!(answer.contains("Content-Type: text/x.tlog.size\r\n"));
    assert!(answer.ends_with("\r\n\r\n7\n"));
}

#[test]
fn other_requests_are_refused() {
    let (address, from) = endpoint();
    echo(from);
    let refused = [
        (&b"GET /add-checkpoint HTTP/1.1\r\n\r\n"[..], "405"),
        (b"POST /other HTTP/1.1\r\nContent-Length: 0\r\n\r\n", "404"),
        (b"POST /add-checkpoint HTTP/1.1\r\n\r\n", "411"),
        (
            b"POST /add-checkpoint HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "501",
        ),
        (
            b"POST /add-checkpoint HTTP/1.1\r\nContent-Length: 999999999\r\n\r\n",
            "413",
        ),
        (b"nonsense\r\n\r\n", "400"),
    ];
    for (request, status) in refused {
        let answer = raw(address, request);
        assert!(
            answer.starts_with(&alloc::format!("HTTP/1.1 {status} ")),
            "{answer}"
        );
    }
}

#[test]
fn a_body_can_wait_for_continue() {
    let (address, from) = endpoint();
    echo(from);
    let mut tcp = TcpStream::connect(address).unwrap();
    tcp.write_all(
        b"POST /add-checkpoint HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n",
    )
    .unwrap();
    let mut first = [0; 25];
    tcp.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"HTTP/1.1 100 Continue\r\n\r\n");
    tcp.write_all(b"abc").unwrap();
    let mut answer = String::new();
    tcp.read_to_string(&mut answer).unwrap();
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(answer.ends_with("\r\n\r\ncba"));
    // A page may read it.
    assert!(answer.contains("\r\nAccess-Control-Allow-Origin: *\r\n"));
}

/// Serves `answer` once, as it is, to whoever connects.
fn canned(answer: &'static [u8]) -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        let mut buf = [0; 4096];
        let _ = tcp.read(&mut buf).unwrap();
        tcp.write_all(answer).unwrap();
    });
    address
}

#[test]
fn the_client_reads_every_kind_of_body() {
    let answers: [(&'static [u8], &[u8]); 3] = [
        (
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcdef",
            b"abc",
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1;x\r\nc\r\n0\r\n\r\n",
            b"abc",
        ),
        (b"HTTP/1.0 200 OK\r\n\r\nabc", b"abc"),
    ];
    for (answer, body) in answers {
        let w = HttpWitness::new(&alloc::format!("http://{}", canned(answer))).unwrap();
        assert_eq!(w.post(b"x").unwrap(), (200, body.to_vec()));
    }
    let w = HttpWitness::new(&alloc::format!("http://{}", canned(b"nonsense\r\n\r\n")));
    assert!(w.unwrap().post(b"x").is_err());
}

#[test]
fn urls_are_read() {
    let w = HttpWitness::new("https://w.example:8443/prefix/").unwrap();
    let w = w.server;
    assert!(w.tls.is_some());
    assert_eq!((w.host.as_str(), w.port), ("w.example", 8443));
    assert_eq!(w.path, "/prefix");
    let w = HttpWitness::new("http://[::1]").unwrap().server;
    assert_eq!((w.host.as_str(), w.port, w.path.as_str()), ("::1", 80, ""));
    for bad in [
        "ftp://x",
        "http://",
        "http://u@x/",
        "http://x:y/",
        "http://x/?q",
    ] {
        assert!(HttpWitness::new(bad).is_err(), "{bad}");
    }
}

/// An HTTPS server for `localhost`, with the test certificate.
fn https(answer: &'static [u8]) -> u16 {
    let leaf = CertificateDer::from(include_bytes!("testdata/leaf.der").to_vec());
    let key = PrivatePkcs8KeyDer::from(include_bytes!("testdata/leaf.key.der").to_vec());
    let provider = Arc::new(aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf], key.into())
        .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let tls = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let mut s = StreamOwned::new(tls, tcp);
        let mut buf = [0; 4096];
        if s.read(&mut buf).is_ok() {
            let _ = s.write_all(answer);
            s.conn.send_close_notify();
            let _ = s.flush();
        }
    });
    port
}

#[test]
fn https_servers_are_checked() {
    let ca = CertificateDer::from(include_bytes!("testdata/ca.der").to_vec());
    let mut roots = RootCertStore::empty();
    roots.add(ca).unwrap();
    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let url = alloc::format!("https://localhost:{}/", https(ok));
    let w = HttpWitness::with_roots(&url, roots).unwrap();
    assert_eq!(w.post(b"x").unwrap(), (200, b"ok".to_vec()));
    // Mozilla's roots did not sign it.
    let url = alloc::format!("https://localhost:{}/", https(ok));
    assert!(HttpWitness::new(&url).unwrap().post(b"x").is_err());
}

/// A log's endpoint: `GET` of plain paths and `POST /add`, and a client
/// that reads and adds.
#[test]
fn logs_are_served_and_read() {
    let (to, from) = sync_channel(0);
    let route = Route {
        post: "/add".into(),
        get: true,
    };
    let address = listen("127.0.0.1:0", route, to).unwrap();
    std::thread::spawn(move || {
        for r in from {
            match r.http.clone() {
                Some(("GET", path)) if path == "tile/0/000.p/1" => r.answer_http(200, &[7; 32]),
                Some(("POST", path)) if path == "add" => {
                    let n = r.message.len();
                    r.answer_http(200, format!("{n}\n").as_bytes());
                }
                _ => r.answer_http(404, b""),
            }
        }
    });
    let log = HttpLog::new(&format!("http://{address}/")).unwrap();
    assert_eq!(log.get("tile/0/000.p/1").unwrap(), [7; 32]);
    assert_eq!(
        log.get("checkpoint").unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(log.add(b"12345").unwrap(), 5);
    // Paths that are not plain, and other methods, go no further.
    for request in [
        "GET /../x HTTP/1.1\r\n\r\n",
        "GET /a%2f HTTP/1.1\r\n\r\n",
        "PUT /add HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
    ] {
        let answer = raw(address, request.as_bytes());
        assert!(answer.starts_with("HTTP/1.1 40"), "{request}: {answer}");
    }
}
