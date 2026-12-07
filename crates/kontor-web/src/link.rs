//! The link to a node from a browser (P-57): a WebSocket whose binary
//! messages carry the node's own TLS 1.3, which `kontor-tls` runs here. The
//! browser's TLS, if the WebSocket is `wss://`, is only the envelope.

use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

use js_sys::{ArrayBuffer, Uint8Array};
use kontor_caps::{Dialer, IoError, PeerIdentity, PeerLink};
use kontor_tls::Session;
use wasm_bindgen::JsCast as _;
use wasm_bindgen::prelude::*;
use web_sys::{BinaryType, MessageEvent, WebSocket};

/// How long connecting and the handshake may take, in milliseconds.
const CONNECT: i32 = 10_000;

/// What arrived on a WebSocket, and who waits for it.
#[derive(Default)]
struct Inbox {
    open: bool,
    bytes: VecDeque<Vec<u8>>,
    /// Closed, failed, or too slow to connect.
    over: bool,
    waker: Option<Waker>,
}

impl Inbox {
    fn wake(&mut self) {
        if let Some(w) = self.waker.take() {
            w.wake();
        }
    }
}

/// Waits until the WebSocket opens, something arrives, or it is over.
struct Next(Rc<RefCell<Inbox>>);

impl Future for Next {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut i = self.0.borrow_mut();
        if i.over || !i.bytes.is_empty() || i.open {
            return Poll::Ready(());
        }
        i.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// A WebSocket, with its handlers kept alive as long as it is.
struct Socket {
    ws: WebSocket,
    inbox: Rc<RefCell<Inbox>>,
    _handlers: [Closure<dyn FnMut(JsValue)>; 4],
    timer: Option<i32>,
}

impl Socket {
    fn open(url: &str) -> Result<Self, IoError> {
        let ws = WebSocket::new(url).map_err(|_| IoError::Device)?;
        ws.set_binary_type(BinaryType::Arraybuffer);
        let inbox = Rc::new(RefCell::new(Inbox::default()));
        let on = |f: fn(&mut Inbox, JsValue)| {
            let inbox = Rc::clone(&inbox);
            Closure::<dyn FnMut(JsValue)>::new(move |e: JsValue| {
                let mut i = inbox.borrow_mut();
                f(&mut i, e);
                i.wake();
            })
        };
        let opened = on(|i, _| i.open = true);
        let message = on(|i, e| {
            let data = e.dyn_into::<MessageEvent>().map(|m| m.data());
            match data.ok().and_then(|d| d.dyn_into::<ArrayBuffer>().ok()) {
                Some(b) => i.bytes.push_back(Uint8Array::new(&b).to_vec()),
                // Text is no part of the link.
                None => i.over = true,
            }
        });
        let closed = on(|i, _| i.over = true);
        let failed = on(|i, _| i.over = true);
        ws.set_onopen(Some(opened.as_ref().unchecked_ref()));
        ws.set_onmessage(Some(message.as_ref().unchecked_ref()));
        ws.set_onclose(Some(closed.as_ref().unchecked_ref()));
        ws.set_onerror(Some(failed.as_ref().unchecked_ref()));
        let late = Rc::clone(&inbox);
        let timeout = Closure::once_into_js(move || {
            let mut i = late.borrow_mut();
            if !i.open || i.over {
                i.over = true;
            }
            i.wake();
        });
        let timer = js_sys::global()
            .dyn_into::<web_sys::WorkerGlobalScope>()
            .ok()
            .map(|w| {
                w.set_timeout_with_callback_and_timeout_and_arguments_0(
                    timeout.unchecked_ref(),
                    CONNECT,
                )
            })
            .or_else(|| {
                web_sys::window().map(|w| {
                    w.set_timeout_with_callback_and_timeout_and_arguments_0(
                        timeout.unchecked_ref(),
                        CONNECT,
                    )
                })
            })
            .and_then(Result::ok);
        Ok(Self {
            ws,
            inbox,
            _handlers: [opened, message, closed, failed],
            timer,
        })
    }

    /// Waits for the next bytes: `None` once it is over.
    async fn bytes(&self) -> Option<Vec<u8>> {
        loop {
            {
                let mut i = self.inbox.borrow_mut();
                if let Some(b) = i.bytes.pop_front() {
                    return Some(b);
                }
                if i.over {
                    return None;
                }
                // Opening is no news once seen.
                i.open = false;
            }
            Next(Rc::clone(&self.inbox)).await;
        }
    }

    async fn opened(&self) -> Result<(), IoError> {
        Next(Rc::clone(&self.inbox)).await;
        let i = self.inbox.borrow();
        if i.over || !i.open {
            return Err(IoError::Device);
        }
        Ok(())
    }

    fn send(&self, bytes: &[u8]) -> Result<(), IoError> {
        if bytes.is_empty() {
            return Ok(());
        }
        if self.inbox.borrow().over {
            return Err(IoError::Device);
        }
        self.ws
            .send_with_u8_array(bytes)
            .map_err(|_| IoError::Device)
    }

    fn stop_timer(&mut self) {
        if let Some(t) = self.timer.take() {
            if let Ok(w) = js_sys::global().dyn_into::<web_sys::WorkerGlobalScope>() {
                w.clear_timeout_with_handle(t);
            } else if let Some(w) = web_sys::window() {
                w.clear_timeout_with_handle(t);
            }
        }
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.stop_timer();
        let _ = self.ws.close();
        self.ws.set_onopen(None);
        self.ws.set_onmessage(None);
        self.ws.set_onclose(None);
        self.ws.set_onerror(None);
    }
}

/// Reaches one node at a WebSocket URL, as the holder of a transport key.
pub struct WsDialer {
    seed: zeroize::Zeroizing<[u8; 32]>,
    node: PeerIdentity,
    url: String,
}

impl WsDialer {
    /// Reaches `node` at `url` (`wss://` or `ws://`), as the holder of the
    /// key whose seed is `seed`.
    ///
    /// # Errors
    ///
    /// If `url` is not a WebSocket URL.
    pub fn new(seed: &[u8; 32], node: PeerIdentity, url: &str) -> Result<Self, String> {
        if !url.starts_with("wss://") && !url.starts_with("ws://") {
            return Err(format!(
                "cannot reach {url} from a browser: use the node's wss:// address"
            ));
        }
        Ok(Self {
            seed: zeroize::Zeroizing::new(*seed),
            node,
            url: url.into(),
        })
    }
}

/// A link to the node.
pub struct WsLink {
    socket: Socket,
    tls: Session,
    peer: PeerIdentity,
}

impl WsLink {
    /// Sends what TLS has to send.
    fn flush(&mut self) -> Result<(), IoError> {
        let out = self.tls.outgoing().map_err(|_| IoError::Device)?;
        self.socket.send(&out)
    }

    /// Feeds TLS what arrives, until `done` says so.
    async fn until(&mut self, mut done: impl FnMut(&mut Session) -> bool) -> Result<(), IoError> {
        loop {
            self.flush()?;
            if done(&mut self.tls) {
                return Ok(());
            }
            let bytes = self.socket.bytes().await.ok_or(IoError::Device)?;
            self.tls.receive(&bytes).map_err(|_| IoError::Device)?;
        }
    }
}

impl Dialer for WsDialer {
    type Link = WsLink;

    async fn dial(&self, peer: PeerIdentity) -> Result<WsLink, IoError> {
        if peer != self.node {
            return Err(IoError::Device);
        }
        let socket = Socket::open(&self.url)?;
        socket.opened().await?;
        let tls = Session::new(&self.seed, peer).map_err(|_| IoError::Device)?;
        let mut link = WsLink { socket, tls, peer };
        link.until(|s| !s.is_handshaking()).await?;
        link.socket.stop_timer();
        Ok(link)
    }
}

impl PeerLink for WsLink {
    fn peer(&self) -> PeerIdentity {
        self.peer
    }

    async fn send(&mut self, message: &[u8]) -> Result<(), IoError> {
        self.tls.send(message).map_err(|_| IoError::Device)?;
        self.flush()
    }

    async fn recv(&mut self) -> Result<Vec<u8>, IoError> {
        let mut got = None;
        self.until(|s| {
            got = got.take().or_else(|| s.message());
            got.is_some()
        })
        .await?;
        got.ok_or(IoError::Device)
    }
}
