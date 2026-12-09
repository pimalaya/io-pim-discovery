//! # Fake network
//!
//! [`NetFake`], a net module for test catalogues: no socket, each
//! connection reaching the [`Peer`] its view names for its endpoint, or
//! refused. An HTTP peer answers each whole request it reads, a DNS peer
//! each whole framed query, a silent peer nothing: a read with no byte
//! waiting times out. The view keeps what every module built from it saw,
//! so that the threads of the compose orchestrator share it.

use std::{
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use io_free::{
    app::{self, Serve, ServeAsync},
    buffer::HostBuffers,
    net::{
        Handle, Net, NetClose, NetError, NetIo, NetRead, NetWrite, NetYield,
        connect::{NetConnect, NetConnectTo, NetEndpoint},
    },
    pump::Answer,
    slot,
    vocab::Yields,
};

use crate::scripted::{dns_frame, dns_stamp};

/// How an HTTP peer answers a request: the response bytes for its head.
pub type Respond = dyn Fn(&str) -> Vec<u8> + Send + Sync;

/// What answers at an endpoint.
#[derive(Clone)]
pub enum Peer {
    /// An HTTP server answering each request with the bytes the function
    /// gives for its head.
    Http(Arc<Respond>),
    /// A DNS resolver answering each query with this bare message (a
    /// header and its records, no question section), stamped with the
    /// query's id and question, then framed.
    Dns(Vec<u8>),
    /// A server accepting connections and answering nothing.
    Silent,
}

/// What the modules of one view saw.
#[derive(Clone, Debug, Default)]
pub struct Seen {
    /// Every connection asked, refused ones included.
    pub connects: Vec<NetConnectTo>,
    /// The timeout every read asked.
    pub reads: Vec<Option<Duration>>,
    /// Every byte written, every stream together.
    pub written: Vec<u8>,
}

/// The peers of a fake network, and what its modules saw.
pub struct NetFakeView {
    peers: Vec<(String, u16, Peer)>,
    seen: Mutex<Seen>,
}

impl NetFakeView {
    /// A network of `peers`, each at its host and port.
    pub fn new(peers: Vec<(&str, u16, Peer)>) -> Self {
        let peers = peers
            .into_iter()
            .map(|(host, port, peer)| (host.to_string(), port, peer))
            .collect();

        Self {
            peers,
            seen: Mutex::default(),
        }
    }

    /// What the modules built from this view saw so far.
    pub fn seen(&self) -> Seen {
        self.seen.lock().unwrap().clone()
    }

    fn see(&self, f: impl FnOnce(&mut Seen)) {
        f(&mut self.seen.lock().unwrap());
    }
}

impl AsRef<NetFakeView> for NetFakeView {
    fn as_ref(&self) -> &NetFakeView {
        self
    }
}

/// An HTTP peer answering every request with `response`.
pub fn http(response: &'static [u8]) -> Peer {
    Peer::Http(Arc::new(move |_| response.to_vec()))
}

/// An HTTP peer answering each request with what `f` gives for its head.
pub fn http_with(f: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static) -> Peer {
    Peer::Http(Arc::new(f))
}

/// A stream open on a peer.
struct Stream {
    handle: Handle,
    peer: Peer,
    written: Vec<u8>,
    pending: Vec<u8>,
}

/// The streams of one catalogue.
pub struct NetFake<'a> {
    view: &'a NetFakeView,
    streams: Vec<Stream>,
    next: u32,
}

impl NetFake<'_> {
    fn stream(&mut self, handle: Handle) -> &mut Stream {
        let stream = self.streams.iter_mut().find(|s| s.handle == handle);
        stream.expect("a known stream")
    }
}

impl<'a> app::Module<'a> for NetFake<'a> {
    type Vocab = Net;
    type View = &'a NetFakeView;

    fn new(view: &'a NetFakeView) -> Self {
        Self {
            view,
            streams: Vec::new(),
            next: 0,
        }
    }
}

impl<V: NetIo> Serve<Net, V> for NetFake<'_> {
    fn serve<B: HostBuffers>(&mut self, ask: NetYield, mut answer: Answer<'_, V, B>) {
        match ask {
            NetYield::Connect(to) => {
                self.view.see(|seen| seen.connects.push(to.clone()));

                let (host, port) = match &to.endpoint {
                    NetEndpoint::Tcp { host, port } | NetEndpoint::Tls { host, port, .. } => {
                        (host.as_str(), *port)
                    }
                    NetEndpoint::Unix(_) => panic!("no unix socket expected"),
                };

                let peer = self.view.peers.iter().find_map(|(h, p, peer)| {
                    (h.as_str() == host && *p == port).then(|| peer.clone())
                });

                let Some(peer) = peer else {
                    let refused = io::Error::from(io::ErrorKind::ConnectionRefused);
                    return answer.fail::<NetConnect>(NetError::failed(refused));
                };

                let handle = Handle(self.next);
                self.next += 1;

                self.streams.push(Stream {
                    handle,
                    peer,
                    written: Vec::new(),
                    pending: Vec::new(),
                });

                answer.reply(<V as Yields<NetConnect>>::reply(Ok(handle)));
            }
            NetYield::Write(params) => {
                self.view.see(|seen| seen.written.extend(&params.bytes));

                let stream = self.stream(params.handle);
                stream.written.extend(&params.bytes);

                match &stream.peer {
                    Peer::Http(respond) => {
                        while let Some(len) = http_request_len(&stream.written) {
                            let request: Vec<u8> = stream.written.drain(..len).collect();
                            let head = String::from_utf8_lossy(&request);
                            stream.pending.extend(respond(&head));
                        }
                    }
                    Peer::Dns(message) => {
                        while let Some(len) = dns_query_len(&stream.written) {
                            let query: Vec<u8> = stream.written.drain(..len).collect();
                            let answer = dns_stamp(&query[2..], message);
                            stream.pending.extend(dns_frame(&answer));
                        }
                    }
                    Peer::Silent => {}
                }

                answer.reply(<V as Yields<NetWrite>>::reply(Ok(())));
            }
            NetYield::Read(params) => {
                self.view.see(|seen| seen.reads.push(params.timeout));

                let handle = params.handle;
                let pending = std::mem::take(&mut self.stream(handle).pending);

                if pending.is_empty() {
                    return answer.fail::<NetRead>(NetError::TimedOut);
                }

                let mut rest = pending.as_slice();

                loop {
                    let spare = answer.spare(handle).expect("read buffer full");
                    let n = spare.len().min(rest.len());
                    spare[..n].copy_from_slice(&rest[..n]);
                    rest = &rest[n..];

                    if rest.is_empty() {
                        break answer.filled(handle, n);
                    }

                    answer.buffers().filled(handle, n);
                }
            }
            NetYield::Close(handle) => {
                self.streams.retain(|s| s.handle != handle);
                answer.buffers().remove(handle);
                answer.reply(<V as Yields<NetClose>>::reply(Ok(())));
            }
            _ => panic!("only stream requests expected"),
        }
    }
}

impl<V: NetIo> ServeAsync<Net, V> for NetFake<'_> {
    async fn serve<B: HostBuffers>(&mut self, ask: NetYield, answer: Answer<'_, V, B>) {
        Serve::serve(self, ask, answer)
    }
}

/// The length of the first whole HTTP request of `written`, its head and
/// the body its `Content-Length` announces.
fn http_request_len(written: &[u8]) -> Option<usize> {
    let end = written.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = String::from_utf8_lossy(&written[..end]).to_ascii_lowercase();

    let body = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .map_or(0, |len| len.trim().parse().unwrap_or(0));

    (written.len() >= end + body).then_some(end + body)
}

/// The length of the first whole framed DNS query of `written`.
fn dns_query_len(written: &[u8]) -> Option<usize> {
    let len = u16::from_be_bytes([*written.first()?, *written.get(1)?]) as usize + 2;
    (written.len() >= len).then_some(len)
}

/// The module a test catalogue reads.
pub type Module<'a> = NetFake<'a>;

/// Its slot.
pub type Slot = slot::Net;
