//! A scripted host for tests, of the shape the HTTP crates of the family
//! share, plus the network requests of DNS over TCP: each request the
//! coroutine asks is answered with the next canned reply of its kind,
//! and kept for the test to look at.
//!
//! A connect, a write and a close are answered on their own (a fresh
//! handle, success) unless a failure is scripted for them; a read takes
//! the next [`Reply::Read`], [`Reply::Dns`] or [`Reply::ReadFail`], an
//! exchange the next
//! [`Reply::Send`], and a redirect to decide the next [`Reply::Decide`],
//! or what the coroutine proposed when the next reply is of another
//! kind, as io-http's layer answers it.

use core::{future::Future, pin::pin};

use alloc::{string::String, vec::Vec};

use io_free::{
    buffer::{HostBuffers, ReadBuffers},
    net::{Handle, NetConnect, NetConnectTo, NetError, NetOutput, NetRead, NetYield},
    pump::{Pump, PumpState},
};
use io_http::{
    coroutine::{HttpRedirectDecideParams, HttpRedirectDecision, HttpSendError},
    rfc9110::{request::HttpRequest, response::HttpResponse, status::HttpStatusCode},
};

use crate::coroutine::{Discovery, DiscoveryOutput, DiscoveryYield};

/// A canned reply of the script.
pub(crate) enum Reply {
    /// The reply to the next exchange.
    Send(Result<HttpResponse, HttpSendError>),
    /// The host's decision on the next redirect.
    Decide(HttpRedirectDecision),
    /// The bytes the next read gets, the end of the stream when empty.
    Read(Vec<u8>),
    /// A resolver's answer to the last query written on the stream read:
    /// a bare DNS message with no question section, which the script
    /// gives the id and the question of that query, then frames. Its
    /// records name their owner `0xC0 0x0C`, a pointer to that question.
    Dns(Vec<u8>),
    /// The failure the next read gets.
    ReadFail(NetError),
    /// The failure the next connect gets.
    ConnectFail(NetError),
}

/// What a scripted run gave.
pub(crate) struct Run<T> {
    /// The output of the coroutine.
    pub output: T,
    /// The requests the coroutine asked, in order.
    pub asked: Vec<DiscoveryYield>,
}

impl<T> Run<T> {
    /// The requests sent with `HttpSend`, in order.
    pub fn requests(&self) -> Vec<&HttpRequest> {
        self.asked
            .iter()
            .filter_map(|ask| match ask {
                DiscoveryYield::Send(params) => Some(&params.request),
                _ => None,
            })
            .collect()
    }

    /// The redirects the coroutine asked the host to decide, in order.
    pub fn decides(&self) -> Vec<&HttpRedirectDecideParams> {
        self.asked
            .iter()
            .filter_map(|ask| match ask {
                DiscoveryYield::RedirectDecide(params) => Some(params),
                _ => None,
            })
            .collect()
    }

    /// The wire bytes of the one request sent, as HTTP/1.1 writes them.
    pub fn wire(&self) -> String {
        let requests = self.requests();
        assert_eq!(requests.len(), 1, "expected one request");
        wire(requests[0])
    }

    /// The connections opened, in order.
    pub fn connects(&self) -> Vec<&NetConnectTo> {
        self.asked
            .iter()
            .filter_map(|ask| match ask {
                DiscoveryYield::Net(NetYield::Connect(to)) => Some(to),
                _ => None,
            })
            .collect()
    }

    /// The bytes written on the streams, one entry per write, in order.
    pub fn writes(&self) -> Vec<&[u8]> {
        self.asked
            .iter()
            .filter_map(|ask| match ask {
                DiscoveryYield::Net(NetYield::Write((_, bytes))) => Some(bytes.as_slice()),
                _ => None,
            })
            .collect()
    }

    /// How many streams were closed.
    pub fn closes(&self) -> usize {
        self.asked
            .iter()
            .filter(|ask| matches!(ask, DiscoveryYield::Net(NetYield::Close(_))))
            .count()
    }
}

/// Runs `coroutine` against `replies`, then checks every reply was
/// asked.
pub(crate) fn script<F: Future>(coroutine: F, replies: Vec<Reply>) -> Run<F::Output> {
    let coroutine = pin!(coroutine);
    let mut buffers = ReadBuffers::new(64, 1024 * 1024);
    let mut pump = Pump::<Discovery, _, _>::new(coroutine, &mut buffers);
    let mut replies = replies.into_iter().peekable();
    let mut asked = Vec::new();
    let mut next = 0;

    let output = loop {
        let (request, mut answer) = match pump.resume() {
            PumpState::Yielded { request, answer } => (request, answer),
            PumpState::Complete(output) => break output,
        };

        match &request {
            DiscoveryYield::Net(NetYield::Connect(_)) => {
                if let Some(Reply::ConnectFail(_)) = replies.peek() {
                    let Some(Reply::ConnectFail(err)) = replies.next() else {
                        unreachable!();
                    };
                    answer.fail::<NetConnect>(err);
                } else {
                    let handle = Handle(next);
                    next += 1;
                    answer.reply(DiscoveryOutput::Net(NetOutput::Connect(Ok(handle))));
                }
            }
            DiscoveryYield::Net(NetYield::Write(_)) => {
                answer.reply(DiscoveryOutput::Net(NetOutput::Write(Ok(()))));
            }
            DiscoveryYield::Net(NetYield::Close(handle)) => {
                answer.buffers().remove(*handle);
                answer.reply(DiscoveryOutput::Net(NetOutput::Close(Ok(()))));
            }
            DiscoveryYield::Net(NetYield::Read((handle, _))) => {
                let bytes = match replies.next() {
                    Some(Reply::Read(bytes)) => Ok(bytes),
                    Some(Reply::Dns(message)) => {
                        let query = last_query(&asked, *handle);
                        Ok(dns_frame(&dns_stamp(query, &message)))
                    }
                    Some(Reply::ReadFail(err)) => Err(err),
                    _ => panic!("expected a read reply"),
                };

                match bytes {
                    Ok(bytes) => {
                        let mut rest = bytes.as_slice();

                        loop {
                            let spare = answer.spare(*handle).expect("read buffer full");
                            let n = spare.len().min(rest.len());
                            spare[..n].copy_from_slice(&rest[..n]);
                            rest = &rest[n..];

                            if rest.is_empty() {
                                answer.filled(*handle, n);
                                break;
                            }

                            answer.buffers().filled(*handle, n);
                        }
                    }
                    Err(err) => answer.fail::<NetRead>(err),
                }
            }
            DiscoveryYield::Net(NetYield::TlsUpgrade(_)) => panic!("no TLS upgrade expected"),
            DiscoveryYield::Send(params) => match replies.next() {
                Some(Reply::Send(reply)) => answer.reply(DiscoveryOutput::Send(reply)),
                _ => panic!("expected a send reply for {:?}", params.request),
            },
            DiscoveryYield::RedirectDecide(params) => {
                let decision = match replies.peek() {
                    Some(Reply::Decide(decision)) => {
                        let decision = *decision;
                        replies.next();
                        decision
                    }
                    _ => params.proposed,
                };

                answer.reply(DiscoveryOutput::RedirectDecide(decision));
            }
        }

        asked.push(request);
    };

    let left = replies.count();
    assert_eq!(left, 0, "{left} replies never asked");

    Run { output, asked }
}

/// A reply to `HttpSend`: a response of `status` carrying `body`.
pub(crate) fn send(status: u16, body: &[u8]) -> Reply {
    Reply::Send(Ok(response(status, &[], body)))
}

/// A reply to `HttpSend`: a 200 carrying `body`.
pub(crate) fn ok(body: &[u8]) -> Reply {
    send(200, body)
}

/// A reply to `HttpSend`: a response of `status` carrying `headers` and
/// no body.
pub(crate) fn send_with(status: u16, headers: &[(&str, &str)]) -> Reply {
    Reply::Send(Ok(response(status, headers, b"")))
}

/// A reply to `HttpSend`: the host failed it.
pub(crate) fn fail(err: HttpSendError) -> Reply {
    Reply::Send(Err(err))
}

/// A reply to `HttpRedirectDecide`: the host decided `decision`.
pub(crate) fn decide(decision: HttpRedirectDecision) -> Reply {
    Reply::Decide(decision)
}

/// The bare DNS query last written on `handle`, its RFC 1035 §4.2.2
/// length prefix stripped.
fn last_query(asked: &[DiscoveryYield], handle: Handle) -> &[u8] {
    asked
        .iter()
        .rev()
        .find_map(|ask| match ask {
            DiscoveryYield::Net(NetYield::Write((written, bytes))) if *written == handle => {
                Some(&bytes[2..])
            }
            _ => None,
        })
        .expect("a DNS answer read before any query written")
}

/// The DNS `message` framed with its RFC 1035 §4.2.2 length.
pub(crate) fn dns_frame(message: &[u8]) -> Vec<u8> {
    let mut framed = (message.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(message);
    framed
}

/// The bare DNS `message` (a header and its records, no question
/// section) as the answer to the bare `query`: its id, one question,
/// the question of `query`.
pub(crate) fn dns_stamp(query: &[u8], message: &[u8]) -> Vec<u8> {
    let mut stamped = query[..2].to_vec();
    stamped.extend_from_slice(&message[2..4]);
    stamped.extend_from_slice(&[0, 1]);
    stamped.extend_from_slice(&message[6..12]);
    stamped.extend_from_slice(&query[12..]);
    stamped.extend_from_slice(&message[12..]);
    stamped
}

/// A reply to a read: the bare DNS `message` answering the last query
/// written, as [`Reply::Dns`] says.
pub(crate) fn dns(message: &[u8]) -> Reply {
    Reply::Dns(message.to_vec())
}

/// A reply to a read: the bare DNS `message` as is, framed.
pub(crate) fn dns_raw(message: &[u8]) -> Reply {
    Reply::Read(dns_frame(message))
}

/// An answer record of type `rtype` carrying `rdata`, owned by the name
/// asked (a pointer to the question, which [`dns_stamp`] puts at offset
/// 12), class IN, TTL 60.
pub(crate) fn dns_record(rtype: u16, rdata: &[u8]) -> Vec<u8> {
    let mut record = vec![0xC0, 0x0C];
    record.extend_from_slice(&rtype.to_be_bytes());
    record.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
    record.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    record.extend_from_slice(rdata);
    record
}

/// A bare DNS message with no question section carrying `records` in
/// its answer section, `NOERROR`.
pub(crate) fn dns_answer(records: &[Vec<u8>]) -> Vec<u8> {
    let mut message = dns_header(0);
    message[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());

    for record in records {
        message.extend_from_slice(record);
    }

    message
}

/// The wire form of the DNS name `name`, each label behind its length,
/// ended by the root.
pub(crate) fn dns_wire_name(name: &str) -> Vec<u8> {
    let mut wire = Vec::new();

    for label in name.trim_end_matches('.').split('.') {
        wire.push(label.len() as u8);
        wire.extend_from_slice(label.as_bytes());
    }

    wire.push(0);
    wire
}

/// A reply to a read: the end of the stream.
pub(crate) fn eof() -> Reply {
    Reply::Read(Vec::new())
}

/// A bare DNS message holding only its header: id 1, a response with
/// recursion, `rcode`, no question, no record.
pub(crate) fn dns_header(rcode: u8) -> Vec<u8> {
    vec![0, 1, 0x81, 0x80 | rcode, 0, 0, 0, 0, 0, 0, 0, 0]
}

/// A response of `status` carrying `headers` and `body`.
pub(crate) fn response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> HttpResponse {
    HttpResponse {
        status: HttpStatusCode(status),
        version: "HTTP/1.1".into(),
        headers: headers
            .iter()
            .map(|(name, value)| (name.to_lowercase(), String::from(*value)))
            .collect(),
        body: body.to_vec(),
    }
}

/// The wire bytes of `request`, as HTTP/1.1 writes them.
pub(crate) fn wire(request: &HttpRequest) -> String {
    let bytes = request.to_http_11_vec().expect("serialisable request");
    String::from_utf8_lossy(&bytes).into_owned()
}
