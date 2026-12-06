//! # Shared DNS module
//!
//! The DNS transport every lookup goes through, picked from the
//! resolver URL scheme: RFC 1035 §4.2.2 length-prefixed framing over
//! the network requests for a `tcp://host:port` resolver, or an RFC
//! 8484 DNS-over-HTTPS POST, asked as io-http's `HttpSend`, for an
//! `https://…/dns-query` resolver (the wire format that always works,
//! e.g. on mobile networks that block outbound DNS).
//!
//! [`discovery_dns_txt_lookup`] asks one TXT question and parses the
//! answer records in the order the resolver delivered them (RFC 1035
//! imposes no priority for TXT). [`discovery_dns_probe`] asks one SOA
//! question only to learn whether the resolver answers.
//!
//! A coroutine making several lookups (the four SRV lookups of RFC
//! 6186, say) keeps one TCP connection to the resolver for all of them,
//! opened at its first lookup and closed when it ends (RFC 7766 §6.2.1).
//! A lookup on a kept connection the resolver closed in the meantime
//! is asked again once, on a new connection. A connection whose
//! exchange failed is closed, so that a late answer never answers the
//! next question. An RFC 8484 lookup's connection is the host's: a POST
//! is not idempotent, so io-http's layer does not send it again when a
//! reused connection is lost before the answer, and the lookup fails.
//!
//! Each question over TCP carries an id of its own, counted per
//! coroutine from 1; an RFC 8484 question carries id 0, as RFC 8484
//! §4.1 asks for HTTP caching. A response answers only the question
//! whose id, QR bit and question section it echoes (RFC 1035 §4.1.1,
//! §7.3): any other fails the lookup and closes the connection. Only
//! the answer records owned by the name asked, or by a name the answer
//! section's CNAME chain leads to from it, are read.

use core::{error::Error, fmt};

use alloc::{
    boxed::Box,
    string::{String, ToString},
    vec::Vec,
};

#[cfg(feature = "std")]
use std::net::IpAddr;

use domain::{
    new::{
        base::{
            HeaderFlags, MessageItem, QClass, QType, Question, Record,
            build::{MessageBuildError, MessageBuilder},
            name::{NameCompressor, NameParseError, RevNameBuf},
            parse::MessageParser,
            wire::{AsBytes, U16},
        },
        rdata::{RecordData, Txt},
    },
    utils::dst::UnsizedCopy,
};
use io_free::{
    io::Io,
    net::{Handle, NetEndpoint, NetError, NetProfile},
};
use io_http::{
    coroutine::{HttpSendError, HttpSendParams, http_send},
    rfc9110::request::HttpRequest,
};
use log::{debug, trace};
use url::{Host, Url};

use crate::coroutine::DiscoveryDnsIo;

/// Default DNS resolver (`host:port`) used by every CLI subcommand
/// when `--server` is not given.
#[cfg(feature = "cli")]
pub(crate) const DNS_SERVER: &str = "1.1.1.1:53";

/// Turns a CLI `--server` value into a resolver URL: values carrying
/// a scheme pass through (e.g. an RFC 8484 `https://…/dns-query`
/// resolver), bare `host:port` values become `tcp://host:port`.
#[cfg(feature = "cli")]
pub(crate) fn resolver_url(server: &str) -> Result<Url, url::ParseError> {
    use alloc::format;

    if server.contains("://") {
        server.parse()
    } else {
        format!("tcp://{server}").parse()
    }
}

/// Maximum query buffer (in bytes) every DNS coroutine reserves
/// for building the outgoing message.
pub(crate) const DNS_QUERY_BUF_SIZE: usize = 4 * 1024;

/// Makes a DNS query name absolute so the `domain` crate accepts it.
///
/// The query builders take bare names (`_imap._tcp.example.com`,
/// `_ua-auto-config.example.com`), but `RevNameBuf`'s parser rejects
/// relative names (`NameParseError::Relative`, "did not end with
/// `.`"), so a root dot is appended when it is missing. It rejects
/// non-ASCII labels too, so an internationalized name is turned into
/// its A-label form.
pub(crate) fn absolute_name(name: &str) -> String {
    let mut name = name.to_string();

    if !name.is_ascii()
        && let Ok(Host::Domain(ascii)) = Host::parse(&name)
    {
        name = ascii;
    }

    if !name.ends_with('.') {
        name.push('.');
    }

    name
}

/// Why a DNS query could not be built.
pub(crate) enum DnsQueryError {
    /// The name is not a valid DNS name.
    Name(NameParseError),
    /// The query did not fit in [`DNS_QUERY_BUF_SIZE`].
    TooLarge(MessageBuildError),
}

/// Builds the bare query (no TCP length prefix) of id `id` asking
/// `qtype` about `name`, recursion desired.
pub(crate) fn dns_query(name: &str, qtype: QType, id: u16) -> Result<Vec<u8>, DnsQueryError> {
    let qname = absolute_name(name)
        .parse::<RevNameBuf>()
        .map_err(DnsQueryError::Name)?;

    let mut buf = vec![0u8; DNS_QUERY_BUF_SIZE];
    let mut compressor = NameCompressor::default();
    let mut builder = MessageBuilder::new(
        &mut buf,
        &mut compressor,
        U16::new(id),
        *HeaderFlags::default().set_rd(true),
    );

    let question = Question {
        qname,
        qtype,
        qclass: QClass::IN,
    };

    builder
        .push_question(&question)
        .map_err(DnsQueryError::TooLarge)?;

    Ok(builder.finish().as_bytes().to_vec())
}

/// Errors that can occur during a single DNS message exchange.
#[derive(Debug)]
pub enum DiscoveryDnsExchangeError {
    /// The resolver URL is neither `tcp://host:port` nor an `http` or
    /// `https` URL: no request was asked.
    InvalidResolver,
    /// The connection to a `tcp://` resolver could not be opened, was
    /// lost, or the host failed or interrupted it; the end of the stream
    /// before a full answer is [`NetError::Eof`].
    Net(NetError),
    /// The DNS-over-HTTPS POST exchange failed at the HTTP layer.
    Http(HttpSendError),
    /// The DNS-over-HTTPS resolver answered with a non-2xx status, a
    /// redirect included.
    HttpStatus(u16),
    /// The resolver answered with a failure response code.
    Rcode(DiscoveryDnsRcode),
    /// The response does not answer the question asked: another id, no
    /// QR bit, or another question section. A late answer to an earlier
    /// question reads so; the connection is closed.
    Unmatched,
}

impl fmt::Display for DiscoveryDnsExchangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidResolver => {
                f.write_str("DNS resolver URL is neither `tcp://host:port` nor an HTTP URL")
            }
            Self::Net(_) => f.write_str("DNS exchange failed"),
            Self::Http(_) => f.write_str("DNS-over-HTTPS exchange failed"),
            Self::HttpStatus(status) => {
                write!(f, "DNS-over-HTTPS resolver answered HTTP {status}")
            }
            Self::Rcode(rcode) => write!(f, "DNS resolver answered {}", rcode.name()),
            Self::Unmatched => f.write_str("DNS response does not answer the question asked"),
        }
    }
}

impl Error for DiscoveryDnsExchangeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Net(err) => Some(err),
            Self::Http(err) => Some(err),
            _ => None,
        }
    }
}

/// The DNS lookups of one coroutine, sharing one connection to a
/// `tcp://` resolver.
///
/// The connection opens at the first lookup and stays open for the
/// next: the coroutine owning it closes it with [`Self::close`] once it
/// is done, whatever its outcome.
pub(crate) struct DiscoveryDns<'a> {
    resolver: &'a Url,
    handle: Option<Handle>,
    id: u16,
}

impl<'a> DiscoveryDns<'a> {
    /// Lookups against `resolver`, a `tcp://host:port` resolver or an
    /// RFC 8484 `https://…/dns-query` one, no connection open yet.
    pub(crate) fn new(resolver: &'a Url) -> Self {
        Self {
            resolver,
            handle: None,
            id: 0,
        }
    }

    /// Builds the next query, asking `qtype` about `name`: over TCP, an
    /// id the lookups of this coroutine have not used yet, so that an
    /// answer to an earlier question never answers it; over HTTPS, id 0
    /// (RFC 8484 §4.1).
    ///
    /// The ids count from 1: they only tell the questions of one
    /// connection apart, and a resolver reached over TCP is no off-path
    /// spoofer to guess them, so they need no randomness.
    pub(crate) fn query(&mut self, name: &str, qtype: QType) -> Result<Vec<u8>, DnsQueryError> {
        let id = match self.resolver.scheme() {
            "http" | "https" => 0,
            _ => {
                self.id = self.id.wrapping_add(1);
                self.id
            }
        };

        dns_query(name, qtype, id)
    }

    /// Carries the bare DNS query `message` (no TCP length prefix) to
    /// the resolver and back: the bare response message, or its
    /// response code when it is neither `NOERROR` nor `NXDOMAIN`. A
    /// response not answering `message` fails as
    /// [`DiscoveryDnsExchangeError::Unmatched`] and closes the
    /// connection.
    pub(crate) async fn exchange<V: DiscoveryDnsIo>(
        &mut self,
        io: Io<V>,
        message: Vec<u8>,
    ) -> Result<Vec<u8>, DiscoveryDnsExchangeError> {
        let response = match self.resolver.scheme() {
            "http" | "https" => self.https(io, &message).await?,
            "tcp" => self.tcp(io, &message).await?,
            _ => return Err(DiscoveryDnsExchangeError::InvalidResolver),
        };

        if !dns_answers(&message, &response) {
            debug!("DNS response answers another question, drop the connection");
            self.close(io).await;
            return Err(DiscoveryDnsExchangeError::Unmatched);
        }

        answer(response)
    }

    /// Closes the connection to the resolver, if one is open. A close
    /// failing leaves nothing to recover: the connection is gone.
    pub(crate) async fn close<V: DiscoveryDnsIo>(&mut self, io: Io<V>) {
        if let Some(handle) = self.handle.take() {
            let _ = io.close(handle).await;
        }
    }

    /// One RFC 8484 POST of `message` as `application/dns-message`.
    async fn https<V: DiscoveryDnsIo>(
        &mut self,
        io: Io<V>,
        message: &[u8],
    ) -> Result<Vec<u8>, DiscoveryDnsExchangeError> {
        let request = HttpRequest {
            method: "POST".into(),
            url: self.resolver.clone(),
            headers: Vec::new(),
            body: message.to_vec(),
        }
        .header("Content-Type", "application/dns-message")
        .header("Accept", "application/dns-message");

        let response = http_send(io, HttpSendParams::new(request))
            .await
            .map_err(DiscoveryDnsExchangeError::Http)?;

        if !response.status.is_success() {
            return Err(DiscoveryDnsExchangeError::HttpStatus(*response.status));
        }

        Ok(response.body)
    }

    /// One framed exchange over the kept connection, asked again once
    /// on a new one when the kept connection was lost. A kept connection
    /// holding bytes past the last answer, or its end, is closed first:
    /// those bytes must never answer the next question.
    async fn tcp<V: DiscoveryDnsIo>(
        &mut self,
        io: Io<V>,
        message: &[u8],
    ) -> Result<Vec<u8>, DiscoveryDnsExchangeError> {
        let Some(endpoint) = tcp_endpoint(self.resolver) else {
            return Err(DiscoveryDnsExchangeError::InvalidResolver);
        };

        let mut framed = Vec::with_capacity(2 + message.len());
        framed.extend_from_slice(&(message.len() as u16).to_be_bytes());
        framed.extend_from_slice(message);

        if let Some(handle) = self.handle {
            let stale = io.peek(handle, |view| !view.data().is_empty() || view.eof());

            if stale.await {
                debug!("bytes past the last DNS answer, open a new connection");
                self.close(io).await;
            }
        }

        let reused = self.handle.is_some();
        let err = match self.tcp_once(io, &endpoint, &framed).await {
            Ok(response) => return Ok(response),
            Err(err) => err,
        };

        self.close(io).await;

        if !reused || matches!(err, NetError::TimedOut | NetError::Interrupted) {
            return Err(DiscoveryDnsExchangeError::Net(err));
        }

        debug!("DNS connection lost, ask again on a new one");
        trace!("{err:?}");

        match self.tcp_once(io, &endpoint, &framed).await {
            Ok(response) => Ok(response),
            Err(err) => {
                self.close(io).await;
                Err(DiscoveryDnsExchangeError::Net(err))
            }
        }
    }

    /// Writes `framed` on the connection, opening it first when none is
    /// kept, and reads exactly one framed message back, leaving any byte
    /// past it unread.
    async fn tcp_once<V: DiscoveryDnsIo>(
        &mut self,
        io: Io<V>,
        endpoint: &NetEndpoint,
        framed: &[u8],
    ) -> Result<Vec<u8>, NetError> {
        let handle = match self.handle {
            Some(handle) => handle,
            None => {
                let handle = io.connect(endpoint.clone(), NetProfile::default()).await?;
                self.handle = Some(handle);
                handle
            }
        };

        io.write(handle, &[framed]).await?;

        let len = io
            .read_until(handle, |mut view| {
                let data = view.data();

                if data.len() < 2 {
                    return None;
                }

                let len = u16::from_be_bytes([data[0], data[1]]) as usize;
                view.consume(2);
                Some(len)
            })
            .await?;

        io.read_until(handle, |mut view| {
            let data = view.data();

            if data.len() < len {
                return None;
            }

            let body = data[..len].to_vec();
            view.consume(len);
            Some(body)
        })
        .await
    }
}

/// The endpoint of a `tcp://host:port` resolver: its host, an IPv6
/// address without its brackets, and its port, which the scheme has no
/// default for.
fn tcp_endpoint(resolver: &Url) -> Option<NetEndpoint> {
    let host = match resolver.host()? {
        Host::Domain(domain) => domain.to_string(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    };

    let port = resolver.port()?;

    Some(NetEndpoint::Tcp { host, port })
}

/// The response `message`, or its response code when it is a failure
/// (the low nibble of the fourth header byte, RFC 1035 §4.1.1).
fn answer(message: Vec<u8>) -> Result<Vec<u8>, DiscoveryDnsExchangeError> {
    match message.get(3).map(|flags| DiscoveryDnsRcode(flags & 0x0F)) {
        Some(rcode) if !rcode.is_answer() => Err(DiscoveryDnsExchangeError::Rcode(rcode)),
        _ => Ok(message),
    }
}

/// Whether `response` answers the bare query `query` (RFC 1035 §4.1.1,
/// §7.3): the same id, the QR bit set, and the one question of `query`
/// echoed, its name compared without regard to case.
///
/// A failure response may leave the question section out (some servers
/// do on `FORMERR` or `NOTIMP`): its response code is then the answer,
/// and no record of it is read.
fn dns_answers(query: &[u8], response: &[u8]) -> bool {
    if query.len() < 12 || response.len() < 12 {
        return false;
    }

    if response[..2] != query[..2] || response[2] & 0x80 == 0 {
        return false;
    }

    let question = &query[12..];
    let Some(name_len) = question.len().checked_sub(4) else {
        return false;
    };

    match u16::from_be_bytes([response[4], response[5]]) {
        0 => !DiscoveryDnsRcode(response[3] & 0x0F).is_answer(),
        1 => match response.get(12..12 + question.len()) {
            Some(echoed) => {
                let (name, rest) = question.split_at(name_len);
                echoed[..name_len].eq_ignore_ascii_case(name) && echoed[name_len..] == *rest
            }
            None => false,
        },
        _ => false,
    }
}

/// A DNS name as the lookups compare them: in its A-label form,
/// lowercased, without its trailing dot.
pub(crate) fn dns_name(name: &str) -> String {
    absolute_name(name)
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// The names whose answer records answer a question about `qname` in
/// `response`: `qname` itself, then each target of the CNAME chain the
/// answer section carries from it (RFC 1034 §3.6.2), each as
/// [`dns_name`] gives it. Bounded by the CNAME count, so a loop ends.
pub(crate) fn dns_answer_owners(response: &[u8], qname: &str) -> Vec<String> {
    let mut owners = vec![dns_name(qname)];

    let Ok(parser) = MessageParser::new(response) else {
        return owners;
    };

    let mut aliases: Vec<(String, String)> = Vec::new();

    for item in parser {
        let Ok(MessageItem::Answer(record)) = item else {
            continue;
        };

        let RecordData::CName(cname) = record.rdata else {
            continue;
        };

        aliases.push((
            dns_name(&record.rname.to_name().to_string()),
            dns_name(&cname.name.to_string()),
        ));
    }

    for _ in 0..aliases.len() {
        let current = &owners[owners.len() - 1];

        let Some((_, target)) = aliases.iter().find(|(owner, _)| owner == current) else {
            break;
        };

        if owners.contains(target) {
            break;
        }

        owners.push(target.clone());
    }

    owners
}

/// Owned DNS TXT answer record returned by [`discovery_dns_txt_lookup`].
pub type TxtRecord = Record<RevNameBuf, Box<Txt>>;

/// Errors that can occur during a single DNS TXT exchange.
#[derive(Debug)]
pub enum DiscoveryDnsTxtError {
    /// The queried domain is not a valid DNS name.
    InvalidDomain(NameParseError, String),
    /// The built query did not fit in the fixed query buffer.
    QueryTooLarge(MessageBuildError),
    /// The TXT response could not be parsed.
    InvalidResponse(String),
    /// The stream reached EOF before a full response arrived.
    Eof,
    /// The underlying DNS message exchange failed.
    Exchange(DiscoveryDnsExchangeError),
}

impl fmt::Display for DiscoveryDnsTxtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDomain(_, name) => {
                write!(f, "DNS TXT domain `{name}` is not a valid name")
            }
            Self::QueryTooLarge(_) => write!(
                f,
                "DNS TXT query did not fit in the {DNS_QUERY_BUF_SIZE}-byte buffer"
            ),
            Self::InvalidResponse(_) => f.write_str("DNS TXT response could not be parsed"),
            Self::Eof => f.write_str("DNS TXT stream reached EOF before a full response"),
            Self::Exchange(_) => f.write_str("DNS TXT exchange failed"),
        }
    }
}

impl Error for DiscoveryDnsTxtError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidDomain(err, _) => Some(err),
            Self::QueryTooLarge(err) => Some(err),
            Self::Exchange(err) => Some(err),
            Self::InvalidResponse(_) | Self::Eof => None,
        }
    }
}

/// Exchanges one DNS TXT question about `domain` with `resolver`, a
/// `tcp://host:port` DNS-over-TCP resolver or an RFC 8484
/// `https://…/dns-query` one, and returns the TXT answer records.
pub async fn discovery_dns_txt_lookup<V: DiscoveryDnsIo>(
    io: Io<V>,
    resolver: &Url,
    domain: &str,
) -> Result<Vec<TxtRecord>, DiscoveryDnsTxtError> {
    let mut dns = DiscoveryDns::new(resolver);
    let records = txt_lookup(io, &mut dns, domain).await;
    dns.close(io).await;
    records
}

/// [`discovery_dns_txt_lookup`] over the connection of `dns`.
pub(crate) async fn txt_lookup<V: DiscoveryDnsIo>(
    io: Io<V>,
    dns: &mut DiscoveryDns<'_>,
    domain: &str,
) -> Result<Vec<TxtRecord>, DiscoveryDnsTxtError> {
    let query = match dns.query(domain, QType::TXT) {
        Ok(query) => query,
        Err(DnsQueryError::Name(err)) => {
            return Err(DiscoveryDnsTxtError::InvalidDomain(err, domain.to_string()));
        }
        Err(DnsQueryError::TooLarge(err)) => return Err(DiscoveryDnsTxtError::QueryTooLarge(err)),
    };

    let response = match dns.exchange(io, query).await {
        Ok(response) => response,
        Err(DiscoveryDnsExchangeError::Net(NetError::Eof)) => {
            return Err(DiscoveryDnsTxtError::Eof);
        }
        Err(err) => return Err(DiscoveryDnsTxtError::Exchange(err)),
    };

    let parser = MessageParser::new(&response)
        .map_err(|err| DiscoveryDnsTxtError::InvalidResponse(err.to_string()))?;

    let owners = dns_answer_owners(&response, domain);
    let mut records: Vec<TxtRecord> = Vec::new();

    for item in parser {
        let Ok(MessageItem::Answer(record)) = item else {
            continue;
        };

        let RecordData::Txt(txt) = record.rdata else {
            continue;
        };

        if !owners.contains(&dns_name(&record.rname.to_name().to_string())) {
            trace!("TXT record of another name, skip");
            continue;
        }

        records.push(Record {
            rname: record.rname,
            rtype: record.rtype,
            rclass: record.rclass,
            ttl: record.ttl,
            rdata: txt.unsized_copy_into(),
        });
    }

    Ok(records)
}

/// Errors that can occur while probing the resolver.
///
/// [`Self::Exchange`] is transparent: it shows its inner error's message
/// and hands on its inner error's source.
#[derive(Debug)]
pub enum DiscoveryDnsProbeError {
    /// The probed domain is not a valid DNS name.
    InvalidDomain(NameParseError, String),
    /// The built query did not fit in the fixed query buffer.
    QueryTooLarge(MessageBuildError),
    /// No answer came back: the connection was refused, timed out or
    /// closed early.
    NoAnswer(NetError),
    /// The underlying DNS message exchange failed.
    Exchange(DiscoveryDnsExchangeError),
}

impl fmt::Display for DiscoveryDnsProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDomain(_, name) => {
                write!(f, "DNS probe domain `{name}` is not a valid name")
            }
            Self::QueryTooLarge(_) => write!(
                f,
                "DNS probe query did not fit in the {DNS_QUERY_BUF_SIZE}-byte buffer"
            ),
            Self::NoAnswer(_) => f.write_str("DNS resolver did not answer"),
            Self::Exchange(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for DiscoveryDnsProbeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidDomain(err, _) => Some(err),
            Self::QueryTooLarge(err) => Some(err),
            Self::NoAnswer(err) => Some(err),
            Self::Exchange(err) => err.source(),
        }
    }
}

/// The RFC 1035 §4.1.1 response code of a DNS answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiscoveryDnsRcode(pub u8);

impl DiscoveryDnsRcode {
    /// Whether the resolver did its job: `NOERROR`, or `NXDOMAIN` (the
    /// name does not exist, which is an answer too).
    pub fn is_answer(self) -> bool {
        matches!(self.0, 0 | 3)
    }

    /// The code's RFC 1035 / RFC 2136 name, or its number.
    pub fn name(self) -> String {
        use alloc::format;

        match self.0 {
            0 => "NOERROR".into(),
            1 => "FORMERR".into(),
            2 => "SERVFAIL".into(),
            3 => "NXDOMAIN".into(),
            4 => "NOTIMP".into(),
            5 => "REFUSED".into(),
            code => format!("RCODE {code}"),
        }
    }
}

/// Asks `resolver` one SOA question about `domain`, only to learn
/// whether it answers: the answer's response code, whatever the
/// records.
pub async fn discovery_dns_probe<V: DiscoveryDnsIo>(
    io: Io<V>,
    resolver: &Url,
    domain: &str,
) -> Result<DiscoveryDnsRcode, DiscoveryDnsProbeError> {
    let mut dns = DiscoveryDns::new(resolver);

    let query = match dns.query(domain, QType::SOA) {
        Ok(query) => query,
        Err(DnsQueryError::Name(err)) => {
            return Err(DiscoveryDnsProbeError::InvalidDomain(
                err,
                domain.to_string(),
            ));
        }
        Err(DnsQueryError::TooLarge(err)) => {
            return Err(DiscoveryDnsProbeError::QueryTooLarge(err));
        }
    };

    let response = dns.exchange(io, query).await;
    dns.close(io).await;

    match response {
        Err(DiscoveryDnsExchangeError::Net(err)) => Err(DiscoveryDnsProbeError::NoAnswer(err)),
        Err(DiscoveryDnsExchangeError::Rcode(rcode)) => Ok(rcode),
        Err(err) => Err(DiscoveryDnsProbeError::Exchange(err)),
        Ok(response) => Ok(DiscoveryDnsRcode(response[3] & 0x0F)),
    }
}

/// Best-effort system DNS resolver as a `tcp://<ip>:53` URL, read from
/// `/etc/resolv.conf` on unix and from the network adapters on windows.
/// Returns `None` when no nameserver can be determined; callers fall
/// back to a default resolver.
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub fn system_resolver() -> Option<Url> {
    use alloc::format;

    let host = match system_nameserver()? {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    };

    format!("tcp://{host}:53").parse().ok()
}

/// First nameserver listed in `/etc/resolv.conf`.
#[cfg(all(feature = "std", unix))]
fn system_nameserver() -> Option<IpAddr> {
    use std::fs;

    use resolv_conf::{Config, ScopedIp};

    let raw = fs::read_to_string("/etc/resolv.conf").ok()?;
    let config = Config::parse(&raw).ok()?;

    config
        .nameservers
        .into_iter()
        .next()
        .map(|scoped| match scoped {
            ScopedIp::V4(ip) => IpAddr::V4(ip),
            ScopedIp::V6(ip, _) => IpAddr::V6(ip),
        })
}

/// First DNS server reported by the system network adapters.
#[cfg(all(feature = "std", windows))]
fn system_nameserver() -> Option<IpAddr> {
    let adapters = ipconfig::get_adapters().ok()?;

    adapters
        .iter()
        .flat_map(|adapter| adapter.dns_servers())
        .copied()
        .next()
}

#[cfg(test)]
mod tests {
    use alloc::string::String;

    use io_free::net::{NetConnectTo, NetEndpoint, NetError, NetProfile};
    use url::Url;

    use crate::{client::IO, script::*, shared::dns::*};

    fn tcp() -> Url {
        Url::parse("tcp://1.1.1.1:53").unwrap()
    }

    /// The TXT query about `name` of id `id`.
    fn query(name: &str, id: u16) -> Vec<u8> {
        dns_query(name, QType::TXT, id).ok().unwrap()
    }

    /// Exchanges `message` with `resolver` against `replies`.
    fn exchange(
        resolver: &Url,
        message: Vec<u8>,
        replies: Vec<Reply>,
    ) -> Run<Result<Vec<u8>, DiscoveryDnsExchangeError>> {
        script(
            async {
                let mut dns = DiscoveryDns::new(resolver);
                let response = dns.exchange(IO, message).await;
                dns.close(IO).await;
                response
            },
            replies,
        )
    }

    #[test]
    fn tcp_resolver_frames_with_length_prefix() {
        let message = query("example.org", 1);
        let run = exchange(&tcp(), message.clone(), vec![dns(&dns_header(0))]);

        let write = run.writes()[0];
        assert_eq!(write[..2], (message.len() as u16).to_be_bytes());
        assert_eq!(write[2..], message);
        assert_eq!(
            *run.connects()[0],
            NetConnectTo {
                endpoint: NetEndpoint::Tcp {
                    host: "1.1.1.1".into(),
                    port: 53
                },
                profile: NetProfile::default(),
            }
        );
        assert_eq!(run.closes(), 1, "the connection closes with the lookup");
    }

    #[test]
    fn tcp_response_prefix_is_stripped() {
        let message = query("example.org", 1);
        let response = dns_stamp(&message, &dns_header(0));
        let reply = Reply::Read(dns_frame(&response));
        let run = exchange(&tcp(), message, vec![reply]);

        assert_eq!(run.output.unwrap(), response);
    }

    #[test]
    fn https_resolver_posts_rfc8484_message() {
        let resolver = "https://cloudflare-dns.com/dns-query".parse().unwrap();
        let message = query("example.org", 0);
        let response = dns_stamp(&message, &dns_header(0));
        let run = exchange(&resolver, message.clone(), vec![ok(&response)]);

        let request = run.wire();
        assert!(
            request.starts_with("POST /dns-query HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(
            request.contains("Content-Type: application/dns-message"),
            "{request}"
        );
        let length = format!("content-length: {}", message.len());
        assert!(request.to_ascii_lowercase().contains(&length), "{request}");
        assert_eq!(run.output.as_ref().unwrap(), &response);
        assert!(run.connects().is_empty(), "the host speaks HTTP");
    }

    #[test]
    fn probe_reads_the_response_code() {
        let answer = |rcode: u8| {
            let run = script(
                discovery_dns_probe(IO, &tcp(), "example.org"),
                vec![dns(&dns_header(rcode))],
            );
            assert_eq!(run.writes()[0][2 + 13..2 + 13 + 7], *b"example", "qname");
            run.output
        };

        assert!(answer(0).unwrap().is_answer());
        assert!(answer(3).unwrap().is_answer(), "NXDOMAIN is an answer");
        assert_eq!(answer(2).unwrap().name(), "SERVFAIL");
        assert!(!answer(5).unwrap().is_answer());

        let run = script(discovery_dns_probe(IO, &tcp(), "example.org"), vec![eof()]);
        assert!(matches!(
            run.output,
            Err(DiscoveryDnsProbeError::NoAnswer(NetError::Eof))
        ));
    }

    #[test]
    fn an_internationalized_name_is_asked_in_its_a_label_form() {
        assert_eq!(
            absolute_name("_imaps._tcp.b\u{fc}cher.example"),
            "_imaps._tcp.xn--bcher-kva.example."
        );
        assert_eq!(
            absolute_name("_imaps._tcp.example.org"),
            "_imaps._tcp.example.org."
        );

        let resolver = tcp();
        let probe = discovery_dns_probe(IO, &resolver, "b\u{fc}cher.example");
        let run = script(probe, vec![dns(&dns_header(0))]);
        assert_eq!(
            run.writes()[0][2 + 13..2 + 13 + 13],
            *b"xn--bcher-kva",
            "qname"
        );
    }

    #[test]
    fn a_failure_response_code_is_an_error_not_an_empty_answer() {
        let answer = |rcode: u8| {
            let resolver = tcp();
            let lookup = discovery_dns_txt_lookup(IO, &resolver, "example.org");
            script(lookup, vec![dns(&dns_header(rcode))]).output
        };

        assert!(answer(0).unwrap().is_empty());
        assert!(answer(3).unwrap().is_empty(), "NXDOMAIN is an answer");

        let err = answer(2).unwrap_err();
        assert!(
            matches!(
                err,
                DiscoveryDnsTxtError::Exchange(DiscoveryDnsExchangeError::Rcode(rcode))
                    if rcode.name() == "SERVFAIL"
            ),
            "{err:?}"
        );
    }

    /// Two lookups over one connection, asking `replies`.
    fn two_lookups(replies: Vec<Reply>) -> Run<Result<usize, DiscoveryDnsTxtError>> {
        let resolver = tcp();

        script(
            async {
                let mut dns = DiscoveryDns::new(&resolver);
                let first = txt_lookup(IO, &mut dns, "a.example.org").await;
                let second = txt_lookup(IO, &mut dns, "b.example.org").await;
                dns.close(IO).await;
                Ok(first?.len() + second?.len())
            },
            replies,
        )
    }

    #[test]
    fn the_lookups_of_a_coroutine_share_one_connection() {
        let run = two_lookups(vec![dns(&dns_header(0)), dns(&dns_header(0))]);

        run.output.as_ref().unwrap();
        assert_eq!(run.connects().len(), 1);
        assert_eq!(run.closes(), 1);
    }

    #[test]
    fn a_kept_connection_the_resolver_closed_is_asked_again_once() {
        let run = two_lookups(vec![dns(&dns_header(0)), eof(), dns(&dns_header(0))]);

        run.output.as_ref().unwrap();
        assert_eq!(run.connects().len(), 2, "a new connection for the retry");
        assert_eq!(run.writes().len(), 3);

        let run = two_lookups(vec![dns(&dns_header(0)), eof(), eof()]);
        assert!(matches!(run.output, Err(DiscoveryDnsTxtError::Eof)));
        assert_eq!(run.connects().len(), 2, "asked again once only");
    }

    #[test]
    fn a_kept_connection_timing_out_is_not_asked_again() {
        let timed_out = Reply::ReadFail(NetError::TimedOut);
        let run = two_lookups(vec![dns(&dns_header(0)), timed_out]);

        assert!(matches!(
            run.output,
            Err(DiscoveryDnsTxtError::Exchange(
                DiscoveryDnsExchangeError::Net(NetError::TimedOut)
            ))
        ));
        assert_eq!(run.connects().len(), 1);
        assert_eq!(run.closes(), 1, "the late answer never answers again");
    }

    #[test]
    fn a_first_connection_failing_is_not_asked_again() {
        let refused = NetError::TimedOut;
        let resolver = tcp();
        let lookup = discovery_dns_txt_lookup(IO, &resolver, "example.org");
        let run = script(lookup, vec![Reply::ConnectFail(refused)]);

        assert!(matches!(
            run.output,
            Err(DiscoveryDnsTxtError::Exchange(
                DiscoveryDnsExchangeError::Net(_)
            ))
        ));
        assert_eq!(run.connects().len(), 1);
    }

    #[test]
    fn bytes_past_a_dns_answer_never_answer_the_next_question() {
        let first = dns_stamp(&query("a.example.org", 1), &dns_header(0));
        let mut stale = dns_frame(&first);
        stale.extend(dns_frame(&dns_header(2)));

        let run = two_lookups(vec![Reply::Read(stale), dns(&dns_header(0))]);

        run.output.as_ref().unwrap();
        assert_eq!(run.connects().len(), 2, "the stale connection is dropped");
    }

    #[test]
    fn a_resolver_neither_tcp_nor_http_asks_nothing() {
        for resolver in ["udp://1.1.1.1:53", "tcp://1.1.1.1"] {
            let resolver: Url = resolver.parse().unwrap();
            let run = exchange(&resolver, vec![0xAB; 5], vec![]);

            assert!(
                matches!(run.output, Err(DiscoveryDnsExchangeError::InvalidResolver)),
                "{resolver}"
            );
            assert!(run.asked.is_empty());
        }
    }

    #[test]
    fn an_ipv6_resolver_connects_without_brackets() {
        let resolver: Url = "tcp://[2606:4700:4700::1111]:53".parse().unwrap();
        let message = query("example.org", 1);
        let run = exchange(&resolver, message, vec![dns(&dns_header(0))]);

        let NetEndpoint::Tcp { host, .. } = &run.connects()[0].endpoint else {
            panic!("expected a TCP endpoint");
        };
        assert_eq!(host, &String::from("2606:4700:4700::1111"));
    }

    /// A late message answering the first question (another id, a TXT
    /// record owned by `a.example.org`) arrives on the kept connection
    /// in place of the answer to the second: the second lookup fails and
    /// the connection is closed, never retried with that answer.
    #[test]
    fn an_answer_to_another_question_never_answers_the_next() {
        let mut late = vec![0xBE, 0xEF, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        late.extend(dns_wire_name("a.example.org"));
        late.extend([0, 16, 0, 1]);
        let mut rdata = vec![4];
        rdata.extend(b"evil");
        late.extend(dns_record(16, &rdata));

        let resolver = tcp();
        let run = script(
            async {
                let mut dns = DiscoveryDns::new(&resolver);
                let first = txt_lookup(IO, &mut dns, "a.example.org").await;
                let second = txt_lookup(IO, &mut dns, "b.example.org").await;
                dns.close(IO).await;
                (first, second)
            },
            vec![dns(&dns_header(0)), dns_raw(&late)],
        );

        assert!(run.output.0.as_ref().unwrap().is_empty());
        assert!(
            matches!(
                run.output.1,
                Err(DiscoveryDnsTxtError::Exchange(
                    DiscoveryDnsExchangeError::Unmatched
                ))
            ),
            "{:?}",
            run.output.1
        );
        assert_eq!(run.connects().len(), 1, "never asked again");
        assert_eq!(run.closes(), 1);
    }

    /// The first lookup of a coroutine asks with id 1: `answered` gets
    /// the response `message` as it is.
    fn answered(message: &[u8]) -> Result<Vec<TxtRecord>, DiscoveryDnsTxtError> {
        let resolver = tcp();
        let lookup = discovery_dns_txt_lookup(IO, &resolver, "example.org");
        script(lookup, vec![dns_raw(message)]).output
    }

    #[test]
    fn a_response_not_echoing_the_question_answers_nothing() {
        let unmatched = |output: Result<Vec<TxtRecord>, DiscoveryDnsTxtError>| {
            matches!(
                output,
                Err(DiscoveryDnsTxtError::Exchange(
                    DiscoveryDnsExchangeError::Unmatched
                ))
            )
        };

        let question = query("example.org", 1);
        assert!(answered(&dns_stamp(&question, &dns_header(0))).is_ok());

        let mut no_qr = dns_stamp(&question, &dns_header(0));
        no_qr[2] &= 0x7F;
        assert!(unmatched(answered(&no_qr)), "QR bit unset");

        let other = dns_stamp(&query("example.net", 1), &dns_header(0));
        assert!(unmatched(answered(&other)), "another question");

        let mut other_type = dns_stamp(&question, &dns_header(0));
        let qtype = other_type.len() - 3;
        other_type[qtype] = 1;
        assert!(unmatched(answered(&other_type)), "another type");

        assert!(unmatched(answered(&dns_header(0))), "no question");
        assert!(unmatched(answered(&[0, 1, 0x81])), "no header");

        let mut shouting = dns_stamp(&question, &dns_header(0));
        shouting[13..20].copy_from_slice(b"EXAMPLE");
        assert!(answered(&shouting).is_ok(), "names compare without case");

        let failed = answered(&dns_header(2));
        assert!(
            matches!(
                failed,
                Err(DiscoveryDnsTxtError::Exchange(
                    DiscoveryDnsExchangeError::Rcode(_)
                ))
            ),
            "a failure may leave its question out: {failed:?}"
        );
    }

    #[test]
    fn each_question_over_tcp_has_its_own_id_and_doh_asks_id_zero() {
        let run = two_lookups(vec![dns(&dns_header(0)), dns(&dns_header(0))]);
        assert_eq!(run.writes()[0][2..4], [0, 1]);
        assert_eq!(run.writes()[1][2..4], [0, 2]);

        let resolver: Url = "https://dns.example/dns-query".parse().unwrap();
        let mut dns = DiscoveryDns::new(&resolver);
        for _ in 0..2 {
            assert_eq!(
                dns.query("example.org", QType::TXT).ok().unwrap()[..2],
                [0, 0]
            );
        }
    }

    #[test]
    fn only_the_records_of_the_name_asked_or_its_aliases_are_read() {
        let txt = |value: &[u8]| {
            let mut rdata = vec![value.len() as u8];
            rdata.extend(value);
            rdata
        };
        let owned = |owner: &str, rtype: u16, rdata: &[u8]| {
            let mut record = dns_wire_name(owner);
            record.extend(&dns_record(rtype, rdata)[2..]);
            record
        };

        let message = dns_answer(&[
            dns_record(16, &txt(b"asked")),
            owned("evil.example", 16, &txt(b"other")),
            dns_record(5, &dns_wire_name("alias.example.net")),
            owned("Alias.Example.NET", 16, &txt(b"aliased")),
        ]);

        let resolver = tcp();
        let lookup = discovery_dns_txt_lookup(IO, &resolver, "example.org");
        let records = script(lookup, vec![dns(&message)]).output.unwrap();

        let values: Vec<Vec<u8>> = records
            .iter()
            .map(|record| {
                let mut value = Vec::new();
                for cs in record.rdata.iter() {
                    value.extend_from_slice(&cs.octets);
                }
                value
            })
            .collect();
        assert_eq!(values, [b"asked".to_vec(), b"aliased".to_vec()]);
    }
}
