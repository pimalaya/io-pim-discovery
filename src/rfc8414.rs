//! # OAuth 2.0 Authorization Server Metadata (RFC 8414)
//!
//! [`discovery_oauth_server_resolve`] GETs an authorization server's
//! well-known metadata document and parses it into
//! [`DiscoveryOauthServerMetadata`] (authorization/token/registration
//! endpoints, supported grants and scopes). It resolves an issuer
//! surfaced elsewhere (a PACC `oauth-public` issuer, say) into the
//! concrete endpoints a client needs, so discovery can hand back usable
//! grants instead of a bare issuer URL.
//!
//! The metadata also names the RFC 8707 resource a token for one of the
//! provider's servers is asked with, by the profile of
//! draft-ietf-mailmaint-oauth-public:
//! [`resource_of_url`](DiscoveryOauthServerMetadata::resource_of_url) and
//! [`resource_of_host`](DiscoveryOauthServerMetadata::resource_of_host).
//!
//! Refs: <https://datatracker.ietf.org/doc/html/rfc8414>

use core::{error::Error, fmt};

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use io_free::io::Io;
use io_http::{
    coroutine::{HttpRedirectDecision, HttpSendError, HttpSendParams, http_send},
    rfc3986::redact::HttpUrlLog,
    rfc9110::request::HttpRequest,
};
use log::{debug, trace};
use serde::{Deserialize, Serialize};
use serde_json::{Error as JsonError, from_slice};
use url::{Host, Url};

use crate::coroutine::{
    DiscoveryHttpIo,
    redirect::{DiscoveryRedirectStep, discovery_redirect_step},
};

/// Errors emitted by [`discovery_oauth_server_resolve`].
///
/// Its [`Display`](fmt::Display) and [`Debug`](fmt::Debug) show the
/// URLs through io-http's [`HttpUrlLog`].
pub enum DiscoveryOauthServerResolveError {
    /// Sending the HTTP metadata request failed.
    SendHttpFetch(HttpSendError),
    /// The metadata JSON response could not be parsed.
    ParseHttpResponse(JsonError),
    /// The metadata endpoint answered with a redirect not followed.
    Redirect {
        /// Location the server redirected to.
        url: Url,
        /// HTTP status code of the redirect response.
        code: u16,
    },
    /// The metadata endpoint answered with an unexpected status.
    Status {
        /// HTTP status code returned.
        code: u16,
    },
    /// The metadata names this issuer, not the one asked.
    Issuer(Url),
    /// The metadata URL, the issuer or an endpoint is not `https`.
    NotHttps(Url),
}

impl fmt::Display for DiscoveryOauthServerResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SendHttpFetch(_) => f.write_str("Metadata fetch failed"),
            Self::ParseHttpResponse(err) => fmt::Display::fmt(err, f),
            Self::Redirect { url, code } => {
                write!(
                    f,
                    "Unexpected redirection {code} to {}",
                    HttpUrlLog(url.as_str())
                )
            }
            Self::Status { code } => write!(f, "Unexpected status {code} fetching server metadata"),
            Self::Issuer(url) => {
                write!(
                    f,
                    "Server metadata names another issuer {}",
                    HttpUrlLog(url.as_str())
                )
            }
            Self::NotHttps(url) => {
                write!(
                    f,
                    "Server metadata URL {} is not https",
                    HttpUrlLog(url.as_str())
                )
            }
        }
    }
}

impl Error for DiscoveryOauthServerResolveError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SendHttpFetch(err) => Some(err),
            Self::ParseHttpResponse(err) => err.source(),
            _ => None,
        }
    }
}

impl From<HttpSendError> for DiscoveryOauthServerResolveError {
    fn from(err: HttpSendError) -> Self {
        Self::SendHttpFetch(err)
    }
}

impl From<JsonError> for DiscoveryOauthServerResolveError {
    fn from(err: JsonError) -> Self {
        Self::ParseHttpResponse(err)
    }
}

impl fmt::Debug for DiscoveryOauthServerResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SendHttpFetch(err) => f.debug_tuple("SendHttpFetch").field(err).finish(),
            Self::ParseHttpResponse(err) => f.debug_tuple("ParseHttpResponse").field(err).finish(),
            Self::Redirect { url, code } => f
                .debug_struct("Redirect")
                .field("url", &HttpUrlLog(url.as_str()))
                .field("code", code)
                .finish(),
            Self::Status { code } => f.debug_struct("Status").field("code", code).finish(),
            Self::Issuer(url) => f
                .debug_tuple("Issuer")
                .field(&HttpUrlLog(url.as_str()))
                .finish(),
            Self::NotHttps(url) => f
                .debug_tuple("NotHttps")
                .field(&HttpUrlLog(url.as_str()))
                .finish(),
        }
    }
}

impl From<MetadataGetError> for DiscoveryOauthServerResolveError {
    fn from(err: MetadataGetError) -> Self {
        match err {
            MetadataGetError::Send(err) => Self::SendHttpFetch(err),
            MetadataGetError::Redirect(url, code) => Self::Redirect { url, code },
            MetadataGetError::Status(code) => Self::Status { code },
        }
    }
}

/// Why a metadata GET failed.
pub(crate) enum MetadataGetError {
    /// The exchange failed.
    Send(HttpSendError),
    /// A redirect not followed: its target and status.
    Redirect(Url, u16),
    /// A non-2xx status.
    Status(u16),
}

impl From<HttpSendError> for MetadataGetError {
    fn from(err: HttpSendError) -> Self {
        Self::Send(err)
    }
}

/// The metadata describing an authorization server's configuration.
///
/// Its [`Debug`](fmt::Debug) shows the URLs through io-http's
/// [`HttpUrlLog`].
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc8414#section-2>
#[derive(Clone, Serialize, Deserialize)]
pub struct DiscoveryOauthServerMetadata {
    /// The authorization server's issuer identifier.
    pub issuer: Url,

    /// URL of the authorization endpoint (RFC 6749 §3.1).
    pub authorization_endpoint: Option<Url>,

    /// URL of the token endpoint (RFC 6749 §3.2).
    pub token_endpoint: Option<Url>,

    /// URL of the JWK Set document (RFC 7517).
    pub jwks_uri: Option<Url>,

    /// URL of the dynamic client registration endpoint (RFC 7591).
    pub registration_endpoint: Option<Url>,

    /// The scope values this server supports.
    #[serde(default)]
    pub scopes_supported: Vec<String>,

    /// The `response_type` values this server supports.
    #[serde(default)]
    pub response_types_supported: Vec<String>,

    /// The `response_mode` values this server supports.
    #[serde(default)]
    pub response_modes_supported: Vec<String>,

    /// The grant types this server supports.
    #[serde(default)]
    pub grant_types_supported: Vec<String>,

    /// The client authentication methods the token endpoint supports
    /// (`none` means public clients need no secret).
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Vec<String>,

    /// URL of the developer documentation.
    pub service_documentation: Option<Url>,

    /// URL of the token revocation endpoint (RFC 7009).
    pub revocation_endpoint: Option<Url>,

    /// URL of the token introspection endpoint (RFC 7662).
    pub introspection_endpoint: Option<Url>,

    /// The PKCE code challenge methods this server supports
    /// (RFC 7636).
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,

    /// URL of the device authorization endpoint (RFC 8628 §4).
    pub device_authorization_endpoint: Option<Url>,

    /// Every resource indicator this server takes (RFC 9728 §4), `None`
    /// when it publishes no list: a URL each, or the bare hostname of a
    /// server speaking no HTTP.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/draft-ietf-mailmaint-oauth-public#section-3.3.1>
    pub protected_resources: Option<Vec<String>>,
}

impl DiscoveryOauthServerMetadata {
    /// Builds the metadata's well-known URL for an issuer, inserting
    /// the well-known path between host and issuer path components.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc8414#section-3.1>
    pub fn well_known_url(issuer: &Url) -> Url {
        insert_well_known(issuer, "/.well-known/oauth-authorization-server")
    }

    /// Builds the OpenID Connect Discovery compatibility URL for an
    /// issuer, appending the well-known path after the issuer path.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc8414#section-5>
    pub fn openid_well_known_url(issuer: &Url) -> Url {
        let mut url = issuer.clone();
        let path = issuer.path().trim_end_matches('/');
        url.set_path(&format!("{path}/.well-known/openid-configuration"));
        url.set_query(None);
        url.set_fragment(None);
        url
    }

    /// Returns the RFC 8707 resource a token for the HTTP endpoint at
    /// `url` is asked with.
    ///
    /// The entry of `protected_resources` covering the endpoint, as the
    /// server writes it, the longest path first; without a list, `url`
    /// less its query and fragment. `None` when no entry covers it: the
    /// endpoint is no resource of this server, and its tokens must not be
    /// sent there.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/draft-ietf-mailmaint-oauth-public#section-5.2>
    pub fn resource_of_url(&self, url: &Url) -> Option<String> {
        let Some(entries) = &self.protected_resources else {
            let mut url = url.clone();
            url.set_query(None);
            url.set_fragment(None);
            return Some(url.to_string());
        };

        entries
            .iter()
            .filter_map(|entry| Some((covering_path(entry, url)?, entry)))
            .max_by_key(|(length, _)| *length)
            .map(|(_, entry)| entry.clone())
    }

    /// Returns the RFC 8707 resource a token for `host` is asked with, a
    /// server speaking no HTTP (IMAP, SMTP): its bare hostname.
    ///
    /// `None` when `host` is no hostname, or when `protected_resources` is
    /// published without it, as in [`resource_of_url`](Self::resource_of_url).
    pub fn resource_of_host(&self, host: &str) -> Option<String> {
        let host = Host::parse(host).ok()?;

        let Some(entries) = &self.protected_resources else {
            return Some(host.to_string());
        };

        entries
            .iter()
            .find(|entry| Host::parse(entry).is_ok_and(|entry| entry == host))
            .cloned()
    }
}

impl fmt::Debug for DiscoveryOauthServerMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let url = url_log;
        let resources = self.protected_resources.as_ref().map(|entries| {
            let entries = entries.iter().map(|entry| match Host::parse(entry) {
                Ok(_) => entry.clone(),
                Err(_) => HttpUrlLog(entry).to_string(),
            });
            entries.collect::<Vec<_>>()
        });

        f.debug_struct("DiscoveryOauthServerMetadata")
            .field("issuer", &HttpUrlLog(self.issuer.as_str()))
            .field("authorization_endpoint", &url(&self.authorization_endpoint))
            .field("token_endpoint", &url(&self.token_endpoint))
            .field("jwks_uri", &url(&self.jwks_uri))
            .field("registration_endpoint", &url(&self.registration_endpoint))
            .field("scopes_supported", &self.scopes_supported)
            .field("response_types_supported", &self.response_types_supported)
            .field("response_modes_supported", &self.response_modes_supported)
            .field("grant_types_supported", &self.grant_types_supported)
            .field(
                "token_endpoint_auth_methods_supported",
                &self.token_endpoint_auth_methods_supported,
            )
            .field("service_documentation", &url(&self.service_documentation))
            .field("revocation_endpoint", &url(&self.revocation_endpoint))
            .field("introspection_endpoint", &url(&self.introspection_endpoint))
            .field(
                "code_challenge_methods_supported",
                &self.code_challenge_methods_supported,
            )
            .field(
                "device_authorization_endpoint",
                &url(&self.device_authorization_endpoint),
            )
            .field("protected_resources", &resources)
            .finish()
    }
}

/// Deserializes server metadata from JSON bytes.
impl TryFrom<&[u8]> for DiscoveryOauthServerMetadata {
    type Error = JsonError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        from_slice(bytes)
    }
}

/// An optional URL as [`HttpUrlLog`] shows it.
pub(crate) fn url_log(url: &Option<Url>) -> Option<HttpUrlLog<'_>> {
    url.as_ref().map(|url| HttpUrlLog(url.as_str()))
}

/// Returns the length of the path of `entry` when that URL covers `url`:
/// one scheme, host and port, and a path the other's starts with, up to a
/// segment boundary.
fn covering_path(entry: &str, url: &Url) -> Option<usize> {
    let entry = Url::parse(entry).ok()?;
    let path = entry.path();
    let path = path.strip_suffix('/').unwrap_or(path);

    let same_origin = entry.scheme() == url.scheme()
        && entry.host() == url.host()
        && entry.port_or_known_default() == url.port_or_known_default();
    let rest = url.path().strip_prefix(path)?;

    (same_origin && (rest.is_empty() || rest.starts_with('/'))).then_some(path.len())
}

/// Inserts a well-known path between the host and path components of
/// a URL, per the RFC 8414 §3.1 transformation (shared with RFC 9728
/// §3.1, which uses the same rule for resources).
pub(crate) fn insert_well_known(url: &Url, well_known: &str) -> Url {
    let mut transformed = url.clone();
    let path = url.path().trim_end_matches('/');
    transformed.set_path(&format!("{well_known}{path}"));
    transformed.set_query(None);
    transformed.set_fragment(None);
    transformed
}

/// GETs the metadata document at `url`, asking JSON: its body.
///
/// A redirect asks the host to decide, proposing
/// [`HttpRedirectDecision::Stop`], and is followed as decided, five
/// times at most and only to `https` (the URL asked is `https`).
pub(crate) async fn metadata_get<V: DiscoveryHttpIo>(
    io: Io<V>,
    url: &Url,
) -> Result<Vec<u8>, MetadataGetError> {
    let request = HttpRequest::get(url.clone()).header("Accept", "application/json");
    let mut send = HttpSendParams::new(request);
    let mut redirects = 0;

    loop {
        debug!("fetch OAuth metadata");
        trace!("url: {}", HttpUrlLog(send.request.url.as_str()));

        let response = http_send(io, send.clone()).await?;
        let stop = HttpRedirectDecision::Stop;

        match discovery_redirect_step(io, &send, &response, redirects, stop).await {
            DiscoveryRedirectStep::Follow(next) => {
                redirects += 1;
                send = next;
                continue;
            }
            DiscoveryRedirectStep::Stopped(redirect) => {
                return Err(MetadataGetError::Redirect(redirect.url, *response.status));
            }
            DiscoveryRedirectStep::Answer => {}
        }

        if !response.status.is_success() {
            return Err(MetadataGetError::Status(*response.status));
        }

        return Ok(response.body);
    }
}

/// GETs the metadata of `issuer` at `url` (built with
/// [`DiscoveryOauthServerMetadata::well_known_url`], or
/// [`DiscoveryOauthServerMetadata::openid_well_known_url`] when the
/// server only publishes the OpenID Connect Discovery document) and
/// parses the JSON metadata.
///
/// The document is refused unless it names the issuer asked and every
/// URL involved is `https`; a `url` that is not `https` is refused
/// before any request. A redirect asks the host to decide, proposing to
/// stop, and is followed as decided, five times at most, only to
/// `https`.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc8414#section-3.3>
pub async fn discovery_oauth_server_resolve<V: DiscoveryHttpIo>(
    io: Io<V>,
    url: &Url,
    issuer: &Url,
) -> Result<DiscoveryOauthServerMetadata, DiscoveryOauthServerResolveError> {
    if url.scheme() != "https" {
        return Err(DiscoveryOauthServerResolveError::NotHttps(url.clone()));
    }

    let body = metadata_get(io, url).await?;
    let metadata = DiscoveryOauthServerMetadata::try_from(body.as_slice())?;

    if metadata.issuer != *issuer {
        return Err(DiscoveryOauthServerResolveError::Issuer(metadata.issuer));
    }

    let urls = [
        Some(&metadata.issuer),
        metadata.authorization_endpoint.as_ref(),
        metadata.token_endpoint.as_ref(),
        metadata.jwks_uri.as_ref(),
        metadata.registration_endpoint.as_ref(),
        metadata.revocation_endpoint.as_ref(),
        metadata.introspection_endpoint.as_ref(),
        metadata.device_authorization_endpoint.as_ref(),
    ];

    if let Some(url) = urls
        .into_iter()
        .flatten()
        .find(|url| url.scheme() != "https")
    {
        return Err(DiscoveryOauthServerResolveError::NotHttps(url.clone()));
    }

    Ok(metadata)
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use serde_json::{from_slice, json, to_vec};
    use url::Url;

    use crate::rfc8414::DiscoveryOauthServerMetadata;

    /// Metadata publishing `resources`, or no list for `None`.
    fn listing(resources: Option<&[&str]>) -> DiscoveryOauthServerMetadata {
        let mut document = json!({ "issuer": "https://api.example.com" });
        if let Some(resources) = resources {
            document["protected_resources"] = json!(resources);
        }
        from_slice(&to_vec(&document).unwrap()).unwrap()
    }

    /// The list Fastmail publishes, its host renamed.
    const LISTED: &[&str] = &[
        "https://api.example.com/jmap/session",
        "https://api.example.com/mcp",
        "https://caldav.example.com",
        "https://carddav.example.com",
        "imap.example.com",
        "smtp.example.com",
    ];

    /// RFC 8414 §3.1: path components insert after the well-known
    /// segment; the OpenID compatibility form appends instead.
    #[test]
    fn well_known_urls_follow_the_transformation_rules() {
        let bare: Url = "https://example.com".parse().unwrap();
        assert_eq!(
            DiscoveryOauthServerMetadata::well_known_url(&bare).as_str(),
            "https://example.com/.well-known/oauth-authorization-server",
        );
        assert_eq!(
            DiscoveryOauthServerMetadata::openid_well_known_url(&bare).as_str(),
            "https://example.com/.well-known/openid-configuration",
        );

        let issuer: Url = "https://example.com/issuer1".parse().unwrap();
        assert_eq!(
            DiscoveryOauthServerMetadata::well_known_url(&issuer).as_str(),
            "https://example.com/.well-known/oauth-authorization-server/issuer1",
        );
        assert_eq!(
            DiscoveryOauthServerMetadata::openid_well_known_url(&issuer).as_str(),
            "https://example.com/issuer1/.well-known/openid-configuration",
        );
    }

    #[test]
    fn metadata_parses_a_minimal_document() {
        let json = br#"{
            "issuer": "https://api.example.com",
            "registration_endpoint": "https://api.example.com/oauth/register",
            "token_endpoint_auth_methods_supported": ["none"],
            "code_challenge_methods_supported": ["S256"]
        }"#;

        let metadata = DiscoveryOauthServerMetadata::try_from(json.as_slice()).unwrap();
        assert_eq!(metadata.issuer.as_str(), "https://api.example.com/");
        assert!(metadata.registration_endpoint.is_some());
        assert_eq!(metadata.token_endpoint_auth_methods_supported, ["none"]);
        assert!(metadata.scopes_supported.is_empty());
    }

    #[test]
    fn a_listed_server_is_asked_as_the_list_writes_it() {
        let metadata = listing(Some(LISTED));
        let url = |url: &str| metadata.resource_of_url(&url.parse().unwrap());

        assert_eq!(
            url("https://api.example.com/jmap/session?x=1").as_deref(),
            Some("https://api.example.com/jmap/session")
        );
        for endpoint in [
            "https://caldav.example.com",
            "https://CalDAV.example.com:443/dav/calendars/user/me",
        ] {
            let resource = url(endpoint);
            assert_eq!(resource.as_deref(), Some("https://caldav.example.com"));
        }
        assert_eq!(
            metadata.resource_of_host("IMAP.example.com").as_deref(),
            Some("imap.example.com")
        );
        assert_eq!(
            metadata.resource_of_host("smtp.example.com").as_deref(),
            Some("smtp.example.com")
        );
    }

    #[test]
    fn a_server_the_list_leaves_out_has_no_resource() {
        let metadata = listing(Some(&[
            "https://api.example.com",
            "https://example.com/dav",
            "imap.example.com",
        ]));

        for endpoint in [
            "https://api.example.com.attacker.net/jmap/session",
            "https://api.example.com:8443/jmap/session",
            "https://api.example.com@attacker.net/",
            "http://api.example.com/jmap/session",
            "https://example.com/davenport",
            "https://d1.caldav.example.com/dav",
        ] {
            let url: Url = endpoint.parse().unwrap();
            assert_eq!(metadata.resource_of_url(&url), None, "{endpoint}");
        }

        for host in ["smtp.example.com", "api.example.com", "not a host"] {
            assert_eq!(metadata.resource_of_host(host), None, "{host}");
        }

        let none = listing(Some(&[]));
        assert_eq!(none.resource_of_host("imap.example.com"), None);
    }

    #[test]
    fn the_entry_with_the_longest_path_is_asked() {
        let metadata = listing(Some(&[
            "https://example.com",
            "https://example.com/dav/calendars/",
            "https://example.com/dav",
        ]));
        let url: Url = "https://example.com/dav/calendars/me".parse().unwrap();

        assert_eq!(
            metadata.resource_of_url(&url).as_deref(),
            Some("https://example.com/dav/calendars/")
        );
    }

    #[test]
    fn without_a_list_a_server_is_its_own_resource() {
        let metadata = listing(None);
        let url: Url = "https://dav.example.org/cal?k=v#x".parse().unwrap();

        assert_eq!(
            metadata.resource_of_url(&url).as_deref(),
            Some("https://dav.example.org/cal")
        );
        assert_eq!(
            metadata
                .resource_of_host("Imap.B\u{fc}cher.example")
                .as_deref(),
            Some("imap.xn--bcher-kva.example")
        );
    }

    #[test]
    fn the_debug_of_the_metadata_redacts_its_urls() {
        let body = br#"{"issuer":"https://id.example.com","token_endpoint":"https://id.example.com/token?k=s3cr3t","jwks_uri":"https://id.example.com/jwks?k=s3cr3t","protected_resources":["https://api.example.com/?k=s3cr3t"]}"#;
        let metadata: DiscoveryOauthServerMetadata = from_slice(body).unwrap();

        let shown = format!("{metadata:?}");
        assert!(!shown.contains("s3cr3t"), "{shown}");
        assert!(shown.contains("id.example.com/token"), "{shown}");
    }
}
