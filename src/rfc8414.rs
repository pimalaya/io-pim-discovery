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
//! Refs: <https://datatracker.ietf.org/doc/html/rfc8414>

use core::{error::Error, fmt};

use alloc::{string::String, vec::Vec};

use io_free::io::Io;
use io_http::{
    coroutine::{HttpRedirectDecision, HttpSendError, HttpSendParams, http_send},
    rfc3986::redact::HttpUrlLog,
    rfc9110::request::HttpRequest,
};
use log::{debug, trace};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::coroutine::{DiscoveryHttpIo, DiscoveryRedirectStep, discovery_redirect_step};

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
}

impl fmt::Debug for DiscoveryOauthServerMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let url = url_log;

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
            .finish()
    }
}

/// An optional URL as [`HttpUrlLog`] shows it.
pub(crate) fn url_log(url: &Option<Url>) -> Option<HttpUrlLog<'_>> {
    url.as_ref().map(|url| HttpUrlLog(url.as_str()))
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
}

/// Deserializes server metadata from JSON bytes.
impl TryFrom<&[u8]> for DiscoveryOauthServerMetadata {
    type Error = serde_json::Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        serde_json::from_slice(bytes)
    }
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

/// Errors emitted by [`discovery_oauth_server_resolve`].
///
/// Its [`Display`](fmt::Display) and [`Debug`](fmt::Debug) show the
/// URLs through io-http's [`HttpUrlLog`].
pub enum DiscoveryOauthServerResolveError {
    /// Sending the HTTP metadata request failed.
    SendHttpFetch(HttpSendError),
    /// The metadata JSON response could not be parsed.
    ParseHttpResponse(serde_json::Error),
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

impl From<serde_json::Error> for DiscoveryOauthServerResolveError {
    fn from(err: serde_json::Error) -> Self {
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
    use io_http::coroutine::HttpRedirectDecision;
    use url::Url;

    use crate::{
        client::IO,
        rfc8414::{
            DiscoveryOauthServerMetadata, DiscoveryOauthServerResolveError,
            discovery_oauth_server_resolve,
        },
        script::*,
    };

    /// Resolves `issuer` at its well-known URL, answered with `body`.
    fn resolve(
        issuer: &str,
        body: &str,
    ) -> Result<DiscoveryOauthServerMetadata, DiscoveryOauthServerResolveError> {
        let issuer: Url = issuer.parse().unwrap();
        let url = DiscoveryOauthServerMetadata::well_known_url(&issuer);
        let resolve = discovery_oauth_server_resolve(IO, &url, &issuer);

        script(resolve, vec![ok(body.as_bytes())]).output
    }

    #[test]
    fn metadata_is_used_only_when_it_names_the_issuer_asked() {
        let body = r#"{
            "issuer": "https://as.example.com",
            "authorization_endpoint": "https://as.example.com/authorize",
            "token_endpoint": "https://as.example.com/token"
        }"#;

        let metadata = resolve("https://as.example.com", body).unwrap();
        assert_eq!(metadata.issuer.as_str(), "https://as.example.com/");

        let err = resolve("https://mail.example.org", body).unwrap_err();
        assert!(
            matches!(err, DiscoveryOauthServerResolveError::Issuer(_)),
            "{err}"
        );
    }

    #[test]
    fn metadata_naming_a_cleartext_endpoint_is_refused() {
        let body = r#"{
            "issuer": "https://as.example.com",
            "authorization_endpoint": "https://as.example.com/authorize",
            "token_endpoint": "http://as.example.com/token"
        }"#;

        let err = resolve("https://as.example.com", body).unwrap_err();
        assert!(
            matches!(err, DiscoveryOauthServerResolveError::NotHttps(_)),
            "{err}"
        );

        let issuer: Url = "http://as.example.com".parse().unwrap();
        let url = DiscoveryOauthServerMetadata::well_known_url(&issuer);
        let run = script(discovery_oauth_server_resolve(IO, &url, &issuer), vec![]);
        assert!(
            matches!(
                run.output,
                Err(DiscoveryOauthServerResolveError::NotHttps(_))
            ),
            "no request leaves for a cleartext issuer"
        );
        assert!(run.asked.is_empty());
    }

    #[test]
    fn a_redirect_is_followed_only_when_the_host_decides_and_only_to_https() {
        let issuer: Url = "https://as.example.com".parse().unwrap();
        let url = DiscoveryOauthServerMetadata::well_known_url(&issuer);
        let location = "https://as.example.com/metadata";
        let redirect = || send_with(307, &[("Location", location)]);

        let run = script(
            discovery_oauth_server_resolve(IO, &url, &issuer),
            vec![redirect()],
        );
        assert_eq!(run.decides()[0].proposed, HttpRedirectDecision::Stop);
        assert!(matches!(
            run.output,
            Err(DiscoveryOauthServerResolveError::Redirect { code: 307, .. })
        ));

        let body = br#"{"issuer": "https://as.example.com"}"#;
        let replies = vec![
            redirect(),
            decide(HttpRedirectDecision::FollowWithoutAuth),
            ok(body),
        ];
        let run = script(discovery_oauth_server_resolve(IO, &url, &issuer), replies);
        assert!(run.output.is_ok());
        assert_eq!(run.requests()[1].url.as_str(), location);

        let cleartext = send_with(301, &[("Location", "http://as.example.com/metadata")]);
        let run = script(
            discovery_oauth_server_resolve(IO, &url, &issuer),
            vec![cleartext],
        );
        assert!(run.decides().is_empty());
        assert!(matches!(
            run.output,
            Err(DiscoveryOauthServerResolveError::Redirect { code: 301, .. })
        ));
    }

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
    fn the_debug_of_the_metadata_redacts_its_urls() {
        let body = br#"{"issuer":"https://id.example.com","token_endpoint":"https://id.example.com/token?k=s3cr3t","jwks_uri":"https://id.example.com/jwks?k=s3cr3t"}"#;
        let metadata: DiscoveryOauthServerMetadata = serde_json::from_slice(body).unwrap();

        let shown = alloc::format!("{metadata:?}");
        assert!(!shown.contains("s3cr3t"), "{shown}");
        assert!(shown.contains("id.example.com/token"), "{shown}");
    }
}
