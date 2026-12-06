//! # OAuth 2.0 Protected Resource Metadata (RFC 9728)
//!
//! [`discovery_oauth_resource_resolve`] GETs a protected resource's
//! well-known metadata document (or the URL a 401 pointed at, see
//! [`challenge_resource_metadata`]) and parses it into
//! [`DiscoveryOauthResourceMetadata`], whose `authorization_servers`
//! point at the RFC 8414 metadata that can issue tokens for the
//! resource. It is the structured follow-up to the `WWW-Authenticate`
//! scheme probe.
//!
//! Refs: <https://datatracker.ietf.org/doc/html/rfc9728>

use core::{error::Error, fmt};

use alloc::{string::String, vec::Vec};

use io_free::io::Io;
use io_http::{
    coroutine::HttpSendError, rfc3986::redact::HttpUrlLog, rfc9110::challenge::HttpChallenge,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    coroutine::DiscoveryHttpIo,
    rfc8414::{MetadataGetError, insert_well_known, metadata_get, url_log},
};

/// The metadata describing a protected resource's configuration,
/// pointing clients at the authorization servers that can issue
/// tokens for it.
///
/// Its [`Debug`](fmt::Debug) shows the URLs through io-http's
/// [`HttpUrlLog`].
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc9728#section-2>
#[derive(Clone, Serialize, Deserialize)]
pub struct DiscoveryOauthResourceMetadata {
    /// The resource's identifier.
    pub resource: Url,

    /// Issuer identifiers of the authorization servers that can be
    /// used with this resource; each resolves to its RFC 8414
    /// metadata.
    #[serde(default)]
    pub authorization_servers: Vec<Url>,

    /// URL of the resource's JWK Set document (RFC 7517).
    pub jwks_uri: Option<Url>,

    /// The scope values used in authorization requests to access this
    /// resource.
    #[serde(default)]
    pub scopes_supported: Vec<String>,

    /// The bearer token presentation methods this resource supports
    /// (`header`, `body`, `query`; RFC 6750).
    #[serde(default)]
    pub bearer_methods_supported: Vec<String>,

    /// Human-readable name of the resource.
    pub resource_name: Option<String>,

    /// URL of the resource's developer documentation.
    pub resource_documentation: Option<Url>,

    /// URL of the resource's usage policy.
    pub resource_policy_uri: Option<Url>,

    /// URL of the resource's terms of service.
    pub resource_tos_uri: Option<Url>,
}

impl fmt::Debug for DiscoveryOauthResourceMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let url = url_log;
        let servers: Vec<_> = self
            .authorization_servers
            .iter()
            .map(|url| HttpUrlLog(url.as_str()))
            .collect();

        f.debug_struct("DiscoveryOauthResourceMetadata")
            .field("resource", &HttpUrlLog(self.resource.as_str()))
            .field("authorization_servers", &servers)
            .field("jwks_uri", &url(&self.jwks_uri))
            .field("scopes_supported", &self.scopes_supported)
            .field("bearer_methods_supported", &self.bearer_methods_supported)
            .field("resource_name", &self.resource_name)
            .field("resource_documentation", &url(&self.resource_documentation))
            .field("resource_policy_uri", &url(&self.resource_policy_uri))
            .field("resource_tos_uri", &url(&self.resource_tos_uri))
            .finish()
    }
}

impl DiscoveryOauthResourceMetadata {
    /// Builds the metadata's well-known URL for a resource, inserting
    /// the well-known path between host and resource path components
    /// (the same transformation rule as RFC 8414 §3.1).
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc9728#section-3.1>
    pub fn well_known_url(resource: &Url) -> Url {
        insert_well_known(resource, "/.well-known/oauth-protected-resource")
    }
}

/// Deserializes resource metadata from JSON bytes.
impl TryFrom<&[u8]> for DiscoveryOauthResourceMetadata {
    type Error = serde_json::Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        serde_json::from_slice(bytes)
    }
}

/// Extracts the `resource_metadata` parameter of a `WWW-Authenticate`
/// header value (parsed by io-http's rfc9110 challenge module): the
/// URL a protected resource points its 401s at, so a client discovers
/// the metadata without knowing the well-known rule.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc9728#section-5.1>
pub fn challenge_resource_metadata(value: &str) -> Option<Url> {
    HttpChallenge::parse_all(value)
        .iter()
        .find_map(|challenge| challenge.param("resource_metadata"))
        .and_then(|url| Url::parse(url).ok())
}

/// Errors emitted by [`discovery_oauth_resource_resolve`].
///
/// Its [`Display`](fmt::Display) and [`Debug`](fmt::Debug) show the
/// URLs through io-http's [`HttpUrlLog`].
pub enum DiscoveryOauthResourceResolveError {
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
    /// The metadata names this resource, not the one asked.
    Resource(Url),
    /// The metadata URL, the resource or a server it names is not
    /// `https`.
    NotHttps(Url),
}

impl fmt::Display for DiscoveryOauthResourceResolveError {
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
            Self::Status { code } => {
                write!(f, "Unexpected status {code} fetching resource metadata")
            }
            Self::Resource(url) => {
                write!(
                    f,
                    "Resource metadata names another resource {}",
                    HttpUrlLog(url.as_str())
                )
            }
            Self::NotHttps(url) => {
                write!(
                    f,
                    "Resource metadata URL {} is not https",
                    HttpUrlLog(url.as_str())
                )
            }
        }
    }
}

impl Error for DiscoveryOauthResourceResolveError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SendHttpFetch(err) => Some(err),
            Self::ParseHttpResponse(err) => err.source(),
            _ => None,
        }
    }
}

impl From<HttpSendError> for DiscoveryOauthResourceResolveError {
    fn from(err: HttpSendError) -> Self {
        Self::SendHttpFetch(err)
    }
}

impl From<serde_json::Error> for DiscoveryOauthResourceResolveError {
    fn from(err: serde_json::Error) -> Self {
        Self::ParseHttpResponse(err)
    }
}

impl fmt::Debug for DiscoveryOauthResourceResolveError {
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
            Self::Resource(url) => f
                .debug_tuple("Resource")
                .field(&HttpUrlLog(url.as_str()))
                .finish(),
            Self::NotHttps(url) => f
                .debug_tuple("NotHttps")
                .field(&HttpUrlLog(url.as_str()))
                .finish(),
        }
    }
}

impl From<MetadataGetError> for DiscoveryOauthResourceResolveError {
    fn from(err: MetadataGetError) -> Self {
        match err {
            MetadataGetError::Send(err) => Self::SendHttpFetch(err),
            MetadataGetError::Redirect(url, code) => Self::Redirect { url, code },
            MetadataGetError::Status(code) => Self::Status { code },
        }
    }
}

/// GETs the metadata of `resource` at `url` (from a `WWW-Authenticate`
/// challenge via [`challenge_resource_metadata`], or built with
/// [`DiscoveryOauthResourceMetadata::well_known_url`]) and parses the
/// JSON metadata.
///
/// The document is refused unless it names the resource asked and
/// every URL involved is `https`; a `url` that is not `https` is
/// refused before any request. A redirect asks the host to decide,
/// proposing to stop, and is followed as decided, five times at most,
/// only to `https`.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc9728#section-3.3>
pub async fn discovery_oauth_resource_resolve<V: DiscoveryHttpIo>(
    io: Io<V>,
    url: &Url,
    resource: &Url,
) -> Result<DiscoveryOauthResourceMetadata, DiscoveryOauthResourceResolveError> {
    if url.scheme() != "https" {
        return Err(DiscoveryOauthResourceResolveError::NotHttps(url.clone()));
    }

    let body = metadata_get(io, url).await?;
    let metadata = DiscoveryOauthResourceMetadata::try_from(body.as_slice())?;

    if metadata.resource != *resource {
        return Err(DiscoveryOauthResourceResolveError::Resource(
            metadata.resource,
        ));
    }

    let cleartext = [&metadata.resource]
        .into_iter()
        .chain(&metadata.authorization_servers)
        .chain(&metadata.jwks_uri)
        .find(|url| url.scheme() != "https")
        .cloned();

    if let Some(url) = cleartext {
        return Err(DiscoveryOauthResourceResolveError::NotHttps(url));
    }

    Ok(metadata)
}

#[cfg(test)]
mod tests {
    use url::Url;

    use crate::{
        client::IO,
        rfc9728::{
            DiscoveryOauthResourceMetadata, DiscoveryOauthResourceResolveError,
            challenge_resource_metadata, discovery_oauth_resource_resolve,
        },
        script::*,
    };

    /// Resolves `resource` at its well-known URL, answered with `body`.
    fn resolve(
        resource: &str,
        body: &str,
    ) -> Result<DiscoveryOauthResourceMetadata, DiscoveryOauthResourceResolveError> {
        let resource: Url = resource.parse().unwrap();
        let url = DiscoveryOauthResourceMetadata::well_known_url(&resource);
        let resolve = discovery_oauth_resource_resolve(IO, &url, &resource);

        script(resolve, vec![ok(body.as_bytes())]).output
    }

    #[test]
    fn metadata_is_used_only_when_it_names_the_resource_asked() {
        let body = r#"{
            "resource": "https://api.example.com/jmap/session",
            "authorization_servers": ["https://as.example.com"]
        }"#;

        let metadata = resolve("https://api.example.com/jmap/session", body).unwrap();
        assert_eq!(metadata.authorization_servers.len(), 1);

        let err = resolve("https://jmap.example.org/session", body).unwrap_err();
        assert!(
            matches!(err, DiscoveryOauthResourceResolveError::Resource(_)),
            "{err}"
        );
    }

    #[test]
    fn metadata_naming_a_cleartext_authorization_server_is_refused() {
        let body = r#"{
            "resource": "https://api.example.com/jmap/session",
            "authorization_servers": ["http://as.example.com"]
        }"#;

        let err = resolve("https://api.example.com/jmap/session", body).unwrap_err();
        assert!(
            matches!(err, DiscoveryOauthResourceResolveError::NotHttps(_)),
            "{err}"
        );
    }

    #[test]
    fn well_known_url_inserts_the_resource_path() {
        let resource: Url = "https://api.example.com/jmap/session".parse().unwrap();
        assert_eq!(
            DiscoveryOauthResourceMetadata::well_known_url(&resource).as_str(),
            "https://api.example.com/.well-known/oauth-protected-resource/jmap/session",
        );
    }

    /// The fastmail shape (one Bearer challenge, quoted parameter), then
    /// extra challenges and parameters riding along.
    #[test]
    fn challenge_yields_the_metadata_url() {
        let challenge = r#"Bearer resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/jmap/session""#;
        let url = challenge_resource_metadata(challenge).unwrap();
        assert_eq!(
            url.as_str(),
            "https://api.example.com/.well-known/oauth-protected-resource/jmap/session",
        );

        let challenge = r#"Basic realm="dav", Bearer resource_metadata="https://example.com/meta", error="invalid_token""#;
        let url = challenge_resource_metadata(challenge).unwrap();
        assert_eq!(url.as_str(), "https://example.com/meta");

        assert!(challenge_resource_metadata("Bearer realm=\"x\"").is_none());
        assert!(challenge_resource_metadata("Bearer resource_metadata=").is_none());
    }

    #[test]
    fn the_debug_of_the_metadata_redacts_its_urls() {
        let body = br#"{"resource":"https://dav.example.com/?k=s3cr3t","authorization_servers":["https://id.example.com/?k=s3cr3t"],"resource_tos_uri":"https://dav.example.com/tos?k=s3cr3t"}"#;
        let metadata = DiscoveryOauthResourceMetadata::try_from(&body[..]).unwrap();

        let shown = alloc::format!("{metadata:?}");
        assert!(!shown.contains("s3cr3t"), "{shown}");
        assert!(shown.contains("id.example.com"), "{shown}");
    }
}
