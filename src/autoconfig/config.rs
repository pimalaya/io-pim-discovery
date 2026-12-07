//! # Autoconfig configuration document
//!
//! `serde` representation of the Mozilla [Autoconfiguration] XML
//! configuration document. Containers default to camelCase via
//! `#[serde(rename_all = "camelCase")]`; spec-flavoured names that
//! diverge from camelCase (`oAuth2`, `STARTTLS`, `SSL`,
//! `password-cleartext`, `authURL`, `descr`, …) are accepted on
//! deserialize via `#[serde(alias = "...")]` so XML parsing matches
//! the spec while JSON serialization stays clean camelCase and
//! round-trips JSON cleanly.
//!
//! [Autoconfiguration]: https://wiki.mozilla.org/Thunderbird:Autoconfiguration:ConfigFileFormat

use core::fmt;

use alloc::{string::String, vec::Vec};

use serde::{Deserialize, Serialize};

/// Root `<clientConfig>` document returned by an autoconfig endpoint.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryAutoconfig {
    /// Autoconfig schema version (e.g. `"1.1"`).
    #[serde(alias = "@version")]
    pub version: String,
    /// Email provider settings block (`<emailProvider>`).
    pub email_provider: DiscoveryEmailProvider,
    /// Optional OAuth 2.0 parameters for the provider (`<oAuth2>`).
    #[serde(alias = "oAuth2")]
    pub oauth2: Option<DiscoveryOAuth2Config>,
}

impl fmt::Display for DiscoveryAutoconfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let p = &self.email_provider;

        match (&p.display_name, &p.display_short_name) {
            (Some(n), Some(s)) => writeln!(f, "{n} ({s})")?,
            (Some(n), None) | (None, Some(n)) => writeln!(f, "{n}")?,
            (None, None) => writeln!(f, "{}", p.id)?,
        }

        if !p.domain.is_empty() {
            writeln!(f, "{}", p.domain.join(", "))?;
        }

        if !p.incoming_server.is_empty() {
            writeln!(f, "\nIncoming")?;
            for s in &p.incoming_server {
                writeln!(f, "  {s}")?;
            }
        }

        if !p.outgoing_server.is_empty() {
            writeln!(f, "\nOutgoing")?;
            for s in &p.outgoing_server {
                writeln!(f, "  {s}")?;
            }
        }

        if let Some(o) = &self.oauth2 {
            writeln!(f, "\nOAuth2")?;
            writeln!(f, "{o}")?;
        }

        if !p.documentation.is_empty() {
            writeln!(f, "\nDocumentation")?;
            for d in &p.documentation {
                writeln!(f, "  {d}")?;
            }
        }

        Ok(())
    }
}

/// Email provider descriptor (`<emailProvider>`).
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryEmailProvider {
    /// Unique provider identifier (e.g. `"gmail.com"`).
    #[serde(alias = "@id")]
    pub id: String,
    /// Domain names served by this provider.
    #[serde(default)]
    pub domain: Vec<String>,
    /// Human-readable provider name shown in UI.
    pub display_name: Option<String>,
    /// Abbreviated provider name for compact UI contexts.
    pub display_short_name: Option<String>,
    /// Incoming mail server configurations (IMAP or POP3).
    #[serde(default)]
    pub incoming_server: Vec<DiscoveryServer>,
    /// Outgoing mail server configurations (SMTP).
    #[serde(default)]
    pub outgoing_server: Vec<DiscoveryServer>,
    /// Links to provider setup documentation.
    #[serde(default)]
    pub documentation: Vec<DiscoveryDocumentation>,
}

/// Incoming or outgoing mail server entry (`<incomingServer>` /
/// `<outgoingServer>`).
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryServer {
    /// Protocol spoken by this server (IMAP, POP3, or SMTP).
    #[serde(alias = "@type")]
    pub r#type: DiscoveryServerType,
    /// DNS hostname of the server.
    pub hostname: Option<String>,
    /// TCP port number.
    pub port: Option<u16>,
    /// Transport security layer to use when connecting.
    #[serde(default, deserialize_with = "text_enum::option::deserialize")]
    pub socket_type: Option<DiscoverySecurityType>,
    /// Login username template (may contain `%EMAILADDRESS%` etc.).
    pub username: Option<String>,
    /// Ordered list of accepted authentication mechanisms.
    #[serde(default, deserialize_with = "text_enum::vec::deserialize")]
    pub authentication: Vec<DiscoveryAuthenticationType>,
    /// POP3-specific settings; present only when `type` is `pop3`.
    pub pop3: Option<DiscoveryPop3Config>,
}

impl fmt::Display for DiscoveryServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let type_label = match self.r#type {
            DiscoveryServerType::Imap => "imap",
            DiscoveryServerType::Pop3 => "pop3",
            DiscoveryServerType::Smtp => "smtp",
            DiscoveryServerType::Unknown => "?",
        };
        write!(
            f,
            "{type_label:6}{}",
            self.hostname.as_deref().unwrap_or("?")
        )?;
        if let Some(port) = self.port {
            write!(f, ":{port}")?;
        }
        if let Some(sec) = &self.socket_type {
            let label = match sec {
                DiscoverySecurityType::Plain => "Plain",
                DiscoverySecurityType::Starttls => "STARTTLS",
                DiscoverySecurityType::Tls => "SSL",
                DiscoverySecurityType::Unknown => "?",
            };
            write!(f, " ({label})")?;
        }

        let mut first = true;
        for auth in &self.authentication {
            f.write_str(if first { " " } else { ", " })?;
            first = false;
            f.write_str(match auth {
                DiscoveryAuthenticationType::PasswordCleartext => "password-cleartext",
                DiscoveryAuthenticationType::PasswordEncrypted => "password-encrypted",
                DiscoveryAuthenticationType::Ntlm => "NTLM",
                DiscoveryAuthenticationType::GsApi => "GSSAPI",
                DiscoveryAuthenticationType::ClientIPAddress => "client-IP-address",
                DiscoveryAuthenticationType::TlsClientCert => "TLS-client-cert",
                DiscoveryAuthenticationType::OAuth2 => "OAuth2",
                DiscoveryAuthenticationType::None => "none",
                DiscoveryAuthenticationType::Unknown => "?",
            })?;
        }

        Ok(())
    }
}

/// Mail protocol used by a server entry.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DiscoveryServerType {
    /// Post Office Protocol version 3.
    Pop3,
    /// Internet Message Access Protocol.
    Imap,
    /// Simple Mail Transfer Protocol.
    Smtp,
    /// A protocol this library does not know.
    #[serde(other)]
    Unknown,
}

/// Transport security layer applied to a server connection.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DiscoverySecurityType {
    /// Unencrypted connection.
    Plain,
    /// Upgrade to TLS via the STARTTLS command after connecting.
    #[serde(alias = "STARTTLS")]
    Starttls,
    /// Implicit TLS from the first byte (TLS/SSL wrapper).
    #[serde(alias = "SSL")]
    Tls,
    /// A security layer this library does not know.
    #[serde(other)]
    Unknown,
}

/// Authentication mechanism supported by a server.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DiscoveryAuthenticationType {
    /// Plain-text password sent in the clear (PLAIN/LOGIN).
    #[serde(alias = "password-cleartext", alias = "plain")]
    PasswordCleartext,
    /// Password transmitted in an encrypted form (CRAM-MD5 etc.).
    #[serde(alias = "password-encrypted", alias = "secure")]
    PasswordEncrypted,
    /// Microsoft NTLM challenge-response authentication.
    #[serde(alias = "NTLM")]
    Ntlm,
    /// Kerberos/GSSAPI authentication.
    #[serde(alias = "GSSAPI", alias = "GSAPI")]
    GsApi,
    /// Server authenticates the client by its IP address; no
    /// credentials required.
    #[serde(alias = "client-IP-address")]
    ClientIPAddress,
    /// Mutual authentication via a TLS client certificate.
    #[serde(alias = "TLS-client-cert")]
    TlsClientCert,
    /// Bearer-token authentication via OAuth 2.0.
    #[serde(alias = "OAuth2")]
    OAuth2,
    /// No authentication required.
    None,
    /// A mechanism this library does not know.
    #[serde(other)]
    Unknown,
}

/// POP3-specific server options (`<pop3>`).
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryPop3Config {
    /// Whether retrieved messages are kept on the server.
    pub leave_messages_on_server: Option<bool>,
    /// Whether new-mail notifications (biff) trigger a download.
    pub download_on_biff: Option<bool>,
    /// How many days messages are retained on the server before
    /// deletion.
    pub days_to_leave_messages_on_server: Option<u64>,
    /// Periodic polling interval for new mail.
    pub check_interval: Option<DiscoveryCheckInterval>,
}

/// Mail-check polling interval (`<checkInterval>`).
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryCheckInterval {
    /// Polling frequency in minutes.
    #[serde(alias = "@minutes")]
    pub minutes: Option<u64>,
}

/// Link to provider setup documentation (`<documentation>`).
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryDocumentation {
    /// URL of the documentation page.
    #[serde(alias = "@url")]
    pub url: String,
    /// Per-language descriptions of the linked page.
    #[serde(default, alias = "descr")]
    pub descriptions: Vec<DiscoveryDescription>,
}

impl fmt::Display for DiscoveryDocumentation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.descriptions.first() {
            Some(DiscoveryDescription {
                lang: Some(lang),
                text,
            }) => write!(f, "{} ({lang}: {text})", self.url),
            Some(DiscoveryDescription { lang: None, text }) => write!(f, "{} {text}", self.url),
            None => write!(f, "{}", self.url),
        }
    }
}

/// Localised text description of a documentation link (`<descr>`).
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryDescription {
    /// BCP 47 language tag (e.g. `"en"`, `"fr"`).
    #[serde(alias = "@lang")]
    pub lang: Option<String>,
    /// Human-readable description text in the given language.
    #[serde(alias = "#text")]
    pub text: String,
}

/// OAuth 2.0 parameters for the provider (`<oAuth2>`).
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryOAuth2Config {
    /// OAuth 2.0 issuer identifier (typically the provider's domain).
    pub issuer: String,
    /// Space-separated list of OAuth 2.0 scopes to request.
    pub scope: String,
    /// Authorization endpoint URL.
    #[serde(alias = "authURL")]
    pub auth_url: String,
    /// Token endpoint URL.
    #[serde(alias = "tokenURL")]
    pub token_url: String,
}

impl fmt::Display for DiscoveryOAuth2Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "  {:11}{}", "Issuer", self.issuer)?;
        writeln!(f, "  {:11}{}", "Scope", self.scope)?;
        writeln!(f, "  {:11}{}", "Auth URL", self.auth_url)?;
        writeln!(f, "  {:11}{}", "Token URL", self.token_url)
    }
}

// HACK: serde-xml-rs 0.8 wraps the text content of a leaf element in
// a `#text` field. Unit enums deserialized from `<el>VARIANT</el>`
// need a wrapper that unwraps that field before passing the variant
// name to serde. These helpers are deserialize-only so JSON
// serialization stays clean (`"socketType": "tls"` instead of
// `{"#text": "tls"}`).
mod text_enum {
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Text<T> {
        #[serde(rename = "#text")]
        text: T,
    }

    pub mod option {
        use serde::{Deserialize, Deserializer};

        use crate::autoconfig::config::text_enum::Text;

        pub fn deserialize<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
        where
            D: Deserializer<'de>,
            T: Deserialize<'de>,
        {
            Text::<T>::deserialize(deserializer).map(|t| Some(t.text))
        }
    }

    pub mod vec {
        use alloc::vec::Vec;

        use serde::{Deserialize, Deserializer};

        use crate::autoconfig::config::text_enum::Text;

        pub fn deserialize<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
        where
            D: Deserializer<'de>,
            T: Deserialize<'de>,
        {
            Vec::<Text<T>>::deserialize(deserializer)
                .map(|v| v.into_iter().map(|t| t.text).collect())
        }
    }
}
