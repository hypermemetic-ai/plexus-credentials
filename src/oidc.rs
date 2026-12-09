//! An OIDC issuer's RS256 token: generic, and Auth0 and WorkOS as
//! configurations of it.
//!
//! The principal is `oidc:<provider>/<sub>`. `<provider>` is the name the
//! kind was configured with (`auth0`, `workos`, any other), never the
//! issuer's URL, so an issuer may move without its people becoming somebody
//! else. `<sub>` is the token's subject as the issuer wrote it, with `:`,
//! `%`, quotes, backslashes and anything not printable ASCII
//! percent-encoded: `auth0|64f1ab` stays `auth0|64f1ab`.
//!
//! How a token is verified is [`crate::rs256`]'s to say.

use crate::rs256::{AudienceClaim, Issuer, encoded_subject};
use crate::{BadConfig, Kind, Reason, Refused, Verifying};

/// WorkOS's API, the base of its per-client issuers.
pub const WORKOS_API: &str = "https://api.workos.com";

/// Whether `name` is a provider's name: 1–32 of `a-z`, `0-9` and `-`.
pub fn valid_provider(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The kind: one OIDC issuer's tokens, under a provider's name.
#[derive(Debug)]
pub struct Oidc {
    provider: String,
    issuer: Issuer,
}

impl Oidc {
    /// Any OIDC issuer, named `provider` in its principals, for tokens whose
    /// `aud` names `audience`.
    pub fn generic(provider: &str, issuer: &str, audience: &str) -> Result<Self, BadConfig> {
        Self::over(provider, Issuer::new(issuer, audience)?)
    }

    /// An Auth0 tenant at `domain` (`https://acme.auth0.com/`), for tokens
    /// minted for `audience` (the API's identifier): `oidc:auth0/<sub>`.
    pub fn auth0(domain: &str, audience: &str) -> Result<Self, BadConfig> {
        Self::generic("auth0", domain, audience)
    }

    /// One WorkOS environment's client (`client_01…`): `oidc:workos/<user id>`.
    ///
    /// The issuer is `<base>/user_management/<client_id>`, with `base`
    /// [`WORKOS_API`] unless given. WorkOS's access tokens carry no `aud`,
    /// so the audience is the client id, read from `client_id`: a token for
    /// another client of the same account is refused.
    pub fn workos(client_id: &str, base: Option<&str>) -> Result<Self, BadConfig> {
        Self::over("workos", Self::workos_issuer(client_id, base)?)
    }

    /// The issuer [`Oidc::workos`] verifies with, for a caller that gives it
    /// a fetcher of its own before [`Oidc::over`].
    pub fn workos_issuer(client_id: &str, base: Option<&str>) -> Result<Issuer, BadConfig> {
        let base = base.unwrap_or(WORKOS_API).trim_end_matches('/');
        let issuer = format!("{base}/user_management/{client_id}");
        Ok(Issuer::new(&issuer, client_id)?.audience_in(AudienceClaim::ClientId))
    }

    /// The kind over an issuer already configured, named `provider`.
    pub fn over(provider: &str, issuer: Issuer) -> Result<Self, BadConfig> {
        if !valid_provider(provider) {
            return Err(BadConfig(format!("provider name `{provider}` must be 1-32 of a-z, 0-9 and -")));
        }
        Ok(Self { provider: provider.to_string(), issuer })
    }

    /// The issuer it verifies with.
    pub fn issuer(&self) -> &Issuer {
        &self.issuer
    }
}

impl Kind for Oidc {
    fn name(&self) -> &str {
        &self.provider
    }

    fn verify<'a>(&'a self, credential: &'a str, at: i64) -> Verifying<'a> {
        Box::pin(async move {
            let verified = self.issuer.verify(credential, at).await?;
            if verified.subject.is_empty() {
                return Err(Refused::new(Reason::Malformed, "token: `sub` is empty"));
            }
            Ok(format!("oidc:{}/{}", self.provider, encoded_subject(&verified.subject)))
        })
    }
}
