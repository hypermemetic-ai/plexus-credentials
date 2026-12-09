//! A plexus-idp token.
//!
//! plexus-idp mints RS256 tokens whose subject is the user's UUID, so the
//! principal is `idp:<uuid>`: the same one plexus-idp's own paths name. The
//! UUID is in its one canonical form, lowercase and hyphenated; a subject in
//! any other form is refused, so that one person has one principal.
//!
//! How a token is verified is [`crate::rs256`]'s to say.
//!
//! The principal names no issuer: an application trusts one plexus-idp.
//! [`Idp::distinct`] refuses two, where it is shown both.

use crate::rs256::Issuer;
use crate::{BadConfig, Kind, Proved, Proving, Reason, Refused, Verifying};

/// Whether `s` is a UUID as plexus-idp writes one:
/// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, lowercase hex.
pub fn canonical_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

/// The kind: one plexus-idp's tokens.
#[derive(Debug)]
pub struct Idp {
    issuer: Issuer,
}

impl Idp {
    /// plexus-idp at `issuer`, for tokens minted for `audience`.
    pub fn new(issuer: &str, audience: &str) -> Result<Self, BadConfig> {
        Ok(Self::over(Issuer::new(issuer, audience)?))
    }

    /// The kind over an issuer already configured.
    pub fn over(issuer: Issuer) -> Self {
        Self { issuer }
    }

    /// Whether `kinds`, the plexus-idp kinds an application is about to
    /// verify with, are all one issuer's. An `idp:<uuid>` principal names
    /// no issuer, so a second plexus-idp could mint the UUID of anybody at
    /// the first: two issuers are refused, naming both. One issuer twice
    /// (for two audiences) passes.
    ///
    /// Only the kinds passed are seen: not one built elsewhere, in another
    /// process or replica, nor an issuer the application trusted before
    /// and whose principals it still holds.
    pub fn distinct<'a>(kinds: impl IntoIterator<Item = &'a Idp>) -> Result<(), BadConfig> {
        let mut first: Option<&Idp> = None;
        for kind in kinds {
            match first {
                Some(other) if other.issuer.name() != kind.issuer.name() => {
                    return Err(BadConfig(format!(
                        "two plexus-idp issuers, {} and {}: an `idp:` principal names no issuer, so each could mint the other's people",
                        other.issuer.name(),
                        kind.issuer.name(),
                    )));
                }
                Some(_) => {}
                None => first = Some(kind),
            }
        }
        Ok(())
    }

    /// The issuer it verifies with.
    pub fn issuer(&self) -> &Issuer {
        &self.issuer
    }
}

impl Kind for Idp {
    fn name(&self) -> &str {
        "plexus-idp"
    }

    fn verify<'a>(&'a self, credential: &'a str, at: i64) -> Verifying<'a> {
        let proving = self.prove(credential, at);
        Box::pin(async move { Ok(proving.await?.principal) })
    }

    /// The principal, and the token's `exp`.
    fn prove<'a>(&'a self, credential: &'a str, at: i64) -> Proving<'a> {
        Box::pin(async move {
            let verified = self.issuer.verify(credential, at).await?;
            if !canonical_uuid(&verified.subject) {
                return Err(Refused::new(Reason::Malformed, "token: `sub` is not a UUID in its canonical form"));
            }
            Ok(Proved::until(format!("idp:{}", verified.subject), verified.expires))
        })
    }
}
