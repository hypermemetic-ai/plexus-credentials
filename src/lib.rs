//! Credential kinds: each verifies one sort of credential a client presents
//! and answers the principal it proves, or a refusal with a reason.
//!
//! A kind does nothing else. It keeps no session, sets no cookie and serves
//! no route: the application decides what a principal may do and for how
//! long. The whole surface is one trait, [`Kind`].
//!
//! | feature | kind | presented | principal |
//! | --- | --- | --- | --- |
//! | `key` | [`key::Key`] | an agent's Ed25519 proof naming the socket's address | `key:<hex>` |
//! | `oidc` | [`oidc::Oidc`] | an RS256 token of an OIDC issuer (generic, Auth0, WorkOS) | `oidc:<provider>/<sub>` |
//! | `idp` | [`idp::Idp`] | a plexus-idp token | `idp:<uuid>` |
//! | `nostr` | [`nostr::Nostr`] | a NIP-98 event | `nostr:<hex>` |
//!
//! No feature is on unless named, and a build with one holds none of
//! another's dependencies.
//!
//! # Trying several kinds
//!
//! A credential arrives as one string (a bearer value, a cookie's value).
//! Each kind first decides whether the value is its sort at all; one that is
//! not answers [`Reason::NotThisKind`], and the caller tries the next. Any
//! other reason is the answer: the credential was this kind's and is refused.
//!
//! ```
//! use plexus_credentials::{Kind, Reason, Refused};
//!
//! async fn principal(kinds: &[Box<dyn Kind>], credential: &str, at: i64) -> Result<String, Refused> {
//!     for kind in kinds {
//!         match kind.verify(credential, at).await {
//!             Err(r) if r.reason == Reason::NotThisKind => continue,
//!             answer => return answer,
//!         }
//!     }
//!     Err(Refused::new(Reason::NotThisKind, "no kind takes this credential"))
//! }
//! ```
//!
//! # What a kind cannot know by itself
//!
//! Three things are the application's to set up, and each kind's own docs
//! say how:
//!
//! - **Once means once per record.** A key proof and a NIP-98 event are
//!   good one time, and the record of those already accepted is in the
//!   kind's memory unless the application gives it one ([`replay::Record`])
//!   that its instances and replicas share and a restart keeps.
//! - **A provider name is one issuer.** `oidc::Oidc::distinct` and
//!   `idp::Idp::distinct` refuse two issuers that would share principals,
//!   among the kinds they are shown.
//! - **An address is one server.** A key proof or an event names where it
//!   is for; a loopback address names every server configured with it.
//!
//! # Adding a kind
//!
//! A kind is a module behind a feature of its own: a type that implements
//! [`Kind`], one `mod` line here and one feature in the manifest. No other
//! kind's file changes.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

#[cfg(feature = "idp")]
pub mod idp;
#[cfg(feature = "key")]
pub mod key;
#[cfg(feature = "nostr")]
pub mod nostr;
#[cfg(feature = "oidc")]
pub mod oidc;
pub mod replay;
#[cfg(any(feature = "oidc", feature = "idp"))]
pub mod rs256;

/// The answer a [`Kind`] is working on: the principal, or the refusal.
pub type Verifying<'a> = Pin<Box<dyn Future<Output = Result<String, Refused>> + Send + 'a>>;

/// One sort of credential.
pub trait Kind: Send + Sync {
    /// The kind's name, for a log line: `key`, `nostr`, or an OIDC
    /// provider's name.
    fn name(&self) -> &str;

    /// Verify `credential` as presented (a bearer value, with no `Bearer `
    /// before it) at the time `at`, in seconds since the epoch, and answer
    /// the principal it proves.
    ///
    /// The time is the caller's to say; a kind reads no clock for what a
    /// credential claims about time.
    fn verify<'a>(&'a self, credential: &'a str, at: i64) -> Verifying<'a>;
}

/// Why a credential was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Reason {
    /// The value is not this kind's sort of credential. Another kind may
    /// take it.
    NotThisKind,
    /// It is this kind's, and is not well formed.
    Malformed,
    /// Its signature does not verify.
    Signature,
    /// It names a signing key its issuer does not publish.
    UnknownKey,
    /// It was issued by somebody other than the issuer it was checked with.
    WrongIssuer,
    /// It was made for another audience: another socket's address, another
    /// service's URL, another client.
    WrongAudience,
    /// It is past its time.
    Expired,
    /// Its time has not come: it is dated ahead of the clock.
    NotYetValid,
    /// It was accepted once already.
    Replayed,
    /// The kind could not reach what it verifies against (an issuer's
    /// keys). Not a verdict on the credential.
    Unavailable,
}

impl Reason {
    /// The reason as one word, for a log or a response.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotThisKind => "not_this_kind",
            Self::Malformed => "malformed",
            Self::Signature => "signature",
            Self::UnknownKey => "unknown_key",
            Self::WrongIssuer => "wrong_issuer",
            Self::WrongAudience => "wrong_audience",
            Self::Expired => "expired",
            Self::NotYetValid => "not_yet_valid",
            Self::Replayed => "replayed",
            Self::Unavailable => "unavailable",
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A refusal: the reason, and what exactly was wrong in words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// Which rule refused it.
    pub reason: Reason,
    /// What was wrong, for whoever reads the log. Tell a client the reason
    /// at most.
    pub detail: String,
}

impl Refused {
    /// A refusal for `reason`, saying `detail`.
    pub fn new(reason: Reason, detail: impl Into<String>) -> Self {
        Self { reason, detail: detail.into() }
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.reason, self.detail)
    }
}

impl std::error::Error for Refused {}

/// A kind's configuration that cannot be used, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadConfig(pub String);

impl fmt::Display for BadConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BadConfig {}
