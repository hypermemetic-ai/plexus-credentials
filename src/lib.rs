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
//! One feature is not a [`Kind`]: `passkey` (the `passkey` module) checks a
//! passkey's registration and assertions, a round trip a route or a machine
//! drives rather than one string presented. Its refusals are [`Refused`]
//! too.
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
//! Four things are the application's to set up, and each kind's own docs
//! say how:
//!
//! - **A principal is not a lifetime.** [`Kind::verify`] answers who; it
//!   does not say for how long. [`Kind::prove`] answers that too
//!   ([`Proved::ends`]), and a session minted from a credential ends no
//!   later than the credential does.
//! - **Once means once per record.** A key proof and a NIP-98 event are
//!   good one time, and the record of those already accepted is in the
//!   kind's memory unless the application gives it one ([`replay::Record`])
//!   that its instances and replicas share and a restart keeps. The record
//!   in memory is bounded, and refuses past its cap.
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
#[cfg(feature = "passkey")]
pub mod passkey;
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

    /// Verify `credential` as [`Kind::verify`] does, and answer when it
    /// ends beside the principal: see [`Proved`].
    ///
    /// This is the one to ask before minting anything that outlives the
    /// call (a session): nothing made from a credential should stand after
    /// the credential itself would be refused. A credential is presented
    /// to one of the two, never both: one that is good once ([`replay`]) is
    /// used up by either.
    ///
    /// A kind that says nothing of an end need not write this: unless it
    /// does, the answer is [`Kind::verify`]'s principal with no end. A kind
    /// that writes it writes [`Kind::verify`] as this answer's principal.
    fn prove<'a>(&'a self, credential: &'a str, at: i64) -> Proving<'a> {
        let verifying = self.verify(credential, at);
        Box::pin(async move { Ok(Proved::new(verifying.await?)) })
    }
}

/// The answer [`Kind::prove`] is working on: what was proved, or the
/// refusal.
pub type Proving<'a> = Pin<Box<dyn Future<Output = Result<Proved, Refused>> + Send + 'a>>;

/// What a credential proved: who presented it, and when it ends.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Proved {
    /// The principal, as [`Kind::verify`] answers it.
    pub principal: String,
    /// The last second, since the epoch, at which this credential would
    /// still have verified: a token's `exp`, the end of a key proof's or a
    /// NIP-98 event's window. Never before the `at` it was verified at.
    ///
    /// It is a ceiling and not a lifetime. Whatever is minted from the
    /// credential ends at the earlier of this and the application's own
    /// limit: an issuer may sign a token good for years, and `i64::MAX` is
    /// a value this can hold. `None` is a kind that does not say, which is
    /// no promise that the credential lasts: the application's own limit
    /// is then the only one.
    pub ends: Option<i64>,
}

impl Proved {
    /// `principal`, proved by a credential whose kind says nothing of an
    /// end.
    pub fn new(principal: impl Into<String>) -> Self {
        Self { principal: principal.into(), ends: None }
    }

    /// `principal`, proved by a credential that ends at `ends`, in seconds
    /// since the epoch.
    pub fn until(principal: impl Into<String>, ends: i64) -> Self {
        Self { principal: principal.into(), ends: Some(ends) }
    }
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
    /// A passkey's: the challenge signed is not the one its purpose and
    /// statement make.
    Challenge,
    /// A passkey's: the user was not present, or not verified.
    Unverified,
    /// A passkey's: the authenticator is not one the verifier's policy
    /// admits, or not as it was enrolled.
    NotAdmitted,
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
            Self::Challenge => "challenge",
            Self::Unverified => "unverified",
            Self::NotAdmitted => "not_admitted",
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
