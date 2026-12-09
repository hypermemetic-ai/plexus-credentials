//! A nostr key: a NIP-98 event (kind 27235) that names this service.
//!
//! The credential is the event's JSON in base64 (standard or URL-safe),
//! with or without `Nostr ` before it. The principal is `nostr:<hex>`, the
//! event's public key in 64 lowercase hex characters.
//!
//! An event is accepted when its `u` tag is one of the URLs the kind was
//! given, its `method` tag is the kind's method (GET unless said, in any
//! case), `created_at` is no more than 60 s behind the time and 30 s ahead
//! of it, its id and signature verify, and it has not been accepted before.
//!
//! A request's body is bound by NIP-98's `payload` tag only through
//! [`Nostr::verify_request`], which is given the body. [`Kind::verify`] sees
//! no body and checks no `payload` tag: at a WebSocket upgrade there is none.
//!
//! # An event is good once, as far as its record reaches
//!
//! An event that verifies is written down in a [`Record`] by its id, for
//! [`REPLAY_KEEP`], and one already there is refused as
//! [`Reason::Replayed`]. Unless given another, a kind keeps a record of its
//! own in memory, and that is as far as "once" reaches: a second `Nostr`
//! for the same URL, a second replica behind it, or the process started
//! again each accept the same event once more while it is inside its
//! window. An application that runs more than one of any of those gives
//! them one record with [`Nostr::recorded_in`]; [`crate::replay`] says how
//! one is written.
//!
//! The record forgets by its own clock, never by the time passed to
//! [`Kind::verify`]: a time that steps back does not bring a used event
//! back. An event is kept 30 s longer than the longest it can stay inside
//! its window.
//!
//! # A loopback URL names every service configured with it
//!
//! `u` is all that says which service an event is for. A loopback URL
//! (`ws://127.0.0.1:4803/`) is that port on whatever machine the event is
//! presented to, so every service configured with it accepts an event made
//! for any other. Configure the URL clients reach the service at from
//! elsewhere, and a loopback URL only for a service that listens on
//! loopback alone, on a port of its own.

use std::sync::Arc;
use std::time::Duration;

use ::nostr::event::{Event, Kind as EventKind};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use sha2::Digest;
use url::Url;

use crate::replay::{Memory, Record};
use crate::{BadConfig, Kind, Proved, Proving, Reason, Refused, Verifying};

/// How far behind the time an event's `created_at` may be, in seconds.
pub const WINDOW_PAST_SECS: i64 = 60;

/// How far ahead of the time an event's `created_at` may be, in seconds.
pub const WINDOW_FUTURE_SECS: i64 = 30;

/// How long an accepted event is kept in the record: the longest an event
/// can stay inside its window after it is accepted, and 30 s more for a
/// caller's clock that steps back.
pub const REPLAY_KEEP: Duration = Duration::from_secs((WINDOW_PAST_SECS + WINDOW_FUTURE_SECS + 30) as u64);

/// The kind: NIP-98 events for the URLs it was given.
pub struct Nostr {
    urls: Vec<Url>,
    method: String,
    /// Where events already accepted are written down.
    record: Arc<dyn Record>,
}

impl std::fmt::Debug for Nostr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Nostr").field("urls", &self.urls).field("method", &self.method).finish()
    }
}

/// The NIP-98 event a value carries, when it carries one.
fn event_of(value: &str) -> Option<Event> {
    let encoded = value.trim();
    let encoded = encoded.strip_prefix("Nostr ").unwrap_or(encoded);
    let json = [&STANDARD, &URL_SAFE, &URL_SAFE_NO_PAD].iter().find_map(|e| e.decode(encoded).ok())?;
    let event = Event::from_json(&json).ok()?;
    (event.kind == EventKind::HttpAuth).then_some(event)
}

impl Nostr {
    /// Events whose `u` is one of `urls`: the URLs this service is reached
    /// at.
    ///
    /// Events already accepted are recorded in this value's own memory
    /// ([`crate::replay::DEFAULT_CAPACITY`] of them at most; past that one more
    /// is refused as [`Reason::Unavailable`]),
    /// until [`Nostr::recorded_in`] names another record.
    pub fn new<I, S>(urls: I) -> Result<Self, BadConfig>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let urls = urls
            .into_iter()
            .map(|u| Url::parse(u.as_ref()).map_err(|_| BadConfig(format!("service URL `{}` does not parse", u.as_ref()))))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { urls, method: "GET".into(), record: Arc::new(Memory::new()) })
    }

    /// The same kind, writing the events it accepts down in `record` and
    /// refusing one already there, whoever wrote it. Give every `Nostr`
    /// that answers for a URL the same record, and an event is good once
    /// among them.
    pub fn recorded_in(mut self, record: Arc<dyn Record>) -> Self {
        self.record = record;
        self
    }

    /// The same kind, for events that name `method` (in any case) and not
    /// GET, as an endpoint that is POSTed to wants.
    pub fn for_method(mut self, method: &str) -> Self {
        self.method = method.to_ascii_uppercase();
        self
    }

    /// Verify a request whose body is known: as [`Kind::verify`], and the
    /// event's `payload` tag must be the SHA-256 of `body` in hex. A body
    /// that is not empty needs the tag; an empty one admits an event
    /// without it. The answer is a future, as [`Kind::verify`]'s is: the
    /// record of used events may be a store that has to be asked.
    pub fn verify_request<'a>(&'a self, credential: &'a str, body: &'a [u8], at: i64) -> Verifying<'a> {
        let proving = self.prove_request(credential, body, at);
        Box::pin(async move { Ok(proving.await?.principal) })
    }

    /// As [`Nostr::verify_request`], answering when the event ends beside
    /// the principal, as [`Kind::prove`] does.
    pub fn prove_request<'a>(&'a self, credential: &'a str, body: &'a [u8], at: i64) -> Proving<'a> {
        self.recorded(self.check(credential, Some(body), at))
    }

    /// The answer for an event already checked: its principal and the end
    /// of its window, when the record says this is the first time.
    fn recorded<'a>(&'a self, checked: Result<Event, Refused>) -> Proving<'a> {
        Box::pin(async move {
            let event = checked?;
            let mut id = b"nostr:".to_vec();
            id.extend_from_slice(event.id.as_bytes());
            let created = i64::try_from(event.created_at.as_secs()).unwrap_or(i64::MAX);
            match self.record.first(&id, REPLAY_KEEP).await {
                Ok(true) => Ok(Proved::until(format!("nostr:{}", event.pubkey.to_hex()), created.saturating_add(WINDOW_PAST_SECS))),
                Ok(false) => Err(Refused::new(Reason::Replayed, "NIP-98: this event was already used")),
                Err(why) => Err(Refused::new(
                    Reason::Unavailable,
                    format!("NIP-98: the record of used events could not be asked: {why}"),
                )),
            }
        })
    }

    /// Everything an event says, checked; the record is not asked.
    fn check(&self, credential: &str, body: Option<&[u8]>, at: i64) -> Result<Event, Refused> {
        let bad = |why: &str| Refused::new(Reason::Malformed, format!("NIP-98: {why}"));

        let Some(event) = event_of(credential) else {
            return Err(Refused::new(Reason::NotThisKind, "not a NIP-98 event"));
        };
        let tag = |name: &str| {
            event.tags.iter().find_map(|t| match t.as_slice() {
                [n, v, ..] if n == name => Some(v.clone()),
                _ => None,
            })
        };

        let u = tag("u").and_then(|u| Url::parse(&u).ok());
        if !u.as_ref().is_some_and(|u| self.urls.contains(u)) {
            return Err(Refused::new(Reason::WrongAudience, "NIP-98: `u` is not this service"));
        }
        if !tag("method").is_some_and(|m| m.eq_ignore_ascii_case(&self.method)) {
            return Err(bad(&format!("`method` is not {}", self.method)));
        }
        let created = i64::try_from(event.created_at.as_secs()).unwrap_or(i64::MAX);
        if created.saturating_add(WINDOW_PAST_SECS) < at {
            return Err(Refused::new(
                Reason::Expired,
                format!("NIP-98: the event is more than {WINDOW_PAST_SECS} s old"),
            ));
        }
        if created > at.saturating_add(WINDOW_FUTURE_SECS) {
            return Err(Refused::new(
                Reason::NotYetValid,
                format!("NIP-98: the event is dated more than {WINDOW_FUTURE_SECS} s ahead"),
            ));
        }
        event.verify().map_err(|_| Refused::new(Reason::Signature, "NIP-98: the event's id or signature does not verify"))?;
        if let Some(body) = body {
            let want: String = sha2::Sha256::digest(body).iter().map(|b| format!("{b:02x}")).collect();
            match tag("payload") {
                Some(p) if p.eq_ignore_ascii_case(&want) => {}
                Some(_) => return Err(bad("`payload` is not this body's hash")),
                None if body.is_empty() => {}
                None => return Err(bad("a body needs a `payload` tag")),
            }
        }

        Ok(event)
    }
}

impl Kind for Nostr {
    fn name(&self) -> &str {
        "nostr"
    }

    fn verify<'a>(&'a self, credential: &'a str, at: i64) -> Verifying<'a> {
        let proving = self.prove(credential, at);
        Box::pin(async move { Ok(proving.await?.principal) })
    }

    /// The principal, and the end of the event's window: its `created_at`
    /// and [`WINDOW_PAST_SECS`].
    fn prove<'a>(&'a self, credential: &'a str, at: i64) -> Proving<'a> {
        self.recorded(self.check(credential, None, at))
    }
}
