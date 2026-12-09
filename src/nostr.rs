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
//! The record of events already accepted is this value's memory: one process
//! refuses an event twice; two processes behind one URL would each accept it
//! once.

use std::collections::HashMap;
use std::sync::Mutex;

use ::nostr::event::{Event, Kind as EventKind};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use sha2::Digest;
use url::Url;

use crate::{BadConfig, Kind, Reason, Refused, Verifying};

/// How far behind the time an event's `created_at` may be, in seconds.
pub const WINDOW_PAST_SECS: i64 = 60;

/// How far ahead of the time an event's `created_at` may be, in seconds.
pub const WINDOW_FUTURE_SECS: i64 = 30;

/// The kind: NIP-98 events for the URLs it was given.
#[derive(Debug)]
pub struct Nostr {
    urls: Vec<Url>,
    method: String,
    /// event id → the second it may be forgotten.
    seen: Mutex<HashMap<String, i64>>,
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
    pub fn new<I, S>(urls: I) -> Result<Self, BadConfig>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let urls = urls
            .into_iter()
            .map(|u| Url::parse(u.as_ref()).map_err(|_| BadConfig(format!("service URL `{}` does not parse", u.as_ref()))))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { urls, method: "GET".into(), seen: Mutex::new(HashMap::new()) })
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
    /// without it.
    pub fn verify_request(&self, credential: &str, body: &[u8], at: i64) -> Result<String, Refused> {
        self.check(credential, Some(body), at)
    }

    fn check(&self, credential: &str, body: Option<&[u8]>, at: i64) -> Result<String, Refused> {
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

        {
            let mut seen = self
                .seen
                .lock()
                .map_err(|_| Refused::new(Reason::Unavailable, "NIP-98: the record of used events is unavailable"))?;
            seen.retain(|_, until| *until > at);
            let until = at.saturating_add(WINDOW_PAST_SECS + WINDOW_FUTURE_SECS + 30);
            if seen.insert(event.id.to_hex(), until).is_some() {
                return Err(Refused::new(Reason::Replayed, "NIP-98: this event was already used"));
            }
        }

        Ok(format!("nostr:{}", event.pubkey.to_hex()))
    }
}

impl Kind for Nostr {
    fn name(&self) -> &str {
        "nostr"
    }

    fn verify<'a>(&'a self, credential: &'a str, at: i64) -> Verifying<'a> {
        Box::pin(std::future::ready(self.check(credential, None, at)))
    }
}
