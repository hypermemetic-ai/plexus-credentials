//! An agent's key: a fresh Ed25519 proof naming the socket it is for.
//!
//! A proof is the bearer value `plexus-key.<base64url, no padding, of JSON>`:
//!
//! ```text
//! {"v":1,"key":"<64 hex>","aud":"<ws url>","agent":"<id>","nonce":"<base64url, 32 bytes>","ts":<unix s>,"sig":"<base64url, 64 bytes>"}
//! ```
//!
//! `sig` is Ed25519 over the bytes of [`message`]. The principal is
//! `key:<hex>`, the public key in 64 lowercase hex characters.
//!
//! A proof is accepted when `v` is 1, `key` is an Ed25519 public key,
//! `agent` is an agent id, the nonce is 32 bytes, `aud` is one of the
//! addresses the kind was given (a trailing `/` aside), `ts` is no more than
//! 60 s behind the time and 30 s ahead of it, the signature verifies
//! strictly, and the key has not presented that nonce before.
//!
//! # A proof is good once, as far as its record reaches
//!
//! A proof that verifies is written down in a [`Record`] by its key and its
//! nonce, for [`REPLAY_KEEP`], and one already there is refused as
//! [`Reason::Replayed`]. Unless given another, a kind keeps a record of its
//! own in memory, and that is as far as "once" reaches: a second `Key` for
//! the same address, a second replica behind it, or the process started
//! again each accept the same proof once more while it is inside its window
//! (60 to 90 s). An application that runs more than one of any of those
//! gives them one record with [`Key::recorded_in`]: one in memory shared in
//! the process, or a store of its own that every replica asks and a restart
//! does not empty. [`crate::replay`] says how one is written.
//!
//! The record forgets by its own clock, never by the time passed to
//! [`Kind::verify`]: a time that steps back does not bring a used proof
//! back. A proof is kept 30 s longer than the longest it can stay inside
//! its window, so the caller's clock may step back by that much, or run
//! that far behind the record's, before a used proof could be in its window
//! and out of the record.
//!
//! # A loopback address names every server configured with it
//!
//! `aud` is all that says which server a proof is for, and it is compared
//! as text with the addresses the kind was given. `wss://app.example/ws` is
//! one server's. `ws://127.0.0.1:4801` and `ws://localhost:4801` are not:
//! they are that port on whatever machine the proof is presented to, so
//! every server anywhere that is configured with the address accepts a
//! proof made for any other one, as the key that signed it. A proof made
//! for a development server on a laptop is good, inside its window, at a
//! server on another machine that lists the same loopback address. No
//! record helps: the two share none.
//!
//! So an application configures:
//!
//! - **the address clients dial from elsewhere** (`wss://<its host>/ws`),
//!   and only that, for a server reached beyond its own machine. It does
//!   not also list a loopback address "for local tools": a local tool dials
//!   the public address, or a second listener that is given its own kind;
//! - **a loopback address only for a server that listens on loopback
//!   alone**, where whoever can present a proof is already on the machine,
//!   and then with a port of its own, not one every checkout's development
//!   server uses, so that a proof for one local server is not a proof for
//!   the next one started on that port;
//! - nothing a client chooses: never the request's `Host`, never a
//!   wildcard. The list is what the operator wrote down.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, VerifyingKey};

use crate::replay::{Memory, Record};
use crate::{BadConfig, Kind, Proved, Proving, Reason, Refused, Verifying};

/// What a key proof starts with, as a bearer value.
pub const PREFIX: &str = "plexus-key.";

/// The first line of the message a key proof signs.
pub const CONTEXT: &str = "plexus-key-login/v1";

/// How far behind the time a proof's `ts` may be, in seconds.
pub const WINDOW_PAST_SECS: i64 = 60;

/// How far ahead of the time a proof's `ts` may be, in seconds.
pub const WINDOW_FUTURE_SECS: i64 = 30;

/// How long an accepted proof is kept in the record: the longest a proof
/// can stay inside its window after it is accepted (it may be dated
/// [`WINDOW_FUTURE_SECS`] ahead, and is good [`WINDOW_PAST_SECS`] past its
/// date), and 30 s more for a caller's clock that steps back.
pub const REPLAY_KEEP: Duration = Duration::from_secs((WINDOW_PAST_SECS + WINDOW_FUTURE_SECS + 30) as u64);

/// The exact bytes a key proof signs:
/// `plexus-key-login/v1\n<aud>\n<agent>\n<nonce>\n<ts>`, with no newline
/// after the last. `nonce` is the base64url string the proof carries.
pub fn message(aud: &str, agent: &str, nonce: &str, ts: i64) -> String {
    format!("{CONTEXT}\n{aud}\n{agent}\n{nonce}\n{ts}")
}

/// Whether `agent` is an agent id: 1–64 of `[A-Za-z0-9._-]`.
pub fn valid_agent(agent: &str) -> bool {
    (1..=64).contains(&agent.len())
        && agent.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The principal an Ed25519 public key is: `key:<64 lowercase hex>`.
pub fn principal(public_key: &[u8; 32]) -> String {
    let mut out = String::with_capacity(68);
    out.push_str("key:");
    for b in public_key {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// A proof's JSON, field for field as the wire says it.
#[derive(serde::Deserialize)]
struct Proof {
    v: u64,
    key: String,
    aud: String,
    agent: String,
    nonce: String,
    ts: i64,
    sig: String,
}

/// 64 lowercase hex characters as 32 bytes. Uppercase is refused, so that
/// one key has one principal.
fn unhex_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
    }
    Some(out)
}

fn address_form(address: &str) -> &str {
    address.trim_end_matches('/')
}

/// What a proof is written down as in the record: `key:`, the 32 bytes of
/// its key and the 32 of its nonce.
fn record_id(key: &[u8; 32], nonce: &[u8; 32]) -> Vec<u8> {
    let mut id = Vec::with_capacity(4 + 64);
    id.extend_from_slice(b"key:");
    id.extend_from_slice(key);
    id.extend_from_slice(nonce);
    id
}

/// The kind: key proofs for the socket addresses it was given.
pub struct Key {
    addresses: Vec<String>,
    /// Where proofs already accepted are written down.
    record: Arc<dyn Record>,
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key").field("addresses", &self.addresses).finish()
    }
}

impl Key {
    /// Proofs whose `aud` is one of `addresses`: the WebSocket URLs this
    /// server is dialed at (`wss://<host>/ws`; `ws://127.0.0.1:<port>` for a
    /// server on loopback alone: the module's docs say why not both). Each
    /// is `ws://` or `wss://` and a host.
    ///
    /// Proofs already accepted are recorded in this value's own memory
    /// ([`crate::replay::DEFAULT_CAPACITY`] of them at most; past that one more
    /// is refused as [`Reason::Unavailable`]),
    /// until [`Key::recorded_in`] names another record.
    pub fn new<I, S>(addresses: I) -> Result<Self, BadConfig>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut out = Vec::new();
        for address in addresses {
            let address = address.as_ref().trim();
            let rest = address.strip_prefix("ws://").or_else(|| address.strip_prefix("wss://"));
            let host = rest.map(|r| r.split(['/', '?', '#']).next().unwrap_or(""));
            if !host.is_some_and(|h| !h.is_empty() && !h.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())) {
                return Err(BadConfig(format!("`{address}` is not a ws:// or wss:// address")));
            }
            let address = address_form(address).to_string();
            if !out.contains(&address) {
                out.push(address);
            }
        }
        Ok(Self { addresses: out, record: Arc::new(Memory::new()) })
    }

    /// The same kind, writing the proofs it accepts down in `record` and
    /// refusing one already there, whoever wrote it. Give every `Key` that
    /// answers for an address the same record, and a proof is good once
    /// among them.
    pub fn recorded_in(mut self, record: Arc<dyn Record>) -> Self {
        self.record = record;
        self
    }

    /// The addresses it accepts proofs for.
    pub fn addresses(&self) -> &[String] {
        &self.addresses
    }

    /// Everything a proof says, checked; the record is not asked. Answers
    /// the key and the nonce of a proof that verifies, and the last second
    /// of its window.
    fn check(&self, credential: &str, at: i64) -> Result<([u8; 32], [u8; 32], i64), Refused> {
        let bad = |why: &str| Refused::new(Reason::Malformed, format!("key proof: {why}"));

        let Some(encoded) = credential.trim().strip_prefix(PREFIX) else {
            return Err(Refused::new(Reason::NotThisKind, "not a key proof"));
        };
        let proof: Proof = URL_SAFE_NO_PAD
            .decode(encoded)
            .ok()
            .and_then(|json| serde_json::from_slice(&json).ok())
            .ok_or_else(|| bad("not plexus-key.<base64url JSON> of a proof"))?;

        if proof.v != 1 {
            return Err(bad("`v` is not 1"));
        }
        let key_bytes = unhex_32(&proof.key).ok_or_else(|| bad("`key` is not 64 lowercase hex characters"))?;
        let key = VerifyingKey::from_bytes(&key_bytes).map_err(|_| bad("`key` is not an Ed25519 public key"))?;
        if !valid_agent(&proof.agent) {
            return Err(bad("`agent` must be 1-64 of A-Z, a-z, 0-9, `.`, `_` and `-`"));
        }
        let nonce: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&proof.nonce)
            .ok()
            .and_then(|n| n.try_into().ok())
            .ok_or_else(|| bad("`nonce` is not 32 bytes of base64url"))?;
        if !self.addresses.iter().any(|a| a == address_form(&proof.aud)) {
            return Err(Refused::new(Reason::WrongAudience, "key proof: `aud` is not this server's address"));
        }
        if proof.ts.saturating_add(WINDOW_PAST_SECS) < at {
            return Err(Refused::new(
                Reason::Expired,
                format!("key proof: `ts` is more than {WINDOW_PAST_SECS} s old"),
            ));
        }
        if proof.ts > at.saturating_add(WINDOW_FUTURE_SECS) {
            return Err(Refused::new(
                Reason::NotYetValid,
                format!("key proof: `ts` is more than {WINDOW_FUTURE_SECS} s ahead"),
            ));
        }
        let sig: [u8; 64] = URL_SAFE_NO_PAD
            .decode(&proof.sig)
            .ok()
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| bad("`sig` is not 64 bytes of base64url"))?;
        let signed = message(&proof.aud, &proof.agent, &proof.nonce, proof.ts);
        key.verify_strict(signed.as_bytes(), &Signature::from_bytes(&sig))
            .map_err(|_| Refused::new(Reason::Signature, "key proof: the signature does not verify"))?;

        Ok((key_bytes, nonce, proof.ts.saturating_add(WINDOW_PAST_SECS)))
    }
}

impl Kind for Key {
    fn name(&self) -> &str {
        "key"
    }

    fn verify<'a>(&'a self, credential: &'a str, at: i64) -> Verifying<'a> {
        let proving = self.prove(credential, at);
        Box::pin(async move { Ok(proving.await?.principal) })
    }

    /// The principal, and the end of the proof's window: its `ts` and
    /// [`WINDOW_PAST_SECS`], which is [`WINDOW_PAST_SECS`] +
    /// [`WINDOW_FUTURE_SECS`] from `at` at the most.
    fn prove<'a>(&'a self, credential: &'a str, at: i64) -> Proving<'a> {
        // Checked before the future is made, so a proof refused for what it
        // says costs no allocation of one that waits.
        let checked = self.check(credential, at);
        Box::pin(async move {
            let (key, nonce, ends) = checked?;
            match self.record.first(&record_id(&key, &nonce), REPLAY_KEEP).await {
                Ok(true) => Ok(Proved::until(principal(&key), ends)),
                Ok(false) => Err(Refused::new(Reason::Replayed, "key proof: this proof was already used")),
                Err(why) => Err(Refused::new(
                    Reason::Unavailable,
                    format!("key proof: the record of used proofs could not be asked: {why}"),
                )),
            }
        })
    }
}
