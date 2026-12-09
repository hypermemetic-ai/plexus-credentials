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
//! The record of proofs already accepted is this value's memory, pruned as
//! proofs age out of the window: one process refuses a proof twice; two
//! processes behind one address would each accept it once.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, VerifyingKey};

use crate::{BadConfig, Kind, Reason, Refused, Verifying};

/// What a key proof starts with, as a bearer value.
pub const PREFIX: &str = "plexus-key.";

/// The first line of the message a key proof signs.
pub const CONTEXT: &str = "plexus-key-login/v1";

/// How far behind the time a proof's `ts` may be, in seconds.
pub const WINDOW_PAST_SECS: i64 = 60;

/// How far ahead of the time a proof's `ts` may be, in seconds.
pub const WINDOW_FUTURE_SECS: i64 = 30;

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

/// A proof once accepted: its key and its nonce.
type Used = ([u8; 32], [u8; 32]);

/// The kind: key proofs for the socket addresses it was given.
pub struct Key {
    addresses: Vec<String>,
    /// (key, nonce) → the last second its proof is inside the window.
    seen: Mutex<HashMap<Used, i64>>,
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key").field("addresses", &self.addresses).finish()
    }
}

impl Key {
    /// Proofs whose `aud` is one of `addresses`: the WebSocket URLs this
    /// server is dialed at (`ws://127.0.0.1:<port>`, `wss://<host>/ws`).
    /// Each is `ws://` or `wss://` and a host.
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
        Ok(Self { addresses: out, seen: Mutex::new(HashMap::new()) })
    }

    /// The addresses it accepts proofs for.
    pub fn addresses(&self) -> &[String] {
        &self.addresses
    }

    fn check(&self, credential: &str, at: i64) -> Result<String, Refused> {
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

        {
            let mut seen = self
                .seen
                .lock()
                .map_err(|_| Refused::new(Reason::Unavailable, "key proof: the record of used proofs is unavailable"))?;
            // A proof past the window is refused anyway: forget it then.
            seen.retain(|_, until| *until >= at);
            if seen.insert((key_bytes, nonce), proof.ts.saturating_add(WINDOW_PAST_SECS)).is_some() {
                return Err(Refused::new(Reason::Replayed, "key proof: this proof was already used"));
            }
        }

        Ok(principal(&key_bytes))
    }
}

impl Kind for Key {
    fn name(&self) -> &str {
        "key"
    }

    fn verify<'a>(&'a self, credential: &'a str, at: i64) -> Verifying<'a> {
        Box::pin(std::future::ready(self.check(credential, at)))
    }
}
