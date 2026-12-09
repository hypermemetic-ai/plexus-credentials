//! One issuer's RS256 tokens, verified against the keys it publishes.
//!
//! This is what the kinds that take a signed token share. It is not a kind:
//! it answers a token's verified subject, and the kind that holds it says
//! which principal that subject is.
//!
//! # What is checked
//!
//! - The header: `alg` is RS256 and a `kid` is named.
//! - The key: the issuer's discovery document
//!   (`<issuer>/.well-known/openid-configuration`) names itself as the
//!   issuer and a `jwks_uri` that is `https` or on the issuer's own origin;
//!   the token's `kid` is one of the RSA signature keys published there.
//! - The signature. A key set that publishes more than one key under the
//!   token's `kid` has each of them tried, the first [`MAX_KEYS_PER_ID`]
//!   (four) in the order published; a key under an id past those is not
//!   held.
//! - The claims, with no leeway: `sub`, `iss`, `exp` and `iat` are present;
//!   `exp` is not behind the time; `nbf`, when present, and `iat` are not
//!   ahead of it; the audience is the one configured (in `aud`, or in
//!   `client_id` for an issuer that names it there); `iss` is the issuer.
//! - The claims' types. A claim that is read and is there, but is not of
//!   its type, refuses the token as [`Reason::Malformed`]; it is never
//!   passed over as if it were absent. `sub` and `iss` are strings; `exp`
//!   and `iat` whole numbers; `nbf` a number (a fraction counts: a token is
//!   not yet valid half a second before its `nbf`); `aud` a string or a
//!   list of strings; `client_id`, where the audience is read from it, a
//!   string. `null` is of no claim's type.
//!
//! # The keys are cached
//!
//! The key set is kept for the `max-age` its response names, at least a
//! minute and at most an hour, and fetched again when that time is up. A
//! `kid` that is not in it causes one refetch, at most once a minute for
//! the whole value, so a key the issuer rotated in is found and a flood of
//! unknown `kid`s costs one fetch a minute. Fetches are single-flight.
//!
//! # Where the keys are
//!
//! A fetch of the keys is two documents: discovery, then the key set at
//! the `jwks_uri` discovery names. Discovery is asked at every fetch, and
//! no address is remembered from one fetch to the next. So an issuer that
//! moves its key set is followed at the next fetch, whether the address it
//! left stops answering or goes on answering with the keys it had; and the
//! keys held are never older than the address they came from. If discovery
//! cannot be had, or stops naming this issuer, or names an address that is
//! neither `https` nor on the issuer's origin, the fetch has failed: the
//! address the keys came from last time is not asked instead.
//!
//! # A key the issuer withdrew
//!
//! An issuer that withdraws a key takes it out of its key set, and it stops
//! verifying here at the next fetch that succeeds: within the hour at most.
//! [`Issuer::refetch_next`] makes the next verification that fetch, for an
//! application that is told of a withdrawal.
//!
//! When a fetch fails, the keys already held go on being used, so that an
//! issuer briefly away signs nobody out, but only until they are
//! [`HELD_KEYS_MAX_AGE`] old (two hours, counted from the last fetch that
//! succeeded; [`Issuer::held_for`] states another age). Past that age no
//! token verifies, and each is refused as [`Reason::Unavailable`] until a
//! fetch succeeds. That age is therefore the longest a withdrawn key can
//! verify, whatever happens to the issuer, to the way to it, or to where
//! it keeps its keys. A shorter age forgets a withdrawn key sooner and
//! rides out a shorter outage.
//!
//! The keys are fetched again when the key set's own time is up or half
//! the age is, whichever is first. With the two hours that is the key
//! set's time, as it always was. With an age at or below twice the key
//! set's time it is half the age: the keys are asked for again with the
//! other half still to go, so one fetch that fails refuses nobody, and the
//! issuer has that half (less the [`FAILED_FETCH_INTERVAL`] between tries)
//! to come back in. An age of nothing trusts nothing: every token is
//! refused as unavailable and the issuer is never asked.
//!
//! # A fetch that fails
//!
//! A failed fetch is not tried again for [`FAILED_FETCH_INTERVAL`] (a
//! minute; [`Issuer::retrying_after`]), however many tokens are presented
//! meanwhile: they are answered from the held keys, inside their age, or
//! refused as unavailable at once. A token costs a fetch only by arriving
//! when one is due, and whether it names this issuer is read before its
//! signature can be checked, so anybody can send one: the interval is what
//! keeps that to one fetch. While a fetch is on its way and keys inside
//! their age are held, other tokens are verified with them and do not wait
//! for it; only when nothing held can be trusted do they wait, for the one
//! fetch.
//!
//! # A caller that goes away
//!
//! Anybody can present a token and hang up. On a tokio runtime a fetch
//! runs as a task of its own: the caller that started it waits for it, and
//! a caller that is dropped leaves it running. It ends by itself, within
//! [`FETCH_DEADLINE`] whatever its fetcher does, and is then counted like
//! any other: its keys are held, or its failure starts the interval, and
//! the one refetch a minute an unknown `kid` is allowed is spent then, by
//! a fetch that was made, never by one that was only begun. So hanging up
//! neither stops a fetch nor uses up the next one. Verified with no tokio
//! runtime to leave it with (a fetcher of the application's own, on
//! another executor), the fetch is its caller's and ends with it: an
//! abandoned one counts for nothing, and the next token starts another.
//!
//! # A fetch that ended without an answer
//!
//! A fetch that failed is one the issuer answered badly, or did not answer
//! by the deadline, or whose fetcher panicked. A fetch whose task was
//! dropped before any of that (the runtime it ran on was shut down, as a
//! runtime made for one connection is) has no answer, and is not a failed
//! fetch: nothing is written down but why, no interval starts, an unknown
//! `kid`'s refetch is not spent, and the next verification, on whatever
//! runtime, asks the issuer again. The cost is that where runtimes come
//! and go with callers, a caller that goes mid-fetch costs the issuer one
//! request begun, with no interval between them: an application built that
//! way limits its callers before the kind is asked.
//!
//! # The deadline needs no timer of the runtime
//!
//! [`FETCH_DEADLINE`] is kept by a thread of the fetch's own that waits on
//! the system's clock and ends with the fetch, so it holds on any tokio
//! runtime, one built without `enable_time` included, and a runtime whose
//! time is paused does not move it. Nothing here asks the runtime for a
//! timer. (A fetch with no deadline could hold up every later one for
//! good, and a deadline that needed the runtime's timer panicked where
//! there was none; so it needs neither.) If that thread cannot be started
//! the fetch is not made, and counts as failed. [`Http`] itself needs a
//! runtime with IO and time (`enable_all`): on one without, it panics in
//! the fetch's task, which is a failed fetch that says so.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, JwkSet, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use serde_json::Value;
use url::Url;

use crate::{BadConfig, Reason, Refused};

// ── Fetching ───────────────────────────────────────────────────────────

/// A document an issuer published, and how long it said to keep it.
#[derive(Debug, Clone)]
pub struct Document {
    /// The response body.
    pub body: String,
    /// The response's `Cache-Control` header, when it sent one.
    pub cache_control: Option<String>,
}

/// A document being fetched: the document, or why it could not be had.
pub type Fetching<'a> = Pin<Box<dyn Future<Output = Result<Document, String>> + Send + 'a>>;

/// Where an issuer's documents come from. [`Http`] is the one that asks the
/// issuer; an application with an HTTP stack of its own gives another.
pub trait Fetch: Send + Sync + 'static {
    /// GET the document at `url`. Anything but a 2xx answer is a failure:
    /// an error page is never read as a key set.
    fn fetch<'a>(&'a self, url: &'a Url) -> Fetching<'a>;
}

/// The most a discovery document or key set may weigh. Real ones are a few
/// KiB; anything past this is refused, not read.
pub const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;

/// Asks the issuer over HTTP: ten seconds at most, no redirect followed, no
/// body over [`MAX_DOCUMENT_BYTES`].
pub struct Http {
    client: reqwest::Client,
}

impl Http {
    /// The fetcher.
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("a client with fixed settings builds"),
        }
    }
}

impl Default for Http {
    fn default() -> Self {
        Self::new()
    }
}

impl Fetch for Http {
    fn fetch<'a>(&'a self, url: &'a Url) -> Fetching<'a> {
        Box::pin(async move {
            let mut resp = self.client.get(url.clone()).send().await.map_err(|e| e.to_string())?;
            if !resp.status().is_success() {
                return Err(format!("{url}: HTTP {}", resp.status()));
            }
            let cache_control = resp
                .headers()
                .get(reqwest::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let too_big = || format!("{url}: body over {MAX_DOCUMENT_BYTES} bytes");
            if resp.content_length().is_some_and(|n| n > MAX_DOCUMENT_BYTES as u64) {
                return Err(too_big());
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
                if bytes.len() + chunk.len() > MAX_DOCUMENT_BYTES {
                    return Err(too_big());
                }
                bytes.extend_from_slice(&chunk);
            }
            let body = String::from_utf8(bytes).map_err(|e| format!("{url}: {e}"))?;
            Ok(Document { body, cache_control })
        })
    }
}

// ── Configuration ──────────────────────────────────────────────────────

/// The claim an issuer names a token's audience in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AudienceClaim {
    /// `aud`, as OIDC says: the audience is its value or one of its values.
    #[default]
    Aud,
    /// `client_id`, for an issuer whose tokens carry no `aud` (WorkOS): the
    /// audience is the client the token was issued to.
    ClientId,
}

/// The longest a key set is kept, whatever its response says.
const MAX_TTL: Duration = Duration::from_secs(3600);

/// The shortest a key set is kept, so `max-age=0` cannot make every
/// verification a fetch.
const MIN_TTL: Duration = Duration::from_secs(60);

/// How often an unknown `kid` may cause a refetch, for the whole value.
const KID_MISS_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

/// How old held keys may be, counted from the last fetch that succeeded,
/// and still verify a token while fetching them again fails. Unless
/// [`Issuer::held_for`] states another age.
pub const HELD_KEYS_MAX_AGE: Duration = Duration::from_secs(2 * 3600);

/// How long after a fetch that failed the next one may be tried, for the
/// whole value. Unless [`Issuer::retrying_after`] states another interval.
pub const FAILED_FETCH_INTERVAL: Duration = Duration::from_secs(60);

/// The longest one fetch of the keys (discovery, then the key set) may
/// take before it counts as failed, whatever fetcher it is made with. A
/// fetch outlives the caller that started it, so nothing else would end one
/// that hangs.
pub const FETCH_DEADLINE: Duration = Duration::from_secs(30);

/// How many keys published under one `kid` are held, and tried against a
/// token that names it: the first so many, in the order the key set lists
/// them. An issuer publishes one; two while it rotates a key carelessly.
pub const MAX_KEYS_PER_ID: usize = 4;

fn ttl_from_cache_control(cache_control: Option<&str>) -> Duration {
    let Some(cc) = cache_control else {
        return MAX_TTL;
    };
    for directive in cc.split(',') {
        let directive = directive.trim();
        let age = directive.get(..8).filter(|p| p.eq_ignore_ascii_case("max-age=")).map(|_| &directive[8..]);
        if let Some(Ok(secs)) = age.map(|v| v.trim().parse::<u64>()) {
            return Duration::from_secs(secs).clamp(MIN_TTL, MAX_TTL);
        }
    }
    MAX_TTL
}

/// A published key that may verify a token: RSA, named by a `kid`, and not
/// labelled for another algorithm or another use. Any other key is passed
/// over; a key set may hold keys for other things.
fn admit_key(jwk: &Jwk) -> Option<(String, DecodingKey)> {
    let kid = jwk.common.key_id.clone()?;
    if !matches!(jwk.common.key_algorithm, None | Some(KeyAlgorithm::RS256)) {
        return None;
    }
    if !matches!(jwk.common.public_key_use, None | Some(PublicKeyUse::Signature)) {
        return None;
    }
    if !matches!(jwk.algorithm, AlgorithmParameters::RSA(_)) {
        return None;
    }
    DecodingKey::from_jwk(jwk).ok().map(|key| (kid, key))
}

/// The keys held, by the `kid` each is published under: one or more, and
/// [`MAX_KEYS_PER_ID`] at most.
type Keys = HashMap<String, Vec<DecodingKey>>;

fn parse_jwks(body: &str) -> Result<Keys, String> {
    let set: JwkSet = serde_json::from_str(body).map_err(|e| format!("the key set does not parse: {e}"))?;
    let mut keys = Keys::new();
    for (kid, key) in set.keys.iter().filter_map(admit_key) {
        let under = keys.entry(kid).or_default();
        if under.len() < MAX_KEYS_PER_ID {
            under.push(key);
        }
    }
    Ok(keys)
}

/// A discovery document may not point at an arbitrary host: `jwks_uri` is
/// `https`, or on the issuer's own origin (which lets a loopback `http`
/// issuer publish its keys beside itself).
fn trusted_jwks_uri(issuer: &Url, jwks_uri: &Url) -> bool {
    let same_origin = jwks_uri.scheme() == issuer.scheme()
        && jwks_uri.host_str() == issuer.host_str()
        && jwks_uri.port_or_known_default() == issuer.port_or_known_default();
    jwks_uri.scheme() == "https" || same_origin
}

// ── The issuer ─────────────────────────────────────────────────────────

struct Cache {
    keys: Keys,
    /// When the keys were last fetched; `None` when never.
    fetched_at: Option<Instant>,
    ttl: Duration,
    /// The application asked for a fetch at the next verification.
    refetch: bool,
    /// When a fetch last failed; `None` once one has succeeded since.
    failed_at: Option<Instant>,
    /// Counts fetch attempts. A caller reads it before waiting its turn to
    /// fetch; if it moved meanwhile, somebody else fetched, and that fetch
    /// is the caller's.
    generation: u64,
    /// Why the last fetch failed, for callers that waited on it.
    last_error: Option<String>,
    /// When a fetch an unknown `kid` caused last came to its end.
    kid_miss_at: Option<Instant>,
}

impl Cache {
    /// Whether the key set is inside the time it is kept for: the time its
    /// response named, or half the age held keys are trusted for when that
    /// is shorter, so that the other half is there to ride out a fetch that
    /// fails.
    fn fresh(&self, max_age: Duration) -> bool {
        !self.refetch && self.fetched_at.is_some_and(|t| t.elapsed() < self.ttl.min(max_age / 2))
    }

    /// Whether the held keys may verify a token: fetched, and no older than
    /// `max_age`.
    fn trusted(&self, max_age: Duration) -> bool {
        self.fetched_at.is_some_and(|t| t.elapsed() <= max_age)
    }
}

/// What a token says, once verified.
#[derive(Debug, Deserialize)]
struct Claims {
    sub: String,
    iss: String,
    exp: i64,
    iat: i64,
    // The claims below are not answered, but a token in which one has the
    // wrong shape is not a token of this issuer's making.
    #[serde(default)]
    org_id: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    sid: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    jti: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    roles: Option<Vec<String>>,
    #[serde(default)]
    #[allow(dead_code)]
    username: Option<String>,
    #[serde(flatten)]
    extra: serde_json::Map<String, Value>,
}

#[derive(Debug, Deserialize)]
struct Discovery {
    issuer: String,
    jwks_uri: String,
}

/// A verified token: whose it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The token's `sub`, exactly as the issuer wrote it.
    pub subject: String,
    /// The token's `exp`, in seconds since the epoch.
    pub expires: i64,
}

/// One trusted issuer and the audience its tokens must be for.
pub struct Issuer {
    url: Url,
    audience: String,
    audience_claim: AudienceClaim,
    fetch: Arc<dyn Fetch>,
    held_for: Duration,
    retry_after: Duration,
    /// [`FETCH_DEADLINE`]; another only in this module's tests.
    deadline: Duration,
    shared: Arc<Shared>,
}

/// What a fetch that outlives its caller still holds.
struct Shared {
    cache: Mutex<Cache>,
    /// Held across a fetch, so fetches at the same time become one.
    flight: Arc<tokio::sync::Mutex<()>>,
}

impl std::fmt::Debug for Issuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issuer")
            .field("url", &self.url.as_str())
            .field("audience", &self.audience)
            .field("audience_claim", &self.audience_claim)
            .finish()
    }
}

impl Issuer {
    /// The issuer at `issuer`, for tokens minted for `audience`, asked over
    /// HTTP. The issuer is an `https://` URL, or `http://` on loopback; the
    /// audience is 1–256 printable bytes.
    pub fn new(issuer: &str, audience: &str) -> Result<Self, BadConfig> {
        let not_issuer = || BadConfig(format!("issuer `{issuer}` is not an https URL (or http on loopback)"));
        let url: Url = issuer.parse().map_err(|_| not_issuer())?;
        let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if !(url.scheme() == "https" || (url.scheme() == "http" && loopback)) {
            return Err(not_issuer());
        }
        if audience.is_empty() || audience.len() > 256 || audience.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(BadConfig(format!("audience `{}` is not valid", audience.escape_debug())));
        }
        Ok(Self {
            url,
            audience: audience.to_string(),
            audience_claim: AudienceClaim::Aud,
            fetch: Arc::new(Http::new()),
            held_for: HELD_KEYS_MAX_AGE,
            retry_after: FAILED_FETCH_INTERVAL,
            deadline: FETCH_DEADLINE,
            shared: Arc::new(Shared {
                cache: Mutex::new(Cache {
                    keys: HashMap::new(),
                    fetched_at: None,
                    ttl: Duration::ZERO,
                    refetch: false,
                    failed_at: None,
                    generation: 0,
                    last_error: None,
                    kid_miss_at: None,
                }),
                flight: Arc::new(tokio::sync::Mutex::new(())),
            }),
        })
    }

    /// The same issuer, reading the audience from `claim`.
    pub fn audience_in(mut self, claim: AudienceClaim) -> Self {
        self.audience_claim = claim;
        self
    }

    /// The same issuer, its documents fetched by `fetch`.
    pub fn fetched_by(mut self, fetch: Arc<dyn Fetch>) -> Self {
        self.fetch = fetch;
        self
    }

    /// The same issuer, trusting the keys it holds for `age` from the last
    /// fetch that succeeded, and no longer, while fetching them again
    /// fails. [`HELD_KEYS_MAX_AGE`] unless said. This is the longest a key
    /// the issuer withdrew can go on verifying.
    ///
    /// The keys are fetched again once half of `age` is up, when their
    /// response named a longer time, so half of it is always left to ride
    /// out a fetch that fails. An age under two minutes therefore asks the
    /// issuer more often than the minute a key set is otherwise kept for at
    /// the least, and an age of nothing verifies nothing: every token is
    /// refused as [`Reason::Unavailable`], and the issuer is not asked.
    pub fn held_for(mut self, age: Duration) -> Self {
        self.held_for = age;
        self
    }

    /// The same issuer, trying a fetch that failed again no sooner than
    /// `interval` later. [`FAILED_FETCH_INTERVAL`] unless said.
    pub fn retrying_after(mut self, interval: Duration) -> Self {
        self.retry_after = interval;
        self
    }

    /// The issuer, as configured and with no `/` at its end.
    pub fn name(&self) -> &str {
        self.url.as_str().trim_end_matches('/')
    }

    /// The audience its tokens must be for.
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Whether `token` says it is this issuer's: its `iss`, read without
    /// verifying anything. Only for choosing who verifies it.
    pub fn claims(&self, token: &str) -> bool {
        let mut parts = token.split('.');
        let (Some(_), Some(payload), Some(_)) = (parts.next(), parts.next(), parts.next()) else {
            return false;
        };
        let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload) else {
            return false;
        };
        let Ok(claims) = serde_json::from_slice::<Value>(&bytes) else {
            return false;
        };
        claims.get("iss").and_then(Value::as_str).map(|iss| iss.trim_end_matches('/')) == Some(self.name())
    }

    /// Have the next verification fetch the keys again, whatever time the
    /// key set has left and however lately a fetch failed. Costs a fetch
    /// and weakens nothing: how old the held keys are is not forgotten.
    pub fn refetch_next(&self) {
        let mut cache = self.shared.cache.lock().unwrap();
        cache.refetch = true;
        cache.failed_at = None;
        cache.kid_miss_at = None;
    }

    /// Verify `token` at the time `at`, seconds since the epoch.
    ///
    /// A token that does not say it is this issuer's is
    /// [`Reason::NotThisKind`]; once it does, any failure is its refusal.
    pub async fn verify(&self, token: &str, at: i64) -> Result<Verified, Refused> {
        let token = token.trim();
        if !self.claims(token) {
            return Err(Refused::new(Reason::NotThisKind, format!("not a token of {}", self.name())));
        }
        let bad = |why: String| Refused::new(Reason::Malformed, format!("token: {why}"));
        if self.held_for.is_zero() {
            return Err(Refused::new(
                Reason::Unavailable,
                "the issuer's keys are trusted for no time: the age they are held for is configured as nothing",
            ));
        }

        let header = decode_header(token).map_err(|e| bad(e.to_string()))?;
        if header.alg != Algorithm::RS256 {
            return Err(bad(format!("`alg` is {:?}, not RS256", header.alg)));
        }
        let kid = header.kid.ok_or_else(|| bad("the header names no `kid`".into()))?;

        let (fresh, generation) = {
            let cache = self.shared.cache.lock().unwrap();
            (cache.fresh(self.held_for), cache.generation)
        };
        if !fresh {
            self.refresh(generation, false).await;
        }
        let keys = match self.key(&kid)? {
            Some(keys) => keys,
            None => {
                // The one refetch an unknown `kid` is allowed: the issuer
                // may have rotated a key in since the last fetch. Nothing
                // is fetched when the keys were fetched just now, for this
                // token or while it waited.
                self.refresh(generation, true).await;
                self.key(&kid)?.ok_or_else(|| {
                    Refused::new(Reason::UnknownKey, format!("token: the issuer publishes no key `{kid}`"))
                })?
            }
        };

        // The signature alone; every claim is checked below, against `at`.
        let mut signature_only = Validation::new(Algorithm::RS256);
        signature_only.validate_exp = false;
        signature_only.validate_nbf = false;
        signature_only.validate_aud = false;
        signature_only.required_spec_claims.clear();
        // Each key published under the token's `kid`, a few at most, until
        // one verifies it. A token no key verifies is refused for its
        // signature, unless a key found something else wrong with it.
        let mut refused = None;
        let mut verified = None;
        for key in &keys {
            match decode::<Claims>(token, key, &signature_only) {
                Ok(decoded) => {
                    verified = Some(decoded.claims);
                    break;
                }
                Err(e) if matches!(e.kind(), jsonwebtoken::errors::ErrorKind::InvalidSignature) => {}
                Err(e) => refused = refused.or(Some(bad(e.to_string()))),
            }
        }
        let Some(claims) = verified else {
            return Err(refused.unwrap_or_else(|| Refused::new(Reason::Signature, "token: the signature does not verify")));
        };

        if claims.exp < at {
            return Err(Refused::new(Reason::Expired, "token: `exp` is in the past"));
        }
        // A claim that is there and is not of its type is never passed
        // over as if it were absent: the token is malformed.
        match claims.extra.get("nbf") {
            None => {}
            Some(Value::Number(nbf)) => {
                // Whole or not, in an `i64` or past it: ahead of the time
                // is ahead of it.
                let ahead = match nbf.as_i64() {
                    Some(nbf) => nbf > at,
                    None => nbf.as_f64().is_none_or(|nbf| nbf > at as f64),
                };
                if ahead {
                    return Err(Refused::new(Reason::NotYetValid, "token: `nbf` is in the future"));
                }
            }
            Some(_) => return Err(bad("`nbf` is not a number".into())),
        }
        let wrong_audience = || Refused::new(Reason::WrongAudience, "token: not for this audience");
        match self.audience_claim {
            AudienceClaim::Aud => {
                let named = match claims.extra.get("aud").ok_or_else(|| bad("no `aud`".into()))? {
                    Value::String(one) => *one == self.audience,
                    Value::Array(many) => {
                        let mut named = false;
                        for one in many {
                            let one = one.as_str().ok_or_else(|| bad("`aud` lists a value that is not a string".into()))?;
                            named |= one == self.audience;
                        }
                        named
                    }
                    _ => return Err(bad("`aud` is neither a string nor a list of strings".into())),
                };
                if !named {
                    return Err(wrong_audience());
                }
            }
            AudienceClaim::ClientId => {}
        }
        if claims.iss != self.url.as_str() && claims.iss != self.name() {
            return Err(Refused::new(Reason::WrongIssuer, "token: `iss` is not this issuer"));
        }
        if self.audience_claim == AudienceClaim::ClientId {
            match claims.extra.get("client_id") {
                Some(Value::String(client)) if *client == self.audience => {}
                Some(Value::String(_)) | None => return Err(wrong_audience()),
                Some(_) => return Err(bad("`client_id` is not a string".into())),
            }
        }
        if claims.iat > at {
            return Err(Refused::new(Reason::NotYetValid, "token: `iat` is in the future"));
        }
        if claims.org_id.as_deref().is_some_and(|o| o.is_empty() || o.len() > 256 || o.bytes().any(|b| b < 0x20 || b == 0x7f)) {
            return Err(bad("`org_id` is not valid".into()));
        }

        Ok(Verified { subject: claims.sub, expires: claims.exp })
    }

    /// The held keys published as `kid`, when the held keys may be used at
    /// all: never fetched, or fetched longer ago than the stated age with
    /// every fetch since failing, they verify nothing.
    fn key(&self, kid: &str) -> Result<Option<Vec<DecodingKey>>, Refused> {
        let cache = self.shared.cache.lock().unwrap();
        if cache.trusted(self.held_for) {
            return Ok(cache.keys.get(kid).cloned());
        }
        let why = cache.last_error.as_deref().unwrap_or("not fetched yet");
        Err(Refused::new(
            Reason::Unavailable,
            match cache.fetched_at {
                None => format!("the issuer's keys are not held: {why}"),
                Some(_) => format!(
                    "the issuer's keys were last fetched more than {} s ago and are not trusted: {why}",
                    self.held_for.as_secs()
                ),
            },
        ))
    }

    /// Fetch the key set again, unless somebody else did meanwhile or a
    /// fetch is not due. `seen` is the generation the caller read before
    /// deciding to. It answers nothing: what the keys held afterwards are
    /// good for is [`Issuer::key`]'s to say.
    ///
    /// The fetch is not this caller's to stop. On a tokio runtime it runs
    /// as a task of its own, so a caller that goes away leaves it running
    /// to its end, where it is counted like any other.
    async fn refresh(&self, seen: u64, kid_miss: bool) {
        // With keys that can be trusted in hand, a token does not wait for
        // a fetch somebody else is making: it is verified with them. An
        // unknown `kid` waits, since only the fetch can settle it; and so
        // does everybody when nothing held can be trusted.
        let wait = kid_miss || !self.shared.cache.lock().unwrap().trusted(self.held_for);
        let flight = if wait {
            self.shared.flight.clone().lock_owned().await
        } else {
            match self.shared.flight.clone().try_lock_owned() {
                Ok(flight) => flight,
                Err(_) => return,
            }
        };
        {
            let cache = self.shared.cache.lock().unwrap();
            if cache.generation != seen {
                return;
            }
            // A fetch that failed is not tried again for every token.
            if cache.failed_at.is_some_and(|t| t.elapsed() < self.retry_after) {
                return;
            }
            // Nor is one an unknown `kid` caused. The allowance is spent
            // when such a fetch ends, not here: one that never ended spent
            // nothing.
            if kid_miss && cache.kid_miss_at.is_some_and(|t| t.elapsed() < KID_MISS_REFRESH_INTERVAL) {
                return;
            }
        }

        let flown = Flight {
            shared: self.shared.clone(),
            fetch: self.fetch.clone(),
            issuer: self.url.clone(),
            held_for: self.held_for,
            kid_miss,
        };
        let deadline = self.deadline;
        match tokio::runtime::Handle::try_current() {
            // Its own task, holding the flight to its end. This caller
            // waits for it; dropped, it leaves the task running.
            Ok(runtime) => {
                let _ = runtime
                    .spawn(async move {
                        // Dropped before the flight is let go, whatever
                        // ends the task.
                        let mut unsettled = Unsettled(Some(&flown));
                        let fetched = within(deadline, flown.fetch_keys()).await;
                        unsettled.0 = None;
                        flown.settle(fetched);
                        drop(flight);
                    })
                    .await;
            }
            // No runtime to leave it with: the fetch is this caller's, and
            // ends with it. An abandoned one settles nothing and spends
            // nothing, and the next token starts another.
            Err(_) => {
                let fetched = flown.fetch_keys().await;
                flown.settle(fetched);
                drop(flight);
            }
        }
    }
}

/// One fetch of the keys, with everything it needs to end without the
/// caller that started it.
struct Flight {
    shared: Arc<Shared>,
    fetch: Arc<dyn Fetch>,
    issuer: Url,
    held_for: Duration,
    kid_miss: bool,
}

/// A fetch running as its own task that has not been written down yet,
/// for the task ending without that.
///
/// Its fetcher panicked: that is how this fetch ended, and it is written
/// down as failed, so that it is not tried again for every token. The task
/// was dropped (its runtime is going away): the fetch has no end. It is no
/// failed fetch, nothing of it is counted, and the next verification asks
/// the issuer again.
struct Unsettled<'a>(Option<&'a Flight>);

impl Drop for Unsettled<'_> {
    fn drop(&mut self) {
        let Some(flown) = self.0.take() else { return };
        if std::thread::panicking() {
            flown.settle(Err("the fetcher panicked before the issuer answered".to_string()));
        } else {
            flown.lost();
        }
    }
}

/// `work`, or why not once `limit` has passed without its end.
///
/// The limit is kept by a thread of its own on the system's clock, never by
/// a timer of the runtime: a runtime built without one would panic at the
/// asking. The thread ends as soon as `work` does, or is dropped.
async fn within<T>(limit: Duration, work: impl Future<Output = Result<T, String>>) -> Result<T, String> {
    let (ended, waiting) = std::sync::mpsc::channel::<()>();
    let (passed, mut late) = tokio::sync::oneshot::channel::<()>();
    std::thread::Builder::new()
        .name("plexus-credentials: a fetch's deadline".to_string())
        .stack_size(64 * 1024)
        .spawn(move || {
            // Woken early when `ended` is dropped: the work is over.
            if waiting.recv_timeout(limit) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                let _ = passed.send(());
            }
        })
        .map_err(|e| format!("the fetch was not made: no deadline could be kept for it ({e})"))?;
    let mut work = std::pin::pin!(work);
    let done = std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(done) = work.as_mut().poll(cx) {
            return std::task::Poll::Ready(Some(done));
        }
        // Told so, or the thread is gone without a word: either way
        // nothing keeps the deadline any longer, and the work ends here.
        Pin::new(&mut late).poll(cx).map(|_| None)
    })
    .await;
    drop(ended);
    done.unwrap_or_else(|| Err(format!("the issuer did not answer within {} s", limit.as_secs_f32())))
}

impl Flight {
    fn name(&self) -> &str {
        self.issuer.as_str().trim_end_matches('/')
    }

    /// Write down that the fetch has no end: why, for whoever is refused
    /// meanwhile, and nothing else. It is not a fetch that failed, so no
    /// interval starts, nothing an unknown `kid` is allowed is spent, and
    /// whoever waited for it makes the fetch themselves.
    fn lost(&self) {
        let mut cache = self.shared.cache.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        cache.last_error = Some("the last fetch was dropped with its runtime before the issuer answered".to_string());
    }

    /// Write down how the fetch ended.
    fn settle(&self, fetched: Result<(Keys, Duration), String>) {
        let mut cache = self.shared.cache.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        cache.generation += 1;
        if self.kid_miss {
            cache.kid_miss_at = Some(Instant::now());
        }
        match fetched {
            Ok((keys, ttl)) => {
                cache.last_error = None;
                cache.failed_at = None;
                cache.refetch = false;
                cache.keys = keys;
                cache.ttl = ttl;
                cache.fetched_at = Some(Instant::now());
            }
            Err(why) => {
                cache.last_error = Some(why);
                cache.failed_at = Some(Instant::now());
                if !cache.trusted(self.held_for) {
                    // Past their age: not kept for a later day.
                    cache.keys.clear();
                }
            }
        }
    }

    /// The key set, from wherever discovery says it is now. Discovery is
    /// asked at every fetch: an address learned earlier is never asked
    /// behind its back, so keys are only ever replaced by what the issuer
    /// names today.
    async fn fetch_keys(&self) -> Result<(Keys, Duration), String> {
        let jwks_uri = self.discover().await?;
        let doc = self.fetch.fetch(&jwks_uri).await.map_err(|e| format!("the issuer's keys could not be fetched: {e}"))?;
        let keys = parse_jwks(&doc.body)?;
        Ok((keys, ttl_from_cache_control(doc.cache_control.as_deref())))
    }

    /// The `jwks_uri` the issuer's discovery document names. The document
    /// must name this issuer as its own.
    async fn discover(&self) -> Result<Url, String> {
        let url = Url::parse(&format!("{}/.well-known/openid-configuration", self.name()))
            .map_err(|e| format!("discovery: {e}"))?;
        let doc = self.fetch.fetch(&url).await.map_err(|e| format!("discovery failed: {e}"))?;
        let parsed: Discovery =
            serde_json::from_str(&doc.body).map_err(|e| format!("the discovery document does not parse: {e}"))?;
        if parsed.issuer.trim_end_matches('/') != self.name() {
            return Err(format!(
                "the discovery document's issuer {:?} is not the configured issuer {:?}",
                parsed.issuer,
                self.name()
            ));
        }
        let jwks_uri = Url::parse(&parsed.jwks_uri).map_err(|e| format!("discovery: `jwks_uri` is not a URL: {e}"))?;
        if !trusted_jwks_uri(&self.issuer, &jwks_uri) {
            return Err(format!("discovery: `jwks_uri` {jwks_uri} is neither https nor on the issuer's origin"));
        }
        Ok(jwks_uri)
    }
}

/// The subject of an `oidc:<provider>/<sub>` principal: printable ASCII as
/// it is, and `:`, `%`, quotes, backslashes and every other byte
/// percent-encoded, so each subject an issuer can mint has one rendering.
pub fn encoded_subject(sub: &str) -> String {
    let mut encoded = String::with_capacity(sub.len());
    for b in sub.bytes() {
        if b.is_ascii_graphic() && !matches!(b, b':' | b'%' | b'"' | b'\\') {
            encoded.push(b as char);
        } else {
            encoded.push_str(&format!("%{b:02X}"));
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_set_is_kept_between_a_minute_and_an_hour() {
        assert_eq!(ttl_from_cache_control(None), MAX_TTL);
        assert_eq!(ttl_from_cache_control(Some("no-store")), MAX_TTL);
        assert_eq!(ttl_from_cache_control(Some("public, max-age=600")), Duration::from_secs(600));
        assert_eq!(ttl_from_cache_control(Some("Max-Age=120, must-revalidate")), Duration::from_secs(120));
        assert_eq!(ttl_from_cache_control(Some("max-age=86400")), MAX_TTL);
        assert_eq!(ttl_from_cache_control(Some("max-age=0")), MIN_TTL);
    }

    #[test]
    fn keys_are_due_at_their_own_time_or_half_their_age_whichever_is_first() {
        let fetched = |ago: u64, ttl: u64| Cache {
            keys: Keys::new(),
            fetched_at: Instant::now().checked_sub(Duration::from_secs(ago)),
            ttl: Duration::from_secs(ttl),
            refetch: false,
            failed_at: None,
            generation: 0,
            last_error: None,
            kid_miss_at: None,
        };
        // the two hours unless said: the key set's time decides, an hour at most
        assert!(fetched(3500, 3600).fresh(HELD_KEYS_MAX_AGE));
        assert!(!fetched(3700, 3600).fresh(HELD_KEYS_MAX_AGE));
        assert!(!fetched(100, 60).fresh(HELD_KEYS_MAX_AGE));
        // an age no longer than the key set's time: due at half of it, trusted to its end
        let age = Duration::from_secs(600);
        assert!(fetched(290, 3600).fresh(age));
        assert!(!fetched(310, 3600).fresh(age));
        assert!(fetched(310, 3600).trusted(age) && fetched(590, 3600).trusted(age));
        assert!(!fetched(610, 3600).trusted(age));
        // never fetched, or told to fetch: due
        assert!(!Cache { fetched_at: None, ..fetched(0, 3600) }.fresh(age));
        assert!(!Cache { refetch: true, ..fetched(1, 3600) }.fresh(age));
    }

    // ── the deadline, on the system's clock ────────────────────────────

    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const ISSUER: &str = "https://issuer.example";

    /// An issuer with no network behind it, that answers or never does.
    struct Canned {
        hangs: AtomicBool,
        asked: AtomicUsize,
    }

    impl Fetch for Canned {
        fn fetch<'a>(&'a self, url: &'a Url) -> Fetching<'a> {
            Box::pin(async move {
                self.asked.fetch_add(1, Ordering::SeqCst);
                if self.hangs.load(Ordering::SeqCst) {
                    std::future::pending::<()>().await;
                }
                let body = if url.path().ends_with("/openid-configuration") {
                    format!(r#"{{"issuer":"{ISSUER}","jwks_uri":"{ISSUER}/jwks.json"}}"#)
                } else {
                    let jwk = include_str!("../tests/fixtures/key-1.jwk.json").replacen('{', r#"{"kid":"k1","#, 1);
                    format!(r#"{{"keys":[{jwk}]}}"#)
                };
                Ok(Document { body, cache_control: None })
            })
        }
    }

    fn hanging(deadline: Duration) -> (Arc<Canned>, Issuer) {
        let canned = Arc::new(Canned { hangs: AtomicBool::new(true), asked: AtomicUsize::new(0) });
        let mut issuer = Issuer::new(ISSUER, "https://studio.example").unwrap().fetched_by(canned.clone()).retrying_after(Duration::ZERO);
        issuer.deadline = deadline;
        (canned, issuer)
    }

    fn unavailable(issuer: &Issuer) -> String {
        let refused = issuer.key("k1").map(|keys| keys.map(|keys| keys.len())).expect_err("nothing is held");
        assert_eq!(refused.reason, Reason::Unavailable);
        refused.detail
    }

    #[test]
    fn the_deadline_unless_said_is_thirty_seconds() {
        assert_eq!(FETCH_DEADLINE, Duration::from_secs(30));
        assert_eq!(Issuer::new(ISSUER, "a").unwrap().deadline, FETCH_DEADLINE);
    }

    /// On each runtime: one with a timer, one built without, and one whose
    /// time is paused, which a deadline on the runtime's clock would never
    /// reach (nothing here sleeps on it).
    #[test]
    fn a_fetch_that_never_answers_ends_at_its_deadline_and_the_next_is_made_with_or_without_a_timer() {
        type Build = fn() -> tokio::runtime::Runtime;
        let builders: [(&str, Build); 3] = [
            ("with time", || tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()),
            ("without time", || tokio::runtime::Builder::new_current_thread().build().unwrap()),
            ("several threads, without time", || tokio::runtime::Builder::new_multi_thread().worker_threads(2).build().unwrap()),
        ];
        for (which, build) in builders {
            let runtime = build();
            let (canned, issuer) = hanging(Duration::from_millis(200));
            let began = Instant::now();
            runtime.block_on(issuer.refresh(0, false));
            let took = began.elapsed();
            assert!(took >= Duration::from_millis(200) && took < Duration::from_secs(5), "{which}: {took:?}");
            assert!(unavailable(&issuer).contains("did not answer within 0.2 s"), "{which}: {}", unavailable(&issuer));
            assert_eq!(canned.asked.load(Ordering::SeqCst), 1, "{which}");
            {
                let cache = issuer.shared.cache.lock().unwrap();
                assert!(cache.failed_at.is_some() && cache.generation == 1, "{which}: it is a fetch that failed");
            }
            assert!(issuer.shared.flight.try_lock().is_ok(), "{which}: nothing is still in the way");

            // the next is made, and answered
            canned.hangs.store(false, Ordering::SeqCst);
            runtime.block_on(issuer.refresh(1, false));
            assert_eq!(issuer.key("k1").map(|keys| keys.map(|keys| keys.len())), Ok(Some(1)), "{which}");
            assert_eq!(canned.asked.load(Ordering::SeqCst), 3, "{which}");
        }
    }

    #[tokio::test]
    async fn a_fetch_that_never_answers_ends_at_its_deadline_after_its_caller_hung_up() {
        let (canned, issuer) = hanging(Duration::from_millis(300));
        assert!(tokio::time::timeout(Duration::from_millis(50), issuer.refresh(0, false)).await.is_err(), "hung up");
        assert!(issuer.shared.flight.try_lock().is_err(), "the fetch goes on without its caller");
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(unavailable(&issuer).contains("did not answer within"));
        assert!(issuer.shared.flight.try_lock().is_ok(), "and ended by itself, holding up nobody");
        assert_eq!(canned.asked.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_runtime_whose_time_is_paused_does_not_move_the_deadline() {
        let (_canned, issuer) = hanging(Duration::from_millis(200));
        let began = Instant::now();
        issuer.refresh(0, false).await;
        assert!(began.elapsed() >= Duration::from_millis(200), "by the system's clock");
        assert!(unavailable(&issuer).contains("did not answer within"));
    }

    #[tokio::test]
    async fn work_that_ends_inside_its_limit_is_answered_and_its_deadline_thread_ends_with_it() {
        let threads = || std::fs::read_dir("/proc/self/task").map(|tasks| tasks.count()).unwrap_or(0);
        let before = threads();
        for _ in 0..50 {
            assert_eq!(within(Duration::from_secs(3600), async { Ok::<_, String>(7) }).await, Ok(7));
        }
        // work that is dropped lets its thread go too
        for _ in 0..50 {
            let work = within(Duration::from_secs(3600), std::future::pending::<Result<(), String>>());
            assert!(tokio::time::timeout(Duration::from_millis(1), work).await.is_err());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(threads() < before + 20, "an hour's deadline a call, and none of the hundred threads is left: {} then, {} now", before, threads());
        assert_eq!(within(Duration::from_millis(20), std::future::pending::<Result<(), String>>()).await, Err("the issuer did not answer within 0.02 s".to_string()));
    }

    #[test]
    fn a_key_id_published_more_than_once_holds_the_first_few_in_order() {
        let jwk = |kid: &str, which: &str| which.replacen('{', &format!(r#"{{"kid":"{kid}","#), 1);
        let (one, two) = (include_str!("../tests/fixtures/key-1.jwk.json"), include_str!("../tests/fixtures/key-2.jwk.json"));
        let mut listed: Vec<String> = (0..MAX_KEYS_PER_ID + 3).map(|_| jwk("k1", one)).collect();
        listed.push(jwk("k2", two));
        let keys = parse_jwks(&format!(r#"{{"keys":[{}]}}"#, listed.join(","))).unwrap();
        assert_eq!(keys["k1"].len(), MAX_KEYS_PER_ID);
        assert_eq!(keys["k2"].len(), 1);
    }

    #[test]
    fn a_key_for_another_algorithm_is_passed_over() {
        assert!(parse_jwks("not json").is_err());
        let ec = r#"{"keys": [{"kty": "EC", "kid": "ec-1", "crv": "P-256",
            "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
            "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]}"#;
        assert!(parse_jwks(ec).unwrap().is_empty());
    }

    #[test]
    fn a_key_set_is_trusted_on_https_or_the_issuers_origin() {
        let u = |s: &str| Url::parse(s).unwrap();
        assert!(trusted_jwks_uri(&u("http://127.0.0.1:9/"), &u("http://127.0.0.1:9/jwks.json")));
        assert!(trusted_jwks_uri(&u("https://a.example/"), &u("https://keys.example/jwks.json")));
        assert!(!trusted_jwks_uri(&u("http://127.0.0.1:9/"), &u("http://127.0.0.1:10/jwks.json")));
        assert!(!trusted_jwks_uri(&u("https://a.example/"), &u("http://a.example/jwks.json")));
    }

    #[test]
    fn a_subject_has_one_rendering() {
        assert_eq!(encoded_subject("auth0|64f1ab"), "auth0|64f1ab");
        assert_eq!(encoded_subject("a:b c%\"\\é"), "a%3Ab%20c%25%22%5C%C3%A9");
    }
}
