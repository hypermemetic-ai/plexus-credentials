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
//! - The signature.
//! - The claims, with no leeway: `sub`, `iss`, `exp` and `iat` are present;
//!   `exp` is not behind the time; `nbf`, when present, and `iat` are not
//!   ahead of it; the audience is the one configured (in `aud`, or in
//!   `client_id` for an issuer that names it there); `iss` is the issuer.
//!
//! # The keys are cached
//!
//! The key set is kept for the `max-age` its response names, at least a
//! minute and at most an hour, and fetched again when that time is up. A
//! `kid` that is not in it causes one refetch, at most once a minute for
//! the whole value, so a key the issuer rotated in is found and a flood of
//! unknown `kid`s costs one fetch a minute. Fetches are single-flight.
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
//! verify, whatever happens to the issuer or to the way to it. A shorter
//! age forgets a withdrawn key sooner and rides out a shorter outage; an
//! age shorter than the time the key set is kept for becomes that time.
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

fn parse_jwks(body: &str) -> Result<HashMap<String, DecodingKey>, String> {
    let set: JwkSet = serde_json::from_str(body).map_err(|e| format!("the key set does not parse: {e}"))?;
    Ok(set.keys.iter().filter_map(admit_key).collect())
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
    jwks_uri: Option<Url>,
    keys: HashMap<String, DecodingKey>,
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
    /// When an unknown `kid` last caused a fetch.
    kid_miss_at: Option<Instant>,
}

impl Cache {
    /// Whether the key set is inside the time it is kept for: the time its
    /// response named, or the age held keys are trusted for when that is
    /// shorter.
    fn fresh(&self, max_age: Duration) -> bool {
        !self.refetch && self.fetched_at.is_some_and(|t| t.elapsed() < self.ttl.min(max_age))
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
    cache: Mutex<Cache>,
    /// Held across a fetch, so fetches at the same time become one.
    flight: tokio::sync::Mutex<()>,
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
            cache: Mutex::new(Cache {
                jwks_uri: None,
                keys: HashMap::new(),
                fetched_at: None,
                ttl: Duration::ZERO,
                refetch: false,
                failed_at: None,
                generation: 0,
                last_error: None,
                kid_miss_at: None,
            }),
            flight: tokio::sync::Mutex::new(()),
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
        let mut cache = self.cache.lock().unwrap();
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

        let header = decode_header(token).map_err(|e| bad(e.to_string()))?;
        if header.alg != Algorithm::RS256 {
            return Err(bad(format!("`alg` is {:?}, not RS256", header.alg)));
        }
        let kid = header.kid.ok_or_else(|| bad("the header names no `kid`".into()))?;

        let (fresh, generation) = {
            let cache = self.cache.lock().unwrap();
            (cache.fresh(self.held_for), cache.generation)
        };
        if !fresh {
            self.refresh(generation, false).await;
        }
        let key = match self.key(&kid)? {
            Some(key) => key,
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
        let claims = decode::<Claims>(token, &key, &signature_only)
            .map_err(|e| match e.kind() {
                jsonwebtoken::errors::ErrorKind::InvalidSignature => {
                    Refused::new(Reason::Signature, "token: the signature does not verify")
                }
                _ => bad(e.to_string()),
            })?
            .claims;

        if claims.exp < at {
            return Err(Refused::new(Reason::Expired, "token: `exp` is in the past"));
        }
        let nbf = claims.extra.get("nbf").and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)));
        if nbf.is_some_and(|nbf| nbf > at) {
            return Err(Refused::new(Reason::NotYetValid, "token: `nbf` is in the future"));
        }
        let wrong_audience = || Refused::new(Reason::WrongAudience, "token: not for this audience");
        match self.audience_claim {
            AudienceClaim::Aud => {
                let aud = claims.extra.get("aud").ok_or_else(|| bad("no `aud`".into()))?;
                let named = match aud {
                    Value::String(one) => *one == self.audience,
                    Value::Array(many) => many.iter().any(|a| a.as_str() == Some(self.audience.as_str())),
                    _ => false,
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
        if self.audience_claim == AudienceClaim::ClientId
            && claims.extra.get("client_id").and_then(Value::as_str) != Some(self.audience.as_str())
        {
            return Err(wrong_audience());
        }
        if claims.iat > at {
            return Err(Refused::new(Reason::NotYetValid, "token: `iat` is in the future"));
        }
        if claims.org_id.as_deref().is_some_and(|o| o.is_empty() || o.len() > 256 || o.bytes().any(|b| b < 0x20 || b == 0x7f)) {
            return Err(bad("`org_id` is not valid".into()));
        }

        Ok(Verified { subject: claims.sub, expires: claims.exp })
    }

    /// The held key named `kid`, when the held keys may be used at all:
    /// never fetched, or fetched longer ago than the stated age with every
    /// fetch since failing, they verify nothing.
    fn key(&self, kid: &str) -> Result<Option<DecodingKey>, Refused> {
        let cache = self.cache.lock().unwrap();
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
    async fn refresh(&self, seen: u64, kid_miss: bool) {
        // With keys that can be trusted in hand, a token does not wait for
        // a fetch somebody else is making: it is verified with them. An
        // unknown `kid` waits, since only the fetch can settle it; and so
        // does everybody when nothing held can be trusted.
        let wait = kid_miss || !self.cache.lock().unwrap().trusted(self.held_for);
        let _flight = if wait {
            self.flight.lock().await
        } else {
            match self.flight.try_lock() {
                Ok(flight) => flight,
                Err(_) => return,
            }
        };
        let jwks_uri = {
            let mut cache = self.cache.lock().unwrap();
            if cache.generation != seen {
                return;
            }
            // A fetch that failed is not tried again for every token.
            if cache.failed_at.is_some_and(|t| t.elapsed() < self.retry_after) {
                return;
            }
            if kid_miss {
                if cache.kid_miss_at.is_some_and(|t| t.elapsed() < KID_MISS_REFRESH_INTERVAL) {
                    return;
                }
                cache.kid_miss_at = Some(Instant::now());
            }
            cache.jwks_uri.clone()
        };

        let fetched = self.fetch_keys(jwks_uri).await;
        let mut cache = self.cache.lock().unwrap();
        cache.generation += 1;
        match fetched {
            Ok((keys, ttl, jwks_uri)) => {
                cache.last_error = None;
                cache.failed_at = None;
                cache.refetch = false;
                cache.keys = keys;
                cache.ttl = ttl;
                cache.fetched_at = Some(Instant::now());
                cache.jwks_uri = Some(jwks_uri);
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

    async fn fetch_keys(&self, jwks_uri: Option<Url>) -> Result<(HashMap<String, DecodingKey>, Duration, Url), String> {
        let jwks_uri = match jwks_uri {
            Some(uri) => uri,
            None => self.discover().await?,
        };
        let doc = self.fetch.fetch(&jwks_uri).await.map_err(|e| format!("the issuer's keys could not be fetched: {e}"))?;
        let keys = parse_jwks(&doc.body)?;
        Ok((keys, ttl_from_cache_control(doc.cache_control.as_deref()), jwks_uri))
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
        if !trusted_jwks_uri(&self.url, &jwks_uri) {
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
