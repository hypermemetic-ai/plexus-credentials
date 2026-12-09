//! The `oidc` kind against a local issuer: generic, Auth0 and WorkOS.

#![cfg(feature = "oidc")]

mod support;

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use plexus_auth_core::adapters::{ClaimMap, OidcAdapter};
use plexus_auth_core::identity::{Authenticator, Presentation};
use plexus_credentials::oidc::Oidc;
use plexus_credentials::{Kind, Reason};
use serde_json::{Value, json};
use support::{LocalIssuer, TestKey, mint, now};

const AUDIENCE: &str = "https://studio.example";

fn claims(issuer: &str, at: i64) -> Value {
    json!({ "iss": issuer, "aud": AUDIENCE, "sub": "user-1", "exp": at + 600, "iat": at - 5 })
}

fn with(mut claims: Value, name: &str, value: Value) -> Value {
    claims[name] = value;
    claims
}

async fn reason(kind: &Oidc, token: &str, at: i64) -> Reason {
    kind.verify(token, at).await.expect_err("refused").reason
}

/// What today's adapter makes of the same token (at the system's time,
/// which is the only time it reads).
async fn today(adapter: &OidcAdapter, token: &str) -> Option<String> {
    let presented = Presentation::Bearer { token: token.to_string() };
    adapter.authenticate(&presented).await.ok().map(|a| a.principal().to_string())
}

// ── the same principal ─────────────────────────────────────────────────

#[tokio::test]
async fn a_generic_issuers_token_is_the_same_principal_as_todays_adapter() {
    let issuer = LocalIssuer::start("k1").await;
    let kind = Oidc::generic("logto", &issuer.url, AUDIENCE).unwrap();
    let theirs = OidcAdapter::generic("logto", &issuer.url, AUDIENCE, ClaimMap::default()).unwrap();
    let at = now();

    for (sub, principal) in [
        ("user-1", "oidc:logto/user-1"),
        ("google-oauth2|1234", "oidc:logto/google-oauth2|1234"),
        ("a:b c%\"\\é", "oidc:logto/a%3Ab%20c%25%22%5C%C3%A9"),
    ] {
        let token = mint("k1", TestKey::One, with(claims(&issuer.url, at), "sub", json!(sub)));
        let ours = kind.verify(&token, at).await.expect("accepted here");
        assert_eq!(ours, principal);
        assert_eq!(Some(ours), today(&theirs, &token).await, "today's adapter, for {sub:?}");
    }
}

#[tokio::test]
async fn an_auth0_token_is_the_same_principal_as_todays_adapter() {
    let issuer = LocalIssuer::start("acme-1").await;
    // Auth0 writes its issuer with a `/` at the end, and an audience list.
    let domain = format!("{}/", issuer.url);
    let kind = Oidc::auth0(&domain, AUDIENCE).unwrap();
    let theirs = OidcAdapter::auth0(&domain, AUDIENCE, None).unwrap();
    let at = now();

    let token = mint("acme-1", TestKey::One, json!({
        "iss": domain, "aud": [AUDIENCE, "https://acme.auth0.com/userinfo"], "sub": "auth0|64f1ab",
        "exp": at + 600, "iat": at - 5, "nickname": "ada", "https://studio.example/roles": ["admin"],
    }));
    let ours = kind.verify(&token, at).await.expect("accepted here");
    assert_eq!(ours, "oidc:auth0/auth0|64f1ab");
    assert_eq!(Some(ours), today(&theirs, &token).await);
    assert_eq!(kind.name(), "auth0");
}

#[tokio::test]
async fn a_workos_token_is_the_same_principal_as_todays_adapter() {
    const CLIENT: &str = "client_01M4GRE0HND6SKGPV780GPTYDX";
    let issuer = LocalIssuer::start_at("/user_management/client_01M4GRE0HND6SKGPV780GPTYDX", "sso_oidc_key_pair_1").await;
    let base = issuer.url.split("/user_management").next().unwrap();
    let kind = Oidc::workos(CLIENT, Some(base)).unwrap();
    let theirs = OidcAdapter::workos(CLIENT, Some(base)).unwrap();
    assert_eq!(kind.issuer().name(), issuer.url);
    let at = now();

    // A WorkOS access token: no `aud`; the client it was issued to in `client_id`.
    let access = |client: &str| {
        mint("sso_oidc_key_pair_1", TestKey::One, json!({
            "iss": issuer.url, "sub": "user_01HXYZ8K2M", "client_id": client, "sid": "session_01ABC",
            "org_id": "org_01ABC", "roles": ["member"], "exp": at + 300, "iat": at - 5,
        }))
    };
    let ours = kind.verify(&access(CLIENT), at).await.expect("accepted here");
    assert_eq!(ours, "oidc:workos/user_01HXYZ8K2M");
    assert_eq!(Some(ours), today(&theirs, &access(CLIENT)).await);

    // another client of the same account
    let other = access("client_01OTHER");
    assert_eq!(reason(&kind, &other, at).await, Reason::WrongAudience);
    assert_eq!(today(&theirs, &other).await, None);

    assert_eq!(Oidc::workos(CLIENT, None).unwrap().issuer().name(), format!("https://api.workos.com/user_management/{CLIENT}"));
}

// ── a token of the wrong issuer ────────────────────────────────────────

#[tokio::test]
async fn a_token_signed_by_a_key_the_issuer_does_not_publish_is_refused() {
    let issuer = LocalIssuer::start("k1").await;
    let kind = Oidc::generic("logto", &issuer.url, AUDIENCE).unwrap();
    let theirs = OidcAdapter::generic("logto", &issuer.url, AUDIENCE, ClaimMap::default()).unwrap();
    let at = now();

    // a key id the issuer never published
    let unknown = mint("k9", TestKey::Two, claims(&issuer.url, at));
    assert_eq!(reason(&kind, &unknown, at).await, Reason::UnknownKey);
    assert_eq!(today(&theirs, &unknown).await, None);

    // another key, under a published key's id
    let forged = mint("k1", TestKey::Two, claims(&issuer.url, at));
    assert_eq!(reason(&kind, &forged, at).await, Reason::Signature);
    assert_eq!(today(&theirs, &forged).await, None);

    // the issuer's own key is good
    assert!(kind.verify(&mint("k1", TestKey::One, claims(&issuer.url, at)), at).await.is_ok());
}

#[tokio::test]
async fn a_token_for_another_audience_is_refused() {
    let issuer = LocalIssuer::start("k1").await;
    let kind = Oidc::generic("logto", &issuer.url, AUDIENCE).unwrap();
    let theirs = OidcAdapter::generic("logto", &issuer.url, AUDIENCE, ClaimMap::default()).unwrap();
    let at = now();

    // (an `aud` that is no string and no list of them is malformed: `shapes`, below)
    for aud in [json!("https://other.example"), json!(["https://other.example", "x"]), json!([])] {
        let token = mint("k1", TestKey::One, with(claims(&issuer.url, at), "aud", aud.clone()));
        assert_eq!(reason(&kind, &token, at).await, Reason::WrongAudience, "{aud}");
        assert_eq!(today(&theirs, &token).await, None, "{aud}: today's adapter");
    }
}

#[tokio::test]
async fn an_expired_token_is_refused() {
    let issuer = LocalIssuer::start("k1").await;
    let kind = Oidc::generic("logto", &issuer.url, AUDIENCE).unwrap();
    let theirs = OidcAdapter::generic("logto", &issuer.url, AUDIENCE, ClaimMap::default()).unwrap();
    let at = now();

    let token = mint("k1", TestKey::One, with(claims(&issuer.url, at), "exp", json!(at - 1)));
    assert_eq!(reason(&kind, &token, at).await, Reason::Expired);
    assert_eq!(today(&theirs, &token).await, None);

    // No leeway, and the time is the caller's: good until `exp`, refused the second after.
    let token = mint("k1", TestKey::One, with(claims(&issuer.url, at), "exp", json!(at + 600)));
    assert!(kind.verify(&token, at + 600).await.is_ok());
    assert_eq!(reason(&kind, &token, at + 601).await, Reason::Expired);
}

#[tokio::test]
async fn each_of_the_three_refusals_has_its_own_reason() {
    let issuer = LocalIssuer::start("k1").await;
    let kind = Oidc::generic("logto", &issuer.url, AUDIENCE).unwrap();
    let at = now();
    let unpublished = mint("k9", TestKey::Two, claims(&issuer.url, at));
    let elsewhere = mint("k1", TestKey::One, with(claims(&issuer.url, at), "aud", json!("other")));
    let old = mint("k1", TestKey::One, with(claims(&issuer.url, at), "exp", json!(at - 1)));
    let reasons = [reason(&kind, &unpublished, at).await, reason(&kind, &elsewhere, at).await, reason(&kind, &old, at).await];
    assert_eq!(reasons, [Reason::UnknownKey, Reason::WrongAudience, Reason::Expired]);
    assert!(!kind.verify(&old, at).await.unwrap_err().detail.is_empty());
}

#[tokio::test]
async fn another_issuers_token_is_another_kinds() {
    let issuer = LocalIssuer::start("k1").await;
    let other = LocalIssuer::start("k1").await;
    let kind = Oidc::generic("logto", &issuer.url, AUDIENCE).unwrap();
    let at = now();
    // signed with the very key this issuer publishes, but saying it is the other's
    let token = mint("k1", TestKey::One, claims(&other.url, at));
    assert_eq!(reason(&kind, &token, at).await, Reason::NotThisKind);
    for value in ["", "plexus-key.abc", "a.b.c", "not a token"] {
        assert_eq!(reason(&kind, value, at).await, Reason::NotThisKind, "{value:?}");
    }
    assert_eq!(issuer.jwks_fetches(), 0, "nothing was fetched for a token that is not this issuer's");
}

// ── the other refusals ─────────────────────────────────────────────────

#[tokio::test]
async fn a_token_dated_ahead_of_the_time_is_refused_as_not_yet_valid() {
    let issuer = LocalIssuer::start("k1").await;
    let kind = Oidc::generic("logto", &issuer.url, AUDIENCE).unwrap();
    let theirs = OidcAdapter::generic("logto", &issuer.url, AUDIENCE, ClaimMap::default()).unwrap();
    let at = now();
    for claim in ["nbf", "iat"] {
        let token = mint("k1", TestKey::One, with(claims(&issuer.url, at), claim, json!(at + 120)));
        assert_eq!(reason(&kind, &token, at).await, Reason::NotYetValid, "{claim}");
        assert_eq!(today(&theirs, &token).await, None, "{claim}: today's adapter");
        assert!(kind.verify(&token, at + 120).await.is_ok(), "{claim}, at its time");
    }
}

#[tokio::test]
async fn a_token_that_is_not_well_formed_is_refused_as_malformed() {
    let issuer = LocalIssuer::start("k1").await;
    let kind = Oidc::generic("logto", &issuer.url, AUDIENCE).unwrap();
    let theirs = OidcAdapter::generic("logto", &issuer.url, AUDIENCE, ClaimMap::default()).unwrap();
    let at = now();
    let rsa = EncodingKey::from_rsa_pem(include_bytes!("fixtures/key-1.pem")).unwrap();
    let without = |name: &str| {
        let mut c = claims(&issuer.url, at);
        c.as_object_mut().unwrap().remove(name);
        mint("k1", TestKey::One, c)
    };
    let wrong: [(&str, String); 8] = [
        ("signed with a shared secret", support::mint_with(
            Header { kid: Some("k1".into()), ..Header::new(Algorithm::HS256) },
            &EncodingKey::from_secret(b"secret"),
            claims(&issuer.url, at),
        )),
        ("no key id", support::mint_with(Header::new(Algorithm::RS256), &rsa, claims(&issuer.url, at))),
        ("no subject", without("sub")),
        ("no expiry", without("exp")),
        ("no issue time", without("iat")),
        ("no audience", without("aud")),
        ("an empty subject", mint("k1", TestKey::One, with(claims(&issuer.url, at), "sub", json!("")))),
        ("roles that are not a list", mint("k1", TestKey::One, with(claims(&issuer.url, at), "roles", json!("admin")))),
    ];
    for (what, token) in wrong {
        assert_eq!(reason(&kind, &token, at).await, Reason::Malformed, "{what}");
        assert_eq!(today(&theirs, &token).await, None, "{what}: today's adapter");
    }
}

// ── the issuer's keys ──────────────────────────────────────────────────

#[tokio::test]
async fn the_keys_are_fetched_once_and_a_new_key_is_found_by_one_refetch() {
    let issuer = LocalIssuer::start("k1").await;
    let kind = Oidc::generic("logto", &issuer.url, AUDIENCE).unwrap();
    let at = now();
    for _ in 0..5 {
        kind.verify(&mint("k1", TestKey::One, claims(&issuer.url, at)), at).await.unwrap();
    }
    assert_eq!((issuer.discovery_hits.load(std::sync::atomic::Ordering::SeqCst), issuer.jwks_fetches()), (1, 1));

    // the issuer rotates a second key in
    issuer.publish(&[("k1", TestKey::One), ("k2", TestKey::Two)]);
    kind.verify(&mint("k2", TestKey::Two, claims(&issuer.url, at)), at).await.expect("the new key is found");
    assert_eq!(issuer.jwks_fetches(), 2);

    // unknown key ids inside the same minute cost no further fetch
    for kid in ["k7", "k8", "k9"] {
        assert_eq!(reason(&kind, &mint(kid, TestKey::Two, claims(&issuer.url, at)), at).await, Reason::UnknownKey);
    }
    assert_eq!(issuer.jwks_fetches(), 2);

    // a key the issuer withdrew is gone at the next fetch
    issuer.publish(&[("k2", TestKey::Two)]);
    kind.issuer().refetch_next();
    assert_eq!(reason(&kind, &mint("k1", TestKey::One, claims(&issuer.url, at)), at).await, Reason::UnknownKey);
}

#[tokio::test]
async fn an_issuer_that_cannot_be_reached_is_unavailable_not_a_verdict() {
    let nowhere = support::closed_port().await;
    let kind = Oidc::generic("logto", &nowhere, AUDIENCE).unwrap();
    let at = now();
    assert_eq!(reason(&kind, &mint("k1", TestKey::One, claims(&nowhere, at)), at).await, Reason::Unavailable);
}

#[tokio::test]
async fn a_discovery_document_naming_another_issuer_is_not_trusted() {
    let issuer = LocalIssuer::start("k1").await;
    issuer.say_issuer("https://somebody-else.example");
    let kind = Oidc::generic("logto", &issuer.url, AUDIENCE).unwrap();
    let at = now();
    let refused = kind.verify(&mint("k1", TestKey::One, claims(&issuer.url, at)), at).await.unwrap_err();
    assert_eq!(refused.reason, Reason::Unavailable);
    assert!(refused.detail.contains("somebody-else"), "{refused}");
    assert_eq!(issuer.jwks_fetches(), 0);
}

#[tokio::test]
async fn held_keys_go_on_being_used_while_the_issuer_is_away() {
    use plexus_credentials::rs256::{Document, Fetch, Fetching, Http, Issuer};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// The issuer over HTTP, until it is switched off.
    struct Switched(Http, Arc<AtomicBool>);
    impl Fetch for Switched {
        fn fetch<'a>(&'a self, url: &'a url::Url) -> Fetching<'a> {
            Box::pin(async move {
                if self.1.load(Ordering::SeqCst) {
                    return Err::<Document, _>("switched off".to_string());
                }
                self.0.fetch(url).await
            })
        }
    }

    let issuer = LocalIssuer::start("k1").await;
    let off = Arc::new(AtomicBool::new(false));
    let fetch = Arc::new(Switched(Http::new(), off.clone()));
    let kind = Oidc::over("logto", Issuer::new(&issuer.url, AUDIENCE).unwrap().fetched_by(fetch)).unwrap();
    let at = now();
    let token = mint("k1", TestKey::One, claims(&issuer.url, at));
    kind.verify(&token, at).await.unwrap();

    off.store(true, Ordering::SeqCst);
    kind.issuer().refetch_next();
    kind.verify(&token, at).await.expect("the held keys still verify");
    // and still with no leeway
    assert_eq!(reason(&kind, &token, at + 601).await, Reason::Expired);
}

// ── configuration ──────────────────────────────────────────────────────

#[test]
fn an_issuer_is_https_or_loopback_and_a_provider_is_a_short_name() {
    for issuer in ["http://idp.example.com", "ftp://127.0.0.1", "not a url", ""] {
        assert!(Oidc::generic("logto", issuer, AUDIENCE).is_err(), "{issuer:?}");
        assert!(OidcAdapter::generic("logto", issuer, AUDIENCE, ClaimMap::default()).is_err(), "{issuer:?}: today's");
    }
    for issuer in ["https://idp.example.com", "http://127.0.0.1:9", "http://localhost:9/t", "http://[::1]:9"] {
        assert!(Oidc::generic("logto", issuer, AUDIENCE).is_ok(), "{issuer:?}");
        assert!(OidcAdapter::generic("logto", issuer, AUDIENCE, ClaimMap::default()).is_ok(), "{issuer:?}: today's");
    }
    for provider in ["", "Auth0", "a b", "a/b", &"x".repeat(33)] {
        assert!(Oidc::generic(provider, "https://idp.example.com", AUDIENCE).is_err(), "{provider:?}");
        assert!(OidcAdapter::generic(provider, "https://idp.example.com", AUDIENCE, ClaimMap::default()).is_err(), "{provider:?}: today's");
    }
    for audience in ["", "a\nb", &"x".repeat(257)] {
        assert!(Oidc::generic("logto", "https://idp.example.com", audience).is_err(), "{audience:?}");
    }
}

#[test]
fn two_issuers_under_one_provider_name_are_refused() {
    let generic = |provider: &str, issuer: &str, audience: &str| Oidc::generic(provider, issuer, audience).unwrap();

    // one name, two issuers: the subject `user-1` of each would be one principal
    let (a, b) = (generic("logto", "https://a.example", AUDIENCE), generic("logto", "https://b.example", AUDIENCE));
    let refused = Oidc::distinct([&a, &b]).unwrap_err();
    for part in ["logto", "https://a.example", "https://b.example"] {
        assert!(refused.0.contains(part), "{refused} names {part}");
    }
    // the configurations that fix the name: two Auth0 tenants, two WorkOS clients
    let tenants = [Oidc::auth0("https://one.auth0.com/", AUDIENCE).unwrap(), Oidc::auth0("https://two.auth0.com/", AUDIENCE).unwrap()];
    assert!(Oidc::distinct(&tenants).unwrap_err().0.contains("auth0"));
    let clients = [Oidc::workos("client_a", None).unwrap(), Oidc::workos("client_b", None).unwrap()];
    assert!(Oidc::distinct(&clients).is_err());
    // wherever in the list the two are
    let c = generic("keycloak", "https://c.example", AUDIENCE);
    assert!(Oidc::distinct([&a, &c, &tenants[0], &b]).is_err());

    // each issuer under a name of its own
    let renamed = Oidc::over("auth0-two", plexus_credentials::rs256::Issuer::new("https://two.auth0.com/", AUDIENCE).unwrap()).unwrap();
    assert_eq!(Oidc::distinct([&a, &c, &tenants[0], &renamed]), Ok(()));
    // one issuer twice under one name is the same people: two audiences, or a `/` at its end
    let again = [generic("logto", "https://a.example/", "https://other.example"), generic("logto", "https://a.example", AUDIENCE)];
    assert_eq!(Oidc::distinct(&again), Ok(()));
    assert_eq!(Oidc::distinct(Vec::<&Oidc>::new()), Ok(()));
}

// ── an issuer that is away ─────────────────────────────────────────────

mod away {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::time::Duration;

    use plexus_credentials::rs256::{Document, Fetch, Fetching, Http, Issuer};

    use super::*;

    /// The issuer over HTTP, until it is switched off: then every fetch
    /// fails, after hanging for as long as it was told to.
    struct Wire {
        http: Http,
        off: AtomicBool,
        hang_ms: AtomicU64,
        asked: AtomicUsize,
    }

    impl Wire {
        fn new() -> Arc<Self> {
            Arc::new(Self { http: Http::new(), off: AtomicBool::new(false), hang_ms: AtomicU64::new(0), asked: AtomicUsize::new(0) })
        }

        fn asked(&self) -> usize {
            self.asked.load(Ordering::SeqCst)
        }
    }

    impl Fetch for Wire {
        fn fetch<'a>(&'a self, url: &'a url::Url) -> Fetching<'a> {
            Box::pin(async move {
                self.asked.fetch_add(1, Ordering::SeqCst);
                if self.off.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(self.hang_ms.load(Ordering::SeqCst))).await;
                    return Err::<Document, _>("switched off".to_string());
                }
                self.http.fetch(url).await
            })
        }
    }

    /// What a hundred tokens presented at once, then a hundred one after
    /// another, are each answered.
    async fn two_hundred(kind: &Arc<Oidc>, token: &str, at: i64) -> Vec<Result<String, Reason>> {
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..100 {
            let (kind, token) = (kind.clone(), token.to_string());
            tasks.spawn(async move { kind.verify(&token, at).await.map_err(|r| r.reason) });
        }
        let mut answers = tasks.join_all().await;
        for _ in 0..100 {
            answers.push(kind.verify(token, at).await.map_err(|r| r.reason));
        }
        answers
    }

    #[tokio::test]
    async fn held_keys_are_not_trusted_past_their_stated_age_and_a_hundred_tokens_cause_one_fetch() {
        let issuer = LocalIssuer::start("k1").await;
        let wire = Wire::new();
        let configured = Issuer::new(&issuer.url, AUDIENCE).unwrap().fetched_by(wire.clone()).held_for(Duration::from_millis(600));
        let kind = Arc::new(Oidc::over("logto", configured).unwrap());
        let at = now();
        let token = mint("k1", TestKey::One, claims(&issuer.url, at));
        kind.verify(&token, at).await.expect("the issuer is there");

        // the issuer goes away for longer than the stated age, and the key set's time comes up
        wire.off.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(800)).await;
        kind.issuer().refetch_next();
        let before = wire.asked();

        let answers = two_hundred(&kind, &token, at).await;
        assert!(answers.iter().all(|a| *a == Err(Reason::Unavailable)), "{answers:?}");
        assert_eq!(wire.asked() - before, 1, "two hundred tokens, one fetch");
        let refused = kind.verify(&token, at).await.unwrap_err();
        assert!(refused.detail.contains("switched off"), "{refused}");

        // the issuer is back: nothing asks it before the interval is up, unless the application says to
        wire.off.store(false, Ordering::SeqCst);
        assert_eq!(reason(&kind, &token, at).await, Reason::Unavailable);
        assert_eq!(wire.asked() - before, 1);
        kind.issuer().refetch_next();
        kind.verify(&token, at).await.expect("fetched again");
    }

    #[tokio::test]
    async fn an_age_shorter_than_the_key_sets_time_fetches_again_when_it_is_up() {
        let issuer = LocalIssuer::start("k1").await;
        let wire = Wire::new();
        let configured = Issuer::new(&issuer.url, AUDIENCE).unwrap().fetched_by(wire.clone()).held_for(Duration::from_millis(500));
        let kind = Oidc::over("logto", configured).unwrap();
        let at = now();
        let token = mint("k1", TestKey::One, claims(&issuer.url, at));
        kind.verify(&token, at).await.unwrap();
        kind.verify(&token, at).await.unwrap();
        assert_eq!(issuer.jwks_fetches(), 1);
        // the issuer withdraws the key; the key set said to keep it an hour
        issuer.publish(&[("k2", TestKey::Two)]);
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(reason(&kind, &token, at).await, Reason::UnknownKey);
        assert_eq!(issuer.jwks_fetches(), 2);
        kind.verify(&mint("k2", TestKey::Two, claims(&issuer.url, at)), at).await.expect("the key published now");
    }

    #[tokio::test]
    async fn a_key_rotated_in_is_found_by_a_token_that_did_not_wait_for_the_fetch() {
        let issuer = LocalIssuer::start("k1").await;
        let kind = Oidc::generic("logto", &issuer.url, AUDIENCE).unwrap();
        let at = now();
        kind.verify(&mint("k1", TestKey::One, claims(&issuer.url, at)), at).await.unwrap();
        issuer.publish(&[("k1", TestKey::One), ("k2", TestKey::Two)]);
        kind.issuer().refetch_next();
        kind.verify(&mint("k2", TestKey::Two, claims(&issuer.url, at)), at).await.expect("found by the fetch that was due");
        assert_eq!(issuer.jwks_fetches(), 2, "and by that one fetch");
    }

    #[tokio::test]
    async fn an_issuer_never_reached_is_asked_once_an_interval_not_once_a_token() {
        let issuer = LocalIssuer::start("k1").await;
        let wire = Wire::new();
        wire.off.store(true, Ordering::SeqCst);
        let configured = Issuer::new(&issuer.url, AUDIENCE).unwrap().fetched_by(wire.clone()).retrying_after(Duration::from_millis(700));
        let kind = Arc::new(Oidc::over("logto", configured).unwrap());
        let at = now();
        let token = mint("k1", TestKey::One, claims(&issuer.url, at));
        // tokens anybody can make: unsigned, naming this issuer
        let unsigned = format!("{}.x", token.rsplit_once('.').unwrap().0);

        let mut answers = two_hundred(&kind, &token, at).await;
        answers.extend(two_hundred(&kind, &unsigned, at).await);
        assert!(answers.iter().all(|a| *a == Err(Reason::Unavailable)), "{answers:?}");
        assert_eq!(wire.asked(), 1, "four hundred tokens, one fetch");

        // back before the interval is up: still not asked; after it: asked, and the token verifies
        wire.off.store(false, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(900)).await;
        kind.verify(&token, at).await.expect("fetched once the interval was up");
        assert_eq!(wire.asked(), 3, "discovery and the key set");
    }

    #[tokio::test]
    async fn within_their_age_held_keys_verify_and_nobody_waits_behind_a_fetch_that_hangs() {
        let issuer = LocalIssuer::start("k1").await;
        let wire = Wire::new();
        let kind = Arc::new(Oidc::over("logto", Issuer::new(&issuer.url, AUDIENCE).unwrap().fetched_by(wire.clone())).unwrap());
        let at = now();
        let token = mint("k1", TestKey::One, claims(&issuer.url, at));
        kind.verify(&token, at).await.unwrap();

        // the issuer stops answering: a fetch hangs for three seconds before it fails
        wire.off.store(true, Ordering::SeqCst);
        wire.hang_ms.store(3000, Ordering::SeqCst);
        kind.issuer().refetch_next();
        let before = wire.asked();
        let fetching = tokio::spawn({
            let (kind, token) = (kind.clone(), token.clone());
            async move { kind.verify(&token, at).await }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(wire.asked() - before, 1, "the one fetch is on its way");

        // meanwhile every other sign-in is answered from the held keys, at once
        for _ in 0..20 {
            let answered = tokio::time::timeout(Duration::from_millis(500), kind.verify(&token, at)).await;
            assert!(answered.expect("answered without waiting for the fetch").is_ok());
        }
        // the one that fetched is answered from them too, once its fetch has failed
        fetching.await.unwrap().expect("the held keys still verify");
        assert_eq!(wire.asked() - before, 1);
        kind.verify(&token, at).await.expect("and go on verifying, inside their age");
        assert_eq!(wire.asked() - before, 1, "the failed fetch is not tried again inside its interval");
    }
}

// ── when a token ends ──────────────────────────────────────────────────

#[tokio::test]
async fn a_token_with_ten_seconds_left_is_known_to_end_in_ten_seconds() {
    let issuer = LocalIssuer::start("k1").await;
    let kind = Oidc::generic("logto", &issuer.url, AUDIENCE).unwrap();
    let at = now();
    let token = mint("k1", TestKey::One, with(claims(&issuer.url, at), "exp", json!(at + 10)));
    let proved = kind.prove(&token, at).await.expect("accepted");
    assert_eq!(proved.principal, "oidc:logto/user-1");
    assert_eq!(proved.ends, Some(at + 10), "its `exp`");
    assert_eq!(proved.ends.unwrap() - at, 10, "it ends in ten seconds");
    // the end is the last second it verifies at, and `verify` answers the same principal
    assert_eq!(kind.verify(&token, at + 10).await.unwrap(), proved.principal);
    assert_eq!(reason(&kind, &token, at + 11).await, Reason::Expired);
    assert_eq!(kind.prove(&token, at + 11).await.unwrap_err().reason, Reason::Expired);
    // an end is whatever the issuer signed, however far off: a ceiling, never a wish
    let long = mint("k1", TestKey::One, with(claims(&issuer.url, at), "exp", json!(i64::MAX)));
    assert_eq!(kind.prove(&long, at).await.unwrap().ends, Some(i64::MAX));
    // and nobody but the issuer says it: an `exp` rewritten in the payload breaks the signature
    let (head, rest) = token.split_once('.').unwrap();
    let (_, sig) = rest.split_once('.').unwrap();
    let forged_claims = with(claims(&issuer.url, at), "exp", json!(at + 86_400));
    let forged = mint("k1", TestKey::Two, forged_claims);
    let forged_payload = forged.split('.').nth(1).unwrap();
    assert_eq!(kind.prove(&format!("{head}.{forged_payload}.{sig}"), at).await.unwrap_err().reason, Reason::Signature);
}

// ── a key set that moves ───────────────────────────────────────────────

mod moved {
    use std::time::Duration;

    use plexus_credentials::rs256::Issuer;

    use super::*;

    #[tokio::test]
    async fn a_key_withdrawn_as_the_key_set_moves_stops_verifying_within_the_stated_age() {
        let issuer = LocalIssuer::start("k1").await;
        let age = Duration::from_millis(1000);
        let kind = Oidc::over("logto", Issuer::new(&issuer.url, AUDIENCE).unwrap().held_for(age)).unwrap();
        let at = now();
        let withdrawn = mint("k1", TestKey::One, claims(&issuer.url, at));
        kind.verify(&withdrawn, at).await.expect("published");

        // the issuer moves its key set and withdraws `k1`; the address it left still answers, with `k1`
        issuer.move_keys_to("/keys-2.json", &[("k2", TestKey::Two)], true);
        tokio::time::sleep(age + Duration::from_millis(100)).await;
        assert_eq!(reason(&kind, &withdrawn, at).await, Reason::UnknownKey, "past the stated age, the withdrawn key verifies nothing");
        kind.verify(&mint("k2", TestKey::Two, claims(&issuer.url, at)), at).await.expect("the key published where the key set is now");
        assert_eq!(reason(&kind, &withdrawn, at).await, Reason::UnknownKey);
    }

    #[tokio::test]
    async fn a_key_set_that_moved_is_found_when_the_address_it_left_stops_answering() {
        let issuer = LocalIssuer::start("k1").await;
        let kind = Oidc::generic("logto", &issuer.url, AUDIENCE).unwrap();
        let at = now();
        let old = mint("k1", TestKey::One, claims(&issuer.url, at));
        kind.verify(&old, at).await.expect("published");
        assert_eq!((issuer.discoveries(), issuer.jwks_fetches()), (1, 1));

        issuer.move_keys_to("/keys-2.json", &[("k2", TestKey::Two)], false);
        // a token of the new key is found by the one refetch an unknown key id is allowed
        kind.verify(&mint("k2", TestKey::Two, claims(&issuer.url, at)), at).await.expect("found where discovery says the key set is now");
        assert_eq!(reason(&kind, &old, at).await, Reason::UnknownKey);
        assert_eq!((issuer.discoveries(), issuer.jwks_fetches()), (2, 2), "one fetch: discovery, then the key set where it is");
    }

    #[tokio::test]
    async fn discovery_is_asked_again_at_every_fetch_of_the_keys() {
        let issuer = LocalIssuer::start("k1").await;
        let kind = Oidc::generic("logto", &issuer.url, AUDIENCE).unwrap();
        let at = now();
        let token = mint("k1", TestKey::One, claims(&issuer.url, at));
        for fetches in 1..=3 {
            kind.verify(&token, at).await.unwrap();
            kind.verify(&token, at).await.unwrap();
            assert_eq!((issuer.discoveries(), issuer.jwks_fetches()), (fetches, fetches));
            kind.issuer().refetch_next();
        }
    }

    #[tokio::test]
    async fn a_discovery_that_turns_bad_replaces_no_keys_and_is_not_followed() {
        let issuer = LocalIssuer::start("k1").await;
        let age = Duration::from_millis(900);
        let configured = Issuer::new(&issuer.url, AUDIENCE).unwrap().held_for(age).retrying_after(Duration::from_millis(50));
        let kind = Oidc::over("logto", configured).unwrap();
        let at = now();
        let token = mint("k1", TestKey::One, claims(&issuer.url, at));
        kind.verify(&token, at).await.unwrap();

        // discovery now names a key set on another origin over http, publishing another key under `k1`
        let elsewhere = LocalIssuer::start("k1").await;
        elsewhere.publish(&[("k1", TestKey::Two)]);
        issuer.say_keys_at(&format!("{}/jwks.json", elsewhere.url));
        kind.issuer().refetch_next();
        let theirs = mint("k1", TestKey::Two, claims(&issuer.url, at));
        assert_eq!(reason(&kind, &theirs, at).await, Reason::Signature, "the keys held are still the issuer's own");
        kind.verify(&token, at).await.expect("and still verify, inside their age");
        assert_eq!(elsewhere.jwks_fetches(), 0, "the address was never asked");
        assert_eq!(issuer.jwks_fetches(), 1, "nor the old one, behind discovery's back");

        // it stays bad for longer than the age: nothing verifies, and the old address is not fallen back on
        tokio::time::sleep(age + Duration::from_millis(100)).await;
        let refused = kind.verify(&token, at).await.unwrap_err();
        assert_eq!(refused.reason, Reason::Unavailable);
        assert!(refused.detail.contains("neither https nor on the issuer's origin"), "{refused}");
        assert_eq!(reason(&kind, &theirs, at).await, Reason::Unavailable);
        assert_eq!((issuer.jwks_fetches(), elsewhere.jwks_fetches()), (1, 0));

        // and a discovery that stops naming this issuer is no better
        issuer.say_keys_at(&format!("{}/jwks.json", issuer.url));
        issuer.say_issuer("https://somebody-else.example");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(reason(&kind, &token, at).await, Reason::Unavailable);
        assert_eq!(issuer.jwks_fetches(), 1);
    }
}

// ── a caller that hangs up ─────────────────────────────────────────────

mod hung_up {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::time::Duration;

    use plexus_credentials::rs256::{Fetch, Fetching, Http, Issuer};

    use super::*;

    /// The issuer over HTTP, each document after a wait.
    struct Slow {
        http: Http,
        wait_ms: AtomicU64,
        asked: AtomicUsize,
        answered: AtomicUsize,
    }

    impl Slow {
        fn new() -> Arc<Self> {
            Arc::new(Self { http: Http::new(), wait_ms: AtomicU64::new(0), asked: AtomicUsize::new(0), answered: AtomicUsize::new(0) })
        }
        fn asked(&self) -> usize {
            self.asked.load(Ordering::SeqCst)
        }
        fn answered(&self) -> usize {
            self.answered.load(Ordering::SeqCst)
        }
    }

    impl Fetch for Slow {
        fn fetch<'a>(&'a self, url: &'a url::Url) -> Fetching<'a> {
            Box::pin(async move {
                self.asked.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(self.wait_ms.load(Ordering::SeqCst))).await;
                let document = self.http.fetch(url).await;
                self.answered.fetch_add(1, Ordering::SeqCst);
                document
            })
        }
    }

    async fn started() -> (LocalIssuer, Arc<Slow>, Arc<Oidc>, i64) {
        let issuer = LocalIssuer::start("k1").await;
        let slow = Slow::new();
        let kind = Arc::new(Oidc::over("logto", Issuer::new(&issuer.url, AUDIENCE).unwrap().fetched_by(slow.clone())).unwrap());
        let at = now();
        kind.verify(&mint("k1", TestKey::One, claims(&issuer.url, at)), at).await.expect("the issuer is there");
        (issuer, slow, kind, at)
    }

    #[tokio::test]
    async fn hanging_up_on_an_unknown_key_id_does_not_spend_the_allowance_for_the_next() {
        let (issuer, slow, kind, at) = started().await;
        issuer.publish(&[("k1", TestKey::One), ("k2", TestKey::Two)]);
        slow.wait_ms.store(300, Ordering::SeqCst);

        // anybody can name a key id nobody published, and hang up while the keys are fetched
        let unknown = mint("k9", TestKey::Two, claims(&issuer.url, at));
        assert!(tokio::time::timeout(Duration::from_millis(100), kind.verify(&unknown, at)).await.is_err(), "hung up");

        // the token signed with the key rotated in comes next, inside the same minute
        kind.verify(&mint("k2", TestKey::Two, claims(&issuer.url, at)), at).await.expect("the rotated-in key is found");
    }

    #[tokio::test]
    async fn a_fetch_goes_on_to_its_end_after_its_caller_hangs_up() {
        let (issuer, slow, kind, at) = started().await;
        issuer.publish(&[("k1", TestKey::One), ("k2", TestKey::Two)]);
        slow.wait_ms.store(300, Ordering::SeqCst);
        let before = (slow.asked(), slow.answered(), issuer.jwks_fetches());

        let unknown = mint("k9", TestKey::Two, claims(&issuer.url, at));
        assert!(tokio::time::timeout(Duration::from_millis(100), kind.verify(&unknown, at)).await.is_err(), "hung up");
        // nobody else asks anything; the fetch that was started finishes by itself
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!((slow.asked() - before.0, slow.answered() - before.1), (2, 2), "discovery and the key set, both to their end");
        assert_eq!(issuer.jwks_fetches() - before.2, 1);

        // and it counted: the keys it brought are held, and the allowance it used is used
        slow.wait_ms.store(0, Ordering::SeqCst);
        kind.verify(&mint("k2", TestKey::Two, claims(&issuer.url, at)), at).await.expect("held since that fetch");
        assert_eq!(reason(&kind, &unknown, at).await, Reason::UnknownKey);
        assert_eq!(slow.asked() - before.0, 2, "no further fetch inside the minute");
    }

    #[tokio::test]
    async fn callers_that_all_hang_up_cause_one_fetch_not_one_each() {
        let (issuer, slow, kind, at) = started().await;
        slow.wait_ms.store(250, Ordering::SeqCst);
        let before = slow.asked();

        // the keys are due again, and every caller hangs up before they arrive
        kind.issuer().refetch_next();
        let token = mint("k1", TestKey::One, claims(&issuer.url, at));
        let unknown = mint("k9", TestKey::Two, claims(&issuer.url, at));
        for n in 0..40 {
            let presented = if n % 2 == 0 { &unknown } else { &token };
            let _ = tokio::time::timeout(Duration::from_millis(10), kind.verify(presented, at)).await;
        }
        tokio::time::sleep(Duration::from_millis(1500)).await;
        // one fetch that was due, and at most the one an unknown key id is allowed a minute
        let asked = slow.asked() - before;
        assert!(asked == 2 || asked == 4, "forty callers that hung up cost {asked} documents");
        let settled = slow.asked();
        for _ in 0..20 {
            let _ = tokio::time::timeout(Duration::from_millis(10), kind.verify(&unknown, at)).await;
        }
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(slow.asked() - before <= 4 && slow.asked() - settled <= 2, "{} then {}", settled - before, slow.asked() - settled);
        assert_eq!(slow.asked(), slow.answered(), "every fetch started was finished");
        assert_eq!(issuer.jwks_fetches(), 1 + (slow.asked() - before) / 2);
    }

    #[tokio::test]
    async fn a_fetch_whose_caller_hung_up_and_that_fails_is_a_failed_fetch() {
        let nowhere = support::closed_port().await;
        let slow = Slow::new();
        slow.wait_ms.store(200, Ordering::SeqCst);
        let kind = Oidc::over("logto", Issuer::new(&nowhere, AUDIENCE).unwrap().fetched_by(slow.clone())).unwrap();
        let at = now();
        let token = mint("k1", TestKey::One, claims(&nowhere, at));
        assert!(tokio::time::timeout(Duration::from_millis(50), kind.verify(&token, at)).await.is_err(), "hung up");
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!((slow.asked(), slow.answered()), (1, 1));
        // the failure stands for its interval: the next token is refused at once, and asks nothing
        for _ in 0..10 {
            assert_eq!(reason(&kind, &token, at).await, Reason::Unavailable);
        }
        assert_eq!(slow.asked(), 1);
    }
}

// ── an age with no room in it ──────────────────────────────────────────

mod grace {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use plexus_credentials::rs256::{Document, Fetch, Fetching, Http, Issuer};

    use super::*;

    struct Switched {
        http: Http,
        off: AtomicBool,
        asked: AtomicUsize,
    }

    impl Fetch for Switched {
        fn fetch<'a>(&'a self, url: &'a url::Url) -> Fetching<'a> {
            Box::pin(async move {
                self.asked.fetch_add(1, Ordering::SeqCst);
                if self.off.load(Ordering::SeqCst) {
                    return Err::<Document, _>("switched off".to_string());
                }
                self.http.fetch(url).await
            })
        }
    }

    #[tokio::test]
    async fn an_age_no_longer_than_the_key_sets_time_still_rides_out_a_fetch_that_fails() {
        let issuer = LocalIssuer::start("k1").await;
        issuer.say_cache_control("max-age=3600");
        let wire = Arc::new(Switched { http: Http::new(), off: AtomicBool::new(false), asked: AtomicUsize::new(0) });
        // the keys are trusted for two seconds; their response said to keep them an hour
        let configured = Issuer::new(&issuer.url, AUDIENCE)
            .unwrap()
            .fetched_by(wire.clone())
            .held_for(Duration::from_millis(2000))
            .retrying_after(Duration::from_millis(200));
        let kind = Oidc::over("logto", configured).unwrap();
        let at = now();
        let token = mint("k1", TestKey::One, claims(&issuer.url, at));
        kind.verify(&token, at).await.unwrap();
        let asked = wire.asked.load(Ordering::SeqCst);

        // the issuer is away when half the age is up: the keys are asked for again there, not at the age's end
        wire.off.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(1200)).await;
        kind.verify(&token, at).await.expect("inside the age, the held keys verify");
        assert_eq!(wire.asked.load(Ordering::SeqCst) - asked, 1, "a fetch was tried, with the age only half up");

        // it comes back before the age is up, and nobody was refused
        wire.off.store(false, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(300)).await;
        kind.verify(&token, at).await.expect("fetched again");
        assert_eq!(issuer.jwks_fetches(), 2);
        tokio::time::sleep(Duration::from_millis(900)).await;
        kind.verify(&token, at).await.expect("past the first fetch's age, on the second's keys");

        // away for the whole of an age: then, and only then, everybody is refused
        wire.off.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(2200)).await;
        assert_eq!(reason(&kind, &token, at).await, Reason::Unavailable);
    }

    #[tokio::test]
    async fn an_age_of_nothing_verifies_nothing_and_asks_the_issuer_nothing() {
        let issuer = LocalIssuer::start("k1").await;
        let kind = Oidc::over("logto", Issuer::new(&issuer.url, AUDIENCE).unwrap().held_for(Duration::ZERO)).unwrap();
        let at = now();
        let token = mint("k1", TestKey::One, claims(&issuer.url, at));
        for _ in 0..20 {
            let refused = kind.verify(&token, at).await.unwrap_err();
            assert_eq!(refused.reason, Reason::Unavailable);
            assert!(refused.detail.contains("no time"), "{refused}");
        }
        assert_eq!((issuer.discoveries(), issuer.jwks_fetches()), (0, 0), "not a fetch a token");
        // a token that is not this issuer's is still another kind's
        assert_eq!(reason(&kind, &mint("k1", TestKey::One, claims("https://other.example", at)), at).await, Reason::NotThisKind);
    }
}

// ── a fetch with nobody waiting for it ─────────────────────────────────

mod left_running {
    use std::future::Future;
    use std::pin::pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Wake};
    use std::time::Duration;

    use plexus_credentials::rs256::{Document, Fetch, Fetching, Issuer};

    use super::*;

    const ISSUER: &str = "https://issuer.example";

    #[derive(Clone, Copy, PartialEq)]
    enum Does {
        Answers,
        Hangs,
        Panics,
    }

    /// An issuer with no network behind it: its two documents from memory,
    /// or a fetch that never answers, or one that panics.
    struct Canned {
        does: Mutex<Does>,
        kid: Mutex<&'static str>,
        asked: AtomicUsize,
    }

    impl Canned {
        fn new() -> Arc<Self> {
            Arc::new(Self { does: Mutex::new(Does::Answers), kid: Mutex::new("k1"), asked: AtomicUsize::new(0) })
        }
        fn now(&self, does: Does) {
            *self.does.lock().unwrap() = does;
        }
        fn asked(&self) -> usize {
            self.asked.load(Ordering::SeqCst)
        }
    }

    impl Fetch for Canned {
        fn fetch<'a>(&'a self, url: &'a url::Url) -> Fetching<'a> {
            Box::pin(async move {
                self.asked.fetch_add(1, Ordering::SeqCst);
                let does = *self.does.lock().unwrap();
                match does {
                    Does::Hangs => std::future::pending::<()>().await,
                    Does::Panics => panic!("a fetcher that panics (this test's own)"),
                    Does::Answers => {}
                }
                let body = if url.path().ends_with("/openid-configuration") {
                    json!({ "issuer": ISSUER, "jwks_uri": format!("{ISSUER}/jwks.json") }).to_string()
                } else {
                    let mut jwk: Value = serde_json::from_str(include_str!("fixtures/key-1.jwk.json")).unwrap();
                    jwk["kid"] = json!(*self.kid.lock().unwrap());
                    json!({ "keys": [jwk] }).to_string()
                };
                Ok(Document { body, cache_control: None })
            })
        }
    }

    fn kind(canned: &Arc<Canned>) -> Oidc {
        let configured = Issuer::new(ISSUER, AUDIENCE).unwrap().fetched_by(canned.clone()).retrying_after(Duration::ZERO);
        Oidc::over("logto", configured).unwrap()
    }

    // That a fetch which never answers ends at its deadline, and the next
    // is then made, is tested beside the deadline itself (`src/rs256.rs`):
    // it is kept on the system's clock, which no test here can move.

    #[tokio::test]
    async fn a_fetcher_that_panics_is_a_failed_fetch_and_holds_up_nobody() {
        let canned = Canned::new();
        let configured = Issuer::new(ISSUER, AUDIENCE).unwrap().fetched_by(canned.clone());
        let kind = Oidc::over("logto", configured).unwrap();
        let at = now();
        let token = mint("k1", TestKey::One, claims(ISSUER, at));

        canned.now(Does::Panics);
        for _ in 0..10 {
            assert_eq!(reason(&kind, &token, at).await, Reason::Unavailable);
        }
        assert_eq!(canned.asked(), 1, "it failed once, and is not tried again for every token");
        canned.now(Does::Answers);
        kind.issuer().refetch_next();
        kind.verify(&token, at).await.expect("fetched");
    }

    /// Run a future to its end on this thread, with no runtime of any kind.
    fn block_on<F: Future>(future: F) -> F::Output {
        struct Unpark(std::thread::Thread);
        impl Wake for Unpark {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
        }
        let waker = Arc::new(Unpark(std::thread::current())).into();
        let mut future = pin!(future);
        loop {
            match future.as_mut().poll(&mut Context::from_waker(&waker)) {
                Poll::Ready(output) => return output,
                Poll::Pending => std::thread::park(),
            }
        }
    }

    #[test]
    fn with_no_runtime_a_fetch_is_its_callers_and_an_abandoned_one_spends_nothing() {
        let canned = Canned::new();
        let kind = kind(&canned);
        let at = now();
        assert_eq!(block_on(kind.verify(&mint("k1", TestKey::One, claims(ISSUER, at)), at)).unwrap(), "oidc:logto/user-1");
        assert_eq!(canned.asked(), 2);

        // an unknown key id, presented and abandoned while its fetch hangs
        canned.now(Does::Hangs);
        {
            let unknown = mint("k9", TestKey::One, claims(ISSUER, at));
            let mut abandoned = pin!(kind.verify(&unknown, at));
            let waker = std::task::Waker::noop();
            assert!(abandoned.as_mut().poll(&mut Context::from_waker(waker)).is_pending());
        }
        assert_eq!(canned.asked(), 3);

        // the issuer rotates `k2` in: the token that names it still has its one refetch
        *canned.kid.lock().unwrap() = "k2";
        canned.now(Does::Answers);
        block_on(kind.verify(&mint("k2", TestKey::One, claims(ISSUER, at)), at)).expect("found by a fetch of its own");
        assert_eq!(canned.asked(), 5);
        // which is now spent, by a fetch that was made
        assert_eq!(block_on(kind.verify(&mint("k9", TestKey::One, claims(ISSUER, at)), at)).unwrap_err().reason, Reason::UnknownKey);
        assert_eq!(canned.asked(), 5);
    }
}

// ── a claim that is there and not of its type ──────────────────────────

mod shapes {
    use super::*;

    #[tokio::test]
    async fn a_claim_that_is_present_and_not_of_its_type_is_refused_as_malformed() {
        let issuer = LocalIssuer::start("k1").await;
        let kind = Oidc::generic("logto", &issuer.url, AUDIENCE).unwrap();
        let at = now();
        kind.verify(&mint("k1", TestKey::One, claims(&issuer.url, at)), at).await.expect("as it is, the token is good");
        let wrong: [(&str, Value); 20] = [
            ("nbf", json!("99999999999")),
            ("nbf", json!(at.to_string())),
            ("nbf", json!({ "a": 1 })),
            ("nbf", json!([at])),
            ("nbf", json!(true)),
            ("nbf", Value::Null),
            ("aud", json!(5)),
            ("aud", json!({ "a": AUDIENCE })),
            ("aud", json!(true)),
            ("aud", Value::Null),
            ("aud", json!([AUDIENCE, 5])),
            ("aud", json!([[AUDIENCE]])),
            ("exp", json!((at + 600).to_string())),
            ("exp", json!(at as f64 + 600.5)),
            ("exp", Value::Null),
            ("iat", json!((at - 5).to_string())),
            ("iat", json!(true)),
            ("sub", json!(5)),
            ("sub", json!(["user-1"])),
            ("org_id", json!(5)),
        ];
        for (claim, value) in wrong {
            let token = mint("k1", TestKey::One, with(claims(&issuer.url, at), claim, value.clone()));
            let refused = kind.verify(&token, at).await.expect_err(&format!("`{claim}`: {value} is accepted"));
            assert_eq!(refused.reason, Reason::Malformed, "`{claim}`: {value}: {refused}");
        }
        // an `iss` that is no string names no issuer at all: no kind takes the token
        let token = mint("k1", TestKey::One, with(claims(&issuer.url, at), "iss", json!([issuer.url])));
        assert_eq!(reason(&kind, &token, at).await, Reason::NotThisKind);
    }

    #[tokio::test]
    async fn the_client_an_issuer_names_is_a_string_or_the_token_is_malformed() {
        let issuer = LocalIssuer::start_at("/user_management/client_x", "k1").await;
        let base = issuer.url.trim_end_matches("/user_management/client_x").to_string();
        let kind = Oidc::workos("client_x", Some(&base)).unwrap();
        let at = now();
        let good = json!({ "iss": issuer.url, "client_id": "client_x", "sub": "user_01", "exp": at + 600, "iat": at - 5 });
        kind.verify(&mint("k1", TestKey::One, good.clone()), at).await.expect("as it is, the token is good");
        for value in [json!(5), json!(["client_x"]), json!({ "id": "client_x" }), Value::Null, json!(true)] {
            let token = mint("k1", TestKey::One, with(good.clone(), "client_id", value.clone()));
            assert_eq!(reason(&kind, &token, at).await, Reason::Malformed, "`client_id`: {value}");
        }
        // another client's is still the wrong audience, and none at all is as it was
        let token = mint("k1", TestKey::One, with(good.clone(), "client_id", json!("client_y")));
        assert_eq!(reason(&kind, &token, at).await, Reason::WrongAudience);
        let mut none = good.clone();
        none.as_object_mut().unwrap().remove("client_id");
        assert_eq!(reason(&kind, &mint("k1", TestKey::One, none), at).await, Reason::WrongAudience);
    }

    #[tokio::test]
    async fn an_nbf_that_is_a_number_is_read_as_one_whatever_number_it_is() {
        let issuer = LocalIssuer::start("k1").await;
        let kind = Oidc::generic("logto", &issuer.url, AUDIENCE).unwrap();
        let at = now();
        let with_nbf = |nbf: Value| mint("k1", TestKey::One, with(claims(&issuer.url, at), "nbf", nbf));
        for ahead in [json!(at + 1), json!(at as f64 + 0.5), json!(at as f64 + 100.5), json!(u64::MAX), json!(1e300)] {
            assert_eq!(reason(&kind, &with_nbf(ahead.clone()), at).await, Reason::NotYetValid, "{ahead}");
        }
        for reached in [json!(at), json!(at - 1), json!(at as f64 - 0.5), json!(0), json!(-5), json!(-1e300)] {
            kind.verify(&with_nbf(reached.clone()), at).await.unwrap_or_else(|refused| panic!("{reached}: {refused}"));
        }
    }
}

// ── one key id, more than one key ──────────────────────────────────────

mod twice {
    use plexus_credentials::rs256::MAX_KEYS_PER_ID;

    use super::*;

    #[tokio::test]
    async fn with_a_key_id_twice_in_the_key_set_a_token_of_either_key_verifies() {
        let issuer = LocalIssuer::start("k1").await;
        issuer.publish(&[("k1", TestKey::One), ("k1", TestKey::Two)]);
        let kind = Oidc::generic("logto", &issuer.url, AUDIENCE).unwrap();
        let at = now();
        for key in [TestKey::One, TestKey::Two, TestKey::One] {
            let principal = kind.verify(&mint("k1", key, claims(&issuer.url, at)), at).await.expect("one of the keys under `k1`");
            assert_eq!(principal, "oidc:logto/user-1");
        }
        assert_eq!(issuer.jwks_fetches(), 1, "both from the one fetch");
        // the other order, and a key under the id that is not the token's: still its signature
        issuer.publish(&[("k1", TestKey::Two), ("k1", TestKey::Two), ("k2", TestKey::One)]);
        kind.issuer().refetch_next();
        assert_eq!(reason(&kind, &mint("k1", TestKey::One, claims(&issuer.url, at)), at).await, Reason::Signature);
        kind.verify(&mint("k1", TestKey::Two, claims(&issuer.url, at)), at).await.expect("key two, under `k1` twice");
        // a claim that is wrong is refused for what it is, whichever of the keys signed
        for key in [TestKey::One, TestKey::Two] {
            issuer.publish(&[("k1", TestKey::One), ("k1", TestKey::Two)]);
            kind.issuer().refetch_next();
            let expired = mint("k1", key, with(claims(&issuer.url, at), "exp", json!(at - 1)));
            assert_eq!(reason(&kind, &expired, at).await, Reason::Expired);
        }
    }

    #[tokio::test]
    async fn no_more_keys_under_one_id_are_tried_than_the_stated_few() {
        assert_eq!(MAX_KEYS_PER_ID, 4);
        let issuer = LocalIssuer::start("k1").await;
        let mut published = vec![("k1", TestKey::Two); MAX_KEYS_PER_ID];
        published.push(("k1", TestKey::One));
        issuer.publish(&published);
        let kind = Oidc::generic("logto", &issuer.url, AUDIENCE).unwrap();
        let at = now();
        kind.verify(&mint("k1", TestKey::Two, claims(&issuer.url, at)), at).await.expect("among the first few");
        assert_eq!(reason(&kind, &mint("k1", TestKey::One, claims(&issuer.url, at)), at).await, Reason::Signature, "the fifth under one id is not held");
        // the last of the few is tried
        let mut published = vec![("k1", TestKey::Two); MAX_KEYS_PER_ID - 1];
        published.push(("k1", TestKey::One));
        issuer.publish(&published);
        kind.issuer().refetch_next();
        kind.verify(&mint("k1", TestKey::One, claims(&issuer.url, at)), at).await.expect("the fourth under one id");
    }
}

// ── a fetch that ended without an answer ───────────────────────────────

mod lost {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use plexus_credentials::rs256::{Document, Fetch, Fetching, Issuer};
    use tokio::runtime::Builder;

    use super::*;

    const ISSUER: &str = "https://issuer.example";

    /// An issuer with no network behind it: its two documents from memory,
    /// each after a wait.
    struct Canned {
        wait: Mutex<Duration>,
        kid: Mutex<&'static str>,
        asked: AtomicUsize,
    }

    impl Canned {
        fn new(wait: Duration) -> Arc<Self> {
            Arc::new(Self { wait: Mutex::new(wait), kid: Mutex::new("k1"), asked: AtomicUsize::new(0) })
        }
        fn asked(&self) -> usize {
            self.asked.load(Ordering::SeqCst)
        }
    }

    impl Fetch for Canned {
        fn fetch<'a>(&'a self, url: &'a url::Url) -> Fetching<'a> {
            Box::pin(async move {
                self.asked.fetch_add(1, Ordering::SeqCst);
                let wait = *self.wait.lock().unwrap();
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
                let body = if url.path().ends_with("/openid-configuration") {
                    json!({ "issuer": ISSUER, "jwks_uri": format!("{ISSUER}/jwks.json") }).to_string()
                } else {
                    let mut jwk: Value = serde_json::from_str(include_str!("fixtures/key-1.jwk.json")).unwrap();
                    jwk["kid"] = json!(*self.kid.lock().unwrap());
                    json!({ "keys": [jwk] }).to_string()
                };
                Ok(Document { body, cache_control: None })
            })
        }
    }

    /// The kind over the canned issuer, with the interval between tries
    /// after a failed fetch as it is unless said: a minute.
    fn kind(canned: &Arc<Canned>) -> Oidc {
        Oidc::over("logto", Issuer::new(ISSUER, AUDIENCE).unwrap().fetched_by(canned.clone())).unwrap()
    }

    #[test]
    fn a_fetch_dropped_with_its_runtime_is_no_failed_fetch_and_the_next_verification_asks_again() {
        let canned = Canned::new(Duration::from_millis(300));
        let kind = kind(&canned);
        let at = now();
        let token = mint("k1", TestKey::One, claims(ISSUER, at));
        {
            // a runtime of a connection's own, gone with the fetch it began still on its way
            let runtime = Builder::new_current_thread().enable_all().build().unwrap();
            let hung_up = runtime.block_on(async { tokio::time::timeout(Duration::from_millis(50), kind.verify(&token, at)).await.is_err() });
            assert!(hung_up);
        }
        assert_eq!(canned.asked(), 1, "the fetch had begun, and ended with its runtime");

        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        let principal = runtime.block_on(kind.verify(&token, at)).expect("the issuer is asked again, at once");
        assert_eq!(principal, "oidc:logto/user-1");
        assert_eq!(canned.asked(), 3, "discovery and the key set, asked again");
    }

    #[test]
    fn a_fetch_for_an_unknown_key_id_dropped_with_its_runtime_does_not_spend_the_allowance() {
        let canned = Canned::new(Duration::ZERO);
        let kind = kind(&canned);
        let at = now();
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(kind.verify(&mint("k1", TestKey::One, claims(ISSUER, at)), at)).expect("the issuer is there");
        assert_eq!(canned.asked(), 2);

        *canned.wait.lock().unwrap() = Duration::from_millis(300);
        {
            let gone = Builder::new_current_thread().enable_all().build().unwrap();
            let unknown = mint("k9", TestKey::One, claims(ISSUER, at));
            assert!(gone.block_on(async { tokio::time::timeout(Duration::from_millis(50), kind.verify(&unknown, at)).await.is_err() }));
        }
        assert_eq!(canned.asked(), 3);

        // the issuer rotates `k2` in: the token that names it still has its one refetch, and the keys held are still good
        *canned.wait.lock().unwrap() = Duration::ZERO;
        runtime.block_on(kind.verify(&mint("k1", TestKey::One, claims(ISSUER, at)), at)).expect("the held keys still verify");
        assert_eq!(canned.asked(), 3, "and nothing was fetched for a key that is held");
        *canned.kid.lock().unwrap() = "k2";
        runtime.block_on(kind.verify(&mint("k2", TestKey::One, claims(ISSUER, at)), at)).expect("found by a fetch of its own");
        assert_eq!(canned.asked(), 5);
        // which is now spent, by a fetch that was made
        let refused = runtime.block_on(kind.verify(&mint("k9", TestKey::One, claims(ISSUER, at)), at)).unwrap_err();
        assert_eq!(refused.reason, Reason::UnknownKey);
        assert_eq!(canned.asked(), 5);
    }

    #[test]
    fn whoever_waited_for_a_fetch_that_was_dropped_makes_it_themselves() {
        let canned = Canned::new(Duration::from_millis(400));
        let kind = Arc::new(kind(&canned));
        let at = now();
        let token = mint("k1", TestKey::One, claims(ISSUER, at));

        // a runtime begins the fetch and is gone 150 ms into it
        let (theirs, begun) = (kind.clone(), token.clone());
        let gone = std::thread::spawn(move || {
            let runtime = Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async { tokio::time::timeout(Duration::from_millis(150), theirs.verify(&begun, at)).await.is_err() })
        });
        // meanwhile another runtime's caller waits behind it, with nothing held to verify with
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(canned.asked(), 1, "the first fetch is on its way");
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        let principal = runtime.block_on(kind.verify(&token, at)).expect("it is not refused for a fetch nobody finished");
        assert_eq!(principal, "oidc:logto/user-1");
        assert!(gone.join().unwrap());
        assert_eq!(canned.asked(), 3, "one fetch begun and dropped, one made");
    }

    #[test]
    fn the_fetcher_over_http_on_a_runtime_with_no_io_is_a_failed_fetch_that_says_so_and_takes_nothing_down() {
        let kind = Oidc::generic("logto", "http://127.0.0.1:9", AUDIENCE).unwrap();
        let at = now();
        let token = mint("k1", TestKey::One, claims("http://127.0.0.1:9", at));
        let runtime = Builder::new_current_thread().build().unwrap();
        for _ in 0..3 {
            let refused = runtime.block_on(kind.verify(&token, at)).unwrap_err();
            assert_eq!(refused.reason, Reason::Unavailable, "{refused}");
            assert!(refused.detail.contains("the fetcher panicked"), "{refused}");
        }
    }

    #[test]
    fn on_a_runtime_built_without_time_a_token_verifies_and_nothing_panics() {
        let canned = Canned::new(Duration::ZERO);
        let kind = kind(&canned);
        let at = now();
        let token = mint("k1", TestKey::One, claims(ISSUER, at));
        // no `enable_time`, no `enable_all`: a timer of the runtime's would panic here
        let runtime = Builder::new_current_thread().build().unwrap();
        for _ in 0..2 {
            assert_eq!(runtime.block_on(kind.verify(&token, at)).expect("verified, with no timer"), "oidc:logto/user-1");
        }
        assert_eq!(canned.asked(), 2, "one fetch, as on any runtime");
        // and so on a runtime of several threads
        let canned = Canned::new(Duration::ZERO);
        let kind = self::kind(&canned);
        let runtime = Builder::new_multi_thread().worker_threads(2).build().unwrap();
        runtime.block_on(kind.verify(&token, at)).expect("verified, with no timer");
    }
}
