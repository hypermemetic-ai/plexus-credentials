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

    for aud in [json!("https://other.example"), json!(["https://other.example", "x"]), json!(7)] {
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
