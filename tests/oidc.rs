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
