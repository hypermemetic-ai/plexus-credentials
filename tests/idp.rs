//! The `idp` kind against a local issuer standing in for plexus-idp.

#![cfg(feature = "idp")]

mod support;

use plexus_auth_core::adapters::OidcAdapter;
use plexus_auth_core::identity::{Authenticator, Presentation};
use plexus_credentials::idp::{Idp, canonical_uuid};
use plexus_credentials::{Kind, Reason};
use serde_json::{Value, json};
use support::{LocalIssuer, TestKey, mint, now};

const AUDIENCE: &str = "plexus:studio";
const ALICE: &str = "c952acd3-60aa-4534-b2e3-83634591fee1";

fn claims(issuer: &str, sub: &str, at: i64) -> Value {
    json!({ "iss": issuer, "aud": AUDIENCE, "sub": sub, "exp": at + 600, "iat": at - 5, "username": "alice", "roles": ["user"], "org_id": "acme" })
}

async fn today(adapter: &OidcAdapter, token: &str) -> Option<String> {
    let presented = Presentation::Bearer { token: token.to_string() };
    adapter.authenticate(&presented).await.ok().map(|a| a.principal().to_string())
}

#[tokio::test]
async fn a_plexus_idp_token_is_the_same_principal_as_todays_adapter() {
    let issuer = LocalIssuer::start("idp-1").await;
    let kind = Idp::new(&issuer.url, AUDIENCE).unwrap();
    let theirs = OidcAdapter::plexus_idp(&issuer.url, AUDIENCE).unwrap();
    let at = now();

    let token = mint("idp-1", TestKey::One, claims(&issuer.url, ALICE, at));
    let ours = kind.verify(&token, at).await.expect("accepted here");
    assert_eq!(ours, format!("idp:{ALICE}"));
    assert_eq!(Some(ours), today(&theirs, &token).await);
    assert_eq!(kind.name(), "plexus-idp");

    // and it ends when the token says it does
    let brief = mint("idp-1", TestKey::One, json!({ "iss": issuer.url, "aud": AUDIENCE, "sub": ALICE, "exp": at + 10, "iat": at - 5 }));
    let proved = kind.prove(&brief, at).await.expect("accepted");
    assert_eq!((proved.principal, proved.ends), (format!("idp:{ALICE}"), Some(at + 10)));
}

#[tokio::test]
async fn a_subject_that_is_not_a_canonical_uuid_is_refused() {
    let issuer = LocalIssuer::start("idp-1").await;
    let kind = Idp::new(&issuer.url, AUDIENCE).unwrap();
    let theirs = OidcAdapter::plexus_idp(&issuer.url, AUDIENCE).unwrap();
    let at = now();

    let upper = ALICE.to_uppercase();
    let simple = ALICE.replace('-', "");
    let braced = format!("{{{ALICE}}}");
    for sub in ["alice", "auth0|64f1ab", &upper, &simple, &braced, ""] {
        let token = mint("idp-1", TestKey::One, claims(&issuer.url, sub, at));
        assert_eq!(kind.verify(&token, at).await.unwrap_err().reason, Reason::Malformed, "{sub:?}");
        assert_eq!(today(&theirs, &token).await, None, "{sub:?}: today's adapter");
    }
}

#[tokio::test]
async fn a_token_is_held_to_its_issuer_audience_and_time() {
    let issuer = LocalIssuer::start("idp-1").await;
    let kind = Idp::new(&issuer.url, AUDIENCE).unwrap();
    let at = now();
    let reason = async |token: String, at: i64| kind.verify(&token, at).await.unwrap_err().reason;

    let good = claims(&issuer.url, ALICE, at);
    let mut elsewhere = good.clone();
    elsewhere["aud"] = json!("plexus:other");
    assert_eq!(reason(mint("idp-1", TestKey::One, elsewhere), at).await, Reason::WrongAudience);
    assert_eq!(reason(mint("idp-1", TestKey::One, good.clone()), at + 601).await, Reason::Expired);
    assert_eq!(reason(mint("idp-1", TestKey::Two, good.clone()), at).await, Reason::Signature);
    assert_eq!(reason(mint("idp-9", TestKey::Two, good.clone()), at).await, Reason::UnknownKey);
    assert_eq!(reason("plexus-key.abc".into(), at).await, Reason::NotThisKind);
    // a tenant claim no tenant could have
    let mut tenant = good;
    tenant["org_id"] = json!("");
    assert_eq!(reason(mint("idp-1", TestKey::One, tenant), at).await, Reason::Malformed);
}

#[test]
fn a_uuid_has_one_form() {
    assert!(canonical_uuid(ALICE));
    assert!(canonical_uuid("00000000-0000-0000-0000-000000000000"));
    for not in ["", "c952acd360aa4534b2e383634591fee1", "C952ACD3-60AA-4534-B2E3-83634591FEE1", "c952acd3-60aa-4534-b2e3-83634591fee", "c952acd3-60aa-4534-b2e3_83634591fee1", "g952acd3-60aa-4534-b2e3-83634591fee1"] {
        assert!(!canonical_uuid(not), "{not:?}");
    }
}

#[test]
fn two_plexus_idp_issuers_are_refused() {
    let idp = |issuer: &str, audience: &str| Idp::new(issuer, audience).unwrap();
    let (a, b) = (idp("https://id.a.example", "studio"), idp("https://id.b.example", "studio"));
    let refused = Idp::distinct([&a, &b]).unwrap_err();
    assert!(refused.0.contains("https://id.a.example") && refused.0.contains("https://id.b.example"), "{refused}");
    // one issuer, for two audiences, is the same people
    assert_eq!(Idp::distinct([&a, &idp("https://id.a.example/", "kiln")]), Ok(()));
    assert_eq!(Idp::distinct([&a]), Ok(()));
    assert_eq!(Idp::distinct(Vec::<&Idp>::new()), Ok(()));
}
