//! The `key` kind: an agent's Ed25519 proof naming the socket's address.

#![cfg(feature = "key")]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ed25519_dalek::{Signer, SigningKey};
use plexus_auth_core::adapters::{KeyProofAdapter, sign_key_proof};
use plexus_auth_core::identity::{Authenticator, Presentation};
use plexus_credentials::key::{self, Key};
use plexus_credentials::{Kind, Reason, Refused};
use serde_json::json;

const ADDRESS: &str = "ws://127.0.0.1:4801";
const AT: i64 = 1_791_600_000;
const SEED: [u8; 32] = [9; 32];

async fn verify(kind: &Key, proof: &str, at: i64) -> Result<String, Refused> {
    kind.verify(proof, at).await
}

async fn reason(kind: &Key, proof: &str, at: i64) -> Reason {
    verify(kind, proof, at).await.expect_err("refused").reason
}

/// What today's adapter makes of the same proof at the same time.
async fn today(addresses: &[&str], proof: &str, at: i64) -> Option<String> {
    let adapter = KeyProofAdapter::new(addresses).unwrap().with_clock(move || at);
    let presented = Presentation::Bearer { token: proof.to_string() };
    adapter.authenticate(&presented).await.ok().map(|a| a.principal().to_string())
}

/// A proof built field by field, so a test can get one field wrong. The
/// signature is the seed's over the message the fields make.
fn proof_of(seed: &[u8; 32], fields: impl Fn(&mut serde_json::Value)) -> String {
    let signing = SigningKey::from_bytes(seed);
    let nonce = B64.encode([3u8; 32]);
    let key_hex: String = signing.verifying_key().as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let mut proof = json!({ "v": 1, "key": key_hex, "aud": ADDRESS, "agent": "worker-3", "nonce": nonce, "ts": AT });
    fields(&mut proof);
    let message = key::message(
        proof["aud"].as_str().unwrap_or(""),
        proof["agent"].as_str().unwrap_or(""),
        proof["nonce"].as_str().unwrap_or(""),
        proof["ts"].as_i64().unwrap_or(0),
    );
    proof["sig"] = json!(B64.encode(signing.sign(message.as_bytes()).to_bytes()));
    format!("{}{}", key::PREFIX, B64.encode(proof.to_string()))
}

// ── the same principal ─────────────────────────────────────────────────

#[tokio::test]
async fn a_proof_todays_adapter_accepts_is_the_same_principal_here() {
    for (seed, agent, address) in [([9u8; 32], "worker-3", ADDRESS), ([200u8; 32], "ci.build_7", "wss://app.example/ws")] {
        let proof = sign_key_proof(&seed, address, agent, &[5; 32], AT);
        let theirs = today(&[address], &proof, AT).await.expect("today's adapter accepts it");
        let ours = verify(&Key::new([address]).unwrap(), &proof, AT).await.expect("accepted here");
        assert_eq!(ours, theirs);
        assert_eq!(ours, key::principal(SigningKey::from_bytes(&seed).verifying_key().as_bytes()));
        assert!(ours.starts_with("key:") && ours.len() == 68, "{ours}");
    }
}

/// The proof synapse pins in its own tests (seed 0x01..0x20, 32 × 0x07 as
/// the nonce): what an agent presents today, byte for byte.
const SYNAPSE_PROOF: &str = "plexus-key.eyJ2IjoxLCJrZXkiOiI3OWI1NTYyZThmZTY1NGY5NDA3OGIxMTJlOGE5OGJhNzkwMWY4NTNhZTY5NWJlZDdlMGUzOTEwYmFkMDQ5NjY0IiwiYXVkIjoid3M6Ly8xMjcuMC4wLjE6NDQ2MCIsImFnZW50Ijoid29ya2VyLTMiLCJub25jZSI6IkJ3Y0hCd2NIQndjSEJ3Y0hCd2NIQndjSEJ3Y0hCd2NIQndjSEJ3Y0hCd2MiLCJ0cyI6MTc5MTYwMDAwMCwic2lnIjoiSlJxSGx6VEd2WGZubm8zQWlsMWhudU9wZ2J6SzlyNFZPa0l6OHNRbmpkVzZwWlk4S1h5YlR4QlBBcmdaclFkeFR1M3NvaWtwSkxRMURSaDN3SVFLQVEifQ";

#[tokio::test]
async fn the_proof_synapse_pins_is_its_keys_principal() {
    let seed: [u8; 32] = std::array::from_fn(|i| i as u8 + 1);
    let address = "ws://127.0.0.1:4460";
    // today's signer makes the same bytes synapse pins
    assert_eq!(sign_key_proof(&seed, address, "worker-3", &[7; 32], AT), SYNAPSE_PROOF);

    let ours = verify(&Key::new([address]).unwrap(), SYNAPSE_PROOF, AT).await.unwrap();
    assert_eq!(ours, "key:79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664");
    assert_eq!(Some(ours), today(&[address], SYNAPSE_PROOF, AT).await);
}

#[tokio::test]
async fn an_address_is_the_same_with_or_without_its_last_slash() {
    let proof = sign_key_proof(&SEED, "ws://127.0.0.1:4801/", "a", &[1; 32], AT);
    assert!(verify(&Key::new([ADDRESS]).unwrap(), &proof, AT).await.is_ok());
    let proof = sign_key_proof(&SEED, ADDRESS, "a", &[2; 32], AT);
    let kind = Key::new(["ws://127.0.0.1:4801/", "ws://localhost:4801"]).unwrap();
    assert_eq!(kind.addresses(), ["ws://127.0.0.1:4801", "ws://localhost:4801"]);
    assert!(verify(&kind, &proof, AT).await.is_ok());
}

// ── a key proof for another address ────────────────────────────────────

#[tokio::test]
async fn a_proof_naming_another_address_is_refused_as_the_wrong_audience() {
    let kind = Key::new([ADDRESS]).unwrap();
    let proof = sign_key_proof(&SEED, "ws://127.0.0.1:4802", "worker-3", &[5; 32], AT);
    assert_eq!(reason(&kind, &proof, AT).await, Reason::WrongAudience);
    assert_eq!(today(&[ADDRESS], &proof, AT).await, None);
    // the same proof at its own address is good
    assert!(verify(&Key::new(["ws://127.0.0.1:4802"]).unwrap(), &proof, AT).await.is_ok());
}

#[tokio::test]
async fn a_proof_older_than_its_window_is_refused_as_expired() {
    let kind = Key::new([ADDRESS]).unwrap();
    let proof = sign_key_proof(&SEED, ADDRESS, "worker-3", &[5; 32], AT);
    assert_eq!(reason(&kind, &proof, AT + 61).await, Reason::Expired);
    assert_eq!(today(&[ADDRESS], &proof, AT + 61).await, None);
    // the last second of the window
    assert!(verify(&kind, &proof, AT + 60).await.is_ok());
    assert!(today(&[ADDRESS], &proof, AT + 60).await.is_some());
}

#[tokio::test]
async fn a_proof_dated_ahead_of_the_time_is_refused_as_not_yet_valid() {
    let kind = Key::new([ADDRESS]).unwrap();
    let proof = sign_key_proof(&SEED, ADDRESS, "worker-3", &[5; 32], AT);
    assert_eq!(reason(&kind, &proof, AT - 31).await, Reason::NotYetValid);
    assert_eq!(today(&[ADDRESS], &proof, AT - 31).await, None);
    assert!(verify(&kind, &proof, AT - 30).await.is_ok());
}

#[tokio::test]
async fn a_proof_presented_twice_is_refused_as_replayed() {
    let kind = Key::new([ADDRESS]).unwrap();
    let proof = sign_key_proof(&SEED, ADDRESS, "worker-3", &[5; 32], AT);
    assert!(verify(&kind, &proof, AT).await.is_ok());
    assert_eq!(reason(&kind, &proof, AT).await, Reason::Replayed);
    assert_eq!(reason(&kind, &proof, AT + 60).await, Reason::Replayed);
    // past the window it is expired, and no longer remembered
    assert_eq!(reason(&kind, &proof, AT + 61).await, Reason::Expired);
    // another nonce of the same key, and the same nonce of another key, are other proofs
    assert!(verify(&kind, &sign_key_proof(&SEED, ADDRESS, "worker-3", &[6; 32], AT), AT).await.is_ok());
    assert!(verify(&kind, &sign_key_proof(&[10; 32], ADDRESS, "worker-3", &[5; 32], AT), AT).await.is_ok());
}

#[tokio::test]
async fn each_of_the_three_refusals_has_its_own_reason() {
    let kind = Key::new([ADDRESS]).unwrap();
    let elsewhere = sign_key_proof(&SEED, "ws://other.example", "a", &[1; 32], AT);
    let old = sign_key_proof(&SEED, ADDRESS, "a", &[2; 32], AT - 61);
    let fresh = sign_key_proof(&SEED, ADDRESS, "a", &[3; 32], AT);
    verify(&kind, &fresh, AT).await.unwrap();
    let reasons = [reason(&kind, &elsewhere, AT).await, reason(&kind, &old, AT).await, reason(&kind, &fresh, AT).await];
    assert_eq!(reasons, [Reason::WrongAudience, Reason::Expired, Reason::Replayed]);
}

// ── the other refusals ─────────────────────────────────────────────────

#[tokio::test]
async fn a_proof_signed_by_another_key_is_refused_for_its_signature() {
    let kind = Key::new([ADDRESS]).unwrap();
    let other: String = SigningKey::from_bytes(&[10; 32]).verifying_key().as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let forged = proof_of(&SEED, |p| p["key"] = json!(other));
    assert_eq!(reason(&kind, &forged, AT).await, Reason::Signature);
    assert_eq!(today(&[ADDRESS], &forged, AT).await, None);
    // a refused proof is not remembered: the honest one with that nonce still works
    assert!(verify(&kind, &proof_of(&SEED, |_| {}), AT).await.is_ok());
}

#[tokio::test]
async fn a_proof_that_is_not_well_formed_is_refused_as_malformed() {
    let kind = Key::new([ADDRESS]).unwrap();
    let upper = |p: &mut serde_json::Value| p["key"] = json!(p["key"].as_str().unwrap().to_uppercase());
    let wrong: [(&str, String); 6] = [
        ("not base64", format!("{}!!!", key::PREFIX)),
        ("another version", proof_of(&SEED, |p| p["v"] = json!(2))),
        ("an uppercase key", proof_of(&SEED, upper)),
        ("an agent id with a space", proof_of(&SEED, |p| p["agent"] = json!("worker 3"))),
        ("a short nonce", proof_of(&SEED, |p| p["nonce"] = json!(B64.encode([3u8; 16])))),
        ("a field missing", proof_of(&SEED, |p| { p.as_object_mut().unwrap().remove("agent"); })),
    ];
    for (what, proof) in wrong {
        assert_eq!(reason(&kind, &proof, AT).await, Reason::Malformed, "{what}");
        assert_eq!(today(&[ADDRESS], &proof, AT).await, None, "{what}: today's adapter");
    }
}

#[tokio::test]
async fn a_value_that_is_no_key_proof_is_another_kinds() {
    let kind = Key::new([ADDRESS]).unwrap();
    for value in ["", "eyJhbGciOiJSUzI1NiJ9.e30.sig", "plexus-session.abc", "Nostr abc"] {
        assert_eq!(reason(&kind, value, AT).await, Reason::NotThisKind, "{value:?}");
    }
}

#[test]
fn an_address_is_a_websocket_url() {
    for bad in ["http://127.0.0.1:4801", "127.0.0.1:4801", "ws://", ""] {
        assert!(Key::new([bad]).is_err(), "{bad:?}");
        assert!(KeyProofAdapter::new([bad]).is_err(), "{bad:?}: today's adapter");
    }
    assert!(Key::new(Vec::<String>::new()).unwrap().addresses().is_empty());
}

#[test]
fn an_agent_id_is_1_to_64_of_its_alphabet() {
    use plexus_auth_core::adapters::valid_agent_id;
    for id in ["a", "worker-3", "ci.build_7", &"x".repeat(64), "", &"x".repeat(65), "a b", "a/b", "é"] {
        assert_eq!(key::valid_agent(id), valid_agent_id(id), "{id:?}");
    }
}
