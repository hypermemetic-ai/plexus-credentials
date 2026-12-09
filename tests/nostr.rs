//! The `nostr` kind: a NIP-98 event that names this service.

#![cfg(feature = "nostr")]

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use nostr::event::{EventBuilder, FinalizeEvent, Kind as EventKind, Tag};
use nostr::key::Keys;
use plexus_auth_core::adapters::Nip98Adapter;
use plexus_auth_core::identity::{Authenticator, Presentation};
use plexus_credentials::nostr::Nostr;
use plexus_credentials::{Kind, Reason};
use sha2::Digest as _;

const SERVICE: &str = "ws://127.0.0.1:4803/";
const SECRET: &str = "6b911fd37cdf5c81d4c0adb1ab7fa822ed253ab0ad9aa18d77257c88b29b718e";

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn keys() -> Keys {
    Keys::parse(SECRET).unwrap()
}

/// The event's JSON, signed as a client would.
fn event_json(keys: &Keys, tags: &[[&str; 2]], kind: EventKind, at: i64) -> String {
    let event = EventBuilder::new(kind, "")
        .tags(tags.iter().map(|t| Tag::parse(*t).unwrap()))
        .custom_created_at(nostr::types::Timestamp::from_secs(at as u64))
        .finalize(keys)
        .unwrap();
    serde_json::to_string(&event).unwrap()
}

fn nip98(keys: &Keys, u: &str, method: &str, at: i64) -> String {
    STANDARD.encode(event_json(keys, &[["u", u], ["method", method]], EventKind::HttpAuth, at))
}

async fn reason(kind: &Nostr, credential: &str, at: i64) -> Reason {
    kind.verify(credential, at).await.expect_err("refused").reason
}

async fn today(credential: &str) -> Option<String> {
    let adapter = Nip98Adapter::new([SERVICE]).unwrap();
    let presented = Presentation::Bearer { token: credential.to_string() };
    adapter.authenticate(&presented).await.ok().map(|a| a.principal().to_string())
}

#[tokio::test]
async fn an_event_todays_adapter_accepts_is_the_same_principal_here() {
    let kind = Nostr::new([SERVICE]).unwrap();
    let at = now();
    let credential = nip98(&keys(), SERVICE, "GET", at);
    let ours = kind.verify(&credential, at).await.expect("accepted here");
    assert_eq!(ours, format!("nostr:{}", keys().public_key().to_hex()));
    assert!(ours.len() == 6 + 64 && ours[6..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{ours}");
    assert_eq!(Some(ours), today(&credential).await);
}

#[tokio::test]
async fn an_event_is_read_in_every_form_a_client_sends_it() {
    let kind = Nostr::new([SERVICE]).unwrap();
    let at = now();
    let principal = format!("nostr:{}", keys().public_key().to_hex());
    // the scheme before it, URL-safe base64, the method in lowercase, a URL without its last slash
    let json = event_json(&keys(), &[["u", "ws://127.0.0.1:4803"], ["method", "get"]], EventKind::HttpAuth, at - 1);
    let with_scheme = format!("Nostr {}", STANDARD.encode(&json));
    assert_eq!(kind.verify(&with_scheme, at).await.unwrap(), principal);
    assert_eq!(today(&with_scheme).await, Some(principal.clone()));
    let json = event_json(&keys(), &[["u", SERVICE], ["method", "GET"]], EventKind::HttpAuth, at - 2);
    assert_eq!(kind.verify(&URL_SAFE_NO_PAD.encode(&json), at).await.unwrap(), principal);
}

#[tokio::test]
async fn an_event_for_another_service_is_refused_as_the_wrong_audience() {
    let kind = Nostr::new([SERVICE]).unwrap();
    let at = now();
    let credential = nip98(&keys(), "ws://127.0.0.1:4804/", "GET", at);
    assert_eq!(reason(&kind, &credential, at).await, Reason::WrongAudience);
    assert_eq!(today(&credential).await, None);
}

#[tokio::test]
async fn an_event_outside_its_window_is_refused() {
    let kind = Nostr::new([SERVICE]).unwrap();
    let at = now();
    let old = nip98(&keys(), SERVICE, "GET", at - 61);
    assert_eq!(reason(&kind, &old, at).await, Reason::Expired);
    assert_eq!(today(&old).await, None);
    let ahead = nip98(&keys(), SERVICE, "GET", at + 120);
    assert_eq!(reason(&kind, &ahead, at).await, Reason::NotYetValid);
    assert_eq!(today(&ahead).await, None);
    // the edges, at a time of the caller's saying
    let event = nip98(&keys(), SERVICE, "GET", 1_791_600_000);
    assert_eq!(reason(&kind, &event, 1_791_600_061).await, Reason::Expired);
    assert_eq!(reason(&kind, &event, 1_791_599_969).await, Reason::NotYetValid);
    assert!(kind.verify(&event, 1_791_600_060).await.is_ok());
}

#[tokio::test]
async fn an_event_presented_twice_is_refused_as_replayed() {
    let kind = Nostr::new([SERVICE]).unwrap();
    let at = now();
    let credential = nip98(&keys(), SERVICE, "GET", at);
    assert!(kind.verify(&credential, at).await.is_ok());
    assert_eq!(reason(&kind, &credential, at).await, Reason::Replayed);
    assert_eq!(reason(&kind, &credential, at + 30).await, Reason::Replayed);
}

#[tokio::test]
async fn an_event_ends_when_its_window_does() {
    let kind = Nostr::new([SERVICE]).unwrap();
    let at = now();
    let credential = nip98(&keys(), SERVICE, "GET", at - 20);
    let proved = kind.prove(&credential, at).await.expect("accepted");
    assert_eq!(proved.principal, format!("nostr:{}", keys().public_key().to_hex()));
    assert_eq!(proved.ends, Some(at - 20 + plexus_credentials::nostr::WINDOW_PAST_SECS));
    assert_eq!(kind.prove(&credential, at).await.unwrap_err().reason, Reason::Replayed);
    // a request with a body says the same
    let body = b"{}";
    let hash: String = sha2::Sha256::digest(body).iter().map(|b| format!("{b:02x}")).collect();
    let posted = STANDARD.encode(event_json(&keys(), &[["u", SERVICE], ["method", "POST"], ["payload", &hash]], EventKind::HttpAuth, at));
    let kind = Nostr::new([SERVICE]).unwrap().for_method("POST");
    assert_eq!(kind.prove_request(&posted, body, at).await.unwrap().ends, Some(at + 60));
}

#[tokio::test]
async fn an_event_whose_signature_does_not_verify_is_refused() {
    let kind = Nostr::new([SERVICE]).unwrap();
    let at = now();
    let mut event: serde_json::Value =
        serde_json::from_str(&event_json(&keys(), &[["u", SERVICE], ["method", "GET"]], EventKind::HttpAuth, at)).unwrap();
    // another key's event, under this key's name
    let other = Keys::parse("3501454135014541350145413501453fefb02227e449e57cf4d3a3ce05378683").unwrap();
    event["pubkey"] = serde_json::json!(other.public_key().to_hex());
    let credential = STANDARD.encode(event.to_string());
    assert_eq!(reason(&kind, &credential, at).await, Reason::Signature);
    assert_eq!(today(&credential).await, None);
}

#[tokio::test]
async fn an_event_for_another_method_is_refused_and_a_body_is_bound_by_its_hash() {
    let at = now();
    let get = Nostr::new([SERVICE]).unwrap();
    assert_eq!(reason(&get, &nip98(&keys(), SERVICE, "POST", at), at).await, Reason::Malformed);

    let post = Nostr::new([SERVICE]).unwrap().for_method("post");
    let body = br#"{"hello":"kiln"}"#;
    let hash = "7b1f1f0f6f5c1ad9f9ae6b0c1ae8d2e1";
    let signed = |payload: Option<&str>, at: i64| {
        let mut tags = vec![["u", SERVICE], ["method", "POST"]];
        if let Some(p) = payload {
            tags.push(["payload", p]);
        }
        STANDARD.encode(event_json(&keys(), &tags, EventKind::HttpAuth, at))
    };
    let digest: String = sha2::Sha256::digest(body).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(post.verify_request(&signed(Some(&digest), at), body, at).await.unwrap(), format!("nostr:{}", keys().public_key().to_hex()));
    assert_eq!(post.verify_request(&signed(Some(hash), at - 1), body, at).await.unwrap_err().reason, Reason::Malformed);
    assert_eq!(post.verify_request(&signed(None, at - 2), body, at).await.unwrap_err().reason, Reason::Malformed);
    assert!(post.verify_request(&signed(None, at - 3), b"", at).await.is_ok());
}

#[tokio::test]
async fn a_value_that_is_no_nip98_event_is_another_kinds() {
    let kind = Nostr::new([SERVICE]).unwrap();
    let at = now();
    // a signed event of another kind (a text note) is not a credential
    let note = STANDARD.encode(event_json(&keys(), &[["u", SERVICE], ["method", "GET"]], EventKind::TextNote, at));
    for value in ["", "plexus-key.abc", "eyJhbGciOiJSUzI1NiJ9.e30.sig", "Nostr not-base64!", note.as_str()] {
        assert_eq!(reason(&kind, value, at).await, Reason::NotThisKind, "{value:?}");
    }
}

#[test]
fn a_service_url_must_parse() {
    assert!(Nostr::new(["not a url"]).is_err());
    assert!(Nip98Adapter::new(["not a url"]).is_err());
}

// ── the record of events already accepted ──────────────────────────────

#[tokio::test]
async fn an_event_one_instance_accepted_is_refused_by_another_sharing_its_record() {
    use plexus_credentials::replay::{Memory, Record};
    let record: std::sync::Arc<dyn Record> = std::sync::Arc::new(Memory::new());
    let one = Nostr::new([SERVICE]).unwrap().recorded_in(record.clone());
    let two = Nostr::new([SERVICE]).unwrap().recorded_in(record.clone());
    let at = now();
    let credential = nip98(&keys(), SERVICE, "GET", at);
    assert!(one.verify(&credential, at).await.is_ok());
    assert_eq!(reason(&two, &credential, at + 10).await, Reason::Replayed);
    assert_eq!(two.verify_request(&credential, b"", at).await.unwrap_err().reason, Reason::Replayed);
    // an instance with a record of its own knows nothing of it
    assert!(Nostr::new([SERVICE]).unwrap().verify(&credential, at).await.is_ok());
}

#[tokio::test]
async fn an_event_is_still_refused_as_replayed_when_the_clock_steps_back() {
    let kind = Nostr::new([SERVICE]).unwrap();
    let at = 1_791_600_000;
    let credential = nip98(&keys(), SERVICE, "GET", at);
    assert!(kind.verify(&credential, at).await.is_ok());
    // a later time is seen, past everything the first event was kept for
    let later = nip98(&keys(), SERVICE, "GET", at + 500);
    assert!(kind.verify(&later, at + 500).await.is_ok());
    // and then an earlier one, inside the first event's window
    assert_eq!(reason(&kind, &credential, at + 50).await, Reason::Replayed);
}

#[tokio::test]
async fn a_record_that_cannot_answer_refuses_the_event() {
    use plexus_credentials::replay::{Record, Recording};
    struct Away;
    impl Record for Away {
        fn first<'a>(&'a self, id: &'a [u8], keep: std::time::Duration) -> Recording<'a> {
            assert!(id.starts_with(b"nostr:") && id.len() <= 70);
            assert_eq!(keep, plexus_credentials::nostr::REPLAY_KEEP);
            Box::pin(std::future::ready(Err("the store is away".to_string())))
        }
    }
    let kind = Nostr::new([SERVICE]).unwrap().recorded_in(std::sync::Arc::new(Away));
    let at = now();
    assert_eq!(reason(&kind, &nip98(&keys(), SERVICE, "GET", at), at).await, Reason::Unavailable);
}
