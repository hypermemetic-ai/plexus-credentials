//! One record shared by two kinds: each has its own share of it.

#![cfg(all(feature = "key", feature = "nostr"))]

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use nostr::event::{EventBuilder, FinalizeEvent, Kind as EventKind, Tag};
use nostr::key::Keys;
use plexus_auth_core::adapters::sign_key_proof;
use plexus_credentials::key::Key;
use plexus_credentials::nostr::Nostr;
use plexus_credentials::replay::Memory;
use plexus_credentials::{Kind, Reason};

const ADDRESS: &str = "ws://127.0.0.1:4801";
const SERVICE: &str = "ws://127.0.0.1:4801/";

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

/// A NIP-98 event of a fresh key's.
fn event(at: i64) -> String {
    let event = EventBuilder::new(EventKind::HttpAuth, "")
        .tags([["u", SERVICE], ["method", "GET"]].iter().map(|t| Tag::parse(*t).unwrap()))
        .custom_created_at(nostr::types::Timestamp::from_secs(at as u64))
        .finalize(&Keys::generate())
        .unwrap();
    STANDARD.encode(serde_json::to_string(&event).unwrap())
}

/// A key proof of a fresh key's.
fn proof(n: u8, at: i64) -> String {
    sign_key_proof(&[n; 32], ADDRESS, "worker-3", &[5; 32], at)
}

#[tokio::test]
async fn fresh_keys_that_fill_the_share_for_key_proofs_leave_a_nostr_event_accepted() {
    let record = Arc::new(Memory::holding(4));
    let key = Key::new([ADDRESS]).unwrap().recorded_in(record.clone());
    let nostr = Nostr::new([SERVICE]).unwrap().recorded_in(record.clone());
    let at = now();

    // anybody can make a key: fresh ones fill what the record keeps for key proofs
    for n in 1..=4 {
        key.verify(&proof(n, at), at).await.expect("a fresh key's proof");
    }
    let refused = key.verify(&proof(5, at), at).await.unwrap_err();
    assert_eq!(refused.reason, Reason::Unavailable, "{refused}");
    assert!(refused.detail.contains("full"), "{refused}");

    // an honest nostr event is still accepted, and still good only once
    let honest = event(at);
    let principal = nostr.verify(&honest, at).await.expect("the flood of key proofs left the event its room");
    assert!(principal.starts_with("nostr:"), "{principal}");
    assert_eq!(nostr.verify(&honest, at).await.unwrap_err().reason, Reason::Replayed);
}

#[tokio::test]
async fn fresh_nostr_keys_that_fill_the_share_for_events_leave_a_key_proof_accepted() {
    let record = Arc::new(Memory::holding(4));
    let key = Key::new([ADDRESS]).unwrap().recorded_in(record.clone());
    let nostr = Nostr::new([SERVICE]).unwrap().recorded_in(record.clone());
    let at = now();

    for _ in 0..4 {
        nostr.verify(&event(at), at).await.expect("a fresh key's event");
    }
    assert_eq!(nostr.verify(&event(at), at).await.unwrap_err().reason, Reason::Unavailable);

    let honest = proof(9, at);
    assert!(key.verify(&honest, at).await.expect("the flood of events left the proof its room").starts_with("key:"));
    assert_eq!(key.verify(&honest, at).await.unwrap_err().reason, Reason::Replayed);
    // each kind's share is its own cap: the record holds both, and neither grows past it
    assert_eq!(record.held(), 5);
    for n in 10..20 {
        let _ = key.verify(&proof(n, at), at).await;
    }
    assert_eq!(record.held(), 8);
}
