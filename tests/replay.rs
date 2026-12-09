//! The record of credentials already accepted: what the application may
//! supply, and the one in memory.

use std::sync::Arc;
use std::time::Duration;

use plexus_credentials::replay::{Memory, Record};

#[tokio::test]
async fn an_identifier_is_first_once_until_its_time_is_kept() {
    let record = Memory::new();
    let keep = Duration::from_millis(1200);
    assert_eq!(record.first(b"a", keep).await, Ok(true));
    assert_eq!(record.first(b"a", keep).await, Ok(false));
    assert_eq!(record.first(b"b", keep).await, Ok(true), "another identifier is another entry");
    // asking again does not make it stay longer
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(record.first(b"a", keep).await, Ok(false));
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(record.first(b"a", keep).await, Ok(true), "its time was kept by the record's own clock");
    assert_eq!(record.first(b"a", keep).await, Ok(false));
}

#[tokio::test]
async fn a_time_too_long_to_count_is_kept_for_good() {
    let record = Memory::new();
    assert_eq!(record.first(b"a", Duration::MAX).await, Ok(true));
    assert_eq!(record.first(b"a", Duration::ZERO).await, Ok(false));
}

#[tokio::test]
async fn one_record_is_shared_by_whoever_holds_it() {
    let record: Arc<dyn Record> = Arc::new(Memory::new());
    let asked: Vec<bool> = {
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..50 {
            let record = record.clone();
            tasks.spawn(async move { record.first(b"one", Duration::from_secs(60)).await.unwrap() });
        }
        tasks.join_all().await
    };
    assert_eq!(asked.iter().filter(|first| **first).count(), 1, "one of fifty at once is the first");
}

// ── the record in memory is bounded ────────────────────────────────────

fn id(n: u32) -> [u8; 4] {
    n.to_be_bytes()
}

#[tokio::test]
async fn past_its_cap_a_record_refuses_and_stops_growing() {
    let record = Memory::holding(100);
    assert_eq!(record.capacity(), 100);
    let keep = Duration::from_secs(120);
    let (mut first, mut full) = (0, 0);
    for n in 0..1000 {
        match record.first(&id(n), keep).await {
            Ok(true) => first += 1,
            Ok(false) => panic!("{n} was never written"),
            Err(why) => {
                assert!(why.contains("full"), "{why}");
                full += 1;
            }
        }
        assert!(record.held() <= 100);
    }
    assert_eq!((first, full, record.held()), (100, 900, 100));
    // a full record still knows what it holds: none of it is first again
    assert_eq!(record.first(&id(0), keep).await, Ok(false));
    assert_eq!(record.first(&id(99), keep).await, Ok(false));
    // and what it refused it did not write: it is refused again, never "already there"
    assert!(record.first(&id(500), keep).await.is_err());
}

#[tokio::test]
async fn the_cap_is_stated_and_a_record_made_plainly_has_it() {
    assert_eq!(plexus_credentials::replay::DEFAULT_CAPACITY, 100_000);
    assert_eq!(Memory::new().capacity(), 100_000);
    assert_eq!(Memory::default().capacity(), 100_000);
    // a record told to hold nothing refuses everything, and accepts nothing
    assert!(Memory::holding(0).first(b"a", Duration::from_secs(1)).await.is_err());
}

#[tokio::test]
async fn entries_past_their_time_make_room_at_the_cap() {
    let record = Memory::holding(50);
    for n in 0..50 {
        assert_eq!(record.first(&id(n), Duration::from_millis(300)).await, Ok(true));
    }
    assert!(record.first(&id(1000), Duration::from_secs(60)).await.is_err(), "full");
    tokio::time::sleep(Duration::from_millis(500)).await;
    // every one of them has kept its time: fifty more go in, one after another, with no wait
    for n in 100..150 {
        assert_eq!(record.first(&id(n), Duration::from_secs(60)).await, Ok(true), "{n}");
        assert!(record.held() <= 50);
    }
    assert!(record.first(&id(1000), Duration::from_secs(60)).await.is_err(), "full again");
    assert_eq!(record.held(), 50);
}

#[tokio::test]
async fn an_entry_written_again_after_its_time_is_not_forgotten_with_its_old_time() {
    let record = Memory::holding(200);
    // a hundred entries whose time is up before its own, so that it is still held, unforgotten, when it comes again
    for n in 1000..1100 {
        assert_eq!(record.first(&id(n), Duration::from_millis(100)).await, Ok(true));
    }
    assert_eq!(record.first(b"a", Duration::from_millis(200)).await, Ok(true));
    tokio::time::sleep(Duration::from_millis(300)).await;
    // kept its time and written again, for a minute now
    assert_eq!(record.first(b"a", Duration::from_secs(60)).await, Ok(true));
    assert!(record.held() > 50, "the record had not got round to forgetting it");
    // whatever forgetting the record does while others come and go, it does not forget this one
    for n in 0..40 {
        let _ = record.first(&id(n), Duration::from_millis(1)).await;
        assert_eq!(record.first(b"a", Duration::from_secs(60)).await, Ok(false), "after {n}");
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    for n in 100..140 {
        let _ = record.first(&id(n), Duration::from_millis(1)).await;
    }
    assert_eq!(record.first(b"a", Duration::from_secs(60)).await, Ok(false));
    assert!(record.held() < 50, "everything else was forgotten: {}", record.held());
}

#[tokio::test]
async fn entries_kept_for_good_count_against_the_cap_and_are_never_forgotten() {
    let record = Memory::holding(3);
    for name in [b"a", b"b", b"c"] {
        assert_eq!(record.first(name, Duration::MAX).await, Ok(true));
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(record.first(b"d", Duration::from_secs(1)).await.is_err());
    assert_eq!(record.first(b"a", Duration::ZERO).await, Ok(false));
}

#[tokio::test]
async fn an_identifier_longer_than_a_record_takes_is_refused_not_kept() {
    let record = Memory::holding(10);
    let longest = [7u8; plexus_credentials::replay::MAX_ID_BYTES];
    assert_eq!(record.first(&longest, Duration::from_secs(60)).await, Ok(true));
    let longer = [7u8; plexus_credentials::replay::MAX_ID_BYTES + 1];
    assert!(record.first(&longer, Duration::from_secs(60)).await.is_err());
    assert!(record.first(&vec![7u8; 1 << 20], Duration::from_secs(60)).await.is_err());
    assert_eq!(record.held(), 1);
}

#[tokio::test]
async fn at_the_cap_one_of_many_at_once_is_still_the_only_first() {
    let record = Arc::new(Memory::holding(10));
    for n in 0..9 {
        assert_eq!(record.first(&id(n), Duration::from_secs(60)).await, Ok(true));
    }
    // one place left, and fifty ask for it at once with one identifier, fifty with others
    let mut tasks = tokio::task::JoinSet::new();
    for n in 0..100u32 {
        let record = record.clone();
        tasks.spawn(async move {
            let name = if n % 2 == 0 { id(77) } else { id(1000 + n) };
            record.first(&name, Duration::from_secs(60)).await
        });
    }
    let answers = tasks.join_all().await;
    assert_eq!(answers.iter().filter(|a| **a == Ok(true)).count(), 1, "one place, one first");
    assert_eq!(record.held(), 10);
}

// ── a record shared by kinds keeps a share for each ────────────────────

/// An identifier as a kind writes one: its name, `:`, and its own bytes.
fn of(kind: &str, n: u32) -> Vec<u8> {
    let mut id = format!("{kind}:").into_bytes();
    id.extend_from_slice(&n.to_be_bytes());
    id
}

const MINUTE: Duration = Duration::from_secs(60);

#[tokio::test]
async fn one_kinds_flood_leaves_another_kinds_room() {
    let record = Memory::holding(10);
    for n in 0..10 {
        assert_eq!(record.first(&of("key", n), MINUTE).await, Ok(true));
    }
    let full = record.first(&of("key", 10), MINUTE).await.unwrap_err();
    assert!(full.contains("full") && full.contains("`key`"), "{full}");
    // the other kind has its own ten places, and its own end of them
    for n in 0..10 {
        assert_eq!(record.first(&of("nostr", n), MINUTE).await, Ok(true), "nostr {n}, after a flood of key proofs");
    }
    assert!(record.first(&of("nostr", 10), MINUTE).await.is_err());
    assert_eq!(record.held(), 20);
    // neither kind's being full turns a replay into a first time, or lets the other kind's flood in
    assert_eq!(record.first(&of("key", 3), MINUTE).await, Ok(false));
    assert_eq!(record.first(&of("nostr", 3), MINUTE).await, Ok(false));
    assert!(record.first(&of("key", 11), MINUTE).await.is_err());
}

#[tokio::test]
async fn kinds_past_the_few_a_record_names_share_one_room_with_identifiers_that_name_none() {
    use plexus_credentials::replay::MAX_KINDS;
    assert_eq!(MAX_KINDS, 4);
    let record = Memory::holding(5);
    // the first three kinds seen each have a share
    for kind in ["a", "b", "c"] {
        for n in 0..5 {
            assert_eq!(record.first(&of(kind, n), MINUTE).await, Ok(true), "{kind} {n}");
        }
        assert!(record.first(&of(kind, 5), MINUTE).await.is_err(), "{kind} is full");
    }
    // every kind after them, and every identifier that names none, is in the one share left
    assert_eq!(record.first(&of("d", 0), MINUTE).await, Ok(true));
    assert_eq!(record.first(&of("e", 0), MINUTE).await, Ok(true));
    assert_eq!(record.first(b"plain", MINUTE).await, Ok(true));
    assert_eq!(record.first(&of("f", 0), MINUTE).await, Ok(true));
    assert_eq!(record.first(&of("g", 0), MINUTE).await, Ok(true));
    for late in [of("h", 0), of("d", 1), b"other".to_vec()] {
        assert!(record.first(&late, MINUTE).await.is_err(), "the share of the rest is full");
    }
    // so however many kinds are named, the record holds its cap times the shares it keeps, and no more
    for n in 0..200 {
        let _ = record.first(&of(&format!("k{n}"), 0), MINUTE).await;
    }
    assert_eq!(record.held(), 5 * MAX_KINDS);
    assert_eq!(record.first(&of("e", 0), MINUTE).await, Ok(false), "what the rest holds is still answered for");
}

#[tokio::test]
async fn a_kind_with_nothing_held_any_more_gives_its_share_up() {
    let record = Memory::holding(5);
    for kind in ["a", "b", "c"] {
        assert_eq!(record.first(&of(kind, 0), Duration::from_millis(100)).await, Ok(true));
    }
    assert_eq!(record.first(&of("d", 0), MINUTE).await, Ok(true), "in the share of the rest");
    tokio::time::sleep(Duration::from_millis(300)).await;
    // the three that named a share hold nothing now: the next kind seen has a share of its own
    for n in 0..5 {
        assert_eq!(record.first(&of("e", n), MINUTE).await, Ok(true));
    }
    assert!(record.first(&of("e", 5), MINUTE).await.is_err());
    // and so have the two after it; then the shares are taken again, and `d` is where it was, with the rest
    assert_eq!(record.first(&of("f", 0), MINUTE).await, Ok(true));
    assert_eq!(record.first(&of("g", 0), MINUTE).await, Ok(true));
    for n in 1..5 {
        assert_eq!(record.first(&of("d", n), MINUTE).await, Ok(true), "the rest's own five");
    }
    assert!(record.first(&of("d", 5), MINUTE).await.is_err());
    assert!(record.first(b"plain", MINUTE).await.is_err());
    assert_eq!(record.held(), 12);
}

#[tokio::test]
async fn bytes_before_a_colon_that_are_no_kinds_name_claim_no_share() {
    let record = Memory::holding(5);
    // whatever a stranger can put before a colon that is not a kind's name (1-16 of a-z, 0-9, `.`, `_`, `-`)
    let strangers: [&[u8]; 8] = [
        b":empty",
        b"KEY:upper",
        b"a b:space",
        b"\x00\x01:binary",
        b"seventeen-letters-:long",
        b"k\xc3\xa9y:not-ascii",
        b"no colon at all",
        b"key\x00:nul",
    ];
    let mut first = 0;
    for id in strangers {
        if record.first(id, MINUTE).await == Ok(true) {
            first += 1;
        }
    }
    assert_eq!((first, record.held()), (5, 5), "all of them are in the one share of the rest");
    // and none of them took a kind's place: three kinds still have a share each
    for kind in ["key", "nostr", "sixteen-letters."] {
        for n in 0..5 {
            assert_eq!(record.first(&of(kind, n), MINUTE).await, Ok(true), "{kind} {n}");
        }
    }
    assert_eq!(record.held(), 20);
}

#[tokio::test]
async fn an_entry_written_again_after_its_time_is_counted_once_in_its_kinds_share() {
    let record = Memory::holding(20);
    // twelve whose time is up before its own, so that it is still held, unforgotten, when it comes again
    for n in 100..112 {
        assert_eq!(record.first(&of("key", n), Duration::from_millis(50)).await, Ok(true));
    }
    assert_eq!(record.first(&of("key", 0), Duration::from_millis(100)).await, Ok(true));
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(record.first(&of("key", 0), MINUTE).await, Ok(true), "its time was up");
    assert!(record.held() > 1, "the record had not got round to forgetting it");
    // it is one entry of its kind: nineteen more go in beside it, and no more
    for n in 1..20 {
        assert_eq!(record.first(&of("key", n), MINUTE).await, Ok(true), "{n}");
    }
    assert!(record.first(&of("key", 20), MINUTE).await.is_err());
    assert_eq!(record.first(&of("key", 0), MINUTE).await, Ok(false));
    assert_eq!(record.held(), 20);
}
