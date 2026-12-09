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
