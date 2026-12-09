//! The record of credentials already accepted.
//!
//! A credential that is good only once (a key proof, a NIP-98 event) is
//! refused the second time because the first time was written down. Where it
//! is written down decides how far "once" reaches:
//!
//! - [`Memory`], which every such kind keeps for itself unless given
//!   another, is one value's memory. A second value for the same address, a
//!   second replica, or the same process started again knows nothing of it,
//!   and each accepts the credential once more while it is inside its window.
//! - A [`Record`] the application supplies reaches as far as the application
//!   makes it: one [`Memory`] in an `Arc` given to every kind of a process,
//!   a table or a key-value store shared by every replica, a file that is
//!   still there after a restart.
//!
//! # A record keeps its own time
//!
//! A record is told how long to remember an entry, never what time it is. It
//! forgets by a clock of its own that does not go back ([`Memory`] reads
//! [`std::time::Instant`]; a store reads its server's), so a time a caller
//! passes to a kind, right or wrong, never makes a record forget.
//!
//! # Writing one
//!
//! [`Record::first`] is one atomic step: "write this identifier down unless
//! it is already there, and say which" (`SET key 1 NX PX <ms>`, an `INSERT`
//! under a unique key). Two answers of `true` for one identifier inside
//! `keep` is a credential accepted twice. An identifier is opaque bytes, at
//! most 70 of them, and already says which kind it is of, so one record may
//! serve every kind. A record that cannot answer says why, and the
//! credential is refused as [`crate::Reason::Unavailable`]: a kind never
//! accepts what it could not write down.
//!
//! # The record in memory is bounded
//!
//! Anybody can make a key, and a fresh key makes a good proof, so what is
//! written down is as much as strangers care to present. A [`Memory`] holds
//! [`DEFAULT_CAPACITY`] entries at most (a hundred thousand: some 25 MiB at
//! the longest identifier), or the number [`Memory::holding`] names, and an
//! identifier of [`MAX_ID_BYTES`] at most. At its cap it refuses to write
//! another down, and says so: the kind refuses that credential as
//! [`crate::Reason::Unavailable`], and accepts none it could not record.
//! What it already holds it still answers for, so a full record never
//! turns a replay into a first time. It has room again as entries keep
//! their time.
//!
//! So a flood of fresh credentials fills the record and, for as long as it
//! lasts, turns away the sign-ins of this kind that come after it; it no
//! longer takes the process's memory. The cap is the rate it takes: a
//! hundred thousand entries kept two minutes is some 830 accepted
//! credentials a second, sustained. Whoever must not be turned away at
//! that rate limits sign-ins before the kind is asked, or supplies a record
//! with a larger store behind it.
//!
//! Forgetting is not a pass over the record: entries are queued by when
//! their time is up, and each call forgets the few at the front that are
//! due, so a call costs the same however much is held.

use std::cmp::Reverse;
use std::collections::hash_map::Entry;
use std::collections::{BinaryHeap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A record's answer on its way: whether this was the first time, or why the
/// record could not say.
pub type Recording<'a> = Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>>;

/// Where credentials already accepted are written down.
pub trait Record: Send + Sync {
    /// Write `id` down for `keep`, measured on the record's own clock from
    /// now, unless it is already there. `Ok(true)`: it was not there, and
    /// now is. `Ok(false)`: it was there already, and how long it stays is
    /// unchanged. `Err`: the record could not be asked or written (a
    /// [`Memory`] at its cap answers this), and nothing was written.
    fn first<'a>(&'a self, id: &'a [u8], keep: Duration) -> Recording<'a>;
}

/// How many entries a [`Memory`] holds unless [`Memory::holding`] names
/// another number.
pub const DEFAULT_CAPACITY: usize = 100_000;

/// The longest identifier a [`Memory`] writes down, in bytes. Every kind
/// here uses fewer.
pub const MAX_ID_BYTES: usize = 70;

/// How many entries whose time is up one call forgets, at most. One is
/// enough for the queue never to fall behind (a call adds one entry at
/// most); a few more clear a burst sooner.
const FORGET_PER_CALL: usize = 8;

/// How many queued times one call looks at, at most, those passed over
/// among them.
const LOOK_PER_CALL: usize = 64;

struct Entries {
    /// identifier → when it may be forgotten; `None`: never.
    until: HashMap<Arc<[u8]>, Option<Instant>>,
    /// The entries that may be forgotten, soonest first. An entry written
    /// again after its time is here twice, and the earlier of the two is
    /// passed over when it comes up: it no longer says when the entry ends.
    due: BinaryHeap<Reverse<(Instant, Arc<[u8]>)>>,
}

impl Entries {
    /// Forget entries whose time is up: a few at most, from the front of
    /// the queue, whatever the record holds.
    fn forget(&mut self, now: Instant) {
        let mut forgotten = 0;
        for _ in 0..LOOK_PER_CALL {
            match self.due.peek() {
                Some(Reverse((until, _))) if *until <= now && forgotten < FORGET_PER_CALL => {}
                _ => return,
            }
            let Some(Reverse((until, id))) = self.due.pop() else { return };
            if self.until.get(&*id) == Some(&Some(until)) {
                self.until.remove(&*id);
                forgotten += 1;
            }
        }
    }
}

/// A record in this process's memory, forgetting by the monotonic clock and
/// holding no more than its cap.
///
/// It is gone with the process: a restart forgets every entry.
pub struct Memory {
    capacity: usize,
    entries: Mutex<Entries>,
}

impl Memory {
    /// An empty record that holds [`DEFAULT_CAPACITY`] entries at most.
    pub fn new() -> Self {
        Self::holding(DEFAULT_CAPACITY)
    }

    /// An empty record that holds `capacity` entries at most. Past that it
    /// refuses to write another down until one has kept its time.
    pub fn holding(capacity: usize) -> Self {
        Self { capacity, entries: Mutex::new(Entries { until: HashMap::new(), due: BinaryHeap::new() }) }
    }

    /// How many entries it holds at most.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// How many entries it holds now, those whose time is up and that are
    /// not yet forgotten among them. Never more than [`Memory::capacity`].
    pub fn held(&self) -> usize {
        self.entries.lock().map(|entries| entries.until.len()).unwrap_or(0)
    }

    fn first_now(&self, id: &[u8], keep: Duration) -> Result<bool, String> {
        if id.len() > MAX_ID_BYTES {
            return Err(format!("an identifier of {} bytes is longer than the {MAX_ID_BYTES} the record takes", id.len()));
        }
        let now = Instant::now();
        let until = now.checked_add(keep);
        let mut entries = self.entries.lock().map_err(|_| "the record's lock is poisoned".to_string())?;
        entries.forget(now);
        if let Some(held) = entries.until.get_mut(id) {
            if !held.is_some_and(|held| held <= now) {
                return Ok(false);
            }
            // It kept its time and was not yet forgotten: written again in
            // the place it has. The time it had is still queued, and is
            // passed over when it comes up.
            *held = until;
            if let Some(until) = until {
                let (id, _) = entries.until.get_key_value(id).expect("just found");
                let id = id.clone();
                entries.due.push(Reverse((until, id)));
            }
            return Ok(true);
        }
        if entries.until.len() >= self.capacity {
            // `forget` made no room: every place is taken by an entry
            // still kept (or, after a run of times passed over, by one the
            // next call forgets).
            return Err(format!("the record is full: it holds {} entries, its cap", self.capacity));
        }
        let id: Arc<[u8]> = Arc::from(id);
        if let Some(until) = until {
            entries.due.push(Reverse((until, id.clone())));
        }
        match entries.until.entry(id) {
            Entry::Vacant(free) => {
                free.insert(until);
            }
            Entry::Occupied(_) => unreachable!("looked for above, under the same lock"),
        }
        Ok(true)
    }
}

impl Default for Memory {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Memory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Memory").field("capacity", &self.capacity).finish_non_exhaustive()
    }
}

impl Record for Memory {
    fn first<'a>(&'a self, id: &'a [u8], keep: Duration) -> Recording<'a> {
        Box::pin(std::future::ready(self.first_now(id, keep)))
    }
}
