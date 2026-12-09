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
//! [`DEFAULT_CAPACITY`] entries of a kind at most (a hundred thousand: some
//! 25 MiB at the longest identifier), or the number [`Memory::holding`]
//! names, and an identifier of [`MAX_ID_BYTES`] at most. With a kind at
//! its cap it refuses to write another of that kind down, and says so: the
//! kind refuses that credential as [`crate::Reason::Unavailable`], and
//! accepts none it could not record. What it already holds it still
//! answers for, so a full record never turns a replay into a first time.
//! It has room again as entries keep their time.
//!
//! So a flood of fresh credentials fills the record's share for their kind
//! and, for as long as it lasts, turns away the sign-ins of that kind that
//! come after it; it no longer takes the process's memory. The cap is the
//! rate it takes: a hundred thousand entries kept two minutes is some 830
//! accepted credentials a second, sustained. Whoever must not be turned
//! away at that rate limits sign-ins before the kind is asked, or supplies
//! a record with a larger store behind it.
//!
//! # Each kind has its own share
//!
//! One [`Memory`] given to several kinds keeps a share for each, and each
//! share is the whole cap: a flood of one kind's credentials fills that
//! kind's share and leaves every other kind's as it was. Which kind an
//! identifier is of is read from the identifier: the name before its first
//! `:`, when that is 1 to 16 of `a-z`, `0-9`, `.`, `_` and `-` (`key:` and
//! `nostr:` here). Anything else names no kind.
//!
//! A record keeps [`MAX_KINDS`] shares at most, four: one for each of the
//! first three kinds it holds anything of, and one for the rest, which is
//! every identifier that names no kind and every kind past those three. So
//! a record holds no more than `MAX_KINDS` times its cap, whatever is
//! written to it (four hundred thousand entries unless said, some 100 MiB
//! at the longest identifier; with the two kinds here that write one, two
//! hundred thousand). A kind that holds nothing any more gives its share
//! up to the next kind seen.
//!
//! The shares are told apart by what a kind writes, so a kind of the
//! application's own begins its identifiers with its own name and `:`, and
//! never with bytes a stranger chose: whoever chooses the name chooses
//! whose share is filled.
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

/// How many entries of one kind a [`Memory`] holds unless
/// [`Memory::holding`] names another number.
pub const DEFAULT_CAPACITY: usize = 100_000;

/// The longest identifier a [`Memory`] writes down, in bytes. Every kind
/// here uses fewer.
pub const MAX_ID_BYTES: usize = 70;

/// How many shares a [`Memory`] keeps at most: one for each of the first
/// kinds it holds anything of, and the last for every other identifier. A
/// record never holds more entries than this many times its cap.
pub const MAX_KINDS: usize = 4;

/// The longest name of a kind, in bytes.
const MAX_KIND_BYTES: usize = 16;

/// The kind an identifier says it is of: what is before its first `:`,
/// when that is a name. `None`: it names no kind.
fn kind_of(id: &[u8]) -> Option<&[u8]> {
    let colon = id.iter().take(MAX_KIND_BYTES + 1).position(|b| *b == b':')?;
    let name = &id[..colon];
    let named = !name.is_empty() && name.iter().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'));
    named.then_some(name)
}

/// How many entries whose time is up one call forgets, at most. One is
/// enough for the queue never to fall behind (a call adds one entry at
/// most); a few more clear a burst sooner.
const FORGET_PER_CALL: usize = 8;

/// How many queued times one call looks at, at most, those passed over
/// among them.
const LOOK_PER_CALL: usize = 64;

/// One entry: when it may be forgotten, and whose share it is counted in.
struct Held {
    /// `None`: never forgotten.
    until: Option<Instant>,
    /// It is counted in the share of the rest, not in its kind's own.
    rest: bool,
}

struct Entries {
    /// identifier → the entry.
    until: HashMap<Arc<[u8]>, Held>,
    /// How many entries each kind with a share of its own holds; never
    /// nothing, and never more than `MAX_KINDS - 1` kinds.
    kinds: HashMap<Vec<u8>, usize>,
    /// How many entries the share of the rest holds.
    rest: usize,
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
            if self.until.get(&*id).is_some_and(|held| held.until == Some(until)) {
                let held = self.until.remove(&*id).expect("just found");
                self.uncount(&id, held.rest);
                forgotten += 1;
            }
        }
    }

    /// Take an entry forgotten out of the share it was counted in. A kind
    /// left holding nothing gives its share up.
    fn uncount(&mut self, id: &[u8], rest: bool) {
        if rest {
            self.rest -= 1;
        } else if let Some(kind) = kind_of(id)
            && let Some(count) = self.kinds.get_mut(kind)
        {
            *count -= 1;
            if *count == 0 {
                self.kinds.remove(kind);
            }
        }
    }

    /// Count one more entry for `id` in the share it belongs to, unless
    /// that share is at `capacity`. `Ok(rest)`: counted, and whether in the
    /// share of the rest. `Err`: the share is full, and it says whose.
    fn count(&mut self, id: &[u8], capacity: usize) -> Result<bool, String> {
        let full = |whose: String| format!("the record is full for {whose}: it holds {capacity} of them, its cap");
        if let Some(kind) = kind_of(id) {
            let named = || format!("`{}`", String::from_utf8_lossy(kind));
            if let Some(count) = self.kinds.get_mut(kind) {
                if *count >= capacity {
                    return Err(full(named()));
                }
                *count += 1;
                return Ok(false);
            }
            if self.kinds.len() < MAX_KINDS - 1 {
                if capacity == 0 {
                    return Err(full(named()));
                }
                self.kinds.insert(kind.to_vec(), 1);
                return Ok(false);
            }
        }
        if self.rest >= capacity {
            return Err(full("the kinds with no share of their own".to_string()));
        }
        self.rest += 1;
        Ok(true)
    }
}

/// A record in this process's memory, forgetting by the monotonic clock and
/// holding no more of a kind than its cap, for [`MAX_KINDS`] shares at
/// most.
///
/// It is gone with the process: a restart forgets every entry.
pub struct Memory {
    capacity: usize,
    entries: Mutex<Entries>,
}

impl Memory {
    /// An empty record that holds [`DEFAULT_CAPACITY`] entries of a kind
    /// at most.
    pub fn new() -> Self {
        Self::holding(DEFAULT_CAPACITY)
    }

    /// An empty record that holds `capacity` entries of a kind at most.
    /// Past that it refuses to write another of that kind down until one
    /// has kept its time. A record that only one kind writes to holds
    /// `capacity` entries at most; one shared by kinds, that many of each,
    /// in [`MAX_KINDS`] shares at most.
    pub fn holding(capacity: usize) -> Self {
        let entries = Entries { until: HashMap::new(), kinds: HashMap::new(), rest: 0, due: BinaryHeap::new() };
        Self { capacity, entries: Mutex::new(entries) }
    }

    /// How many entries of one kind it holds at most.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// How many entries it holds now, of every kind, those whose time is up
    /// and that are not yet forgotten among them. Never more than
    /// [`Memory::capacity`] for a record one kind writes to, nor than
    /// [`MAX_KINDS`] times that for any.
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
            if !held.until.is_some_and(|held| held <= now) {
                return Ok(false);
            }
            // It kept its time and was not yet forgotten: written again in
            // the place it has, counted where it was. The time it had is
            // still queued, and is passed over when it comes up.
            held.until = until;
            if let Some(until) = until {
                let (id, _) = entries.until.get_key_value(id).expect("just found");
                let id = id.clone();
                entries.due.push(Reverse((until, id)));
            }
            return Ok(true);
        }
        // Refused when `forget` made no room in its share: every place of
        // it is taken by an entry still kept (or, after a run of times
        // passed over, by one the next call forgets).
        let rest = entries.count(id, self.capacity)?;
        let id: Arc<[u8]> = Arc::from(id);
        if let Some(until) = until {
            entries.due.push(Reverse((until, id.clone())));
        }
        match entries.until.entry(id) {
            Entry::Vacant(free) => {
                free.insert(Held { until, rest });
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
