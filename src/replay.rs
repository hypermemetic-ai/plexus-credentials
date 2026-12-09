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

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A record's answer on its way: whether this was the first time, or why the
/// record could not say.
pub type Recording<'a> = Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>>;

/// Where credentials already accepted are written down.
pub trait Record: Send + Sync {
    /// Write `id` down for `keep`, measured on the record's own clock from
    /// now, unless it is already there. `Ok(true)`: it was not there, and
    /// now is. `Ok(false)`: it was there already, and how long it stays is
    /// unchanged. `Err`: the record could not be asked or written.
    fn first<'a>(&'a self, id: &'a [u8], keep: Duration) -> Recording<'a>;
}

/// How often a [`Memory`] looks for entries to forget, at most.
const PRUNE_EVERY: Duration = Duration::from_secs(1);

struct Entries {
    /// identifier → when it may be forgotten; `None`: never.
    until: HashMap<Vec<u8>, Option<Instant>>,
    pruned_at: Instant,
}

/// A record in this process's memory, forgetting by the monotonic clock.
///
/// It is gone with the process: a restart forgets every entry.
pub struct Memory {
    entries: Mutex<Entries>,
}

impl Memory {
    /// An empty record.
    pub fn new() -> Self {
        Self { entries: Mutex::new(Entries { until: HashMap::new(), pruned_at: Instant::now() }) }
    }

    fn first_now(&self, id: &[u8], keep: Duration) -> Result<bool, String> {
        let now = Instant::now();
        let mut entries = self.entries.lock().map_err(|_| "the record's lock is poisoned".to_string())?;
        if now.duration_since(entries.pruned_at) >= PRUNE_EVERY {
            entries.until.retain(|_, until| until.is_none_or(|until| until > now));
            entries.pruned_at = now;
        }
        match entries.until.entry(id.to_vec()) {
            Entry::Occupied(mut held) => {
                if held.get().is_some_and(|until| until <= now) {
                    // kept its time, and not yet pruned
                    held.insert(now.checked_add(keep));
                    return Ok(true);
                }
                Ok(false)
            }
            Entry::Vacant(free) => {
                free.insert(now.checked_add(keep));
                Ok(true)
            }
        }
    }
}

impl Default for Memory {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Memory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Memory").finish_non_exhaustive()
    }
}

impl Record for Memory {
    fn first<'a>(&'a self, id: &'a [u8], keep: Duration) -> Recording<'a> {
        Box::pin(std::future::ready(self.first_now(id, keep)))
    }
}
