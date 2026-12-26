//! Futexes: sleep until a word of memory changes.

use std::io;
use std::sync::atomic::AtomicU32;
use std::time::Duration;

use crate::{check, raw};

/// Sleeps while `word` holds `value`, for at most `timeout`. May return early.
pub fn wait(word: &AtomicU32, value: u32, timeout: Option<Duration>) -> io::Result<()> {
    let ns = timeout.map_or(raw::FUTEX_NO_TIMEOUT, |t| {
        u64::try_from(t.as_nanos()).unwrap_or(raw::FUTEX_NO_TIMEOUT)
    });
    // SAFETY: `word` is a valid u32.
    check(unsafe { raw::__futex(word.as_ptr(), raw::FUTEX_WAIT, value, ns) })?;
    Ok(())
}

/// Wakes up to `count` waiters on `word` and returns how many.
pub fn wake(word: &AtomicU32, count: u32) -> io::Result<usize> {
    // SAFETY: `word` is a valid u32.
    let woken = check(unsafe { raw::__futex(word.as_ptr(), raw::FUTEX_WAKE, count, 0) })?;
    Ok(woken as usize)
}
