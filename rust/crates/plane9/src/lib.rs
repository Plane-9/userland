//! What Plane 9 offers that `std` does not.

pub mod futex;
pub mod namespace;
pub mod note;
pub mod poll;
pub mod process;
pub mod raw;

use std::io;

/// The libc functions return -1 and set `errno`.
fn check(result: i64) -> io::Result<i64> {
    match result {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(result),
    }
}
