//! Waiting for several descriptors at once.

use std::io;
use std::marker::PhantomData;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::time::Duration;

use crate::{check, raw};

pub const IN: i16 = 0x01;
pub const OUT: i16 = 0x04;
pub const ERR: i16 = 0x08;
pub const HUP: i16 = 0x10;
pub const NVAL: i16 = 0x20;

#[repr(C)]
#[derive(Debug)]
pub struct PollFd<'fd> {
    fd: i32,
    events: i16,
    revents: i16,
    _fd: PhantomData<BorrowedFd<'fd>>,
}

impl<'fd> PollFd<'fd> {
    pub fn new(fd: BorrowedFd<'fd>, events: i16) -> Self {
        PollFd {
            fd: fd.as_raw_fd(),
            events,
            revents: 0,
            _fd: PhantomData,
        }
    }

    /// Returns the events found by the last [`poll`], which may include `ERR`, `HUP` and `NVAL`.
    pub fn revents(&self) -> i16 {
        self.revents
    }
}

/// Waits until a descriptor is ready, or for `timeout`; `None` waits forever.
/// Returns how many are ready.
pub fn poll(fds: &mut [PollFd], timeout: Option<Duration>) -> io::Result<usize> {
    let ms = timeout.map_or(u64::MAX, |t| {
        u64::try_from(t.as_nanos().div_ceil(1_000_000)).unwrap_or(u64::MAX)
    });
    // SAFETY: `PollFd` starts like the kernel's, and the length is that of the slice.
    let ready = check(unsafe { raw::__poll(fds.as_mut_ptr().cast(), fds.len(), ms) })?;
    Ok(ready as usize)
}
