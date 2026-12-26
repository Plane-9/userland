//! Forking with flags, waiting for any child, and jobs.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;

use crate::{check, raw};

const WNOHANG: i32 = 1;

/// Forks with `flags`. Returns 0 in the child and its pid in the parent.
///
/// # Safety
///
/// This skips the fork handlers of libc, so the process must have a single thread. Without
/// `RFFD` the two share their descriptors, which breaks the ownership of `OwnedFd` and `File`.
/// `RFMEM` is not supported: it needs a stack of its own.
pub unsafe fn rfork(flags: u32) -> io::Result<u32> {
    // SAFETY: without RFMEM no stack is needed; the caller upholds the rest.
    let pid = check(unsafe { raw::__rfork(flags, std::ptr::null_mut()) })?;
    Ok(pid as u32)
}

/// Forks a process that outlives the caller and ignores its notes. Returns true in the child.
///
/// # Safety
///
/// The process must have a single thread.
pub unsafe fn fork_detached() -> io::Result<bool> {
    let flags = raw::RFPROC | raw::RFFD | raw::RFNOWAIT | raw::RFNOTEG;
    // SAFETY: the caller upholds the single thread; RFFD is set.
    Ok(unsafe { rfork(flags) }? == 0)
}

/// Waits for any child to end. Fails with `ECHILD` if there is none.
///
/// This reaps children that a [`std::process::Child`] may still expect to wait for.
pub fn wait_any() -> io::Result<(u32, ExitStatus)> {
    loop {
        match wait(0) {
            Ok(Some(ended)) => return Ok(ended),
            Ok(None) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// Like [`wait_any`], but returns `None` at once if every child still runs.
pub fn try_wait_any() -> io::Result<Option<(u32, ExitStatus)>> {
    wait(WNOHANG)
}

/// Puts the calling process in a new job, named by its pid. Everything it starts from now on
/// belongs to the job too, and cannot leave it. Fails if it already leads one.
pub fn start_job() -> io::Result<()> {
    control("job")
}

/// Posts `note` to every process of `job`, even if the one that started it ended. The note
/// `kill` ends them for sure. Only sys may do this. Fails with `NotFound` if the job is empty.
pub fn note_job(job: u32, note: &str) -> io::Result<()> {
    control(&format!("notejob {job} {note}"))
}

fn control(command: &str) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .open("/proc/self/ctrl")?
        .write_all(command.as_bytes())
}

fn wait(options: i32) -> io::Result<Option<(u32, ExitStatus)>> {
    let mut status = 0;
    // SAFETY: `status` is valid for writes.
    let pid = check(unsafe { raw::waitpid(-1, &mut status, options) }.into())?;
    Ok((pid != 0).then(|| (pid as u32, ExitStatus::from_raw(status))))
}
