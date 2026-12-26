//! Notes: short messages, like `interrupt`, posted to a process.
//! Without a handler a note ends the process.
//!
//! Do not use this together with the signals of libc.

use std::ffi::{c_char, c_void};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::{check, raw};

static HANDLER: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" {
    fn __errno_location() -> *mut i32;
}

/// Runs `handler` on each note, then resumes what the note interrupted;
/// a syscall it interrupted fails with `Interrupted`.
///
/// # Safety
///
/// `handler` may interrupt any code, so it must only do what is safe there: no allocation,
/// no locks and no buffered output.
pub unsafe fn notify(handler: fn(&[u8])) -> io::Result<()> {
    HANDLER.store(handler as *const () as usize, Ordering::SeqCst);
    let entry: unsafe extern "C" fn(*const c_void, *const c_char, usize) -> ! = trampoline;
    // SAFETY: the kernel calls the handler with these three arguments.
    let entry = unsafe {
        std::mem::transmute::<
            unsafe extern "C" fn(*const c_void, *const c_char, usize) -> !,
            unsafe extern "C" fn(),
        >(entry)
    };
    // SAFETY: the trampoline ends with NOTED and never returns.
    check(unsafe { raw::__notify(Some(entry)) })?;
    Ok(())
}

/// Keeps Ctrl+C and broken pipes from ending the process; other notes still do.
/// Forked children inherit this until they exec.
pub fn ignore_interrupts() -> io::Result<()> {
    fn handler(note: &[u8]) {
        if note != b"interrupt" && note != b"pipe" {
            // SAFETY: the note is valid, and this is safe wherever it arrived.
            unsafe { raw::__exit_note(note.as_ptr().cast(), note.len()) }
        }
    }
    // SAFETY: the handler only compares bytes and exits.
    unsafe { notify(handler) }
}

/// Lets notes end the process again.
pub fn reset() -> io::Result<()> {
    // SAFETY: no handler is installed by this.
    check(unsafe { raw::__notify(None) })?;
    Ok(())
}

unsafe extern "C" fn trampoline(saved: *const c_void, note: *const c_char, len: usize) -> ! {
    // SAFETY: errno is always valid, and the kernel passes the note and its length.
    unsafe {
        let errno = *__errno_location();
        let note = std::slice::from_raw_parts(note.cast::<u8>(), len);
        let handler: fn(&[u8]) = std::mem::transmute(HANDLER.load(Ordering::SeqCst));
        handler(note);
        *__errno_location() = errno;
        raw::__noted(saved);
    }
    // NOTED only returns if the saved state is bad.
    std::process::abort()
}
