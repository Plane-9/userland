//! Unsafe bindings to the Plane 9 libc, mirroring its `internal/syscall.h`.
//!
//! Unless noted, a function returns -1 and sets `errno` on failure.

use std::ffi::{c_char, c_int, c_void};

pub const RFPROC: u32 = 1;
pub const RFFD: u32 = 2;
pub const RFNS: u32 = 4;
pub const RFNOWAIT: u32 = 8;
pub const RFMEM: u32 = 16;
pub const RFNOTEG: u32 = 32;
pub const RFTLS: u32 = 64;

pub const FUTEX_WAIT: u32 = 0;
pub const FUTEX_WAKE: u32 = 1;
pub const FUTEX_NO_TIMEOUT: u64 = u64::MAX;

pub const MMAP_PROT_READ: u32 = 1;
pub const MMAP_PROT_WRITE: u32 = 2;
pub const MMAP_PROT_EXEC: u32 = 4;

pub const FD_CLOEXEC: u64 = 1;

unsafe extern "C" {
    pub fn __rfork(flags: u32, stack: *mut c_void) -> i64;
    pub fn __exec(
        path: *const c_char,
        args: *const c_char,
        args_len: usize,
        env: *const c_char,
        env_len: usize,
    ) -> i64;
    pub fn __close(fd: u32) -> i64;
    pub fn __fdflags(fd: u32, flags: u64) -> i64;
    pub fn _exit(status: c_int) -> !;
    /// Ends the process as if the note had killed it.
    pub fn __exit_note(note: *const c_char, len: usize) -> !;
    pub fn __deffsp(name: *const c_char) -> i64;
    pub fn __create(path: *const c_char, args: *const c_char, args_len: usize) -> i64;
    pub fn __create_attachment(
        path: *const c_char,
        provider: *const c_char,
        args: *const c_char,
    ) -> i64;
    /// Returns -1 cast to a pointer on failure.
    pub fn __mmap(len: usize, prot: u32) -> *mut c_void;
    pub fn __munmap(addr: *mut c_void, len: usize) -> i64;
    pub fn __futex(addr: *const u32, op: u32, value: u32, timeout_ns: u64) -> i64;
    pub fn __notify(handler: Option<unsafe extern "C" fn()>) -> i64;
    pub fn __noted(saved: *const c_void) -> i64;
    pub fn __poll(fds: *mut c_void, nfds: usize, timeout_ms: u64) -> i64;

    pub fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
}
