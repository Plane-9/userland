//! Providers and their attachments.

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::{check, raw};

/// Defines the provider type `name` and returns the channel its requests arrive on.
/// Fails with `AlreadyExists` if someone serves it, and with `PermissionDenied` if the caller
/// is not the superuser. Closing the channel undefines it.
pub fn define_provider(name: &str) -> io::Result<File> {
    let name = CString::new(name)?;
    // SAFETY: `name` is NUL-terminated.
    let fd = check(unsafe { raw::__deffsp(name.as_ptr()) })?;
    // SAFETY: the descriptor is new and nothing else owns it.
    let channel = File::from(unsafe { OwnedFd::from_raw_fd(fd as i32) });
    // Programs run afterwards must not inherit the channel.
    // SAFETY: changing descriptor flags cannot break memory safety.
    check(unsafe { raw::__fdflags(fd as u32, raw::FD_CLOEXEC) })?;
    Ok(channel)
}

/// Creates an attachment of `provider` at `path`, passing it `args`.
pub fn attach(path: impl AsRef<Path>, provider: &str, args: &str) -> io::Result<()> {
    let path = CString::new(path.as_ref().as_os_str().as_bytes())?;
    let provider = CString::new(provider)?;
    let args = CString::new(args)?;
    // SAFETY: the strings are NUL-terminated.
    check(unsafe { raw::__create_attachment(path.as_ptr(), provider.as_ptr(), args.as_ptr()) })?;
    Ok(())
}
