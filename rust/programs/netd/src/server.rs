use std::error::Error;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsFd, BorrowedFd};

use fsp_server::Channel;
use plane9::namespace;

const NAME: &str = "netd";
const MOUNT: &str = "/etc/netd";

pub struct Provider(File);

impl Provider {
    pub fn define() -> Result<Self, Box<dyn Error>> {
        let channel = namespace::define_provider(NAME).map_err(|e| format!("cannot serve: {e}"))?;
        Ok(Provider(channel))
    }

    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Channel for Provider {
    type Error = io::Error;

    fn receive(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.0.read(buf) {
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                result => return result,
            }
        }
    }

    fn send(&mut self, reply: &[u8]) -> io::Result<()> {
        self.0.write_all(reply)
    }
}

pub fn mount() -> Result<(), Box<dyn Error>> {
    fs::create_dir_all("/etc")?;
    match namespace::attach(MOUNT, NAME, "") {
        // An earlier netd may have left the attachment.
        Err(e) if e.kind() != ErrorKind::AlreadyExists => {
            Err(format!("cannot attach at {MOUNT}: {e}").into())
        }
        _ => Ok(()),
    }
}
