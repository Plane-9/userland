mod tree;

use std::error::Error;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::process;
use std::sync::mpsc::{self, Receiver};
use std::thread;

use fsp_server::Channel;
use plane9::namespace;

use crate::supervisor::Shared;
pub use tree::{MOUNT, Request, valid_name};

const NAME: &str = "sys9";

struct Provider(File);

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

/// Serves `state` at `/etc/sys9` on a thread. Returns the requests written to it.
pub fn start(state: Shared) -> Result<Receiver<Request>, Box<dyn Error>> {
    // Attaching reads the mount point, which would deadlock if we were already serving it.
    fs::create_dir_all("/etc")?;
    match namespace::attach(MOUNT, NAME, "") {
        // An earlier supervisor may have left the attachment.
        Err(e) if e.kind() != ErrorKind::AlreadyExists => {
            return Err(format!("cannot attach at {MOUNT}: {e}").into());
        }
        _ => {}
    }
    let channel = namespace::define_provider(NAME).map_err(|e| format!("cannot serve: {e}"))?;
    let mut provider = Provider(channel);

    let (sender, requests) = mpsc::channel();
    let mut tree = tree::Tree::new(state, sender);
    thread::Builder::new().spawn(move || {
        if let Err(error) = fsp_server::serve(&mut provider, &mut tree) {
            eprintln!("sys9: FSP stopped: {error}");
        }
        process::exit(1);
    })?;
    Ok(requests)
}
