mod device;
mod link;
mod net;
mod server;
mod tree;

use std::error::Error;
use std::process::ExitCode;

use plane9::poll::{self, PollFd};

use crate::net::Net;
use crate::server::Provider;
use crate::tree::Tree;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("netd: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    // Attaching reads the mount point, which would deadlock if we were already serving it.
    server::mount()?;
    // A second netd must fail here, before touching the devices.
    let mut provider = Provider::define()?;
    let mut net = Net::new(random_seed()?);
    for name in device::scan()? {
        if let Err(error) = net.add_ethernet(&name) {
            eprintln!("netd: /dev/{name}: {error}");
        }
    }
    let mut tree = Tree::new(net);

    let mut buf = vec![0; fsp_server::MAX_MESSAGE];
    loop {
        let timeout = tree.step(&mut provider)?;
        let requested = {
            let mut fds = vec![PollFd::new(provider.as_fd(), poll::IN)];
            fds.extend(tree.net.devices().map(|fd| PollFd::new(fd, poll::IN)));
            match poll::poll(&mut fds, timeout) {
                Ok(_) => fds[0].revents() != 0,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => false,
                Err(e) => return Err(e.into()),
            }
        };
        if requested {
            fsp_server::serve_one(&mut provider, &mut tree, &mut buf)?;
        }
    }
}

fn random_seed() -> std::io::Result<u64> {
    use std::io::Read;
    let mut seed = [0; 8];
    std::fs::File::open("/dev/random")?.read_exact(&mut seed)?;
    Ok(u64::from_le_bytes(seed))
}
