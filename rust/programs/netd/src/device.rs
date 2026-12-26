//! The network interfaces of the kernel, and the loopback.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::time::Duration;

use plane9::poll::{self, PollFd};
use smoltcp::phy::{self, ChecksumCapabilities, DeviceCapabilities, Medium};
use smoltcp::time::Instant;

const ETHERNET_HEADER: usize = 14;
const LOOPBACK_MTU: usize = 65535;
/// Frames taken from the kernel at once, so requests are not starved.
const BURST: usize = 64;

/// Returns the names in /dev that are network interfaces.
pub fn scan() -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir("/dev")? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if entry.file_type()?.is_dir()
            && let Ok(ctrl) = read_ctrl(&name)
            && value(&ctrl, "mac").is_some()
            && value(&ctrl, "mtu").is_some()
        {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

pub fn read_ctrl(name: &str) -> io::Result<String> {
    fs::read_to_string(format!("/dev/{name}/ctrl"))
}

pub fn write_ctrl(name: &str, request: &str) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .open(format!("/dev/{name}/ctrl"))?
        .write_all(request.as_bytes())
}

/// Returns the value of `key` in a `ctrl` file.
pub fn value<'a>(ctrl: &'a str, key: &str) -> Option<&'a str> {
    ctrl.lines()
        .filter_map(|line| line.split_once('='))
        .find_map(|(k, v)| (k == key).then_some(v))
}

pub struct Device {
    received: VecDeque<Vec<u8>>,
    /// `None` for the loopback, which receives what it sends.
    data: Option<File>,
    mtu: usize,
}

impl Device {
    pub fn loopback() -> Self {
        Device {
            received: VecDeque::new(),
            data: None,
            mtu: LOOPBACK_MTU,
        }
    }

    pub fn ethernet(name: &str, mtu: usize) -> io::Result<Self> {
        let data = OpenOptions::new()
            .read(true)
            .write(true)
            .open(format!("/dev/{name}/data"))?;
        Ok(Device {
            received: VecDeque::new(),
            data: Some(data),
            mtu: mtu + ETHERNET_HEADER,
        })
    }

    pub fn fd(&self) -> Option<BorrowedFd<'_>> {
        self.data.as_ref().map(|data| data.as_fd())
    }

    pub fn has_received(&self) -> bool {
        !self.received.is_empty()
    }

    /// Takes the frames that wait in the kernel, without blocking.
    pub fn fill(&mut self) -> io::Result<()> {
        let Some(data) = &mut self.data else {
            return Ok(());
        };
        let mut frame = vec![0; self.mtu];
        for _ in 0..BURST {
            let ready = {
                let mut fds = [PollFd::new(data.as_fd(), poll::IN)];
                poll::poll(&mut fds, Some(Duration::ZERO))?;
                fds[0].revents() & poll::IN != 0
            };
            if !ready {
                break;
            }
            match data.read(&mut frame) {
                Ok(0) => break,
                Ok(n) => self.received.push_back(frame[..n].to_vec()),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub fn transmit_frame(&mut self, frame: Vec<u8>) {
        match &mut self.data {
            // Protocols that need the frame send it again.
            Some(data) => drop(data.write(&frame)),
            None => self.received.push_back(frame),
        }
    }
}

impl phy::Device for Device {
    type RxToken<'a> = Received;
    type TxToken<'a> = Transmit<'a>;

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.max_transmission_unit = self.mtu;
        capabilities.medium = match self.data {
            Some(_) => Medium::Ethernet,
            None => Medium::Ip,
        };
        if self.data.is_none() {
            capabilities.checksum = ChecksumCapabilities::ignored();
        }
        capabilities
    }

    fn receive(&mut self, _: Instant) -> Option<(Received, Transmit<'_>)> {
        let frame = self.received.pop_front()?;
        Some((Received(frame), Transmit(self)))
    }

    fn transmit(&mut self, _: Instant) -> Option<Transmit<'_>> {
        Some(Transmit(self))
    }
}

pub struct Received(Vec<u8>);

impl phy::RxToken for Received {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

pub struct Transmit<'a>(&'a mut Device);

impl phy::TxToken for Transmit<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0; len];
        let result = f(&mut frame);
        self.0.transmit_frame(frame);
        result
    }
}
