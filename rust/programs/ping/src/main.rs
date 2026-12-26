use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::net::Ipv4Addr;
use std::os::fd::AsFd;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use plane9::poll::{self, PollFd};

const NETD: &str = "/etc/netd";
const USAGE: &str = "usage: ping [-c count] host";
const COUNT: u16 = 4;
const PAYLOAD: usize = 56;
const SEQ_HEADER: usize = 2;
const TIMEOUT: Duration = Duration::from_secs(1);
const INTERVAL: Duration = Duration::from_secs(1);

fn main() -> ExitCode {
    let Some((count, host)) = parse(std::env::args().skip(1)) else {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    };
    match ping(&host, count) {
        Ok(0) => ExitCode::FAILURE,
        Ok(_) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ping: {error}");
            ExitCode::FAILURE
        }
    }
}

fn parse(mut args: impl Iterator<Item = String>) -> Option<(u16, String)> {
    let mut count = COUNT;
    let mut host = args.next()?;
    if host == "-c" {
        count = args.next()?.parse().ok().filter(|&count| count > 0)?;
        host = args.next()?;
    }
    args.next().is_none().then_some((count, host))
}

/// Returns how many replies arrived.
fn ping(host: &str, count: u16) -> Result<u16, Box<dyn Error>> {
    let address = resolve(host).map_err(|e| format!("cannot resolve {host}: {e}"))?;

    // The conversation lasts as long as its files are open.
    let mut ctrl =
        open(&format!("{NETD}/icmp/clone")).map_err(|e| format!("cannot reach netd: {e}"))?;
    let id = read_id(&mut ctrl)?;
    ctrl.write_all(format!("connect={address}").as_bytes())
        .map_err(|e| format!("cannot connect to {address}: {e}"))?;
    let mut data = open(&format!("{NETD}/icmp/{id}/data"))?;

    println!("PING {host} ({address}): {PAYLOAD} data bytes");
    let mut times = Vec::new();
    for seq in 0..count {
        let start = Instant::now();
        let mut request = [0; SEQ_HEADER + PAYLOAD];
        request[..SEQ_HEADER].copy_from_slice(&seq.to_be_bytes());
        match data.write_all(&request) {
            Err(error) => eprintln!("ping: cannot send seq={seq}: {error}"),
            Ok(()) => match wait(&mut data, seq, start + TIMEOUT)? {
                Some(bytes) => {
                    let time = start.elapsed().as_secs_f64() * 1000.0;
                    println!("{bytes} bytes from {address}: seq={seq} time={time:.1} ms");
                    times.push(time);
                }
                None => println!("no reply from {address}: seq={seq}"),
            },
        }
        if seq + 1 < count {
            thread::sleep(INTERVAL.saturating_sub(start.elapsed()));
        }
    }

    let received = times.len() as u16;
    summary(host, count, &times);
    Ok(received)
}

fn open(path: &str) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).open(path)
}

/// Also accepts addresses, which netd answers as they are.
fn resolve(host: &str) -> Result<Ipv4Addr, Box<dyn Error>> {
    let addresses = fs::read_to_string(format!("{NETD}/dns/{host}"))?;
    let first = addresses.lines().next().ok_or("no address")?;
    Ok(first.parse()?)
}

fn read_id(ctrl: &mut File) -> Result<u32, Box<dyn Error>> {
    let mut text = [0; 256];
    let n = ctrl.read(&mut text)?;
    let text = std::str::from_utf8(&text[..n])?;
    let id = text.lines().find_map(|line| line.strip_prefix("id="));
    Ok(id.ok_or("netd gave no conversation id")?.parse()?)
}

/// Returns the size of the reply to `seq`, or `None` if none arrives by `deadline`.
fn wait(data: &mut File, seq: u16, deadline: Instant) -> io::Result<Option<usize>> {
    let mut reply = [0; SEQ_HEADER + PAYLOAD];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let mut fds = [PollFd::new(data.as_fd(), poll::IN)];
        match poll::poll(&mut fds, Some(left)) {
            Ok(0) => return Ok(None),
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
        let n = data.read(&mut reply)?;
        // Skip late replies to older requests.
        if n >= SEQ_HEADER && reply[..SEQ_HEADER] == seq.to_be_bytes() {
            return Ok(Some(n - SEQ_HEADER));
        }
    }
}

fn summary(host: &str, sent: u16, times: &[f64]) {
    let received = times.len();
    let lost = 100 - received * 100 / usize::from(sent);
    println!("--- {host} ---");
    println!("{sent} sent, {received} received, {lost}% lost");
    if received > 0 {
        let min = times.iter().copied().fold(f64::INFINITY, f64::min);
        let max = times.iter().copied().fold(0.0, f64::max);
        let avg = times.iter().sum::<f64>() / received as f64;
        println!("min/avg/max = {min:.1}/{avg:.1}/{max:.1} ms");
    }
}
