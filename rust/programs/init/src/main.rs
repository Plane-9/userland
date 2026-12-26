use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

const SYS: &[u8] = b"user:sys:0:0:/:/bin/sh\ngroup:sys:0:\n";
/// What `sys9` left running; stale after a reboot.
const PIDS: &str = "/etc/sys9.pids";

// init must never return or panic: the kernel panics when it ends.
fn main() {
    if let Err(e) = plane9::note::ignore_interrupts() {
        eprintln!("init: cannot ignore interrupts: {e}");
    }
    if let Some(root) =
        std::env::args().find_map(|arg| arg.strip_prefix("root=").map(str::to_owned))
        && let Err(e) = attach_root(&root)
    {
        eprintln!("init: cannot attach {root} at /: {e}");
    }
    for (provider, mode, initial) in [("adm", 0o644, SYS), ("keys", 0, &[][..])] {
        if let Err(e) = start(provider, mode, initial) {
            eprintln!("init: cannot start /etc/{provider}: {e}");
        }
    }
    let _ = fs::remove_file(PIDS);

    loop {
        let began = Instant::now();
        if let Err(e) = run_sys9() {
            eprintln!("init: sys9: {e}");
        }
        if began.elapsed() < Duration::from_secs(2) {
            thread::sleep(Duration::from_secs(2));
        }
    }
}

fn attach_root(root: &str) -> io::Result<()> {
    // Opened once: the disk may hide /proc behind its own empty directory.
    let mut ctrl = OpenOptions::new().write(true).open("/proc/self/ctrl")?;
    ctrl.write_all(format!("attach B / {root}").as_bytes())?;
    ctrl.write_all(b"attach R /dev //:dev")?;
    ctrl.write_all(b"attach R /proc //:proc")
}

fn start(provider: &str, mode: u32, initial: &[u8]) -> io::Result<()> {
    let path = format!("/etc/{provider}");
    let db = format!("{path}.db");
    fs::create_dir_all("/etc")?;
    if fs::metadata(&db).is_err() {
        File::create(&db)?.write_all(initial)?;
    }
    fs::set_permissions(&db, fs::Permissions::from_mode(mode))?;
    if fs::metadata(&path).is_err() {
        plane9::namespace::attach(&path, provider, &db)?;
    }
    // Walking into it starts the provider, bound to the file as init sees it.
    fs::metadata(&path)?;
    Ok(())
}

/// Runs `sys9` until it exits, reaping other children meanwhile.
fn run_sys9() -> io::Result<()> {
    let sys9 = Command::new("/bin/sys9")
        .arg("serve")
        .process_group(0)
        .spawn()?
        .id();
    loop {
        let (pid, status) = plane9::process::wait_any()?;
        if pid == sys9 {
            eprintln!("init: sys9 ended: {status}");
            return Ok(());
        }
    }
}
