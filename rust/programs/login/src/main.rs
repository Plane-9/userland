use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::process::CommandExt;
use std::process::{self, Command};
use std::thread;
use std::time::Duration;

const USERS: &str = "/etc/adm/users";
const KEYS: &str = "/etc/keys";
const CONSCTL: &str = "/dev/consctl";
const MAX_NAME: usize = 32;

fn main() {
    // Ctrl+C must not end login or an old foreground group.
    if let Err(e) = plane9::note::ignore_interrupts() {
        eprintln!("login: cannot ignore interrupts: {e}");
    }
    console("fg=0");
    // An earlier login may have died with the echo off.
    set_echo(true);
    console("raw=off");
    console("sig=on");
    console("crnl=on");
    console("cursor=block");
    let user = match has_key(0) {
        Ok(true) => log_in(),
        Ok(false) => first_key(),
        Err(e) => {
            eprintln!("login: cannot read {KEYS}: {e}");
            thread::sleep(Duration::from_secs(5));
            process::exit(1);
        }
    };

    let home = field(&user, "home").unwrap_or_else(|| "/".to_string());
    if std::env::set_current_dir(&home).is_err() {
        println!("No home directory {home}, starting in /.");
        let _ = std::env::set_current_dir("/");
    }

    let shell = field(&user, "shell").unwrap_or_else(|| "/bin/sh".to_string());
    let name = shell.rsplit('/').next().unwrap_or(&shell);
    // Ctrl+C interrupts the shell and what it runs.
    if let Some(group) = group() {
        console(&format!("fg={group}"));
    }
    // Returns only on failure.
    let error = Command::new(&shell)
        .arg0(format!("-{name}"))
        .args(std::env::args_os().skip(1))
        .env("HOME", &home)
        .env("USER", &user)
        .env("SHELL", &shell)
        .env("PATH", "/bin")
        .exec();
    eprintln!("login: cannot run {shell}: {error}");
    process::exit(1);
}

/// Returns the note group of this process.
fn group() -> Option<u32> {
    fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("group "))?
        .parse()
        .ok()
}

fn log_in() -> String {
    loop {
        let user = prompt("user");
        let key = prompt_hidden("password");
        if valid_name(&user) && !key.is_empty() && authenticate(&user, &key) {
            return user;
        }
        println!("Login incorrect.");
    }
}

fn authenticate(user: &str, key: &str) -> bool {
    let auth = OpenOptions::new()
        .write(true)
        .open(format!("{USERS}/{user}/auth"));
    match auth {
        Ok(mut auth) => auth.write_all(key.as_bytes()).is_ok() && is_now(user),
        Err(_) => {
            // As slow as a wrong key, to not reveal which users exist.
            thread::sleep(Duration::from_secs(1));
            false
        }
    }
}

/// Returns whether this process runs as `user`.
fn is_now(user: &str) -> bool {
    let uid = field(user, "id");
    let current = fs::read_to_string("/proc/self/user")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("uid ").map(str::to_string))
        });
    uid.is_some() && uid == current
}

fn first_key() -> String {
    println!("sys has no password yet. Choose one to finish setting up.");
    loop {
        let key = prompt_hidden("new password for sys");
        if key.is_empty() {
            println!("The password cannot be empty.");
            continue;
        }
        if prompt_hidden("again") != key {
            println!("The passwords do not match.");
            continue;
        }
        match set_key(0, &key) {
            Ok(()) => return "sys".to_string(),
            Err(e) => {
                eprintln!("login: cannot set the password: {e}");
                process::exit(1);
            }
        }
    }
}

fn set_key(uid: u32, key: &str) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .open(format!("{KEYS}/{uid}"))?
        .write_all(format!("set {key}").as_bytes())
}

fn has_key(uid: u32) -> io::Result<bool> {
    let uid = uid.to_string();
    Ok(fs::read_dir(KEYS)?
        .filter_map(Result::ok)
        .any(|entry| entry.file_name() == uid.as_str()))
}

fn field(user: &str, name: &str) -> Option<String> {
    let value = fs::read_to_string(format!("{USERS}/{user}/{name}")).ok()?;
    Some(value.trim_end().to_string()).filter(|value| !value.is_empty())
}

fn prompt(name: &str) -> String {
    print!("{name}: ");
    let _ = io::stdout().flush();
    read_line().unwrap_or_default()
}

/// Reads byte by byte, to not consume input meant for the shell.
fn read_line() -> io::Result<String> {
    let mut stdin = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let mut line = Vec::new();
    let mut byte = [0];
    while stdin.read(&mut byte)? != 0 && byte[0] != b'\n' {
        line.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&line)
        .trim_end_matches('\r')
        .to_string())
}

fn prompt_hidden(name: &str) -> String {
    set_echo(false);
    let line = prompt(name);
    set_echo(true);
    line
}

fn set_echo(on: bool) {
    console(if on { "echo=on" } else { "echo=off" });
}

fn console(command: &str) {
    if let Ok(mut ctl) = OpenOptions::new().write(true).open(CONSCTL) {
        let _ = ctl.write_all(command.as_bytes());
    }
}

fn valid_name(name: &str) -> bool {
    (1..=MAX_NAME).contains(&name.len())
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}
