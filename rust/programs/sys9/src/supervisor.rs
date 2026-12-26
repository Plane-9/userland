//! Starts the services and restarts them according to their policy.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitStatus};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use crate::graph::{Graph, Status};
use crate::registry;
use crate::server::{self, Request};
use crate::service::{Restart, Service};

/// Pids of the running services, so the next supervisor can end them.
const PIDS: &str = "/etc/sys9.pids";
const BOOT_COMMANDS: &str = "/dev/boot/commands";
const TICK: Duration = Duration::from_millis(100);
/// A service that exits sooner than this is not restarted at once.
const QUICK: Duration = Duration::from_secs(1);
const GRACE: Duration = Duration::from_secs(2);

/// State shared with the FSP thread.
pub struct State {
    pub graph: Graph,
    pub required: Vec<String>,
    /// Append-only: file ids are indexes into it.
    pub names: Vec<String>,
}

pub type Shared = Arc<Mutex<State>>;

pub fn lock(state: &Shared) -> MutexGuard<'_, State> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct Process {
    pid: u32,
    since: Instant,
    /// When the process was asked to end.
    stopping: Option<Instant>,
}

struct Supervisor {
    state: Shared,
    running: BTreeMap<String, Process>,
    /// Services to start as soon as they can be.
    wanted: BTreeSet<String>,
    not_before: BTreeMap<String, Instant>,
}

/// Runs the services and serves `/etc/sys9`. Only returns if it fails to start.
pub fn run() -> Result<(), Box<dyn Error>> {
    plane9::note::ignore_interrupts()?;
    end_leftovers();

    let state = Arc::new(Mutex::new(load()));
    let requests = server::start(state.clone())?;
    let wanted = lock(&state).names.iter().cloned().collect();
    Supervisor {
        state,
        running: BTreeMap::new(),
        wanted,
        not_before: BTreeMap::new(),
    }
    .run(requests)
}

/// Loads the registry and adds what uses the console: the login, or the commands of a test
/// run. Only starts the latter if the registry is broken.
fn load() -> State {
    let testing = is_test_run();
    let registry =
        registry::load(Path::new(registry::REGISTRY_PATH)).and_then(|(registry, mut services)| {
            if testing {
                services.retain(|s| s.name != "login" && s.name != registry::TESTRUN);
                services.push(registry::testrun(&services));
            } else if !services.iter().any(|s| s.name == "login") {
                services.push(registry::login());
            }
            Ok(state(services, registry.required_services)?)
        });
    registry.unwrap_or_else(|error| {
        let service = if testing {
            registry::testrun(&[])
        } else {
            registry::login()
        };
        eprintln!("sys9: {error}; only starting {}", service.name);
        state(vec![service], Vec::new()).expect("the built-in service is valid")
    })
}

/// Returns whether the kernel was given commands to run. They only come from QEMU, never from
/// the disk, since running them skips the password.
fn is_test_run() -> bool {
    fs::read(BOOT_COMMANDS).is_ok_and(|commands| !commands.is_empty())
}

fn state(services: Vec<Service>, required: Vec<String>) -> Result<State, String> {
    if let Some(service) = services.iter().find(|s| !server::valid_name(&s.name)) {
        return Err(format!("invalid service name: {:?}", service.name));
    }
    let graph = Graph::new(services).map_err(|e| e.to_string())?;
    let names = graph.services().map(|s| s.name.clone()).collect();
    Ok(State {
        graph,
        required,
        names,
    })
}

impl Supervisor {
    fn run(&mut self, requests: Receiver<Request>) -> ! {
        loop {
            match requests.recv_timeout(TICK) {
                Ok(request) => self.handle(request),
                Err(RecvTimeoutError::Timeout) => {}
                // The FSP thread ends the process itself; this is only a fallback.
                Err(RecvTimeoutError::Disconnected) => std::process::exit(1),
            }
            // An error means there is no child at all.
            while let Ok(Some((pid, status))) = plane9::process::try_wait_any() {
                self.exited(pid, status);
            }
            self.force_stops();
            self.start_due();
        }
    }

    fn handle(&mut self, request: Request) {
        match request {
            Request::Start(name) => {
                self.not_before.remove(&name);
                self.wanted.insert(name);
            }
            Request::Stop(name) => {
                self.wanted.remove(&name);
                self.stop(&name);
            }
            Request::Restart(name) => {
                self.not_before.remove(&name);
                self.wanted.insert(name.clone());
                self.stop(&name);
            }
            Request::Reload => self.reload(),
        }
    }

    /// Stops `name` and its dependents, which start again once it is back.
    fn stop(&mut self, name: &str) {
        let dependents = lock(&self.state).graph.stopped(name).unwrap_or_default();
        for name in dependents.iter().map(String::as_str).chain([name]) {
            if let Some(process) = self.running.get_mut(name)
                && process.stopping.is_none()
            {
                process.stopping = Some(Instant::now());
                terminate(process.pid);
            }
        }
    }

    fn force_stops(&mut self) {
        for process in self.running.values() {
            if process.stopping.is_some_and(|at| at.elapsed() >= GRACE) {
                kill(process.pid);
            }
        }
    }

    fn exited(&mut self, pid: u32, status: ExitStatus) {
        let Some(name) = self
            .running
            .iter()
            .find_map(|(name, p)| (p.pid == pid).then(|| name.clone()))
        else {
            return;
        };
        let Some(process) = self.running.remove(&name) else {
            return;
        };
        self.save_pids();
        // Whatever it left running would get in the way of the next one.
        kill(pid);

        let restart = lock(&self.state).graph.service(&name).map(|s| s.restart);
        if process.stopping.is_some() {
            let _ = lock(&self.state).graph.stopped(&name);
            return;
        }
        if restart == Ok(Restart::Never) {
            self.wanted.remove(&name);
            if status.success() {
                return;
            }
            eprintln!("sys9: {name} failed: {status}");
        } else if process.since.elapsed() < QUICK {
            self.not_before.insert(name.clone(), Instant::now() + QUICK);
        }
        let dependents = lock(&self.state).graph.kill(&name).unwrap_or_default();
        for name in dependents {
            if let Some(process) = self.running.get_mut(&name) {
                process.stopping = Some(Instant::now());
                terminate(process.pid);
            }
        }
    }

    fn start_due(&mut self) {
        let now = Instant::now();
        let due: Vec<_> = lock(&self.state)
            .graph
            .startable()
            .filter(|s| self.wanted.contains(&s.name) && !self.running.contains_key(&s.name))
            .filter(|s| self.not_before.get(&s.name).is_none_or(|&at| at <= now))
            .map(|s| (s.name.clone(), command(s)))
            .collect();
        for (name, mut command) in due {
            if lock(&self.state).graph.start(&name).is_err() {
                continue;
            }
            match command.spawn() {
                Ok(child) => {
                    let _ = lock(&self.state).graph.started(&name);
                    let process = Process {
                        pid: child.id(),
                        since: now,
                        stopping: None,
                    };
                    self.running.insert(name, process);
                    self.save_pids();
                }
                Err(error) => {
                    eprintln!("sys9: cannot start {name}: {error}");
                    let _ = lock(&self.state).graph.failed(&name);
                    if lock(&self.state).graph.service(&name).map(|s| s.restart)
                        == Ok(Restart::Always)
                    {
                        self.not_before.insert(name, now + GRACE);
                    } else {
                        self.wanted.remove(&name);
                    }
                }
            }
        }
    }

    /// Adds the services that appeared in the registry.
    fn reload(&mut self) {
        let mut new = match registry::load(Path::new(registry::REGISTRY_PATH)) {
            Ok((_, services)) => services,
            Err(error) => return eprintln!("sys9: cannot reload: {error}"),
        };
        let mut state = lock(&self.state);
        new.retain(|s| state.graph.status(&s.name).is_err() && server::valid_name(&s.name));
        // Repeat, since a service may require one that comes later.
        loop {
            let before = new.len();
            let mut rejected = Vec::new();
            for service in new {
                let name = service.name.clone();
                if state.graph.insert(service.clone()).is_ok() {
                    state.names.push(name.clone());
                    self.wanted.insert(name);
                } else {
                    rejected.push(service);
                }
            }
            new = rejected;
            if new.is_empty() || new.len() == before {
                break;
            }
        }
        for service in new {
            eprintln!("sys9: cannot add {}: check what it requires", service.name);
        }
    }

    fn save_pids(&self) {
        let pids: String = self
            .running
            .values()
            .map(|p| format!("{}\n", p.pid))
            .collect();
        if let Err(error) = fs::write(PIDS, pids) {
            eprintln!("sys9: cannot write {PIDS}: {error}");
        }
    }
}

fn command(service: &Service) -> Command {
    let mut command = Command::new(&service.command);
    command
        .args(&service.args)
        .envs(&service.env)
        // Its own note group, so notes to it do not reach the supervisor.
        .process_group(0);
    if let Some(cwd) = &service.cwd {
        command.current_dir(cwd);
    }
    // SAFETY: the child is a full copy of this process, and std is ready to allocate in it.
    unsafe { command.pre_exec(plane9::process::start_job) };
    command
}

/// Asks every process of the service that `pid` started to end.
fn terminate(pid: u32) {
    let _ = plane9::process::note_job(pid, "terminate");
}

/// Ends every process of the service that `pid` started.
fn kill(pid: u32) {
    let _ = plane9::process::note_job(pid, "kill");
}

fn end_leftovers() {
    let Ok(text) = fs::read_to_string(PIDS) else {
        return;
    };
    let pids: Vec<u32> = text.lines().filter_map(|line| line.parse().ok()).collect();
    pids.iter().copied().for_each(terminate);
    thread::sleep(Duration::from_millis(200));
    pids.iter().copied().for_each(kill);
    let _ = fs::remove_file(PIDS);
}

/// Returns the name of `status`, as shown by the FSP.
pub fn status_name(status: Status) -> &'static str {
    match status {
        Status::Stopped => "stopped",
        Status::Starting => "starting",
        Status::Running => "running",
        Status::Dead => "dead",
        Status::Failed => "failed",
        Status::DependencyFailed => "dependency-failed",
    }
}
