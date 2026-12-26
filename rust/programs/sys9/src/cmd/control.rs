use std::fs::OpenOptions;
use std::io::Write;

use clap::Args;

use super::{Result, Run};
use crate::server::{MOUNT, valid_name};

/// Start a service
#[derive(Args)]
pub struct Start {
    service: String,
}

/// Stop a service and what requires it
#[derive(Args)]
pub struct Stop {
    service: String,
}

/// Restart a service
#[derive(Args)]
pub struct Restart {
    service: String,
}

/// Load the services added to the registry
#[derive(Args)]
pub struct Reload {}

impl Run for Start {
    fn run(self) -> Result {
        control(&self.service, "start")
    }
}

impl Run for Stop {
    fn run(self) -> Result {
        control(&self.service, "stop")
    }
}

impl Run for Restart {
    fn run(self) -> Result {
        control(&self.service, "restart")
    }
}

impl Run for Reload {
    fn run(self) -> Result {
        write(&format!("{MOUNT}/ctrl"), "reload")
    }
}

fn control(service: &str, command: &str) -> Result {
    if !valid_name(service) {
        return Err(format!("unknown service: {service}").into());
    }
    write(&format!("{MOUNT}/{service}/ctrl"), command)
}

fn write(path: &str, command: &str) -> Result {
    OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|mut file| file.write_all(command.as_bytes()))
        .map_err(|e| format!("{path}: {e}").into())
}
