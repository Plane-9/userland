use std::fs;

use clap::Args;

use super::{Result, Run};
use crate::server::{MOUNT, valid_name};

/// List the services and their status
#[derive(Args)]
pub struct List {}

/// Show everything about a service
#[derive(Args)]
pub struct Status {
    service: String,
}

impl Run for List {
    fn run(self) -> Result {
        let entries = fs::read_dir(MOUNT).map_err(|e| format!("{MOUNT}: {e}"))?;
        for entry in entries {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if name == "ctrl" {
                continue;
            }
            let text = read(&name)?;
            let status = text.lines().find_map(|line| line.strip_prefix("status="));
            println!("{name} {}", status.unwrap_or("unknown"));
        }
        Ok(())
    }
}

impl Run for Status {
    fn run(self) -> Result {
        print!("{}", read(&self.service)?);
        Ok(())
    }
}

fn read(service: &str) -> std::result::Result<String, String> {
    if !valid_name(service) {
        return Err(format!("unknown service: {service}"));
    }
    let path = format!("{MOUNT}/{service}/ctrl");
    fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))
}
