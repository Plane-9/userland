//! The service definitions on disk.

use std::error::Error;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::service::{self, Restart, Service};

pub const REGISTRY_PATH: &str = "/lib/sys9";
const REGISTRY_FILE: &str = "registry.toml";
const SERVICE_DIR: &str = "services";
pub const TESTRUN: &str = "testrun";

#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    #[serde(default)]
    pub required_services: Vec<String>,
}

/// Returns the default login service, for a registry without one.
pub fn login() -> Service {
    Service {
        name: "login".into(),
        description: "Console login".into(),
        command: "/bin/login".into(),
        args: Vec::new(),
        env: Default::default(),
        cwd: None,
        restart: Restart::Always,
        requires: Vec::new(),
        after: Vec::new(),
    }
}

/// Returns the service that runs the commands of a test run, once `others` are up.
pub fn testrun(others: &[Service]) -> Service {
    Service {
        name: TESTRUN.into(),
        description: "Commands of a test run".into(),
        command: "/bin/testrun".into(),
        args: Vec::new(),
        env: Default::default(),
        cwd: None,
        restart: Restart::Never,
        requires: Vec::new(),
        after: others.iter().map(|service| service.name.clone()).collect(),
    }
}

/// Reads `registry.toml` and `services/*.toml` under `root`. Missing files count as empty.
pub fn load(root: &Path) -> Result<(Registry, Vec<Service>), Box<dyn Error>> {
    let path = root.join(REGISTRY_FILE);
    let registry: Registry = match fs::read_to_string(&path) {
        Ok(text) => toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?,
        Err(e) if e.kind() == ErrorKind::NotFound => Registry::default(),
        Err(e) => return Err(format!("{}: {e}", path.display()).into()),
    };

    let dir = root.join(SERVICE_DIR);
    let mut paths = match fs::read_dir(&dir) {
        Ok(entries) => entries
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<Result<Vec<_>, _>>()?,
        Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("{}: {e}", dir.display()).into()),
    };
    paths.retain(|path| path.extension().is_some_and(|ext| ext == "toml"));
    paths.sort();

    let services = paths
        .iter()
        .map(|path| {
            let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
            service::parse_service(&text).map_err(|e| format!("{}: {e}", path.display()).into())
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;

    if let Some(name) = registry
        .required_services
        .iter()
        .find(|name| !services.iter().any(|service| &service.name == *name))
    {
        return Err(format!("required service {name} is not defined").into());
    }
    Ok((registry, services))
}
