use std::collections::BTreeMap;

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub name: String,
    pub description: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub cwd: Option<String>,
    #[serde(default)]
    pub restart: Restart,
    /// Services that must be running for this one to run. Implies ordering.
    #[serde(default)]
    pub requires: Vec<String>,
    /// Services to start before this one, without depending on them.
    #[serde(default)]
    pub after: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Restart {
    /// Exiting with 0 counts as done: what requires the service stays up.
    #[default]
    Never,
    Always,
}

pub fn parse_service(text: &str) -> Result<Service, toml::de::Error> {
    toml::from_str(text)
}
