use clap::Args;

use super::{Result, Run};

/// Show the version of sys9
#[derive(Args)]
pub struct Version {}

impl Run for Version {
    fn run(self) -> Result {
        println!("sys9 {}", env!("CARGO_PKG_VERSION"));
        Ok(())
    }
}
