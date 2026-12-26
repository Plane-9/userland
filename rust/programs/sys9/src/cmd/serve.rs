use clap::Args;

use super::{Result, Run};
use crate::supervisor;

/// Run the system manager, as `init` does
#[derive(Args)]
pub struct Serve {}

impl Run for Serve {
    fn run(self) -> Result {
        supervisor::run()
    }
}
