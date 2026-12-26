mod control;
mod serve;
mod status;
mod version;

use std::error::Error;

use clap::Subcommand;

pub type Result = std::result::Result<(), Box<dyn Error>>;

pub trait Run {
    fn run(self) -> Result;
}

// The doc comment of each `Args` struct is its help text.
#[derive(Subcommand)]
pub enum Command {
    List(status::List),
    Status(status::Status),
    Start(control::Start),
    Stop(control::Stop),
    Restart(control::Restart),
    Reload(control::Reload),
    Version(version::Version),
    #[command(hide = true)]
    Serve(serve::Serve),
}

impl Command {
    pub fn run(self) -> Result {
        match self {
            Command::List(command) => command.run(),
            Command::Status(command) => command.run(),
            Command::Start(command) => command.run(),
            Command::Stop(command) => command.run(),
            Command::Restart(command) => command.run(),
            Command::Reload(command) => command.run(),
            Command::Version(command) => command.run(),
            Command::Serve(command) => command.run(),
        }
    }
}
