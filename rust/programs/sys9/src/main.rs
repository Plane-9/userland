mod cmd;
mod graph;
mod registry;
mod server;
mod service;
mod supervisor;

use std::process::ExitCode;

use clap::Parser;

/// An interface to the Plane 9 system manager.
#[derive(Parser)]
#[command(version, arg_required_else_help = true)]
struct Cli {
    #[command(subcommand)]
    command: cmd::Command,
}

fn main() -> ExitCode {
    match Cli::parse().command.run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("sys9: {error}");
            ExitCode::FAILURE
        }
    }
}
