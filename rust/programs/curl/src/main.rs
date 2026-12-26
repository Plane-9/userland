mod cli;
mod codec;
mod connection;
mod error;
mod http1;
mod http2;
mod message;
mod tls;
mod transfer;
mod url;

use std::{
    fs,
    io::{self, IsTerminal, Write},
    process::ExitCode,
};

use clap::Parser;
use cli::Cli;
use error::Error;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut output = Vec::new();
    let mut result = transfer::run(&cli, &mut output);
    if result.is_ok() || !output.is_empty() {
        result = result.and(write_output(&cli, &output));
    }
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if !cli.silent || cli.show_error {
                eprintln!("curl: {e}");
            }
            ExitCode::from(e.code)
        }
    }
}

fn write_output(cli: &Cli, output: &[u8]) -> Result<(), Error> {
    let mut stdout = io::stdout().lock();
    let written = match cli.output.as_deref() {
        Some(path) if path != "-" => fs::write(path, output),
        None if output.contains(&0) && stdout.is_terminal() => {
            return Err(Error::new(
                Error::WRITE,
                "Binary output can mess up your terminal, use \"--output -\" to show it anyway",
            ));
        }
        _ => stdout.write_all(output).and_then(|()| stdout.flush()),
    };
    written.map_err(|e| Error::new(Error::WRITE, format!("Failure writing output: {e}")))
}
