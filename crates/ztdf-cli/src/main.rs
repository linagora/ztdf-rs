//! The `ztdf` command line tool: reads ZTDF objects, interoperable with
//! OpenTDF.

mod transport;

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use ztdf::Tdf;
use ztdf::opentdf::{AccessToken, KasEndpoint, OpenTdfClient};

use crate::transport::UreqTransport;

/// Reads ZTDF objects, interoperable with OpenTDF.
#[derive(Parser)]
#[command(name = "ztdf", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Decrypts a TDF object, with the key that a KAS releases.
    ///
    /// No plaintext is written unless the policy binding and every segment of
    /// the object check out.
    Decrypt(Decrypt),
}

#[derive(Args)]
struct Decrypt {
    /// The TDF object to decrypt.
    file: PathBuf,

    /// Where to write the plaintext. Standard output if omitted.
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// The address under which the KAS's Connect service is served, such as
    /// https://platform.example.com: the key request goes to this address
    /// followed by /kas.AccessService/Rewrap. It is never taken from the
    /// object, which keeps the KAS's canonical address. The access token is
    /// sent over https, or over plain http to localhost only.
    #[arg(long)]
    kas_endpoint: String,

    /// The environment variable that holds the access token the KAS accepts.
    /// The token is not taken from the command line, where other users of the
    /// machine could read it.
    #[arg(long, default_value = "ZTDF_TOKEN")]
    token_env: String,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Decrypt(arguments) => decrypt(&arguments),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("ztdf: {message}");
            ExitCode::FAILURE
        }
    }
}

fn decrypt(arguments: &Decrypt) -> Result<(), String> {
    let token = std::env::var(&arguments.token_env)
        .ok()
        .filter(|token| !token.is_empty())
        .ok_or_else(|| {
            format!(
                "the environment variable {} holds no access token",
                arguments.token_env
            )
        })?;
    let archive = std::fs::read(&arguments.file)
        .map_err(|error| format!("cannot read {}: {error}", arguments.file.display()))?;
    let tdf = Tdf::parse(&archive).map_err(|error| error.to_string())?;

    let client = OpenTdfClient::new(
        UreqTransport::new(),
        KasEndpoint::new(&arguments.kas_endpoint),
        AccessToken::new(token),
    );
    let plaintext = pollster::block_on(tdf.decrypt(&client)).map_err(|error| error.to_string())?;

    match &arguments.output {
        Some(path) => std::fs::write(path, &plaintext)
            .map_err(|error| format!("cannot write {}: {error}", path.display())),
        None => std::io::stdout()
            .lock()
            .write_all(&plaintext)
            .map_err(|error| format!("cannot write to the standard output: {error}")),
    }
}
