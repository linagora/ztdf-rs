//! The `ztdf` command line tool: writes, reads and inspects ZTDF objects,
//! interoperable with OpenTDF.

mod inspect;
mod transport;

use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use ztdf::opentdf::{AccessToken, KasEndpoint, OpenTdfClient, OpenTdfPublicKeys};
use ztdf::{EncryptOptions, KeyAlgorithm, Tdf, WrappingKey};

use crate::inspect::Summary;
use crate::transport::UreqTransport;

/// Writes, reads and inspects ZTDF objects, interoperable with OpenTDF.
#[derive(Parser)]
#[command(name = "ztdf", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Encrypts a file into a TDF object, wrapping its key for a KAS's
    /// public key.
    ///
    /// The object is written as TDF 4.3.0, for one KAS and one key. The KAS's
    /// key is asked from the KAS, or read from a file: it is public, so the
    /// request carries no token, and the tool says the key's fingerprint, which
    /// is what to compare it with when the key must be the one you expect.
    Encrypt(Encrypt),
    /// Decrypts a TDF object, with the key that a KAS releases.
    ///
    /// No plaintext is written unless the policy binding and every segment of
    /// the object check out.
    Decrypt(Decrypt),
    /// Says what a TDF object holds, and checks what needs no key.
    ///
    /// Nothing secret is shown. The checks that need the key, from the KAS, are
    /// the policy binding, the root signature and the segments: decrypting makes
    /// them.
    Inspect(Inspect),
}

#[derive(Args)]
struct Encrypt {
    /// The file to encrypt.
    file: PathBuf,

    /// Where to write the object. The file's name followed by .tdf if omitted.
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// The KAS's own address, which the object records and its readers send
    /// their key requests to, unless they are told another place. It is never
    /// contacted by this command.
    #[arg(long)]
    kas_url: String,

    /// The address under which the KAS's Connect service is served, such as
    /// https://platform.example.com: the KAS's public key is asked from this
    /// address followed by /kas.AccessService/PublicKey. It is not taken from
    /// --kas-url, so that a relay can stand between. Plain http is refused,
    /// except to localhost, where a test stack listens. Give this, or
    /// --kas-public-key.
    #[arg(long)]
    kas_endpoint: Option<String>,

    /// The algorithm of the key to ask the KAS for, as the KAS names it:
    /// rsa:2048, which is the default, or another size such as rsa:4096, or
    /// ec:secp256r1 or ec:secp384r1. What the KAS answers depends on how it
    /// keeps its keys: a KAS may not give out some of its keys, and that key
    /// is then read from a file. It goes with --kas-endpoint only: a key in a
    /// file says its own algorithm.
    #[arg(long)]
    algorithm: Option<KeyAlgorithm>,

    /// A file that holds the KAS's public key, as a PEM public key or a PEM
    /// certificate, instead of asking the KAS. Give it with --kas-key-id.
    #[arg(long)]
    kas_public_key: Option<PathBuf>,

    /// The identifier that the KAS gave the key in --kas-public-key. The object
    /// records it, as the objects of OpenTDF's SDKs do.
    #[arg(long)]
    kas_key_id: Option<String>,

    /// An attribute value that a reader must hold, as a fully qualified name:
    /// https://example.com/attr/level/value/secret. Repeat the option, or
    /// separate the names with commas. The names are recorded as they are
    /// given: the attributes' grants of KAS are not consulted, the key is
    /// wrapped for the KAS named here.
    #[arg(long = "attr", value_delimiter = ',')]
    attributes: Vec<String>,

    /// The media type of the file, recorded in the object.
    #[arg(long)]
    mime_type: Option<String>,

    /// The number of bytes of plaintext in a segment, the last one excepted.
    #[arg(long, default_value_t = EncryptOptions::DEFAULT_SEGMENT_SIZE)]
    segment_size: usize,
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

#[derive(Args)]
struct Inspect {
    /// The TDF object to look at.
    file: PathBuf,

    /// Print the summary as JSON.
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Encrypt(arguments) => encrypt(&arguments),
        Command::Decrypt(arguments) => decrypt(&arguments),
        Command::Inspect(arguments) => inspect(&arguments),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("ztdf: {message}");
            ExitCode::FAILURE
        }
    }
}

/// The name of the object for `file`: the file's name followed by `.tdf`.
fn default_output(file: &std::path::Path) -> PathBuf {
    let mut name: OsString = file.as_os_str().to_owned();
    name.push(".tdf");
    PathBuf::from(name)
}

/// The algorithm of the key that is asked of a KAS when none is named.
const DEFAULT_ALGORITHM: KeyAlgorithm = KeyAlgorithm::Rsa { bits: 2048 };

/// Where the KAS's public key comes from: the KAS, or a file.
enum KeySource<'a> {
    /// Asked of the KAS, at its endpoint, for a key of this algorithm.
    Kas {
        endpoint: &'a str,
        algorithm: KeyAlgorithm,
    },
    /// Read from a file, with the identifier that the KAS gave it.
    File { path: &'a Path, kid: &'a str },
}

impl<'a> KeySource<'a> {
    /// The one way that the arguments name, or what is wrong with them.
    fn of(arguments: &'a Encrypt) -> Result<Self, String> {
        match (
            &arguments.kas_endpoint,
            &arguments.kas_public_key,
            &arguments.kas_key_id,
            arguments.algorithm,
        ) {
            (Some(endpoint), None, None, algorithm) => Ok(Self::Kas {
                endpoint,
                algorithm: algorithm.unwrap_or(DEFAULT_ALGORITHM),
            }),
            (None, Some(path), Some(kid), None) => Ok(Self::File { path, kid }),
            (None, Some(_), None, _) => Err(
                "--kas-public-key needs --kas-key-id, the identifier that the KAS gave the key, \
                 which the object records"
                    .into(),
            ),
            (None, Some(_), Some(_), Some(_)) => Err(
                "--algorithm is for a key that is asked of the KAS: a key in a file says its own"
                    .into(),
            ),
            (None, None, _, _) => Err(
                "give the KAS's key, one of --kas-endpoint, to ask the KAS for it, and \
                 --kas-public-key with --kas-key-id, to read it from a file"
                    .into(),
            ),
            (Some(_), Some(_), _, _) => {
                Err("give the KAS's key one way, one of --kas-endpoint and --kas-public-key".into())
            }
            (Some(_), None, Some(_), _) => {
                Err("--kas-key-id goes with --kas-public-key, not with --kas-endpoint".into())
            }
        }
    }
}

fn encrypt(arguments: &Encrypt) -> Result<(), String> {
    let plaintext = std::fs::read(&arguments.file)
        .map_err(|error| format!("cannot read {}: {error}", arguments.file.display()))?;

    let key = match KeySource::of(arguments)? {
        KeySource::File { path, kid } => {
            let pem = std::fs::read_to_string(path)
                .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
            WrappingKey::from_pem(&pem)
                .map_err(|error| error.to_string())?
                .with_kid(kid)
        }
        KeySource::Kas {
            endpoint,
            algorithm,
        } => {
            let client = OpenTdfPublicKeys::new(UreqTransport::new(), KasEndpoint::new(endpoint));
            pollster::block_on(WrappingKey::fetch(&client, algorithm))
                .map_err(|error| error.to_string())?
        }
    };
    eprintln!(
        "ztdf: wrapping the key for the KAS's key {} ({}), SHA-256 fingerprint {}",
        key.kid()
            .map_or_else(|| "without an identifier".into(), |kid| format!("{kid:?}")),
        key.algorithm(),
        key.fingerprint()
    );

    let mut options = EncryptOptions::new(&arguments.kas_url, &key);
    options.attributes = &arguments.attributes;
    options.mime_type = arguments.mime_type.as_deref();
    options.segment_size = arguments.segment_size;
    let object = Tdf::encrypt(&plaintext, &options)
        .and_then(|tdf| tdf.to_bytes())
        .map_err(|error| error.to_string())?;

    let output = arguments
        .output
        .clone()
        .unwrap_or_else(|| default_output(&arguments.file));
    std::fs::write(&output, object)
        .map_err(|error| format!("cannot write {}: {error}", output.display()))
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

fn inspect(arguments: &Inspect) -> Result<(), String> {
    let archive = std::fs::read(&arguments.file)
        .map_err(|error| format!("cannot read {}: {error}", arguments.file.display()))?;
    let tdf = Tdf::parse(&archive).map_err(|error| error.to_string())?;

    let summary = Summary::of(&tdf);
    let shown = if arguments.json {
        summary.json()
    } else {
        summary.text()
    };
    println!("{}", shown.trim_end());
    match summary.failure() {
        Some(failure) => Err(failure.to_owned()),
        None => Ok(()),
    }
}
