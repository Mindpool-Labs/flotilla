use clap::Parser;
use flotilla_client::{client_policy, proxy_router, FlotillaPrivateClient};
use std::{fs::File, io::Read, path::PathBuf};

#[derive(Parser)]
struct Args {
    #[arg(long)]
    coordinator: String,
    #[arg(long)]
    policy: PathBuf,
    #[arg(long)]
    proxy_token_file: Option<PathBuf>,
    #[arg(long, default_value_t = 8787)]
    port: u16,
    #[arg(long)]
    classical: bool,
    #[arg(long)]
    strict: bool,
}
fn token(file: Option<PathBuf>) -> Result<String, Box<dyn std::error::Error>> {
    let value = match file {
        None => std::env::var("FLOTILLA_PROXY_TOKEN")?,
        Some(path) => {
            let opened = File::open(path)?;
            let meta = opened.metadata()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if !meta.is_file() || meta.permissions().mode() & 0o7777 != 0o600 {
                    return Err("proxy token file must be a regular 0600 file".into());
                }
            }
            #[cfg(not(unix))]
            return Err("use FLOTILLA_PROXY_TOKEN on this platform".into());
            let mut value = String::new();
            opened.take(4097).read_to_string(&mut value)?;
            value
        }
    };
    let value = value.trim();
    if value.is_empty() || value.len() > 4096 || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("invalid proxy token".into());
    }
    Ok(value.into())
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let token = token(args.proxy_token_file)?;
    let policy = client_policy(serde_json::from_reader(File::open(args.policy)?)?)?;
    let mut client = FlotillaPrivateClient::new(
        &args.coordinator,
        std::env::var("FLOTILLA_API_KEY")?,
        policy,
    )?;
    client.require_post_quantum = !args.classical;
    if args.strict {
        client.padding_profile = flotilla_protocol::PaddingProfile::Strict
    }
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", args.port)).await?;
    axum::serve(listener, proxy_router(client, token)).await?;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn proxy_token_requires_private_file_and_has_no_raw_flag() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let path = file.path();
        std::fs::write(path, "local-token\n").unwrap();
        for mode in [0o644, 0o400, 0o660] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(token(Some(path.into())).is_err());
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(token(Some(path.into())).unwrap(), "local-token");
        assert!(Args::try_parse_from([
            "proxy",
            "--policy",
            "p",
            "--coordinator",
            "https://example.org",
            "--proxy-token",
            "raw"
        ])
        .is_err());
    }
}
