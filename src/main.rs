use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use clap::Parser;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls::{pki_types::ServerName, ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

const PROXY_HOST: &str = "tunnel.balena-cloud.com";
const PROXY_PORT: u16 = 443;
// The proxy does not validate the username field in Basic auth
const PSEUDO_USERNAME: &str = "pseudo_username";

#[derive(Parser)]
#[command(
    name = "sophon",
    about = "LLM-ready CLI for observing balenaOS devices"
)]
struct Cli {
    /// Device UUID
    uuid: String,
    // Port to connect to on the device (default: 1883 for MQTT)
    #[arg(short, long, default_value = "1883")]
    port: u16,
    /// API token [env: BALENA_API_TOKEN] [fallback: ~/.balena/token]
    #[arg(long, env = "BALENA_API_TOKEN")]
    token: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let token = match cli.token {
        Some(t) => t,
        None => {
            // Resolve the API token from `~/.balena/token`.
            let home = std::env::var("HOME").unwrap_or_default();
            let path = PathBuf::from(home).join(".balena").join("token");
            let Ok(content) = std::fs::read_to_string(&path) else {
                anyhow::bail!(
                    "No API token found. Set BALENA_API_TOKEN or run `balena login` (expected token at {})",
                    path.display()
                );
            };
            content.trim().to_string()
        }
    };

    eprintln!(
        "Connecting tunnel: {}.balena:{} via tunnel.balena-cloud.com:443",
        cli.uuid, cli.port
    );

    let _stream = connect_tunnel(&cli.uuid, cli.port, &token).await?;

    println!(
        "{}",
        serde_json::json!({"status": "connected", "uuid": cli.uuid})
    );

    Ok(())
}

/// Establishes a tunneled stream to `<uuid>.balena:<port>` through the balena VPN proxy.
///
/// Protocol rules
/// - TLS to `tunnel.balena-cloud.com:443`
/// - `Proxy-Authorization: Basic <base64(username:token)>`
/// - Target host must use `.balena` suffix
/// - Headers must be strictly CRLF-terminated
pub async fn connect_tunnel(
    uuid: &str,
    port: u16,
    auth_token: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let native = rustls_native_certs::load_native_certs();
    if !native.errors.is_empty() {
        eprintln!(
            "Warning: failed to load some native CA certs: {:?}",
            native.errors
        );
    }
    let mut root_store = RootCertStore::empty();
    root_store.add_parsable_certificates(native.certs);

    let tls_config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(tls_config));

    let tcp = TcpStream::connect((PROXY_HOST, PROXY_PORT))
        .await
        .with_context(|| format!("TCP connect to {}:{}", PROXY_HOST, PROXY_PORT))?;

    let server_name = ServerName::try_from(PROXY_HOST)
        .context("Invalid proxy server name")?
        .to_owned();

    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .context("TLS handshake with proxy failed")?;

    let credentials = STANDARD.encode(format!("{}:{}", PSEUDO_USERNAME, auth_token));
    let target = format!("{}.balena:{}", uuid, port);
    let request = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {credentials}\r\n\r\n"
    );

    tls.write_all(request.as_bytes())
        .await
        .context("Failed to send CONNECT request")?;

    let mut response = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        tls.read_exact(&mut byte)
            .await
            .context("Failed to read proxy response")?;
        response.push(byte[0]);
        if response.ends_with(b"\r\n\r\n") {
            break;
        }
        if response.len() > 4096 {
            bail!("Proxy response header exceeded 4096 bytes");
        }
    }

    let response_str = String::from_utf8_lossy(&response);
    if !response_str.contains("200 Connection Established") {
        bail!("Proxy CONNECT rejected: {}", response_str.trim());
    }

    Ok(tls)
}
