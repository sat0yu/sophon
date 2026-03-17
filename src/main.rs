use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use clap::Parser;
use rumqttc::{AsyncClient, Event, MqttOptions, Packet, QoS, Transport};
use serde::Serialize;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::{pki_types::ServerName, ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

const PROXY_HOST: &str = "tunnel.balena-cloud.com";
const PROXY_PORT: u16 = 443;
// The proxy does not validate the username field in Basic auth
const PSEUDO_USERNAME: &str = "pseudo_username";
const OBSERVATION_SECS: u64 = 5;

#[derive(Parser)]
#[command(
    name = "sophon",
    about = "LLM-ready CLI for observing balenaOS devices"
)]
struct Cli {
    /// Device UUID
    uuid: String,
    /// API token [env: BALENA_API_TOKEN] [fallback: ~/.balena/token]
    #[arg(long, env = "BALENA_API_TOKEN")]
    token: Option<String>,
}

#[derive(Serialize)]
struct TopicSummary {
    message_count: usize,
    last_payload: serde_json::Value,
}

#[derive(Serialize)]
struct Telemetry {
    uuid: String,
    observation_secs: u64,
    message_count: usize,
    topics: HashMap<String, TopicSummary>,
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

    eprintln!("Connecting tunnel: {}.balena:1883 ...", cli.uuid);
    let tunnel = connect_tunnel(&cli.uuid, 1883, &token).await?;

    eprintln!("Starting loopback shim ...");
    let shim_port = loopback_shim(tunnel).await?;

    let mut opts = MqttOptions::new("sophon", "127.0.0.1", shim_port);
    opts.set_transport(Transport::Tcp);
    opts.set_clean_session(true);

    let (client, mut eventloop) = AsyncClient::new(opts, 64);
    client.subscribe("#", QoS::AtMostOnce).await?;

    eprintln!("Collecting for {} seconds ...", OBSERVATION_SECS);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(OBSERVATION_SECS);
    let mut messages: Vec<(String, Vec<u8>)> = Vec::new();

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match timeout(remaining, eventloop.poll()).await {
            Ok(Ok(Event::Incoming(Packet::Publish(p)))) => {
                messages.push((p.topic, p.payload.to_vec()));
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                eprintln!("MQTT error: {e}");
                break;
            }
            Err(_) => break, // observation window elapsed
        }
    }

    client.disconnect().await.ok();

    // Aggregate by topic
    let mut topics: HashMap<String, TopicSummary> = HashMap::new();
    for (topic, payload) in &messages {
        let entry = topics.entry(topic.clone()).or_insert(TopicSummary {
            message_count: 0,
            last_payload: serde_json::Value::Null,
        });
        entry.message_count += 1;
        entry.last_payload = if let Ok(s) = std::str::from_utf8(payload) {
            match serde_json::from_str::<serde_json::Value>(s) {
                Ok(json) => json,
                Err(_) => serde_json::Value::String(s.to_string()),
            }
        } else {
            serde_json::Value::String(STANDARD.encode(payload))
        };
    }

    let telemetry = Telemetry {
        uuid: cli.uuid,
        observation_secs: OBSERVATION_SECS,
        message_count: messages.len(),
        topics,
    };

    println!("{}", serde_json::to_string_pretty(&telemetry)?);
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

/// Bridges a tunnel stream to a local loopback TCP port.
///
/// Binds an ephemeral port on 127.0.0.1, spawns a task that accepts exactly
/// one connection and splices it to the tunnel via `copy_bidirectional`, then
/// returns the port number. Callers can point any TCP client (e.g. rumqttc)
/// at 127.0.0.1:<port> and all traffic will flow transparently through the
/// TLS tunnel to the remote device.
pub async fn loopback_shim(tunnel: TlsStream<TcpStream>) -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();

    tokio::spawn(async move {
        if let Ok((mut local, _)) = listener.accept().await {
            let mut tunnel = tunnel;
            tokio::io::copy_bidirectional(&mut local, &mut tunnel)
                .await
                .ok();
        }
    });

    Ok(port)
}
