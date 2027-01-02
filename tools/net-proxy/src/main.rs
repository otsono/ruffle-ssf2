use clap::Parser;
use ruffle_net_proxy::{Config, serve};
use std::net::{IpAddr, SocketAddr};
use std::ops::RangeInclusive;
use std::sync::Arc;
use tokio::net::TcpListener;

/// A WebSocket proxy that gives Ruffle on the web datagram and listening sockets.
///
/// Run it on a server to relay for the players of a site, or on a player's
/// own machine so that the sockets are that machine's own.
#[derive(Parser, Debug)]
struct Opt {
    /// The address to accept WebSocket connections on.
    #[clap(long, default_value = "127.0.0.1:8181")]
    listen: SocketAddr,

    /// Allow datagram (UDP) sockets, which can send to any public address.
    #[clap(long)]
    udp: bool,

    /// Allow listening TCP sockets.
    #[clap(long)]
    listen_sockets: bool,

    /// Allow datagrams to loopback, private and other non-public addresses.
    /// Never use this on a server.
    #[clap(long)]
    allow_private: bool,

    /// A web origin that may use the proxy, like `https://example.com`. Can
    /// be given more than once. `*` allows any.
    #[clap(long = "origin", value_name = "ORIGIN")]
    origins: Vec<String>,

    /// An address other machines can reach this proxy's datagram sockets at.
    /// Can be given more than once. Defaults to the local address that
    /// routes to the internet.
    #[clap(long, value_name = "IP")]
    advertise: Vec<IpAddr>,

    /// The local address to bind datagram and listening sockets to.
    #[clap(long, value_name = "IP")]
    bind: Option<IpAddr>,

    /// The local ports datagram and listening sockets may use, like
    /// `40000-40999`.
    #[clap(long, value_name = "FIRST-LAST", value_parser = parse_ports, default_value = "1024-65535")]
    ports: RangeInclusive<u16>,

    /// A header that holds the client's address, set by a reverse proxy in
    /// front of this one, like `X-Forwarded-For`. Only use this if clients
    /// cannot reach the proxy without going through that reverse proxy.
    #[clap(long, value_name = "HEADER")]
    client_address_header: Option<String>,

    /// How many WebSockets one client address, or IPv6 /64 network, may have
    /// open at once.
    #[clap(long, default_value_t = Config::default().max_per_client)]
    max_per_client: usize,

    /// How many WebSockets may be open at once in total.
    #[clap(long, default_value_t = Config::default().max_connections)]
    max_connections: usize,

    /// How many bytes per second each datagram socket may send.
    #[clap(long, value_name = "BYTES", default_value_t = Config::default().datagram_rate)]
    datagram_rate: u32,

    /// Tell two clients whose datagram sockets talk to each other, so they
    /// can open a direct link (WebRTC between browsers) for a DatagramSocket.
    /// Each player then sees the other's own address. RTMFP connections set
    /// up direct links without this.
    #[clap(long)]
    peer_links: bool,
}

fn parse_ports(text: &str) -> Result<RangeInclusive<u16>, String> {
    let (first, last) = text.split_once('-').unwrap_or((text, text));
    let first: u16 = first.parse().map_err(|_| "Expected FIRST-LAST")?;
    let last: u16 = last.parse().map_err(|_| "Expected FIRST-LAST")?;
    if first == 0 || first > last {
        return Err("Expected FIRST-LAST, from 1 to 65535".to_string());
    }
    Ok(first..=last)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    let opt = Opt::parse();
    let listener = TcpListener::bind(opt.listen).await?;
    tracing::info!("Listening on ws://{}", listener.local_addr()?);
    let config = Config {
        allow_udp: opt.udp,
        allow_listen: opt.listen_sockets,
        allow_private: opt.allow_private,
        origins: opt.origins,
        advertise: opt.advertise,
        bind_address: opt.bind,
        ports: opt.ports,
        client_address_header: opt.client_address_header,
        max_per_client: opt.max_per_client,
        max_connections: opt.max_connections,
        datagram_rate: opt.datagram_rate,
        peer_links: opt.peer_links,
    };
    serve(listener, Arc::new(config)).await;
    Ok(())
}
