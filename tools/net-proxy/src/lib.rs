//! A WebSocket proxy that gives Ruffle on the web the datagram and listening
//! sockets a browser does not have.
//!
//! It serves two kinds of WebSocket, by path:
//!
//! - `/udp`: a datagram socket, with the messages of [`protocol`].
//! - `/listen`: a listening TCP socket and the connections it accepts, with
//!   the messages of [`protocol`].
//!
//! The same program works as a relay run by a site and as a helper run on the
//! player's own machine. Either way it only does what [`Config`] allows.

pub mod protocol;

use futures::{SinkExt, Stream, StreamExt};
use protocol::{
    ACCEPTED, BIND, CLOSED, DATA, DATAGRAM, ERROR, LISTEN, PEER, RESOLVE, SIGNAL, put_address,
    take_address,
};
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout, timeout_at};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

/// How long a client has to complete the WebSocket handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How many unfinished handshakes one address may have.
const HANDSHAKES_PER_CLIENT: usize = 32;
/// How many unfinished handshakes there may be in total.
const MAX_HANDSHAKES: usize = 256;
/// How long to wait before accepting again when the system cannot, such as
/// when no more files may be open. It does not say when it can again.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(250);
/// How long resolving a host name may take.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
/// The largest WebSocket message a client may send.
const MAX_MESSAGE_SIZE: usize = 1 << 20;
/// How many connections a listening socket keeps open at once.
const MAX_ACCEPTED: usize = 64;
/// While this many bytes wait to be written to the connections of a
/// WebSocket, no more messages are read from it.
const WEBSOCKET_BACKLOG: usize = 4 << 20;
/// What a waiting message counts for on top of its data, in bytes. This also
/// limits how many tiny messages can wait.
const MESSAGE_OVERHEAD: usize = 64;
/// How many reports from accepted connections may wait for the WebSocket.
const REPORT_BACKLOG: usize = 64;
/// An accepted connection is closed if data waits for it for `STALL_TIMEOUT`
/// and it takes less than `STALL_BYTES` bytes in that time.
const STALL_TIMEOUT: Duration = Duration::from_secs(60);
const STALL_BYTES: usize = 16 * 1024;
/// How many addresses a datagram socket remembers having checked.
const MAX_CHECKED: usize = 1024;
/// What sending a datagram costs on top of its payload, in bytes of the
/// datagram allowance. This also limits how many tiny datagrams can be sent.
const DATAGRAM_OVERHEAD: u32 = 64;
/// The largest signaling message for a direct link.
const MAX_SIGNAL: usize = 16 * 1024;
/// How many signaling messages may wait for one client.
const SIGNAL_BACKLOG: usize = 64;
/// How long after a client was told about another socket of this proxy it is
/// told again, as it may have given up its direct link.
const INTRODUCE_AGAIN: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct Config {
    /// Whether datagram sockets may be opened. They can send to any public
    /// address, as peer-to-peer content needs.
    pub allow_udp: bool,
    /// Whether listening TCP sockets may be opened.
    pub allow_listen: bool,
    /// Whether datagrams may go to loopback, private and other non-public
    /// addresses. A proxy on a server must not allow this, or it lets anyone
    /// reach the server's own network.
    pub allow_private: bool,
    /// The web origins that may use the proxy, like `https://example.com`.
    /// `*` allows any. A client that sends no `Origin` header is not a web
    /// page, and is always allowed.
    pub origins: Vec<String>,
    /// The addresses other machines can reach this proxy's datagram sockets
    /// at. If empty, the local address that routes to the internet is used.
    pub advertise: Vec<IpAddr>,
    /// The local address every datagram and listening socket is bound to.
    /// If unset, the unspecified address of the family the client asked for.
    pub bind_address: Option<IpAddr>,
    /// The local ports datagram and listening sockets may be bound to.
    pub ports: RangeInclusive<u16>,
    /// A header that holds the client's address, set by a reverse proxy in
    /// front of this one, like `X-Forwarded-For`. Only set this if clients
    /// cannot reach the proxy without going through that reverse proxy.
    pub client_address_header: Option<String>,
    /// How many WebSockets one client address, or IPv6 /64 network, may have
    /// open at once.
    pub max_per_client: usize,
    /// How many WebSockets may be open at once in total.
    pub max_connections: usize,
    /// How many bytes per second each datagram socket may send.
    pub datagram_rate: u32,
    /// Whether two clients whose datagram sockets talk to each other are
    /// told so, and may exchange signaling to open a direct link. A direct
    /// link shows each player the other's own address.
    pub peer_links: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            allow_udp: false,
            allow_listen: false,
            allow_private: false,
            origins: vec![],
            advertise: vec![],
            bind_address: None,
            ports: 1024..=65535,
            client_address_header: None,
            max_per_client: 16,
            max_connections: 1024,
            datagram_rate: 256 * 1024,
            peer_links: false,
        }
    }
}

impl Config {
    fn origin_allowed(&self, origin: Option<&str>) -> bool {
        match origin {
            None => true,
            Some(origin) => self
                .origins
                .iter()
                .any(|allowed| allowed == "*" || allowed.eq_ignore_ascii_case(origin)),
        }
    }

    fn client_address(&self, request: &Request, peer: IpAddr) -> Option<IpAddr> {
        let Some(header) = &self.client_address_header else {
            return Some(peer);
        };
        // NOTE: A reverse proxy appends the address it saw to any that the
        // client sent itself, in the same line or in one of its own, so only
        // the last one can be trusted.
        let lines = request.headers().get_all(header);
        let value = lines.iter().next_back()?.to_str().ok()?;
        value.rsplit(',').next()?.trim().parse().ok()
    }
}

/// Whether `ip` is an address on the public internet, as opposed to this
/// machine, a private network, or a range that is not routed.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.is_multicast()
                || a == 0
                // Shared address space (carrier-grade NAT).
                || (a == 100 && (b & 0xc0) == 64)
                // IETF protocol assignments.
                || (a == 192 && b == 0 && c == 0)
                // Benchmarking.
                || (a == 198 && (b & 0xfe) == 18)
                // Reserved.
                || a >= 240)
        }
        IpAddr::V6(ip) => {
            if let Some(ip) = ip.to_ipv4_mapped() {
                return is_public(IpAddr::V4(ip));
            }
            let [first, second, third, ..] = ip.segments();
            // 6to4: the IPv4 address that packets are sent to is inside.
            if first == 0x2002 {
                let [a, b] = second.to_be_bytes();
                let [c, d] = third.to_be_bytes();
                return is_public(IpAddr::from([a, b, c, d]));
            }
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                // Unique local.
                || (first & 0xfe00) == 0xfc00
                // Link local.
                || (first & 0xffc0) == 0xfe80
                // Site local.
                || (first & 0xffc0) == 0xfec0
                // Documentation.
                || (first == 0x2001 && second == 0x0db8)
                // IPv4-compatible and other addresses in ::/8.
                || (first & 0xff00) == 0
                || ip == Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0))
        }
    }
}

enum Route {
    Udp,
    Listen,
}

fn parse_route(path: &str) -> Option<Route> {
    let mut parts = path.trim_matches('/').split('/');
    match (parts.next()?, parts.next(), parts.next(), parts.next()) {
        ("udp", None, None, None) => Some(Route::Udp),
        ("listen", None, None, None) => Some(Route::Listen),
        _ => None,
    }
}

/// What one client is counted by. A host usually has a whole /64 of IPv6
/// addresses to itself.
fn client_group(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => {
            let [a, b, c, d, ..] = ip.segments();
            Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0).into()
        }
        ip => ip,
    }
}

/// How many of something are open, in total and by client.
#[derive(Default)]
struct Counts {
    total: usize,
    by_client: HashMap<IpAddr, usize>,
}

/// A limit on how many of something may be open at once.
struct Slots {
    max_total: usize,
    max_per_client: usize,
    counts: Mutex<Counts>,
}

/// One client's place in [`Slots`], given back when dropped.
struct Slot(Arc<Slots>, IpAddr);

impl Slots {
    fn new(max_total: usize, max_per_client: usize) -> Arc<Self> {
        Arc::new(Self {
            max_total,
            max_per_client,
            counts: Default::default(),
        })
    }

    /// Takes a place for `client`, or returns the HTTP status and reason to
    /// refuse it with.
    fn take(self: &Arc<Self>, client: IpAddr) -> Result<Slot, (u16, &'static str)> {
        let client = client_group(client);
        let mut counts = self.counts.lock().expect("no panics while locked");
        if counts.total >= self.max_total {
            return Err((503, "The proxy is full"));
        }
        let count = counts.by_client.get(&client).copied().unwrap_or(0);
        if count >= self.max_per_client {
            return Err((429, "Too many sockets are open"));
        }
        counts.total += 1;
        counts.by_client.insert(client, count + 1);
        Ok(Slot(self.clone(), client))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.0.counts.lock() {
            counts.total -= 1;
            if let Some(count) = counts.by_client.get_mut(&self.1) {
                *count -= 1;
                if *count == 0 {
                    counts.by_client.remove(&self.1);
                }
            }
        }
    }
}

/// The open datagram sockets of this proxy, by whether they are IPv4 and by
/// port, with a way to send each client signaling.
type OpenSockets = Arc<Mutex<HashMap<(bool, u16), mpsc::Sender<Vec<u8>>>>>;

/// Takes a socket off [OpenSockets] when dropped.
struct OpenEntry(OpenSockets, (bool, u16));

impl Drop for OpenEntry {
    fn drop(&mut self) {
        if let Ok(mut sockets) = self.0.lock() {
            sockets.remove(&self.1);
        }
    }
}

/// The connections that `accept` returns, one after the other. It is called
/// again when it fails.
fn accepted<T, F>(accept: impl FnMut() -> F) -> impl Stream<Item = T>
where
    F: Future<Output = io::Result<T>>,
{
    futures::stream::unfold(accept, |mut accept| async move {
        loop {
            match accept().await {
                Ok(connection) => return Some((connection, accept)),
                // The connection was closed before it was accepted.
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
                    ) => {}
                Err(error) => {
                    tracing::warn!("Could not accept a connection: {error}");
                    sleep(ACCEPT_RETRY_DELAY).await;
                }
            }
        }
    })
}

/// Accepts connections on `listener`, and never returns.
pub async fn serve(listener: TcpListener, config: Arc<Config>) {
    let open = Slots::new(config.max_connections, config.max_per_client);
    // Behind a reverse proxy, every handshake comes from the same address.
    let handshakes_per_client = if config.client_address_header.is_some() {
        MAX_HANDSHAKES
    } else {
        HANDSHAKES_PER_CLIENT
    };
    let handshakes = Slots::new(MAX_HANDSHAKES, handshakes_per_client);
    let sockets = OpenSockets::default();
    let mut connections = pin!(accepted(|| listener.accept()));
    while let Some((stream, from)) = connections.next().await {
        let Ok(handshake) = handshakes.take(from.ip()) else {
            continue;
        };
        let config = config.clone();
        let open = open.clone();
        let sockets = sockets.clone();
        tokio::spawn(async move {
            let ended = handle(stream, from.ip(), &config, handshake, &open, sockets).await;
            if let Err(error) = ended {
                tracing::debug!("Connection from {from} ended: {error}");
            }
        });
    }
}

#[allow(
    clippy::result_large_err,
    reason = "the callback's signature is tungstenite's"
)]
async fn handle(
    stream: TcpStream,
    peer: IpAddr,
    config: &Config,
    handshake: Slot,
    open: &Arc<Slots>,
    sockets: OpenSockets,
) -> anyhow::Result<()> {
    let mut route = None;
    let mut slot = None;
    let callback = |request: &Request, response: Response| -> Result<Response, ErrorResponse> {
        let refuse = |status: u16, reason: &str| {
            let mut response = ErrorResponse::new(Some(reason.to_string()));
            *response.status_mut() = status.try_into().expect("a valid status");
            Err(response)
        };
        let origin = request
            .headers()
            .get("Origin")
            .and_then(|origin| origin.to_str().ok());
        if !config.origin_allowed(origin) {
            return refuse(403, "This origin may not use the proxy");
        }
        route = match parse_route(request.uri().path()) {
            Some(Route::Udp) if !config.allow_udp => {
                return refuse(403, "Datagram sockets are not allowed");
            }
            Some(Route::Listen) if !config.allow_listen => {
                return refuse(403, "Listening sockets are not allowed");
            }
            None => return refuse(404, "Unknown path"),
            route => route,
        };
        let Some(client) = config.client_address(request, peer) else {
            return refuse(400, "The client's address is missing");
        };
        match open.take(client) {
            Ok(taken) => slot = Some(taken),
            Err((status, reason)) => return refuse(status, reason),
        }
        Ok(response)
    };
    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE_SIZE))
        .max_frame_size(Some(MAX_MESSAGE_SIZE));
    let ws = timeout(
        HANDSHAKE_TIMEOUT,
        tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(ws_config)),
    )
    .await??;
    drop(handshake);
    let _slot = slot;

    match route.expect("a route was chosen during the handshake") {
        Route::Udp => datagram_socket(ws, config, sockets).await,
        Route::Listen => listening_socket(ws, config).await,
    }
}

/// Binds a socket with `bind` to the address and port `config` allows for
/// the client's `requested` address. Port 0 asks for any allowed port.
async fn bind_allowed<T, F>(
    config: &Config,
    requested: SocketAddr,
    bind: impl Fn(SocketAddr) -> F,
) -> io::Result<T>
where
    F: Future<Output = io::Result<T>>,
{
    let ip = config.bind_address.unwrap_or(match requested {
        SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    });
    let (first, last) = (*config.ports.start(), *config.ports.end());
    if requested.port() != 0 {
        if !config.ports.contains(&requested.port()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "This port is not allowed",
            ));
        }
        return bind(SocketAddr::new(ip, requested.port())).await;
    }
    if (first, last) == (1024, 65535) {
        // The system's own choice is always in this range.
        return bind(SocketAddr::new(ip, 0)).await;
    }
    // Try the allowed ports from a random one onwards.
    let count = u32::from(last - first) + 1;
    let start = (RandomState::new().hash_one(Instant::now()) % u64::from(count)) as u32;
    let mut last_error = io::Error::new(io::ErrorKind::AddrInUse, "No allowed port is free");
    for offset in 0..count.min(64) {
        let port = first + ((start + offset) % count) as u16;
        match bind(SocketAddr::new(ip, port)).await {
            Ok(socket) => return Ok(socket),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

/// Waits for the client's Bind message and binds what it asks for, or tells
/// the client why it could not.
async fn bind_requested<T, F>(
    ws_write: &mut futures::stream::SplitSink<WebSocketStream<TcpStream>, Message>,
    ws_read: &mut futures::stream::SplitStream<WebSocketStream<TcpStream>>,
    config: &Config,
    bind: impl Fn(SocketAddr) -> F,
) -> anyhow::Result<Option<T>>
where
    F: Future<Output = io::Result<T>>,
{
    loop {
        let Some(message) = ws_read.next().await else {
            return Ok(None);
        };
        let Message::Binary(data) = message? else {
            continue;
        };
        let requested = match data.split_first() {
            Some((&BIND, rest)) => take_address(rest).map(|(address, _)| address),
            _ => None,
        };
        let bound = match requested {
            Some(address) => bind_allowed(config, address, &bind)
                .await
                .map_err(|e| e.to_string()),
            None => Err("Expected a bind message".to_string()),
        };
        return match bound {
            Ok(socket) => Ok(Some(socket)),
            Err(error) => {
                let mut message = vec![ERROR];
                message.extend_from_slice(error.as_bytes());
                ws_write.send(Message::Binary(message.into())).await?;
                Ok(None)
            }
        };
    }
}

/// Returns the local address that packets to the internet are sent from.
fn route_address() -> Option<IpAddr> {
    // NOTE: Connecting a UDP socket doesn't send anything, it only selects the route.
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    probe.connect("192.0.2.1:9").ok()?;
    Some(probe.local_addr().ok()?.ip())
}

/// Whether `ip` is an address of this machine, if the system can tell.
fn is_own_address(ip: IpAddr) -> Option<bool> {
    let can_bind = |ip: IpAddr| match std::net::UdpSocket::bind((ip, 0)) {
        Ok(_) => Some(true),
        Err(error) if error.kind() == io::ErrorKind::AddrNotAvailable => Some(false),
        Err(_) => None,
    };
    // NOTE: Only a machine's own addresses can be bound, unless the system is
    // set to allow any. A documentation address, which no machine has, tells.
    let never_own = match ip {
        IpAddr::V4(_) => IpAddr::from([192, 0, 2, 1]),
        IpAddr::V6(_) => IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]),
    };
    Some(can_bind(ip)? && !can_bind(never_own)?)
}

/// Where a datagram socket may send to.
struct Destinations<'a> {
    config: &'a Config,
    sockets: &'a OpenSockets,
    /// The addresses this machine is known to have.
    own: HashSet<IpAddr>,
    /// What [is_own_address] said about other addresses.
    checked: HashMap<IpAddr, bool>,
}

impl Destinations<'_> {
    /// Whether `ip` is this machine's. One that cannot be checked counts.
    fn is_own(&mut self, ip: IpAddr) -> bool {
        if self.own.contains(&ip) {
            return true;
        }
        if let Some(&own) = self.checked.get(&ip) {
            return own;
        }
        let Some(own) = is_own_address(ip) else {
            return true;
        };
        if self.checked.len() >= MAX_CHECKED {
            self.checked.clear();
        }
        self.checked.insert(ip, own);
        own
    }

    fn allowed(&mut self, address: SocketAddr) -> bool {
        if address.port() == 0 {
            return false;
        }
        if self.config.allow_private {
            return true;
        }
        let ip = address.ip().to_canonical();
        // NOTE: What this machine sends to its own public address does not
        // pass its firewall, so only this proxy's own sockets are reached there.
        is_public(ip)
            && (!self.is_own(ip)
                || (self.has_sockets_at(ip)
                    && self
                        .sockets
                        .lock()
                        .expect("no panics while locked")
                        .contains_key(&(ip.is_ipv4(), address.port()))))
    }

    /// Whether this machine's address `ip` leads to this proxy's sockets, and
    /// not only to those of other programs.
    fn has_sockets_at(&self, ip: IpAddr) -> bool {
        match self.config.bind_address {
            Some(bound) if !bound.is_unspecified() => {
                ip == bound || self.config.advertise.contains(&ip)
            }
            _ => true,
        }
    }
}

/// How much a datagram socket may still send, refilled over time.
struct Allowance {
    rate: f64,
    bytes: f64,
    updated: Instant,
}

impl Allowance {
    fn new(rate: u32) -> Self {
        Self {
            rate: f64::from(rate),
            bytes: f64::from(rate),
            updated: Instant::now(),
        }
    }

    /// Takes `cost` bytes if there are that many left.
    fn take(&mut self, cost: usize) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.updated).as_secs_f64();
        self.bytes = (self.bytes + elapsed * self.rate).min(self.rate);
        self.updated = now;
        let cost = cost as f64;
        if self.bytes < cost {
            return false;
        }
        self.bytes -= cost;
        true
    }
}

/// The sockets of this proxy that a client was told about, by port, and when
/// it was last told.
#[derive(Default)]
struct Introduced(HashMap<u16, Instant>);

impl Introduced {
    /// Whether to tell the client about `port` now, which counts as done.
    /// Sockets that are not open are forgotten.
    fn is_due(&mut self, port: u16, is_open: impl Fn(u16) -> bool) -> bool {
        let now = Instant::now();
        if let Some(&last) = self.0.get(&port)
            && now.duration_since(last) < INTRODUCE_AGAIN
        {
            return false;
        }
        self.0.retain(|&port, _| is_open(port));
        self.0.insert(port, now);
        true
    }
}

async fn datagram_socket(
    ws: WebSocketStream<TcpStream>,
    config: &Config,
    sockets: OpenSockets,
) -> anyhow::Result<()> {
    let (mut ws_write, mut ws_read) = ws.split();
    let Some(socket) = bind_requested(&mut ws_write, &mut ws_read, config, UdpSocket::bind).await?
    else {
        return Ok(());
    };

    let local = socket.local_addr()?;
    let mut bound = vec![BIND];
    put_address(&mut bound, local);
    let reachable: Vec<IpAddr> = if !config.advertise.is_empty() {
        config.advertise.clone()
    } else if !local.ip().is_unspecified() {
        vec![local.ip()]
    } else {
        vec![route_address().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))]
    };
    for &ip in &reachable {
        put_address(&mut bound, SocketAddr::new(ip, local.port()));
    }
    ws_write.send(Message::Binary(bound.into())).await?;

    let key = (local.is_ipv4(), local.port());
    let mut own: HashSet<IpAddr> = reachable.into_iter().collect();
    own.extend(route_address());
    if !local.ip().is_unspecified() {
        own.insert(local.ip());
    }
    if config.allow_private {
        own.insert(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    let mut destinations = Destinations {
        config,
        sockets: &sockets,
        own,
        checked: HashMap::new(),
    };
    // With direct links: the sockets this client was told about, and the
    // signaling that other clients send this one.
    let mut introduced = Introduced::default();
    let (to_client, mut for_client) = mpsc::channel(SIGNAL_BACKLOG);
    sockets
        .lock()
        .expect("no panics while locked")
        .insert(key, to_client);
    let _entry = OpenEntry(sockets.clone(), key);

    let mut allowance = Allowance::new(config.datagram_rate);
    let mut buffer = vec![0; 65536];
    loop {
        tokio::select! {
            Some(signal) = for_client.recv() => {
                ws_write.send(Message::Binary(signal.into())).await?;
            }
            message = ws_read.next() => {
                let data = match message {
                    Some(Ok(Message::Binary(data))) => data,
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    Some(Ok(_)) => continue,
                };
                match data.split_first() {
                    Some((&DATAGRAM, rest)) => {
                        if let Some((to, payload)) = take_address(rest)
                            && destinations.allowed(to)
                            && allowance.take(payload.len() + DATAGRAM_OVERHEAD as usize)
                        {
                            // An error here only concerns this datagram.
                            let _ = socket.send_to(payload, to).await;
                        }
                    }
                    // A host name is at most 253 bytes.
                    Some((&RESOLVE, rest)) if (2..=255).contains(&rest.len()) => {
                        let port = u16::from_be_bytes([rest[0], rest[1]]);
                        let host = String::from_utf8_lossy(&rest[2..]).into_owned();
                        let mut answer = vec![RESOLVE];
                        // The socket is IPv4 unless it was bound to an IPv6 address.
                        let found = timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((host.as_str(), port)))
                            .await
                            .ok()
                            .and_then(Result::ok)
                            .and_then(|mut found| {
                                found.find(|address| {
                                    address.is_ipv4() == local.is_ipv4()
                                        && destinations.allowed(*address)
                                })
                            });
                        if let Some(address) = found {
                            put_address(&mut answer, address);
                        }
                        ws_write.send(Message::Binary(answer.into())).await?;
                    }
                    Some((&SIGNAL, rest)) if (2..=MAX_SIGNAL).contains(&rest.len()) => {
                        let port = u16::from_be_bytes([rest[0], rest[1]]);
                        if introduced.0.contains_key(&port) && allowance.take(rest.len()) {
                            let mut signal = vec![SIGNAL];
                            signal.extend_from_slice(&local.port().to_be_bytes());
                            signal.extend_from_slice(&rest[2..]);
                            let far = sockets
                                .lock()
                                .expect("no panics while locked")
                                .get(&(key.0, port))
                                .cloned();
                            // A client that doesn't read its signaling misses some.
                            if let Some(far) = far {
                                let _ = far.try_send(signal);
                            }
                        }
                    }
                    _ => {}
                }
            }
            received = socket.recv_from(&mut buffer) => {
                // An error here only concerns a single datagram.
                if let Ok((len, from)) = received {
                    let is_due = config.peer_links
                        && from.port() != local.port()
                        && destinations.own.contains(&from.ip())
                        && {
                            let sockets = sockets.lock().expect("no panics while locked");
                            let is_open = |port| sockets.contains_key(&(from.is_ipv4(), port));
                            is_open(from.port()) && introduced.is_due(from.port(), is_open)
                        };
                    if is_due {
                        let mut peer = vec![PEER];
                        put_address(&mut peer, from);
                        peer.push(u8::from(local.port() < from.port()));
                        ws_write.send(Message::Binary(peer.into())).await?;
                    }
                    let mut message = vec![DATAGRAM];
                    put_address(&mut message, from);
                    message.extend_from_slice(&buffer[..len]);
                    ws_write.send(Message::Binary(message.into())).await?;
                }
            }
        }
    }
    let _ = ws_write.close().await;
    Ok(())
}

/// How much waits to be written to the connections of a WebSocket.
#[derive(Default)]
struct Backlog {
    bytes: AtomicUsize,
    /// Notified when some of it no longer waits.
    freed: Notify,
}

impl Backlog {
    fn is_full(&self) -> bool {
        self.bytes.load(Ordering::Relaxed) >= WEBSOCKET_BACKLOG
    }
}

/// Data that waits to be written to a connection, and counts until dropped.
struct Queued {
    data: Vec<u8>,
    backlog: Arc<Backlog>,
}

impl Queued {
    fn new(data: Vec<u8>, backlog: &Arc<Backlog>) -> Self {
        let queued = Self {
            data,
            backlog: backlog.clone(),
        };
        backlog.bytes.fetch_add(queued.cost(), Ordering::Relaxed);
        queued
    }

    fn cost(&self) -> usize {
        self.data.len() + MESSAGE_OVERHEAD
    }
}

impl Drop for Queued {
    fn drop(&mut self) {
        self.backlog.bytes.fetch_sub(self.cost(), Ordering::Relaxed);
        self.backlog.freed.notify_one();
    }
}

/// What the task of an accepted connection reports.
enum FromConnection {
    Data(u32, Vec<u8>),
    Closed(u32),
}

/// Writes everything in `queue` until it is closed. Fails with `TimedOut` if
/// `write` takes too little of what waits for too long.
async fn write_queued(
    write: &mut (impl AsyncWrite + Unpin),
    queue: &mut mpsc::UnboundedReceiver<Queued>,
) -> io::Result<()> {
    let mut deadline = Instant::now() + STALL_TIMEOUT;
    let mut taken = 0;
    loop {
        let queued = match queue.try_recv() {
            Ok(queued) => queued,
            Err(_) => {
                let Some(queued) = queue.recv().await else {
                    return Ok(());
                };
                // Time in which nothing waited doesn't count.
                deadline = Instant::now() + STALL_TIMEOUT;
                taken = 0;
                queued
            }
        };
        let mut data = &queued.data[..];
        while !data.is_empty() {
            let len = timeout_at(deadline, write.write(data)).await??;
            if len == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            data = &data[len..];
            taken += len;
            if taken >= STALL_BYTES {
                deadline = Instant::now() + STALL_TIMEOUT;
                taken = 0;
            }
        }
    }
}

/// Reads and writes an accepted connection until either end closes it and
/// everything in `queue` is written, or it fails.
async fn run_connection(
    id: u32,
    mut stream: TcpStream,
    mut queue: mpsc::UnboundedReceiver<Queued>,
    reports: mpsc::Sender<FromConnection>,
) {
    let (mut read, mut write) = stream.split();
    let reading = async {
        let mut buffer = vec![0; 65536];
        while let Ok(len @ 1..) = read.read(&mut buffer).await {
            let data = buffer[..len].to_vec();
            let _ = reports.send(FromConnection::Data(id, data)).await;
        }
        let _ = reports.send(FromConnection::Closed(id)).await;
        // The far end may still read after it stopped sending.
        std::future::pending::<()>().await;
    };
    let writing = async {
        if let Err(error) = write_queued(&mut write, &mut queue).await
            && error.kind() != io::ErrorKind::TimedOut
        {
            // What the far end sent before may still have to be read.
            while queue.recv().await.is_some() {}
        }
        let _ = write.shutdown().await;
    };
    tokio::select! {
        () = reading => {}
        () = writing => {}
    }
    drop((stream, queue));
    let _ = reports.send(FromConnection::Closed(id)).await;
}

async fn listening_socket(ws: WebSocketStream<TcpStream>, config: &Config) -> anyhow::Result<()> {
    let (mut ws_write, mut ws_read) = ws.split();
    let Some(listener) =
        bind_requested(&mut ws_write, &mut ws_read, config, TcpListener::bind).await?
    else {
        return Ok(());
    };
    let mut bound = vec![BIND];
    put_address(&mut bound, listener.local_addr()?);
    ws_write.send(Message::Binary(bound.into())).await?;

    // The tasks that read and write the connections.
    let mut tasks = JoinSet::new();
    // This closes the listening socket when it returns.
    let ended = forward_connections(&mut ws_write, &mut ws_read, listener, &mut tasks).await;
    let _ = ws_write.close().await;
    drop((ws_write, ws_read));
    // What the client sent before is still written. Until then the WebSocket
    // counts as open, which limits how much can wait in total.
    while tasks.join_next().await.is_some() {}
    ended
}

/// Accepts connections on `listener` and carries their data, until the
/// WebSocket is closed.
async fn forward_connections(
    ws_write: &mut futures::stream::SplitSink<WebSocketStream<TcpStream>, Message>,
    ws_read: &mut futures::stream::SplitStream<WebSocketStream<TcpStream>>,
    listener: TcpListener,
    tasks: &mut JoinSet<()>,
) -> anyhow::Result<()> {
    let mut accepted = pin!(accepted(|| listener.accept()));
    let mut listening = false;
    let mut next_id = 0u32;
    // What is to be written to the connections neither end has closed. Dropping
    // a queue closes its connection once all of it is written.
    let mut connections: HashMap<u32, mpsc::UnboundedSender<Queued>> = HashMap::new();
    let (from_connections, mut reports) = mpsc::channel(REPORT_BACKLOG);
    let backlog = Arc::new(Backlog::default());
    loop {
        let is_full = backlog.is_full();
        tokio::select! {
            () = backlog.freed.notified(), if is_full => {}
            message = ws_read.next(), if !is_full => {
                let data = match message {
                    Some(Ok(Message::Binary(data))) => data,
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return Ok(()),
                    Some(Ok(_)) => continue,
                };
                let Some((&kind, rest)) = data.split_first() else {
                    continue;
                };
                if kind == LISTEN {
                    listening = true;
                    continue;
                }
                let Some(id) = rest.get(..4).and_then(|id| <[u8; 4]>::try_from(id).ok()) else {
                    continue;
                };
                let id = u32::from_be_bytes(id);
                match kind {
                    DATA => {
                        if let Some(queue) = connections.get(&id) {
                            // A connection that has just ended reports that itself.
                            let _ = queue.send(Queued::new(rest[4..].to_vec(), &backlog));
                        }
                    }
                    CLOSED => {
                        connections.remove(&id);
                    }
                    _ => {}
                }
            }
            Some((stream, remote)) = accepted.next(), if listening => {
                // A closed connection counts until its task has ended.
                if tasks.len() >= MAX_ACCEPTED {
                    continue;
                }
                let Ok(local) = stream.local_addr() else {
                    continue;
                };
                while connections.contains_key(&next_id) {
                    next_id = next_id.wrapping_add(1);
                }
                let id = next_id;
                next_id = next_id.wrapping_add(1);
                let mut message = vec![ACCEPTED];
                message.extend_from_slice(&id.to_be_bytes());
                put_address(&mut message, local);
                put_address(&mut message, remote);
                ws_write.send(Message::Binary(message.into())).await?;

                let (queue, queued) = mpsc::unbounded_channel();
                connections.insert(id, queue);
                tasks.spawn(run_connection(id, stream, queued, from_connections.clone()));
            }
            Some(report) = reports.recv() => {
                let message = match report {
                    FromConnection::Data(id, data) => {
                        if !connections.contains_key(&id) {
                            continue;
                        }
                        let mut message = vec![DATA];
                        message.extend_from_slice(&id.to_be_bytes());
                        message.extend_from_slice(&data);
                        message
                    }
                    FromConnection::Closed(id) => {
                        // If it was closed before, the client already knows.
                        if connections.remove(&id).is_none() {
                            continue;
                        }
                        let mut message = vec![CLOSED];
                        message.extend_from_slice(&id.to_be_bytes());
                        message
                    }
                };
                ws_write.send(Message::Binary(message.into())).await?;
            }
            // Finished tasks are only removed from the set.
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::FutureExt;
    use std::collections::VecDeque;

    /// How long a test waits for what should happen at once.
    const DEADLINE: Duration = Duration::from_secs(5);

    #[tokio::test(start_paused = true)]
    async fn accepting_goes_on_after_errors() {
        // EMFILE, or ERROR_TOO_MANY_OPEN_FILES on Windows.
        let too_many_files = if cfg!(windows) { 4 } else { 24 };
        let mut results = VecDeque::from([
            Err(io::ErrorKind::ConnectionAborted.into()),
            Err(io::ErrorKind::ConnectionReset.into()),
            Ok(1),
            Err(io::Error::from_raw_os_error(too_many_files)),
            Ok(2),
        ]);
        let mut accepted = pin!(accepted(|| {
            std::future::ready(results.pop_front().expect("a result"))
        }));
        let start = Instant::now();
        assert_eq!(accepted.next().await, Some(1));
        assert_eq!(start.elapsed(), Duration::ZERO);
        // Giving up on the next connection doesn't end the wait.
        for _ in 0..3 {
            assert_eq!(accepted.next().now_or_never(), None);
        }
        assert_eq!(accepted.next().await, Some(2));
        assert_eq!(start.elapsed(), ACCEPT_RETRY_DELAY);
    }

    #[test]
    fn slots_are_limited_in_total_and_by_client() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let status = |taken: Result<Slot, (u16, &str)>| taken.err().map(|(status, _)| status);
        let slots = Slots::new(3, 1);
        let first = slots.take(ip("1.2.3.4")).ok().unwrap();
        // The same address, in IPv6.
        assert_eq!(status(slots.take(ip("::ffff:1.2.3.4"))), Some(429));
        let _second = slots.take(ip("2001:db8:1:2::1")).ok().unwrap();
        assert_eq!(status(slots.take(ip("2001:db8:1:2:3::9"))), Some(429));
        let _third = slots.take(ip("2001:db8:1:3::1")).ok().unwrap();
        assert_eq!(status(slots.take(ip("5.6.7.8"))), Some(503));
        drop(first);
        assert_eq!(status(slots.take(ip("1.2.3.4"))), None);
    }

    #[test]
    fn own_addresses_are_told_apart() {
        assert_eq!(is_own_address([127, 0, 0, 1].into()), Some(true));
        assert_eq!(is_own_address([1, 1, 1, 1].into()), Some(false));
    }

    #[test]
    fn own_addresses_lead_to_proxy_sockets_only_where_bound() {
        let [bound, advertised, other] =
            [[1, 1, 1, 1], [1, 1, 1, 2], [1, 1, 1, 3]].map(IpAddr::from);
        let sockets = OpenSockets::default();
        let (to_client, _for_client) = mpsc::channel(1);
        sockets.lock().unwrap().insert((true, 5000), to_client);
        for (bind_address, other_allowed) in [
            (Some(bound), false),
            (Some(Ipv4Addr::UNSPECIFIED.into()), true),
            (None, true),
        ] {
            let config = Config {
                bind_address,
                advertise: vec![advertised],
                ..Default::default()
            };
            let mut destinations = Destinations {
                config: &config,
                sockets: &sockets,
                own: HashSet::from([bound, advertised, other]),
                checked: HashMap::new(),
            };
            for (ip, allowed) in [(bound, true), (advertised, true), (other, other_allowed)] {
                assert_eq!(destinations.allowed((ip, 5000).into()), allowed, "{ip}");
                assert!(!destinations.allowed((ip, 5001).into()), "{ip}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn sockets_are_introduced_again_after_a_while() {
        let mut introduced = Introduced::default();
        assert!(introduced.is_due(1, |_| true));
        assert!(introduced.is_due(2, |_| true));
        tokio::time::advance(INTRODUCE_AGAIN - Duration::from_millis(1)).await;
        assert!(!introduced.is_due(1, |_| true));
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(introduced.is_due(1, |_| true));
        assert!(!introduced.is_due(1, |_| true));
        // Only open sockets are remembered.
        assert!(introduced.is_due(3, |port| port != 2));
        let mut ports: Vec<u16> = introduced.0.into_keys().collect();
        ports.sort();
        assert_eq!(ports, [1, 3]);
    }

    /// A queue that holds `messages`.
    fn queue_of(
        messages: impl IntoIterator<Item = Vec<u8>>,
    ) -> (
        mpsc::UnboundedSender<Queued>,
        mpsc::UnboundedReceiver<Queued>,
    ) {
        let backlog = Arc::default();
        let (queue, queued) = mpsc::unbounded_channel();
        for data in messages {
            assert!(queue.send(Queued::new(data, &backlog)).is_ok());
        }
        (queue, queued)
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_stalled_connection_fails() {
        const ALMOST: Duration = STALL_TIMEOUT.saturating_sub(Duration::from_secs(1));
        // The size of each message, how much of them is read at a time, just
        // before the timeout, and whether that is enough.
        for (size, read, enough) in [
            (3 * STALL_BYTES, STALL_BYTES, true),
            (STALL_BYTES / 4, STALL_BYTES, true),
            (3 * STALL_BYTES, STALL_BYTES / 2, false),
            (STALL_BYTES / 4, STALL_BYTES / 4, false),
        ] {
            let count = 6 * STALL_BYTES / size;
            let (queue, mut queued) = queue_of(vec![vec![7; size]; count]);
            drop(queue);
            let (mut near, mut far) = tokio::io::duplex(read);
            let reading = async {
                let mut part = vec![0; read];
                loop {
                    sleep(ALMOST).await;
                    far.read_exact(&mut part).await.unwrap();
                }
            };
            let start = Instant::now();
            let written = tokio::select! {
                written = write_queued(&mut near, &mut queued) => written,
                () = reading => unreachable!(),
            };
            let error = written.err().map(|error| error.kind());
            if enough {
                assert_eq!(error, None, "{size} {read}");
            } else {
                assert_eq!(error, Some(io::ErrorKind::TimedOut), "{size} {read}");
                assert!(start.elapsed() <= 2 * STALL_TIMEOUT, "{size} {read}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_does_not_stall_while_nothing_waits() {
        let (queue, mut queued) = queue_of([vec![1; 100]]);
        let (mut near, mut far) = tokio::io::duplex(100);
        let using = async {
            // The first message is written at once, the second has to wait.
            sleep(STALL_TIMEOUT / 2).await;
            assert!(
                queue
                    .send(Queued::new(vec![2; 100], &Arc::default()))
                    .is_ok()
            );
            drop(queue);
            sleep(STALL_TIMEOUT * 3 / 4).await;
            let mut received = vec![0; 200];
            far.read_exact(&mut received).await.unwrap();
        };
        let writing = async { write_queued(&mut near, &mut queued).await.unwrap() };
        tokio::join!(writing, using);
    }

    #[tokio::test]
    async fn closing_a_connection_ends_both_directions() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut far = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (near, _) = listener.accept().await.unwrap();
        let (reports, mut reported) = mpsc::channel(REPORT_BACKLOG);
        let (queue, queued) = queue_of([b"the last data".to_vec()]);
        drop(queue);

        // The far end stays open.
        timeout(DEADLINE, run_connection(1, near, queued, reports))
            .await
            .expect("the connection ends by itself");
        let mut received = vec![];
        far.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"the last data");
        assert!(matches!(
            reported.recv().await,
            Some(FromConnection::Closed(1))
        ));
    }
}
