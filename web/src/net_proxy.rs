//! Datagram and listening sockets through a WebSocket proxy, for the sockets
//! a browser does not have.
//!
//! The messages are those of the proxy in `tools/net-proxy`: every WebSocket
//! message is binary and starts with a type byte, and an address is a length
//! byte (4 or 16), the address, and the port in big-endian.
//!
//! Datagrams between two browsers on the same proxy go over a direct link
//! once it is open, see [crate::direct_link].

use crate::direct_link::{DirectLink, LinkEvent, LinkReporter};
use async_channel::{Receiver, Sender};
use futures_util::future::{Either, select};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, Stream, StreamExt};
use gloo_net::websocket::{Message, futures::WebSocket};
use ruffle_core::backend::direct_link::{
    EARLY_SIGNAL_EXPIRY, Greetings, Instant, LinkMessage, MAX_PEERS, OPEN_TIMEOUT, begins_link,
    wants_link,
};
use ruffle_core::backend::navigator::{AcceptedSocket, DatagramEvent};
use ruffle_core::socket::{DatagramHandle, ServerHandle, SocketAction, SocketHandle};
use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::pin;
use std::time::Duration;
use wasm_bindgen_futures::spawn_local;

const BIND: u8 = 0x01;
const RESOLVE: u8 = 0x02;
const DATAGRAM: u8 = 0x03;
const LISTEN: u8 = 0x04;
const ACCEPTED: u8 = 0x05;
const DATA: u8 = 0x06;
const CLOSED: u8 = 0x07;
const PEER: u8 = 0x10;
const SIGNAL: u8 = 0x11;

type WsWrite = SplitSink<WebSocket, Message>;
type WsRead = SplitStream<WebSocket>;

fn put_address(out: &mut Vec<u8>, address: SocketAddr) {
    match address.ip() {
        IpAddr::V4(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(16);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&address.port().to_be_bytes());
}

/// Reads an address from the start of `data`, returning it and the rest.
fn take_address(data: &[u8]) -> Option<(SocketAddr, &[u8])> {
    let (&len, data) = data.split_first()?;
    let len = usize::from(len);
    if data.len() < len + 2 {
        return None;
    }
    let ip = match len {
        4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&data[..4]).ok()?)),
        16 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&data[..16]).ok()?)),
        _ => return None,
    };
    let port = u16::from_be_bytes([data[len], data[len + 1]]);
    Some((SocketAddr::new(ip, port), &data[len + 2..]))
}

/// Waits for the proxy's answer to a request, which must start with `kind`.
/// What other machines already send to the socket is dropped.
async fn expect<E>(
    messages: &mut (impl Stream<Item = Result<Message, E>> + Unpin),
    kind: u8,
) -> Option<Vec<u8>> {
    loop {
        match messages.next().await? {
            Ok(Message::Bytes(data)) => match data.first() {
                Some(first) if *first == kind => return Some(data),
                Some(&(DATAGRAM | PEER | SIGNAL)) => {}
                _ => return None,
            },
            Ok(Message::Text(_)) => {}
            Err(_) => return None,
        }
    }
}

/// Passes the proxy's messages to `reports`, and `None` once it closed the
/// WebSocket. Ends when the sender of `stop` is dropped.
///
/// NOTE: The WebSocket only closes when both of its halves are dropped, so this
/// must not wait for a message when the other half is gone.
async fn read_messages<E, R>(
    messages: impl Stream<Item = Result<Message, E>>,
    stop: Receiver<()>,
    reports: Sender<R>,
    report: fn(Option<Vec<u8>>) -> R,
) {
    let mut messages = pin!(messages);
    let mut stop = pin!(stop.recv());
    loop {
        let data = match select(messages.next(), stop.as_mut()).await {
            Either::Left((Some(Ok(Message::Bytes(data))), _)) => Some(data),
            Either::Left((Some(Ok(Message::Text(_))), _)) => continue,
            Either::Left((Some(Err(_)) | None, _)) => None,
            Either::Right(_) => return,
        };
        let closed = data.is_none();
        if reports.send(report(data)).await.is_err() || closed {
            return;
        }
    }
}

/// Opens a WebSocket to `url` and asks the proxy to bind a socket to
/// `address`. Returns the WebSocket, the bound address, and the addresses
/// other machines can reach the socket at.
async fn bind(
    url: &str,
    address: SocketAddr,
) -> Option<(WsWrite, WsRead, SocketAddr, Vec<SocketAddr>)> {
    let ws = WebSocket::open(url)
        .inspect_err(|e| tracing::error!("Failed to create WebSocket, reason {:?}", e))
        .ok()?;
    let (mut ws_write, mut ws_read) = ws.split();
    let mut message = vec![BIND];
    put_address(&mut message, address);
    ws_write.send(Message::Bytes(message)).await.ok()?;
    let bound = expect(&mut ws_read, BIND).await?;
    let (local, mut rest) = take_address(&bound[1..])?;
    let mut reachable = vec![];
    while let Some((address, after)) = take_address(rest) {
        reachable.push(address);
        rest = after;
    }
    Some((ws_write, ws_read, local, reachable))
}

/// Asks the proxy for an address of `host`.
async fn resolve(
    ws_write: &mut WsWrite,
    ws_read: &mut WsRead,
    host: &str,
    port: u16,
) -> Option<SocketAddr> {
    let mut message = vec![RESOLVE];
    message.extend_from_slice(&port.to_be_bytes());
    message.extend_from_slice(host.as_bytes());
    ws_write.send(Message::Bytes(message)).await.ok()?;
    let resolved = expect(ws_read, RESOLVE).await?;
    take_address(&resolved[1..]).map(|(address, _)| address)
}

/// What the tasks and links of a datagram socket report to its loop.
enum DatagramReport {
    /// A message from the proxy, or `None` once it closed the WebSocket.
    FromProxy(Option<Vec<u8>>),
    /// A datagram the movie sends, or `None` once it closed the socket.
    FromMovie(Option<(SocketAddr, Vec<u8>)>),
    Link(SocketAddr, u64, LinkEvent),
}

/// How many peers may have signaling waiting for their link, and how much
/// each.
const MAX_EARLY_SIGNALS: usize = 16;

/// Forwards datagrams between the proxy and the player until either one
/// stops. `deliver` returns `false` once the player stopped listening.
///
/// A direct link to a peer is set up when the proxy says that the far end is
/// another socket of the proxy, or, for an RTMFP socket (`in_band` is its
/// server), when the peer turns out to be another Ruffle player, see
/// [ruffle_core::backend::direct_link]. Its datagrams go over the link once
/// it is open.
async fn forward_datagrams(
    mut ws_write: WsWrite,
    ws_read: WsRead,
    outgoing: Receiver<(SocketAddr, Vec<u8>)>,
    ice_servers: Vec<String>,
    in_band: Option<SocketAddr>,
    mut deliver: impl FnMut(SocketAddr, Vec<u8>) -> bool,
) {
    let (reports, incoming_reports) = async_channel::unbounded();
    // Dropped along with `ws_write`, which closes the WebSocket.
    let (_reading, stop) = async_channel::bounded(1);
    spawn_local(read_messages(
        ws_read,
        stop,
        reports.clone(),
        DatagramReport::FromProxy,
    ));
    let from_movie = reports.clone();
    spawn_local(async move {
        while let Ok(datagram) = outgoing.recv().await {
            if from_movie
                .send(DatagramReport::FromMovie(Some(datagram)))
                .await
                .is_err()
            {
                return;
            }
        }
        let _ = from_movie.send(DatagramReport::FromMovie(None)).await;
    });
    let (link_events, incoming_link_events) = async_channel::unbounded();
    let from_links = reports;
    spawn_local(async move {
        while let Ok((peer, id, event)) = incoming_link_events.recv().await {
            if from_links
                .send(DatagramReport::Link(peer, id, event))
                .await
                .is_err()
            {
                return;
            }
        }
    });

    // The direct links to other players, by the address of each.
    let mut links: HashMap<SocketAddr, DirectLink> = HashMap::new();
    let mut link_ids = 0..;
    let mut start_link = |peer: SocketAddr, nonce: u64, offer: bool| {
        let reporter = LinkReporter {
            peer,
            id: link_ids.next()?,
            events: link_events.clone(),
        };
        DirectLink::start(nonce, offer, &ice_servers, reporter)
    };
    // For links set up through the proxy.
    let mut offers = Offers::new();
    // For links set up in band.
    let mut early = EarlySignals::new(EARLY_SIGNAL_EXPIRY);
    let nonce = random_nonce();
    let mut greetings = Greetings::default();
    let hello = |peer: SocketAddr| {
        let hello = LinkMessage::Hello {
            browser: true,
            nonce,
            seen_as: peer,
        };
        datagram_message(peer, &hello.encode())
    };

    while let Ok(report) = incoming_reports.recv().await {
        let to_proxy = match report {
            DatagramReport::FromProxy(None) | DatagramReport::FromMovie(None) => break,
            DatagramReport::FromMovie(Some((to, payload))) => {
                if let Some(server) = in_band
                    && to != server
                    && !links.contains_key(&to)
                    && greetings.due(to, Instant::now())
                    && ws_write.send(Message::Bytes(hello(to))).await.is_err()
                {
                    break;
                }
                if links.get(&to).is_some_and(|link| link.send(&payload)) {
                    continue;
                }
                datagram_message(to, &payload)
            }
            DatagramReport::FromProxy(Some(data)) => {
                // A link to set up through the proxy: the peer, whether to
                // offer, and the peer's signaling so far.
                let begins = match data.split_first() {
                    Some((&DATAGRAM, rest)) => {
                        let Some((from, payload)) = take_address(rest) else {
                            continue;
                        };
                        let message = in_band
                            .is_some()
                            .then(|| LinkMessage::decode(payload))
                            .flatten();
                        match message {
                            Some(LinkMessage::Hello {
                                browser,
                                nonce: far_nonce,
                                ..
                            }) => {
                                let now = Instant::now();
                                let current = links.get(&from).map(|link| &link.progress);
                                let link = if wants_link(true, browser)
                                    && begins_link(current, links.len(), far_nonce, now)
                                {
                                    start_link(from, far_nonce, nonce > far_nonce)
                                } else {
                                    None
                                };
                                let answer = if let Some(link) = link {
                                    for signal in early.take(from, now) {
                                        link.signal(signal);
                                    }
                                    links.insert(from, link);
                                    greetings.sent(from, now);
                                    true
                                } else {
                                    match links.get(&from) {
                                        Some(link) => {
                                            !link.progress.is_usable()
                                                && greetings.answer_due(from, now)
                                        }
                                        None => greetings.due(from, now),
                                    }
                                };
                                if answer
                                    && ws_write.send(Message::Bytes(hello(from))).await.is_err()
                                {
                                    break;
                                }
                            }
                            Some(LinkMessage::Signal(signal)) => match links.get(&from) {
                                Some(link) => link.signal(signal),
                                None => early.keep(from, signal, Instant::now()),
                            },
                            None => {
                                if !deliver(from, payload.to_vec()) {
                                    break;
                                }
                            }
                        }
                        None
                    }
                    // An RTMFP socket sets up its links in band instead.
                    Some((&PEER, rest)) if in_band.is_none() => match take_address(rest) {
                        Some((peer, _))
                            if links.keys().any(|other| other.port() == peer.port()) =>
                        {
                            None
                        }
                        Some((peer, [1, ..])) => Some((peer, true, vec![])),
                        Some((peer, _)) => offers
                            .announced(peer, Instant::now())
                            .map(|signals| (peer, false, signals)),
                        None => None,
                    },
                    Some((&SIGNAL, rest)) if in_band.is_none() && rest.len() >= 2 => {
                        // The proxy names the socket a signal comes from by its port.
                        let port = u16::from_be_bytes([rest[0], rest[1]]);
                        let signal = String::from_utf8_lossy(&rest[2..]).into_owned();
                        match links.iter().find(|(address, _)| address.port() == port) {
                            Some((_, link)) => {
                                link.signal(signal);
                                None
                            }
                            None => offers
                                .signaled(port, signal, Instant::now())
                                .map(|(peer, signals)| (peer, false, signals)),
                        }
                    }
                    _ => None,
                };
                if let Some((peer, offer, signals)) = begins
                    && links.len() < MAX_PEERS
                    && let Some(link) = start_link(peer, 0, offer)
                {
                    for signal in signals {
                        link.signal(signal);
                    }
                    links.insert(peer, link);
                }
                continue;
            }
            DatagramReport::Link(peer, id, event) => {
                let Some(link) = links.get_mut(&peer).filter(|link| link.id() == id) else {
                    continue;
                };
                let lost = match event {
                    LinkEvent::Signal(signal) => {
                        let message = if in_band.is_some() {
                            datagram_message(peer, &LinkMessage::Signal(signal).encode())
                        } else {
                            let mut message = vec![SIGNAL];
                            message.extend_from_slice(&peer.port().to_be_bytes());
                            message.extend_from_slice(signal.as_bytes());
                            message
                        };
                        if ws_write.send(Message::Bytes(message)).await.is_err() {
                            break;
                        }
                        false
                    }
                    LinkEvent::Channel(channel) => {
                        link.set_channel(channel);
                        false
                    }
                    LinkEvent::Open => {
                        link.set_open();
                        false
                    }
                    LinkEvent::Message(data) => {
                        if !deliver(peer, data) {
                            break;
                        }
                        false
                    }
                    LinkEvent::Ice(state) => !link.set_ice_state(state),
                    LinkEvent::Deadline(deadline) => link.progress.deadline() == Some(deadline),
                    LinkEvent::Closed => true,
                };
                if lost {
                    // Datagrams to this address go through the proxy again.
                    if link.progress.was_open() {
                        greetings.forget(peer);
                    }
                    links.remove(&peer);
                }
                continue;
            }
        };
        if ws_write.send(Message::Bytes(to_proxy)).await.is_err() {
            break;
        }
    }
}

/// A Datagram message for the proxy: a datagram to send to `to`.
fn datagram_message(to: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut message = vec![DATAGRAM];
    put_address(&mut message, to);
    message.extend_from_slice(payload);
    message
}

/// Signaling that arrived before the link it is for was set up, by who sent
/// it, with a limit on how much is kept and for how long.
struct EarlySignals<K> {
    max_age: Duration,
    /// The signaling from each peer, and when the first of it arrived.
    waiting: HashMap<K, (Instant, Vec<String>)>,
}

impl<K: Eq + Hash> EarlySignals<K> {
    fn new(max_age: Duration) -> Self {
        Self {
            max_age,
            waiting: HashMap::new(),
        }
    }

    fn drop_old(&mut self, now: Instant) {
        self.waiting
            .retain(|_, (since, _)| now.saturating_duration_since(*since) < self.max_age);
    }

    fn keep(&mut self, from: K, signal: String, now: Instant) {
        self.drop_old(now);
        if self.waiting.len() < MAX_EARLY_SIGNALS || self.waiting.contains_key(&from) {
            let (_, signals) = self.waiting.entry(from).or_insert((now, vec![]));
            if signals.len() < MAX_EARLY_SIGNALS {
                signals.push(signal);
            }
        }
    }

    fn take(&mut self, from: K, now: Instant) -> Vec<String> {
        self.drop_old(now);
        self.waiting
            .remove(&from)
            .map(|(_, signals)| signals)
            .unwrap_or_default()
    }
}

/// What other sockets of the proxy offer to this one. The proxy tells the two
/// ends of a link about each other at different times, so the end that answers
/// only begins its link once it has both the peer's address and its offer.
struct Offers {
    /// The address of each peer that makes the offer, by its port.
    peers: HashMap<u16, SocketAddr>,
    /// An offer lasts as long as the link of the peer that made it.
    early: EarlySignals<u16>,
}

impl Offers {
    fn new() -> Self {
        Self {
            peers: HashMap::new(),
            early: EarlySignals::new(OPEN_TIMEOUT),
        }
    }

    /// Notes a peer the proxy announced. Returns its signaling if it has
    /// already offered a link.
    fn announced(&mut self, peer: SocketAddr, now: Instant) -> Option<Vec<String>> {
        self.peers.insert(peer.port(), peer);
        let signals = self.early.take(peer.port(), now);
        (!signals.is_empty()).then_some(signals)
    }

    /// Takes signaling from a peer without a link. Returns the peer and its
    /// signaling if a link can begin.
    fn signaled(
        &mut self,
        port: u16,
        signal: String,
        now: Instant,
    ) -> Option<(SocketAddr, Vec<String>)> {
        self.early.keep(port, signal, now);
        let peer = *self.peers.get(&port)?;
        Some((peer, self.early.take(port, now)))
    }
}

/// A number that two players are unlikely to both pick.
fn random_nonce() -> u64 {
    (js_sys::Math::random() * u64::MAX as f64) as u64
}

/// Opens a datagram socket for communicating with `host`, as
/// [ruffle_core::backend::navigator::NavigatorBackend::open_datagram_socket]
/// does.
pub async fn open_datagram_socket(
    url: String,
    host: String,
    port: u16,
    ice_servers: Vec<String>,
    outgoing: Receiver<(SocketAddr, Vec<u8>)>,
    events: Sender<DatagramEvent>,
) {
    let any = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let opened = async {
        let (mut ws_write, mut ws_read, _, reachable) = bind(&url, any).await?;
        let remote = resolve(&mut ws_write, &mut ws_read, &host, port).await?;
        Some((ws_write, ws_read, remote, reachable))
    };
    let Some((ws_write, ws_read, remote, local)) = opened.await else {
        tracing::warn!("Failed to open a datagram socket on {}", url);
        let _ = events.send(DatagramEvent::Failed).await;
        return;
    };
    if events
        .send(DatagramEvent::Opened { remote, local })
        .await
        .is_err()
    {
        return;
    }
    forward_datagrams(
        ws_write,
        ws_read,
        outgoing,
        ice_servers,
        Some(remote),
        |from, data| {
            events
                .try_send(DatagramEvent::Received { from, data })
                .is_ok()
        },
    )
    .await;
}

/// Binds a datagram socket, as
/// [ruffle_core::backend::navigator::NavigatorBackend::bind_datagram_socket]
/// does when binding asynchronously.
pub async fn bind_datagram_socket(
    url: String,
    address: SocketAddr,
    handle: DatagramHandle,
    ice_servers: Vec<String>,
    outgoing: Receiver<(SocketAddr, Vec<u8>)>,
    sender: Sender<SocketAction>,
) {
    let Some((ws_write, ws_read, local, _)) = bind(&url, address).await else {
        tracing::warn!("Failed to bind a datagram socket on {}", url);
        let _ = sender.try_send(SocketAction::DatagramBound(handle, None));
        return;
    };
    if sender
        .try_send(SocketAction::DatagramBound(handle, Some(local)))
        .is_err()
    {
        return;
    }
    forward_datagrams(
        ws_write,
        ws_read,
        outgoing,
        ice_servers,
        None,
        |from, data| {
            sender
                .try_send(SocketAction::Datagram(handle, from, data))
                .is_ok()
        },
    )
    .await;
    // The system closes the socket, unless the movie has closed it.
    let _ = sender.try_send(SocketAction::DatagramBound(handle, None));
}

/// What the tasks of a listening socket report to its main loop.
enum Report {
    /// A message from the proxy, or `None` once it closed the WebSocket.
    FromProxy(Option<Vec<u8>>),
    /// The movie started listening, or closed the socket.
    Start(bool),
    /// The player gave a connection a handle.
    Attached(u32, SocketHandle),
    /// Data the movie wrote to a connection, or `None` if it closed it.
    FromMovie(u32, Option<Vec<u8>>),
}

/// A connection accepted by a listening socket of the proxy.
#[derive(Default)]
struct Connection {
    /// The player's handle for it, once it gave one.
    socket: Option<SocketHandle>,
    /// What arrived before it had a handle.
    pending: Vec<Vec<u8>>,
    /// Whether the proxy closed it before it had a handle.
    closed: bool,
}

/// How long the messages to the proxy may be, which has a limit of its own.
const MAX_MESSAGE: usize = 64 * 1024;

/// A message about the connection `id`.
fn connection_message(kind: u8, id: u32, data: &[u8]) -> Vec<u8> {
    let mut message = vec![kind];
    message.extend_from_slice(&id.to_be_bytes());
    message.extend_from_slice(data);
    message
}

/// The Data messages that carry what the movie wrote to the connection `id`.
fn data_messages(id: u32, data: &[u8]) -> impl Iterator<Item = Vec<u8>> {
    let header = connection_message(DATA, id, &[]).len();
    data.chunks(MAX_MESSAGE - header)
        .map(move |data| connection_message(DATA, id, data))
}

/// Closes every connection after the proxy is gone. Those without a handle yet
/// remain, and are closed when they get one.
fn close_connections(connections: &mut HashMap<u32, Connection>, sender: &Sender<SocketAction>) {
    connections.retain(|_, connection| {
        connection.closed = true;
        if let Some(socket) = connection.socket {
            let _ = sender.try_send(SocketAction::Close(socket));
        }
        connection.socket.is_none()
    });
}

/// Binds a listening socket, as
/// [ruffle_core::backend::navigator::NavigatorBackend::bind_server_socket]
/// does when binding asynchronously.
pub async fn bind_server_socket(
    url: String,
    address: SocketAddr,
    handle: ServerHandle,
    start: Receiver<i32>,
    sender: Sender<SocketAction>,
) {
    let Some((mut ws_write, ws_read, local, _)) = bind(&url, address).await else {
        tracing::warn!("Failed to bind a listening socket on {}", url);
        let _ = sender.try_send(SocketAction::ServerBound(handle, None));
        return;
    };
    if sender
        .try_send(SocketAction::ServerBound(handle, Some(local)))
        .is_err()
    {
        return;
    }

    let (reports, incoming_reports) = async_channel::unbounded();
    // Dropped along with `ws_write`, which closes the WebSocket.
    let (_reading, stop) = async_channel::bounded(1);
    spawn_local(read_messages(
        ws_read,
        stop,
        reports.clone(),
        Report::FromProxy,
    ));
    let from_start = reports.clone();
    spawn_local(async move {
        // NOTE: The proxy picks the backlog itself.
        while start.recv().await.is_ok() {
            if from_start.send(Report::Start(true)).await.is_err() {
                return;
            }
        }
        let _ = from_start.send(Report::Start(false)).await;
    });

    let mut connections: HashMap<u32, Connection> = HashMap::new();
    // Whether the movie closed the socket. Its connections stay open, so the
    // WebSocket does too until the last one is closed, but no more are taken.
    let mut closed = false;
    while let Ok(report) = incoming_reports.recv().await {
        let messages = match report {
            Report::Start(true) => vec![vec![LISTEN]],
            Report::Start(false) => {
                closed = true;
                if connections.is_empty() {
                    break;
                }
                continue;
            }
            Report::FromProxy(None) => {
                close_connections(&mut connections, &sender);
                // The system closes the socket, unless the movie has closed it.
                let _ = sender.try_send(SocketAction::ServerBound(handle, None));
                closed = true;
                if connections.is_empty() {
                    break;
                }
                continue;
            }
            Report::Attached(id, socket) => {
                let Some(connection) = connections.get_mut(&id) else {
                    continue;
                };
                connection.socket = Some(socket);
                for data in connection.pending.drain(..) {
                    let _ = sender.try_send(SocketAction::Data(socket, data));
                }
                if connection.closed {
                    let _ = sender.try_send(SocketAction::Close(socket));
                    connections.remove(&id);
                }
                if closed && connections.is_empty() {
                    break;
                }
                continue;
            }
            Report::FromMovie(id, data) => {
                if !connections.contains_key(&id) {
                    continue;
                }
                match data {
                    Some(data) => data_messages(id, &data).collect(),
                    None => {
                        connections.remove(&id);
                        vec![connection_message(CLOSED, id, &[])]
                    }
                }
            }
            Report::FromProxy(Some(data)) => {
                let Some(id) = data
                    .get(1..5)
                    .and_then(|id| <[u8; 4]>::try_from(id).ok())
                    .map(u32::from_be_bytes)
                else {
                    continue;
                };
                match data[0] {
                    ACCEPTED if closed => vec![connection_message(CLOSED, id, &[])],
                    ACCEPTED => {
                        let addresses = take_address(&data[5..])
                            .and_then(|(local, rest)| Some((local, take_address(rest)?.0)));
                        let Some((local, remote)) = addresses else {
                            continue;
                        };
                        let (outgoing, from_movie) = async_channel::unbounded();
                        let (attach, attached) = async_channel::bounded(1);
                        connections.insert(id, Connection::default());
                        let accepted = AcceptedSocket {
                            local,
                            remote,
                            outgoing,
                            attach,
                        };
                        if sender
                            .try_send(SocketAction::Accepted(handle, accepted))
                            .is_err()
                        {
                            break;
                        }
                        let reports = reports.clone();
                        spawn_local(async move {
                            // The player gives the connection a handle once it made a
                            // `Socket` for it.
                            let Ok(socket) = attached.recv().await else {
                                let _ = reports.send(Report::FromMovie(id, None)).await;
                                return;
                            };
                            if reports.send(Report::Attached(id, socket)).await.is_err() {
                                return;
                            }
                            while let Ok(data) = from_movie.recv().await {
                                if reports
                                    .send(Report::FromMovie(id, Some(data)))
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            }
                            let _ = reports.send(Report::FromMovie(id, None)).await;
                        });
                        continue;
                    }
                    DATA => {
                        if let Some(connection) = connections.get_mut(&id) {
                            match connection.socket {
                                Some(socket) => {
                                    let data = data[5..].to_vec();
                                    let _ = sender.try_send(SocketAction::Data(socket, data));
                                }
                                None => connection.pending.push(data[5..].to_vec()),
                            }
                        }
                        continue;
                    }
                    CLOSED => {
                        if let Some(connection) = connections.get_mut(&id) {
                            match connection.socket {
                                Some(socket) => {
                                    let _ = sender.try_send(SocketAction::Close(socket));
                                    connections.remove(&id);
                                }
                                None => connection.closed = true,
                            }
                        }
                        if closed && connections.is_empty() {
                            break;
                        }
                        continue;
                    }
                    _ => continue,
                }
            }
        };
        for message in messages {
            // NOTE: This only fails when the WebSocket is closing, which its
            // reader reports too.
            if ws_write.send(Message::Bytes(message)).await.is_err() {
                break;
            }
        }
        if closed && connections.is_empty() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;
    use futures_util::stream;
    use ruffle_core::backend::direct_link::LinkProgress;
    use std::convert::Infallible;
    use std::rc::Rc;

    fn messages(messages: Vec<Message>) -> impl Stream<Item = Result<Message, Infallible>> + Unpin {
        stream::iter(messages.into_iter().map(Ok))
    }

    fn peer(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    #[test]
    fn traffic_before_an_answer_is_skipped() {
        let answer = vec![RESOLVE, 4];
        let mut stray: Vec<Message> = [DATAGRAM, PEER, SIGNAL]
            .map(|kind| Message::Bytes(vec![kind]))
            .into();
        stray.push(Message::Bytes(answer.clone()));
        let answered = expect(&mut messages(stray), RESOLVE).now_or_never();
        assert_eq!(answered, Some(Some(answer)));

        let error = vec![Message::Bytes(vec![0x7f]), Message::Bytes(vec![RESOLVE])];
        let answered = expect(&mut messages(error), RESOLVE).now_or_never();
        assert_eq!(answered, Some(None));
    }

    #[test]
    fn reading_stops_without_another_message() {
        let held = Rc::new(());
        let in_stream = held.clone();
        let quiet = messages(vec![Message::Bytes(vec![1])])
            .chain(stream::pending())
            .inspect(move |_| {
                let _ = &in_stream;
            });
        let (reports, incoming) = async_channel::unbounded();
        let (reading, stop) = async_channel::bounded(1);
        let mut task = Box::pin(read_messages(quiet, stop, reports, |data| data));

        assert_eq!(task.as_mut().now_or_never(), None);
        assert_eq!(incoming.try_recv(), Ok(Some(vec![1])));
        drop(reading);
        assert_eq!(task.as_mut().now_or_never(), Some(()));
        drop(task);
        assert_eq!(Rc::strong_count(&held), 1);
    }

    #[test]
    fn the_end_of_the_messages_is_reported() {
        let (reports, incoming) = async_channel::unbounded();
        let (_reading, stop) = async_channel::bounded(1);
        let task = read_messages(messages(vec![]), stop, reports, |data| data);
        assert_eq!(task.now_or_never(), Some(()));
        assert_eq!(incoming.try_recv(), Ok(None));
    }

    #[test]
    fn early_signals_are_kept_for_a_while() {
        let start = Instant::now();
        let mut early = EarlySignals::new(EARLY_SIGNAL_EXPIRY);
        for port in 0..MAX_EARLY_SIGNALS as u16 {
            early.keep(peer(port), "first".to_string(), start);
        }
        let late = peer(MAX_EARLY_SIGNALS as u16);
        early.keep(late, "no room".to_string(), start);
        let before = start + EARLY_SIGNAL_EXPIRY - Duration::from_millis(1);
        assert_eq!(early.take(peer(0), before), ["first"]);
        assert!(early.take(late, before).is_empty());

        let after = start + EARLY_SIGNAL_EXPIRY;
        assert!(early.take(peer(1), after).is_empty());
        for port in 0..MAX_EARLY_SIGNALS as u16 {
            early.keep(peer(port), "second".to_string(), after);
        }
        assert_eq!(early.take(peer(2), after), ["second"]);
    }

    #[test]
    fn both_ends_of_a_link_meet_however_far_apart_they_are_announced() {
        const ANNOUNCED_EVERY: u64 = 60;
        const SETUP: Duration = Duration::from_secs(5);
        let start = Instant::now();
        let offering = peer(1);

        for (offers_at, answers_at) in
            (0..ANNOUNCED_EVERY).flat_map(|offset| [(0, offset), (offset, 0)])
        {
            // The link of each end, and the number of the offer it is for.
            let mut offered: Option<(LinkProgress, String)> = None;
            let mut answered: Option<LinkProgress> = None;
            let mut offers = Offers::new();
            let met = (0..3 * ANNOUNCED_EVERY).find(|&second| {
                let now = start + Duration::from_secs(second);
                let is_over = |link: &LinkProgress| link.deadline().is_some_and(|at| at <= now);
                offered.take_if(|(link, _)| is_over(link));
                answered.take_if(|link| is_over(link));

                let mut begins = None;
                if second % ANNOUNCED_EVERY == offers_at && offered.is_none() {
                    let offer = second.to_string();
                    offered = Some((LinkProgress::new(0, now), offer.clone()));
                    if answered.is_none() {
                        begins = offers
                            .signaled(offering.port(), offer, now)
                            .map(|(_, signals)| signals);
                    }
                }
                if second % ANNOUNCED_EVERY == answers_at && answered.is_none() && begins.is_none()
                {
                    begins = offers.announced(offering, now);
                }
                let Some(signals) = begins else {
                    return false;
                };
                answered = Some(LinkProgress::new(0, now));
                offered.as_ref().is_some_and(|(link, offer)| {
                    signals == [offer.as_str()]
                        && link.deadline().is_some_and(|at| at >= now + SETUP)
                })
            });
            assert!(met.is_some(), "{offers_at} {answers_at}");
            if Duration::from_secs(answers_at) + SETUP <= OPEN_TIMEOUT {
                assert_eq!(met, Some(offers_at.max(answers_at)));
            }
        }
    }

    #[test]
    fn long_data_is_split() {
        let data: Vec<u8> = (0..200_000).map(|i| (i % 251) as u8).collect();
        let messages: Vec<Vec<u8>> = data_messages(7, &data).collect();
        assert_eq!(messages.len(), 4);
        let mut joined = vec![];
        for message in &messages {
            assert!(message.len() <= MAX_MESSAGE);
            assert_eq!(message[..5], [DATA, 0, 0, 0, 7]);
            joined.extend_from_slice(&message[5..]);
        }
        assert_eq!(joined, data);
    }

    #[test]
    fn connections_are_closed_with_the_proxy() {
        let socket = SocketHandle::default();
        let mut connections = HashMap::from([
            (
                1,
                Connection {
                    socket: Some(socket),
                    ..Default::default()
                },
            ),
            (2, Connection::default()),
        ]);
        let (sender, actions) = async_channel::unbounded();
        close_connections(&mut connections, &sender);
        assert!(matches!(
            actions.try_recv(),
            Ok(SocketAction::Close(closed)) if closed == socket
        ));
        assert!(actions.is_empty());
        // The other one is closed once it has a handle.
        assert_eq!(connections.keys().collect::<Vec<_>>(), [&2]);
        assert!(connections[&2].closed);
    }
}
