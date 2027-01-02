//! Datagram and listening sockets through a WebSocket proxy, for the sockets
//! a browser does not have.
//!
//! The messages are those of the proxy in `tools/net-proxy`: every WebSocket
//! message is binary and starts with a type byte, and an address is a length
//! byte (4 or 16), the address, and the port in big-endian.

use async_channel::{Receiver, Sender};
use futures_util::future::{Either, select};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, Stream, StreamExt};
use gloo_net::websocket::{Message, futures::WebSocket};
use ruffle_core::backend::navigator::{AcceptedSocket, DatagramEvent};
use ruffle_core::socket::{DatagramHandle, ServerHandle, SocketAction, SocketHandle};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::pin;
use wasm_bindgen_futures::spawn_local;

const BIND: u8 = 0x01;
const RESOLVE: u8 = 0x02;
const DATAGRAM: u8 = 0x03;
const LISTEN: u8 = 0x04;
const ACCEPTED: u8 = 0x05;
const DATA: u8 = 0x06;
const CLOSED: u8 = 0x07;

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
                Some(&DATAGRAM) => {}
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

/// What the tasks of a datagram socket report to its loop.
enum DatagramReport {
    /// A message from the proxy, or `None` once it closed the WebSocket.
    FromProxy(Option<Vec<u8>>),
    /// A datagram the movie sends, or `None` once it closed the socket.
    FromMovie(Option<(SocketAddr, Vec<u8>)>),
}

/// Forwards datagrams between the proxy and the player until either one
/// stops. `deliver` returns `false` once the player stopped listening.
async fn forward_datagrams(
    mut ws_write: WsWrite,
    ws_read: WsRead,
    outgoing: Receiver<(SocketAddr, Vec<u8>)>,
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
    let from_movie = reports;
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

    while let Ok(report) = incoming_reports.recv().await {
        let to_proxy = match report {
            DatagramReport::FromProxy(None) | DatagramReport::FromMovie(None) => break,
            DatagramReport::FromMovie(Some((to, payload))) => datagram_message(to, &payload),
            DatagramReport::FromProxy(Some(data)) => {
                if let Some((&DATAGRAM, rest)) = data.split_first()
                    && let Some((from, payload)) = take_address(rest)
                    && !deliver(from, payload.to_vec())
                {
                    break;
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

/// Opens a datagram socket for communicating with `host`, as
/// [ruffle_core::backend::navigator::NavigatorBackend::open_datagram_socket]
/// does.
pub async fn open_datagram_socket(
    url: String,
    host: String,
    port: u16,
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
    forward_datagrams(ws_write, ws_read, outgoing, |from, data| {
        events
            .try_send(DatagramEvent::Received { from, data })
            .is_ok()
    })
    .await;
}

/// Binds a datagram socket, as
/// [ruffle_core::backend::navigator::NavigatorBackend::bind_datagram_socket]
/// does when binding asynchronously.
pub async fn bind_datagram_socket(
    url: String,
    address: SocketAddr,
    handle: DatagramHandle,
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
    forward_datagrams(ws_write, ws_read, outgoing, |from, data| {
        sender
            .try_send(SocketAction::Datagram(handle, from, data))
            .is_ok()
    })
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
    use std::convert::Infallible;
    use std::rc::Rc;

    fn messages(messages: Vec<Message>) -> impl Stream<Item = Result<Message, Infallible>> + Unpin {
        stream::iter(messages.into_iter().map(Ok))
    }

    #[test]
    fn traffic_before_an_answer_is_skipped() {
        let answer = vec![RESOLVE, 4];
        let stray = vec![
            Message::Bytes(vec![DATAGRAM]),
            Message::Bytes(answer.clone()),
        ];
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
