use futures::{SinkExt, StreamExt};
use ruffle_net_proxy::protocol::{
    ACCEPTED, BIND, CLOSED, DATA, DATAGRAM, ERROR, LISTEN, PEER, RESOLVE, SIGNAL, put_address,
    take_address,
};
use ruffle_net_proxy::{Config, is_public, serve};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

type Client = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn start(config: Config) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, Arc::new(config)));
    address
}

/// A proxy for tests, which all happen on this machine.
fn local() -> Config {
    Config {
        allow_private: true,
        bind_address: Some(IpAddr::from([127, 0, 0, 1])),
        ..Default::default()
    }
}

async fn next_binary(client: &mut Client) -> Vec<u8> {
    loop {
        if let Message::Binary(data) = client.next().await.unwrap().unwrap() {
            return data.to_vec();
        }
    }
}

async fn send(client: &mut Client, data: Vec<u8>) {
    client.send(Message::Binary(data.into())).await.unwrap();
}

/// Opens a datagram socket bound to any local port and returns its address.
async fn bind(client: &mut Client) -> SocketAddr {
    let mut bind = vec![BIND];
    put_address(&mut bind, "127.0.0.1:0".parse().unwrap());
    send(client, bind).await;
    let bound = next_binary(client).await;
    assert_eq!(bound[0], BIND);
    let (address, reachable) = take_address(&bound[1..]).unwrap();
    assert_eq!(take_address(reachable), Some((address, &[][..])));
    address
}

#[tokio::test]
async fn datagrams_go_both_ways() {
    let proxy = start(Config {
        allow_udp: true,
        ..local()
    })
    .await;
    let (mut client, _) = connect_async(format!("ws://{proxy}/udp")).await.unwrap();
    let bound = bind(&mut client).await;

    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_address = peer.local_addr().unwrap();

    let mut datagram = vec![DATAGRAM];
    put_address(&mut datagram, peer_address);
    datagram.extend_from_slice(b"to the peer");
    send(&mut client, datagram).await;
    let mut buffer = [0; 64];
    let (len, from) = peer.recv_from(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..len], b"to the peer");
    assert_eq!(from, bound);

    peer.send_to(b"to the client", bound).await.unwrap();
    let received = next_binary(&mut client).await;
    assert_eq!(received[0], DATAGRAM);
    let (from, payload) = take_address(&received[1..]).unwrap();
    assert_eq!(from, peer_address);
    assert_eq!(payload, b"to the client");
}

#[tokio::test]
async fn two_clients_reach_each_other() {
    let proxy = start(Config {
        allow_udp: true,
        ..local()
    })
    .await;
    let (mut a, _) = connect_async(format!("ws://{proxy}/udp")).await.unwrap();
    let (mut b, _) = connect_async(format!("ws://{proxy}/udp")).await.unwrap();
    let a_address = bind(&mut a).await;
    let b_address = bind(&mut b).await;

    let mut datagram = vec![DATAGRAM];
    put_address(&mut datagram, b_address);
    datagram.extend_from_slice(b"hello");
    send(&mut a, datagram).await;

    let received = next_binary(&mut b).await;
    assert_eq!(received[0], DATAGRAM);
    let (from, payload) = take_address(&received[1..]).unwrap();
    assert_eq!(from, a_address);
    assert_eq!(payload, b"hello");
}

#[tokio::test]
async fn peers_are_introduced_when_allowed() {
    let proxy = start(Config {
        allow_udp: true,
        peer_links: true,
        ..local()
    })
    .await;
    let (mut a, _) = connect_async(format!("ws://{proxy}/udp")).await.unwrap();
    let (mut b, _) = connect_async(format!("ws://{proxy}/udp")).await.unwrap();
    let a_address = bind(&mut a).await;
    let b_address = bind(&mut b).await;

    // Before a has sent b anything, b cannot signal a: this is dropped.
    let mut signal = vec![SIGNAL];
    signal.extend_from_slice(&a_address.port().to_be_bytes());
    signal.extend_from_slice(b"too early");
    send(&mut b, signal).await;

    let mut datagram = vec![DATAGRAM];
    put_address(&mut datagram, b_address);
    datagram.extend_from_slice(b"hello");
    send(&mut a, datagram).await;

    // The proxy says that the datagram comes from one of its own sockets,
    // and which of the two is to make the offer for a direct link.
    let peer = next_binary(&mut b).await;
    assert_eq!(peer[0], PEER);
    let (from, role) = take_address(&peer[1..]).unwrap();
    assert_eq!(from, a_address);
    assert_eq!(role, [u8::from(b_address.port() < a_address.port())]);
    assert_eq!(next_binary(&mut b).await[0], DATAGRAM);

    // Signaling goes to the socket with the port it names, and arrives with
    // the port of the socket it came from.
    let mut signal = vec![SIGNAL];
    signal.extend_from_slice(&a_address.port().to_be_bytes());
    signal.extend_from_slice(b"an offer");
    send(&mut b, signal).await;
    let received = next_binary(&mut a).await;
    assert_eq!(received[0], SIGNAL);
    assert_eq!(received[1..3], b_address.port().to_be_bytes());
    assert_eq!(&received[3..], b"an offer");
}

#[tokio::test]
async fn peers_are_introduced_again_after_a_minute() {
    let proxy = start(Config {
        allow_udp: true,
        peer_links: true,
        ..local()
    })
    .await;
    let (mut a, _) = connect_async(format!("ws://{proxy}/udp")).await.unwrap();
    let (mut b, _) = connect_async(format!("ws://{proxy}/udp")).await.unwrap();
    bind(&mut a).await;
    let b_address = bind(&mut b).await;

    tokio::time::pause();
    for (seconds, introduced) in [(0, true), (0, false), (59, false), (1, true), (59, false)] {
        tokio::time::advance(Duration::from_secs(seconds)).await;
        let mut datagram = vec![DATAGRAM];
        put_address(&mut datagram, b_address);
        send(&mut a, datagram).await;
        if introduced {
            assert_eq!(next_binary(&mut b).await[0], PEER);
        }
        assert_eq!(next_binary(&mut b).await[0], DATAGRAM);
    }
}

/// Asks the proxy to resolve a name, which it answers after everything sent
/// before it.
async fn resolve(client: &mut Client, host: &str, port: u16) -> Option<SocketAddr> {
    let mut resolve = vec![RESOLVE];
    resolve.extend_from_slice(&port.to_be_bytes());
    resolve.extend_from_slice(host.as_bytes());
    send(client, resolve).await;
    let answer = next_binary(client).await;
    assert_eq!(answer[0], RESOLVE);
    take_address(&answer[1..]).map(|(address, _)| address)
}

#[tokio::test]
async fn private_addresses_are_not_reached() {
    let proxy = start(Config {
        allow_udp: true,
        allow_private: false,
        ..local()
    })
    .await;
    let (mut client, _) = connect_async(format!("ws://{proxy}/udp")).await.unwrap();
    bind(&mut client).await;

    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut datagram = vec![DATAGRAM];
    put_address(&mut datagram, peer.local_addr().unwrap());
    datagram.extend_from_slice(b"to a private address");
    send(&mut client, datagram).await;
    // Names that resolve to private addresses resolve to nothing.
    assert_eq!(resolve(&mut client, "localhost", 1935).await, None);
    let mut buffer = [0; 64];
    assert!(peer.try_recv_from(&mut buffer).is_err());

    for ip in [
        "127.0.0.1",
        "10.0.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "fd00::1",
        "fe80::1",
        "::ffff:10.0.0.1",
        "fec0::2",
        "2002:a00:1::",
    ] {
        assert!(!is_public(ip.parse().unwrap()), "{ip}");
    }
    for ip in [
        "1.1.1.1",
        "198.255.90.146",
        "2606:4700::1111",
        "2002:101:101::",
    ] {
        assert!(is_public(ip.parse().unwrap()), "{ip}");
    }
}

#[tokio::test]
async fn only_proxy_sockets_are_reached_on_the_own_address() {
    let proxy = start(Config {
        allow_udp: true,
        allow_private: false,
        advertise: vec![IpAddr::from([1, 1, 1, 1])],
        ..local()
    })
    .await;
    let (mut client, _) = connect_async(format!("ws://{proxy}/udp")).await.unwrap();
    let (mut other, _) = connect_async(format!("ws://{proxy}/udp")).await.unwrap();
    let mut bind = vec![BIND];
    put_address(&mut bind, "127.0.0.1:0".parse().unwrap());
    send(&mut client, bind.clone()).await;
    next_binary(&mut client).await;
    send(&mut other, bind).await;
    let bound = next_binary(&mut other).await;
    let port = take_address(&bound[1..]).unwrap().0.port();

    // An address only resolves if datagrams may be sent to it.
    for (host, port, allowed) in [
        ("1.1.1.1", 53, false),
        ("1.1.1.1", port, true),
        ("1.0.0.1", 53, true),
    ] {
        let resolved = resolve(&mut client, host, port).await;
        assert_eq!(resolved.is_some(), allowed, "{host}:{port}");
    }
}

#[tokio::test]
async fn datagrams_over_the_rate_are_dropped() {
    let proxy = start(Config {
        allow_udp: true,
        datagram_rate: 100,
        ..local()
    })
    .await;
    let (mut client, _) = connect_async(format!("ws://{proxy}/udp")).await.unwrap();
    bind(&mut client).await;

    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for _ in 0..2 {
        let mut datagram = vec![DATAGRAM];
        put_address(&mut datagram, peer.local_addr().unwrap());
        datagram.extend_from_slice(b"ten bytes!");
        send(&mut client, datagram).await;
    }
    resolve(&mut client, "localhost", 1935).await;
    let mut buffer = [0; 64];
    assert_eq!(peer.recv_from(&mut buffer).await.unwrap().0, 10);
    assert!(peer.try_recv_from(&mut buffer).is_err());
}

#[tokio::test]
async fn only_allowed_ports_are_bound() {
    let proxy = start(Config {
        allow_udp: true,
        ports: 40000..=40999,
        ..local()
    })
    .await;
    let (mut client, _) = connect_async(format!("ws://{proxy}/udp")).await.unwrap();
    let address = bind(&mut client).await;
    assert!((40000..=40999).contains(&address.port()));

    let (mut client, _) = connect_async(format!("ws://{proxy}/udp")).await.unwrap();
    let mut bind = vec![BIND];
    put_address(&mut bind, "127.0.0.1:12345".parse().unwrap());
    send(&mut client, bind).await;
    assert_eq!(next_binary(&mut client).await[0], ERROR);
}

#[tokio::test]
async fn sockets_per_client_are_limited() {
    let proxy = start(Config {
        allow_udp: true,
        max_per_client: 1,
        ..local()
    })
    .await;
    let (first, _) = connect_async(format!("ws://{proxy}/udp")).await.unwrap();
    assert!(connect_async(format!("ws://{proxy}/udp")).await.is_err());
    drop(first);
    // The slot is given back once the first socket has closed.
    let mut tries = 0;
    while connect_async(format!("ws://{proxy}/udp")).await.is_err() {
        tries += 1;
        assert!(tries < 1000);
        tokio::task::yield_now().await;
    }
}

/// How long a test waits for what should happen at once. It is less than an
/// unfinished handshake may take.
const DEADLINE: Duration = Duration::from_secs(5);

#[tokio::test]
async fn unfinished_handshakes_are_limited_apart() {
    let proxy = start(Config {
        allow_udp: true,
        max_connections: 1,
        ..local()
    })
    .await;
    let mut silent = vec![];
    for _ in 0..31 {
        silent.push(TcpStream::connect(proxy).await.unwrap());
    }
    // They take none of the places for WebSockets.
    let _open = connect_async(format!("ws://{proxy}/udp")).await.unwrap();
    assert!(connect_async(format!("ws://{proxy}/udp")).await.is_err());

    // One address may only have so many.
    for _ in 0..2 {
        silent.push(TcpStream::connect(proxy).await.unwrap());
    }
    let last = silent.last_mut().unwrap();
    let read = timeout(DEADLINE, last.read(&mut [0])).await;
    assert!(matches!(read, Ok(Ok(0) | Err(_))));
}

#[tokio::test]
async fn handshakes_from_a_reverse_proxy_share_its_address() {
    let proxy = start(Config {
        allow_udp: true,
        client_address_header: Some("X-Forwarded-For".to_string()),
        ..local()
    })
    .await;
    let mut silent = vec![];
    for _ in 0..40 {
        silent.push(TcpStream::connect(proxy).await.unwrap());
    }
    let mut request = format!("ws://{proxy}/udp").into_client_request().unwrap();
    request
        .headers_mut()
        .insert("X-Forwarded-For", "1.2.3.4".parse().unwrap());
    connect_async(request).await.unwrap();
}

#[tokio::test]
async fn the_client_address_header_is_required_when_set() {
    let proxy = start(Config {
        allow_udp: true,
        client_address_header: Some("X-Forwarded-For".to_string()),
        max_per_client: 1,
        ..local()
    })
    .await;
    assert!(connect_async(format!("ws://{proxy}/udp")).await.is_err());

    let forwarded = |value: &str| {
        let mut request = format!("ws://{proxy}/udp").into_client_request().unwrap();
        request
            .headers_mut()
            .insert("X-Forwarded-For", value.parse().unwrap());
        request
    };
    // Only the last address counts, as it is the one the reverse proxy added.
    let _a = connect_async(forwarded("1.2.3.4, 5.6.7.8")).await.unwrap();
    let _b = connect_async(forwarded("5.6.7.8, 9.9.9.9")).await.unwrap();
    assert!(connect_async(forwarded("1.1.1.1, 9.9.9.9")).await.is_err());
    // That is also so when it added a line of its own.
    let mut two_lines = forwarded("1.1.1.1");
    two_lines
        .headers_mut()
        .append("X-Forwarded-For", "9.9.9.9".parse().unwrap());
    assert!(connect_async(two_lines).await.is_err());
}

#[tokio::test]
async fn host_names_are_resolved() {
    let proxy = start(Config {
        allow_udp: true,
        ..local()
    })
    .await;
    let (mut client, _) = connect_async(format!("ws://{proxy}/udp")).await.unwrap();
    bind(&mut client).await;

    let mut resolve = vec![RESOLVE];
    resolve.extend_from_slice(&1935u16.to_be_bytes());
    resolve.extend_from_slice(b"localhost");
    send(&mut client, resolve).await;
    let answer = next_binary(&mut client).await;
    assert_eq!(answer[0], RESOLVE);
    let (address, _) = take_address(&answer[1..]).unwrap();
    assert_eq!(address, "127.0.0.1:1935".parse().unwrap());

    let mut resolve = vec![RESOLVE];
    resolve.extend_from_slice(&1935u16.to_be_bytes());
    resolve.extend_from_slice(b"no-such-host.invalid");
    send(&mut client, resolve).await;
    assert_eq!(next_binary(&mut client).await, [RESOLVE]);
}

#[tokio::test]
async fn what_is_not_allowed_is_refused() {
    let proxy = start(Config {
        allow_udp: false,
        allow_listen: false,
        ..Default::default()
    })
    .await;

    // Datagram and listening sockets that are not allowed, TCP (which the
    // proxy does not do), and an unknown path.
    for path in [
        "udp",
        "listen",
        "tcp/127.0.0.1/10",
        "tls/example.com/443",
        "other",
    ] {
        assert!(connect_async(format!("ws://{proxy}/{path}")).await.is_err());
    }
}

#[tokio::test]
async fn an_allowed_origin_is_accepted() {
    let proxy = start(Config {
        allow_udp: true,
        origins: vec!["https://allowed.example".to_string()],
        ..local()
    })
    .await;
    let mut request = format!("ws://{proxy}/udp").into_client_request().unwrap();
    request
        .headers_mut()
        .insert("Origin", "https://allowed.example".parse().unwrap());
    let (mut client, _) = connect_async(request).await.unwrap();
    bind(&mut client).await;

    let mut request = format!("ws://{proxy}/udp").into_client_request().unwrap();
    request
        .headers_mut()
        .insert("Origin", "https://other.example".parse().unwrap());
    assert!(connect_async(request).await.is_err());
}

/// Opens a listening socket through a new proxy and returns its address.
async fn listen() -> (Client, SocketAddr) {
    let proxy = start(Config {
        allow_listen: true,
        ..local()
    })
    .await;
    let (mut client, _) = connect_async(format!("ws://{proxy}/listen")).await.unwrap();
    let mut bind = vec![BIND];
    put_address(&mut bind, "127.0.0.1:0".parse().unwrap());
    send(&mut client, bind).await;
    let bound = next_binary(&mut client).await;
    assert_eq!(bound[0], BIND);
    let (address, _) = take_address(&bound[1..]).unwrap();
    send(&mut client, vec![LISTEN]).await;
    (client, address)
}

/// A message of `kind` about the connection named by `id`.
fn about(kind: u8, id: &[u8], data: &[u8]) -> Message {
    Message::Binary([&[kind], id, data].concat().into())
}

#[tokio::test]
async fn a_slow_connection_gets_everything() {
    const PART: usize = 1024;
    const PARTS: usize = 16 * 1024;
    let (mut client, address) = listen().await;
    let mut stream = TcpStream::connect(address).await.unwrap();
    let id = next_binary(&mut client).await[1..5].to_vec();

    // The far end starts to read after this many parts were sent, which is
    // about as much as the proxy keeps.
    let (start, started) = oneshot::channel();
    let mut start = Some(start);
    let sending = async {
        for part in 0..PARTS {
            if part == 1800 {
                start.take().unwrap().send(()).unwrap();
            }
            let data = vec![part as u8; PART];
            client.send(about(DATA, &id, &data)).await.unwrap();
        }
        client.send(about(CLOSED, &id, &[])).await.unwrap();
    };
    let reading = async {
        started.await.unwrap();
        let mut received = vec![];
        stream.read_to_end(&mut received).await.unwrap();
        received
    };
    let (_, received) = tokio::join!(sending, reading);
    assert_eq!(received.len(), PARTS * PART);
    for (part, data) in received.chunks(PART).enumerate() {
        assert!(data.iter().all(|&byte| byte == part as u8), "part {part}");
    }
}

#[tokio::test]
async fn a_stuck_connection_does_not_keep_the_websocket_open() {
    const PART: usize = 1 << 19;
    const PARTS: usize = 6;
    let (mut client, address) = listen().await;
    let mut stuck = TcpStream::connect(address).await.unwrap();
    let stuck_id = next_binary(&mut client).await[1..5].to_vec();
    let mut other = TcpStream::connect(address).await.unwrap();
    let other_id = next_binary(&mut client).await[1..5].to_vec();

    let using = async {
        // This is more than the system takes for a connection that isn't read.
        for _ in 0..PARTS {
            let message = about(DATA, &stuck_id, &[7; PART]);
            client.send(message).await.unwrap();
        }
        // What is sent after it still arrives, and so does the Close.
        client.send(about(DATA, &other_id, b"hello")).await.unwrap();
        other.read_exact(&mut [0; 5]).await.unwrap();
        client.close(None).await.unwrap();
        while client.next().await.is_some() {}
        // The port is free again.
        TcpListener::bind(address).await.unwrap();

        // What the client sent before is still written.
        let mut received = vec![];
        stuck.read_to_end(&mut received).await.unwrap();
        assert_eq!(received.len(), PARTS * PART);
    };
    timeout(DEADLINE, using).await.unwrap();
}

#[tokio::test]
async fn a_stuck_connection_only_blocks_the_others_for_a_while() {
    let (mut client, address) = listen().await;
    let _stuck = TcpStream::connect(address).await.unwrap();
    let stuck_id = next_binary(&mut client).await[1..5].to_vec();
    let mut other = TcpStream::connect(address).await.unwrap();
    let other_id = next_binary(&mut client).await[1..5].to_vec();

    // From here on, time passes at once when nothing else can happen.
    tokio::time::pause();
    let start = tokio::time::Instant::now();
    let (mut to_proxy, mut from_proxy) = client.split();
    let sending = async {
        let data = vec![0; 1 << 19];
        for _ in 0..64 {
            let message = about(DATA, &stuck_id, &data);
            to_proxy.send(message).await.unwrap();
        }
        // The proxy doesn't keep all of that, so sending it takes until the
        // stuck connection is closed.
        assert!(start.elapsed() >= Duration::from_secs(60));
        let message = about(DATA, &other_id, b"hello");
        to_proxy.send(message).await.unwrap();
    };
    let mut buffer = [0; 5];
    let (_, read, closed) = tokio::join!(sending, other.read_exact(&mut buffer), from_proxy.next());
    read.unwrap();
    assert_eq!(&buffer, b"hello");
    assert_eq!(closed.unwrap().unwrap(), about(CLOSED, &stuck_id, &[]));
}

#[tokio::test]
async fn accepted_connections_are_limited() {
    let (mut client, address) = listen().await;
    let mut streams = vec![];
    for _ in 0..64 {
        streams.push(TcpStream::connect(address).await.unwrap());
        assert_eq!(next_binary(&mut client).await[0], ACCEPTED);
    }
    let mut refused = TcpStream::connect(address).await.unwrap();
    let read = timeout(DEADLINE, refused.read(&mut [0])).await;
    assert!(matches!(read, Ok(Ok(0) | Err(_))));
}

#[tokio::test]
async fn a_listening_socket_accepts_connections() {
    let (mut client, address) = listen().await;
    let mut stream = TcpStream::connect(address).await.unwrap();
    let accepted = next_binary(&mut client).await;
    assert_eq!(accepted[0], ACCEPTED);
    let id = accepted[1..5].to_vec();
    let (local, rest) = take_address(&accepted[5..]).unwrap();
    let (remote, _) = take_address(rest).unwrap();
    assert_eq!(local, address);
    assert_eq!(remote, stream.local_addr().unwrap());

    stream.write_all(b"from the connection").await.unwrap();
    let data = next_binary(&mut client).await;
    assert_eq!(data[0], DATA);
    assert_eq!(data[1..5], id);
    assert_eq!(&data[5..], b"from the connection");

    let mut reply = vec![DATA];
    reply.extend_from_slice(&id);
    reply.extend_from_slice(b"from the listener");
    send(&mut client, reply).await;
    let mut buffer = [0; 64];
    let len = stream.read(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..len], b"from the listener");

    // Closing either end is reported to the other.
    drop(stream);
    let closed = next_binary(&mut client).await;
    assert_eq!(closed[0], CLOSED);
    assert_eq!(closed[1..5], id);

    let mut stream = TcpStream::connect(address).await.unwrap();
    let accepted = next_binary(&mut client).await;
    let mut close = vec![CLOSED];
    close.extend_from_slice(&accepted[1..5]);
    send(&mut client, close).await;
    assert_eq!(stream.read(&mut buffer).await.unwrap(), 0);
}
