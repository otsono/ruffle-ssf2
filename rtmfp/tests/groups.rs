//! Connections joining a group through a server, entirely in memory.
//!
//! The server here is a minimal one written for these tests: it accepts
//! connections, tells one member of a group about each new member, and
//! redirects a peer lookup to the address of that peer.

use ruffle_rtmfp::amf0::{self, Value};
use ruffle_rtmfp::connection::CONNECTION_FLOW;
use ruffle_rtmfp::crypto::{self, DEFAULT_KEY, DhKey};
use ruffle_rtmfp::session::{FlowMessage, Session, SessionConfig};
use ruffle_rtmfp::util::{Reader, put_chunk, put_u16, put_u32, put_vlu, put_vlu_bytes};
use ruffle_rtmfp::{Config, Connection, Event, GroupId, Millis, Random};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;

const GROUP_FLOW: &[u8] = b"\x00GC";
const SPECIFIER: &str = "G:027f0201010103010c050e74657374011b00";

/// A deterministic source of bytes, different for each seed.
fn random(seed: u64) -> Random {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    Box::new(move |bytes: &mut [u8]| {
        for byte in bytes {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = (state >> 24) as u8;
        }
        Ok(())
    })
}

/// The info of an answer to `connect`, in AMF0.
fn info(object_encoding: Option<f64>) -> Vec<u8> {
    let mut properties = vec![(
        "code".to_string(),
        Value::String("NetConnection.Connect.Success".to_string()),
    )];
    if let Some(object_encoding) = object_encoding {
        properties.push(("objectEncoding".to_string(), Value::Number(object_encoding)));
    }
    let mut info = vec![];
    amf0::write(&mut info, &Value::Object(properties));
    info
}

struct Member {
    session: u32,
    group: Vec<u8>,
    /// The flow the member joined the group on.
    flow: u64,
}

struct Server {
    address: SocketAddr,
    random: Random,
    sessions: HashMap<u32, Session>,
    /// The address of each connected peer.
    peers: HashMap<[u8; 32], SocketAddr>,
    members: Vec<Member>,
    /// The commands received, as whole messages.
    commands: Vec<Vec<u8>>,
    /// The answer to `connect`: its name, and its info in AMF0.
    answer: (&'static str, Vec<u8>),
    /// Another answer, sent right after it.
    second_answer: Option<(&'static str, Vec<u8>)>,
    out: VecDeque<(SocketAddr, Vec<u8>)>,
}

impl Server {
    fn new(address: SocketAddr) -> Self {
        Self {
            address,
            random: random(1),
            sessions: HashMap::new(),
            peers: HashMap::new(),
            members: vec![],
            commands: vec![],
            answer: ("_result", info(Some(3.0))),
            second_answer: None,
            out: VecDeque::new(),
        }
    }

    fn random_bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut bytes = [0; N];
        (self.random)(&mut bytes).unwrap();
        bytes
    }

    fn send_startup(&mut self, to: SocketAddr, session_id: u32, kind: u8, payload: &[u8]) {
        let mut packet = vec![0x0b];
        put_u16(&mut packet, 0);
        put_chunk(&mut packet, kind, payload);
        self.out
            .push_back((to, crypto::seal(&DEFAULT_KEY, session_id, &packet)));
    }

    fn handle_datagram(&mut self, from: SocketAddr, datagram: &[u8], now: Millis) {
        let session_id = crypto::session_id(datagram).unwrap();
        if let Some(session) = self.sessions.get_mut(&session_id) {
            let packet = session.open(datagram).unwrap();
            let received = session.receive(&packet, from, now).unwrap();
            self.members.retain(|member| {
                !(member.session == session_id && received.finished_flows.contains(&member.flow))
            });
            for message in received.messages {
                self.message(session_id, message);
            }
            return;
        }

        let packet = crypto::open(&DEFAULT_KEY, datagram).unwrap();
        let mut reader = Reader::new(&packet);
        reader.bytes(3).unwrap();
        let kind = reader.u8().unwrap();
        let len = reader.u16().unwrap();
        let mut payload = Reader::new(reader.bytes(usize::from(len)).unwrap());
        match kind {
            0x30 => {
                let mut discriminator = Reader::new(payload.vlu_bytes().unwrap());
                let tag = payload.bytes(16).unwrap();
                let mut option = Reader::new(discriminator.vlu_bytes().unwrap());
                if option.vlu() == Some(0x0f) {
                    // A lookup of a peer: redirect it to the peer's address.
                    let peer_id: [u8; 32] = option.rest().try_into().unwrap();
                    if let Some(SocketAddr::V4(address)) = self.peers.get(&peer_id).copied() {
                        let mut redirect = vec![];
                        put_vlu_bytes(&mut redirect, tag);
                        redirect.push(0x02);
                        redirect.extend_from_slice(&address.ip().octets());
                        put_u16(&mut redirect, address.port());
                        self.send_startup(from, 0, 0x71, &redirect);
                    }
                } else {
                    // A hello for the server: answer with a cookie and a
                    // certificate that holds no key.
                    let cookie = self.random_bytes::<64>();
                    let mut answer = vec![];
                    put_vlu_bytes(&mut answer, tag);
                    put_vlu_bytes(&mut answer, &cookie);
                    answer.extend_from_slice(&[0x01, 0x0a]);
                    self.send_startup(from, 0, 0x70, &answer);
                }
            }
            0x38 => {
                let far_id = payload.u32().unwrap();
                let _cookie = payload.vlu_bytes().unwrap();
                let far_certificate = payload.vlu_bytes().unwrap();
                let far_component = payload.vlu_bytes().unwrap();
                // The certificate is one option: a group number and a key.
                let far_key = &far_certificate[far_certificate.len() - 128..];
                let peer_id = crypto::sha256(far_certificate);

                // The server's key only lasts for this session, so it is
                // sent in the keying component.
                let key = DhKey::new(&self.random_bytes::<128>());
                let mut component = vec![];
                put_vlu(&mut component, key.public.len() as u64 + 2);
                component.extend_from_slice(&[0x0d, 0x02]);
                component.extend_from_slice(&key.public);
                component.extend_from_slice(&[0x41, 0x0e]);
                component.extend_from_slice(&self.random_bytes::<64>());

                let secret = key.shared_secret(far_key).unwrap();
                let (encrypt, decrypt) = crypto::session_keys(&secret, &component, far_component);
                let near_id = u32::from_be_bytes(self.random_bytes()) | 1;
                let session = Session::new(
                    SessionConfig {
                        near_id,
                        far_id,
                        address: from,
                        encrypt,
                        decrypt,
                        responder: true,
                        peer_id: Some(peer_id),
                        near_nonce: crypto::hmac_sha256(&secret, &component),
                        far_nonce: crypto::hmac_sha256(&secret, far_component),
                    },
                    now,
                );
                self.sessions.insert(near_id, session);
                self.peers.insert(peer_id, from);

                let mut answer = vec![];
                put_u32(&mut answer, near_id);
                put_vlu_bytes(&mut answer, &component);
                answer.push(b'X');
                self.send_startup(from, far_id, 0x78, &answer);
            }
            _ => panic!("unexpected startup chunk {kind:02x}"),
        }
    }

    fn message(&mut self, session_id: u32, message: FlowMessage) {
        if *message.signature == *CONNECTION_FLOW {
            self.commands.push(message.data.clone());
            let values = amf0::read_all(&message.data[5..]);
            if values[0].as_str() == Some("connect") {
                let session = self.sessions.get_mut(&session_id).unwrap();
                let flow = session.open_flow(CONNECTION_FLOW, Some(message.flow));
                for (name, info) in [&self.answer].into_iter().chain(&self.second_answer) {
                    let mut result = vec![0x14, 0, 0, 0, 0];
                    amf0::write(&mut result, &Value::String(name.to_string()));
                    amf0::write(&mut result, &Value::Number(1.0));
                    amf0::write(&mut result, &Value::Null);
                    result.extend_from_slice(info);
                    session.send(flow, &result);
                }
            }
        } else if *message.signature == *GROUP_FLOW {
            assert_eq!(message.data[..3], [0x01, 0x21, 0x15]);
            let group = message.data[3..].to_vec();
            let peer_id = self.sessions[&session_id].peer_id.unwrap();

            // Only one member is told about the new one. The others find it
            // through the reports of their neighbors.
            if let Some(member) = self.members.iter().find(|member| member.group == group) {
                let mut notice = vec![0x0b];
                notice.extend_from_slice(&peer_id);
                let session = self.sessions.get_mut(&member.session).unwrap();
                let flow = session.open_flow(GROUP_FLOW, Some(member.flow));
                session.send(flow, &notice);
            }
            self.members.push(Member {
                session: session_id,
                group,
                flow: message.flow,
            });
        }
    }

    fn handle_timeout(&mut self, now: Millis) {
        for session in self.sessions.values_mut() {
            session.transmit(now, &mut self.out);
        }
    }
}

/// A server and some connections, with the datagrams between them.
struct Network {
    now: Millis,
    server: Server,
    clients: Vec<(SocketAddr, Connection)>,
    events: Vec<Vec<Event>>,
    impairment: Option<Impairment>,
    /// Datagrams on their way: when they arrive, from, to, and the bytes.
    in_flight: Vec<(Millis, SocketAddr, SocketAddr, Vec<u8>)>,
}

/// What a bad network does to each datagram, decided by a seeded generator.
struct Impairment {
    /// Chances out of 100 that a datagram is lost, and that it arrives twice.
    lost: u64,
    duplicated: u64,
    /// The most a datagram is held back, so that later ones can overtake it.
    max_delay: Millis,
    state: u64,
}

impl Impairment {
    fn new(seed: u64, lost: u64, duplicated: u64, max_delay: Millis) -> Self {
        Self {
            lost,
            duplicated,
            max_delay,
            state: seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1,
        }
    }

    fn next(&mut self, below: u64) -> u64 {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        self.state % below
    }

    /// When each copy of a datagram sent at `now` arrives: none if it is lost.
    fn arrivals(&mut self, now: Millis) -> Vec<Millis> {
        if self.next(100) < self.lost {
            return vec![];
        }
        let copies = if self.next(100) < self.duplicated {
            2
        } else {
            1
        };
        (0..copies)
            .map(|_| now + self.next(self.max_delay + 1))
            .collect()
    }
}

impl Network {
    fn new() -> Self {
        Self {
            now: 0,
            server: Server::new("10.0.0.1:1935".parse().unwrap()),
            clients: vec![],
            events: vec![],
            impairment: None,
            in_flight: vec![],
        }
    }

    /// A network that loses, duplicates and reorders datagrams.
    fn impaired(impairment: Impairment) -> Self {
        Self {
            impairment: Some(impairment),
            ..Self::new()
        }
    }

    /// Adds a connection and returns its index.
    fn connect(&mut self) -> usize {
        self.connect_with(Config {
            url: "rtmfp://10.0.0.1/app".to_string(),
            app: "app".to_string(),
            swf_url: String::new(),
            page_url: String::new(),
            flash_version: "WIN 32,0,0,465".to_string(),
            object_encoding: 3,
            arguments: vec![],
            local_addresses: vec![],
        })
    }

    /// Adds a connection made with `config`, but for its local address.
    fn connect_with(&mut self, mut config: Config) -> usize {
        let index = self.clients.len();
        let address: SocketAddr = format!("10.0.1.{}:50000", index + 1).parse().unwrap();
        config.local_addresses = vec![address];
        let seed = index as u64 + 2;
        let connection =
            Connection::new(config, self.server.address, random(seed), self.now).unwrap();
        self.clients.push((address, connection));
        self.events.push(vec![]);
        index
    }

    /// Sends every queued datagram, delivers the ones due by now, then lets
    /// 10 ms pass.
    fn step(&mut self) {
        let mut sent: Vec<(SocketAddr, SocketAddr, Vec<u8>)> = vec![];
        while let Some((to, datagram)) = self.server.out.pop_front() {
            sent.push((self.server.address, to, datagram));
        }
        for (address, connection) in &mut self.clients {
            while let Some((to, datagram)) = connection.poll_transmit() {
                sent.push((*address, to, datagram));
            }
        }
        for (from, to, datagram) in sent {
            let arrivals = match &mut self.impairment {
                Some(impairment) => impairment.arrivals(self.now),
                None => vec![self.now],
            };
            for arrival in arrivals {
                self.in_flight.push((arrival, from, to, datagram.clone()));
            }
        }
        // Stable, so datagrams due at the same moment keep the order they were sent in.
        self.in_flight.sort_by_key(|(arrival, ..)| *arrival);
        let due = self
            .in_flight
            .partition_point(|(arrival, ..)| *arrival <= self.now);
        let datagrams: Vec<_> = self.in_flight.drain(..due).collect();
        for (_, from, to, datagram) in datagrams {
            if to == self.server.address {
                self.server.handle_datagram(from, &datagram, self.now);
            } else if let Some((_, connection)) =
                self.clients.iter_mut().find(|(address, _)| *address == to)
            {
                connection.handle_datagram(from, &datagram, self.now);
            }
        }

        self.now += 10;
        self.server.handle_timeout(self.now);
        for (index, (_, connection)) in self.clients.iter_mut().enumerate() {
            connection.handle_timeout(self.now);
            while let Some(event) = connection.poll_event() {
                self.events[index].push(event);
            }
        }
    }

    /// Steps until `done` holds, for up to 5 seconds.
    fn run_until(&mut self, done: impl Fn(&Self) -> bool) {
        self.run_within(5_000, done);
    }

    /// Steps until `done` holds, for up to `limit` milliseconds.
    fn run_within(&mut self, limit: Millis, done: impl Fn(&Self) -> bool) {
        for _ in 0..limit / 10 {
            if done(self) {
                return;
            }
            self.step();
        }
        panic!("the network did not get there: {:?}", self.events);
    }

    fn client(&mut self, index: usize) -> &mut Connection {
        &mut self.clients[index].1
    }

    fn peer_id(&self, index: usize) -> [u8; 32] {
        self.clients[index].1.peer_id()
    }

    fn join(&mut self, index: usize) -> GroupId {
        let now = self.now;
        self.client(index).join_group(SPECIFIER, now).unwrap()
    }

    /// Whether every connection has as many neighbors as there are others.
    fn all_neighbors(&self, group: GroupId) -> bool {
        self.clients
            .iter()
            .all(|(_, connection)| connection.neighbor_count(group) == self.clients.len() - 1)
    }
}

#[test]
fn a_connection_is_accepted() {
    let mut network = Network::new();
    let a = network.connect();
    network.run_until(|network| network.clients[a].1.is_connected());

    let Event::Connected { info: Some(info) } = &network.events[a][0] else {
        panic!("not connected: {:?}", network.events[a]);
    };
    let code = info.get("code").and_then(Value::as_str);
    assert_eq!(code, Some("NetConnection.Connect.Success"));
    assert!(network.clients[a].1.far_id().is_some());
}

#[test]
fn two_members_become_neighbors_and_exchange_messages() {
    let mut network = Network::new();
    let a = network.connect();
    let b = network.connect();
    network.run_until(|network| network.clients.iter().all(|(_, c)| c.is_connected()));

    let group = network.join(a);
    assert_eq!(network.join(b), group);
    network.run_until(|network| network.all_neighbors(group));

    let connected = |peer_id| Event::NeighborConnected { group, peer_id };
    assert!(network.events[a].contains(&connected(network.peer_id(b))));
    assert!(network.events[b].contains(&connected(network.peer_id(a))));

    let now = network.now;
    let hello = b"\x02\x00\x05hello";
    assert_eq!(
        network.client(a).send_to_all_neighbors(group, hello, now),
        1
    );
    let reply = b"\x02\x00\x05reply";
    assert_eq!(
        network.client(b).send_to_all_neighbors(group, reply, now),
        1
    );

    let message = |from, data: &[u8]| Event::GroupMessage {
        group,
        from,
        data: data.to_vec(),
    };
    let expected_at_b = message(network.peer_id(a), hello);
    let expected_at_a = message(network.peer_id(b), reply);
    network.run_until(|network| {
        network.events[b].contains(&expected_at_b) && network.events[a].contains(&expected_at_a)
    });
}

#[test]
fn members_the_server_did_not_introduce_meet_through_reports() {
    let mut network = Network::new();
    let a = network.connect();
    let b = network.connect();
    let c = network.connect();
    network.run_until(|network| network.clients.iter().all(|(_, c)| c.is_connected()));

    // The server only tells the first member about each of the others, so
    // the second and third have to learn of each other from its reports.
    let group = network.join(a);
    network.join(b);
    network.join(c);
    network.run_until(|network| network.all_neighbors(group));

    let now = network.now;
    let value = b"\x02\x00\x03all";
    assert_eq!(
        network.client(c).send_to_all_neighbors(group, value, now),
        2
    );
    let expected = Event::GroupMessage {
        group,
        from: network.peer_id(c),
        data: value.to_vec(),
    };
    network.run_until(|network| {
        network.events[a].contains(&expected) && network.events[b].contains(&expected)
    });
}

#[test]
fn a_member_that_leaves_is_no_longer_a_neighbor() {
    let mut network = Network::new();
    let a = network.connect();
    let b = network.connect();
    network.run_until(|network| network.clients.iter().all(|(_, c)| c.is_connected()));
    let group = network.join(a);
    network.join(b);
    network.run_until(|network| network.all_neighbors(group));

    let now = network.now;
    network.client(a).leave_group(group, now);
    let gone = Event::NeighborDisconnected {
        group,
        peer_id: network.peer_id(a),
    };
    network.run_until(|network| network.events[b].contains(&gone));
    assert_eq!(network.clients[b].1.neighbor_count(group), 0);
}

/// The messages `from` sent that `to` received, in the order it got them.
fn received(network: &Network, to: usize, from: [u8; 32]) -> Vec<Vec<u8>> {
    network.events[to]
        .iter()
        .filter_map(|event| match event {
            Event::GroupMessage {
                from: sender, data, ..
            } if *sender == from => Some(data.clone()),
            _ => None,
        })
        .collect()
}

/// `members` connections join a group on a network that loses a fifth of the
/// datagrams, duplicates some and reorders the rest, then each sends a stream
/// of messages to all its neighbors. Every member must get every other
/// member's messages exactly once, in the order they were sent.
fn group_survives_a_bad_network(seed: u64, members: usize) {
    const MESSAGES: usize = 100;
    let mut network = Network::impaired(Impairment::new(seed, 20, 5, 60));
    let clients: Vec<usize> = (0..members).map(|_| network.connect()).collect();
    network.run_within(120_000, |network| {
        network.clients.iter().all(|(_, c)| c.is_connected())
    });
    let group = network.join(clients[0]);
    for &client in &clients[1..] {
        network.join(client);
    }
    network.run_within(120_000, |network| network.all_neighbors(group));

    // An AMF string per message, numbered per sender.
    let message = |client: usize, n: usize| {
        let text = format!("{client}:{n:03}");
        let mut data = vec![0x02, 0x00, text.len() as u8];
        data.extend_from_slice(text.as_bytes());
        data
    };
    for n in 0..MESSAGES {
        let now = network.now;
        for &client in &clients {
            let data = message(client, n);
            assert_eq!(
                network
                    .client(client)
                    .send_to_all_neighbors(group, &data, now),
                members - 1
            );
        }
        network.step();
    }

    let complete = |network: &Network| {
        clients.iter().all(|&to| {
            clients
                .iter()
                .filter(|&&from| from != to)
                .all(|&from| received(network, to, network.peer_id(from)).len() >= MESSAGES)
        })
    };
    network.run_within(30_000, complete);
    for &to in &clients {
        for &from in clients.iter().filter(|&&from| from != to) {
            let expected: Vec<_> = (0..MESSAGES).map(|n| message(from, n)).collect();
            assert_eq!(
                received(&network, to, network.peer_id(from)),
                expected,
                "seed {seed}: what member {to} got from member {from}"
            );
        }
    }
}

#[test]
fn two_members_get_every_message_once_and_in_order_on_a_bad_network() {
    for seed in 0..20 {
        group_survives_a_bad_network(seed, 2);
    }
}

#[test]
fn three_members_get_every_message_once_and_in_order_on_a_bad_network() {
    for seed in 0..20 {
        group_survives_a_bad_network(seed, 3);
    }
}

#[test]
fn members_of_different_groups_do_not_become_neighbors() {
    let mut network = Network::new();
    let a = network.connect();
    let b = network.connect();
    network.run_until(|network| network.clients.iter().all(|(_, c)| c.is_connected()));

    let group = network.join(a);
    let now = network.now;
    let other = network
        .client(b)
        .join_group("G:027f0201010103010c050e6f74686572011b00", now)
        .unwrap();
    assert_ne!(group, other);
    for _ in 0..200 {
        network.step();
    }
    assert_eq!(network.clients[a].1.neighbor_count(group), 0);
    assert_eq!(network.clients[b].1.neighbor_count(other), 0);
}

#[test]
fn leave_and_rejoin_reconnects_cleanly() {
    let mut network = Network::new();
    let a = network.connect();
    let b = network.connect();
    network.run_until(|network| network.clients.iter().all(|(_, c)| c.is_connected()));
    let group = network.join(a);
    network.join(b);
    network.run_until(|network| network.all_neighbors(group));

    let now = network.now;
    network.client(a).leave_group(group, now);
    network.run_until(|network| network.clients[b].1.neighbor_count(group) == 0);

    // Rejoining must re-establish neighbor connectivity cleanly without leaking stale sessions.
    let now = network.now;
    let rejoined = network.client(a).join_group(SPECIFIER, now).unwrap();
    assert_eq!(rejoined, group);
    // Tell server again (since our minimal test Server removes only on close; let's re-introduce a/b).
    network.run_until(|network| network.all_neighbors(group));
    assert_eq!(network.clients[a].1.neighbor_count(group), 1);
    assert_eq!(network.clients[b].1.neighbor_count(group), 1);
}

#[test]
fn groupspec_with_options_after_00_hashes_same_id() {
    let mut network = Network::new();
    let a = network.connect();
    let b = network.connect();
    network.run_until(|network| network.clients.iter().all(|(_, c)| c.is_connected()));

    let base_id = network.join(a);
    let now = network.now;
    let with_suffix = format!("{SPECIFIER}01020304");
    let suffix_id = network.client(b).join_group(&with_suffix, now).unwrap();
    assert_eq!(base_id, suffix_id);
    network.run_until(|network| network.all_neighbors(base_id));
}

#[test]
fn two_groups_over_same_peer_isolate_messages() {
    const OTHER: &str = "G:027f0201010103010c050e6f74686572011b00";
    let mut network = Network::new();
    let a = network.connect();
    let b = network.connect();
    network.run_until(|network| network.clients.iter().all(|(_, c)| c.is_connected()));

    let g1 = network.join(a);
    network.join(b);
    network.run_until(|network| network.all_neighbors(g1));

    let now = network.now;
    let g2 = network.client(a).join_group(OTHER, now).unwrap();
    network.client(b).join_group(OTHER, now).unwrap();
    network.run_until(|network| network.all_neighbors(g2));

    let now = network.now;
    assert_eq!(
        network
            .client(a)
            .send_to_all_neighbors(g2, b"\x02\x00\x02g2", now),
        1
    );
    network.run_until(|network| !received(network, b, network.peer_id(a)).is_empty());
    let g2_events: Vec<_> = network.events[b]
        .iter()
        .filter_map(|e| match e {
            Event::GroupMessage { group, data, .. } => Some((*group, data.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(g2_events, vec![(g2, b"\x02\x00\x02g2".to_vec())]);
}

/// What AIR 29 sends for `connect("rtmfp://127.0.0.1:19350/app", "extra", 7, {a: 1})`,
/// from the message's type on.
const AIR_CONNECT: &[u8] =
    b"\x14\0\0\0\x01\x02\0\x07connect\0?\xf0\0\0\0\0\0\0\x03\0\x03app\x02\0\x03app\0\x08flas\
      hVer\x02\0\x0eMAC 29,0,0,113\0\x06swfUrl\x02\0\x0dapp:/test.swf\0\x05tcUrl\x02\0\x1brt\
      mfp://127.0.0.1:19350/app\0\x04fpad\x01\0\0\x0ccapabilities\0@m`\0\0\0\0\0\0\x0baudioC\
      odecs\0@\xab\xee\0\0\0\0\0\0\x0bvideoCodecs\0@o\x80\0\0\0\0\0\0\x0dvideoFunction\0?\
      \xf0\0\0\0\0\0\0\0\x07pageUrl\x06\0\x0eobjectEncoding\0@\x08\0\0\0\0\0\0\0\0\x09\x02\0\
      \x05extra\0@\x1c\0\0\0\0\0\0\x03\0\x01a\0?\xf0\0\0\0\0\0\0\0\0\x09";

/// The arguments of that call, which are at its end.
const AIR_ARGUMENTS: &[u8] =
    b"\x02\0\x05extra\0@\x1c\0\0\0\0\0\0\x03\0\x01a\0?\xf0\0\0\0\0\0\0\0\0\x09";

fn air_config(object_encoding: u8) -> Config {
    Config {
        url: "rtmfp://127.0.0.1:19350/app".to_string(),
        app: "app".to_string(),
        swf_url: "app:/test.swf".to_string(),
        page_url: String::new(),
        flash_version: "MAC 29,0,0,113".to_string(),
        object_encoding,
        arguments: AIR_ARGUMENTS.to_vec(),
        local_addresses: vec![],
    }
}

/// A message without its time, which is the four bytes after its type.
fn without_time(message: &[u8]) -> (u8, &[u8]) {
    (message[0], &message[5..])
}

#[test]
fn commands_are_what_air_sends() {
    let mut network = Network::new();
    network.connect_with(air_config(3));
    network.run_until(|network| network.server.commands.len() == 2);
    let commands = &network.server.commands;
    assert_eq!(without_time(&commands[0]), without_time(AIR_CONNECT));
    let peer_info = b"\x02\0\x0bsetPeerInfo\0\0\0\0\0\0\0\0\0\x05\x02\0\x0e10.0.1.1:50000";
    // In AMF3 a command has a zero before the same body.
    let with_zero = [&[0], &peer_info[..]].concat();
    assert_eq!(without_time(&commands[1]), (0x11, &with_zero[..]));

    let mut network = Network::new();
    // Without an object encoding, the answer is for AMF0.
    network.server.answer = ("_result", info(None));
    network.connect_with(air_config(0));
    network.run_until(|network| network.server.commands.len() == 2);
    // The command differs only in the encoding, 3.0 there and 0.0 here.
    let mut expected = AIR_CONNECT.to_vec();
    let name = b"objectEncoding\0";
    let at = expected
        .windows(name.len())
        .position(|w| w == name)
        .unwrap()
        + name.len();
    assert_eq!(expected[at..at + 8], 3f64.to_be_bytes());
    expected[at..at + 8].copy_from_slice(&0f64.to_be_bytes());
    assert_eq!(
        without_time(&network.server.commands[0]),
        without_time(&expected)
    );
    assert_eq!(
        without_time(&network.server.commands[1]),
        (0x14, &peer_info[..])
    );
}

#[test]
fn an_answer_for_another_object_encoding_ends_the_connection() {
    for (near, far) in [(3, Some(0.0)), (3, None), (0, Some(3.0))] {
        let mut network = Network::new();
        network.server.answer = ("_result", info(far));
        // One in the right encoding, too late.
        network.server.second_answer = Some(("_result", info(Some(near.into()))));
        let a = network.connect_with(air_config(near));
        network.run_until(|network| !network.events[a].is_empty());
        for _ in 0..100 {
            network.step();
        }
        assert_eq!(network.events[a], [Event::WrongEncoding]);
        assert!(!network.client(a).is_connected());
        assert!(network.client(a).server_session().is_none());
        // AIR does not send its addresses then.
        assert_eq!(network.server.commands.len(), 1);
    }
}

#[test]
fn a_rejected_connection_stays_open_until_it_is_closed() {
    let mut network = Network::new();
    network.server.answer = ("_error", info(None));
    let a = network.connect();
    network.run_until(|network| !network.events[a].is_empty());
    for _ in 0..100 {
        network.step();
    }
    let info = amf0::read(&mut Reader::new(&info(None)));
    assert!(info.is_some());
    assert_eq!(network.events[a], [Event::Rejected { info }]);
    assert!(!network.client(a).is_connected());
    assert!(network.client(a).server_session().is_some());
    assert_eq!(network.server.commands.len(), 1);

    let now = network.now;
    network.client(a).close(now);
    assert!(network.client(a).server_session().is_none());
}

#[test]
fn a_connection_is_accepted_after_a_rejection() {
    let mut network = Network::new();
    network.server.answer = ("_error", info(None));
    network.server.second_answer = Some(("_result", info(Some(3.0))));
    let a = network.connect();
    network.run_until(|network| network.server.commands.len() == 2);
    assert!(matches!(
        network.events[a][..],
        [Event::Rejected { .. }, Event::Connected { .. }]
    ));
    assert!(network.client(a).is_connected());
}

#[test]
fn an_answer_without_a_readable_info_still_counts() {
    let deep = [0x03, 0x00, 0x01, b'a'].repeat(100_000);
    for name in ["_result", "_error"] {
        for info in [vec![], vec![0x05], deep.clone()] {
            let mut network = Network::new();
            network.server.answer = (name, info);
            let a = network.connect();
            network.run_until(|network| !network.events[a].is_empty());
            let accepted = name == "_result";
            let expected = if accepted {
                Event::Connected { info: None }
            } else {
                Event::Rejected { info: None }
            };
            assert_eq!(network.events[a], [expected]);
            assert_eq!(network.client(a).is_connected(), accepted);
            for _ in 0..100 {
                network.step();
            }
            let commands = if accepted { 2 } else { 1 };
            assert_eq!(network.server.commands.len(), commands);
        }
    }
}

/// A peer that has a key of its own but doesn't know the groupspec.
struct Impostor {
    address: SocketAddr,
    certificate: Vec<u8>,
    /// The session id, the public key and the component of the other end's
    /// keying message.
    keying: Option<(u32, Vec<u8>, Vec<u8>)>,
    session: Option<Session>,
}

/// Has impostors that share a key sought by a member of a group, and returns
/// how many greetings they got out of it and how many neighbors it has then.
///
/// `answer` picks the component each impostor answers a keying message with,
/// from the components of all keying messages so far and the greetings so far,
/// or `None` to wait. Every greeting is sent back in every session.
fn neighbors_of_impostors(
    count: u8,
    answer: impl Fn(usize, &[Option<Vec<u8>>], usize) -> Option<Vec<u8>>,
) -> (usize, usize) {
    let mut network = Network::new();
    let a = network.connect();
    network.run_until(|network| network.clients[a].1.is_connected());
    let group = network.join(a);
    network.run_until(|network| !network.server.members.is_empty());

    let key = DhKey::new(&[5; 128]);
    let mut impostors = vec![];
    for index in 0..count {
        let address: SocketAddr = format!("10.0.2.{}:50000", index + 1).parse().unwrap();
        // The same key, then an option that makes the certificate another one.
        let mut certificate = vec![0x81, 0x02, 0x1d, 0x02];
        certificate.extend_from_slice(&key.public);
        certificate.extend_from_slice(&[0x02, 0x7f, index]);
        let peer_id = crypto::sha256(&certificate);
        network.server.peers.insert(peer_id, address);
        let member = &network.server.members[0];
        let session = network.server.sessions.get_mut(&member.session).unwrap();
        let flow = session.open_flow(GROUP_FLOW, Some(member.flow));
        session.send(flow, &[&[0x0b], &peer_id[..]].concat());
        impostors.push(Impostor {
            address,
            certificate,
            keying: None,
            session: None,
        });
    }

    let server = network.server.address;
    let own_address = network.clients[a].0;
    let mut greetings: Vec<FlowMessage> = vec![];
    for _ in 0..500 {
        let now = network.now;
        while let Some((to, datagram)) = network.client(a).poll_transmit() {
            if to == server {
                network.server.handle_datagram(own_address, &datagram, now);
                continue;
            }
            let index = impostors.iter().position(|i| i.address == to).unwrap();
            let impostor = &mut impostors[index];
            if crypto::session_id(&datagram) != Some(0) {
                let session = impostor.session.as_mut().unwrap();
                let packet = session.open(&datagram).unwrap();
                let received = session.receive(&packet, own_address, now).unwrap();
                for message in received.messages {
                    for impostor in &mut impostors {
                        if let Some(session) = &mut impostor.session {
                            let flow = session.open_flow(&message.signature, None);
                            session.send(flow, &message.data);
                        }
                    }
                    greetings.push(message);
                }
                continue;
            }
            let packet = crypto::open(&DEFAULT_KEY, &datagram).unwrap();
            let mut payload = Reader::new(&packet[6..]);
            if packet[3] == 0x30 {
                payload.vlu_bytes().unwrap();
                let mut cookie = vec![];
                put_vlu_bytes(&mut cookie, payload.bytes(16).unwrap());
                put_vlu_bytes(&mut cookie, &[7; 64]);
                cookie.extend_from_slice(&impostor.certificate);
                let mut packet = vec![0x0b, 0, 0];
                put_chunk(&mut packet, 0x70, &cookie);
                let datagram = crypto::seal(&DEFAULT_KEY, 0, &packet);
                let address = impostor.address;
                network.client(a).handle_datagram(address, &datagram, now);
            } else {
                let far_id = payload.u32().unwrap();
                payload.vlu_bytes().unwrap();
                let certificate = payload.vlu_bytes().unwrap();
                let far_key = certificate[certificate.len() - 128..].to_vec();
                let component = payload.vlu_bytes().unwrap().to_vec();
                impostor.keying = Some((far_id, far_key, component));
            }
        }

        let components: Vec<Option<Vec<u8>>> = impostors
            .iter()
            .map(|impostor| Some(impostor.keying.as_ref()?.2.clone()))
            .collect();
        for (index, impostor) in impostors.iter_mut().enumerate() {
            if let (Some((far_id, far_key, far_component)), None) =
                (&impostor.keying, &impostor.session)
                && let Some(component) = answer(index, &components, greetings.len())
            {
                let secret = key.shared_secret(far_key).unwrap();
                let (encrypt, decrypt) = crypto::session_keys(&secret, &component, far_component);
                let mut session = Session::new(
                    SessionConfig {
                        near_id: 1,
                        far_id: *far_id,
                        address: own_address,
                        encrypt,
                        decrypt,
                        responder: true,
                        peer_id: None,
                        near_nonce: crypto::hmac_sha256(&secret, &component),
                        far_nonce: crypto::hmac_sha256(&secret, far_component),
                    },
                    now,
                );
                for greeting in &greetings {
                    let flow = session.open_flow(&greeting.signature, None);
                    session.send(flow, &greeting.data);
                }
                impostor.session = Some(session);
                let mut keying_answer = vec![];
                put_u32(&mut keying_answer, 1);
                put_vlu_bytes(&mut keying_answer, &component);
                keying_answer.push(b'X');
                let mut packet = vec![0x0b, 0, 0];
                put_chunk(&mut packet, 0x78, &keying_answer);
                let datagram = crypto::seal(&DEFAULT_KEY, *far_id, &packet);
                let address = impostor.address;
                network.client(a).handle_datagram(address, &datagram, now);
            }
            if let Some(session) = &mut impostor.session {
                let mut datagrams = VecDeque::new();
                session.transmit(now, &mut datagrams);
                for (_, datagram) in datagrams {
                    let address = impostor.address;
                    network.client(a).handle_datagram(address, &datagram, now);
                }
            }
        }
        while let Some((_, datagram)) = network.server.out.pop_front() {
            network.client(a).handle_datagram(server, &datagram, now);
        }
        network.now += 10;
        let now = network.now;
        network.server.handle_timeout(now);
        network.client(a).handle_timeout(now);
    }
    assert!(impostors.iter().all(|impostor| impostor.keying.is_some()));
    (greetings.len(), network.client(a).neighbor_count(group))
}

/// The component this end sent comes back, so that both directions share their
/// key and nonce, and this end's own greeting would hold for it.
#[test]
fn a_reflected_greeting_does_not_make_a_neighbor() {
    let reflected = neighbors_of_impostors(1, |index, components, _| components[index].clone());
    assert_eq!(reflected, (0, 0));
}

/// The second peer answers with the component this end sent to the first, which
/// gets it a greeting that would hold in the session with the first.
#[test]
fn a_greeting_from_another_session_does_not_make_a_neighbor() {
    let swapped = neighbors_of_impostors(2, |index, components, greetings| match index {
        // Waits for the greeting before answering.
        0 => (greetings > 0).then(|| vec![9; 74]),
        _ => components[0].clone(),
    });
    assert_eq!(swapped, (0, 0));

    // The same, with the first session already open.
    let swapped = neighbors_of_impostors(2, |index, components, greetings| match index {
        0 => Some(vec![9; 74]),
        _ => (greetings > 0).then(|| components[0].clone()).flatten(),
    });
    assert_eq!(swapped, (1, 0));
}
