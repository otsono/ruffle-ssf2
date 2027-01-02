//! Direct links from an RTMFP socket to Ruffle players in a browser, over
//! WebRTC data channels. See [ruffle_core::backend::direct_link].
//!
//! A browser's RTMFP datagrams reach this player through the browser's proxy.
//! Once a link is open, the conversation with that browser goes over the data
//! channel instead. The link runs on the RTMFP socket itself: its ICE, DTLS and
//! SCTP packets are told apart from RTMFP by the session they belong to, and
//! the address the browser already sends RTMFP to is this player's address
//! for ICE too.

use ruffle_core::backend::direct_link::{
    Greetings, LinkMessage, LinkProgress, begins_link, wants_link,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use str0m::channel::{ChannelConfig, ChannelId, Reliability};
use str0m::crypto::CryptoProvider;
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, Input, Output, Rtc};

/// What the socket should do after the links handled something.
pub enum LinkAction {
    /// Send a datagram on the socket.
    Send(SocketAddr, Vec<u8>),
    /// Hand a datagram to RTMFP, as received from an address.
    Deliver(SocketAddr, Vec<u8>),
}

struct Link {
    rtc: Rtc,
    channel: Option<ChannelId>,
    /// The offer this end made, until the answer arrives.
    pending: Option<SdpPendingOffer>,
    /// Whether the peer's offer or answer arrived. Others are copies of it.
    described: bool,
    progress: LinkProgress,
}

/// The direct links of one RTMFP socket.
pub struct DirectLinks {
    nonce: u64,
    /// The RTMFP server, which is never sent a hello.
    server: SocketAddr,
    /// The address this socket has on this machine's network.
    local: SocketAddr,
    crypto: Arc<CryptoProvider>,
    greetings: Greetings,
    /// The links to browser peers, by the address RTMFP knows them at.
    links: HashMap<SocketAddr, Link>,
    actions: Vec<LinkAction>,
    /// When the links next need [DirectLinks::timeout].
    wake: Option<Instant>,
}

impl DirectLinks {
    pub fn new(server: SocketAddr, local: SocketAddr) -> Self {
        Self {
            nonce: random_nonce(),
            server,
            local,
            crypto: Arc::new(crypto_provider()),
            greetings: Greetings::default(),
            links: HashMap::new(),
            actions: vec![],
            wake: None,
        }
    }

    /// When the links next need [DirectLinks::timeout].
    pub fn wake(&self) -> Option<Instant> {
        self.wake
    }

    /// Takes what the socket should do now.
    pub fn take_actions(&mut self) -> Vec<LinkAction> {
        std::mem::take(&mut self.actions)
    }

    fn say_hello(&mut self, peer: SocketAddr) {
        let hello = LinkMessage::Hello {
            browser: false,
            nonce: self.nonce,
            seen_as: peer,
        };
        self.actions.push(LinkAction::Send(peer, hello.encode()));
    }

    /// Says hello to a peer without a link, if it is time for that.
    fn greet(&mut self, now: Instant, peer: SocketAddr) {
        if peer != self.server && !self.links.contains_key(&peer) && self.greetings.due(peer, now) {
            self.say_hello(peer);
        }
    }

    fn signal(&mut self, peer: SocketAddr, kind: &str, sdp: String) {
        let text = serde_json::json!({ "type": kind, "sdp": sdp }).to_string();
        self.actions
            .push(LinkAction::Send(peer, LinkMessage::Signal(text).encode()));
    }

    /// A datagram RTMFP sends to `to`.
    pub fn send(&mut self, now: Instant, to: SocketAddr, data: Vec<u8>) {
        self.greet(now, to);
        if let Some(link) = self.links.get_mut(&to)
            && link.progress.is_usable()
            && let Some(mut channel) = link.channel.and_then(|id| link.rtc.channel(id))
            // NOTE: The channel refuses data while its buffer is full.
            && matches!(channel.write(true, &data), Ok(true))
        {
            self.poll(now);
            return;
        }
        self.actions.push(LinkAction::Send(to, data));
    }

    /// A datagram received on the socket from `from`.
    pub fn receive(&mut self, now: Instant, from: SocketAddr, data: Vec<u8>) {
        match LinkMessage::decode(&data) {
            Some(LinkMessage::Hello {
                browser,
                nonce,
                seen_as,
            }) => {
                let current = self.links.get(&from).map(|link| &link.progress);
                if wants_link(false, browser) && begins_link(current, self.links.len(), nonce, now)
                {
                    self.drop_link(from);
                    self.greetings.sent(from, now);
                    self.say_hello(from);
                    if let Some(link) = self.start(now, from, nonce, seen_as) {
                        self.links.insert(from, link);
                    }
                } else if current.is_some_and(|link| !link.is_usable()) {
                    if self.greetings.answer_due(from, now) {
                        self.say_hello(from);
                    }
                } else {
                    self.greet(now, from);
                }
            }
            Some(LinkMessage::Signal(text)) => self.handle_signal(from, &text),
            None => {
                let input = Receive::new(Protocol::Udp, from, self.local, &data)
                    .ok()
                    .map(|receive| Input::Receive(now, receive));
                let link = input
                    .as_ref()
                    .and_then(|input| self.links.values_mut().find(|link| link.rtc.accepts(input)));
                match (link, input) {
                    (Some(link), Some(input)) => {
                        let _ = link.rtc.handle_input(input);
                    }
                    _ => self.actions.push(LinkAction::Deliver(from, data)),
                }
            }
        }
        self.poll(now);
    }

    /// Starts a link to a browser peer. The end with the higher nonce offers.
    fn start(
        &mut self,
        now: Instant,
        peer: SocketAddr,
        nonce: u64,
        seen_as: SocketAddr,
    ) -> Option<Link> {
        let mut rtc = Rtc::builder()
            .set_crypto_provider(self.crypto.clone())
            .build(now);
        if let Ok(host) = Candidate::host(self.local, "udp") {
            rtc.add_local_candidate(host);
        }
        // The browser sees this socket at `seen_as`, through the network
        // address translation in between, if any.
        if seen_as != self.local
            && let Ok(reflexive) = Candidate::server_reflexive(seen_as, self.local, "udp")
        {
            rtc.add_local_candidate(reflexive);
        }
        let mut link = Link {
            rtc,
            channel: None,
            pending: None,
            described: false,
            progress: LinkProgress::new(nonce, now),
        };
        if self.nonce > nonce {
            let mut api = link.rtc.sdp_api();
            // NOTE: Datagrams are neither ordered nor sent again, so the channel is not either.
            api.add_channel_with_config(ChannelConfig {
                label: "datagrams".to_string(),
                ordered: false,
                reliability: Reliability::MaxRetransmits { retransmits: 0 },
                ..Default::default()
            });
            let (offer, pending) = api.apply()?;
            link.pending = Some(pending);
            self.signal(peer, "offer", offer.to_sdp_string());
        }
        Some(link)
    }

    /// Handles signaling from `peer`. A link whose offer or answer is refused
    /// stays until its deadline, so that the peer cannot begin another at once.
    fn handle_signal(&mut self, peer: SocketAddr, text: &str) {
        let Some(link) = self.links.get_mut(&peer) else {
            return;
        };
        let Ok(signal) = serde_json::from_str::<serde_json::Value>(text) else {
            return;
        };
        let field = |name: &str| signal.get(name).and_then(|value| value.as_str());
        match (field("type"), field("sdp"), field("candidate")) {
            (Some("offer"), Some(sdp), _) if !link.described && link.pending.is_none() => {
                link.described = true;
                let answer = SdpOffer::from_sdp_string(sdp)
                    .ok()
                    .and_then(|offer| link.rtc.sdp_api().accept_offer(offer).ok());
                if let Some(answer) = answer {
                    self.signal(peer, "answer", answer.to_sdp_string());
                }
            }
            (Some("answer"), Some(sdp), _) => {
                let Some(pending) = link.pending.take() else {
                    return;
                };
                link.described = true;
                if let Ok(answer) = SdpAnswer::from_sdp_string(sdp) {
                    let _ = link.rtc.sdp_api().accept_answer(pending, answer);
                }
            }
            // A browser hides its own addresses behind mDNS names, which
            // don't parse as candidates; its other candidates still work.
            (_, _, Some(candidate)) if !candidate.is_empty() => {
                if let Ok(candidate) = Candidate::from_sdp_string(candidate) {
                    link.rtc.add_remote_candidate(candidate);
                }
            }
            _ => {}
        }
    }

    /// Closes the link to `peer`, if there is one, and tells the peer.
    /// Datagrams to it go through its proxy again.
    fn drop_link(&mut self, peer: SocketAddr) {
        let Some(mut link) = self.links.remove(&peer) else {
            return;
        };
        if link.progress.was_open() {
            self.greetings.forget(peer);
        }
        let _ = link.rtc.close();
        while let Ok(output) = link.rtc.poll_output() {
            match output {
                Output::Timeout(_) => break,
                Output::Transmit(transmit) => self.actions.push(LinkAction::Send(
                    transmit.destination,
                    transmit.contents.to_vec(),
                )),
                Output::Event(_) => {}
            }
        }
    }

    /// Runs the links' timers.
    pub fn timeout(&mut self, now: Instant) {
        for link in self.links.values_mut() {
            let _ = link.rtc.handle_input(Input::Timeout(now));
        }
        self.poll(now);
    }

    /// Collects what the links want to send and what they received, drops
    /// the links that closed or ran out of time, and notes when the links
    /// next need to run.
    fn poll(&mut self, now: Instant) {
        let mut next: Option<Instant> = None;
        let mut closed = vec![];
        for (&peer, link) in &mut self.links {
            loop {
                match link.rtc.poll_output() {
                    Ok(Output::Timeout(at)) => {
                        next = Some(next.map_or(at, |next| next.min(at)));
                        break;
                    }
                    Ok(Output::Transmit(transmit)) => self.actions.push(LinkAction::Send(
                        transmit.destination,
                        transmit.contents.to_vec(),
                    )),
                    Ok(Output::Event(Event::ChannelOpen(id, _))) => {
                        tracing::info!("Datagrams to {peer} now go over a direct link");
                        link.channel = Some(id);
                        link.progress.opened();
                    }
                    Ok(Output::Event(Event::ChannelData(data))) => {
                        self.actions.push(LinkAction::Deliver(peer, data.data));
                    }
                    Ok(Output::Event(Event::IceConnectionStateChange(state))) => {
                        if state.is_connected() {
                            link.progress.recovered();
                        } else {
                            link.progress.interrupted(now);
                        }
                    }
                    Ok(Output::Event(Event::ChannelClose(_))) => {
                        closed.push(peer);
                        break;
                    }
                    Ok(Output::Event(_)) => {}
                    Err(error) => {
                        tracing::debug!("Direct link to {peer} failed: {error}");
                        closed.push(peer);
                        break;
                    }
                }
            }
            let deadline = link.progress.deadline();
            if !link.rtc.is_alive() || deadline.is_some_and(|deadline| deadline <= now) {
                closed.push(peer);
            }
            next = next.into_iter().chain(deadline).min();
        }
        for peer in closed {
            self.drop_link(peer);
        }
        self.wake = next;
    }
}

/// The crypto for DTLS: RustCrypto.
fn crypto_provider() -> CryptoProvider {
    str0m::crypto::from_feature_flags()
}

/// A number that two players are unlikely to both pick.
fn random_nonce() -> u64 {
    use std::hash::{BuildHasher, RandomState};
    RandomState::new().hash_one(Instant::now())
}

#[cfg(test)]
#[expect(clippy::unwrap_used)]
mod tests {
    use super::*;
    use ruffle_core::backend::direct_link::{OPEN_TIMEOUT, RESTART_AFTER};
    use std::time::Duration;
    use str0m::channel::ChannelData;

    const SERVER: &str = "198.51.100.1:1935";
    const DESKTOP: &str = "192.0.2.10:40000";
    const BROWSER: &str = "192.0.2.20:50000";

    /// The other end, a browser: a WebRTC session that answers the offer.
    struct Browser {
        rtc: Rtc,
        channel: Option<ChannelId>,
        got: Vec<Vec<u8>>,
        closed: bool,
    }

    impl Browser {
        fn new(now: Instant) -> Self {
            let mut rtc = Rtc::builder()
                .set_crypto_provider(Arc::new(crypto_provider()))
                .build(now);
            rtc.add_local_candidate(Candidate::host(BROWSER.parse().unwrap(), "udp").unwrap());
            Self {
                rtc,
                channel: None,
                got: vec![],
                closed: false,
            }
        }

        /// Runs the session, returning the datagrams it sends.
        fn poll(&mut self) -> Vec<Vec<u8>> {
            let mut sent = vec![];
            while let Ok(output) = self.rtc.poll_output() {
                match output {
                    Output::Timeout(_) => break,
                    Output::Transmit(transmit) => sent.push(transmit.contents.to_vec()),
                    Output::Event(Event::ChannelOpen(id, _)) => self.channel = Some(id),
                    Output::Event(Event::ChannelData(ChannelData { data, .. })) => {
                        self.got.push(data)
                    }
                    Output::Event(Event::ChannelClose(_)) => self.closed = true,
                    Output::Event(_) => {}
                }
            }
            sent
        }
    }

    fn address(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn browser_hello(nonce: u64) -> Vec<u8> {
        LinkMessage::Hello {
            browser: true,
            nonce,
            seen_as: address(DESKTOP),
        }
        .encode()
    }

    fn signal(kind: &str, sdp: &str) -> Vec<u8> {
        let signal = serde_json::json!({ "type": kind, "sdp": sdp });
        LinkMessage::Signal(signal.to_string()).encode()
    }

    /// The desktop end, with a nonce that makes it the one that offers.
    fn offering_desktop() -> DirectLinks {
        let mut desktop = DirectLinks::new(address(SERVER), address(DESKTOP));
        desktop.nonce = u64::MAX;
        desktop
    }

    /// Takes the datagrams the desktop end sends, which must all go to `to`.
    fn sent_to(desktop: &mut DirectLinks, to: SocketAddr) -> Vec<Vec<u8>> {
        desktop
            .take_actions()
            .into_iter()
            .map(|action| match action {
                LinkAction::Send(peer, data) => {
                    assert_eq!(peer, to);
                    data
                }
                LinkAction::Deliver(..) => panic!("nothing here is for RTMFP"),
            })
            .collect()
    }

    fn is_hello(data: &[u8]) -> bool {
        matches!(
            LinkMessage::decode(data),
            Some(LinkMessage::Hello { browser: false, .. })
        )
    }

    /// Both ends of a link, and a clock for them.
    struct Pair {
        now: Instant,
        desktop: DirectLinks,
        browser: Browser,
        desktop_got: Vec<Vec<u8>>,
    }

    impl Pair {
        /// Sets up a link and runs it until it is open on both ends.
        fn open() -> Self {
            let now = Instant::now();
            let mut desktop = offering_desktop();
            let mut browser = Browser::new(now);
            desktop.receive(now, address(BROWSER), browser_hello(0));
            let sent = sent_to(&mut desktop, address(BROWSER));
            assert!(is_hello(&sent[0]));
            let Some(LinkMessage::Signal(offer)) = LinkMessage::decode(&sent[1]) else {
                panic!("expected an offer");
            };
            let offer: serde_json::Value = serde_json::from_str(&offer).unwrap();
            assert_eq!(offer["type"], "offer");
            let offer = SdpOffer::from_sdp_string(offer["sdp"].as_str().unwrap()).unwrap();
            let answer = browser.rtc.sdp_api().accept_offer(offer).unwrap();
            desktop.receive(
                now,
                address(BROWSER),
                signal("answer", &answer.to_sdp_string()),
            );
            let mut pair = Self {
                now,
                desktop,
                browser,
                desktop_got: vec![],
            };
            pair.run_until(true, |pair| {
                pair.is_usable() && pair.browser.channel.is_some()
            });
            pair
        }

        fn is_usable(&self) -> bool {
            self.desktop
                .links
                .get(&address(BROWSER))
                .is_some_and(|link| link.progress.is_usable())
        }

        /// Takes what the desktop end sends, passes the link's own packets to
        /// the browser, and returns the other datagrams.
        fn pass_from_desktop(&mut self) -> Vec<Vec<u8>> {
            let mut others = vec![];
            for action in self.desktop.take_actions() {
                match action {
                    LinkAction::Send(to, data) => {
                        assert_eq!(to, address(BROWSER));
                        if data.starts_with(b"datagram") {
                            others.push(data);
                        } else {
                            let receive = Receive::new(
                                Protocol::Udp,
                                address(DESKTOP),
                                address(BROWSER),
                                &data,
                            )
                            .unwrap();
                            self.browser
                                .rtc
                                .handle_input(Input::Receive(self.now, receive))
                                .unwrap();
                        }
                    }
                    LinkAction::Deliver(from, data) => {
                        assert_eq!(from, address(BROWSER));
                        self.desktop_got.push(data);
                    }
                }
            }
            others
        }

        /// Runs both ends until `done`. What the browser sends only arrives if
        /// the path from it is `connected`.
        fn run_until(&mut self, connected: bool, done: impl Fn(&Self) -> bool) {
            for _ in 0..20_000 {
                for data in self.browser.poll() {
                    if connected {
                        self.desktop.receive(self.now, address(BROWSER), data);
                    }
                }
                self.pass_from_desktop();
                if done(self) {
                    return;
                }
                self.now += Duration::from_millis(10);
                self.desktop.timeout(self.now);
                self.browser
                    .rtc
                    .handle_input(Input::Timeout(self.now))
                    .unwrap();
            }
            panic!("the link did not get that far");
        }

        fn send(&mut self, data: &[u8]) {
            self.desktop.send(self.now, address(BROWSER), data.to_vec());
        }
    }

    #[test]
    fn a_link_to_a_browser_carries_datagrams_both_ways() {
        let mut pair = Pair::open();
        let id = pair.browser.channel.unwrap();
        let mut channel = pair.browser.rtc.channel(id).unwrap();
        channel.write(true, b"from the browser").unwrap();
        pair.send(b"datagram");
        assert!(pair.pass_from_desktop().is_empty());
        pair.run_until(true, |pair| {
            !pair.desktop_got.is_empty() && !pair.browser.got.is_empty()
        });
        assert_eq!(pair.desktop_got, [b"from the browser"]);
        assert_eq!(pair.browser.got, [b"datagram"]);
    }

    #[test]
    fn datagrams_to_the_server_go_without_a_hello() {
        let mut desktop = offering_desktop();
        desktop.send(Instant::now(), address(SERVER), b"datagram".to_vec());
        assert_eq!(sent_to(&mut desktop, address(SERVER)), [b"datagram"]);
    }

    #[test]
    fn a_hello_that_begins_a_link_is_always_answered() {
        let now = Instant::now();
        let mut desktop = offering_desktop();
        for port in 1..=100 {
            let peer = SocketAddr::new(address(BROWSER).ip(), port);
            desktop.send(now, peer, b"datagram".to_vec());
        }
        desktop.take_actions();

        // One peer that was greeted, and one that there was no room to note.
        for port in [1, 100] {
            let peer = SocketAddr::new(address(BROWSER).ip(), port);
            desktop.receive(now, peer, browser_hello(0));
            let sent = sent_to(&mut desktop, peer);
            assert_eq!(sent.len(), 2);
            assert!(is_hello(&sent[0]));
        }
    }

    #[test]
    fn a_hello_is_sent_again_until_there_is_a_link() {
        let now = Instant::now();
        let mut desktop = offering_desktop();
        let hellos = |second, desktop: &mut DirectLinks| {
            let now = now + Duration::from_secs(second);
            desktop.send(now, address(BROWSER), b"datagram".to_vec());
            sent_to(desktop, address(BROWSER))
                .iter()
                .filter(|data| is_hello(data))
                .count()
        };
        assert_eq!(hellos(0, &mut desktop), 1);
        assert_eq!(hellos(1, &mut desktop), 0);
        assert_eq!(hellos(6, &mut desktop), 1);
        desktop.receive(
            now + Duration::from_secs(7),
            address(BROWSER),
            browser_hello(0),
        );
        desktop.take_actions();
        assert_eq!(hellos(13, &mut desktop), 0);
    }

    #[test]
    fn a_hello_sent_again_is_answered_without_a_new_link() {
        let now = Instant::now();
        let mut desktop = offering_desktop();
        desktop.receive(now, address(BROWSER), browser_hello(0));
        // The hello and the offer.
        assert_eq!(sent_to(&mut desktop, address(BROWSER)).len(), 2);

        desktop.receive(
            now + Duration::from_secs(1),
            address(BROWSER),
            browser_hello(0),
        );
        assert!(sent_to(&mut desktop, address(BROWSER)).is_empty());

        desktop.receive(
            now + Duration::from_secs(5),
            address(BROWSER),
            browser_hello(0),
        );
        let sent = sent_to(&mut desktop, address(BROWSER));
        assert_eq!(sent.len(), 1);
        assert!(is_hello(&sent[0]));
    }

    #[test]
    fn a_link_that_does_not_open_is_dropped() {
        let now = Instant::now();
        let mut desktop = offering_desktop();
        desktop.receive(now, address(BROWSER), browser_hello(0));
        let deadline = now + OPEN_TIMEOUT;
        desktop.timeout(deadline - Duration::from_millis(1));
        assert_eq!(desktop.links.len(), 1);
        assert!(desktop.wake().is_some_and(|wake| wake <= deadline));
        desktop.timeout(deadline);
        assert!(desktop.links.is_empty());
    }

    #[test]
    fn a_peer_whose_offer_or_answer_is_refused_cannot_begin_again_at_once() {
        for (nonce, kind) in [(0, "offer"), (u64::MAX, "answer")] {
            let now = Instant::now();
            let mut desktop = offering_desktop();
            desktop.nonce = nonce;
            desktop.receive(now, address(BROWSER), browser_hello(1));
            desktop.receive(now, address(BROWSER), signal(kind, "not SDP"));
            desktop.take_actions();
            for nonce in [1, 2] {
                desktop.receive(now, address(BROWSER), browser_hello(nonce));
                assert!(desktop.take_actions().is_empty(), "{kind} {nonce}");
            }
            desktop.timeout(now + OPEN_TIMEOUT);
            assert!(desktop.links.is_empty(), "{kind}");
        }
    }

    #[test]
    fn a_hello_with_another_nonce_replaces_a_link_that_is_not_open() {
        let now = Instant::now();
        let mut desktop = offering_desktop();
        desktop.receive(now, address(BROWSER), browser_hello(0));
        desktop.take_actions();

        let late = now + RESTART_AFTER;
        desktop.receive(late, address(BROWSER), browser_hello(0));
        // An answer, and no other offer.
        let sent = sent_to(&mut desktop, address(BROWSER));
        assert!(sent.iter().all(|data| is_hello(data)));

        desktop.receive(late, address(BROWSER), browser_hello(1));
        let sent = sent_to(&mut desktop, address(BROWSER));
        assert!(is_hello(&sent[0]));
        assert!(matches!(
            LinkMessage::decode(&sent[1]),
            Some(LinkMessage::Signal(_))
        ));
        assert_eq!(desktop.links.len(), 1);
    }

    #[test]
    fn an_interrupted_link_can_recover() {
        let mut pair = Pair::open();
        pair.run_until(false, |pair| !pair.is_usable());
        assert_eq!(pair.desktop.links.len(), 1);
        pair.send(b"datagram");
        assert_eq!(pair.pass_from_desktop(), [b"datagram"]);

        pair.run_until(true, Pair::is_usable);
        pair.send(b"datagram");
        assert!(pair.pass_from_desktop().is_empty());
        pair.run_until(true, |pair| !pair.browser.got.is_empty());
    }

    #[test]
    fn dropping_an_interrupted_link_tells_the_peer() {
        let mut pair = Pair::open();
        pair.run_until(false, |pair| !pair.is_usable());
        let deadline = pair.desktop.links[&address(BROWSER)]
            .progress
            .deadline()
            .unwrap();
        pair.desktop.take_actions();

        pair.desktop.greetings.sent(address(BROWSER), deadline);
        pair.now = deadline;
        pair.desktop.timeout(deadline);
        assert!(pair.desktop.links.is_empty());
        pair.pass_from_desktop();
        pair.browser.poll();
        assert!(pair.browser.closed || !pair.browser.rtc.is_alive());

        // The peer is greeted like a new one, however recent the last hello was.
        pair.send(b"datagram");
        assert!(is_hello(&sent_to(&mut pair.desktop, address(BROWSER))[0]));
    }

    #[test]
    fn datagrams_the_channel_has_no_room_for_go_over_the_socket() {
        let mut pair = Pair::open();
        for _ in 0..300 {
            pair.send(&[b"datagram".as_slice(), &[0; 1000]].concat());
        }
        assert!(!pair.pass_from_desktop().is_empty());
    }

    #[test]
    fn players_that_are_not_in_a_browser_get_no_link() {
        let mut desktop = DirectLinks::new(SERVER.parse().unwrap(), DESKTOP.parse().unwrap());
        let other: SocketAddr = BROWSER.parse().unwrap();
        let hello = LinkMessage::Hello {
            browser: false,
            nonce: 0,
            seen_as: DESKTOP.parse().unwrap(),
        };
        desktop.receive(Instant::now(), other, hello.encode());
        assert!(desktop.links.is_empty());
        // Only a hello back.
        let actions = desktop.take_actions();
        assert_eq!(actions.len(), 1);
        // And an RTMFP datagram from it goes to RTMFP.
        desktop.receive(Instant::now(), other, b"an RTMFP packet".to_vec());
        assert!(matches!(
            &desktop.take_actions()[..],
            [LinkAction::Deliver(from, data)] if *from == other && data == b"an RTMFP packet"
        ));
    }
}
