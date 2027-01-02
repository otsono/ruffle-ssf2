//! The messages two Ruffle players exchange to set up a direct link for an
//! RTMFP socket, when at least one of them runs in a browser.
//!
//! A browser can only reach other machines directly over WebRTC, so the
//! datagrams of its RTMFP sockets go through a proxy. When the far end of an
//! RTMFP conversation is another Ruffle player, the two can set up a WebRTC
//! data channel and send that conversation's datagrams over it instead.
//!
//! The messages travel as datagrams on the RTMFP socket itself, to the address
//! the conversation already uses. Each starts with [MAGIC], which a valid
//! RTMFP packet never does in practice, and Ruffle takes them out before RTMFP
//! sees them. A peer that isn't Ruffle (the AIR runtime, Flash Player, or an
//! RTMFP server) drops them, as it does any packet it cannot decrypt.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

/// The clock that the deadlines here are measured on.
pub use web_time::Instant;

/// How every message starts.
pub const MAGIC: &[u8; 12] = b"\0RuffleLink\0";

/// How many peers a socket says hello to, and how many links it keeps.
pub const MAX_PEERS: usize = 64;
/// How many hellos a peer without a link is sent, and how far apart.
const MAX_HELLOS: u32 = 4;
const HELLO_INTERVAL: Duration = Duration::from_secs(5);
/// How far apart the answers to a peer that says hello again are.
const ANSWER_INTERVAL: Duration = Duration::from_secs(2);
/// How long signaling is kept for a link that is yet to begin: until the last
/// hello to the peer that sent it was answered.
pub const EARLY_SIGNAL_EXPIRY: Duration = Duration::from_secs(20);
/// How long a greeted peer is remembered when there is no room for another.
const GREETING_EXPIRY: Duration = Duration::from_secs(60);
/// How long a link may take to open.
pub const OPEN_TIMEOUT: Duration = Duration::from_secs(30);
/// How long an interrupted link may take to recover.
const RECOVERY_TIMEOUT: Duration = Duration::from_secs(30);
/// How old a link must be before a hello can replace it, which limits how often
/// one address can make this player start links.
pub const RESTART_AFTER: Duration = Duration::from_secs(2);

const HELLO: u8 = 1;
const SIGNAL: u8 = 2;

/// A message for setting up a direct link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkMessage {
    /// Sent to each new RTMFP peer: what this player is, and the address it
    /// sees the peer at. The player with the higher `nonce` makes the offer.
    Hello {
        browser: bool,
        nonce: u64,
        seen_as: SocketAddr,
    },
    /// WebRTC signaling: a session description or an ICE candidate, as the
    /// JSON a browser's `RTCSessionDescription` or `RTCIceCandidate` gives.
    Signal(String),
}

impl LinkMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        match self {
            Self::Hello {
                browser,
                nonce,
                seen_as,
            } => {
                out.push(HELLO);
                out.push(u8::from(*browser));
                out.extend_from_slice(&nonce.to_be_bytes());
                match seen_as.ip() {
                    IpAddr::V4(ip) => {
                        out.push(4);
                        out.extend_from_slice(&ip.octets());
                    }
                    IpAddr::V6(ip) => {
                        out.push(16);
                        out.extend_from_slice(&ip.octets());
                    }
                }
                out.extend_from_slice(&seen_as.port().to_be_bytes());
            }
            Self::Signal(text) => {
                out.push(SIGNAL);
                out.extend_from_slice(text.as_bytes());
            }
        }
        out
    }

    /// Reads a message, or returns `None` if `data` isn't one.
    pub fn decode(data: &[u8]) -> Option<Self> {
        let rest = data.strip_prefix(MAGIC)?;
        let (&kind, rest) = rest.split_first()?;
        match kind {
            HELLO => {
                let (&browser, rest) = rest.split_first()?;
                let nonce = u64::from_be_bytes(rest.get(..8)?.try_into().ok()?);
                let (&len, rest) = rest[8..].split_first()?;
                let len = usize::from(len);
                let ip = match len {
                    4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(rest.get(..4)?).ok()?)),
                    16 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(rest.get(..16)?).ok()?)),
                    _ => return None,
                };
                let port = u16::from_be_bytes(rest.get(len..len + 2)?.try_into().ok()?);
                Some(Self::Hello {
                    browser: browser == 1,
                    nonce,
                    seen_as: SocketAddr::new(ip, port),
                })
            }
            SIGNAL => Some(Self::Signal(String::from_utf8(rest.to_vec()).ok()?)),
            _ => None,
        }
    }
}

/// Whether two players should set up a direct link: only when at least one
/// of them is in a browser, since two others already reach each other.
pub fn wants_link(own_browser: bool, peer_browser: bool) -> bool {
    own_browser || peer_browser
}

/// The peers a socket said hello to.
#[derive(Default)]
pub struct Greetings(HashMap<SocketAddr, Greeting>);

struct Greeting {
    last: Instant,
    count: u32,
}

impl Greetings {
    /// Whether to say hello to `peer`, which has no link, along with a
    /// datagram to it. A hello can get lost, so a few more follow the first.
    /// Counts the hello as sent if so.
    pub fn due(&mut self, peer: SocketAddr, now: Instant) -> bool {
        let due = match self.0.get(&peer) {
            Some(greeting) => {
                greeting.count < MAX_HELLOS
                    && now.saturating_duration_since(greeting.last) >= HELLO_INTERVAL
            }
            None => self.has_room(now),
        };
        if due {
            self.sent(peer, now);
        }
        due
    }

    /// Notes a hello sent to `peer`.
    pub fn sent(&mut self, peer: SocketAddr, now: Instant) {
        if let Some(greeting) = self.0.get_mut(&peer) {
            greeting.last = now;
            greeting.count += 1;
        } else if self.has_room(now) {
            self.0.insert(
                peer,
                Greeting {
                    last: now,
                    count: 1,
                },
            );
        }
    }

    /// Whether to answer a hello from `peer`, which has a link that is not
    /// open. It may have missed the hello that began the link.
    pub fn answer_due(&mut self, peer: SocketAddr, now: Instant) -> bool {
        let Some(greeting) = self.0.get_mut(&peer) else {
            return false;
        };
        let due = now.saturating_duration_since(greeting.last) >= ANSWER_INTERVAL;
        if due {
            greeting.last = now;
        }
        due
    }

    /// Makes `peer` a new one again, after its link was lost.
    pub fn forget(&mut self, peer: SocketAddr) {
        self.0.remove(&peer);
    }

    fn has_room(&mut self, now: Instant) -> bool {
        if self.0.len() >= MAX_PEERS {
            self.0.retain(|_, greeting| {
                now.saturating_duration_since(greeting.last) < GREETING_EXPIRY
            });
        }
        self.0.len() < MAX_PEERS
    }
}

/// How far a direct link has come, and when to give up on it.
pub struct LinkProgress {
    /// The nonce of the hello that began the link.
    nonce: u64,
    began: Instant,
    open: bool,
    deadline: Option<Instant>,
}

impl LinkProgress {
    pub fn new(nonce: u64, now: Instant) -> Self {
        Self {
            nonce,
            began: now,
            open: false,
            deadline: Some(now + OPEN_TIMEOUT),
        }
    }

    pub fn opened(&mut self) {
        self.open = true;
        self.deadline = None;
    }

    /// Notes that an open link lost its path to the peer. It may recover.
    pub fn interrupted(&mut self, now: Instant) {
        if self.is_usable() {
            self.deadline = Some(now + RECOVERY_TIMEOUT);
        }
    }

    pub fn recovered(&mut self) {
        if self.open {
            self.deadline = None;
        }
    }

    /// Whether the link has opened, even if it is interrupted now.
    pub fn was_open(&self) -> bool {
        self.open
    }

    /// Whether datagrams can go over the link now.
    pub fn is_usable(&self) -> bool {
        self.open && self.deadline.is_none()
    }

    /// When to drop the link, unless it opens or recovers first.
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Whether a hello with `nonce` from the peer means that it no longer has
    /// this link. While the link has not opened, one with the nonce that began
    /// it can just as well be the peer's answer, however late it comes.
    fn is_replaced_by(&self, nonce: u64, now: Instant) -> bool {
        !self.is_usable()
            && (self.open || self.nonce != nonce)
            && now.saturating_duration_since(self.began) >= RESTART_AFTER
    }
}

/// Whether a peer's hello with `nonce` begins a new link, given the link the
/// socket already has to it, if any, and how many links it has in all.
pub fn begins_link(current: Option<&LinkProgress>, links: usize, nonce: u64, now: Instant) -> bool {
    match current {
        Some(link) => link.is_replaced_by(nonce, now),
        None => links < MAX_PEERS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    #[test]
    fn hellos_are_sent_again_a_few_times() {
        let start = Instant::now();
        let mut greetings = Greetings::default();
        let sent: Vec<u64> = (0..60)
            .filter(|&second| greetings.due(peer(1), start + Duration::from_secs(second)))
            .collect();
        assert_eq!(sent, [0, 5, 10, 15]);

        greetings.forget(peer(1));
        assert!(greetings.due(peer(1), start + Duration::from_secs(60)));
    }

    #[test]
    fn answers_are_limited_but_do_not_use_up_hellos() {
        let start = Instant::now();
        let at = |second| start + Duration::from_secs(second);
        let mut greetings = Greetings::default();
        assert!(!greetings.answer_due(peer(1), start));
        greetings.sent(peer(1), start);
        let answered: Vec<u64> = (0..10)
            .filter(|&second| greetings.answer_due(peer(1), at(second)))
            .collect();
        assert_eq!(answered, [2, 4, 6, 8]);
        let sent: Vec<u64> = (10..60)
            .filter(|&second| greetings.due(peer(1), at(second)))
            .collect();
        assert_eq!(sent, [13, 18, 23]);
    }

    #[test]
    fn greetings_do_not_fill_up_for_good() {
        let start = Instant::now();
        let mut greetings = Greetings::default();
        for port in 0..MAX_PEERS as u16 {
            assert!(greetings.due(peer(port), start));
        }
        let late = peer(MAX_PEERS as u16);
        assert!(!greetings.due(late, start + GREETING_EXPIRY - Duration::from_millis(1)));
        assert!(greetings.due(late, start + GREETING_EXPIRY));
    }

    #[test]
    fn a_link_is_given_up_when_it_does_not_open_or_recover() {
        let start = Instant::now();
        let mut link = LinkProgress::new(1, start);
        assert!(!link.is_usable());
        link.interrupted(start + Duration::from_secs(1));
        link.recovered();
        assert_eq!(link.deadline(), Some(start + OPEN_TIMEOUT));

        link.opened();
        assert!(link.is_usable());
        assert_eq!(link.deadline(), None);

        let lost = start + Duration::from_secs(100);
        link.interrupted(lost);
        link.interrupted(lost + Duration::from_secs(1));
        assert!(!link.is_usable());
        assert_eq!(link.deadline(), Some(lost + RECOVERY_TIMEOUT));

        link.recovered();
        assert!(link.is_usable());
        assert_eq!(link.deadline(), None);
    }

    #[test]
    fn a_hello_begins_a_link_unless_the_peer_may_still_have_one() {
        let start = Instant::now();
        assert!(begins_link(None, MAX_PEERS - 1, 1, start));
        assert!(!begins_link(None, MAX_PEERS, 1, start));

        let mut link = LinkProgress::new(1, start);
        let late = start + RESTART_AFTER;
        let early = late - Duration::from_millis(1);
        assert!(!begins_link(Some(&link), 1, 1, start + OPEN_TIMEOUT));
        assert!(!begins_link(Some(&link), 1, 2, early));
        assert!(begins_link(Some(&link), MAX_PEERS, 2, late));

        link.opened();
        assert!(!begins_link(Some(&link), 1, 1, late));
        assert!(!begins_link(Some(&link), 1, 2, late));
        link.interrupted(start);
        for nonce in [1, 2] {
            assert!(!begins_link(Some(&link), 1, nonce, early));
            assert!(begins_link(Some(&link), 1, nonce, late));
        }
    }

    #[test]
    fn round_trip() {
        for message in [
            LinkMessage::Hello {
                browser: true,
                nonce: 0x0102_0304_0506_0708,
                seen_as: "203.0.113.7:27300".parse().unwrap(),
            },
            LinkMessage::Hello {
                browser: false,
                nonce: 1,
                seen_as: "[2001:db8::1]:1935".parse().unwrap(),
            },
            LinkMessage::Signal(r#"{"type":"offer","sdp":"v=0"}"#.to_string()),
        ] {
            assert_eq!(LinkMessage::decode(&message.encode()), Some(message));
        }
    }

    #[test]
    fn other_datagrams_are_not_messages() {
        assert_eq!(LinkMessage::decode(b""), None);
        assert_eq!(
            LinkMessage::decode(b"\x0d\x8f\x31\x02 an RTMFP packet"),
            None
        );
        let mut short = MAGIC.to_vec();
        short.extend_from_slice(&[HELLO, 1, 0, 0]);
        assert_eq!(LinkMessage::decode(&short), None);
    }
}
