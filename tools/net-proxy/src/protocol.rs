//! The messages of a datagram socket carried over a WebSocket.
//!
//! Every WebSocket message is binary and starts with a type byte. An address
//! is a length byte (4 or 16), the address, and the port in big-endian.
//!
//! | Type | From   | Content                                             |
//! |------|--------|-----------------------------------------------------|
//! | 0x01 | client | Bind: the local address to bind (port 0 for any)    |
//! | 0x01 | proxy  | Bound: the bound address, then reachable addresses  |
//! | 0x02 | client | Resolve: a port, then a host name in UTF-8          |
//! | 0x02 | proxy  | Resolved: the address, or nothing if it failed      |
//! | 0x03 | both   | Datagram: the far address, then the payload         |
//! | 0x7f | proxy  | Error: a message in UTF-8. The socket is closed.    |
//!
//! The client sends Bind first. Nothing else is accepted before it. The
//! proxy picks the local address itself, and only binds a port it allows;
//! port 0 asks for any of those. Datagrams to addresses the proxy does not
//! allow, and those over its rate limit, are dropped.
//!
//! A proxy that allows direct links also uses these:
//!
//! | Type | From   | Content                                             |
//! |------|--------|-----------------------------------------------------|
//! | 0x10 | proxy  | Peer: a far address, then 1 to offer or 0 to wait   |
//! | 0x11 | both   | Signal: a port, then signaling data in UTF-8        |
//!
//! When a datagram socket receives a datagram from another datagram socket
//! of the same proxy, the proxy sends Peer with the address it came from.
//! The two clients can then open a direct link, such as a WebRTC data
//! channel, and stop sending each other's datagrams through the proxy.
//! Signal carries what they exchange for that: the port is the far socket's
//! when sent, and the socket's it came from when received. A client can
//! only signal a socket it was sent Peer for. The client with the lower port
//! makes the offer. Peer is sent again with the first datagram that comes a
//! minute or more after the last one, in case the link was given up.
//!
//! A listening socket uses the same framing, with these messages. A
//! connection is named by a 32-bit number, in big-endian.
//!
//! | Type | From   | Content                                             |
//! |------|--------|-----------------------------------------------------|
//! | 0x01 | client | Bind: the local address to bind (port 0 for any)    |
//! | 0x01 | proxy  | Bound: the bound address                            |
//! | 0x04 | client | Listen: start accepting connections                 |
//! | 0x05 | proxy  | Accepted: a connection, its local and remote address|
//! | 0x06 | both   | Data: a connection, then bytes of its stream        |
//! | 0x07 | both   | Closed: a connection that was closed                |
//! | 0x7f | proxy  | Error: a message in UTF-8. The socket is closed.    |
//!
//! While too much data waits to be written to connections, the proxy stops
//! reading from the WebSocket. It closes a connection that takes almost none
//! of its data for a long time. Closing a connection or the WebSocket doesn't
//! discard the data sent before. Closing the WebSocket also closes the
//! listening socket, at once.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const BIND: u8 = 0x01;
pub const RESOLVE: u8 = 0x02;
pub const DATAGRAM: u8 = 0x03;
pub const LISTEN: u8 = 0x04;
pub const ACCEPTED: u8 = 0x05;
pub const DATA: u8 = 0x06;
pub const CLOSED: u8 = 0x07;
pub const PEER: u8 = 0x10;
pub const SIGNAL: u8 = 0x11;
pub const ERROR: u8 = 0x7f;

pub fn put_address(out: &mut Vec<u8>, address: SocketAddr) {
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
pub fn take_address(data: &[u8]) -> Option<(SocketAddr, &[u8])> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_round_trip() {
        for text in ["10.1.2.3:27300", "[2001:db8::1]:1935"] {
            let address: SocketAddr = text.parse().unwrap();
            let mut data = vec![];
            put_address(&mut data, address);
            data.extend_from_slice(b"rest");
            assert_eq!(take_address(&data), Some((address, &b"rest"[..])));
        }
        assert_eq!(take_address(&[4, 1, 2, 3]), None);
        assert_eq!(take_address(&[5, 1, 2, 3, 4, 5, 0, 0]), None);
    }
}
