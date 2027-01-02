# ruffle_net_proxy

A WebSocket proxy that gives Ruffle on the web the datagram and listening
sockets a browser does not have.

A browser can only open WebSockets and WebRTC connections. Content that uses
`DatagramSocket`, `ServerSocket`, or a `NetConnection` to an `rtmfp://`
address needs something outside the browser to open the real socket. This is
that something.

`Socket` and `SecureSocket` don't need it: Ruffle's `socketProxy` option
works with any WebSocket-to-TCP bridge, such as
[websockify](https://github.com/novnc/websockify) (with `--ssl-target` for a
`SecureSocket`).

## Where to run it

- **On a server**, as a relay for the players of a site. Every datagram and
  connection goes through it, so it adds a network hop. Other players see the
  relay's address.
- **On the player's own machine**. The sockets are then that machine's own, as
  they would be in the desktop player: nothing is relayed, and other players
  see the player's own address. The page connects to `ws://127.0.0.1:8181`.

The program and the protocol are the same in both cases.

## Usage

```
ruffle_net_proxy --listen 127.0.0.1:8181 --origin https://example.com --udp
```

Nothing is allowed unless an option allows it:

| Option              | Allows                                                    |
|---------------------|-----------------------------------------------------------|
| `--origin <ORIGIN>` | Pages of this origin to use the proxy. `*` is any.        |
| `--udp`             | Datagram sockets, which can send to any public address.   |
| `--listen-sockets`  | Listening TCP sockets.                                    |
| `--allow-private`   | Datagrams to loopback and private networks.               |
| `--peer-links`      | Direct links for `DatagramSocket`. See below.             |

A client that sends no `Origin` header is not a web page, and is always
allowed. Set `--origin` carefully when the proxy runs on a player's machine:
it is what stops any other site from using that machine's network.

`--allow-private` is for a proxy on a player's machine that should reach the
local network, like a desktop player would. Never use it on a server: it lets
anyone reach the server's own network.

Without it, the machine's own public addresses count as private too, except
for the ports of this proxy's datagram sockets, at the addresses given with
`--bind` and `--advertise` (or at any, without `--bind`). An RTMFP server that players
reach through the proxy therefore has to run on another machine.

### Limits

| Option                    | Default    | Limits                                              |
|---------------------------|------------|-----------------------------------------------------|
| `--max-per-client <N>`    | 16         | WebSockets one client may have open.                |
| `--max-connections <N>`   | 1024       | WebSockets open in total.                           |
| `--datagram-rate <BYTES>` | 262144     | Bytes per second each datagram socket may send.     |
| `--ports <FIRST-LAST>`    | 1024-65535 | Local ports datagram and listening sockets may use. |
| `--bind <IP>`             | any        | Local address those sockets are bound to.           |

A client is one IPv4 address, or one IPv6 network (`/64`).

When an accepted connection takes data more slowly than the movie sends it, a
few MiB wait in the proxy, and the rest waits in the browser. A connection
that takes less than 16 KiB in a minute while data waits is closed. When the
page closes its WebSocket, what waits in the proxy is still written, and the
WebSocket counts towards the limits until then.

`--advertise <IP>` sets the address other machines reach the proxy's datagram
sockets at, when it is not the one the machine sees for itself (behind NAT).

Behind a reverse proxy such as nginx or Cloudflare, every client has the
reverse proxy's address. `--client-address-header X-Forwarded-For` (or
`CF-Connecting-IP`) takes the client's address from that header instead, so
the per-client limit works. Only use it when clients cannot reach this proxy
directly, since they could then write the header themselves.

## In the page

```js
player.ruffle().load({
    url: "movie.swf",
    // DatagramSocket, and NetConnection over RTMFP.
    datagramProxy: "wss://proxy.example.com/udp",
    // ServerSocket.
    serverSocketProxy: "wss://proxy.example.com/listen",
});
```

## Direct links between browsers

Two Ruffle players can send each other datagrams over a WebRTC data channel
instead of through the proxy, which then only introduces them. If the channel
cannot be opened, the datagrams keep going through the proxy. A direct link
shows each player the other's own address.

- **`NetConnection` over RTMFP**: Ruffle sets up direct links by itself, with
  messages sent as datagrams between the two players. This needs no option,
  and the proxy cannot turn it off.
- **`DatagramSocket`**: only with `--peer-links`. When two datagram sockets of
  the proxy send to each other, the proxy tells both clients and carries the
  signaling for the link.

## Protocol

See [`src/protocol.rs`](src/protocol.rs).
