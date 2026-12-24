# cx-tuntap

cx-tuntap captures the traffic of a Linux machine with a TUN adapter and lets
a [CX](https://github.com/skycoin/skycoin-cx) program decide what happens to
each connection. It comes with a SOCKS5 proxy and a Shadowsocks client and
server written in CX.

It is the Linux side of
[skycoin-cx-tuntap](https://github.com/skycoin/skycoin-cx-tuntap), which runs
on Windows and macOS. The code here is new, and a CX program that decides
speaks the same lines in both, so the two can be joined later.

## Build and test

```
go build .
go test .
CX=cx tests/tunnel.sh
```

`tests/tunnel.sh` uses a real adapter and needs no root. It runs in network
namespaces of its own and does not touch the network of the machine.

## Capture

cx-tuntap needs CAP_NET_ADMIN. This lets all traffic pass and prints a line for
each connection:

```
sudo ./cx-tuntap -capture -default accept
```

The deny list decides first, then the allow list, then the CX program, then
`-default`, which is `block`. When cx-tuntap ends, the adapter and its routes
go away. Networks with a route of their own, such as your LAN, are not
captured.

A CX program reads a question on its input and prints the answer:

```
ask 1 out tcp 10.10.0.2 50123 93.184.216.34 443
@tuntap answer 1 accept
```

| Answer | Does |
|---|---|
| `accept` | sends the connection on |
| `block` | refuses it |
| `forward <address> <port>` | sends it to another place |
| `process <port>` | gives it to a port of the program on 127.0.0.1 |
| `socks5 <address> <port>` | sends it through a SOCKS5 proxy, which is told where it was going |

`socks5` is new here. It carries TCP, and DNS questions as DNS over TCP. Other
UDP is dropped, so browsers use TCP instead of QUIC.

## The proxy

`programs/proxy` runs with `cx` alone, without the adapter. It needs a cx with
[skycoin-cx#918](https://github.com/skycoin/skycoin-cx/pull/918).

```
cx --enable=net,cipher programs/proxy ++mode=socks5 ++listen-port=1080
```

With encryption, run the server on one machine and the client on the other:

```
cx --enable=net,cipher programs/proxy ++mode=server ++listen-host=0.0.0.0 ++listen-port=8388 ++password=secret
cx --enable=net,cipher programs/proxy ++mode=client ++listen-port=1080 ++server-host=<server> ++server-port=8388 ++password=secret
```

A program then uses the SOCKS5 proxy at `127.0.0.1:1080`. To send the whole
machine through it, add the capture. The address of the server is on the allow
list, or its own connection would be captured too:

```
sudo ./cx-tuntap -capture -allow <server> programs/socks5-capture.cx 127.0.0.1 1080
```

The encryption is Shadowsocks with `chacha20-ietf-poly1305`. It was checked
against go-shadowsocks2 as the client and as the server.

## Limits

- The proxy is a test. It does not detect replayed connections, the password is
  on the command line, and it carries TCP only.
- One client that stops reading stops the other connections of the proxy until
  it reads again or closes
  ([skycoin-cx#919](https://github.com/skycoin/skycoin-cx/issues/919)).
- A connection ends in both directions when one side closes its half.
- When cx-tuntap stops, traffic goes out directly again. There is no kill
  switch.
- The CX program runs inside cx-tuntap and has its rights, so run only programs
  you trust.
- Ping gets an answer from cx-tuntap itself, not from the far machine.
- IPv6 has code but was not tested.
