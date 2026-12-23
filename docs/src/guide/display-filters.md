# Display filters

A **display filter** chooses which captured packets yeyo shows. It's given
with `-Y`, in a language modelled on Wireshark's:

```bash
sudo yeyo -Y 'ip.addr == 10.0.0.5 && tcp.port == 443'
```

Unlike a [capture filter](capture-filters.md), a display filter runs inside
yeyo, after each packet has been parsed. It's slower, but it can match on
anything yeyo understands, including HTTP methods and hostnames.

In the live view you can change it at any time: press `/`, edit, and press
`Enter`.

Every field and operator is listed in the
[field reference](../reference/filter-fields.md). This page explains how
expressions are built and how they match.

## Building an expression

The smallest expression is a protocol name. It matches packets that contain
that protocol:

```
tcp
```

Add a comparison to test a field's value:

```
tcp.port == 443
```

Combine expressions with `&&` (and), `||` (or) and `!` (not), and group them
with parentheses:

```
tcp.port == 443 && !(ip.addr == 10.0.0.1)
```

The words `and`, `or` and `not` work too:

```
tcp and not tcp.port == 22
```

### Precedence

`!` binds tightest, then `&&`, then `||`. So

```
udp || tcp && tcp.port == 80
```

means `udp || (tcp && tcp.port == 80)`. When in doubt, add parentheses.

## Values

| Kind      | Written as                                   | Example                       |
|-----------|----------------------------------------------|-------------------------------|
| Address   | An IPv4 or IPv6 address                      | `ip.src == 192.168.1.1`       |
| Network   | An address with a `/prefix` (CIDR)           | `ip.addr == 10.0.0.0/8`       |
| Number    | A decimal number                             | `tcp.port == 443`             |
| Protocol  | `icmp`, `tcp`, `udp` or `icmpv6`, for `ip.proto` | `ip.proto == udp`         |
| Text      | A bare word, or a `"quoted string"`          | `http.host == example.com`    |

To match part of a text field, use `contains` instead of `==`:

```
http.request.uri contains "/api/"
```

In quoted strings, write `\"` for a quote and `\\` for a backslash.

## How matching works

Four rules explain every result. They're worth reading once, because two of
them surprise people coming from other tools.

### 1. A missing field never matches

`tcp.port == 80` is false for a UDP packet, because a UDP packet has no TCP
port. So is `tcp.port != 80`. Neither comparison can be made.

To say "TCP, but not port 80", say both:

```
tcp && tcp.port != 80
```

### 2. Two-sided fields check both ends

`ip.addr`, `tcp.port` and `udp.port` look at the source and the destination.

- `==` matches if **either** side equals the value.
- `!=` matches only if **neither** side does.

So `ip.addr != 10.0.0.1` hides every packet to or from that host.

### 3. `!` is plain negation

`!(ip.addr == 10.0.0.1)` is true whenever the inner test is false, including
for packets with no IP address at all, such as ARP. Compare:

| Expression                 | An ARP packet |
|----------------------------|---------------|
| `ip.addr != 10.0.0.1`      | hidden (no `ip.addr`, rule 1) |
| `!(ip.addr == 10.0.0.1)`   | shown         |

### 4. Packets yeyo can't parse never match

With a display filter set, packets with a broken or unsupported header are
skipped instead of shown as `bad packet`.

## HTTP fields

`http.request.method` and `http.host` read the HTTP request in a packet's
payload:

```
http.request.method == POST && http.host == example.com
```

When a request's headers are split across TCP segments, yeyo joins them. The
packet that completes the headers matches, whichever order the segments came in
and however often they were repeated. If the headers never complete, because the
connection closed or bytes are missing from the capture, the packet that shows it
matches on the headers that did arrive. The packets that carry the rest of a
large body don't match.

`http.request.uri` is the path with its query string, and `http.response.code`
the status of a response, so `http.response.code >= 400` finds errors.

Methods and URIs are case-sensitive (`POST`, not `post`), as in HTTP itself.
Hosts are compared case-insensitively.

Only unencrypted HTTP can match. HTTPS hides these fields.

## DNS and TLS fields

Encrypted traffic still shows which hosts a device talks to, in two places:

- **DNS lookups.** Before connecting, a device asks a DNS server for the
  name's address. Queries and answers travel in the clear.
- **The TLS ClientHello.** The first message of every TLS connection names
  the server it wants, in a field called SNI (Server Name Indication), before
  any encryption starts.

```
dns.qry.name == drive.google.com
tls.sni == drive.google.com
```

`dns.qry.name` and `tls.sni` compare names case-insensitively. `dns.a` and
`dns.aaaa` match the addresses in an answer, so you can find the name behind
an IP address you saw elsewhere:

```
dns.a == 142.250.1.1
```

A ClientHello can be larger than one TCP segment; current browsers' usually
are, because of the post-quantum keys they include. yeyo joins the segments,
so `tls.sni` matches the packet that completes the server name. It tracks at
most 1024 stream directions at once, so very busy captures may still miss a
few.

HTTP/3 uses QUIC over UDP, which encrypts even its first packet, so its server
name can't be read. The DNS lookup before it usually gives the name away.

## Errors

yeyo checks the expression before capture starts, so a typo never costs you a
capture. The message gives the column where the problem starts:

```
yeyo: invalid display filter 'tcp.port = 80': column 10: expected '=='
yeyo: invalid display filter 'ip.addr > 10.0.0.1': column 9: 'ip.addr' only supports '==' and '!='
yeyo: invalid display filter 'tcp.port == 99999': column 13: '99999' is not a port (0-65535)
```

An expression can be up to 1024 characters long and nested up to 32 levels
deep.

## Examples

| Goal                                         | Filter                                                       |
|----------------------------------------------|--------------------------------------------------------------|
| All traffic to or from one host              | `ip.addr == 192.168.1.50`                                    |
| A whole IPv6 network                         | `ip.addr == fd00::/8`                                        |
| HTTPS from one machine                       | `ip.src == 10.0.0.5 && tcp.port == 443`                      |
| DNS                                          | `dns`                                                        |
| Every host looked up or connected to         | `dns.flags.response == 0 \|\| tls.sni`                     |
| Connections to one site, encrypted or not    | `tls.sni == example.com \|\| http.host == example.com`      |
| The name behind an address                   | `dns.a == 142.250.1.1`                                       |
| Form submissions to one site                 | `http.request.method == POST && http.host == example.com`    |
| Pings (echo request and reply)               | `icmp.type == 8 \|\| icmp.type == 0`                         |
| IPv6 neighbour discovery                     | `icmpv6.type >= 133 && icmpv6.type <= 137`                   |
| New connections                              | `tcp.flags.syn == 1 && tcp.flags.ack == 0`                   |
| Failed web requests                          | `http.response.code >= 400`                                  |
| Every subdomain of a site                    | `tls.sni contains .example.com`                              |
| Connections to high ports                    | `tcp.dstport > 1023`                                         |
| Everything except SSH and ARP                | `!(tcp.port == 22) && !arp`                                  |
| DNS or HTTP, without one noisy host          | `(udp.port == 53 \|\| tcp.port == 80) && !(ip.src == 10.0.0.1)` |
