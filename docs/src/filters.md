# Filters

yeyo's **display filter** (`-Y`) is a small expression language in the style of
Wireshark. yeyo evaluates it against each parsed packet and keeps the ones that
match.

```bash
yeyo -Y 'ip.addr == 10.0.0.5 && tcp.port == 443'
```

## Shape of an expression

```
field                    tcp                        the packet has this
field  operator  value   ip.src == 192.168.1.1      compare a field
expr   &&  expr          tcp && ip.dst == 8.8.8.8   both
expr   ||  expr          tcp.port == 80 || udp      either
!  expr                  !arp                       not
( expr )                 !(tcp.port == 22)          grouping
```

`and`, `or` and `not` work as words too: `tcp and not tcp.port == 22`.

Precedence, tightest first: `!`, then `&&`, then `||`. So
`a || b && c` means `a || (b && c)`. Use parentheses when in doubt.

## Operators

| Operator      | Meaning                  | Works on                   |
|---------------|--------------------------|----------------------------|
| `==`          | equals                   | every comparable field     |
| `!=`          | not equal                | every comparable field     |
| `>` `<`       | greater / less than      | ports, protocol, ICMP type |
| `>=` `<=`     | greater-or-equal / less-or-equal | ports, protocol, ICMP type |
| `&&` `and`    | both sides match         |                            |
| `\|\|` `or`   | either side matches      |                            |
| `!` `not`     | negation                 |                            |
| `( )`         | grouping                 |                            |

## Fields

### Protocol presence

These take no operator; they match when the packet contains that protocol.

| Field     | Matches                                                         |
|-----------|-----------------------------------------------------------------|
| `ip`      | IPv4 or IPv6 packets                                            |
| `tcp`     | TCP segments                                                    |
| `udp`     | UDP datagrams                                                   |
| `icmp`    | ICMP (IPv4)                                                     |
| `icmpv6`  | ICMPv6                                                          |
| `arp`     | ARP requests and replies                                        |
| `http`    | packets whose payload starts with an HTTP/1.x request or status line |

### Addresses

Values are an IPv4 or IPv6 address, or a network in CIDR form. Only `==` and
`!=` apply.

| Field     | Meaning                | Example                      |
|-----------|------------------------|------------------------------|
| `ip.src`  | source address         | `ip.src == 192.168.1.1`      |
| `ip.dst`  | destination address    | `ip.dst == 2001:db8::1`      |
| `ip.addr` | source or destination  | `ip.addr == 10.0.0.0/8`      |

### Numbers

| Field          | Meaning                              | Values                                    | Example                  |
|----------------|--------------------------------------|-------------------------------------------|--------------------------|
| `ip.proto`     | IP protocol number                   | 0–255, or `icmp` `tcp` `udp` `icmpv6`      | `ip.proto == udp`        |
| `tcp.port`     | TCP source or destination port       | 0–65535                                   | `tcp.port == 443`        |
| `tcp.srcport`  | TCP source port                      | 0–65535                                   | `tcp.srcport > 1023`     |
| `tcp.dstport`  | TCP destination port                 | 0–65535                                   | `tcp.dstport == 80`      |
| `udp.port`     | UDP source or destination port       | 0–65535                                   | `udp.port == 53`         |
| `udp.srcport`  | UDP source port                      | 0–65535                                   | `udp.srcport == 5353`    |
| `udp.dstport`  | UDP destination port                 | 0–65535                                   | `udp.dstport == 123`     |
| `icmp.type`    | ICMP type                            | 0–255                                     | `icmp.type == 8`         |
| `icmpv6.type`  | ICMPv6 type                          | 0–255                                     | `icmpv6.type == 135`     |

For IPv6, `ip.proto` is the protocol after any extension headers.

### HTTP text

Only `==` and `!=` apply. The value can be a bare word (`POST`,
`example.com`) or a quoted string (`"my host"`, with `\"` and `\\` escapes).

| Field                  | Meaning                                    | Example                          |
|------------------------|--------------------------------------------|----------------------------------|
| `http.request.method`  | request method, case-sensitive             | `http.request.method == POST`    |
| `http.host`            | `Host` header, case-insensitive            | `http.host == example.com`       |

yeyo reads HTTP from a single packet's payload; it doesn't reassemble TCP
streams. A request whose start line and headers fit in one segment (the usual
case) matches. Continuation segments don't.

## How matching works

- **A missing field never matches.** `tcp.port == 80` is false for UDP packets,
  and so is `tcp.port != 80`. To mean "TCP but not port 80", write
  `tcp && tcp.port != 80`.
- **Two-sided fields** (`ip.addr`, `tcp.port`, `udp.port`) check both sides.
  `==` matches if either side equals the value. `!=` matches only if neither
  side does. So `ip.addr != 10.0.0.1` drops every packet to or from that host.
- **`!` is plain negation.** `!(ip.addr == 10.0.0.1)` also keeps non-IP packets
  such as ARP, since for them the inner test is false.
- **Unparseable packets never match.** With `-Y` set, packets yeyo can't parse
  are skipped.

## Limits and errors

An expression can be at most 1024 characters, nested at most 32 levels deep.
Mistakes are reported before capture starts, with the column where the problem
is:

```
yeyo: invalid display filter 'tcp.port = 80': column 10: expected '=='
yeyo: invalid display filter 'ip.addr > 10.0.0.1': column 9: 'ip.addr' only supports '==' and '!='
yeyo: invalid display filter 'tcp.port == 99999': column 13: '99999' is not a port (0-65535)
```

## Examples

```
# all traffic to or from one host
ip.addr == 192.168.1.50

# a whole subnet, IPv6
ip.addr == fd00::/8

# HTTPS from one source
ip.src == 10.0.0.5 && tcp.port == 443

# DNS or HTTP, excluding one noisy host
(udp.port == 53 || tcp.port == 80) && !(ip.src == 10.0.0.1)

# HTTP form submissions to one site
http.request.method == POST && http.host == example.com

# pings (echo request and reply)
icmp.type == 8 || icmp.type == 0

# everything except SSH and ARP
!(tcp.port == 22) && !arp
```

## Capture filter vs display filter

| Thing            | Capture filter (`-f`) | Display filter (`-Y`, this page) |
|------------------|-----------------------|----------------------------------|
| Syntax           | BPF (`tcp port 80`)   | yeyo expression language         |
| Applied          | Before yeyo sees it   | After parsing                    |
| Speed            | Very fast (in kernel) | Slower, far more expressive      |
| Sees payloads    | No                    | Yes (HTTP fields)                |
| Affects `-w`     | Yes                   | No; everything captured is saved |
