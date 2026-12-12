# Display filter fields

Every field and operator accepted by `-Y`. For how expressions combine and
match, see [Display filters](../guide/display-filters.md).

## Operators

| Operator        | Meaning                     | Works on                     |
|-----------------|-----------------------------|------------------------------|
| `==`            | Equal                       | Addresses, numbers, text     |
| `!=`            | Not equal                   | Addresses, numbers, text     |
| `>` `<`         | Greater, less               | Numbers                      |
| `>=` `<=`       | Greater or equal, less or equal | Numbers                  |
| `&&`, `and`     | Both sides match            | Expressions                  |
| `\|\|`, `or`    | Either side matches         | Expressions                  |
| `!`, `not`      | Negation                    | Expressions                  |
| `( )`           | Grouping                    | Expressions                  |

## Protocols

A protocol name on its own matches packets that contain that protocol.

| Field     | Matches                                                        |
|-----------|----------------------------------------------------------------|
| `ip`      | IPv4 and IPv6 packets                                          |
| `tcp`     | TCP segments                                                   |
| `udp`     | UDP datagrams                                                  |
| `icmp`    | ICMP messages (IPv4)                                           |
| `icmpv6`  | ICMPv6 messages                                                |
| `arp`     | ARP requests and replies                                       |
| `http`    | Packets whose payload starts with an HTTP/1.x request or status line |
| `dns`     | DNS, mDNS and LLMNR messages, on UDP or TCP ports 53, 5353 and 5355 |
| `tls`     | TLS ClientHellos: the first message of a TLS connection, sent by the client |

## IP

| Field      | Type    | Operators  | Meaning                     | Example                  |
|------------|---------|------------|-----------------------------|--------------------------|
| `ip.src`   | Address | `==` `!=`  | Source address              | `ip.src == 192.168.1.1`  |
| `ip.dst`   | Address | `==` `!=`  | Destination address         | `ip.dst == 2001:db8::1`  |
| `ip.addr`  | Address | `==` `!=`  | Source or destination       | `ip.addr == 10.0.0.0/8`  |
| `ip.proto` | Number  | all        | IP protocol number, 0–255, or `icmp`, `tcp`, `udp`, `icmpv6` | `ip.proto == udp` |

Addresses can be IPv4 or IPv6, with or without a `/prefix`. For IPv6,
`ip.proto` is the protocol after any extension headers.

## TCP

| Field          | Type   | Operators | Meaning                      | Example               |
|----------------|--------|-----------|------------------------------|-----------------------|
| `tcp.port`     | Port   | all       | Source or destination port   | `tcp.port == 443`     |
| `tcp.srcport`  | Port   | all       | Source port                  | `tcp.srcport > 1023`  |
| `tcp.dstport`  | Port   | all       | Destination port             | `tcp.dstport == 80`   |

## UDP

| Field          | Type   | Operators | Meaning                      | Example                |
|----------------|--------|-----------|------------------------------|------------------------|
| `udp.port`     | Port   | all       | Source or destination port   | `udp.port == 53`       |
| `udp.srcport`  | Port   | all       | Source port                  | `udp.srcport == 5353`  |
| `udp.dstport`  | Port   | all       | Destination port             | `udp.dstport == 123`   |

Ports are 0–65535.

## ICMP

| Field          | Type   | Operators | Meaning         | Example               |
|----------------|--------|-----------|-----------------|-----------------------|
| `icmp.type`    | Number | all       | ICMP type, 0–255   | `icmp.type == 8`   |
| `icmpv6.type`  | Number | all       | ICMPv6 type, 0–255 | `icmpv6.type == 135` |

Common types:

| `icmp.type` | Message          | `icmpv6.type` | Message                 |
|-------------|------------------|---------------|-------------------------|
| 0           | Echo reply       | 1             | Destination unreachable |
| 3           | Destination unreachable | 128    | Echo request            |
| 8           | Echo request     | 129           | Echo reply              |
| 11          | Time exceeded    | 135           | Neighbour solicitation  |
|             |                  | 136           | Neighbour advertisement |

## HTTP

| Field                  | Type | Operators | Meaning                            | Example                       |
|------------------------|------|-----------|------------------------------------|-------------------------------|
| `http.request.method`  | Text | `==` `!=` | Request method, case-sensitive     | `http.request.method == POST` |
| `http.host`            | Text | `==` `!=` | `Host` header, case-insensitive    | `http.host == example.com`    |

## DNS

| Field                | Type    | Operators | Meaning                                  | Example                          |
|----------------------|---------|-----------|------------------------------------------|----------------------------------|
| `dns.qry.name`       | Text    | `==` `!=` | A name asked about, case-insensitive     | `dns.qry.name == example.com`    |
| `dns.flags.response` | Number  | all       | 1 for a response, 0 for a query          | `dns.flags.response == 0`        |
| `dns.a`              | Address | `==` `!=` | An IPv4 address in an answer             | `dns.a == 142.250.0.0/16`        |
| `dns.aaaa`           | Address | `==` `!=` | An IPv6 address in an answer             | `dns.aaaa == 2001:db8::/32`      |

A message with several questions or answers matches if any of them does.
Unusual bytes in a name, such as a space or a dot inside a label, are written
as escapes (`\032`, `\.`), the way DNS tools write them.

## TLS

| Field     | Type | Operators | Meaning                                         | Example                    |
|-----------|------|-----------|-------------------------------------------------|----------------------------|
| `tls.sni` | Text | `==` `!=` | The server name the client asked for (SNI), case-insensitive | `tls.sni == example.com` |

`tls.handshake.extensions_server_name`, Wireshark's name for the field, works
too. The rest of a TLS connection is encrypted, so these are the only TLS
fields.

Text is a bare word or a `"quoted string"` (`\"` and `\\` escape a quote and
a backslash).

## Limits

| Limit                  | Value           |
|------------------------|-----------------|
| Expression length      | 1024 characters |
| Nesting depth          | 32 levels       |
