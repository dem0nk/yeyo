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
| `contains`      | Has the value somewhere in it | Text                       |
| `&&`, `and`     | Both sides match            | Expressions                  |
| `\|\|`, `or`    | Either side matches         | Expressions                  |
| `!`, `not`      | Negation                    | Expressions                  |
| `( )`           | Grouping                    | Expressions                  |

In the tables below, *numeric* means `==`, `!=`, `>`, `<`, `>=` and `<=`.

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
| `http`    | Packets that complete the headers of an HTTP/1.x request or response |
| `dns`     | DNS, mDNS and LLMNR messages, on UDP or TCP ports 53, 5353 and 5355 |
| `tls`     | TLS ClientHellos: the first message of a TLS connection, sent by the client |

## Frame

| Field       | Type   | Operators | Meaning                                                | Example            |
|-------------|--------|-----------|--------------------------------------------------------|--------------------|
| `frame.len` | Number | numeric   | Length on the wire in bytes, including link-layer headers | `frame.len > 1000` |

## IP

| Field      | Type    | Operators  | Meaning                     | Example                  |
|------------|---------|------------|-----------------------------|--------------------------|
| `ip.src`   | Address | `==` `!=`  | Source address              | `ip.src == 192.168.1.1`  |
| `ip.dst`   | Address | `==` `!=`  | Destination address         | `ip.dst == 2001:db8::1`  |
| `ip.addr`  | Address | `==` `!=`  | Source or destination       | `ip.addr == 10.0.0.0/8`  |
| `ip.proto` | Number  | numeric    | IP protocol number, 0–255, or `icmp`, `tcp`, `udp`, `icmpv6` | `ip.proto == udp` |

Addresses can be IPv4 or IPv6, with or without a `/prefix`. For IPv6,
`ip.proto` is the protocol after any extension headers.

## TCP

| Field          | Type   | Operators | Meaning                      | Example               |
|----------------|--------|-----------|------------------------------|-----------------------|
| `tcp.port`     | Port   | numeric   | Source or destination port   | `tcp.port == 443`     |
| `tcp.srcport`  | Port   | numeric   | Source port                  | `tcp.srcport > 1023`  |
| `tcp.dstport`  | Port   | numeric   | Destination port             | `tcp.dstport == 80`   |
| `tcp.flags.syn`   | 0 or 1 | numeric | SYN flag: opens a connection      | `tcp.flags.syn == 1`   |
| `tcp.flags.ack`   | 0 or 1 | numeric | ACK flag: acknowledges data       | `tcp.flags.ack == 0`   |
| `tcp.flags.fin`   | 0 or 1 | numeric | FIN flag: closes a connection     | `tcp.flags.fin == 1`   |
| `tcp.flags.reset` | 0 or 1 | numeric | RST flag: aborts a connection     | `tcp.flags.reset == 1` |
| `tcp.flags.push`  | 0 or 1 | numeric | PSH flag: deliver the data now    | `tcp.flags.push == 1`  |

Every TCP packet has all five flags, set or not, so compare them:
`tcp.flags.syn` on its own matches any TCP packet.

## UDP

| Field          | Type   | Operators | Meaning                      | Example                |
|----------------|--------|-----------|------------------------------|------------------------|
| `udp.port`     | Port   | numeric   | Source or destination port   | `udp.port == 53`       |
| `udp.srcport`  | Port   | numeric   | Source port                  | `udp.srcport == 5353`  |
| `udp.dstport`  | Port   | numeric   | Destination port             | `udp.dstport == 123`   |

Ports are 0–65535.

## ICMP

| Field          | Type   | Operators | Meaning         | Example               |
|----------------|--------|-----------|-----------------|-----------------------|
| `icmp.type`    | Number | numeric   | ICMP type, 0–255   | `icmp.type == 8`   |
| `icmpv6.type`  | Number | numeric   | ICMPv6 type, 0–255 | `icmpv6.type == 135` |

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
| `http.request.method`  | Text | `==` `!=` `contains` | Request method, case-sensitive     | `http.request.method == POST` |
| `http.request.uri`     | Text | `==` `!=` `contains` | Path and query string, case-sensitive | `http.request.uri contains "/api/"` |
| `http.host`            | Text | `==` `!=` `contains` | `Host` header, case-insensitive    | `http.host == example.com`    |
| `http.response.code`   | Number | numeric | Status code of a response          | `http.response.code >= 400`   |

## DNS

| Field                | Type    | Operators | Meaning                                  | Example                          |
|----------------------|---------|-----------|------------------------------------------|----------------------------------|
| `dns.qry.name`       | Text    | `==` `!=` `contains` | A name asked about, case-insensitive     | `dns.qry.name == example.com`    |
| `dns.flags.response` | Number  | numeric   | 1 for a response, 0 for a query          | `dns.flags.response == 0`        |
| `dns.a`              | Address | `==` `!=` | An IPv4 address in an answer             | `dns.a == 142.250.0.0/16`        |
| `dns.aaaa`           | Address | `==` `!=` | An IPv6 address in an answer             | `dns.aaaa == 2001:db8::/32`      |

A message with several questions or answers matches if any of them does.
Unusual bytes in a name, such as a space or a dot inside a label, are written
as escapes (`\032`, `\.`), the way DNS tools write them.

## TLS

| Field     | Type | Operators | Meaning                                         | Example                    |
|-----------|------|-----------|-------------------------------------------------|----------------------------|
| `tls.sni` | Text | `==` `!=` `contains` | The server name the client asked for (SNI), case-insensitive | `tls.sni == example.com` |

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
