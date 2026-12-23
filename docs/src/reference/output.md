# Output format

When yeyo's standard output is not a terminal (a pipe or a file), it prints
one line per packet. The live view's packet list uses the same summary.

```
0.000000 10.0.0.1:51000 > 10.0.0.2:80 TCP [S] len 74
0.000213 [::1]:5353 > [2001:db8::1]:53 UDP len 99
0.001002 10.0.0.1 > 10.0.0.2 ICMP echo request id 1 seq 5 len 98
0.002500 ARP who-has 10.0.0.2 tell 10.0.0.1 len 42
0.003100 bad packet: truncated TCP header: needed 20 bytes, got 4, len 58
```

## Line structure

```
0.000213  [::1]:5353 > [2001:db8::1]:53 UDP  len 99
────────  ─────────────────────────────────  ──────
  time                 summary               length
```

| Part     | Meaning                                                                 |
|----------|-------------------------------------------------------------------------|
| Time     | Seconds since the first packet, to the microsecond. `?` if the packet has no readable timestamp. |
| Summary  | Who talked to whom, over what. See below.                               |
| `len N`  | The packet's length on the wire in bytes, including link-layer headers. |

## Summaries

| Packet          | Summary                                               |
|-----------------|-------------------------------------------------------|
| TCP             | `10.0.0.1:51000 > 10.0.0.2:80 TCP [PA]`               |
| UDP             | `10.0.0.1:5353 > 224.0.0.251:5353 UDP`                |
| ICMP            | `10.0.0.1 > 10.0.0.2 ICMP echo request id 1 seq 5`    |
| ICMPv6          | `fe80::1 > ff02::1 ICMPv6 neighbor advertisement`     |
| Other IP protocol | `10.0.0.1 > 10.0.0.2 proto 47`                      |
| IP fragment     | `10.0.0.1 > 10.0.0.2 fragment proto 17`               |
| ARP request     | `ARP who-has 10.0.0.2 tell 10.0.0.1`                  |
| ARP reply       | `ARP 10.0.0.2 is-at 52:54:00:12:34:56`                |
| Other Ethernet  | `ethertype 0x88cc`                                    |
| DNS query       | `10.0.0.1:40000 > 8.8.8.8:53 UDP DNS query A example.com` |
| DNS response    | `8.8.8.8:53 > 10.0.0.1:40000 UDP DNS response A example.com: 93.184.215.14` |
| DNS failure     | `8.8.8.8:53 > 10.0.0.1:40000 UDP DNS response A nope.example: NXDOMAIN` |
| TLS ClientHello | `10.0.0.1:51000 > 93.184.215.14:443 TCP [PA] TLS ClientHello example.com` |

IPv6 addresses with a port are written in brackets, `[2001:db8::1]:53`, so
the port can't be mistaken for part of the address.

Every ICMP and ICMPv6 message carries a **type** number that says what kind
of message it is: 8 is an echo request (a ping), 0 its reply, 3 "destination
unreachable", and so on. yeyo names the common types (see
[ICMP fields](filter-fields.md#icmp)). Any other type is shown by its number,
for example `type 13` for an ICMP timestamp request.

DNS and TLS are added after the TCP or UDP part. A DNS line gives the record
type asked for and the name; a response adds its answers after a colon:
addresses, alias names, or the type of any other record, and the response
code when it isn't `NOERROR`. A TLS line gives the server name from the
ClientHello. A query or ClientHello line ends with the name, then `len N`, so
`awk '{print $(NF-2)}'` picks the name out.

A **fragment** is a later piece of an IP packet that was split in transit;
only the first piece carries the TCP or UDP header, so later pieces show
only the protocol number.

## TCP flags

The letters in brackets are the TCP flags that are set:

| Letter | Flag | Meaning                                      |
|--------|------|----------------------------------------------|
| `S`    | SYN  | Open a connection                            |
| `A`    | ACK  | Acknowledges received data                   |
| `P`    | PSH  | Deliver this data to the application now     |
| `F`    | FIN  | Close a connection, gracefully               |
| `R`    | RST  | Reset: abort a connection                    |
| `U`    | URG  | Urgent data                                  |
| `E`    | ECE  | Congestion notification echo                 |
| `W`    | CWR  | Congestion window reduced                    |

A segment with no flags shows `[none]`. A TCP handshake looks like `[S]`,
`[SA]`, `[A]`.

## Cut and broken packets

**`[cut]`** means the packet was captured only partly, because of a small
[`-s` snaplen](options.md#-s---snaplen-bytes), and a header ended early. yeyo
shows what it could read:

```
0.275982 192.168.0.93:443 > 10.0.0.2:5000 TCP [A] [cut] len 66
```

**`bad packet`** means the packet was captured whole but a header is wrong:
too short for what it claims, or containing impossible values. The message
says which layer and why:

```
0.003100 bad packet: truncated TCP header: needed 20 bytes, got 4, len 58
0.004200 bad packet: malformed IPv4 header: header length 12, minimum 20, len 60
```

With a display filter set, broken packets are skipped instead.

## Statistics

On exit, yeyo prints capture statistics to **stderr**, so they don't mix with
the packet lines:

```
1520 packets captured
1534 packets received by filter
0 packets dropped by kernel
```

| Line                   | Meaning                                                          |
|------------------------|------------------------------------------------------------------|
| `captured`             | Packets yeyo read                                                |
| `received by filter`   | Packets that matched the capture filter (live capture only)      |
| `dropped by kernel`    | Packets lost because the capture buffer was full; raise [`-B`](options.md#-b---buffer-size-kib) |
| `dropped by interface` | Packets lost by the network card or driver; shown only when non-zero |

Reading a file prints only the `captured` line.
