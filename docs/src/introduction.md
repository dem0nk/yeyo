# yeyo

<p class="lead">
A packet sniffer for the terminal. yeyo captures live traffic or reads a
<code>.pcap</code> file, shows it in a full-screen live view, and narrows it
down with Wireshark-style display filters.
</p>

<img class="screenshot" src="images/live-view.gif" alt="yeyo's live view following an HTTP conversation">

```bash
sudo yeyo -f 'tcp port 80' -Y 'http.request.method == POST'
```

## Features

- **Live view.** A packet list to browse, with every header field and a hex
  dump of any packet, and a scrolling stream of TCP and UDP payloads, with client and server in different colours.
- **TCP streams in order.** Out-of-order segments are put right, repeats are
  dropped and missing bytes are marked.
- **Follow a conversation.** Pick one connection, or every connection to a
  server, and see only its traffic.
- **Display filters.** `ip.addr == 10.0.0.0/8 && tcp.port == 443`, with HTTP,
  DNS and TLS fields such as `http.host`, `dns.qry.name` and `tls.sni`. Press
  `/` to change the filter while capturing.
- **Names behind encrypted traffic.** DNS lookups and the server name of each
  TLS connection are shown on the packet line, even when a ClientHello spans
  several TCP segments.
- **Capture filters.** Standard BPF (`tcp port 80`), applied in the kernel
  before yeyo sees a packet.
- **Keywords.** Credential-like words are highlighted wherever they appear,
  and the values of matching form fields are underlined. Add your own with
  `-k`, or a wordlist file with `-K`.
- **Scriptable.** Piped into another program, yeyo prints one line per packet;
  with `--json`, one JSON object.
- **Files.** Read `.pcap` files with `-r`; save captures with `-w`.
- **Safe with hostile traffic.** Every parser checks lengths before reading,
  malformed packets are reported instead of crashing yeyo, and payload text is
  cleaned before it reaches your terminal.

## Protocols

| Layer       | Protocols                                         |
|-------------|---------------------------------------------------|
| Link        | Ethernet (with VLAN tags), BSD loopback, raw IP, Linux `any` |
| Network     | IPv4, IPv6 (with extension headers), ARP          |
| Transport   | TCP, UDP, ICMP, ICMPv6                            |
| Application | HTTP/1.x requests and responses, URL-encoded forms, DNS, TLS server names |

## Platforms

yeyo runs on Linux, macOS and Windows, on x86-64 and ARM64. Every release has
a ready-to-run binary for each.

| Platform | Needs                                                   |
|----------|---------------------------------------------------------|
| Linux    | Nothing. The binary is static and runs on any distro.   |
| macOS    | Nothing. libpcap ships with the system.                 |
| Windows  | [Npcap](https://npcap.com), the capture driver Wireshark uses. |

## Where to go next

| If you want to…                         | Read                                                       |
|-----------------------------------------|------------------------------------------------------------|
| Install yeyo                            | [Installation](getting-started/installation.md)            |
| Learn the basics in five minutes        | [Your first capture](getting-started/first-capture.md)     |
| Find a flag, field or key               | [Reference](reference/options.md)                          |
| Fix an error                            | [Troubleshooting](troubleshooting.md)                      |
| Contribute                              | [CONTRIBUTING.md](https://github.com/dem0nk/yeyo/blob/master/CONTRIBUTING.md) and [Architecture](architecture.md) |
| Learn how yeyo is built, and the Rust behind it | [*Building yeyo*](https://dem0nk.github.io/yeyo/book/) |

yeyo is free software, licensed under either of
[MIT](https://github.com/dem0nk/yeyo/blob/master/LICENSE-MIT) or
[Apache-2.0](https://github.com/dem0nk/yeyo/blob/master/LICENSE-APACHE), at
your option.
