# yeyo

A packet sniffer written in Rust. yeyo captures packets with libpcap, parses
them into typed structures, lets you narrow them down with a Wireshark-style
display filter, and shows them in a live terminal view, or as one line per
packet when its output is piped.

## What it does

```
capture   →  packet         →  dissect       →  filter     →  render
(libpcap)    (Ethernet, IP,     (HTTP, form      (-Y expr)     (live TUI, or
              TCP, UDP, ICMP,    bodies)                        plain lines)
              ARP)
```

- **Live view.** The latest packet, its payload, and a "follow" stream that
  puts a whole conversation's text in one place, coloured by client and server.
  HTTP methods and headers are highlighted, and likely secrets (auth headers,
  cookies, password and token fields) are underlined.
- **Two filters.** A BPF capture filter (`-f`) runs in the kernel before yeyo
  sees anything. A display filter (`-Y`) runs on parsed packets and can look at
  HTTP fields.
- **Files.** Read a `.pcap` file with `-r`, save a capture with `-w`.
- **Safe with hostile traffic.** Every parser checks lengths before reading.
  Malformed packets become errors, never crashes, and payload text is cleaned
  before it reaches your terminal.

## Platforms

yeyo runs on Linux, macOS and Windows, on both x86-64 and ARM64. Each
[release](https://github.com/dem0nk/yeyo/releases/latest) has a ready-to-run
binary for all six; see **[Usage](usage.md#install)**.

- **Linux:** nothing to install; the binary is static.
- **macOS:** nothing to install; libpcap ships with the system.
- **Windows:** install [Npcap](https://npcap.com) first.

Capturing live traffic needs root or capture permission. Reading a `.pcap` file
doesn't.

## Pages

- **[Usage](usage.md)**: install, run, options, the live view
- **[Filters](filters.md)**: the display-filter language, every field and operator
- **[Architecture](architecture.md)**: how the pipeline and modules fit together
- **[Contributing](contributing.md)**: dev setup, conventions, where things go
