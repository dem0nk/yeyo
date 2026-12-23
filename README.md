<p align="center">
  <img alt="" src="docs/src/images/logo.svg" width="112">
</p>

<h1 align="center">yeyo</h1>

<p align="center">
  A packet sniffer for the terminal, with a live view and Wireshark-style display filters.
</p>

<p align="center">
  <a href="https://github.com/dem0nk/yeyo/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/dem0nk/yeyo"></a>
  <a href="https://github.com/dem0nk/yeyo/actions/workflows/release.yml"><img alt="Build" src="https://github.com/dem0nk/yeyo/actions/workflows/release.yml/badge.svg"></a>
  <a href="#license"><img alt="License: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue"></a>
  <a href="https://dem0nk.github.io/yeyo/"><img alt="Documentation" src="https://img.shields.io/badge/docs-dem0nk.github.io%2Fyeyo-informational"></a>
  <a href="https://dem0nk.github.io/yeyo/book/"><img alt="Book: Building yeyo" src="https://img.shields.io/badge/book-Building%20yeyo-informational"></a>
</p>

<p align="center">
  <img alt="yeyo's live view following an HTTP conversation" src="docs/src/images/live-view.gif" width="820">
</p>

yeyo captures live traffic or reads a `.pcap` file, shows it in a full-screen
terminal view, and narrows it down with display filters such as
`ip.addr == 10.0.0.0/8 && tcp.port == 443`. Piped into another program, it
prints one line per packet instead, or a JSON object with `--json`.

## Features

- **Live view:** a packet list to browse, with every header field and a hex
  dump of any packet, and a scrolling stream of TCP and UDP payloads, with client and server in different colours.
- **Follow a conversation:** isolate one connection, or every connection
  between a client and a server, with TCP segments put back in order.
- **Display filters:** addresses, networks, ports, protocols, and HTTP, DNS and
  TLS fields, combined with `&&`, `||` and `!`. Press `/` to change the filter live.
- **Capture filters:** standard BPF (`tcp port 80`), applied in the kernel.
- **Keywords:** credential-like words are highlighted wherever they appear and
  the values of matching form fields underlined; add your own with `-k` or a
  wordlist file with `-K`.
- **Files and pipes:** read and write pcap files; plain lines for `grep`
  and `less`, or `--json` for scripts.
- **Protocols:** Ethernet, VLAN, IPv4, IPv6, ARP, TCP, UDP, ICMP, ICMPv6,
  HTTP/1.x, DNS and TLS server names.
- **Robust:** written in safe Rust; malformed packets are reported, never
  crash it, and payload text is cleaned before it reaches your terminal.

## Install

**Linux and macOS:**

```bash
curl -fsSL https://raw.githubusercontent.com/dem0nk/yeyo/master/install.sh | sh
```

**Windows** (PowerShell): install [Npcap](https://npcap.com/#download) first,
then:

```powershell
irm https://raw.githubusercontent.com/dem0nk/yeyo/master/install.ps1 | iex
```

Run the same command again to update. Prebuilt archives for Linux, macOS and
Windows on x86-64 and ARM64 are on the
[releases page](https://github.com/dem0nk/yeyo/releases/latest). To build from
source with Rust and libpcap installed:

```bash
cargo install --git https://github.com/dem0nk/yeyo
```

See [Installation](https://dem0nk.github.io/yeyo/getting-started/installation.html)
for manual downloads, checksums, uninstalling and per-platform notes.

## Usage

```bash
yeyo -D                                          # list interfaces; the default is marked
sudo yeyo                                        # watch the default interface
sudo yeyo -i en0 -f 'not port 22'                # one interface, without SSH
sudo yeyo -Y 'http.request.method == POST'       # only HTTP form posts
sudo yeyo -w capture.pcap -Y 'udp.port == 53'    # save everything, show only DNS
sudo yeyo -k pin,otp -K words.txt                # highlight more keywords
yeyo -r capture.pcap | grep 'TCP \[S\]'          # new connections in a saved capture
yeyo -r capture.pcap --json -Y http | jq .http   # HTTP messages as JSON
```

Live capture needs root or capture permission; reading a file doesn't. See
[Permissions](https://dem0nk.github.io/yeyo/getting-started/permissions.html)
to capture without `sudo`.

In the live view, press `Tab` to browse packets, `Enter` for a packet's details,
`/` to change the display filter, `f` to follow a conversation, `w` to list the
keywords, `space` to pause, and `q` to quit. `yeyo --help` lists every option, filter field and key.

## Documentation

The full documentation is at **<https://dem0nk.github.io/yeyo/>**:

- [Your first capture](https://dem0nk.github.io/yeyo/getting-started/first-capture.html):
  a five-minute walkthrough
- [Display filters](https://dem0nk.github.io/yeyo/guide/display-filters.html):
  the filter language and how it matches
- [Reference](https://dem0nk.github.io/yeyo/reference/options.html):
  options, filter fields, keys and output format
- [Troubleshooting](https://dem0nk.github.io/yeyo/troubleshooting.html):
  common errors and their fixes

To learn how yeyo works inside, read
[*Building yeyo*](https://dem0nk.github.io/yeyo/book/), a book that teaches
Rust and packet sniffing by walking through this code, from the first byte to
a published release.

## Contributing

Bug reports and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md)
for setup, checks and conventions.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
