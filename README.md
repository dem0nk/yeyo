# yeyo

A packet sniffer for the terminal. yeyo captures live traffic or reads a
`.pcap` file, shows it in a full-screen live view, and filters it with
Wireshark-style display filters.

```
$ yeyo -r capture.pcap | head -4
0.000000 10.0.0.1:51000 > 10.0.0.2:80 TCP [S] len 74
0.000213 [::1]:5353 > [2001:db8::1]:53 UDP len 99
0.001002 10.0.0.1 > 10.0.0.2 ICMP echo request id 1 seq 5 len 98
0.002500 ARP who-has 10.0.0.2 tell 10.0.0.1 len 42
```

- **Live view:** the newest packet, its payload as text, and a scrolling stream
  of TCP and UDP payloads, with client and server in different colours.
- **Display filters (`-Y`):** `tcp.port == 443`, `ip.addr == 10.0.0.0/8`,
  `http.request.method == POST`, combined with `&&`, `||` and `!`.
- **Follow a conversation:** pick one connection, or every connection to a
  server, and see only its stream.
- **Secret highlighting:** `Authorization` and `Cookie` headers and
  password-like form values are underlined.
- **Plain lines when piped:** one line per packet for `grep`, `less` or a file.
  Packets cut short by a small `-s` are shown as far as they go and marked
  `[cut]`.
- **Ethernet, IPv4, IPv6, TCP, UDP, ICMP, ICMPv6, ARP and HTTP/1.x.**

## Install

yeyo needs Rust (<https://rustup.rs>) and libpcap.

```bash
xcode-select --install              # macOS (libpcap ships with the system)
sudo apt install libpcap-dev        # Debian / Ubuntu
sudo dnf install libpcap-devel      # Fedora
```

Then build it:

```bash
git clone https://github.com/dem0nk/yeyo.git
cd yeyo
cargo build --release               # binary: target/release/yeyo
```

Or install it onto your `PATH`:

```bash
cargo install --path .
```

## Permissions

Reading a file with `-r` needs no special rights. Live capture does:

- **macOS:** run with `sudo`, or install Wireshark's ChmodBPF helper and join
  the `access_bpf` group.
- **Linux:** run with `sudo`, or grant the capability once:
  `sudo setcap cap_net_raw,cap_net_admin=eip "$(which yeyo)"`.

## Quick start

```bash
yeyo -D                                       # list interfaces (default marked)
sudo yeyo -i en0                              # watch everything on en0
sudo yeyo -f 'tcp port 80' -Y 'http.request.method == POST'
sudo yeyo -w dns.pcap -Y 'udp.port == 53'     # save everything, show only DNS
yeyo -r dns.pcap -Y 'ip.addr == 10.0.0.0/8' | less
```

`-f` is a BPF capture filter (tcpdump syntax), applied before yeyo sees a
packet. `-Y` is yeyo's display filter, applied after parsing. `yeyo --help`
lists every flag and filter field.

## Keys

| Key                    | Action                                   |
|------------------------|------------------------------------------|
| `q`, `Esc`, `Ctrl+C`   | Quit                                     |
| `space`                | Pause / resume                           |
| `c`                    | Clear the stream                         |
| `f`                    | Follow a conversation, or stop following |
| `↑` `↓` / `k` `j`      | Scroll                                   |
| `PgUp` `PgDn`          | Scroll a page                            |
| `Home` `g` / `End` `G` | Oldest / back to live                    |

In the picker, `Enter` follows one connection and `s` follows the server.

## Documentation

The full guide is at <https://dem0nk.github.io/yeyo/>:

- [Usage](https://dem0nk.github.io/yeyo/usage.html): every flag, the live
  view, piped output
- [Filters](https://dem0nk.github.io/yeyo/filters.html): the display filter
  language
- [Architecture](https://dem0nk.github.io/yeyo/architecture.html): how the
  pipeline fits together
- [Contributing](https://dem0nk.github.io/yeyo/contributing.html): setup,
  checks and conventions

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
