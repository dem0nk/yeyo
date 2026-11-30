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

### Download

Prebuilt binaries are on the
[Releases](https://github.com/dem0nk/yeyo/releases/latest) page:

| File                        | Machine                                   |
|-----------------------------|-------------------------------------------|
| `yeyo-linux-amd64.tar.gz`   | Linux, x86-64 (any distro; static binary) |
| `yeyo-linux-arm64.tar.gz`   | Linux, ARM64 (any distro; static binary)  |
| `yeyo-macos-amd64.tar.gz`   | Mac with an Intel chip                    |
| `yeyo-macos-arm64.tar.gz`   | Mac with Apple silicon (M1 and later)     |
| `yeyo-windows-amd64.zip`    | Windows, x86-64                           |
| `yeyo-windows-arm64.zip`    | Windows on ARM                            |

Linux and macOS (pick your file):

```bash
curl -LO https://github.com/dem0nk/yeyo/releases/latest/download/yeyo-linux-amd64.tar.gz
tar -xzf yeyo-linux-amd64.tar.gz
sudo mv yeyo-linux-amd64/yeyo /usr/local/bin/
```

- **macOS:** a binary downloaded with a browser is blocked as "cannot be
  verified". Run `xattr -d com.apple.quarantine yeyo` once to allow it;
  downloads made with `curl` aren't affected.
- **Windows:** install [Npcap](https://npcap.com) first, keeping "WinPcap
  API-compatible mode" ticked. Then unzip and run `yeyo.exe` from Windows
  Terminal.
- **Check a download** against the release's `SHA256SUMS`:
  `sha256sum -c SHA256SUMS --ignore-missing` (macOS: `shasum -a 256 -c ...`).

### Build from source

You need Rust (<https://rustup.rs>) and libpcap:

```bash
xcode-select --install              # macOS (libpcap ships with the system)
sudo apt install libpcap-dev        # Debian / Ubuntu
sudo dnf install libpcap-devel      # Fedora
```

```bash
git clone https://github.com/dem0nk/yeyo.git
cd yeyo
cargo install --path .              # or: cargo build --release
```

On Windows, building also needs the
[Npcap SDK](https://npcap.com/#download); point `LIBPCAP_LIBDIR` at its
`Lib\x64` folder.

## Permissions

Reading a file with `-r` needs no special rights. Live capture does:

- **macOS:** run with `sudo`, or install Wireshark's ChmodBPF helper and join
  the `access_bpf` group.
- **Linux:** run with `sudo`, or grant the capability once:
  `sudo setcap cap_net_raw,cap_net_admin=eip "$(which yeyo)"`.
- **Windows:** no extra step, unless Npcap was installed for administrators
  only; then run the terminal as Administrator.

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
