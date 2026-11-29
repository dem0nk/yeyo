# Usage

## Install prerequisites

**macOS:** libpcap is part of the system. Install the Xcode command line tools
if you haven't already:

```bash
xcode-select --install
```

**Debian / Ubuntu:**

```bash
sudo apt update
sudo apt install libpcap-dev
```

**Fedora:**

```bash
sudo dnf install libpcap-devel
```

Rust: <https://rustup.rs>

## Build

```bash
git clone https://github.com/dem0nk/yeyo.git
cd yeyo
cargo build --release
```

The binary lands at `target/release/yeyo`.

## Permissions

Reading a `.pcap` file (`-r`) needs no special rights. Capturing live traffic
does.

- **macOS:** run with `sudo`. If you installed Wireshark with its ChmodBPF
  helper, members of the `access_bpf` group can capture without `sudo`.
- **Linux:** run with `sudo`, or grant the binary the capture capability once:

  ```bash
  sudo setcap cap_net_raw,cap_net_admin=eip ./target/release/yeyo
  ```

Without permission yeyo stops with a hint:

```
yeyo: cannot open en0: ... Permission denied
hint: capturing needs extra privileges; try running with sudo
```

## Run

```bash
# list interfaces; the one yeyo picks by default is marked
./target/release/yeyo -D

# capture on the default interface (the first one that is up and connected)
sudo ./target/release/yeyo

# capture on a specific interface
sudo ./target/release/yeyo -i en0
```

When yeyo exits it prints capture statistics to stderr: packets captured and,
for live captures, packets received by the filter and dropped by the kernel.

## Options

| Flag                              | Meaning                                                                |
|-----------------------------------|------------------------------------------------------------------------|
| `-i, --interface <NAME>`          | Interface to capture on (e.g. `en0`, `eth0`)                           |
| `-r, --read <FILE>`               | Read packets from a `.pcap` file instead of a live interface           |
| `-w, --write <FILE>`              | Save every captured packet to a `.pcap` file                           |
| `-f, --capture-filter <BPF>`      | Capture filter in BPF syntax (e.g. `tcp port 80`)                      |
| `-Y, --display-filter <EXPR>`     | Display filter (see **[Filters](filters.md)**)                         |
| `-s, --snaplen <BYTES>`           | Keep only the first N bytes of each packet (1–262144, default 262144)  |
| `-p, --no-promiscuous-mode`       | Don't put the interface into promiscuous mode                          |
| `-B, --buffer-size <KiB>`         | Kernel buffer size in KiB (1–2097151); raise it if packets are dropped |
| `-D, --list-interfaces`           | List capture interfaces and exit                                       |
| `-h, --help` / `-V, --version`    | Print help / version                                                   |

Some flags don't combine:

- `-r` can't be used with `-i`, `-s`, `-p` or `-B`, which only apply to live
  capture.
- `-D` lists interfaces and exits, so it takes no other flags.
- `-w` refuses to overwrite the file being read with `-r`.

Notes:

- `-w` saves everything the capture filter lets through, whether or not it
  matches `-Y`.
- A bad `-Y` expression is reported before any capture starts, with the column
  of the problem:

  ```
  yeyo: invalid display filter 'tcp.port == 99999': column 13: '99999' is not a port (0-65535)
  ```

## The live view

When stdout is a terminal, yeyo opens a full-screen view:

```
╭ filter ──────────────────────────────────────────────╮
│ capture tcp port 80  │  display http                  │
│ follow none (f picks a conversation)                  │
╰───────────────────────────────────────────────────────╯
╭ packet ───────────────────────────────────────────────╮
│ 10.0.0.1:51000 > 10.0.0.2:80 TCP [PA] len 412         │
╰───────────────────────────────────────────────────────╯
╭ payload ──────────────────────────────────────────────╮
│ POST /login HTTP/1.1                                  │
│ Host: example.com                                     │
╰───────────────────────────────────────────────────────╯
╭ stream ───────────────────────────────────────────────╮
│ ...text of every TCP/UDP payload, in arrival order... │
╰───────────────────────────────────────────────────────╯
  q quit  space pause  c clear  f follow  ↑↓ scroll   12 packets | capturing
```

- **filter:** the capture and display filters in use, and what is being
  followed.
- **packet:** the newest matching packet.
- **payload:** that packet's payload as text.
- **stream:** payload text of TCP and UDP packets, in arrival order (the last
  64 KiB). Client text and server text get different colours. ICMP, ARP and
  other protocols appear in the packet and payload boxes, but not here.

### Keys

| Key                     | Action                                                   |
|-------------------------|----------------------------------------------------------|
| `q`, `Esc`, `Ctrl+C`    | Quit                                                     |
| `space`                 | Pause / resume (packets are counted but not shown)       |
| `c`                     | Clear the stream box                                     |
| `f`                     | Open the conversation picker, or stop following          |
| `↑` `↓` / `k` `j`       | Scroll one row                                           |
| `PgUp` `PgDn`           | Scroll one page                                          |
| `Home` / `g`            | Jump to the oldest row                                   |
| `End` / `G`             | Back to live (newest rows)                               |

While scrolled back, new data keeps arriving but the view stays put until you
press `End`.

### Following a conversation

Press `f` to open a list of recent TCP/UDP conversations, newest first.

| Key in the picker   | Action                                                                          |
|---------------------|---------------------------------------------------------------------------------|
| `↑` `↓` / `k` `j`   | Move                                                                            |
| `Enter`             | Follow this connection (one client port to one server port)                     |
| `s`                 | Follow the server: every connection from this client IP to this server IP:port, including new ones |
| `Esc` / `f`         | Close                                                                           |

The stream box then shows only that conversation, starting with what was
already captured. Press `f` again to return to the live stream.

The client is the side that sent the TCP SYN. For UDP, or a TCP connection
caught mid-way, it's the side that was seen first.

### Highlighting

- HTTP methods, status lines, header names and form or query keys are bold.
- These values are underlined in amber, since they are likely secrets:
  - `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie` headers;
  - form and query values whose key contains `pass`, `pwd`, `token`, `secret`,
    `apikey` or `api_key`, or is exactly `auth`.

## Piped output

When stdout is not a terminal (a pipe or a file), yeyo prints one line per
packet. Times are seconds since the first packet:

```
0.000000 10.0.0.1:51000 > 10.0.0.2:80 TCP [S] len 74
0.000213 [::1]:5353 > [2001:db8::1]:53 UDP len 99
0.001002 10.0.0.1 > 10.0.0.2 ICMP echo request id 1 seq 5 len 98
0.002500 ARP who-has 10.0.0.2 tell 10.0.0.1 len 42
0.003100 bad packet: truncated TCP header: needed 20 bytes, got 4, len 58
```

With a small `-s`, headers can be cut off. yeyo shows such a packet as far as
its bytes go and marks it `[cut]`, like tcpdump's `[|tcp]`:

```
0.275982 192.168.0.93:443 > 10.0.0.2:5000 TCP [A] [cut] len 66
```

A packet that wasn't cut but still has a broken header is a `bad packet`.

TCP flags are shown as letters: `F`IN, `S`YN, `R`ST, `P`SH, `A`CK, `U`RG,
`E`CE, C`W`R. When `-Y` is set, packets that can't be parsed are skipped
instead of printed as `bad packet`. `yeyo | head` exits quietly when `head`
closes the pipe.

## Examples

Watch HTTP logins on port 80:

```bash
sudo yeyo -i en0 -f "tcp port 80" -Y 'http.request.method == POST'
```

Save a capture while watching DNS:

```bash
sudo yeyo -i en0 -w dns.pcap -Y 'udp.port == 53'
```

Re-read a saved capture, keeping one host's traffic, as plain lines:

```bash
yeyo -r capture.pcap -Y 'ip.addr == 192.168.1.10' | less
```

Pings and neighbour discovery only:

```bash
sudo yeyo -Y 'icmp || icmpv6'
```

## Two kinds of filter

- **Capture filter** (`-f`): BPF syntax, applied by libpcap _before_ a packet
  reaches yeyo. Fast, coarse. Example: `tcp port 80`.
- **Display filter** (`-Y`): yeyo's own language, applied _after_ parsing.
  Richer, and can see HTTP fields. See **[Filters](filters.md)**.

Rule of thumb: use `-f` to cut down the firehose, `-Y` to search precisely.
