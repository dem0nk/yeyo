# Usage

## Install

### Download a release

Each [release](https://github.com/dem0nk/yeyo/releases/latest) has a
ready-to-run binary for six machines:

| File                        | Machine                                   |
|-----------------------------|-------------------------------------------|
| `yeyo-linux-amd64.tar.gz`   | Linux, x86-64                             |
| `yeyo-linux-arm64.tar.gz`   | Linux, ARM64 (Raspberry Pi 4/5, Graviton) |
| `yeyo-macos-amd64.tar.gz`   | Mac with an Intel chip                    |
| `yeyo-macos-arm64.tar.gz`   | Mac with Apple silicon (M1 and later)     |
| `yeyo-windows-amd64.zip`    | Windows, x86-64                           |
| `yeyo-windows-arm64.zip`    | Windows on ARM                            |

Not sure which one? `uname -sm` prints e.g. `Linux x86_64` (amd64) or
`Darwin arm64` (Apple silicon). On Windows, Settings → System → About shows
"x64-based" or "ARM-based".

Every archive holds the `yeyo` binary (`yeyo.exe` on Windows), the README and
the two licenses.

#### Linux

The Linux binaries are static: they carry everything they need, including
libpcap, and run on any distribution without installing anything.

```bash
curl -LO https://github.com/dem0nk/yeyo/releases/latest/download/yeyo-linux-amd64.tar.gz
tar -xzf yeyo-linux-amd64.tar.gz
sudo mv yeyo-linux-amd64/yeyo /usr/local/bin/
yeyo -V
```

No root? Put it in `~/.local/bin` instead, which most distributions already
have on your `PATH`.

#### macOS

```bash
curl -LO https://github.com/dem0nk/yeyo/releases/latest/download/yeyo-macos-arm64.tar.gz
tar -xzf yeyo-macos-arm64.tar.gz
sudo mv yeyo-macos-arm64/yeyo /usr/local/bin/
yeyo -V
```

yeyo isn't signed with an Apple developer certificate. If you download the
archive with a browser, macOS marks it as "downloaded from the internet" and
refuses to start the binary ("cannot be opened because the developer cannot be
verified"). Remove that mark once:

```bash
xattr -d com.apple.quarantine /usr/local/bin/yeyo
```

Files downloaded with `curl`, as above, are never marked.

#### Windows

1. Install [Npcap](https://npcap.com), the capture driver Wireshark also uses.
   Keep **"Install Npcap in WinPcap API-compatible Mode"** ticked; yeyo looks
   for its `wpcap.dll`.
2. Unzip `yeyo-windows-amd64.zip` (or `-arm64`) somewhere, e.g.
   `C:\Tools\yeyo`.
3. To run it from any folder, add that folder to `Path`: Start → "Edit
   environment variables for your account" → `Path` → New.
4. Open **Windows Terminal** and run `yeyo -D`.

If Windows says **"wpcap.dll was not found"**, Npcap is missing or was
installed without WinPcap compatibility mode; reinstall it with that option.

Interface names on Windows look like `\Device\NPF_{4F1C…}`. `yeyo -D` lists
each with a readable description, and yeyo picks a sensible default when `-i`
is not given, so you rarely need to type one.

#### Check a download

Each release also has a `SHA256SUMS` file. Put it next to the archive and run:

```bash
sha256sum -c SHA256SUMS --ignore-missing          # Linux
shasum -a 256 -c SHA256SUMS --ignore-missing      # macOS
```

On Windows, compare `Get-FileHash yeyo-windows-amd64.zip` with the line in
`SHA256SUMS`.

### Build from source

You need Rust (<https://rustup.rs>) and libpcap's development files.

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

**Windows:** install Npcap as above, download the
[Npcap SDK](https://npcap.com/#download), and set `LIBPCAP_LIBDIR` to its
`Lib\x64` folder (`Lib\ARM64` on Windows on ARM).

Then:

```bash
git clone https://github.com/dem0nk/yeyo.git
cd yeyo
cargo install --path .
```

`cargo install` puts `yeyo` in `~/.cargo/bin`, which rustup adds to your
`PATH`. `cargo build --release` instead leaves it at `target/release/yeyo`.

## Permissions

Reading a `.pcap` file (`-r`) needs no special rights. Capturing live traffic
does.

- **macOS:** run with `sudo`. If you installed Wireshark with its ChmodBPF
  helper, members of the `access_bpf` group can capture without `sudo`.
- **Linux:** run with `sudo`, or grant the binary the capture capability once:

  ```bash
  sudo setcap cap_net_raw,cap_net_admin=eip "$(which yeyo)"
  ```

- **Windows:** nothing extra by default. If Npcap was installed with
  "Restrict Npcap driver's access to Administrators only", run Windows
  Terminal as Administrator.

Without permission yeyo stops with a hint:

```
yeyo: cannot open en0: ... Permission denied
hint: capturing needs extra privileges; try running with sudo (on Windows, as Administrator)
```

## Run

```bash
# list interfaces; the one yeyo picks by default is marked
yeyo -D

# capture on the default interface (the first one that is up and connected)
sudo yeyo

# capture on a specific interface
sudo yeyo -i en0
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
