# Troubleshooting

Each entry starts with the message you see.

## Installing

### `yeyo-install: error: checksum mismatch`

The downloaded archive doesn't match the release's `SHA256SUMS`, so it was
damaged or changed on the way, and nothing was installed. Run the command
again; if it keeps failing, [open an issue](https://github.com/dem0nk/yeyo/issues/new).

### `yeyo-install: error: unsupported CPU` or `unsupported operating system`

yeyo is built for x86-64 and ARM64 on Linux, macOS and Windows. On anything
else, such as 32-bit ARM or FreeBSD,
[build it from source](getting-started/installation.md#build-from-source).

### `yeyo-install: error: ... is not writable and sudo is not available`

The script can't write to `/usr/local/bin` and has no `sudo` to ask. Install
into a folder you own instead, and add it to your `PATH`:

```bash
curl -fsSL https://raw.githubusercontent.com/dem0nk/yeyo/master/install.sh | YEYO_INSTALL_DIR="$HOME/.local/bin" sh
```

### `yeyo-install: error: could not download`

The release or the network couldn't be reached. Check your connection, and
that `YEYO_VERSION`, if set, names a release that exists, such as `v0.2.0`.

## Starting yeyo

### `Permission denied`

```
yeyo: cannot open en0: ... Permission denied
hint: capturing needs extra privileges; try running with sudo (on Windows, as Administrator)
```

Live capture needs extra rights. Run with `sudo`, or set up capture
permission once: see [Permissions](getting-started/permissions.md).

### `sudo: yeyo: command not found`

`sudo` doesn't use your normal `PATH`; it only searches a fixed list of
system folders. If yeyo is in `~/.cargo/bin` or `~/.local/bin`, `sudo` can't
find it. Either give the full path:

```bash
sudo "$(command -v yeyo)"
```

or move yeyo to a system folder:

```bash
sudo mv "$(command -v yeyo)" /usr/local/bin/
```

### macOS: "yeyo" cannot be opened

macOS says *"yeyo" Not Opened* or *cannot be opened because the developer
cannot be verified*. yeyo isn't signed with an Apple developer certificate,
and macOS blocks unsigned programs downloaded with a browser. Remove the
download mark once:

```bash
xattr -d com.apple.quarantine /usr/local/bin/yeyo
```

Use the path where you put yeyo. Files downloaded with `curl` or the
[install script](getting-started/installation.md#install-script) are never
marked.

### Windows: `wpcap.dll was not found`

Npcap isn't installed, or was installed without WinPcap compatibility.
Reinstall [Npcap](https://npcap.com/#download) with **Install Npcap in
WinPcap API-compatible Mode** ticked.

### Windows: `0xc000007b`

*The application was unable to start correctly (0xc000007b).* Windows loaded
a library built for a different CPU, for example an x64 `wpcap.dll` for the
ARM64 yeyo. Check that you downloaded the archive for your machine
(`windows-arm64` on Windows on ARM), and reinstall Npcap so it puts the
right libraries in place.

### `no capture device found`

yeyo found no interface that is up, connected and not loopback.

- Run `yeyo -D` to see every interface and its state.
- Pick one by name with `-i`.
- On Linux, listing interfaces can need the same permission as capturing:
  try `sudo yeyo -D`.
- On Windows, check that Npcap is installed and its service is running.

### The default interface is the wrong one

yeyo picks the first usable interface in the order the system lists them.
Choose another with `-i NAME`; `yeyo -D` shows the names.

## Filters

### `invalid display filter`

```
yeyo: invalid display filter 'tcp.port = 80': column 10: expected '=='
```

The column points at the problem. Common causes:

| You wrote              | Write                    |
|------------------------|--------------------------|
| `tcp.port = 80`        | `tcp.port == 80`         |
| `tcp port 80` (with `-Y`) | `tcp.port == 80` (BPF syntax belongs in `-f`) |
| `ip.addr > 10.0.0.1`   | `ip.addr == 10.0.0.0/24` (addresses only support `==` and `!=`) |
| `http.request.method == post` | `http.request.method == POST` (methods are case-sensitive) |

See the [field reference](reference/filter-fields.md).

### `invalid capture filter`

```
yeyo: invalid capture filter 'tcp.port == 80': syntax error
```

`-f` takes BPF syntax, as tcpdump does: `tcp port 80`. yeyo's own
`field == value` syntax belongs in `-Y`. See
[Capture filters](guide/capture-filters.md).

### My filter shows nothing

- **Is the traffic there?** Run without `-Y` and check the packets arrive.
- **Missing fields never match.** `tcp.port != 80` hides all UDP. Write
  `tcp && tcp.port != 80` if you mean "TCP except port 80". See
  [How matching works](guide/display-filters.md#how-matching-works).
- **HTTP fields need plain HTTP.** On HTTPS they're encrypted, so
  `http.host` never matches. Use `tls.sni` for the server name instead.
- **`tls.sni` needs TCP.** HTTP/3 runs over QUIC (UDP port 443), which
  encrypts even its first packet, so yeyo can't read its server name. The
  DNS lookup before it usually shows the name: try `dns.qry.name`.
- **The DNS fields need standard ports.** DNS has no signature in its bytes,
  so yeyo only reads it on ports 53, 5353 (mDNS) and 5355 (LLMNR). DNS over
  HTTPS or TLS is encrypted and can't match.
- **The capture filter came first.** `-f 'tcp port 80'` with
  `-Y 'udp.port == 53'` can never show anything.

### `invalid keywords`

```
yeyo: invalid keywords: words.txt line 12 may only use printable ASCII without spaces, '=' or '&'
```

A keyword from `-k` or `-K` is empty, too long or has a character yeyo can't
match. The message says which one: its position in the `-k` list, or its
line in the file. See [Keywords](guide/live-view.md#limits) for the rules.

## Capturing

### I only see my own traffic

That's normal on switched Ethernet and Wi-Fi: the network only delivers
other machines' traffic to them. To see more, capture on the machine whose
traffic you want, on a router, or through a switch's port mirroring.

### Everything is unreadable

Most traffic is encrypted (HTTPS, SSH, QUIC). yeyo shows the bytes it sees;
it can't decrypt them. Plain HTTP, DNS and many local-network protocols are
readable.

### `dropped by kernel` in the statistics

Packets arrived faster than yeyo read them and the kernel's buffer filled.
Raise it with `-B` (in KiB), for example `-B 65536`, or reduce the volume
with a capture filter (`-f`).

### `[1448 bytes missing]` in the stream

The receiver confirmed bytes that yeyo never saw, so they can't be shown. The
number is how many. Usually the kernel dropped packets (see the entry above) or
`-s` cut them short; a capture that started in the middle of a connection can miss
some too. Without `-s`, yeyo keeps whole packets.

### `This packet is no longer kept`

The live view keeps the newest 50,000 packets, up to 64 MiB, and the one you had
selected has been dropped to make room. Press `Esc` twice to go back to the newest
traffic. To keep everything, save the capture with `-w`, and narrow it with `-f`
when you read it back.

### The screen updates itself over SSH

Over SSH, each screen update is SSH traffic that yeyo captures, which
updates the screen again. Leave SSH out: `-f 'not port 22'`.

## Files

### `unsupported link type N`

The interface or file uses a link layer yeyo doesn't parse. yeyo supports
Ethernet (DLT 1), BSD loopback (DLT 0 and 108), raw IP (DLT 12, 101, 228
and 229) and Linux "cooked" captures (DLT 113 and 276). A common unsupported
one:

| N     | Link type                          | Instead                               |
|-------|------------------------------------|---------------------------------------|
| 127   | Wi-Fi monitor mode (radiotap)      | Capture in normal (managed) mode      |

### `refusing to overwrite the input file`

`-w` was given the same file as `-r`. Write to a different file.

## Still stuck?

[Open an issue](https://github.com/dem0nk/yeyo/issues/new) with the command
you ran, the full message, your operating system and the output of
`yeyo -V`.
