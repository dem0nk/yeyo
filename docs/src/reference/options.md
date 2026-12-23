# Command-line options

```
yeyo [OPTIONS]
```

With no options, yeyo captures on the [default interface](#-i---interface-name)
and shows the live view.

## Summary

| Option                           | Short | Takes   | Default            |
|----------------------------------|-------|---------|--------------------|
| [`--interface`](#-i---interface-name) | `-i` | NAME   | first usable interface |
| [`--read`](#-r---read-file)      | `-r`  | FILE    | live capture       |
| [`--write`](#-w---write-file)    | `-w`  | FILE    | don't save         |
| [`--capture-filter`](#-f---capture-filter-bpf) | `-f` | BPF | all packets |
| [`--display-filter`](#-y---display-filter-expr) | `-Y` | EXPR | show all |
| [`--keywords`](#-k---keywords-list) | `-k` | LIST | built-in keywords only |
| [`--keywords-file`](#-k---keywords-file-file) | `-K` | FILE | none |
| [`--snaplen`](#-s---snaplen-bytes) | `-s` | BYTES   | 262144             |
| [`--no-promiscuous-mode`](#-p---no-promiscuous-mode) | `-p` | | promiscuous on |
| [`--buffer-size`](#-b---buffer-size-kib) | `-B` | KiB | the system's default |
| [`--json`](#--json)              |       |         | text lines or the live view |
| [`--list-interfaces`](#-d---list-interfaces) | `-D` |  |                  |
| `--help`                         | `-h`  |         |                    |
| `--version`                      | `-V`  |         |                    |

`-h` prints a short help; `--help` adds the filter fields, keys, keyword
rules and permission notes.

## Options

### `-i, --interface <NAME>`

The interface to capture on, such as `en0`, `eth0` or, on Windows,
`\Device\NPF_{…}`. `yeyo -D` lists the names.

Without `-i`, yeyo uses the first interface that is up, running, connected
and not loopback. On Windows it also skips the internal "WAN Miniport"
adapters. `yeyo -D` marks the one it will pick.

On Linux, `-i any` captures on every interface at once. It has no promiscuous
mode, so you only see traffic to and from this machine.

### `-r, --read <FILE>`

Read packets from a pcap file instead of a live interface. Needs no special
permissions. See [Reading and saving files](../guide/files.md).

### `-w, --write <FILE>`

Save every packet that passes the capture filter to a pcap file, whether or
not it matches `-Y`. Overwrites an existing file, but refuses to overwrite
the file given to `-r`.

### `-f, --capture-filter <BPF>`

A capture filter in BPF syntax, such as `tcp port 80`, applied before yeyo
sees a packet. See [Capture filters](../guide/capture-filters.md).

### `-Y, --display-filter <EXPR>`

A display filter in yeyo's language, such as `tcp.port == 443`, applied after
parsing. Checked before capture starts. In the live view, `/` changes it. See
[Display filters](../guide/display-filters.md).

### `-k, --keywords <LIST>`

More keywords, comma-separated, such as `pam,boom`. They're added to the
built-in `pass`, `pwd`, `token`, `secret`, `apikey`, `api_key` and `auth`.
The live view highlights every keyword wherever it appears, ignoring case,
and underlines the value of a form or query key that contains one. See
[Keywords](../guide/live-view.md#keywords).

### `-K, --keywords-file <FILE>`

Reads more keywords from a file, one per line; blank lines and lines starting
with `#` are skipped. Combines with `-k`. At most 10 MiB, and 100,000
keywords in total. Each keyword is up to 64 printable ASCII characters,
without spaces, `=` or `&`.

### `-s, --snaplen <BYTES>`

Keep only the first `BYTES` bytes of each packet, from 1 to 262144. The
default, 262144, keeps whole packets.

A small snaplen saves memory and disk space when you only need headers. If it
cuts a header short, yeyo shows the packet as far as its bytes go and marks
it `[cut]`.

### `-p, --no-promiscuous-mode`

Don't put the interface into promiscuous mode. In promiscuous mode the
network card passes up every frame it sees, including frames addressed to
other machines on a shared network. With `-p`, yeyo only sees traffic to and
from this machine (plus broadcasts).

On most modern switched and Wi-Fi networks, you only receive your own traffic
either way.

### `-B, --buffer-size <KiB>`

The size of the kernel's capture buffer in KiB, from 1 to 2097151. Packets
wait in this buffer until yeyo reads them. If the statistics yeyo prints on
exit report packets `dropped by kernel`, raise it:

```bash
sudo yeyo -B 65536      # 64 MiB
```

### `--json`

Print one JSON object per packet, one per line, instead of text lines or the live
view. It applies even when the output is a terminal. The fields are listed in
[Output format](output.md#json).

### `-D, --list-interfaces`

List capture interfaces with their descriptions and states, mark the default,
and exit. Takes no other options.

```console
$ yeyo -D
1. en0 [Up, Running, Wireless, Associated] (default)
2. lo0 [Up, Running, Loopback]
```

## Combinations

| Combination                   | Result                                         |
|-------------------------------|------------------------------------------------|
| `-r` with `-i`, `-s`, `-p` or `-B` | Error: those only apply to live capture   |
| `-D` with anything            | Error: `-D` lists and exits                    |
| `-k` or `-K` when piped or with `--json` | Checked, but has no effect: only the live view highlights |
| `-r FILE -w FILE` (same file) | Error: yeyo won't overwrite its input          |
| `-r` with `-w`                | Copies the packets that pass `-f` to a new file |

## Output and exit status

- **Terminal:** the [live view](../guide/live-view.md).
- **Pipe or file:** one [line per packet](output.md).
- **With `--json`:** one [JSON object per packet](output.md#json), wherever it goes.
- **On exit:** capture statistics are printed to stderr.

| Status | Meaning                                                    |
|--------|------------------------------------------------------------|
| `0`    | Success                                                    |
| `1`    | An error while running, printed to stderr after `yeyo:`    |
| `2`    | Invalid command-line arguments; the usage message explains |
