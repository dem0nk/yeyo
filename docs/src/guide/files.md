# Reading and saving files

yeyo reads and writes the **pcap** format, the standard capture format that
Wireshark, tcpdump and most network tools understand.

## Save a capture

```bash
sudo yeyo -w capture.pcap
```

`-w` saves **every packet the capture filter lets through**, whether or not it
matches your display filter. That way you can capture broadly, watch
narrowly, and still have everything afterwards:

```bash
# save all DNS and HTTP, but only watch DNS
sudo yeyo -f 'port 53 or port 80' -w capture.pcap -Y 'udp.port == 53'
```

To save less, use a [capture filter](capture-filters.md) (`-f`), which
decides what reaches the file.

The file is written as packets arrive and is complete once yeyo exits,
including when you quit with `q` or `Ctrl+C`. If the file exists, it's
overwritten.

## Read a capture

```bash
yeyo -r capture.pcap
```

Reading a file needs no special permissions. Both filters still apply:

```bash
yeyo -r capture.pcap -f 'host 10.0.0.5' -Y 'tcp.port == 443'
```

The options that only make sense for a live interface (`-i`, `-s`, `-p` and
`-B`) can't be combined with `-r`.

In the live view, the status changes to `ended` when the whole file has been
read. The view stays open so you can browse packets, change the filter, scroll and
follow conversations;
press `q` to quit.

## Re-filter a capture into a new file

`-r` and `-w` work together. The output gets every packet that passes the
capture filter:

```bash
yeyo -r big.pcap -f 'tcp port 443' -w https-only.pcap
```

yeyo refuses to write to the file it's reading, since that would destroy the
input.

## Timestamps

The live view and plain lines show time in seconds since the first packet.
A packet with a timestamp yeyo can't read (for example, a corrupted record in
a file) shows `?` in place of the time.

## Pipe to other tools

When yeyo's output isn't a terminal, it prints one line per packet. That
turns a capture into text other programs can search and count:

```bash
# page through a capture
yeyo -r capture.pcap | less

# every packet to or from one host
yeyo -r capture.pcap -Y 'ip.addr == 10.0.0.5' > host.txt

# count the TCP packets
yeyo -r capture.pcap | grep -c ' TCP '

# stop after the first 20 lines
sudo yeyo | head -20

# every host looked up or connected to, once each, in order of first use
yeyo -r capture.pcap -Y 'dns.flags.response == 0 || tls.sni' \
  | awk '!seen[$(NF-2)]++ {print $1, $(NF-2)}'
```

When the reading program stops early, as `head` does, yeyo exits quietly.
Capture statistics go to stderr, so they don't end up in your output file.

For anything more precise than text matching, `--json` prints one JSON object per
packet, which tools such as [jq](https://jqlang.org) can read:

```bash
# every URL requested over plain HTTP
yeyo -r capture.pcap --json -Y http.request.uri | jq -r '.http.host + .http.uri'
```

Both formats are described in [Output format](../reference/output.md).

## Compatibility

| Format                  | Read with `-r` | Written by `-w` |
|-------------------------|----------------|-----------------|
| pcap (`.pcap`, `.cap`)  | Yes            | Yes             |
| pcapng (`.pcapng`)      | Yes, when libpcap supports it (all release builds do) | No |

yeyo understands these link layers: Ethernet (with VLAN tags), BSD loopback,
raw IP, and the "cooked" format of Linux's `any` pseudo-interface. A file
recorded on another link layer, such as a Wi-Fi monitor-mode capture, is
rejected with
`unsupported link type`; see
[Troubleshooting](../troubleshooting.md#unsupported-link-type-n).
