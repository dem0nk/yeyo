# Your first capture

This walkthrough takes about five minutes. You'll pick an interface, watch
live traffic, narrow it down with a filter, follow one conversation, and save
what you captured to a file.

You need yeyo [installed](installation.md) and permission to capture, which
on Linux and macOS means running it with `sudo` (see
[Permissions](permissions.md) for alternatives).

## 1. Pick an interface

A network interface is a connection your computer can send traffic through:
Wi-Fi, Ethernet, a VPN tunnel, loopback. List them:

```console
$ yeyo -D
1. en0 [Up, Running, Wireless, Associated] (default)
2. awdl0 [Up, Running, Wireless, Not associated]
3. lo0 [Up, Running, Loopback]
4. utun0 [Up, Running]
```

The one marked `(default)` is what yeyo captures on when you don't pass `-i`:
the first interface that is up, connected and not loopback. Usually that's
the one carrying your internet traffic.

## 2. Watch live traffic

```bash
sudo yeyo
```

yeyo opens a full-screen view. Open a website in your browser and packets
start arriving:

```text
╭ filter ──────────────────────────────────────────────────╮╭ keywords (7) ────────────────────────╮
│ capture all packets  │  display none                     ││ pass  pwd  token  secret  apikey     │
│ follow none (f picks a conversation)                     ││ api_key  auth                        │
╰──────────────────────────────────────────────────────────╯╰──────────────────────────────────────╯
╭ packets ─────────────────────────────────────────────────────────────────────────────────────────╮
│     9   0.111060  93.184.215.14:443 > 192.168.1.20:52144 TCP [PA] len 89                         │
│    10   0.120803  192.168.1.20:52144 > 93.184.215.14:443 TCP [PA] len 87                         │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯
╭ payload ─────────────────────────────────────────────────────────────────────────────────────────╮
│ .....I.P?E.=y&.G.d........A...`.                                                                 │
│                                                                                                  │
│                                                                                                  │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯
╭ stream ──────────────────────────────────────────────────────────────────────────────────────────╮
│ .............example.com.....                                                                    │
│ .............example.com..............,..]...                                                    │
│ .....I.P?E.=y&.G.d........A...`.                                                                 │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯
  q  quit   space  pause   /  filter   tab  packets   enter  details   c  clear   10 packets | capturing
```

Most of the web uses HTTPS, so payloads are encrypted and look like noise.
That's expected: a sniffer sees the bytes, not what they mean once
decrypted. Press `space` to pause and `space` again to resume.

The **packets** box lists what passed by. Press `Tab` to move into it, `↑` and
`↓` to pick a packet, and `Enter` to see its header fields and bytes. `Esc`
closes the details, and `Esc` again takes you back to the newest traffic.

The keywords box in the top right lists the words yeyo highlights; press `w`
to see them all. Every box is explained in
[The live view](../guide/live-view.md).

## 3. Narrow it down

Press `/`, type `dns` and press `Enter`. Only DNS is left: the lookups your
computer makes to turn names into addresses. Visit a site you haven't opened
recently, and its name appears in the packet list.

What you typed is a **display filter**: yeyo parses every packet and shows only
those that match. It applies to the packets already captured too. Press `/`,
`Ctrl+U` and `Enter` to see everything again.

To start with a filter, pass it with `-Y`. Press `q` to quit (yeyo prints how
many packets it saw), then run:

```bash
sudo yeyo -Y dns
```

Filters combine with `&&` (and), `||` (or) and `!` (not):

```bash
sudo yeyo -Y 'tcp.port == 443 && ip.addr == 1.1.1.1'
```

[Display filters](../guide/display-filters.md) covers the whole language.

## 4. See readable HTTP

Plain HTTP (port 80) isn't encrypted, so yeyo can show it in full. In one
terminal:

```bash
sudo yeyo -f 'tcp port 80'
```

In another:

```bash
curl http://example.com
```

The request line `GET / HTTP/1.1`, its headers and the HTML that comes back
all appear in the stream box: your machine's text in one colour, the
server's in another.

## 5. Spot secrets

yeyo highlights **keywords**, the usual names of credential fields such as
`pass`, `token` and `auth`, wherever they appear, and underlines the value
after a matching form field. With yeyo still capturing port 80, send a fake
login:

```bash
curl -d 'user=demo&password=hunter2' http://example.com/
```

In the stream, `pass` in `password` has a yellow background and `hunter2` is
underlined. Add words of your own with `-k`:

```bash
sudo yeyo -f 'tcp port 80' -k user,demo
```

Press `w` to see every keyword yeyo is looking for.

## 6. Follow one conversation

On a busy network the stream box mixes many conversations. Press `f` to open
the picker, move to a connection with `↑` and `↓`, and press `Enter`. The
stream and the packet list now show only that conversation, starting with what was
already captured. Press `f` again
to go back to everything.

## 7. Save and replay

Save a capture to a file with `-w`, then read it back with `-r`. Reading a
file needs no `sudo`:

```bash
sudo yeyo -w first.pcap        # press q after a few seconds
yeyo -r first.pcap
```

`.pcap` is the standard capture format, so Wireshark and tcpdump open the
same file.

## 8. Pipe it

When yeyo's output goes to another program instead of a terminal, it prints
one line per packet:

```console
$ yeyo -r first.pcap | head -3
0.000000 192.168.1.20:52144 > 142.250.74.3:443 TCP [PA] len 571
0.000431 142.250.74.3:443 > 192.168.1.20:52144 TCP [A] len 66
0.012002 192.168.1.20:61002 > 192.168.1.1:53 UDP len 74
```

That makes yeyo work with `grep`, `less`, `wc` and the rest of the shell. For
scripts, `--json` prints one JSON object per packet instead; see
[Output format](../reference/output.md#json).

<div class="next">

**Next:** [Permissions](permissions.md) shows how to capture without `sudo`.
After that, [The live view](../guide/live-view.md) covers every part of the
screen.

</div>
