# The live view

When yeyo's output is a terminal, it opens a full-screen view that updates
about ten times a second. (When the output is a pipe or a file, it prints
[plain lines](../reference/output.md) instead, and with `--json` it always prints
JSON.)

```text
╭ filter ──────────────────────────────────────────────────╮╭ keywords (7) ────────────────────────╮
│ capture tcp port 80  │  display http                     ││ pass  pwd  token  secret  apikey     │
│ follow none (f picks a conversation)                     ││ api_key  auth                        │
╰──────────────────────────────────────────────────────────╯╰──────────────────────────────────────╯
╭ packets ─────────────────────────────────────────────────────────────────────────────────────────╮
│     2   0.000410  10.0.0.2:80 > 10.0.0.1:51000 TCP [PA] len 92                                   │
│     3   1.204113  10.0.0.1:51000 > 10.0.0.2:80 TCP [PA] len 122                                  │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯
╭ payload ─────────────────────────────────────────────────────────────────────────────────────────╮
│ POST /login HTTP/1.1                                                                             │
│ Host: example.com                                                                                │
│                                                                                                  │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯
╭ stream ──────────────────────────────────────────────────────────────────────────────────────────╮
│ GET / HTTP/1.1                                                                                   │
│ Host: example.com                                                                                │
│                                                                                                  │
│ HTTP/1.1 200 OK                                                                                  │
│ Content-Length: 0                                                                                │
│                                                                                                  │
│ POST /login HTTP/1.1                                                                             │
│ Host: example.com                                                                                │
│                                                                                                  │
│ user=bob&password=hunter2                                                                        │
│                                                                                                  │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯
  q  quit   space  pause   /  filter   tab  packets   enter  details   f  fol 3 of 3 packets | capturing
```

## The boxes

1. **Filter.** The capture filter (`-f`), the display filter (`-Y`), and
   what you're following, if anything.
2. **Keywords.** How many [keywords](#keywords) yeyo highlights, and as many
   of them as fit; press `w` to list them all. Shown on terminals at least
   100 columns wide.
3. **Packets.** The packets that passed the filters, newest at the bottom, in
   the same format as [plain lines](../reference/output.md). Terminals at least
   100 columns wide also show each packet's number and its time in seconds. See
   [Browsing packets](#browsing-packets).
4. **Payload.** The payload of the selected packet, or of the newest one: the
   data after its headers, shown as text. Bytes that aren't printable text appear as `.`.
5. **Stream.** The payload text of every TCP and UDP packet, keeping the last
   64 KiB. Each TCP connection's text is in the order it was sent; see
   [Missing and repeated data](#missing-and-repeated-data). Text from the client and text from the
   server are drawn in different colours.

ICMP, ARP and other protocols appear in the packets and payload boxes, but not
in the stream, since they don't carry a conversation's data.

The bottom line lists the main keys, the number of packets captured (and how
many match the display filter, if there is one), and the state: `capturing`, `paused`, or `ended` once a file has been read to the end.

## Pausing and clearing

Press `space` to pause. The screen freezes so you can read it; packets
arriving meanwhile are counted but not shown or kept. Press `space` again to resume.

Press `c` to clear the stream box and start it fresh.

## Browsing packets

Press `Tab` to move to the packet list, which then takes most of the screen, and
`↑` to stop at a packet. The list stays there while the capture goes on, and the
payload box shows the packet you selected. `End` returns to the newest packet,
`Tab` to the stream.

Press `Enter` to see everything yeyo knows about a packet: every header field,
the HTTP headers or DNS records in it, and its bytes in hexadecimal and text.

```text
╭ packet 3 ────────────────────────────────────────────────────────────────────────────────────────╮
│ Time      1.204113 s                                                                             │
│ Length    122 bytes                                                                              │
│ Ethernet  11:22:33:44:55:66 > aa:bb:cc:dd:ee:ff, type 0x0800                                     │
│ IPv4      10.0.0.1 > 10.0.0.2, protocol 6, ttl 64, length 108, id 0x3a21, don't fragment         │
│ TCP       51000 > 80 [PA], seq 5031, ack 5038, window 65535, checksum 0x1f2c, header 20 bytes    │
│ HTTP      POST /login HTTP/1.1                                                                   │
│           Host: example.com                                                                      │
│ Payload   68 bytes                                                                               │
│                                                                                                  │
│ 00000  aa bb cc dd ee ff 11 22  33 44 55 66 08 00 45 00  ......."3DUf..E.                        │
│ 00010  00 6c 3a 21 40 00 40 06  00 00 0a 00 00 01 0a 00  .l:!@.@.........                        │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯
  ↑↓  scroll   ←→  packet   esc  close   q  quit                               3 packets | capturing
```

`←` and `→` step through the list without closing the details.

yeyo keeps the newest 50,000 packets, up to 64 MiB. If the packet you selected is
dropped to make room, the box says it's no longer kept.

## Changing the filter

Press `/` to edit the display filter without restarting. `Enter` applies it to the
packets kept so far and to everything that follows; an empty filter shows every
packet. The list, the stream and the conversations are rebuilt from the kept
packets, so text you cleared with `c` comes back.

If there's a mistake, yeyo says what's wrong and puts the cursor on it. The old
filter stays in force until a valid one is applied. The language is described in
[Display filters](display-filters.md).

## Scrolling

The stream box follows the newest text. To read back, use `↑` `↓` (or `k`
`j`) and `PgUp` `PgDn`, or jump to the oldest text with `Home` (`g`). While
you're scrolled back, new data keeps arriving but your position stays put,
and the box title shows `scrolled · End = live`. Press `End` (`G`) to return
to the newest text.

## Following a conversation

A **conversation** is the traffic between two endpoints: one TCP connection,
or one exchange of UDP datagrams between two `address:port` pairs. On a busy
network, the stream box interleaves dozens of them. Following one isolates
it.

Press `f` to open the picker. It lists recent TCP and UDP conversations,
newest first, with the conversation on screen already selected.

| Key in the picker  | Action                                                   |
|--------------------|----------------------------------------------------------|
| `↑` `↓` / `k` `j`  | Move the selection                                       |
| `Enter`            | Follow this one connection                               |
| `s`                | Follow the server: every connection from this client to this server |
| `Esc` / `f`        | Close the picker                                         |

**Follow the connection** (`Enter`) when you care about one exchange, such as
a single HTTP request and its response.

**Follow the server** (`s`) when a client opens many connections to the same
service, as browsers do. It matches the same client address, server address
and server port with any client port, so new connections show up as they
open.

Either way, the stream and the packet list show only that traffic, starting with what was
already captured, and its border changes colour. Press `f` again to return to
the full stream.

### Which side is the client?

For TCP, the client is the side that sent the opening `SYN`. For UDP, or for
a TCP connection that was already open when the capture started, it's the
side yeyo saw first.

## Missing and repeated data

TCP segments can arrive out of order, twice, or not be captured at all. yeyo puts
each connection back together the way the receiver does:

- **Out of order:** text waits until the text before it has arrived.
- **Repeated:** retransmitted text is shown once.
- **Missing:** when the receiver confirms bytes that yeyo never saw, the stream
  shows `[1448 bytes missing]` in their place and continues. The usual cause is
  packets dropped by the kernel (see
  [`-B`](../reference/options.md#-b---buffer-size-kib)) or a small `-s`.

The packet list still shows every packet as it came.

## Highlighting

yeyo marks text that's worth a second look:

- **Bold:** HTTP methods (`GET`, `POST`, …), status lines (`HTTP/1.1 200`),
  header names, and keys in form data and query strings (`user=`).
- **Yellow background:** keywords, wherever they appear.
- **Underlined, in amber:** values that are likely secrets:
  - the `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie`
    headers;
  - form and query values whose key contains a keyword, such as the
    `hunter2` in `password=hunter2`, even when the key is percent-encoded,
    as in `pa%73sword=hunter2`.

Highlighting is a visual aid. It can't see inside encrypted traffic, and it
doesn't mean yeyo found every secret.

### Keywords

yeyo starts with seven keywords, the usual names of credential fields:
`pass`, `pwd`, `token`, `secret`, `apikey`, `api_key` and `auth`. Add your
own with `-k` (a comma-separated list) or `-K` (a file), or both:

```bash
sudo yeyo -k pam,boom
sudo yeyo -K words.txt -k pam
```

Every keyword works the same way, built-in or yours:

- It's highlighted wherever it appears: in a URL, a header, a body.
- Matching ignores case and finds keywords inside longer words, so `pam`
  also lights up in `SPAM`, and `auth` in `author`.
- When it's part of a form or query key, that key's value is underlined as a
  secret, so `-k pin` catches the `4321` in `card_pin=4321`. Keys are also
  checked after percent-decoding, so `card_p%69n=4321` is caught too. (The
  keyword highlight itself only shows where the word appears as typed.)

A word given twice, or one that's already built in, is kept once.

### Wordlist files

A file for `-K` has one keyword per line. Blank lines and lines starting
with `#` are skipped, and spaces at either end are trimmed:

```text
# fields used by our login service
session_id
otp
card_pin
```

### Limits

| Limit                 | Value                                      |
|-----------------------|--------------------------------------------|
| Keywords in total     | 100,000, built-in ones included            |
| Length of a keyword   | 64 characters                              |
| Characters            | Printable ASCII, without spaces, `=` or `&` |
| Size of a `-K` file   | 10 MiB                                     |

All keywords are matched in one pass over the text, so a long list doesn't
slow the view down. Mistakes are reported before capture starts, with the
position of the bad keyword:

```
yeyo: invalid keywords: words.txt line 12 may only use printable ASCII without spaces, '=' or '&'
```

### The keywords box and list

On terminals at least 100 columns wide, a **keywords** box beside the filter
bar shows how many keywords there are and as many as fit. Here, 30 were added
with `-k`:

```text
╭ filter ──────────────────────────────────────────────────╮╭ keywords (37) ───────────────────────╮
│ capture tcp port 8000  │  display none                   ││ pass  pwd  token  secret  apikey     │
│ follow none (f picks a conversation)                     ││ api_key  auth  pin  +29 more · w     │
╰──────────────────────────────────────────────────────────╯╰──────────────────────────────────────╯
```

Press `w` to open the full list, one keyword per line, at any terminal width:

```text
╭ filter ──────────────────────────────────────────────────╮╭ keywords (37) ───────────────────────╮
│ capture tcp port 8000  │  display none                   ││ pass  pwd  token  secret  apikey     │
│ follow none (f picks a conversation)                     ││ api_key  auth  pin  +29 more · w     │
╰────────────────────────╭ keywords 1–17 of 37 ───────────────────────────╮────────────────────────╯
╭ packets ───────────────│   pass                                         │────────────────────────╮
│ waiting for packets... │   pwd                                          │                        │
╰────────────────────────│   token                                        │────────────────────────╯
╭ payload ───────────────│   secret                                       │────────────────────────╮
│                        │   apikey                                       │                        │
│                        │   api_key                                      │                        │
│                        │   auth                                         │                        │
╰────────────────────────│   pin                                          │────────────────────────╯
╭ stream ────────────────│   otp                                          │────────────────────────╮
│                        │ ▶ session_id                                   │                        │
│                        │   card_number                                  │                        │
│                        │   cvv                                          │                        │
│                        │   ssn                                          │                        │
│                        │   iban                                         │                        │
│                        │   routing                                      │                        │
│                        │   account_no                                   │                        │
│                        │   dob                                          │                        │
│                        ╰────────────────────────────────────────────────╯                        │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯
  ↑↓  move   PgUp PgDn  page   Home End  ends   w  close                      0 packets | capturing
```

| Key in the list        | Action                        |
|------------------------|-------------------------------|
| `↑` `↓` / `k` `j`      | Move                          |
| `PgUp` `PgDn`          | Move a page                   |
| `Home` `g` / `End` `G` | First / last keyword          |
| `w` / `Esc`            | Close the list                |
| `q`                    | Quit yeyo                     |

Keywords only highlight; they don't hide packets. To show only some packets,
use a [display filter](display-filters.md).

## Safety

Payloads come from the network, so anyone can put anything in them,
including terminal control codes that could change colours, move the cursor
or rewrite your screen. yeyo replaces control characters, invalid UTF-8 and
text-direction overrides with `.` before drawing them.

## Limits

- **IP fragments** aren't put back together, so a UDP datagram split into
  fragments shows only its first piece in the stream.
- **HTTPS is encrypted.** You'll see the TLS handshake and then unreadable
  bytes. yeyo doesn't decrypt TLS.
