# The C program we started from

yeyo began as a Rust port of `sniffex.c`, the example program for libpcap's
"Programming with pcap" tutorial. It's the Tcpdump Group's 2005 version of Tim
Carstens' 2002 `sniffer.c`, and for twenty years it has been many people's
first packet sniffer. You can read the whole program at
[tcpdump.org/other/sniffex.c](https://www.tcpdump.org/other/sniffex.c).

It's about 600 lines, half of them comments, and it does a lot in that space.
You don't need to write C to follow this chapter; you only need to read a few
lines of it, and each new piece of C is explained before it appears.

The program works. It also trusts every byte it receives, in ways that are
easy to miss when reading C. So here's the plan: we'll read it once, the way
its author meant it to be read, and then go back and poke at it with bad or
unusual packets until it misbehaves. Each place it breaks is a reason some
part of yeyo exists, and later chapters point back here.

## What it does

`sniffex.c` captures 10 packets from one interface, keeps only IPv4 packets,
and prints each one's addresses, ports and payload:

```text
Packet number 1:
       From: 192.168.1.20
         To: 93.184.215.14
   Protocol: TCP
   Src port: 51034
   Dst port: 80
   Payload (77 bytes):
00000   47 45 54 20 2f 20 48 54  54 50 2f 31 2e 31 0d 0a    GET / HTTP/1.1..
...
```

Its `main` function sets up the capture, and a second function,
`got_packet`, handles each packet.

## `main`: opening the capture

<p class="source">From <a href="https://www.tcpdump.org/other/sniffex.c"><code>sniffex.c</code></a>, <code>main</code> (error handling shortened)</p>

```c
char filter_exp[] = "ip";           /* filter expression [3] */
int num_packets = 10;               /* number of packets to capture */

dev = pcap_lookupdev(errbuf);

handle = pcap_open_live(dev, SNAP_LEN, 1, 1000, errbuf);

if (pcap_datalink(handle) != DLT_EN10MB) {
        fprintf(stderr, "%s is not an Ethernet\n", dev);
        exit(EXIT_FAILURE);
}

pcap_compile(handle, &fp, filter_exp, 0, net);
pcap_setfilter(handle, &fp);

pcap_loop(handle, num_packets, got_packet, NULL);
```

Each call is one of the steps from chapter 1:

| Call                                  | What it does                                                |
|---------------------------------------|-------------------------------------------------------------|
| `pcap_lookupdev(errbuf)`              | Picks a default interface                                   |
| `pcap_open_live(dev, 1518, 1, 1000, …)` | Opens it: snaplen 1518 bytes, promiscuous on, 1000 ms (millisecond) read timeout |
| `pcap_datalink(handle)`               | Returns the link type; anything but Ethernet exits          |
| `pcap_compile`, `pcap_setfilter`      | Installs the capture filter `ip`: keep only IPv4 packets    |
| `pcap_loop(handle, 10, got_packet, NULL)` | Reads 10 packets, calling `got_packet` for each         |

`got_packet` is a **callback**: a function passed to another function, which
calls it later. `pcap_loop` calls `got_packet` once per packet with three
arguments: a value the program chose (here `NULL`), the per-packet header
from chapter 1 (timestamp, `caplen`, `len`), and a pointer to the packet's
bytes.

A **pointer** is a variable holding a memory address. `const u_char *packet`
holds the address of the packet's first byte. `packet[5]`, or `*(packet + 5)`,
reads the byte 5 places after it. C doesn't know how many bytes are behind
that address. Reading past the end of the packet compiles and runs; what it
reads is whatever happens to be in memory there.

## `got_packet`: reading the headers

The program describes each header as a C struct:

<p class="source">From <a href="https://www.tcpdump.org/other/sniffex.c"><code>sniffex.c</code></a></p>

```c
/* IP header */
struct sniff_ip {
        u_char  ip_vhl;                 /* version << 4 | header length >> 2 */
        u_char  ip_tos;                 /* type of service */
        u_short ip_len;                 /* total length */
        u_short ip_id;                  /* identification */
        u_short ip_off;                 /* fragment offset field */
        u_char  ip_ttl;                 /* time to live */
        u_char  ip_p;                   /* protocol */
        u_short ip_sum;                 /* checksum */
        struct  in_addr ip_src,ip_dst;  /* source and dest address */
};
#define IP_HL(ip)               (((ip)->ip_vhl) & 0x0f)
```

The fields are listed in the same order, with the same sizes, as the bytes of
an IPv4 header: `u_char` is 1 byte, `u_short` 2, `struct in_addr` 4. The idea
is that if a `struct sniff_ip` were placed at the first byte of the IP header,
each field would line up with the bytes it describes. `got_packet` does
exactly that, with one piece of C syntax:

- `(struct sniff_ip*)(packet + 14)` is a **pointer cast**. It takes the
  address 14 bytes into the packet and tells the compiler to treat it as the
  address of a `struct sniff_ip`.
- `ip->ip_len` then reads the `ip_len` field through that pointer.

<p class="source">From <a href="https://www.tcpdump.org/other/sniffex.c"><code>sniffex.c</code></a>, <code>got_packet</code></p>

```c
ethernet = (struct sniff_ethernet*)(packet);

ip = (struct sniff_ip*)(packet + SIZE_ETHERNET);
size_ip = IP_HL(ip)*4;
if (size_ip < 20) {
        printf("   * Invalid IP header length: %u bytes\n", size_ip);
        return;
}
```

`SIZE_ETHERNET` is 14. The cast copies nothing and checks nothing. From then on, `ip->ip_len` reads bytes 16–17 of the packet,
`ip->ip_p` byte 23, and so on.

```text
 packet ─▶ ┌──────────────────────────┬──────┬──────┬──────┬───┬───┬────┬──────────┐
           │ Ethernet (14)            │ vhl  │ tos  │ len  │ … │ p │ …  │ src, dst │
           └──────────────────────────┴──────┴──────┴──────┴───┴───┴────┴──────────┘
                                      ▲
 ip = (struct sniff_ip*)(packet + 14) ┘   ip->ip_len reads bytes 16–17
```

The rest of `got_packet` continues the same way: print the addresses, check
the protocol is TCP, cast a `struct sniff_tcp` at `packet + 14 + size_ip`,
read its header length, and print the payload:

```c
tcp = (struct sniff_tcp*)(packet + SIZE_ETHERNET + size_ip);
size_tcp = TH_OFF(tcp)*4;
if (size_tcp < 20) { /* ... */ return; }

payload = (u_char *)(packet + SIZE_ETHERNET + size_ip + size_tcp);
size_payload = ntohs(ip->ip_len) - (size_ip + size_tcp);
if (size_payload > 0) {
        print_payload(payload, size_payload);
}
```

It's short and readable, and if you've followed it this far you understand
the whole program. Now look at what it never checks.

## Where it goes wrong

None of the six problems below is exotic. Each one comes from asking a
single question the C code skips: what if this packet isn't what we expect?

### 1. It never checks how many bytes it has

`got_packet` receives the per-packet header, with `caplen`, the number of
bytes captured, and never reads it. Every offset it uses comes from the
packet's own fields, so a packet can make it read anywhere.

With a snaplen of 1518, consider a large outgoing packet. Network cards
commonly split large TCP sends into normal-sized packets in hardware (TCP
segmentation offload), so a sniffer on the sending machine sees the packet
*before* it's split, with an IP total length of, say, 64,000 bytes:

```text
 caplen                    1518    bytes actually in the buffer
 ntohs(ip->ip_len)         64000   from the packet
 size_ip + size_tcp        40
 size_payload              63960   bytes print_payload will read
                                   ─▶ about 62,500 bytes past the end of the buffer
```

In C, reading outside the memory an object occupies is **UB (undefined
behaviour)**. The C standard places no requirements at all on what the
program does next: it may print garbage, crash, or print memory belonging to
something else, and an optimising compiler may assume UB never happens and
transform the code accordingly.

A single damaged or deliberately crafted packet does the same with smaller
numbers. An IP header length of 60 in a 40-byte capture makes the TCP header
cast point past the end of the data.

**In yeyo:** every parser takes a `&[u8]`, a slice that knows its own length,
and checks the length before reading. Chapter 8 introduces slices; chapter 10
shows the IPv4 checks, including exactly this case.

### 2. It trusts the capture filter to have chosen the protocol

`got_packet` never looks at the EtherType, and never checks the IP version.
It parses every frame as Ethernet + IPv4 because the filter `ip` let only
IPv4 through. The parser is only correct as long as a line at the other end
of `main` stays the same. Change the filter to `arp` and every ARP (Address
Resolution Protocol) message is printed as an IPv4 packet with nonsense
addresses.

**In yeyo:** each layer chooses the next parser from the header it just read
(the EtherType, the IP version, the IP protocol number), and the capture
filter only affects *which* packets arrive. Chapter 9 shows the EtherType
dispatch.

### 3. It reads numbers through a struct

The pointer cast has two more problems, even when enough bytes are present.

**Byte order.** Take the number 1500. In hex it's `0x05dc`, two bytes: `05`
and `dc`. Which one goes first in memory? IP header fields put the most
significant byte first, `05 dc`, which is called **big-endian**. x86 and ARM
processors do the opposite, `dc 05`, called **little-endian**. So reading
`ip->ip_len` directly on your laptop gives the wrong number, so every multi-byte
field must be converted with `ntohs` ("network to host, short") or `ntohl`
("network to host, long"). The program remembers to on the lines shown above;
nothing would warn it if it forgot.

**Alignment.** Processors read a 4-byte value fastest, and on some processors
only, from an address that is a multiple of 4. The C compiler assumes a
`struct in_addr` is always at such an address. The IP header starts at byte
14 of the packet, so `ip->ip_src` is at byte 26, which is not a multiple of 4.
Reading through a misaligned pointer is undefined behaviour in C. x86
processors happen to tolerate it; some older ARM and SPARC processors stop the
program with a bus error.

**In yeyo:** no struct is ever laid over the bytes. Each field is read from
the slice explicitly, with its byte order in the function name:
`u16::from_be_bytes([bytes[2], bytes[3]])`. Bytes are copied out one at a
time, so alignment doesn't matter.

### 4. It only knows one link type

`main` exits unless the interface is Ethernet. The loopback interface on
macOS (`DLT_NULL`) and many VPN (virtual private network) interfaces (raw IP)
can't be captured at all. And even on Ethernet, `SIZE_ETHERNET` is always 14:
a frame with a VLAN (virtual LAN, where LAN is local area network) tag has a
4-byte tag inside the Ethernet header, so every field after it is read 4 bytes
off.

**In yeyo:** the `LinkType` enum from chapter 1, and an Ethernet parser that
walks any number of VLAN tags (chapter 9).

### 5. Parsing and printing are the same code

`got_packet` reads a field and prints it on the next line. There is no value
that holds "a parsed packet". So nothing else can use the parsed data: it
can't be tested without capturing real traffic and reading the terminal, it
can't be filtered on, and it can't be shown any other way.

It also keeps state in a `static int count`, a variable shared by every call,
which is one reason the function can't be called from more than one thread.

**In yeyo:** parsing produces a `Packet` value and has no side effects. Only
the `render` stage prints. That's what makes it possible to test the parsers
with hand-built bytes (chapter 14), filter packets (Part V), and offer both a
live view and plain output (Part VI).

### 6. Errors end the program from anywhere

Every failure in `main` prints a message and calls `exit(EXIT_FAILURE)` on
the spot. In a program this size that's fine. In a larger one, any function
that can exit the process is a function whose callers can't clean up after
it: a capture file half-written, the terminal left in full-screen mode.

**In yeyo:** functions return errors as values, and exactly one place, `main`,
decides to print one and exit. Chapter 4 covers that design.

## From C to yeyo

Every piece of `sniffex.c` has a counterpart in yeyo:

| `sniffex.c`                               | yeyo                                                 | Chapter |
|-------------------------------------------|------------------------------------------------------|---------|
| `pcap_lookupdev`                          | `capture::device`, skips interfaces that are down    | 5       |
| `pcap_open_live(dev, 1518, 1, 1000, …)`   | `Capture::live` with `Options`                       | 5       |
| `pcap_compile`, `pcap_setfilter`          | `Capture::filter`, from `-f`                         | 6       |
| `pcap_datalink(...) != DLT_EN10MB`        | `LinkType::try_from`, three link types               | 1, 9    |
| `pcap_loop` + `got_packet` callback       | a capture thread sending `Frame`s to the renderer    | 5       |
| `struct sniff_ethernet`, `SIZE_ETHERNET`  | `EthernetHeader::parse`, with VLAN tags              | 9       |
| `struct sniff_ip`, `IP_HL`                | `Ipv4Header::parse`, plus IPv6                       | 10, 11  |
| `struct sniff_tcp`, `TH_OFF`              | `TcpHeader::parse`, plus UDP, ICMP and ARP           | 12, 13  |
| `print_payload`                           | HTTP dissection and the live view                    | 15, 22  |
| `printf` inside `got_packet`              | `Packet` values; printing only in `render`           | 21      |
| `exit(EXIT_FAILURE)`                      | `YeyoError`, returned to `main`                      | 4       |

The C program was a good map. It shows every step a sniffer has to take, in
order. What yeyo adds is mostly *checks*: places where the C program trusts
the packet, and yeyo doesn't.

## What to take away

You don't need to remember the C. Remember the six questions it skips,
because yeyo answers each one:

- Are there enough bytes? (Check the length before reading.)
- Is this really the protocol I think? (Read it from the header.)
- Which byte comes first? (Say it in the function name.)
- What link type is this? (Handle more than Ethernet.)
- Can I use the result without printing it? (Parse into a value.)
- Who decides to exit? (Only `main`.)

## Try it

1. `got_packet` receives `caplen` but never reads it. Name one packet that
   makes it read past the end of the captured bytes.
2. Change the filter from `ip` to `ip6`. What does `got_packet` print for an
   IPv6 packet, and why doesn't it notice?
3. On a little-endian machine, the two bytes of `ip_len` are `0x05 0xdc`.
   What does `ip->ip_len` read without `ntohs`, and what is the real length?
4. Why is reading `ip->ip_src` at byte 26 a problem, even when all the bytes
   were captured?

<details>
<summary>Answers</summary>

1. Any packet whose IP total length is larger than what was captured, such as
   a 64,000-byte TCP segmentation offload packet with a snaplen of 1518. Or an
   IP header length of 60 in a 40-byte capture.
2. It parses the IPv6 header as IPv4: the version nibble is 6, but nothing
   checks it, so the "addresses" and "ports" are whatever bytes sit at the
   IPv4 offsets. It trusts the filter to have chosen the protocol.
3. Little-endian reads the low byte first: `0xdc05` = 56,325. The real,
   big-endian length is `0x05dc` = 1500.
4. Alignment. The compiler assumes a `struct in_addr` sits at a multiple of 4;
   26 isn't. That's undefined behaviour in C. x86 tolerates it; some ARM and
   SPARC processors stop with a bus error.

</details>

<div class="next">

Next: [A Rust project](rust-project.md), how yeyo's code is organised into a
library, a binary and modules.

</div>
