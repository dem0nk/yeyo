# Capture filters

A **capture filter** decides which packets reach yeyo at all. It's written in
**BPF** syntax, the same language as tcpdump and Wireshark's capture filters,
and given with `-f`:

```bash
sudo yeyo -f 'tcp port 80'
```

libpcap compiles the expression into a tiny program that runs in the
operating system's kernel, next to the network driver. Packets that don't
match are thrown away there, before they're copied to yeyo. That makes
capture filters very cheap, and the right tool for cutting a busy network
down to size.

## Capture filter or display filter?

yeyo has two filters. They look different and work at different stages:

```text
network ──▶ [ -f capture filter ] ──┬──▶ yeyo parses ──▶ [ -Y display filter ] ──▶ screen
              in the kernel         │                      in yeyo
              fast, coarse          └──▶ -w file           rich, can read HTTP
```

| Question                   | Capture filter (`-f`)    | Display filter (`-Y`)          |
|----------------------------|--------------------------|--------------------------------|
| Syntax                     | BPF: `tcp port 80`       | yeyo's: `tcp.port == 80`       |
| Where it runs              | The kernel, before yeyo  | yeyo, after parsing            |
| Cost                       | Very low                 | Higher                         |
| Can look at HTTP fields    | No                       | Yes                            |
| Controls what `-w` saves   | Yes                      | No                             |
| Can change while capturing | No                       | Yes, with `/` in the live view |

Rule of thumb: **use `-f` to reduce volume, `-Y` to search precisely.**

## Common filters

| Filter                              | Captures                                      |
|-------------------------------------|-----------------------------------------------|
| `host 10.0.0.5`                     | Traffic to or from one host                   |
| `src host 10.0.0.5`                 | Traffic from one host                         |
| `net 192.168.1.0/24`                | Traffic to or from a subnet                   |
| `port 53`                           | TCP or UDP on port 53, either direction       |
| `tcp port 443`                      | TCP on port 443                               |
| `udp`                               | All UDP                                       |
| `portrange 8000-8100`               | Ports 8000 to 8100                            |
| `icmp or icmp6`                     | Pings and other ICMP messages                 |
| `arp`                               | ARP requests and replies                      |
| `ip6`                               | All IPv6                                      |
| `not port 22`                       | Everything except SSH                         |
| `tcp port 80 and host example.com`  | HTTP to or from one site (the name is looked up once, when yeyo starts) |
| `tcp[tcpflags] & tcp-syn != 0`      | TCP packets with the SYN flag: new connections |

Combine with `and`, `or`, `not` and parentheses. Quote the whole expression
so your shell passes it as one argument.

The full syntax is documented in the
[pcap-filter manual](https://www.tcpdump.org/manpages/pcap-filter.7.html).

## Leave out your own SSH session

If you run yeyo over SSH, every screen update is itself SSH traffic, which
yeyo captures, which updates the screen. Break the loop:

```bash
sudo yeyo -f 'not port 22'
```

## Errors

An invalid expression is reported by libpcap before capture starts:

```
yeyo: invalid capture filter 'tcp prot 80': can't parse filter expression: syntax error
```

## With files

`-f` also works with `-r`, filtering a saved capture as it's read.
