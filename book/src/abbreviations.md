# Abbreviations

Every abbreviation used in this book, with its full form and the chapter
where it first appears and is explained.

| Abbreviation | Full form                                      | First used |
|--------------|------------------------------------------------|------------|
| ACK          | acknowledgment (TCP flag)                      | [TCP and UDP](packets/tcp-udp.md#the-flags) |
| AH           | Authentication Header                          | [IPv6](packets/ipv6.md#extension-headers) |
| ANSI         | American National Standards Institute          | [The lexer](language/lexer.md#tests) |
| API          | Application Programming Interface              | [What a packet sniffer is](foundations/packet-sniffer.md#frame-one-captured-packet) |
| Arc          | Atomically Reference Counted (`std::sync::Arc`) | [Talking to libpcap](capture/libpcap.md#stopping-from-another-thread) |
| ARP          | Address Resolution Protocol                    | [The C program we started from](foundations/c-original.md#2-it-trusts-the-capture-filter-to-have-chosen-the-protocol) |
| ASCII        | American Standard Code for Information Interchange | [Talking to libpcap](capture/libpcap.md#the-wan-miniport-check) |
| BPF          | Berkeley Packet Filter                         | [What a packet sniffer is](foundations/packet-sniffer.md#how-a-program-gets-a-copy) |
| BSD          | Berkeley Software Distribution                 | [What a packet sniffer is](foundations/packet-sniffer.md#how-a-program-gets-a-copy) |
| CI           | Continuous Integration                         | [A Rust project](foundations/rust-project.md#cargolock) |
| CIDR         | Classless Inter-Domain Routing                 | [Designing a display filter](language/design.md#what-the-language-looks-like) |
| Cow          | clone on write (`std::borrow::Cow`)            | [Forms](payload/forms.md#bytes-to-text) |
| CR           | carriage return (byte 13, `\r`)                | [HTTP](payload/http.md#http1x-on-the-wire) |
| CRLF         | carriage return, line feed                     | [HTTP](payload/http.md#http1x-on-the-wire) |
| CWR          | Congestion Window Reduced (TCP flag)           | [TCP and UDP](packets/tcp-udp.md#the-flags) |
| DEI          | Drop Eligible Indicator                        | [The link layer](packets/link-layer.md#vlan-tags) |
| DLT          | Data Link Type                                 | [What a packet sniffer is](foundations/packet-sniffer.md#what-libpcap-delivers) |
| DNS          | Domain Name System                             | [What a packet sniffer is](foundations/packet-sniffer.md#packets-and-layers) |
| ECE          | ECN-Echo (TCP flag)                            | [TCP and UDP](packets/tcp-udp.md#the-flags) |
| ECN          | Explicit Congestion Notification               | [TCP and UDP](packets/tcp-udp.md#the-flags) |
| ESP          | Encapsulating Security Payload                 | [IPv6](packets/ipv6.md#extension-headers) |
| FCS          | Frame Check Sequence                           | [What a packet sniffer is](foundations/packet-sniffer.md#how-a-frame-reaches-your-machine) |
| FIN          | finish (TCP flag)                              | [TCP and UDP](packets/tcp-udp.md#the-flags) |
| HTML         | Hypertext Markup Language                      | [A Rust project](foundations/rust-project.md#documentation-comments) |
| HTTP         | Hypertext Transfer Protocol                    | [Introduction](introduction.md) |
| HTTPS        | HTTP Secure                                    | [TCP and UDP](packets/tcp-udp.md) |
| ICMP         | Internet Control Message Protocol              | [Reading bytes safely](packets/reading-bytes.md#stage-3-the-transport-layer) |
| ICMPv6       | Internet Control Message Protocol for IPv6     | [ICMP, ICMPv6 and ARP](packets/icmp-arp.md#icmp-and-icmpv6) |
| IEEE         | Institute of Electrical and Electronics Engineers | [The link layer](packets/link-layer.md#vlan-tags) |
| IGMP         | Internet Group Management Protocol             | [IPv4](packets/ipv4.md#the-first-byte) |
| IHL          | Internet Header Length                         | [IPv4](packets/ipv4.md#the-first-byte) |
| IP           | Internet Protocol                              | [What a packet sniffer is](foundations/packet-sniffer.md#packets-and-layers) |
| IPsec        | IP Security                                    | [IPv6](packets/ipv6.md#extension-headers) |
| IPv4         | Internet Protocol version 4                    | [What a packet sniffer is](foundations/packet-sniffer.md#how-a-frame-reaches-your-machine) |
| IPv6         | Internet Protocol version 6                    | [What a packet sniffer is](foundations/packet-sniffer.md#how-a-frame-reaches-your-machine) |
| JSON         | JavaScript Object Notation                     | [Forms](payload/forms.md#the-format) |
| KiB          | kibibyte, 1024 bytes                           | [Talking to libpcap](capture/libpcap.md#converting-the-options) |
| LAN          | Local Area Network                             | [The C program we started from](foundations/c-original.md#4-it-only-knows-one-link-type) |
| LF           | line feed (byte 10, `\n`)                      | [HTTP](payload/http.md#http1x-on-the-wire) |
| LLDP         | Link Layer Discovery Protocol                  | [The link layer](packets/link-layer.md#dispatching-on-the-ethertype) |
| MAC          | Media Access Control                           | [What a packet sniffer is](foundations/packet-sniffer.md#how-a-frame-reaches-your-machine) |
| Mbit/s       | megabits per second                            | [What a packet sniffer is](foundations/packet-sniffer.md#what-libpcap-delivers) |
| MiB          | mebibyte, 1024 × 1024 bytes                    | [The parser](language/parser.md#bounding-the-recursion) |
| MIT          | Massachusetts Institute of Technology (the MIT License) | [A Rust project](foundations/rust-project.md#package) |
| mpsc         | multi-producer, single-consumer (`std::sync::mpsc`) | [Talking to libpcap](capture/libpcap.md#a-capture-thread) |
| ms           | millisecond                                    | [The C program we started from](foundations/c-original.md#main-opening-the-capture) |
| MTU          | Maximum Transmission Unit                      | [IPv4](packets/ipv4.md#fragmentation) |
| NIC          | Network Interface Controller                   | [What a packet sniffer is](foundations/packet-sniffer.md#how-a-frame-reaches-your-machine) |
| NUL          | the null character, code 0                     | [Capture filters](capture/capture-filters.md#installing-the-filter) |
| OSPF         | Open Shortest Path First                       | [Reading bytes safely](packets/reading-bytes.md#the-shape-of-a-packet) |
| pcap         | packet capture (as in libpcap, Npcap and `.pcap` files) | [What a packet sniffer is](foundations/packet-sniffer.md#how-a-program-gets-a-copy) |
| pcapng       | pcap next generation (a capture file format)   | [Files in and out](capture/files.md#the-pcap-format) |
| PCP          | Priority Code Point                            | [The link layer](packets/link-layer.md#vlan-tags) |
| PSH          | push (TCP flag)                                | [TCP and UDP](packets/tcp-udp.md#the-flags) |
| QinQ         | 802.1Q in 802.1Q (stacked VLAN tags)           | [The link layer](packets/link-layer.md#vlan-tags) |
| RFC          | Request for Comments                           | [IPv6](packets/ipv6.md#lengths) |
| RST          | reset (TCP flag)                               | [TCP and UDP](packets/tcp-udp.md#the-flags) |
| SCTP         | Stream Control Transmission Protocol           | [ICMP, ICMPv6 and ARP](packets/icmp-arp.md#every-other-protocol) |
| SemVer       | Semantic Versioning                            | [A Rust project](foundations/rust-project.md#package) |
| SPAN         | Switched Port Analyzer                         | [What a packet sniffer is](foundations/packet-sniffer.md#how-a-frame-reaches-your-machine) |
| SSH          | Secure Shell                                   | [TCP and UDP](packets/tcp-udp.md) |
| stderr       | standard error                                 | [Errors as values](foundations/errors.md#main-and-run) |
| stdout       | standard output                                | [Errors as values](foundations/errors.md#main-and-run) |
| SYN          | synchronize (TCP flag)                         | [TCP and UDP](packets/tcp-udp.md#the-flags) |
| TCI          | Tag Control Information                        | [The link layer](packets/link-layer.md#vlan-tags) |
| TCP          | Transmission Control Protocol                  | [What a packet sniffer is](foundations/packet-sniffer.md#packets-and-layers) |
| TLS          | Transport Layer Security                       | [TCP and UDP](packets/tcp-udp.md) |
| TOML         | Tom's Obvious, Minimal Language                | [A Rust project](foundations/rust-project.md#cargotoml) |
| ToS          | Type of Service                                | [IPv4](packets/ipv4.md#the-header) |
| TPID         | Tag Protocol Identifier                        | [The link layer](packets/link-layer.md#vlan-tags) |
| TTL          | Time To Live                                   | [IPv4](packets/ipv4.md#the-header) |
| UB           | Undefined Behaviour                            | [The C program we started from](foundations/c-original.md#1-it-never-checks-how-many-bytes-it-has) |
| UDP          | User Datagram Protocol                         | [What a packet sniffer is](foundations/packet-sniffer.md#packets-and-layers) |
| URG          | urgent (TCP flag)                              | [TCP and UDP](packets/tcp-udp.md#the-flags) |
| URL          | Uniform Resource Locator                       | [Forms](payload/forms.md#the-format) |
| µs           | microsecond                                    | [Talking to libpcap](capture/libpcap.md#tests-1) |
| UTF-8        | 8-bit Unicode Transformation Format            | [Errors as values](foundations/errors.md#yeyoerror) |
| VLAN         | Virtual Local Area Network                     | [The C program we started from](foundations/c-original.md#4-it-only-knows-one-link-type) |
| VPN          | Virtual Private Network                        | [The C program we started from](foundations/c-original.md#4-it-only-knows-one-link-type) |
| WAN          | Wide Area Network                              | [Talking to libpcap](capture/libpcap.md#the-wan-miniport-check) |
