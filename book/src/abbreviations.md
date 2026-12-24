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
| BEL          | bell (control character 7)                     | [Plain lines and pipes](screen/lines.md#safe-text-printable) |
| bg           | background colour (ratatui `Style::bg`)        | [The live view](screen/live-view.md#theme) |
| bidi         | bidirectional (text direction)                 | [Plain lines and pipes](screen/lines.md#safe-text-printable) |
| BPF          | Berkeley Packet Filter                         | [What a packet sniffer is](foundations/packet-sniffer.md#how-a-program-gets-a-copy) |
| BSD          | Berkeley Software Distribution                 | [What a packet sniffer is](foundations/packet-sniffer.md#how-a-program-gets-a-copy) |
| CI           | Continuous Integration                         | [A Rust project](foundations/rust-project.md#cargolock) |
| CIDR         | Classless Inter-Domain Routing                 | [Designing a display filter](language/design.md#what-the-language-looks-like) |
| CNAME        | canonical name (DNS record type)               | [Names in encrypted traffic](payload/names.md#answers) |
| Cow          | clone on write (`std::borrow::Cow`)            | [Forms](payload/forms.md#bytes-to-text) |
| CPU          | central processing unit                        | [CI and cross-building](shipping/ci.md#target-triples) |
| CR           | carriage return (byte 13, `\r`)                | [HTTP](payload/http.md#http1x-on-the-wire) |
| CRLF         | carriage return, line feed                     | [HTTP](payload/http.md#http1x-on-the-wire) |
| CRT          | C runtime                                      | [CI and cross-building](shipping/ci.md#the-c-runtime) |
| Ctrl         | the Control key                                | [The live view](screen/live-view.md#taking-over-the-terminal) |
| CVE          | Common Vulnerabilities and Exposures           | [Plain lines and pipes](screen/lines.md#safe-text-printable) |
| CWR          | Congestion Window Reduced (TCP flag)           | [TCP and UDP](packets/tcp-udp.md#the-flags) |
| DEI          | Drop Eligible Indicator                        | [The link layer](packets/link-layer.md#vlan-tags) |
| DEL          | delete (control character 127)                 | [Plain lines and pipes](screen/lines.md#safe-text-printable) |
| DLL          | Dynamic Link Library                           | [CI and cross-building](shipping/ci.md#windows-the-npcap-sdk-and-the-c-runtime) |
| DLT          | Data Link Type                                 | [What a packet sniffer is](foundations/packet-sniffer.md#what-libpcap-delivers) |
| DNS          | Domain Name System                             | [What a packet sniffer is](foundations/packet-sniffer.md#packets-and-layers) |
| ECE          | ECN-Echo (TCP flag)                            | [TCP and UDP](packets/tcp-udp.md#the-flags) |
| ECN          | Explicit Congestion Notification               | [TCP and UDP](packets/tcp-udp.md#the-flags) |
| EiB          | exbibyte, 1024⁶ bytes                          | [Plain lines and pipes](screen/lines.md#sizes-for-people-human_bytes) |
| ELF          | Executable and Linkable Format                 | [CI and cross-building](shipping/ci.md#checking-the-result) |
| ESC          | escape (control character 27; the Esc key)     | [Plain lines and pipes](screen/lines.md#safe-text-printable) |
| ESP          | Encapsulating Security Payload                 | [IPv6](packets/ipv6.md#extension-headers) |
| FCS          | Frame Check Sequence                           | [What a packet sniffer is](foundations/packet-sniffer.md#how-a-frame-reaches-your-machine) |
| fg           | foreground colour (ratatui `Style::fg`)        | [The live view](screen/live-view.md#theme) |
| FIN          | finish (TCP flag)                              | [TCP and UDP](packets/tcp-udp.md#the-flags) |
| GiB          | gibibyte, 1024³ bytes                          | [Plain lines and pipes](screen/lines.md#sizes-for-people-human_bytes) |
| GIF          | Graphics Interchange Format                    | [Documentation](shipping/documentation.md#the-demo) |
| glibc        | the GNU C Library                              | [CI and cross-building](shipping/ci.md#the-problem) |
| GNU          | GNU's Not Unix                                 | [CI and cross-building](shipping/ci.md#the-problem) |
| GRE          | Generic Routing Encapsulation                  | [Plain lines and pipes](screen/lines.md#tests) |
| GUID         | globally unique identifier                     | [Installers](shipping/installers.md#download-verify-install) |
| HTML         | Hypertext Markup Language                      | [A Rust project](foundations/rust-project.md#documentation-comments) |
| HTTP         | Hypertext Transfer Protocol                    | [Introduction](introduction.md) |
| HTTPS        | HTTP Secure                                    | [TCP and UDP](packets/tcp-udp.md) |
| ICMP         | Internet Control Message Protocol              | [Reading bytes safely](packets/reading-bytes.md#stage-3-the-transport-layer) |
| ICMPv6       | Internet Control Message Protocol for IPv6     | [ICMP, ICMPv6 and ARP](packets/icmp-arp.md#icmp-and-icmpv6) |
| IEEE         | Institute of Electrical and Electronics Engineers | [The link layer](packets/link-layer.md#vlan-tags) |
| IGMP         | Internet Group Management Protocol             | [IPv4](packets/ipv4.md#reading-the-first-byte) |
| IHL          | Internet Header Length                         | [IPv4](packets/ipv4.md#reading-the-first-byte) |
| IP           | Internet Protocol                              | [What a packet sniffer is](foundations/packet-sniffer.md#packets-and-layers) |
| IPsec        | IP Security                                    | [IPv6](packets/ipv6.md#extension-headers) |
| IPv4         | Internet Protocol version 4                    | [What a packet sniffer is](foundations/packet-sniffer.md#how-a-frame-reaches-your-machine) |
| IPv6         | Internet Protocol version 6                    | [What a packet sniffer is](foundations/packet-sniffer.md#how-a-frame-reaches-your-machine) |
| JSON         | JavaScript Object Notation                     | [Forms](payload/forms.md#the-format) |
| KiB          | kibibyte, 1024 bytes                           | [Talking to libpcap](capture/libpcap.md#converting-the-options) |
| LAN          | Local Area Network                             | [The C program we started from](foundations/c-original.md#4-it-only-knows-one-link-type) |
| LF           | line feed (byte 10, `\n`)                      | [HTTP](payload/http.md#http1x-on-the-wire) |
| LLDP         | Link Layer Discovery Protocol                  | [The link layer](packets/link-layer.md#dispatching-on-the-ethertype) |
| LLMNR        | Link-Local Multicast Name Resolution           | [Names in encrypted traffic](payload/names.md#from-a-payload-to-a-packet) |
| LSB          | least significant byte first (little-endian)   | [CI and cross-building](shipping/ci.md#checking-the-result) |
| MAC          | Media Access Control                           | [What a packet sniffer is](foundations/packet-sniffer.md#how-a-frame-reaches-your-machine) |
| Mbit/s       | megabits per second                            | [What a packet sniffer is](foundations/packet-sniffer.md#what-libpcap-delivers) |
| mDNS         | multicast DNS                                  | [Names in encrypted traffic](payload/names.md#from-a-payload-to-a-packet) |
| MiB          | mebibyte, 1024 × 1024 bytes                    | [The parser](language/parser.md#bounding-the-recursion) |
| MIT          | Massachusetts Institute of Technology (the MIT License) | [A Rust project](foundations/rust-project.md#package) |
| mpsc         | multi-producer, single-consumer (`std::sync::mpsc`) | [Talking to libpcap](capture/libpcap.md#a-capture-thread) |
| ms           | millisecond                                    | [The C program we started from](foundations/c-original.md#main-opening-the-capture) |
| MSS          | Maximum Segment Size                           | [Names in encrypted traffic](payload/names.md#why-a-clienthello-gets-split) |
| MSVC         | Microsoft Visual C++                           | [CI and cross-building](shipping/ci.md#the-c-runtime) |
| MTU          | Maximum Transmission Unit                      | [IPv4](packets/ipv4.md#fragmentation) |
| NIC          | Network Interface Controller                   | [What a packet sniffer is](foundations/packet-sniffer.md#how-a-frame-reaches-your-machine) |
| NUL          | the null character, code 0                     | [Capture filters](capture/capture-filters.md#installing-the-filter) |
| NXDOMAIN     | non-existent domain (DNS response code)        | [Names in encrypted traffic](payload/names.md#a-dns-message-by-hand) |
| OSPF         | Open Shortest Path First                       | [Reading bytes safely](packets/reading-bytes.md#the-shape-of-a-packet) |
| pcap         | packet capture (as in libpcap, Npcap and `.pcap` files) | [What a packet sniffer is](foundations/packet-sniffer.md#how-a-program-gets-a-copy) |
| pcapng       | pcap next generation (a capture file format)   | [Files in and out](capture/files.md#the-pcap-format) |
| PCP          | Priority Code Point                            | [The link layer](packets/link-layer.md#vlan-tags) |
| PgUp / PgDn  | the Page Up and Page Down keys                 | [The live view](screen/live-view.md#keys) |
| PiB          | pebibyte, 1024⁵ bytes                          | [Plain lines and pipes](screen/lines.md#sizes-for-people-human_bytes) |
| PIE          | position-independent executable                | [CI and cross-building](shipping/ci.md#checking-the-result) |
| pkts         | packets                                        | [Conversations and following](screen/conversations.md#the-picker) |
| POSIX        | Portable Operating System Interface            | [Installers](shipping/installers.md#plain-sh) |
| PR           | pull request                                   | [CI and cross-building](shipping/ci.md#github-actions) |
| PSH          | push (TCP flag)                                | [TCP and UDP](packets/tcp-udp.md#the-flags) |
| QinQ         | 802.1Q in 802.1Q (stacked VLAN tags)           | [The link layer](packets/link-layer.md#vlan-tags) |
| RFC          | Request for Comments                           | [IPv6](packets/ipv6.md#lengths) |
| RST          | reset (TCP flag)                               | [TCP and UDP](packets/tcp-udp.md#the-flags) |
| SCTP         | Stream Control Transmission Protocol           | [ICMP, ICMPv6 and ARP](packets/icmp-arp.md#every-other-protocol) |
| SDK          | Software Development Kit                       | [CI and cross-building](shipping/ci.md#fetching-the-sdk) |
| SemVer       | Semantic Versioning                            | [A Rust project](foundations/rust-project.md#package) |
| SHA          | Secure Hash Algorithm (as in SHA-256)          | [CI and cross-building](shipping/ci.md#fetching-the-sdk) |
| SIGPIPE      | the broken-pipe signal (Unix)                  | [Plain lines and pipes](screen/lines.md#a-closed-pipe-is-a-normal-ending) |
| SLL          | socket link layer (Linux cooked captures)      | [The link layer](packets/link-layer.md#linux-cooked-captures) |
| SNI          | Server Name Indication                         | [Names in encrypted traffic](payload/names.md#the-clienthello) |
| SPAN         | Switched Port Analyzer                         | [What a packet sniffer is](foundations/packet-sniffer.md#how-a-frame-reaches-your-machine) |
| SSH          | Secure Shell                                   | [TCP and UDP](packets/tcp-udp.md) |
| stderr       | standard error                                 | [Errors as values](foundations/errors.md#main-and-run) |
| stdout       | standard output                                | [Errors as values](foundations/errors.md#main-and-run) |
| SYN          | synchronize (TCP flag)                         | [TCP and UDP](packets/tcp-udp.md#the-flags) |
| SYSV         | System V                                       | [CI and cross-building](shipping/ci.md#checking-the-result) |
| TCI          | Tag Control Information                        | [The link layer](packets/link-layer.md#vlan-tags) |
| TCP          | Transmission Control Protocol                  | [What a packet sniffer is](foundations/packet-sniffer.md#packets-and-layers) |
| TiB          | tebibyte, 1024⁴ bytes                          | [Plain lines and pipes](screen/lines.md#sizes-for-people-human_bytes) |
| TLS          | Transport Layer Security                       | [TCP and UDP](packets/tcp-udp.md) |
| TOML         | Tom's Obvious, Minimal Language                | [A Rust project](foundations/rust-project.md#cargotoml) |
| ToS          | Type of Service                                | [IPv4](packets/ipv4.md#the-header) |
| TPID         | Tag Protocol Identifier                        | [The link layer](packets/link-layer.md#vlan-tags) |
| TTL          | Time To Live                                   | [IPv4](packets/ipv4.md#the-header) |
| TUI          | Terminal User Interface                        | [Plain lines and pipes](screen/lines.md) |
| UB           | Undefined Behaviour                            | [The C program we started from](foundations/c-original.md#1-it-never-checks-how-many-bytes-it-has) |
| UDP          | User Datagram Protocol                         | [What a packet sniffer is](foundations/packet-sniffer.md#packets-and-layers) |
| URG          | urgent (TCP flag)                              | [TCP and UDP](packets/tcp-udp.md#the-flags) |
| URL          | Uniform Resource Locator                       | [Forms](payload/forms.md#the-format) |
| µs           | microsecond                                    | [Talking to libpcap](capture/libpcap.md#tests-1) |
| UTF-8        | 8-bit Unicode Transformation Format            | [Errors as values](foundations/errors.md#yeyoerror) |
| VLAN         | Virtual Local Area Network                     | [The C program we started from](foundations/c-original.md#4-it-only-knows-one-link-type) |
| VPN          | Virtual Private Network                        | [The C program we started from](foundations/c-original.md#4-it-only-knows-one-link-type) |
| WAN          | Wide Area Network                              | [Talking to libpcap](capture/libpcap.md#the-wan-miniport-check) |
| YAML         | YAML Ain't Markup Language                     | [CI and cross-building](shipping/ci.md#github-actions) |
