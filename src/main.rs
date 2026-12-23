use clap::Parser;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;
use yeyo::capture::{self, Capture, MAX_SNAPLEN, Options};
use yeyo::error::YeyoError;
use yeyo::filter::Filter;
use yeyo::packet::link::LinkType;
use yeyo::render::{self, Format, Keywords};

const SHORT_HELP: &str = "\
Examples:
  sudo yeyo -i en0
  sudo yeyo -f 'tcp port 80' -Y 'http.request.method == POST'

Run 'yeyo --help' for display-filter fields, keys and permissions.";

const LONG_HELP: &str = "\
Examples:
  sudo yeyo -i en0                     watch everything on en0
  sudo yeyo -f 'tcp port 80' -Y 'http.request.method == POST'
  sudo yeyo -w dns.pcap -Y 'udp.port == 53'
  yeyo -r dns.pcap -Y 'ip.addr == 10.0.0.0/8' | less
  yeyo -r app.pcap -Y 'dns.flags.response == 0 || tls.sni'
                                       every host looked up or connected to
  yeyo -r app.pcap --json -Y http | jq -r .http.uri

Output:
  A terminal gets the live view; a pipe or file gets one line per packet.
  With --json each line is a JSON object, whatever the output is.
  DNS queries and TLS ClientHellos end with the name, then the length.
  Capture statistics are printed to stderr on exit.

Display filter (-Y):
  presence  ip  tcp  udp  icmp  icmpv6  arp  http  dns  tls
  address   ip.src  ip.dst  ip.addr  dns.a  dns.aaaa   == !=
            an IP or a network: 10.0.0.5, fd00::/8
  number    frame.len  ip.proto
            tcp.port  tcp.srcport  tcp.dstport
            tcp.flags.syn  .ack  .fin  .reset  .push  (0 or 1)
            udp.port  udp.srcport  udp.dstport
            icmp.type  icmpv6.type
            http.response.code  dns.flags.response
                                                       == != > < >= <=
  text      http.request.method  http.request.uri      == != contains
            http.host
            dns.qry.name  tls.sni
            a word or a \"quoted string\"
  combine   &&  ||  !  ( )     or the words: and  or  not

  A field the packet doesn't have never matches. ip.addr, tcp.port and
  udp.port check both sides: == matches either, != requires neither.
  Host names (http.host, dns.qry.name, tls.sni) ignore case. Messages
  split across TCP segments are joined and match on the last one.

Keys (live view):
  q  Esc  Ctrl+C   quit                space   pause
  c                clear the stream    f       follow a conversation
  /                edit the filter     Tab     packet list or stream
  Enter            packet details
  ↑↓  j k          scroll              PgUp PgDn  page
  Home  g          oldest              End  G     back to live
  w                list keywords
  Scroll keys move the selection while the packet list has the focus.
  In the details, ← and → step through packets.
  In the picker: Enter follows one connection, s follows the server.

Keywords (live view):
  Keywords are highlighted wherever they appear: pass, pwd, token,
  secret, apikey, api_key and auth, plus any from -k pam,boom or
  -K words.txt. A form or query value whose key contains one is
  underlined, as are Authorization and Cookie headers. Press w to
  list every keyword.

Permissions:
  Live capture needs root: run with sudo. On Linux you can instead run
  'sudo setcap cap_net_raw,cap_net_admin=eip yeyo' once; on macOS,
  Wireshark's ChmodBPF lets the access_bpf group capture. On Windows,
  install Npcap (npcap.com) first; if it was installed for administrators
  only, run yeyo as Administrator. Reading a file with -r needs no
  privileges.";

/// Packet sniffer with a live terminal view and Wireshark-style display filters
#[derive(Parser)]
#[command(version, about, after_help = SHORT_HELP, after_long_help = LONG_HELP)]
struct Args {
    /// Interface to capture on (e.g. en0)
    ///
    /// Defaults to the first interface that is up and connected;
    /// -D shows which one that is. On Linux, "any" captures on all of them.
    #[arg(short, long, value_name = "NAME", verbatim_doc_comment)]
    interface: Option<String>,
    /// Read packets from a .pcap file
    ///
    /// Reads a saved capture instead of a live interface. Needs no
    /// privileges. Can't be combined with -i, -s, -p or -B.
    #[arg(
        short,
        long,
        value_name = "FILE",
        conflicts_with = "interface",
        verbatim_doc_comment
    )]
    read: Option<PathBuf>,
    /// Save every captured packet to a .pcap file
    ///
    /// Saves everything the capture filter lets through, whether or not
    /// it matches -Y. Refuses to overwrite the file given to -r.
    #[arg(short, long, value_name = "FILE", verbatim_doc_comment)]
    write: Option<PathBuf>,
    /// BPF capture filter (e.g. "tcp port 80")
    ///
    /// Applied by libpcap before yeyo sees a packet: fast, but it can't
    /// look at payloads. Same syntax as tcpdump.
    #[arg(
        short = 'f',
        long = "capture-filter",
        value_name = "BPF",
        verbatim_doc_comment
    )]
    capture_filter: Option<String>,
    /// Display filter (e.g. "tcp.port == 443")
    ///
    /// Applied after parsing, in yeyo's own Wireshark-style language;
    /// fields are listed below.
    /// Mistakes are reported with their column before capture starts.
    #[arg(
        short = 'Y',
        long = "display-filter",
        value_name = "EXPR",
        verbatim_doc_comment
    )]
    display_filter: Option<String>,
    /// More keywords to highlight (e.g. "pam,boom")
    ///
    /// Added to the built-in pass, pwd, token, secret, apikey, api_key
    /// and auth. In the live view each keyword is highlighted wherever it
    /// appears, ignoring case, and the value of a form or query key that
    /// contains one is underlined like a password.
    #[arg(
        short = 'k',
        long,
        value_name = "LIST",
        value_parser = parse_keywords,
        verbatim_doc_comment
    )]
    keywords: Option<Keywords>,
    /// Read more keywords from a file, one per line
    ///
    /// Blank lines and lines starting with # are skipped. Combines with -k.
    #[arg(
        short = 'K',
        long = "keywords-file",
        value_name = "FILE",
        verbatim_doc_comment
    )]
    keywords_file: Option<PathBuf>,
    /// Keep only the first N bytes of each packet
    ///
    /// 1 to 262144; the default, 262144, keeps whole packets. A header
    /// cut off by a small snaplen is shown as far as it goes, marked [cut].
    #[arg(
        short = 's',
        long,
        value_name = "BYTES",
        conflicts_with = "read",
        value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_SNAPLEN)),
        verbatim_doc_comment
    )]
    snaplen: Option<u32>,
    /// Don't put the interface into promiscuous mode
    ///
    /// Only traffic to and from this machine is captured.
    #[arg(
        short = 'p',
        long = "no-promiscuous-mode",
        conflicts_with = "read",
        verbatim_doc_comment
    )]
    no_promisc: bool,
    /// Kernel buffer size in KiB
    ///
    /// 1 to 2097151. Raise it if the exit statistics show packets
    /// dropped by kernel.
    #[arg(
        short = 'B',
        long = "buffer-size",
        value_name = "KiB",
        conflicts_with = "read",
        value_parser = clap::value_parser!(u32).range(1..=2_097_151),
        verbatim_doc_comment
    )]
    buffer_size: Option<u32>,
    /// Print one JSON object per packet
    ///
    /// For scripts and tools such as jq. Used even when the output is a
    /// terminal, instead of the live view.
    #[arg(long, verbatim_doc_comment)]
    json: bool,
    /// List capture interfaces and exit
    ///
    /// The interface yeyo picks when -i is not given is marked (default).
    #[arg(
        short = 'D',
        long,
        conflicts_with_all = [
            "interface", "read", "write", "capture_filter", "display_filter",
            "keywords", "keywords_file", "snaplen", "no_promisc", "buffer_size",
            "json",
        ],
        verbatim_doc_comment
    )]
    list_interfaces: bool,
}

fn parse_keywords(list: &str) -> Result<Keywords, String> {
    list.parse().map_err(|e: YeyoError| e.to_string())
}

fn main() -> ExitCode {
    let args = Args::parse();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("yeyo: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &Args) -> Result<(), YeyoError> {
    if args.list_interfaces {
        for (i, iface) in capture::interfaces()?.iter().enumerate() {
            println!("{}. {iface}", i + 1);
        }
        return Ok(());
    }

    let display_filter = args
        .display_filter
        .as_deref()
        // Parse before opening the capture so a typo fails fast, without needing privileges.
        .map(Filter::parse)
        .transpose()?;

    let mut keywords = args.keywords.clone().unwrap_or_default();
    if let Some(path) = &args.keywords_file {
        // Read before opening the capture so a bad file fails fast, without needing privileges.
        keywords.add_file(path)?;
    }

    let options = Options {
        snaplen: args.snaplen.unwrap_or(MAX_SNAPLEN),
        promisc: !args.no_promisc,
        buffer_kib: args.buffer_size,
    };

    let mut cap = match &args.read {
        Some(path) => Capture::file(path)?,
        None => Capture::live(capture::device(args.interface.as_deref())?, &options)?,
    };

    let link_type = LinkType::try_from(cap.link_type())?;

    if let Some(expr) = &args.capture_filter {
        cap.filter(expr)?;
    }

    let stop = cap.stopper();
    ctrlc::set_handler(move || stop.stop()).map_err(|e| YeyoError::Signal(e.to_string()))?;

    if let Some(path) = &args.write {
        cap.save_to(path)?;
    }

    let feed = cap.spawn();
    let shown = if io::stdout().is_terminal() && !args.json {
        render::show_tui(
            &feed,
            link_type,
            args.capture_filter.as_deref(),
            display_filter,
            keywords,
        )
    } else {
        let format = if args.json {
            Format::Json
        } else {
            Format::Text
        };
        render::print_lines(&feed, link_type, display_filter.as_ref(), format)
    };
    // Stop the capture before reporting a render error so the savefile is flushed.
    let stats = feed.finish()?;
    shown?;
    eprintln!("{stats}");
    Ok(())
}
