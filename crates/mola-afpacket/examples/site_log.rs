//! Logs the websites that programs on this machine visit, and which certificate
//! authority vouches for each.
//!
//! TLS 1.3 encrypts the certificate, so this needs the keys. Browsers, curl and many
//! others write them to the file that `SSLKEYLOGFILE` names, if it is set when they start:
//!
//! ```text
//! export SSLKEYLOGFILE=~/keys.log
//! touch $SSLKEYLOGFILE
//! cargo build --release -p mola-afpacket --features decrypt --example site_log
//! sudo --preserve-env=SSLKEYLOGFILE target/release/examples/site_log any
//! firefox    # from another terminal with the same variable
//! ```
//!
//! Whoever can read that file can read the traffic, so delete it afterwards.
//!
//! A program may write a key only after the packets that it is for have come in. So
//! packets wait here for a moment before they are read.
//!
//! This goes for HTTP/3 too, which comes over QUIC. With Encrypted Client Hello, the name
//! is a stand-in, such as that of a hosting company.

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("site_log: only for Linux");
}

#[cfg(target_os = "linux")]
mod linux {
    use super::distribution_keys;
    use std::collections::{HashMap, VecDeque};
    use std::error::Error;
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use mola_afpacket::{AfPacket, Settings};
    use mola_core::{
        BuildError, CONNECTION_END, Capture, CaptureStats, Captured, Connection, ConnectionId,
        Direction, GraphBuilder, Mola, Node, Notice, Origin, Parallel, ProtocolEvent, Tap,
        Timestamp, Value,
    };
    use mola_protocols::keys::KeyLog;
    use mola_protocols::sll::{Sll, v2::Sll2};
    use mola_protocols::x509::{Certificate, Name};
    use mola_protocols::{ethernet, http, ipv4, ipv6, quic, registry, tcp, tls, udp, vlan};

    /// How long packets wait for their keys.
    const WAIT: Duration = Duration::from_millis(500);

    pub fn main() -> ExitCode {
        let mut args = std::env::args().skip(1);
        let (Some(interface), None) = (args.next(), args.next()) else {
            eprintln!("usage: site_log <interface | any>");
            return ExitCode::from(2);
        };
        match watch(&interface) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("site_log: {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn watch(interface: &str) -> Result<(), Box<dyn Error>> {
        let path = std::env::var_os("SSLKEYLOGFILE").ok_or("SSLKEYLOGFILE is not set")?;
        let keys = KeyLog::open(&path)
            .map_err(|error| format!("{}: {error}", std::path::Path::new(&path).display()))?;
        let interface = Some(interface).filter(|name| *name != "any");
        let settings = Settings {
            promiscuous: false,
            ..Settings::default()
        };
        let capture = AfPacket::with_settings(interface, settings)?;
        // Those that wait must leave the kernel room for more.
        let most = settings.memory / settings.block_size / 2;
        let mut capture = Delayed::new(capture, WAIT, most);
        eprintln!("watching; stop with Ctrl-C");
        let run = logger(keys)?.run(&mut capture)?;
        run.error.map_or(Ok(()), |error| Err(error.into()))
    }

    /// Another capture, with its packets some time later.
    struct Delayed<C: Capture> {
        capture: C,
        wait: Duration,
        /// Blocks, and when they came.
        waiting: VecDeque<(Instant, C::Block)>,
        /// How many can wait. With more, the first are passed on early.
        most: usize,
        /// How the capture ended, if it did.
        over: Option<Result<(), C::Error>>,
    }

    impl<C: Capture> Delayed<C> {
        fn new(capture: C, wait: Duration, most: usize) -> Self {
            Self {
                capture,
                wait,
                waiting: VecDeque::new(),
                most,
                over: None,
            }
        }
    }

    impl<C: Capture> Capture for Delayed<C> {
        type Block = C::Block;
        type Error = C::Error;

        fn next(&mut self, deadline: Instant) -> Result<Captured<C::Block>, C::Error> {
            loop {
                let now = Instant::now();
                let due = self.waiting.front().map(|(came, _)| *came + self.wait);
                let full = self.waiting.len() >= self.most;
                if full || self.over.is_some() || due.is_some_and(|due| due <= now) {
                    if let Some((_, block)) = self.waiting.pop_front() {
                        return Ok(Captured::Block(block));
                    }
                }
                if let Some(over) = self.over.take() {
                    return over.map(|()| Captured::End);
                }
                if deadline <= now {
                    return Ok(Captured::Idle);
                }
                match self
                    .capture
                    .next(due.map_or(deadline, |due| due.min(deadline)))
                {
                    Ok(Captured::Block(block)) => self.waiting.push_back((Instant::now(), block)),
                    Ok(Captured::Idle) => {}
                    Ok(Captured::End) => self.over = Some(Ok(())),
                    Err(error) => self.over = Some(Err(error)),
                }
            }
        }

        fn stats(&mut self) -> CaptureStats {
            self.capture.stats()
        }
    }

    #[derive(Default)]
    struct Log {
        /// Connections that a server accepted, but whose certificate was not seen yet.
        open: HashMap<ConnectionId, Site>,
        /// Which authority each website had last.
        authorities: HashMap<String, String>,
    }

    struct Site {
        name: String,
        version: String,
    }

    /// Websites to remember the authority of.
    const MAX_SITES: usize = 100_000;

    /// HTTP, plain or in TLS, and QUIC, over IP in the frames of any interface, maybe in
    /// a VLAN; TLS and QUIC with the keys.
    fn graph(g: &GraphBuilder<Log>, keys: &Arc<KeyLog>) {
        g.on(CONNECTION_END, |log, end| {
            log.open.remove(&end.id);
        });
        let frames = [
            g.start(ethernet::Ethernet).untyped(),
            g.start(Sll).untyped(),
            g.start(Sll2).untyped(),
        ];
        let tagged = g.join(frames).maybe(vlan::Vlan);
        for ip in [
            tagged.branch().then(ipv4::Ipv4).untyped(),
            tagged.branch().then(ipv6::Ipv6).untyped(),
        ] {
            let tcp = ip.branch().then(tcp::Tcp);
            requests(tcp.branch().then(http::Http::new()));
            let tls = sites(tcp.branch().then(tls::Tls::with_keys(Arc::clone(keys))));
            requests(tls.then(http::Http::new()));
            let udp = ip.branch().then(udp::Udp);
            udp.then(quic::Quic::with_keys(Arc::clone(keys)));
        }
    }

    /// Notes the sites that TLS connects to.
    fn sites(tls: Node<'_, Log, tls::Tls>) -> Node<'_, Log, tls::Tls> {
        tls.on(tls::CLIENT_HELLO, |log, hello| {
            if let Some(id) = hello.connection_id() {
                let name = hello.value(tls::SERVER_NAME);
                let name = name.map_or("(no name)".to_owned(), |name| clean(&name.to_string()));
                let version = "TLS".to_owned();
                log.open.insert(id, Site { name, version });
            }
        })
        .on(tls::SERVER_HELLO, |log, hello| {
            let site = hello.connection_id().and_then(|id| log.open.get_mut(&id));
            // TLS 1.3 says so in an extension, and claims to be 1.2 otherwise.
            let version = hello.field(tls::SUPPORTED_VERSION);
            let version = version.or_else(|| hello.field(tls::VERSION));
            if let (Some(site), Some(version)) = (site, version) {
                let name = version.value_name().map(str::to_owned);
                site.version = name.unwrap_or_else(|| version.value().to_string());
            }
        })
        .on(tls::CERTIFICATE, certificate)
        // Without a certificate before that, they go on from an earlier connection.
        .on(tls::DECRYPTED, |log, event| {
            no_certificate(log, event, "resumed");
        })
        .on(tls::KEYS_MISSING, |log, event| {
            no_certificate(log, event, "no key");
        })
    }

    /// Shows the sites of plain HTTP.
    fn requests(http: Node<'_, Log, http::Http>) {
        http.on(
            http::REQUEST,
            |_, request: &mut Notice<'_, ProtocolEvent<'_>>| {
                if let Some(host) = http::header(request, "host") {
                    show(request, &clean(&host.to_string()), "HTTP", "not encrypted");
                }
            },
        );
    }

    fn logger(keys: KeyLog) -> Result<Parallel, BuildError> {
        let keys = Arc::new(keys);
        let log = Tap::per_worker(|_| Log::default()).graph(|g| graph(g, &keys));
        // Each line is shown as it comes, so nothing is taken back at the end.
        let (builder, _) = Mola::new(registry()).tap(log);
        // With more workers, each would only know the authorities that it saw itself.
        builder.parallel(1, distribution_keys())
    }

    fn certificate(log: &mut Log, event: &mut Notice<'_, ProtocolEvent<'_>>) {
        // The client can have one too.
        let from_server = match event.origin {
            Origin::Stream { direction, .. } | Origin::Inner { direction, .. } => {
                direction == Direction::FromResponder
            }
            _ => false,
        };
        let site = event.connection_id().and_then(|id| log.open.remove(&id));
        let (true, Some(site)) = (from_server, site) else {
            return;
        };
        // The server's own comes first.
        let authority = match event.value(tls::CERTIFICATE_DER) {
            Some(Value::Bytes(der)) => match Certificate::parse(&der) {
                Some(c) if c.is_self_issued() => "itself".to_owned(),
                Some(c) => authority(&c.issuer),
                None => "unreadable certificate".to_owned(),
            },
            _ => return,
        };
        show(event, &site.name, &site.version, &authority);
        if log.authorities.len() < MAX_SITES || log.authorities.contains_key(&site.name) {
            log.authorities.insert(site.name, authority);
        }
    }

    fn no_certificate(log: &mut Log, event: &Notice<'_, ProtocolEvent<'_>>, why: &str) {
        let Some(site) = event.connection_id().and_then(|id| log.open.remove(&id)) else {
            return;
        };
        let authority = match log.authorities.get(&site.name) {
            Some(authority) => format!("{authority} (from before: {why})"),
            None => format!("unknown ({why})"),
        };
        show(event, &site.name, &site.version, &authority);
    }

    fn show<T>(event: &Notice<'_, T>, site: &str, version: &str, authority: &str) {
        let time = event.timestamp.map(time).unwrap_or_default();
        let client = event.connection().map(|c: Connection<'_>| c.initiator());
        let client = client.map(|client| client.to_string()).unwrap_or_default();
        println!("{time}  {client:<21}  {version:<8}  {site:<32}  {authority}");
    }

    /// The organization, or the whole name if there is none.
    fn authority(name: &Name<'_>) -> String {
        let organization = name.organization();
        clean(&organization.map_or_else(|| name.to_string(), |name| name.into_owned()))
    }

    /// Names from the network can hold anything, such as terminal commands.
    fn clean(name: &str) -> String {
        name.replace(char::is_control, "?")
    }

    /// The date and time in UTC.
    fn time(at: Timestamp) -> String {
        let seconds = at.as_nanos().div_euclid(1_000_000_000);
        let (days, seconds) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
        // Counts from 1 March of the year 0, so that leap days are at the end of a year.
        let days = days + 719_468;
        let (era, day) = (days.div_euclid(146_097), days.rem_euclid(146_097));
        let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
        let day = day - (365 * year + year / 4 - year / 100);
        let month = (5 * day + 2) / 153;
        let day = day - (153 * month + 2) / 5 + 1;
        let month = if month < 10 { month + 3 } else { month - 9 };
        let year = year + era * 400 + i64::from(month <= 2);
        let (hour, minute, second) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
        format!("{year}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}")
    }
}

/// Spreads conversations over workers by addresses and ports, both directions on one
/// worker: Ethernet, with a VLAN tag or not, then IPv4 or IPv6 and TCP or UDP at fixed
/// offsets, and any other shape walked.
#[cfg(target_os = "linux")]
fn distribution_keys() -> Vec<mola_core::DistributionKey> {
    use mola_core::DistributionKey;
    use mola_protocols::{ethernet, ipv4, ipv6, tcp, udp, vlan};
    let mut keys: Vec<DistributionKey> = Vec::new();
    for ip in [ipv4::IPV4, ipv6::IPV6] {
        let link = DistributionKey::stack()
            .start(ethernet::ETHERNET)
            .unkeyed()
            .maybe(vlan::VLAN)
            .unkeyed()
            .then(ip);
        keys.push(link.clone().then(tcp::TCP).into());
        keys.push(link.clone().then(udp::UDP).into());
    }
    let walked = DistributionKey::new()
        .pair(ipv4::SRC, ipv4::DST)
        .pair(ipv6::SRC, ipv6::DST)
        .pair(tcp::SRC_PORT, tcp::DST_PORT)
        .pair(udp::SRC_PORT, udp::DST_PORT)
        .stop_after([tcp::TCP, udp::UDP]);
    keys.push(walked);
    keys
}
