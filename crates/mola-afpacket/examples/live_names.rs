//! Shows the names that machines look up with DNS or ask for with TLS, as it
//! happens, on a network interface or on all of them.
//!
//! ```text
//! cargo build --release --example live_names
//! sudo target/release/examples/live_names <interface | any> [seconds]
//! ```

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("live_names: only for Linux");
}

#[cfg(target_os = "linux")]
mod linux {
    use std::error::Error;
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use mola_afpacket::AfPacket;
    use mola_core::{Ctx, FieldId, Metrics, Mola, Notice, ProtocolEvent, Until};
    use mola_protocols::{dns, flow_keys, registry, tls};

    const WORKERS: usize = 2;

    pub fn main() -> ExitCode {
        let mut args = std::env::args().skip(1);
        let interface = args.next();
        let seconds = args.next().map(|n| n.parse().ok());
        let (Some(interface), None | Some(Some(_)), None) = (interface, seconds, args.next())
        else {
            eprintln!("usage: live_names <interface | any> [seconds]");
            return ExitCode::from(2);
        };
        match watch(&interface, seconds.flatten()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("live_names: {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn watch(interface: &str, seconds: Option<u64>) -> Result<(), Box<dyn Error>> {
        let capture = match interface {
            "any" => AfPacket::open_all()?,
            name => AfPacket::open(name)?,
        };
        // A daemon would set this when it gets a signal.
        let stop = Arc::new(AtomicBool::new(false));
        if let Some(seconds) = seconds {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(seconds));
                stop.store(true, Ordering::Relaxed);
            });
        }
        let mut capture = Until::new(capture, stop);
        let parallel = Mola::new(registry())
            .on(dns::QUERY, |_: &mut Ctx<()>, query| {
                show(query, "dns", dns::QUESTION_NAME);
            })
            .on(tls::CLIENT_HELLO, |ctx, hello| {
                show(hello, "tls", tls::SERVER_NAME);
                // Nothing else about this connection matters.
                if let Some(connection) = hello.connection() {
                    ctx.skip_connection(connection);
                }
            })
            .parallel(WORKERS, flow_keys())?;
        let metrics = parallel.metrics();
        let current = metrics.clone();
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(10));
                report(&current);
            }
        });
        let run = parallel.run_capture(&mut capture, |_| ())?;
        report(&metrics);
        run.error.map_or(Ok(()), |error| Err(error.into()))
    }

    /// What a daemon would show on a status page.
    fn report(metrics: &Metrics) {
        let now = metrics.read();
        let total = now.total();
        eprintln!(
            "{} packets, {} dropped, {} connections open, {} bytes held",
            now.capture.received,
            now.capture.dropped,
            total.connections.open,
            total.connections.buffered_bytes
        );
    }

    fn show(event: &Notice<'_, ProtocolEvent<'_>>, kind: &str, field: FieldId) {
        let (Some(connection), Some(name)) = (event.connection(), event.value(field)) else {
            return;
        };
        // It can hold anything, such as terminal commands.
        let name = name.to_string().replace(char::is_control, "?");
        println!("{kind}  {}  {name}", connection.initiator());
    }
}
