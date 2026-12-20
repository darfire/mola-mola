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
    use mola_core::{Capture, FieldId, Mola, Notice, ProtocolEvent, Until};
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
        let run = Mola::new(registry())
            .on(dns::QUERY, |(), query| {
                show(query, "dns", dns::QUESTION_NAME);
            })
            .on(tls::CLIENT_HELLO, |(), hello| {
                show(hello, "tls", tls::SERVER_NAME);
                // Nothing else about this connection matters.
                hello.skip_connection();
            })
            .parallel(WORKERS, flow_keys())?
            .run_capture(&mut capture, |_| ())?;
        let stats = capture.stats();
        eprintln!("{} packets, {} dropped", stats.received, stats.dropped);
        run.error.map_or(Ok(()), |error| Err(error.into()))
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
