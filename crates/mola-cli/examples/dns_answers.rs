//! Matches DNS responses to their queries, over UDP and TCP, and shows how each
//! query went and how long it took.
//!
//! ```text
//! cargo run --release --example dns_answers -- capture.pcap [workers]
//! ```
//!
//! A response repeats the ID and the question of its query. IDs are short, so
//! different clients often use the same one at the same time: only the connection
//! tells those apart.

use std::collections::HashMap;
use std::error::Error;
use std::path::Path;
use std::process::ExitCode;

use mola_core::{
    BuildError, CONNECTION_END, ConnectionId, Mola, Notice, Parallel, ProtocolEvent, Tap,
    TapHandle, Timestamp, Value,
};
use mola_io::ChunkReader;
use mola_protocols::dns::{self, Section};
use mola_protocols::registry;

/// What a response has in common with its query.
#[derive(PartialEq, Eq, Hash)]
struct Asked {
    id: u64,
    kind: u64,
    /// In lower case, as servers may change that.
    name: String,
}

struct Query {
    /// The packet it was first seen in.
    packet: u64,
    sent: Option<Timestamp>,
}

/// A query that is over.
struct Line {
    packet: u64,
    /// In nanoseconds.
    took: Option<i64>,
    result: String,
    asked: Asked,
    answers: Vec<String>,
}

/// What each worker finds.
#[derive(Default)]
struct Found {
    /// Queries that wait for a response.
    open: HashMap<ConnectionId, HashMap<Asked, Query>>,
    lines: Vec<Line>,
    /// Responses to no query that was waiting: it was not captured, was answered
    /// before, or never existed.
    unexpected: u64,
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let file = args.next();
    let workers = args.next().map_or(Some(1), |n| n.to_str()?.parse().ok());
    let (Some(file), Some(workers @ 1..), None) = (file, workers, args.next()) else {
        eprintln!("usage: dns_answers <capture> [workers]");
        return ExitCode::from(2);
    };
    match list(file.as_ref(), workers) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("dns_answers: {error}");
            ExitCode::FAILURE
        }
    }
}

fn matcher(workers: usize) -> Result<(Parallel, TapHandle<Found>), BuildError> {
    let tap = Tap::per_worker(|_| Found::default())
        .on(dns::QUERY, |found: &mut Found, query| {
            if let (Some(connection), Some(asked)) = (query.connection_id(), asked(query)) {
                let open = found.open.entry(connection).or_default();
                // A client that gets no answer may send the same again.
                open.entry(asked).or_insert(Query {
                    packet: query.packet,
                    sent: query.timestamp,
                });
            }
        })
        .on(dns::RESPONSE, |found, response| {
            let open = response.connection_id();
            let open = open.and_then(|id| found.open.get_mut(&id));
            let query = asked(response).and_then(|asked| open?.remove_entry(&asked));
            let Some((asked, query)) = query else {
                found.unexpected += 1;
                return;
            };
            found.lines.push(Line {
                packet: query.packet,
                took: response
                    .timestamp
                    .zip(query.sent)
                    .map(|(end, start)| end.as_nanos() - start.as_nanos()),
                result: result(response),
                asked,
                answers: dns::records(response.bytes)
                    .filter(|record| record.section() == Section::Answer)
                    .filter_map(|record| match record.address() {
                        Some(address) => Some(address.to_string()),
                        None => record.target(),
                    })
                    .collect(),
            });
        })
        // Whatever still waits was never answered. Over UDP, a connection ends
        // after a minute of silence.
        .on(CONNECTION_END, |found, end| {
            for (asked, query) in found.open.remove(&end.id).unwrap_or_default() {
                found.lines.push(Line {
                    packet: query.packet,
                    took: None,
                    result: "no answer".to_owned(),
                    asked,
                    answers: Vec::new(),
                });
            }
        });
    let (builder, found) = Mola::new(registry()).tap(tap);
    Ok((builder.parallel(workers, distribution_keys())?, found))
}

/// The ID and first question of a message, if it has one.
fn asked(message: &Notice<'_, ProtocolEvent<'_>>) -> Option<Asked> {
    let number = |id| match message.value(id) {
        Some(Value::Unsigned(number)) => Some(number),
        _ => None,
    };
    Some(Asked {
        id: number(dns::ID)?,
        kind: number(dns::QUESTION_TYPE)?,
        name: message
            .value(dns::QUESTION_NAME)?
            .to_string()
            .to_ascii_lowercase(),
    })
}

/// The response code's name. EDNS has more of them than fit in the header.
fn result(response: &Notice<'_, ProtocolEvent<'_>>) -> String {
    let code = response.value(dns::EXTENDED_RESPONSE_CODE);
    match code.or_else(|| response.value(dns::RESPONSE_CODE)) {
        Some(Value::Unsigned(code)) => named(dns::RESPONSE_CODE, code),
        _ => "?".to_owned(),
    }
}

fn named(field: mola_core::FieldId, number: u64) -> String {
    let name = field.known_names().and_then(|names| names.get(number));
    name.map_or_else(|| number.to_string(), str::to_owned)
}

fn list(file: &Path, workers: usize) -> Result<(), Box<dyn Error>> {
    let mut capture = ChunkReader::open(file)?;
    let (matcher, found) = matcher(workers)?;
    let run = matcher.run(&mut capture)?;
    let found = matcher.take(found);

    let unexpected: u64 = found.iter().map(|found| found.unexpected).sum();
    let mut lines: Vec<_> = found.into_iter().flat_map(|found| found.lines).collect();
    // A packet can have several queries over TCP.
    lines.sort_by_key(|line| (line.packet, line.asked.id));
    println!("packet   milliseconds  result     type   name, answers");
    for line in lines {
        let took = match line.took {
            Some(nanos) => format!("{:.3}", nanos as f64 / 1e6),
            None => "-".to_owned(),
        };
        println!(
            "{:<7}  {took:>12}  {:<9}  {:<5}  {} {}",
            line.packet,
            line.result,
            named(dns::QUESTION_TYPE, line.asked.kind),
            line.asked.name,
            line.answers.join(" ")
        );
    }
    if unexpected > 0 {
        println!("{unexpected} responses to no waiting query");
    }
    match run.error {
        Some(error) => Err(error.into()),
        None => Ok(()),
    }
}

/// Spreads conversations over workers by addresses and ports, both directions on one
/// worker: Ethernet, with a VLAN tag or not, then IPv4 or IPv6 and UDP or TCP at fixed
/// offsets, and any other shape walked.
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
        keys.push(link.clone().then(udp::UDP).into());
        keys.push(link.clone().then(tcp::TCP).into());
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
