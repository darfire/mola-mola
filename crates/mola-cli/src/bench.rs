//! Measures analysis speed on a capture.

use std::hint::black_box;
use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;

use mola_core::bench::Benchmark;
use mola_core::{
    Builder, CONNECTION_PACKET, Layer, MemoryCapture, Mola, PACKET, Packet, Parallel, PerWorker,
    Tap,
};
use mola_io::CaptureSlice;
use mola_protocols::tcp;

use crate::{Failure, allocations, in_file};

/// The fewest packets in one pass when measuring several workers, so that
/// starting threads does not dominate.
const MIN_PARALLEL_PASS: usize = 200_000;

pub fn run(file: &Path, json: bool, time: Duration, workers: usize) -> Result<(), Failure> {
    if cfg!(debug_assertions) {
        eprintln!("mola: this is a debug build, so the results mean little; use --release");
    }
    // Held in memory, so that the disk is not part of what is measured.
    let capture = std::fs::read(file).map_err(|e| in_file(file, e))?;
    let packets = CaptureSlice::new(&capture)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| in_file(file, e))?;
    if packets.is_empty() {
        return Err(in_file(file, "no packets to measure"));
    }
    if workers > 1 {
        return run_parallel(&packets, json, time, workers);
    }

    let mut bench = Bench {
        benchmark: Benchmark::new().time(time),
        packets: &packets,
        json,
    };
    if !json {
        let bytes: usize = packets.iter().map(|p| p.data.len()).sum();
        writeln!(io::stdout(), "{} packets, {bytes} bytes", packets.len())?;
        writeln!(
            io::stdout(),
            "{:<12}{:>14}{:>12}{:>12}{:>20}{:>16}",
            "mode",
            "packets/s",
            "MB/s",
            "ns/packet",
            "(min to max)",
            "allocs/packet"
        )?;
    }
    bench.mode("capture", |_| {
        for packet in CaptureSlice::new(&capture).into_iter().flatten() {
            let _ = black_box(packet);
        }
    })?;
    for (name, setup) in modes() {
        let mut mola = setup.build().expect("nothing unregistered is asked for");
        bench.mode(name, |packets| {
            for packet in packets {
                mola.process(packet);
            }
        })?;
    }
    Ok(())
}

/// Measures distribution alone, then analysis on several workers.
fn run_parallel(
    packets: &[Packet<'_>],
    json: bool,
    time: Duration,
    workers: usize,
) -> Result<(), Failure> {
    let repeats = MIN_PARALLEL_PASS.div_ceil(packets.len());
    let many: Vec<Packet<'_>> = (0..repeats).flat_map(|_| packets.iter().copied()).collect();
    let parallel = |setup: Builder| -> Parallel {
        let parallel = setup.parallel(workers, crate::keys::distribution_keys());
        parallel.expect("nothing unregistered is asked for")
    };
    let distributor = parallel(Mola::new(mola_protocols::registry()));
    let shares = distributor.distribution(many.iter().copied());
    let mean = many.len() as f64 / workers as f64;
    let busiest = shares.iter().copied().max().unwrap_or(0) as f64;
    let mut out = io::stdout();
    if json {
        let shares: Vec<String> = shares.iter().map(u64::to_string).collect();
        writeln!(
            out,
            "{{\"workers\":{workers},\"packets_per_worker\":[{}],\"busiest_over_mean\":{:.3}}}",
            shares.join(","),
            busiest / mean
        )?;
    } else {
        writeln!(
            out,
            "{} packets ({} repeated), {workers} workers",
            many.len(),
            packets.len()
        )?;
        writeln!(
            out,
            "packets per worker: {shares:?}, busiest {:.2}x the mean",
            busiest / mean
        )?;
        writeln!(
            out,
            "{:<12}{:>14}{:>12}{:>12}{:>20}{:>16}",
            "mode", "packets/s", "MB/s", "ns/packet", "(min to max)", "allocs/packet"
        )?;
    }
    let mut bench = Bench {
        benchmark: Benchmark::new().time(time),
        packets: &many,
        json,
    };
    bench.mode("distribute", |packets| {
        black_box(distributor.distribution(packets.iter().copied()));
    })?;
    for (name, setup) in modes() {
        let parallel = parallel(setup);
        bench.mode(name, |packets| {
            let _ = black_box(parallel.run(&mut MemoryCapture::new(packets.iter().copied())));
        })?;
    }
    Ok(())
}

/// What to measure, by name: a setup for each, with one tap.
fn modes() -> [(&'static str, Builder); 5] {
    let setup = |tap: Tap<(), PerWorker>| Mola::new(mola_protocols::registry()).tap(tap).0;
    let tap = || Tap::per_worker(|_| ());
    let each_layer = |look: fn(&Layer<'_>)| {
        let tap = tap().on(PACKET, move |(), packet| {
            packet.packet_layers().for_each(|layer| look(&layer));
        });
        setup(tap).defragment()
    };
    [
        (
            "layers",
            each_layer(|layer| {
                black_box(layer);
            }),
        ),
        (
            "fields",
            each_layer(|layer| {
                layer.visit_fields(|field| {
                    black_box(field);
                });
            }),
        ),
        (
            "values",
            each_layer(|layer| {
                layer.visit_fields(|field| {
                    black_box(field.value());
                });
            }),
        ),
        (
            "connections",
            setup(tap().on(CONNECTION_PACKET, |(), connection| {
                black_box(&connection.what);
            })),
        ),
        (
            "streams",
            setup(tap().on(tcp::STREAM_DATA, |(), data| {
                black_box(&data.bytes);
            })),
        ),
    ]
}

struct Bench<'a> {
    benchmark: Benchmark,
    packets: &'a [Packet<'a>],
    json: bool,
}

impl<'a> Bench<'a> {
    fn mode(&mut self, name: &str, mut pass: impl FnMut(&[Packet<'a>])) -> io::Result<()> {
        let report = self.benchmark.run(self.packets, &mut pass);
        // By now any reusable buffers have grown to their final size.
        let allocations = allocations::count(|| pass(self.packets));
        let allocations = allocations as f64 / report.packets() as f64;
        let nanos = report.nanos_per_packet();
        let mut out = io::stdout();
        if self.json {
            writeln!(
                out,
                "{{\"mode\":\"{name}\",\"packets\":{},\"bytes\":{},\
                 \"packets_per_second\":{:.0},\"bytes_per_second\":{:.0},\
                 \"ns_per_packet\":{{\"min\":{:.3},\"median\":{:.3},\"max\":{:.3}}},\
                 \"allocations_per_packet\":{allocations:.3}}}",
                report.packets(),
                report.bytes(),
                report.packets_per_second(),
                report.bytes_per_second(),
                nanos.min,
                nanos.median,
                nanos.max,
            )
        } else {
            writeln!(
                out,
                "{name:<12}{:>14.0}{:>12.0}{:>12.1}{:>20}{allocations:>16.2}",
                report.packets_per_second(),
                report.bytes_per_second() / 1e6,
                nanos.median,
                format!("({:.1} to {:.1})", nanos.min, nanos.max),
            )
        }
    }
}
