//! Measures analysis speed on a capture.

use std::hint::black_box;
use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;

use mola_core::bench::Benchmark;
use mola_core::{Depth, Engine, EventKind, Layer, Packet};
use mola_io::CaptureSlice;

use crate::{Failure, allocations, in_file};

pub fn run(file: &Path, json: bool, time: Duration) -> Result<(), Failure> {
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
    let mut engine = Engine::new(mola_protocols::registry(), Depth::default());
    bench.mode("layers", |packets| {
        analyze(&mut engine, packets, |layer| {
            black_box(layer);
        });
    })?;
    bench.mode("fields", |packets| {
        analyze(&mut engine, packets, |layer| {
            layer.visit_fields(|field| {
                black_box(field);
            });
        });
    })?;
    bench.mode("values", |packets| {
        analyze(&mut engine, packets, |layer| {
            layer.visit_fields(|field| {
                black_box(field.value());
            });
        });
    })?;
    Ok(())
}

fn analyze(engine: &mut Engine, packets: &[Packet<'_>], look: impl Fn(&Layer<'_>)) {
    for packet in packets {
        engine.process(packet, |event| match &event.kind {
            EventKind::Layer(layer) => look(layer),
            other => {
                black_box(other);
            }
        });
    }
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
