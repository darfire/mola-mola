//! Measures how fast packets are analyzed.
//!
//! ```
//! use mola_core::bench::Benchmark;
//! use mola_core::{Checksums, LinkType, Mola, PACKET, Packet, Registry, Tap};
//!
//! let packets = [Packet {
//!     number: 1,
//!     timestamp: None,
//!     link_type: LinkType::ETHERNET,
//!     interface: 0,
//!     original_len: 3,
//!     checksums: Checksums::Unknown,
//!     data: b"abc",
//! }];
//! let layers = Tap::new(0usize).inspect(|i| i.packets(|layers, packet| *layers += packet.packet_layers().count()));
//! let (builder, _) = Mola::new(Registry::new()).tap(layers);
//! let mut mola = builder.build()?;
//! # let quick = std::time::Duration::from_millis(1);
//! let report = Benchmark::new()
//! #   .time(quick)
//!     .run(&packets, |packets| {
//!         for packet in packets {
//!             mola.process(packet);
//!         }
//!     });
//! println!("{:.0} packets per second", report.packets_per_second());
//! # Ok::<(), mola_core::BuildError>(())
//! ```
//!
//! Only trust results from optimized builds.

use std::time::{Duration, Instant};

use crate::Packet;

const SAMPLES: u32 = 10;

/// How to measure.
#[derive(Debug, Clone)]
pub struct Benchmark {
    time: Duration,
}

impl Default for Benchmark {
    fn default() -> Self {
        Self {
            time: Duration::from_secs(1),
        }
    }
}

impl Benchmark {
    /// Creates a benchmark that measures for about a second.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets how long to measure for, roughly. A pass that takes longer than
    /// this is still run several times.
    pub fn time(mut self, time: Duration) -> Self {
        self.time = time;
        self
    }

    /// Times `pass`, which analyzes all the packets it is given once.
    ///
    /// It is called repeatedly: first to warm up, then for several samples. Each
    /// sample has as many passes as it takes to time them reliably, so small
    /// captures work too.
    ///
    /// Pass what you compute to [`black_box`](std::hint::black_box), or the
    /// compiler may remove the work.
    ///
    /// # Panics
    ///
    /// If there are no packets.
    pub fn run<'p>(&self, packets: &[Packet<'p>], mut pass: impl FnMut(&[Packet<'p>])) -> Report {
        assert!(!packets.is_empty(), "no packets to measure");
        let sample_time = self.time / SAMPLES;

        let mut passes = 0u32;
        let start = Instant::now();
        let warm_up = loop {
            pass(packets);
            passes = passes.saturating_add(1);
            let elapsed = start.elapsed();
            if elapsed >= sample_time {
                break elapsed;
            }
        };
        let passes_per_sample = (f64::from(passes) * sample_time.as_secs_f64()
            / warm_up.as_secs_f64().max(f64::MIN_POSITIVE))
        .ceil()
        .max(1.0) as u32;

        let mut samples: Vec<Duration> = (0..SAMPLES)
            .map(|_| {
                let start = Instant::now();
                for _ in 0..passes_per_sample {
                    pass(packets);
                }
                // Never zero, so that rates stay finite.
                start.elapsed().max(Duration::from_nanos(1))
            })
            .collect();
        samples.sort_unstable();
        Report {
            packets: packets.len() as u64,
            bytes: packets.iter().map(|p| p.data.len() as u64).sum(),
            passes_per_sample,
            samples,
        }
    }
}

/// What a [`Benchmark`] found.
#[derive(Debug, Clone)]
pub struct Report {
    packets: u64,
    bytes: u64,
    passes_per_sample: u32,
    /// Fastest first.
    samples: Vec<Duration>,
}

impl Report {
    /// Packets in one pass.
    pub fn packets(&self) -> u64 {
        self.packets
    }

    /// Captured bytes in one pass.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Nanoseconds per packet.
    pub fn nanos_per_packet(&self) -> Spread {
        let per_packet = |sample: Duration| {
            sample.as_secs_f64() * 1e9 / f64::from(self.passes_per_sample) / self.packets as f64
        };
        let middle = self.samples.len() / 2;
        Spread {
            min: per_packet(self.samples[0]),
            median: per_packet((self.samples[middle - 1] + self.samples[middle]) / 2),
            max: per_packet(self.samples[self.samples.len() - 1]),
        }
    }

    /// Packets per second, at the median speed.
    pub fn packets_per_second(&self) -> f64 {
        1e9 / self.nanos_per_packet().median
    }

    /// Captured bytes per second, at the median speed.
    pub fn bytes_per_second(&self) -> f64 {
        self.packets_per_second() * self.bytes as f64 / self.packets as f64
    }
}

/// How a measurement varied between samples.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Spread {
    /// The lowest sample.
    pub min: f64,
    /// The middle of the samples.
    pub median: f64,
    /// The highest sample.
    pub max: f64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Checksums, LinkType};

    #[test]
    fn rates_follow_from_the_samples() {
        let report = Report {
            packets: 4,
            bytes: 400,
            passes_per_sample: 5,
            samples: [20, 40, 60, 100].map(Duration::from_micros).to_vec(),
        };
        let expected = Spread {
            min: 1000.0,
            median: 2500.0,
            max: 5000.0,
        };
        let found = report.nanos_per_packet();
        for (a, b) in [
            (found.min, expected.min),
            (found.median, expected.median),
            (found.max, expected.max),
            (report.packets_per_second(), 400_000.0),
            (report.bytes_per_second(), 40_000_000.0),
        ] {
            assert!((a - b).abs() < b * 1e-9, "{a} is not {b}");
        }
    }

    #[test]
    fn measures_the_time_a_pass_takes() {
        let packet = Packet {
            number: 1,
            timestamp: None,
            link_type: LinkType::ETHERNET,
            interface: 0,
            original_len: 3,
            checksums: Checksums::Unknown,
            data: b"abc",
        };
        let mut passes = 0;
        let report = Benchmark::new()
            .time(Duration::from_millis(1))
            .run(&[packet; 2], |packets| {
                assert_eq!(packets.len(), 2);
                passes += 1;
                std::thread::sleep(Duration::from_millis(2));
            });
        // One to warm up, then one for each sample.
        assert_eq!(passes, 1 + SAMPLES);
        assert_eq!((report.packets(), report.bytes()), (2, 6));
        // Sleeping can take longer than asked, but not less.
        assert!(report.nanos_per_packet().min >= 1e6);
    }
}
