//! Synthetic network records exercise the actual Observer::process path without ETW.
//! Run in release mode, alone: cargo test --release filter_bench::network_filter_ab -- --ignored --nocapture --test-threads=1

use super::*;
use std::{collections::HashMap, hint::black_box, sync::Arc, time::Instant};
use windows_sys::Win32::System::Diagnostics::Etw::{
    EVENT_HEADER_FLAG_64_BIT_HEADER, EVENT_HEADER_FLAG_CLASSIC_HEADER, TcpIpGuid, UdpIpGuid,
};

const CHUNK: usize = 4096;

fn observer() -> Observer {
    let request: Request = serde_json::from_value(json!({
        "seconds": 1,
        "processes": [{"pid": 14, "creation_filetime": "1234"}],
        "event_kinds": ["tcp"],
        "max_rows": CHUNK,
    }))
    .unwrap();
    Observer {
        request,
        selection: Arc::new(Selection {
            groups: Vec::new(),
            by_pid: HashMap::from([(14, 0)]),
            threads: HashMap::new(),
        }),
        retained: Retained::new(CHUNK),
    }
}

// Payload PID controls attribution; header PID deliberately does not match.
fn event(provider: windows_sys::core::GUID, data: &mut [u8; 20]) -> EVENT_RECORD {
    let mut event = EVENT_RECORD::default();
    event.EventHeader.Flags =
        (EVENT_HEADER_FLAG_CLASSIC_HEADER | EVENT_HEADER_FLAG_64_BIT_HEADER) as u16;
    event.EventHeader.ProviderId = provider;
    event.EventHeader.ProcessId = 22;
    event.EventHeader.TimeStamp = 23;
    event.EventHeader.EventDescriptor.Opcode = 10;
    event.EventHeader.EventDescriptor.Version = 2;
    event.UserData = data.as_mut_ptr().cast();
    event.UserDataLength = data.len() as u16;
    event
}

fn run(input: usize, hit_percent: usize) -> (u128, usize, usize, usize) {
    assert!(hit_percent <= 98);
    let mut hit_data = [
        14, 0, 0, 0, 19, 0, 0, 0, 127, 0, 0, 1, 127, 0, 0, 2, 1, 187, 156, 64,
    ];
    let mut other_data = hit_data;
    other_data[0] = 22;
    let mut udp_data = hit_data;
    let hit = event(TcpIpGuid, &mut hit_data);
    let other = event(TcpIpGuid, &mut other_data);
    let udp = event(UdpIpGuid, &mut udp_data);
    let other_end = hit_percent + (100 - hit_percent) / 2;
    let (mut elapsed, mut hits, mut others, mut outside) = (0, 0, 0, 0);
    for start in (0..input).step_by(CHUNK) {
        let end = (start + CHUNK).min(input);
        let mut observer = observer();
        let (mut expected_hits, mut expected_others, mut expected_outside) = (0, 0, 0);
        // Compute expected counts outside the timed region.
        for index in start..end {
            let slot = index % 100;
            if slot < hit_percent {
                expected_hits += 1;
            } else if slot < other_end {
                expected_others += 1;
            } else {
                expected_outside += 1;
            }
        }
        let started = Instant::now();
        for index in start..end {
            let slot = black_box(index) % 100;
            let record = if slot < hit_percent {
                &hit
            } else if slot < other_end {
                &other
            } else {
                &udp
            };
            observer.process(black_box(record));
        }
        elapsed += started.elapsed().as_nanos();
        let counts = &observer.retained.counts;
        assert_eq!(counts.received, (end - start) as u64);
        assert_eq!(counts.retained, expected_hits);
        assert_eq!(observer.retained.rows.len(), expected_hits);
        assert_eq!(counts.unselected, expected_others as u64);
        assert_eq!(counts.outside_selectors, expected_outside as u64);
        assert_eq!(counts.row_budget_dropped, 0);
        assert_eq!(counts.byte_budget_dropped, 0);
        assert_eq!(counts.decoder_gap, 0);
        assert_eq!(counts.unknown_owner, 0);
        for row in &observer.retained.rows {
            assert_eq!((row.process_id, row.kind.as_str()), (14, "tcp"));
        }
        hits += expected_hits;
        others += expected_others;
        outside += expected_outside;
        black_box(&observer.retained.rows);
    }
    (elapsed, hits, others, outside)
}

#[test]
fn network_filter_fixture_counts() {
    for rate in [0, 1, 50, 98] {
        let (_, hits, others, outside) = run(10_000, rate);
        assert_eq!(hits, rate * 100);
        assert_eq!(hits + others + outside, 10_000);
    }
}

#[test]
#[ignore = "release-mode synthetic throughput measurement"]
fn network_filter_ab() {
    if cfg!(debug_assertions) {
        panic!("run this benchmark with --release");
    }
    // Warm the code and allocator; report three independent samples per condition.
    black_box(run(10_000, 50));
    println!();
    for input in [10_000, 100_000, 1_000_000] {
        for hit_percent in [0, 1, 50, 98] {
            for sample in 0..3 {
                let (elapsed_ns, hits, non_target, unselected_type) = run(input, hit_percent);
                println!(
                    "{}",
                    json!({
                        "benchmark": "network_filter_ab_v1", "input": input,
                        "hit_percent": hit_percent, "sample": sample,
                        "elapsed_ns": elapsed_ns, "hits": hits,
                        "non_target": non_target, "unselected_type": unselected_type,
                        "chunk_size": CHUNK
                    })
                );
            }
        }
    }
}
