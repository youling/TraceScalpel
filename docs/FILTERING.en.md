# Target filtering and segmented buffering

[Guide](GUIDE.md) · [中文](FILTERING.md)

TraceScalpel 0.7.0 target recording runs in short windows on Windows x64. As an ordinary user, inspect `target_recording.buffering` with `camera.capabilities`, then use `camera.plan_capture` to check modules, privileges, and budgets. Actual capture requires administrator privileges. The example uses a fictional process instance for planning only.

```json
{"jsonrpc":"2.0","id":1,"method":"camera.plan_capture","params":{"backend":"sqlite","capture":{"seconds":10,"processes":[{"pid":14,"creation_filetime":"134000000000000000"}],"modules":[{"id":"windows.etw.tcp"}],"max_rows":20000,"buffering":"segmented"}}}
```

`camera.record_target` and `camera.start_capture` share this request. Memory mode creates no temporary segments or writer thread. Both modes require an explicit `max_rows`; the first applicable budget reached limits retention. Each detail is at most 4,095 bytes.

| `capture.buffering` | Maximum rows | Total detail bytes | Use |
|---|---:|---:|---|
| `memory` (default) | 8,192 | 2 MiB | Small windows without writing files during capture |
| `segmented` (explicit) | 24,576 | 6 MiB | Larger expected hit counts, with private evidence directory write capacity |

Rows, details, ETW buffers, and index files have separate limits. The 6 MiB limit covers accumulated row details only. Disk use also includes temporary frames, JSONL framing, database, logs, and manifest. A redb index is limited to 32 MiB; other evidence files retain their 16 MiB limit. In a 24,576-row out-of-order fixture with 256-byte details, trimming one row produced a 17,829,888-byte redb index, exceeding the old limit. Digest checks read in 16 KiB chunks. An oversized index still fails sealing. Recording remains limited to 60 seconds. Before high-frequency observation, estimate row and byte rates with a short window using the same target and selection, leaving room for bursts.

```mermaid
flowchart TD
  E[ETW source switches] --> W[Half-open QPC window]
  W --> S[Selected plugins and versions]
  S --> P[Process or thread attribution and path]
  P --> B[Retention budgets]
  B --> M[Default memory]
  B --> Q[Segmented mode: bounded queue]
  Q --> T[Dedicated writer and temporary frames]
  T --> C[Drain after stop and final time trim]
  M --> C
  C --> F[Write JSONL and selected index]
  F --> V[Verify and publish manifest]
```

## Attribution and receipts

Before the window, a process is fixed by PID and creation FILETIME. For a single target the callback compares the fixed instance's PID directly; multiple targets use an instance table. File opens are attributed using fixed initial threads, which do not cover every thread created later. Module and network events use the event subject PID. Network types share system switches, so unselected types can still reach the callback. Paths match existing NT directory and component boundaries. Read-only lookup tables are built for selected plugins, serialization buffers are reused in the callback, and only retained rows own a detail copy.

- `counts.received` counts callbacks within the window. Separate counts describe events outside the window, unselected types, path mismatches, initial-thread mismatches, unknown subjects, and decoding gaps. Initial-thread mismatches can include both non-target threads and uncovered threads.
- Any nonzero `counts.row_budget_dropped`, `byte_budget_dropped`, or `queue_dropped` marks partial coverage. When the queue is full, the pending batch is retained and the current new row is rejected; later rows can retry enqueueing. Queue checking precedes this row's JSON encoding and byte-budget check, so causes are not double counted. System-level loss is separately reported in `session.stop_stats`.
- `buffering.staged_batches`, `staged_rows`, and `staged_metadata_bytes` describe segmented writes. After an early stop, `staged_rows = counts.retained + rows_discarded_after_cutoff`. Only records in the final half-open window are sealed, preserving callback sequence numbers; out-of-order times do not truncate later valid rows.
- `buffering.accepted_before_cutoff` counts rows accepted before retrospective trimming. Batches contain at most 128 rows; after details reach 32 KiB they are handed off on the next hit, allowing up to 4,094 extra bytes. At most 64 batches queue, in addition to the callback's current batch and the batch being written. Queue capacity is not a process working-set limit.
- Temporary segments are exclusively created in the private evidence directory and deleted on handle close. Each frame checks length, CRC, sequence, and clock bounds. Writer failure, truncation, or failed validation prevents publication of a successful manifest. Temporary segments have no power-loss recovery guarantee before final verification. A blocked disk delays draining and sealing; the capture callback does not wait for disk.

## Design and tradeoffs

Trial baseline: 2026-12-23, `9cd6a48`, considering #5, #7, #10 and [#41](https://github.com/youling/TraceScalpel/issues/41). The implementation retains the session lifecycle, event contract, and three backends. Temporary frames reuse the existing segment format without runtime plugin loading or new dependencies. Independent saved sources use the [offline entry](OFFLINE-SOURCE.en.md), not the live queue.

| Area | Decision and references |
|---|---|
| Source switches and provider filtering | [System Providers](https://learn.microsoft.com/en-us/windows/win32/etw/system-providers) and [EnableTraceEx2](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-enabletraceex2) describe source-dependent capabilities. [PID filters](https://learn.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_filter_descriptor) alone do not establish event subject attribution for every project event. Keep native switches and existing positive controls to avoid excluding evidence. |
| Callbacks and loss | [ProcessTrace](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-processtrace) dispatches records; [session properties](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_properties) report native losses separately. [Perfetto buffers](https://perfetto.dev/docs/concepts/buffers) illustrate writing, overwrite, and lag risks. This version adds queue counts for traceable prefixes and visible gaps. |
| Bounded channels and queues | [SyncSender](https://doc.rust-lang.org/std/sync/mpsc/struct.SyncSender.html) provides `try_send` for single-writer batch handoff. [ArrayQueue](https://docs.rs/crossbeam-queue/latest/crossbeam_queue/struct.ArrayQueue.html) is an option for a separate multi-consumer experiment; no dependency was added. |
| Data layout | [to_writer](https://docs.rs/serde_json/latest/serde_json/fn.to_writer.html) reuses buffers; [RawValue](https://docs.rs/serde_json/latest/serde_json/value/struct.RawValue.html) validates and borrows details during sealing. Semantics are preserved, although JSON field order may change; old seals are verified against their original bytes. |
| Persistence | [SQLite WAL](https://www.sqlite.org/wal.html) informs commit and checkpoint costs. Transactions are avoided in the callback; temporary frames are not individually forced durable, and final indexes retain existing commit rules. |
| SIMD and GPU | Short-record branching and small-object encoding dominate this stage. [Rust architecture specialization](https://doc.rust-lang.org/std/arch/index.html) needs an appropriate fallback, and [CUDA transfer guidance](https://docs.nvidia.com/cuda/cuda-c-best-practices-guide/index.html) requires transfer costs to be included. There is no end-to-end acceleration evidence yet. |

## Reproducing the measurements

Run sequentially on the same Windows host with the same Rust toolchain and no competing builds or tests. Both use project-owned synthetic records and do not start system ETW.

```powershell
cargo test --locked --release --lib network_filter_ab -- --ignored --nocapture --test-threads=1
cargo test --locked --release --lib staged_burst -- --ignored --nocapture --test-threads=1
```

The first measures 0%, 1%, 50%, and 98% hit rates across 10,000, 100,000, and 1,000,000 inputs, mixing unselected types and other processes. It resets every 4,096 records; timing includes synthetic dispatch and callbacks, excluding initialization, validation, and cleanup. For 0.6.0 comparisons, add only the same `filter_bench.rs` test module. The second feeds 24,576 hits into one window and measures callback, drain, and cumulative temporary-segment replay time separately. Neither result is a system throughput, full persistence latency, or losslessness guarantee. Windows CI separately uses an existing project-owned TCP connection for a real short segmented capture and independent readback.
