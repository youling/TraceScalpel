# Standalone offline event source seals

[Guide](GUIDE.md) · [中文](OFFLINE-SOURCE.md)

TraceScalpel 0.7.0 can seal a saved v1 event stream independently. An ordinary-privilege process submits JSON-RPC on standard input and verifies and pages through it using the same seal ID. Requests need access to the same existing private evidence directory; neither a live capture nor a parent ETW seal is required.

Inspect `offline_source` in `camera.capabilities` for entry points, adapters, and budgets. `runtime.events.v1` accepts direct events and `frida.events.v1` accepts saved `send` envelopes. Both use the first-line source header and strict event fields in the [v1 event format](RUNTIME-EVENT.md#文件). Use generic synthetic data or non-sensitive event metadata authorized for retention.

## Publish and independently read back

Set `TRACESCALPEL_EVIDENCE_DIR` to an existing private evidence directory. Save the input there as `runtime-demo.jsonl`, then submit these requests one per line to `tracescalpel.exe` on standard input. Replace the placeholder ID with the first response's `result.source_seal_id`.

```jsonl
{"jsonrpc":"2.0","id":1,"method":"camera.seal_source","params":{"adapter":"runtime.events.v1","input_id":"demo"}}
{"jsonrpc":"2.0","id":2,"method":"camera.verify_source","params":{"source_seal_id":"<seal ID>"}}
{"jsonrpc":"2.0","id":3,"method":"camera.query_source","params":{"source_seal_id":"<seal ID>","qpc_start":"15000","qpc_end":"18000","event_id":9,"limit":16}}
```

- `camera.seal_source` validates the entire input before publication. Optional `expected_sha256` pins the expected raw input bytes; a mismatch rejects the whole input. Input is limited to 8 MiB, lines to 256 KiB, and events after the header to 65,536. Duplicate or decreasing source sequence numbers are rejected.
- The seal is `source-<sha256>/source.jsonl`: its first line declares the seal format and adapter, followed by the original input bytes. The seal ID is the SHA-256 of the entire file. Identical content and adapter produce the same ID for repeat or concurrent submissions, even with different input filenames.
- `camera.verify_source` checks the seal digest against its ID and revalidates saved content under the same rules, returning a bounded receipt. A separate reader can verify and query after the original input is removed. Integrity covers the sealed bytes and format; source labels, process instances, thread IDs, and ledger values are input declarations.

## Pagination and evidence location

`qpc_start` is inclusive and `qpc_end` exclusive; either may be omitted. The range applies only within that seal's `receipt.stream.clock_domain`. Boundaries are decimal counter strings like the input events; omitting the upper bound permits querying the maximum valid event tick. `event_id` is an optional exact filter. The default page has 128 rows, with limits from 1 to 128.

Results are ordered stably by input line. Keep the same seal and filters and pass `next_cursor` unchanged as `cursor` for the next request. The final page returns an empty cursor. Each page includes the whole seal's `receipt`, while `events` contains only that page. An event's `locator.sha256` is the original input digest and `locator.line` is its physical input line, counting the header as line one. `sequence_scope` is `stream`: sequence numbers identify order only within that source stream.

`receipt.coverage` records the actual event row count, minimum and maximum observed ticks, and gaps between adjacent known sequence numbers. `coverage_complete` is unknown. `loss_state` is `reported` only when the source explicitly supplies `events_dropped`; its value is preserved in `receipt.stream`. Sample loss, rate limiting, and event sequence gaps are distinct evidence. A header-only input can carry a source ledger with zero retained events.

`receipt.stream.frequency_hz` describes the source clock rate. A standalone seal does not attest cross-source clock comparability: `clock_alignment` is `unattested` and `uncertainty_ticks` is unknown. This workflow does not measure collection latency, action-to-observation offset, or cross-domain synchronization error. To place it in the same view as ETW, see the existing [runtime supplementary seal](RUNTIME-TIMELINE.md) and its clock-alignment conditions.
