# TraceScalpel

High-precision Windows tracing for AI agents.

Download the versioned Windows x64 package from [GitHub Releases](https://github.com/youling/TraceScalpel/releases).
See the [Windows release and verification guide](docs/WINDOWS-DISTRIBUTION.md) for the checksum and Agent setup.

## Windows prototype

Use [bounded filtering](docs/FILTERING.md) for in-memory capture or opt into
`capture.buffering = "segmented"` for larger short windows. To verify and page
an existing v1 event stream without an ETW session, see
[standalone offline sources](docs/OFFLINE-SOURCE.md).


TraceScalpel is API First. Agent clients call its headless JSON-RPC interface.
The [Agent API contract](docs/AGENT-API.md) covers discovery, compatible artifacts
and invocation on a managed node.

For [offline runtime timelines](docs/RUNTIME-TIMELINE.md), use
`camera.plan_runtime_import`, `camera.import_runtime` and `camera.query_timeline`
with an existing ETW capture. A saved Frida diagnostic export can be displayed at
estimated UTC millisecond granularity. A separate timing projection accepts
source QPC ticks. The reader never starts a probe or changes the original capture.

For [Windows Security auditing and Defender history](docs/WINDOWS-EVENT-LOG.md),
use `camera.probe_event_log` and `camera.query_event_log` with `tracescalpel.exe`.
Choose one local source, event IDs, a UTC window and a row limit. This optional
read returns event headers without starting ETW or changing audit settings.
For a just-finished action, `camera.recheck_event_log` compares four reads of
one fixed window and shows when each distinct header was observed.

Its current fixture measures five
operations it performs itself: SHA-256 hashing of the executable file, an
application marker, an anonymous pipe exchange, a localhost TCP exchange, and a
temporary file write, read, and cleanup. Each event has a process ID, a
`fixture_self_report` source, and start and end ticks on one
`QueryPerformanceCounter` clock. The result also contains the counter
frequency and a QPC bracket around a precise UTC FILETIME sample. Time values
are decimal strings so agents can decode them without floating-point rounding.
These intervals measure the operations in the fixture. Native ETW observation
and timestamp alignment are tracked in [issue #3](https://github.com/youling/TraceScalpel/issues/3).

Install [Rust with rustup](https://rustup.rs/) and the Windows MSVC build tools,
then run the following in PowerShell:

```powershell
cargo build --locked

@(
  '{"jsonrpc":"2.0","id":1,"method":"camera.capabilities"}'
  '{"jsonrpc":"2.0","id":2,"method":"camera.run_fixture"}'
) | .\target\debug\tracescalpel.exe
```

Send one UTF-8 JSON-RPC 2.0 request per line. The executable returns one
newline-delimited response per request with an ID and keeps diagnostics on
stderr. Requests are limited to 65,536 bytes before the line feed. For capability
discovery and the self-reporting fixture, omit `params` or pass `{}`. Batches are unsupported. For a fixture run
whose result you need, include an ID and wait for its response before ending
the process. A successful result contains `schema_version`, `capture_id`,
`clock`, and `events`. A fixture failure returns error `-32603` with
`data.stage`, `data.kind`, and `data.os_error`.

The fixture uses the account's temporary directory by default. Set
`TRACESCALPEL_FIXTURE_DIR` to an existing writable directory when launching the
process to choose its scratch location.

Run the Windows subprocess integration tests with `cargo test --locked`.

On Windows, the elevated capture entry supports a short ETW window for selected
process instances and event kinds. It seals filtered file-open or TCP/UDP
metadata and the session receipt. A separate reader verifies the capture and
queries it by ID through SQLite WAL, binary segments, or redb. The owned fixture
also supports private ETL. See the [Windows evidence MVP](docs/WINDOWS-MVP.md)
for the API, local clock contract, and comparison measurements.

## Design and verification

- [Architecture and evidence flow](docs/ARCHITECTURE.md)
- [Windows x64 package and recovery](docs/WINDOWS-DISTRIBUTION.md)
- [Tracing tool and licensing research](docs/RESEARCH.md)
- [Windows plugin research and delivery milestones](docs/PLUGIN-RECONNAISSANCE.md)
- [Windows capture, clocks and agent protocol research](docs/WINDOWS-FRONTIER.md)
- [Burst handling and local storage research](docs/BURST-STORAGE.md)
- [Validation plan and synthetic checks](docs/VALIDATION.md)
- [Milestones](https://github.com/youling/TraceScalpel/milestones)

## Licensing

TraceScalpel's original project material is available under the
[PolyForm Noncommercial License 1.0.0](LICENSE). Commercial use is available
under a separate written license from the applicable copyright holders.
Third-party components remain under their respective upstream licenses.

Required Notice: Copyright 2026 youling and the TraceScalpel contributors.
