# TraceScalpel

**Windows event tracing and offline verification for AI agents.** Record a short action in an authorized application, then let another reader verify the evidence and replay the interval. Or start with a saved event file and skip recording entirely.

[0.9 · Owned sources and actions](docs/V09.md) · [Action protocol](docs/ACTIONS.md) · [0.8 release notes](docs/V08.md)

**English** · [简体中文](README.zh-CN.md)　|　[Windows x64 trial · v0.9.0](https://github.com/youling/TraceScalpel/releases/tag/v0.9.0) · [First run](docs/GUIDE.md) · [31 API methods](docs/AGENT-API.en.md) · [Architecture](docs/ARCHITECTURE.en.md)

## Start with a file

[Follow the five PowerShell steps](docs/GUIDE.md) to verify the ZIP, seal three synthetic events and read a filtered interval from two separate processes. All you need is an ordinary Windows account and PowerShell 7. The exercise uses no live target. You will see why a verified file can still have unknown coverage.

```mermaid
flowchart TD
  A["What do you have?"] --> B["A saved v1 stream"]
  A --> C["An authorized live action"]
  B --> D["Seal and query by source_seal_id"]
  C --> E["Plan, record and verify by capture_id"]
  D --> F["Check scope, loss and original lines"]
  E --> F
  E --> G["Optional runtime input plus ETW seal"]
  G --> H["Query by timeline_id"]
```

## Choose a workflow

| Goal | Start here | Result |
|---|---|---|
| Read a saved stream without ETW | [Standalone source](docs/OFFLINE-SOURCE.en.md) | Verified input lines on one source clock |
| Record one action | [Action handoff](docs/ACTION-HANDOFF.en.md) | A capture and a receipt for another reader |
| Select sources and cap memory | [Filtering and buffering](docs/FILTERING.en.md) | A checked plan and separate loss counters |
| Compare events with an ETW interval | [API](docs/AGENT-API.en.md) · [Detailed examples in Chinese](docs/RUNTIME-TIMELINE.md) | Placed and unplaced rows with source locators |
| Review local audit or Defender headers | [Event Log API](docs/AGENT-API.en.md#security-event-readback) | A bounded read under the caller’s channel permissions |

### Before a recording

Use `tracescalpel.exe` to check capabilities and plan. Only an authorized, elevated `tracescalpel-capture.exe` can start a target recording. Select process instances and one or more modules for file opens, module loads, TCP or UDP metadata. Wait for `recording` and `ready_qpc` before the action. An ETW event alone cannot establish an application outcome.

Both modes require `max_rows` and a 1–60 second window. Default `memory` retains up to 8,192 rows and 2 MiB of details. Optional `segmented` stages batches on disk, up to 24,576 rows and 6 MiB of details. A full queue can drop new events. Temporary frames cannot recover an interrupted capture. Check coverage separately from integrity. [Measured limits](https://github.com/youling/TraceScalpel/issues/41#issuecomment-7959349001)

## Build and verify

With [rustup](https://rustup.rs/) and x64 MSVC build tools installed, run these commands in PowerShell at the repository root. The fixture reports five operations it performs itself. Its output is separate from native ETW observations.

```powershell
cargo build --locked
'{"jsonrpc":"2.0","id":1,"method":"camera.run_fixture"}' | .\target\debug\tracescalpel.exe
cargo test --locked
```

The fixture hashes its executable, emits an application marker, exchanges data over an anonymous pipe and loopback TCP, then writes, reads and removes a temporary file. Look for `fixture_self_report`, the process ID, start and end QPC ticks, clock frequency and the UTC sampling bracket. Preserve wide integer strings. Set `TRACESCALPEL_FIXTURE_DIR` to choose an existing writable scratch directory.

[Distribution and checksums](docs/WINDOWS-DISTRIBUTION.en.md) · [Engineering notes and research](docs/INDEX.md) · [Open issues](https://github.com/youling/TraceScalpel/issues) · [Milestones](https://github.com/youling/TraceScalpel/milestones)

## Licensing

TraceScalpel's original project material is available under the [PolyForm Noncommercial License 1.0.0](LICENSE). Commercial use is available under a separate written license from the applicable copyright holders. Third-party components remain under their respective upstream licenses.

Required Notice: Copyright 2026 youling and the TraceScalpel contributors.
