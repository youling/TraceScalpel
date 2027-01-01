# Architecture and evidence flow

[简体中文](ARCHITECTURE.md) · [Project home](../README.md) · [User guide](GUIDE.md)

[0.8 · Receipts, sessions and optional service](V08.md)

TraceScalpel v0.9.0 uses newline-delimited JSON-RPC. The ordinary-privilege `tracescalpel.exe` provides discovery, planning, offline import, and sealed evidence readback. Live target recording uses the authorized elevated `tracescalpel-capture.exe` entry point. The deployment operator selects the node, verifies the binaries, configures the private evidence directory, and manages permissions and transport. [Agent API and fleet invocation](AGENT-API.en.md) · [Windows x64 distribution and verification](WINDOWS-DISTRIBUTION.en.md)

## Live Windows target recording

```mermaid
flowchart TD
    plan["Discover and plan"] --> start["Start ETW and reach READY"]
    start --> filter["Filter by window, module, and instance"]
    filter --> mem["Memory by default"]
    filter --> queue["Optional segment queue"]
    queue --> scratch["Writer and temporary frames"]
    mem --> drain["Drain and trim at cutoff"]
    scratch --> drain
    drain --> files["Write metadata, receipt, and index"]
    files --> seal["Publish the sealed manifest"]
    seal --> read["Verify and page at ordinary privilege"]
```

- **Discovery and attribution.** `camera.capabilities` lists compiled-in modules and modes. `camera.plan_capture` validates the selection and budgets. One ETW session enables, decodes, and filters the selected file-open, module-load, TCP, and UDP events. The target instance is pinned by PID and creation FILETIME. Module and network events use the subject PID. File-open events use threads verified at startup. Path filters respect directory component boundaries. [Module catalog and plan](AGENT-API.en.md#select-capture-modules) · [Filtering and attribution](FILTERING.en.md)
- **Readiness and cutoff.** `camera.start_capture` returns an `observation_id`. Status progresses through `starting → recording → draining → sealing → sealed` or ends at `failed`. Wait for `recording` and `ready_qpc` before calling `camera.mark`. The first accepted `camera.stop_capture` fixes the exclusive cutoff tick. Otherwise the scheduled end applies. Use `camera.record_target` for a window that needs no interaction while recording. [Observation session API](AGENT-API.en.md#observation-sessions-with-markers)
- **Buffers and budgets.** The default `capture.buffering` mode, `memory`, allows up to 8,192 rows and 2 MiB of accumulated event details. Explicitly selecting `segmented` allows up to 24,576 rows and 6 MiB of event details, using a bounded queue, a dedicated writer, and temporary frames. Both modes require an explicit `max_rows`. After draining, the recorder trims to the final half-open window. The temporary frames stage rows during capture. The separate `backend` setting selects the final index format, which can be SQLite, binary segments, or redb. [Buffering modes, counters, and disk budgets](FILTERING.en.md)
- **Seal boundary.** Target recording writes retained ETW metadata to `source.jsonl` along with the ETW receipt and index. It publishes `manifest.json` after finishing the metadata and index, validating the index, and hashing the artifacts. A segment write, replay, or validation error fails the capture. An independent reader with access to the evidence directory uses `capture_id` with `camera.verify_capture` and `camera.query_events`. Event locators preserve the source digest and sequence. The project-owned fixture can separately produce a seal with a raw private ETL. [Windows evidence MVP](WINDOWS-MVP.md) · [Action handoff](ACTION-HANDOFF.en.md)

### Time and coverage

ETW evidence keeps integer QPC ticks, the counter frequency, and UTC calibration samples. Readers can use explicit half-open QPC bounds or a pair of action markers from the same seal. They can also start with a module-load event, keep its seal ID, source digest, sequence, and QPC, then reduce the windows on either side. The summary provides representative locators and the information needed to continue querying. An action marker records the QPC at request acceptance. The project-owned fixture measures the counter granularity, the delay from source timestamp to recorder visibility, and the offset from action to observation separately. Ordering remains uncertain across unaligned clocks or where uncertainty intervals overlap. [Module anchors and independent readback](MODULE-ANCHOR.md) · [Windows QPC](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps)

Check the receipt for the selected instances, modules, effective window, filtering, and coverage. System ETW loss, queue drops, row or byte budget drops, and cutoff trimming are counted separately. Readers can distinguish windows outside the capture, targets outside scope, partial coverage, and queries with zero matches. Temporal proximity and instance attribution can identify a relationship to test. Causality and business outcomes require independent evidence. [Filtering and receipt fields](FILTERING.en.md) · [Native ETW validation](https://github.com/youling/TraceScalpel/issues/3)

## Standalone offline source

```mermaid
flowchart TD
    input["Saved v1 event stream"] --> validate["Validate the entire input"]
    validate --> source["Publish source_seal_id"]
    source --> query["Verify and page on the source clock"]
```

`camera.seal_source` accepts `runtime.events.v1` and `frida.events.v1`. It validates the input at ordinary privilege and publishes a content-addressed source seal in the private evidence directory. The sealed file, `source-<sha256>/source.jsonl`, contains a format and adapter header followed by the original input bytes. Readers use `camera.verify_source` and `camera.query_source` against the same seal, even after the input file is removed. Queries page on the source clock and return the original input digest and physical line number. This path needs no ETW parent seal or live session. Clock alignment is `unattested`, and coverage completeness is unknown. The receipt reports the observed extent, sequence gaps, and declared loss separately. [Standalone offline sources](OFFLINE-SOURCE.en.md) · [v1 event contract](RUNTIME-EVENT.md)

## Offline timeline attached to ETW

```mermaid
flowchart TD
    parent["Existing ETW seal"] --> attach["Verify the parent and import input"]
    saved["Saved runtime records"] --> attach
    attach --> timeline["Publish timeline_id"]
    timeline --> placed["merged view"]
    timeline --> unplaced["unplaced view"]
```

`camera.plan_runtime_import` and `camera.import_runtime` read an existing ETW seal and one saved runtime input. The import writes a derived timeline and binds it to the original parent manifest digest. Keep both directories available so queries can verify both artifacts. Per-event QPC placement requires verified same-host and same-boot provenance, frequency, and clock domain. Older diagnostics from the same host can use estimated UTC intervals when calibration checks pass. With `camera.query_timeline`, the `merged` view pages placed rows alongside ETW. The `unplaced` view pages the remaining source rows in input order. [Runtime import, clock alignment, and handoff](RUNTIME-TIMELINE.md)

## Validation and design references

- This version uses project-owned fixtures to cross-check actions and sources. WPR, WPA, and Procmon can serve as independent checks when their effective configuration, coverage, and uncertainty are recorded. [Validation plan](VALIDATION.md) · [WPR command reference](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/wpr-command-line-options) · [Sysinternals Procmon](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- Window sources such as UIA and live DynamoRIO or Frida probes remain research topics. Offline data adapters ship with the build. Perfetto is a reference for future analysis and interchange. [Plugin research](PLUGIN-RECONNAISSANCE.md) · [DynamoRIO](https://dynamorio.org/page_drcachesim.html) · [Frida Stalker](https://frida.re/docs/stalker/) · [Perfetto clock synchronization](https://perfetto.dev/docs/concepts/clock-sync)
- DSH is a design reference for the module catalog and per-recording configuration. Stuttometer informs the research on circular retention and trigger windows. Its upstream GPL code and build artifacts are kept separate. [DSH bundles and profiles](https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/user/develop/basic/publish.md) · [Stuttometer upstream license](https://github.com/xdr0p/stuttometer/blob/1999d3c75d87c24b4b217110dbadcd08d5e38d22/LICENSE) · [Burst capture and storage research](BURST-STORAGE.md)

## Owned sources and actions

```mermaid
flowchart LR
  P[Plan owned sources] --> R[Record and seal]
  R --> A[Action receipt]
  A --> V[Independent verification by action_id]
```

The built-in fixture supplies bounded sources; sealed action markers can bind optional offline sources. See the [action protocol](ACTIONS.md).
