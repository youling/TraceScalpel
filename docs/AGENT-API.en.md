# Agent API and fleet integration

[User guide](GUIDE.md) · [简体中文](AGENT-API.md)

[0.8 · Receipts, sessions and optional service](V08.md)

TraceScalpel 0.9.0 provides capture, verification, and queries through local JSON-RPC on Windows x64. Saved v1 event files can be sealed independently. Target recording supports memory or segmented buffering. [Independent offline sources](OFFLINE-SOURCE.en.md) · [Filtering, buffering, and receipts](FILTERING.en.md)

## Local API

Call `camera.capabilities` first. Check that `result.api_contract` is `tracescalpel.agent-api.v1`, then inspect `version`, `runtime.os`, `runtime.arch`, and `methods`. `runtime.mode` identifies the startup mode. `runtime.token_elevated` reports the process token state, with `null` indicating that the token check failed. Check each operation's receipt for sensor readiness and coverage.

```json
{"jsonrpc":"2.0","id":"discover-1","method":"camera.capabilities"}
```

| Entry point | Windows privileges and use |
| --- | --- |
| `tracescalpel.exe` | Starts in `full` mode with the caller's token. Ordinary privileges suffice for discovery, planning, owned fixtures, offline sealing, and independent readback. Event Log access follows the current token's channel permissions. |
| `tracescalpel-capture.exe` | Starts in `full` mode with an authorized administrator token. It checks the token and evidence directory before serving stdio. Use it for short target ETW captures and observation sessions. |
| `tracescalpel-capture.exe --survey` | Starts in `survey_only` mode with an authorized administrator token. It exposes only `camera.capabilities` and `camera.survey_idle`, returns aggregate JSON, and requires no evidence directory. |

For operations on seals, point `TRACESCALPEL_EVIDENCE_DIR` to the same existing private directory in each process. Writers need write access and independent readers need read access. The calling host authorizes and starts the elevated capture process. [Windows distribution and startup](WINDOWS-DISTRIBUTION.en.md)

### Method directory

`full` mode exposes these 31 methods.

| Method | Purpose |
| --- | --- |
| `camera.capabilities` | Discover the contract, version, token state, and method budgets. |
| `camera.run_fixture` | Run the project-owned fixture and return its immediate self-report. |
| `camera.record_fixture` | Seal the owned fixture's self-report or private ETW trace and return a `capture_id`. |
| `camera.verify_capture` | Verify the sealed manifest and evidence by `capture_id`. |
| `camera.query_events` | Page through a `capture_id`, with optional QPC bounds and a process filter. |
| `camera.inspect_storage` | Inspect the evidence directory's volume and current token state without writing. |
| `camera.survey_idle` | Collect a time-bounded, elevated survey of aggregate system activity. |
| `camera.record_target` | Record selected process instances and modules with elevation and return a `capture_id` synchronously. |
| `camera.start_capture` | Start an elevated observation session and return an `observation_id`. |
| `camera.plan_capture` | Validate the target configuration and report selections, budgets, and token state. |
| `camera.capture_status` | Check the observation state and seal or failure receipt on the original connection. |
| `camera.mark` | Write a QPC marker to a ready observation session on the original connection. |
| `camera.stop_capture` | Request the end of the recording window on the original connection, then poll for sealing. |
| `camera.probe_event_log` | Probe one local Event Log channel. |
| `camera.query_event_log` | Query local Event Log headers in a UTC window. |
| `camera.recheck_event_log` | Compare four reads of the same fixed UTC window. |
| `camera.plan_runtime_import` | Check a saved runtime file and its clock relationship to a parent ETW seal. |
| `camera.import_runtime` | Publish a derived timeline bound to a parent ETW seal and return a `timeline_id`. |
| `camera.query_timeline` | Page through the merged or unplaced view by `timeline_id`. |
| `camera.seal_source` | Independently seal a saved v1 event file and return a `source_seal_id`. |
| `camera.verify_source` | Verify the sealed bytes and input format by `source_seal_id`. |
| `camera.query_source` | Page through a `source_seal_id` in the source's own QPC domain. |
| `camera.pause_capture` | Drain and seal the active segment. |
| `camera.resume_capture` | Revalidate and start a new segment. |
| `camera.query_session` | Verify a session snapshot and page its ready intervals. |
| `camera.observation_receipt` | Read source coverage, counts and clocks. |
| `camera.align_clocks` | Project supplied instants and report the error basis. |
| `camera.plan_sources` | Plan owned sources and budgets. |
| `camera.record_sources` | Record owned sources and return action and source IDs. |
| `camera.action_receipt` | Bind sealed action markers and optional offline sources. |
| `camera.verify_action` | Replay and verify action evidence by `action_id`. |

Owned sources currently cover the built-in fixture only; dynamic plugins and third-party live interaction are not supported. See the [action protocol](ACTIONS.md) for parameters, markers, and independent readback.

Survey file profiles are listed in `system_survey.file_activity_profiles`. For `camera.survey_idle`, omit `file_activity` for the default `full` profile or request `initiation`. Choose according to whether you need file operation starts or also need completions. Check the echoed profile and effective ETW flags in the result.

### RPC transport and results

Send one UTF-8 JSON-RPC 2.0 request object per line, with at most 65,536 bytes before the newline. Batch arrays are unsupported. Responses go to stdout and diagnostics to stderr. Give each request a distinct string or numeric `id`. It correlates requests with responses. Reusing an ID can execute the method again. Methods that require an ID skip notifications, and other notifications return no result. For `camera.capabilities`, `camera.run_fixture`, and `camera.inspect_storage`, omit `params` or pass `{}`.

Check for an RPC `error`, then inspect the operation's `result` for its state, coverage, and cleanup receipt. Common codes include invalid parameters (`-32602`), evidence operation failure (`-32010`), and live capture failure (`-32011`). If the connection drops or times out, treat the outcome as unknown and check the original run receipt before retrying. [JSON-RPC 2.0](https://www.jsonrpc.org/specification) · [Windows parameters and results](WINDOWS-MVP.md)

## Security event readback

Use a separate `tracescalpel.exe` connection and check the sources and budgets in `camera.capabilities` under `result.event_log`. Check that the probe returns `result.state` as `readable`. After querying, inspect `result.coverage.state`. Give each log request an `id`. Event Log reads use the current token and need no evidence directory. For Defender select `windows.eventlog.defender` and the corresponding event IDs.

```jsonl
{"jsonrpc":"2.0","id":1,"method":"camera.probe_event_log","params":{"source":"windows.eventlog.security"}}
{"jsonrpc":"2.0","id":2,"method":"camera.query_event_log","params":{"source":"windows.eventlog.security","event_ids":[4688,4689],"window":{"last_seconds":600},"limit":32}}
```

The `trace_scalpel.event_log.v1` contract returns locally retained metadata. Use UTC bounds for queries. To query the same window again, pass the returned `window_unix_ms` as `window.unix_ms`. Handle access denial, truncation, failure, and zero hits according to their reported states. Event Log queries return no seal ID.

After an action has completed, `camera.recheck_event_log` accepts the same parameters as a single query. An absolute window must have ended. The method fixes the window once and reads it at offsets of 0, 250, 1,000, and 3,000 ms. Each pass uses the requested `limit`. The deduplicated events list their observed passes in `seen_in`. Use a separate connection and allow time for the rereads. [States and budgets](WINDOWS-EVENT-LOG.md#固定窗口多次回查)

## Observation sessions with markers

Use bidirectional stdio on the same elevated capture process and keep stdin open until you obtain the seal ID. An accepted start returns an `observation_id` and `starting`. With an ordinary token, a valid start request returns `needs_elevation`. The calling host manages elevation. Each connection holds one active observation and exposes the most recent session's status.

| Method | Parameters and receipt |
| --- | --- |
| `camera.start_capture` | Accepts the same parameters as `camera.record_target`. |
| `camera.plan_capture` | Accepts the same parameters as `camera.start_capture`. Validates the modules, scope, and budgets and returns the plan and token state. |
| `camera.capture_status` | Takes `observation_id`. Reports `starting`, `recording`, `pausing`, `paused`, `closed`, `draining`, `sealing`, `sealed`, or `failed`. It returns `capture_id` once sealed, or a failure reason. |
| `camera.mark` | Takes `observation_id`, `marker_id`, and an optional `label`. Each session supports up to 64 markers. IDs are 1–64 ASCII bytes using letters, digits, or `-_.:`. Labels are at most 128 UTF-8 bytes and contain no control characters. The QPC timestamp is taken when the marker is accepted. Retrying with the same ID and label returns the original marker. Persistence reports `pending_seal`, `sealed`, or `unsealed` after failure. |
| `camera.stop_capture` | Takes `observation_id`. The first accepted stop during recording fixes the exclusive cutoff tick. Poll afterward for draining and sealing. With no stop request the original deadline applies. |

Wait for `recording` and `ready_qpc`, then submit the start marker. Wait for its receipt, perform the action, and submit the end marker. Readiness means the ETW consumer is open, the source configuration is active, and the target instance is valid. Use the source receipt to confirm delivery. Markers are stored in the digested ETW receipt. An ordinary reader can use the seal ID with `marker_range: {"start":"action.start","end":"action.end"}` to query `[start,end)`. Choose either explicit QPC bounds or marker bounds for each request.

If `StartTraceW` returns Win32 1450 during target startup, TraceScalpel retries once within the same startup deadline with a smaller initial ETW buffer reservation. After success, `session.start_attempts` in the native seal receipt reports the requested buffer sizes and counts, and the Win32 outcomes. After session startup failure, `camera.capture_status` exposes the attempts in `failure.data.native_failure.attempts`. Use Windows' actual buffer pool and loss counters to assess coverage. [Windows implementation notes](WINDOWS-MVP.md)

In 0.9.0, `capture.buffering` defaults to `memory`, with up to 8,192 retained rows or 2 MiB of cumulative event details. When you explicitly choose `segmented`, a dedicated writer receives batches through a bounded queue and writes temporary segments, with up to 24,576 retained rows or 6 MiB of details. Both modes require an explicit `max_rows` and record for up to 60 seconds. `backend` selects the final index independently. Inspect `counts.queue_dropped`, row or byte budget drops, and system ETW loss separately. An early stop trims data to the exclusive cutoff, and the manifest is published after successful sealing. The receipt seals the markers. Temporary segments carry no recovery guarantee after interruption. [Filtering, buffering, and receipts](FILTERING.en.md)

In legacy event selection, use `module_path_prefixes` for module loads and `file_path_prefixes` for file opens. Module rows retain the loading process instance, module path, raw QPC, and sealed locator. Set `measure_visibility: true` to record `recorder_visible_qpc` after scope matching and before serialization. The difference measures the interval between the source timestamp and that recorder step. [Module anchors and independent readback](MODULE-ANCHOR.md)

### Select capture modules

In `camera.capabilities`, `result.target_recording.modules` lists shipped module IDs, contract versions, settings, privileges, and scopes. `result.target_recording.buffering` lists modes and budgets. This plan uses a fictitious process instance to select UDP and file opens under a directory. Replace both the PID and the decimal-string `creation_filetime` with a verified process instance before submitting the same parameters to `camera.start_capture` or `camera.record_target`. [Windows target recording example](WINDOWS-MVP.md#目标实例短窗录制)

```json
{
  "jsonrpc": "2.0",
  "id": "plan",
  "method": "camera.plan_capture",
  "params": {
    "backend": "segments",
    "capture": {
      "seconds": 5,
      "max_rows": 128,
      "processes": [{"pid": 1234, "creation_filetime": "134200000000000000"}],
      "modules": [
        {"id": "windows.etw.udp"},
        {"id": "windows.etw.file_open", "options": {"path_prefixes": ["\\??\\C:\\fixture"]}}
      ]
    }
  }
}
```

| Module ID | Capability | Module options |
| --- | --- | --- |
| `windows.etw.file_open` | File open initiation | `path_prefixes` |
| `windows.etw.module_load` | Module load | `path_prefixes` |
| `windows.etw.tcp` | TCP metadata | Empty object or omitted |
| `windows.etw.udp` | UDP metadata | Empty object or omitted |

Choose either modules or legacy `event_kinds`. Legacy requests use the original path fields. Unknown or duplicate modules, mixed modes, and absent required or excess options produce parameter errors before startup. `planned` indicates a valid configuration. `capture_permission` reports the current token state. The capture checks that the target is alive and that the ETW consumer can start and reach readiness. TCP and UDP share a native ETW network flag. Retained results include only the selected protocols.

The native seal receipt lists selected module IDs, versions, normalized configuration, and retained row counts in `capture_modules`. Loss is reported at session scope. The legacy `selectors`, event row types, and query interface retain their existing format.

## Seal readback and timelines

- Run `camera.verify_capture` by `capture_id`, then use `camera.query_events` to read the evidence. The decimal-string bounds `qpc_start` and `qpc_end` define `[start,end)`. For an observed event anchor, keep the seal ID, raw QPC, and `locator`, then query either side with two explicit QPC windows. Set `limit` to a value from 1 to 128. Pass `next_cursor` back with the same query conditions until it is `null`. Read `coverage.status`, source scope, and actual loss alongside the hits. Interpret zero hits in light of coverage. [Module anchors and bounded summaries](MODULE-ANCHOR.md)
- A runtime timeline binds one existing parent ETW seal and one saved input. Plan the import and inspect `clock_state`, coverage, and loss. Pass `receipt.input_sha256` as `expected_sha256` when importing. By `timeline_id`, read the `merged` or `unplaced` view. The merged view accepts half-open QPC bounds or a parent marker range. The unplaced view reads in input order and accepts no shared time range. Hand over both the parent seal and the derived directory. Clock frequency, calibration error, and capture delay require separate evidence. Temporal proximity is a lead to verify. [Offline runtime and ETW timelines](RUNTIME-TIMELINE.md) · [Generic v1 event streams](RUNTIME-EVENT.md)
- Publish an independent saved v1 event stream with `camera.seal_source`. An ordinary reader with the same sealed directory can verify and query by `source_seal_id`. `clock_alignment` is `unattested`. Interpret time filters only in the source's own clock domain. [Independent offline sources](OFFLINE-SOURCE.en.md)

## Fleet integration

The preview package includes `tracescalpel-action.ps1` for a single action. It composes the existing APIs, writes a handoff receipt bound to the seal, and gives a command for re-verification under an ordinary account. [Action handoff](ACTION-HANDOFF.en.md)

| Step | Responsibility |
| --- | --- |
| Node selection | The fleet runner resolves `node_uid` using the current registry, then checks compatibility, authorization, and available transport. |
| Distribution | Reuse the same Windows artifact on compatible nodes. The release receipt identifies the trusted source, full source commit, locked dependencies, target OS and CPU, artifact SHA-256, and upstream licenses. The calling node checks the received artifact against the receipt. [ai-use software distribution principles](https://github.com/youling/ai-use/blob/44757186d6a7edbd387f383084b6af8ee7f9b80d/30_PROTOCOLS/SOFTWARE_ARCHITECTURE_PRACTICE.md#21-标准化软件发行与跨节点可移植性) |
| Execution | The runner starts the verified executable on the target node and forwards stdio. The deployer configures the node, evidence directory, privileges, and credentials. Check privileges for each operation and use the appropriate entry point for elevated capture or ordinary seal readback. |
| Handoff | Return versioned results and a run receipt that links the node, artifact digest, API contract, request, and outcome. Transfer sealed evidence through an authorized route and verify the manifest and original artifact digests at the destination. Interpret QPC in the source node's boot domain using its calibration evidence. |

TraceScalpel provides the local API and Windows CI controls. Validate a fleet deployment with live transport and node execution under the deployment's discovered capabilities and authorization. GhostFleet's main line documents native SSH, node enrollment, and status reporting. Cross-node TraceScalpel calls and evidence handoff are tracked in the release acceptance issue. [GhostFleet main line](https://github.com/youling/ghostfleet/blob/750b584ae4d3f73b3169efba389f3694b0479df3/README.md) · [TraceScalpel release acceptance](https://github.com/youling/TraceScalpel/issues/11)
