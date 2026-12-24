# Hand off an observed action

[简体中文](ACTION-HANDOFF.md) · [First run](GUIDE.md) · [Agent API](AGENT-API.en.md)

Use PowerShell 7 from the unpacked Windows x64 package. The `tracescalpel-action.ps1` helper coordinates existing Agent API calls and writes a receipt another person can verify without elevation.

## From preflight to a sealed capture

Replace the sample PID with a running application you are authorized to observe. Use a short, non-sensitive action reference. Preflight is the default and starts no capture.

```powershell
.\tracescalpel-action.ps1 -TargetPid 1234 -ActionRef case-01
```

Check `operations.verify`, `operations.replay` and `operations.capture`. For `needs_elevation` review the generated `next_capture.command` and use an authorized administrator PowerShell 7 session for that step. The ordinary wrapper returns to preflight even with `-Mode Capture`. The generated command requires both a PID and a reference.

To limit the plan to UDP, run this alternative preflight. The generated command carries the selected modules forward.

```powershell
.\tracescalpel-action.ps1 -TargetPid 1234 -ActionRef case-01 -ModulesJson '[{"id":"windows.etw.udp"}]'
```

The helper defaults to 30 seconds of TCP and UDP, accepts 5–60 seconds, and selects SQLite with the 8,192-row memory budget. Use the [API directly](AGENT-API.en.md#select-capture-modules) for segmented buffering. File-open and module-load selection require their respective directory prefixes. Choose a private writable `-EvidenceDirectory`. The default is `evidence` under the working directory.

1. The elevated entry checks process creation time, waits for recording readiness, then writes the start marker.
2. Perform the authorized action once at the prompt. Press Enter to finish.
3. The helper writes the end marker, stops capture, waits for sealing, verifies it and returns the location and digest of `action-handoff.json`.

An Agent using `-Mode Capture -Agent` waits for `action_ready`, performs its action and writes one line containing `finish` to the same process. If input ends or the window expires early, verify any resulting seal. A receipt with only the start marker reports `incomplete_action` and returns the whole recording window. A native failure before readiness returns `state = failed` and a nonzero exit status, with the observation ID, failure details and available startup attempts.

## Verify under an ordinary account

Transfer the entire capture directory, including the receipt, manifest and referenced files. Use a trusted local copy of the package. Substitute the actual receipt path below.

```powershell
.\tracescalpel-action.ps1 -Mode Verify -ReceiptPath .\evidence\etw-1234-5678\action-handoff.json
```

Verification checks the manifest, ETW receipt, scope and action reference. A complete action uses the half-open marker interval. To continue, use the same receipt and pass the previous `next_cursor` as JSON to `-CursorJson`. Check the writer and reader privileges separately. The sample classification and operator identity are declarations. Verify coverage and loss before interpreting an empty page.
