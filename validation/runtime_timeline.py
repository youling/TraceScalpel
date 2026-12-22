"""Exercise the packaged runtime timeline using only owned synthetic data."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

TOKENS = []


def call(executable, root, method, params):
    capabilities = {"jsonrpc": "2.0", "id": 0, "method": "camera.capabilities", "params": {}}
    request = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    process = subprocess.run(
        [str(executable)],
        input=json.dumps(capabilities) + "\n" + json.dumps(request) + "\n",
        capture_output=True,
        text=True,
        encoding="utf-8",
        env={**os.environ, "TRACESCALPEL_EVIDENCE_DIR": str(root)},
        timeout=60,
        check=True,
    )
    lines = process.stdout.splitlines()
    if len(lines) != 2:
        raise ValueError(f"{method}: expected two responses, got {len(lines)}")
    capability_reply, reply = map(json.loads, lines)
    if capability_reply.get("id") != 0 or "result" not in capability_reply:
        raise ValueError(f"{method}: capabilities failed: {capability_reply}")
    elevation = capability_reply["result"]["runtime"]["token_elevated"]
    if not isinstance(elevation, bool):
        raise ValueError("Cannot establish the actual process token elevation")
    TOKENS.append(elevation)
    if reply.get("id") != 1 or "result" not in reply:
        raise RuntimeError(f"{method} failed: {reply}")
    return reply["result"]


def read_timeline(executable, root, timeline_id):
    events = []
    cursor = None
    seen = set()
    for _ in range(24):
        page = call(executable, root, "camera.query_timeline", {
            "timeline_id": timeline_id, "limit": 9, "cursor": cursor,
        })
        batch = page["events"]
        if not isinstance(batch, list) or len(batch) > 9:
            raise ValueError("Invalid timeline page")
        events.extend(batch)
        cursor = page["next_cursor"]
        if cursor is None:
            return events
        cursor_key = json.dumps(cursor, sort_keys=True)
        if cursor_key in seen or not batch:
            raise ValueError("Timeline pagination did not advance")
        seen.add(cursor_key)
    raise ValueError("Timeline pagination exceeded its bound")


def check_streams(package, executable, root, manifest, tick):
    schema = json.loads((package / "schemas/runtime-event.v1.schema.json").read_bytes())
    generator = package / "examples/runtime_events.py"
    expected = None
    for adapter, flag in [("runtime.events.v1", []), ("frida.events.v1", ["--envelope"])]:
        demo = subprocess.run([sys.executable, "-B", str(generator), *flag],
                              capture_output=True, check=True, timeout=20)
        header, *rows = map(json.loads, demo.stdout.splitlines())
        if len(rows) != 100 or header["schema"] != schema["$defs"]["streamHeader"]["properties"]["schema"]["const"]:
            raise ValueError("Packaged contract and example disagree")
        # The sample clock is fictional. Bind these synthetic rows only to the
        # time of a marker in this test's freshly created owned capture.
        header.update(clock_domain=manifest["qpc_clock_domain"], frequency_hz=manifest["frequency_hz"])
        for record in rows:
            (record["payload"] if flag else record)["qpc"] = tick
        path = root / "runtime-batch.jsonl"
        path.write_text("".join(json.dumps(row) + "\n" for row in [header, *rows]), encoding="utf-8")
        params = {"adapter": adapter, "capture_id": manifest["capture_id"], "input_id": "batch",
                  "clock": {"domain": header["clock_domain"], "frequency_hz": header["frequency_hz"],
                            "same_boot": True}}
        plan = call(executable, root, "camera.plan_runtime_import", params)
        params["expected_sha256"] = plan["receipt"]["input_sha256"]
        sealed = call(executable, root, "camera.import_runtime", params)
        if sealed["timeline_id"] != plan["planned_timeline_id"] or sealed["receipt"]["stream"] != header:
            raise ValueError("Changed stream between planning and import")
        path.unlink()
        events = read_timeline(executable, root, sealed["timeline_id"])
        samples = [e for e in events if e["source"] == adapter]
        if len(events) != 164 or len(samples) != 100:
            raise ValueError("Incorrect merged event count")
        for n, row in enumerate(samples, 1):
            if (row["sequence"] != str(n) or row["locator"]["line"] != n + 1 or row["qpc"] != tick
                    or row["instance"] != "unknown" or row["tid"] != (7 if n % 2 else 8)):
                raise ValueError("Bad event metadata or pagination order")
        projection = [{k: v for k, v in row.items() if k not in ("source", "locator")} for row in samples]
        if expected is not None and projection != expected:
            raise ValueError("Adapters disagree on equivalent metadata")
        expected = projection


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("package", type=Path, help="extracted Windows package directory")
    parser.add_argument("--require-ordinary", action="store_true", help="require every process to run without elevation")
    args = parser.parse_args()
    package = args.package.resolve(strict=True)
    executable = (package / "tracescalpel.exe").resolve(strict=True)
    for name in ("RUNTIME-TIMELINE", "RUNTIME-EVENT", "RUNTIME-EVENT-RESEARCH", "LIGHTWEIGHT-TIMELINES"):
        if not (package / "docs" / f"{name}.md").is_file():
            raise ValueError(f"Package is missing docs/{name}.md")

    with tempfile.TemporaryDirectory(prefix="tracescalpel-runtime-") as temporary:
        root = Path(temporary)
        manifest = call(executable, root, "camera.record_fixture", {
            "backend": "sqlite", "source": "etw_owned",
        })
        if manifest["rows"] != 64 or manifest["source"] != "etw_owned":
            raise ValueError("Expected 64 owned ETW markers")
        capture_id = manifest["capture_id"]
        original = call(executable, root, "camera.query_events", {
            "capture_id": capture_id, "limit": 128,
        })["events"]
        first = original[0]
        tick = first["qpc"]
        if not isinstance(tick, str) or not re.fullmatch(r"[0-9]+", tick):
            raise ValueError("Owned event QPC is not a decimal string")
        sample = root / "runtime-sample.jsonl"
        with sample.open("w", encoding="utf-8", newline="\n") as output:
            for seq in (1, 2):
                output.write(json.dumps({"seq": seq, "qpc": tick}) + "\n")
        imported = call(executable, root, "camera.import_runtime", {
            "capture_id": capture_id, "adapter": "frida.timing.v1", "input_id": "sample",
            "clock": {"domain": manifest["qpc_clock_domain"],
                      "frequency_hz": manifest["frequency_hz"], "same_boot": True},
        })
        timeline_id = imported["timeline_id"]
        events = read_timeline(executable, root, timeline_id)
        if len(events) != 66:
            raise ValueError(f"Expected 66 timeline events, got {len(events)}")
        sources = [event["source"] for event in events]
        if sources.count("etw_owned") != 64 or sources.count("frida.timing.v1") != 2:
            raise ValueError("Unexpected timeline sources")
        def native_key(row):
            return row["sequence"], row["qpc"], row["locator"]
        if [native_key(e) for e in original] != [native_key(e) for e in events if e["source"] == "etw_owned"]:
            raise ValueError("The independent ETW rows and timeline disagree")
        ticks = [event["qpc"] for event in events]
        if any(not isinstance(qpc, str) or not re.fullmatch(r"[0-9]+", qpc) for qpc in ticks):
            raise ValueError("Timeline QPC is not a decimal string")
        if list(map(int, ticks)) != sorted(map(int, ticks)):
            raise ValueError("Timeline is not ordered by QPC")
        if [event["qpc"] for event in events if event["source"] == "frida.timing.v1"] != [tick, tick]:
            raise ValueError("Synthetic runtime events do not retain their equal QPC")
        sample.unlink()
        if read_timeline(executable, root, timeline_id) != events:
            raise ValueError("Independent replay changed after removing the input")

        calibration = manifest["utc_anchors"][0]["utc_calibration"]
        before, after = int(calibration["qpc_before"]), int(calibration["qpc_after"])
        frequency = int(manifest["frequency_hz"])
        if before > after or frequency <= 0:
            raise ValueError("Invalid QPC calibration")
        # Give the synthetic observation the wall time of a point inside this owned capture.
        last = manifest["utc_anchors"][-1]["utc_calibration"]
        q0 = (before + after) // 2
        q1 = (int(last["qpc_before"]) + int(last["qpc_after"])) // 2
        t0 = int(calibration["filetime_100ns_since_1601_utc"])
        t1 = int(last["filetime_100ns_since_1601_utc"])
        tick_mid = (int(manifest["qpc_start"]) + int(manifest["qpc_end"])) // 2
        estimate = t0 + (tick_mid - q0) * (t1 - t0) // (q1 - q0)
        epoch_ms = (estimate - 116444736000000000) // 10000
        legacy = root / "runtime-legacy.jsonl"
        legacy.write_text(json.dumps({
            "kind": "hook_event", "event": "first_hit", "epoch_ms": epoch_ms,
            "driver_pid": 12345, "t_ms": 5,
            "sample": {"hit_index": 1, "tid": 770, "caller_module": "sentinel.dll",
                       "epoch_ms": epoch_ms + 1, "t_ms": 8},
        }) + "\n", encoding="utf-8")
        report = call(executable, root, "camera.import_runtime", {
            "adapter": "frida.diagnostics.v1", "input_id": "legacy",
            "capture_id": capture_id, "same_host": True,
        })
        legacy_id = report["timeline_id"]
        if (report["normalization"]["count"] != 1 or report["overlapping_buckets"] != 1
                or report["time_overlap"] is not True or report["estimated_rows"] != 1):
            raise ValueError("Legacy diagnostic normalization, overlap or placement was incorrect")
        legacy_events = read_timeline(executable, root, legacy_id)
        matches = [event for event in legacy_events if event["source"] == "frida.diagnostics.v1"]
        if len(matches) != 1 or matches[0]["qpc"] is not None or matches[0]["epoch_ms"] != str(epoch_ms):
            raise ValueError("Legacy synthetic event did not retain its approximate timestamp")
        observed = matches[0]
        calibration = report["receipt"]["calibration"]
        # One millisecond of resolution, one of UTC jitter. Relative jitter is separate.
        expected = 2 + calibration["anchor_residual_ms"] + calibration["max_anchor_span_ms"]
        if (observed["confidence"] != "low" or abs(observed["uncertainty_ms"] - expected) > 1e-8
                or observed["time_basis"] != "estimated_utc_from_anchor"):
            raise ValueError("UTC uncertainty used a relative timestamp or omitted a component")
        if matches[0]["instance"] != "unknown" or matches[0]["time_quality"] != "utc_ms_estimate":
            raise ValueError("Legacy synthetic event misstates instance or time precision")
        if not isinstance(legacy_id, str) or Path(legacy_id).name != legacy_id or legacy_id in ("", ".", ".."):
            raise ValueError("Invalid timeline ID")
        if b"sentinel.dll" in (root / legacy_id / "timeline.jsonl").read_bytes():
            raise ValueError("Legacy derived timeline retained a raw module name")
        check_streams(package, executable, root, manifest, tick)
        if call(executable, root, "camera.verify_capture", {"capture_id": capture_id}) != manifest:
            raise ValueError("Original sealed capture did not verify unchanged")
        if args.require_ordinary and any(TOKENS):
            raise ValueError(f"Expected ordinary processes; token_elevated values: {TOKENS}")
        print(f"Verified 64 owned ETW markers, two QPC rows, one UTC estimate and two 100-row event streams across {len(TOKENS)} processes. Elevated processes {sum(TOKENS)}.")


if __name__ == "__main__":
    main()
