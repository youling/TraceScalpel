"""Compare compact runtime events with saved send envelopes on the same Windows build.

Example:
    python validation/runtime_event_cost.py --candidate new/tracescalpel.exe
        --fixture evidence/etw-owned --work-dir C:/scratch --repeats 7
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import statistics
import tempfile

from runtime_cost import (
    OPERATIONS, QPC_IMPORT, QPC_PLAN, QPC_ROWS, WorkingSet, call, digest,
    owned_fixture, prepare_root, require_fields, summarize, validate_capabilities,
    validate_workload,
)


COMPACT = "runtime.events.v1"
WRAPPED = "frida.events.v1"
ADAPTERS = (COMPACT, WRAPPED)
INPUT = "runtime-event-cost.jsonl"
SEND_PREFIX = b'{"type":"send","payload":'
SEND_SUFFIX = b"}"
SOURCE_ID = "run-1"
PID = 777
CREATION = "133456789012345678"
TID = 7
EVENT_ID = 9


def wire(value):
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


def stream_header(manifest):
    return {
        "schema": "trace_scalpel.runtime_event.v1", "source": "demo", "source_id": SOURCE_ID,
        "clock_domain": manifest["qpc_clock_domain"], "frequency_hz": manifest["frequency_hz"],
        "pid": PID, "target_creation_filetime": CREATION,
        "events_dropped": "0", "samples_dropped": "0",
    }


def write_inputs(folder, manifest, start, span):
    files = {}
    for adapter in ADAPTERS:
        directory = folder / adapter
        directory.mkdir()
        files[adapter] = directory / INPUT
    header = wire(stream_header(manifest)) + b"\n"
    with files[COMPACT].open("wb") as compact, files[WRAPPED].open("wb") as wrapped:
        compact.write(header)
        wrapped.write(header)
        for seq in range(1, QPC_ROWS + 1):
            tick = start + span - 1 - (seq - 1) % span
            row = wire({"seq": str(seq), "qpc": str(tick), "tid": TID, "event_id": EVENT_ID})
            compact.write(row + b"\n")
            wrapped.write(SEND_PREFIX + row + SEND_SUFFIX + b"\n")
    return files


def validate_seal(archive, timeline_id, receipt, manifest, start, span):
    if timeline_id != "timeline-" + digest(archive):
        raise ValueError("Timeline ID differs from the published seal digest")
    require_fields(receipt, {"stream": stream_header(manifest)})
    contents = hashlib.sha256()
    with archive.open("rb") as sealed:
        if json.loads(sealed.readline()) != receipt:
            raise ValueError("Published seal header differs from the import receipt")
        for tick in range(start, start + span):
            for seq in range(start + span - tick, QPC_ROWS + 1, span):
                raw = sealed.readline()
                row = json.loads(raw)
                require_fields(row, {"line": seq + 1, "placement": "placed", "tid": TID})
                require_fields(row["timing"], {"seq": seq, "qpc": tick, "event_id": EVENT_ID})
                contents.update(raw)
        if sealed.read(1):
            raise ValueError("Unexpected extra sealed event")
    return contents.hexdigest()


def verify_public_readback(executable, root, timeline_id, workload, start, span):
    (root / INPUT).unlink()
    params = {"timeline_id": timeline_id, "qpc_start": str(start), "qpc_end": str(start + 1), "limit": 128}
    page, _ = call(executable, root, "camera.query_timeline", params)
    require_fields(page, {"timeline_id": timeline_id, "integrity": "verified"})
    require_fields(page["window_coverage"], {"runtime_placed_in_window": QPC_ROWS // span})
    source = workload["params"]["adapter"]
    events = [row for row in page["events"] if row["source"] == source]
    if not events:
        raise ValueError(f"No {source} rows on the first read-back page")
    for offset, event in enumerate(events, start=1):
        seq = offset * span
        require_fields(event, {
            "kind": "runtime_event", "producer": "demo", "source_id": SOURCE_ID,
            "sequence": str(seq), "qpc": str(start),
            "tid": TID, "event_id": EVENT_ID, "process_id": PID, "creation_filetime": CREATION,
            "time_quality": "caller_attested_qpc", "instance": "unknown",
        })
        require_fields(event["locator"], {"line": seq + 1, "sha256": workload["input_sha256"]})


def paired_ratios(collections, operation, key):
    ratios = [
        wrapped[key] / compact[key]
        for compact, wrapped in zip(collections[COMPACT][operation], collections[WRAPPED][operation])
        if compact[key] and wrapped[key]
    ]
    if not ratios:
        return None
    return {"median": statistics.median(ratios), "min": min(ratios), "max": max(ratios), "pairs": len(ratios)}


def benchmark(args, folder, fixture, executable, memory):
    manifest = owned_fixture(fixture)
    start, end = int(manifest["qpc_start"]), int(manifest["qpc_end"])
    span = min(end - start, 113)
    if span <= 0:
        raise ValueError("The fixture must have a non-empty QPC window")
    files = write_inputs(folder, manifest, start, span)
    clock = {"domain": manifest["qpc_clock_domain"], "frequency_hz": manifest["frequency_hz"], "same_boot": True}
    workloads = {
        adapter: {
            "params": {"capture_id": fixture.name, "input_id": "event-cost", "adapter": adapter, "clock": clock},
            "rows": QPC_ROWS, "input_bytes": file.stat().st_size, "input_sha256": digest(file),
        }
        for adapter, file in files.items()
    }
    overhead_bytes = workloads[WRAPPED]["input_bytes"] - workloads[COMPACT]["input_bytes"]
    if overhead_bytes != QPC_ROWS * (len(SEND_PREFIX) + len(SEND_SUFFIX)):
        raise ValueError("Input sizes differ by more than the expected envelope bytes")
    capability, _ = call(executable, folder, "camera.capabilities", {})
    validate_capabilities(capability)
    operations = (QPC_PLAN, QPC_IMPORT)
    collections = {adapter: {operation: [] for operation in operations} for adapter in ADAPTERS}
    orders = []
    expected_ids = {}
    event_digest = None
    for index in range(-args.warmups, args.repeats):
        order = ADAPTERS if index % 2 == 0 else ADAPTERS[::-1]
        roots = {adapter: folder / f"run-{index}-{adapter}" for adapter in order}
        if index >= 0:
            orders.append(order)
        for adapter in order:
            prepare_root(roots[adapter], fixture, [files[adapter]])
        plans = {}
        imports = {}
        for operation in operations:
            for adapter in order:
                root, workload = roots[adapter], workloads[adapter]
                params = workload["params"]
                before = {entry.name for entry in root.iterdir()}
                if operation == QPC_IMPORT:
                    params = {**params, "expected_sha256": workload["input_sha256"]}
                result, sample = call(executable, root, OPERATIONS[operation], params, memory)
                timeline_id = validate_workload(result, operation, workload, manifest)
                if operation == QPC_PLAN:
                    plans[adapter] = timeline_id
                    if {entry.name for entry in root.iterdir()} != before:
                        raise ValueError("Planning wrote evidence")
                else:
                    if timeline_id != plans[adapter] or timeline_id != expected_ids.setdefault(adapter, timeline_id):
                        raise ValueError(f"{adapter} plan/import IDs were inconsistent")
                    if {entry.name for entry in root.iterdir()} != before | {timeline_id}:
                        raise ValueError("Import did not publish exactly one fresh seal")
                    archive = root / timeline_id / "timeline.jsonl"
                    sample["seal_bytes"] = archive.stat().st_size
                    imports[adapter] = (archive, result["receipt"])
                if index >= 0:
                    collections[adapter][operation].append(sample)
        for adapter in order:
            root = roots[adapter]
            timeline_id = plans[adapter]
            archive, receipt = imports[adapter]
            sealed_digest = validate_seal(archive, timeline_id, receipt, manifest, start, span)
            if event_digest is not None and sealed_digest != event_digest:
                raise ValueError("The adapters did not seal identical logical events across repetitions")
            event_digest = sealed_digest
            verify_public_readback(executable, root, timeline_id, workloads[adapter], start, span)
            if owned_fixture(root / fixture.name) != manifest:
                raise ValueError("Import modified the parent capture copy")
    return {
        "host": {"os": platform.system(), "release": platform.release(), "arch": platform.machine()},
        "build": {"version": capability["version"], "runtime": capability["runtime"], "exe_sha256": digest(executable)},
        "fixture": {key: manifest[key] for key in ("capture_id", "source", "backend", "rows")},
        "rows_per_input": QPC_ROWS, "repeats": args.repeats, "warmups": args.warmups,
        "measured_order": orders,
        "timing_scope": (
            "Wall time from candidate process launch through exit and stdio collection, one RPC per process. "
            "Includes parent verification and timeline encoding. Import also writes and syncs the seal. "
            "Input preparation, validation, cleanup and read-back are outside the timed calls."
        ),
        "cache_scope": "Each adapter and repetition gets a fresh root. Plans precede imports. No OS cache flush is performed.",
        "memory_scope": "Lifetime peak working set of the invoked Windows process. Unavailable values are null.",
        "correctness": {
            "sealed_event_rows_per_adapter": QPC_ROWS, "sealed_event_rows_sha256": event_digest,
            "plan_matches_published_seal": expected_ids, "verified_readback_after_input_removal": True,
        },
        "comparison": {
            "wrapped_input_overhead_bytes": overhead_bytes,
            "wrapped_input_overhead_bytes_per_row": overhead_bytes // QPC_ROWS,
            "compact_input_savings_fraction": overhead_bytes / workloads[WRAPPED]["input_bytes"],
            "wrapped_to_compact": {
                operation: {
                    "elapsed_ns": paired_ratios(collections, operation, "elapsed_ns"),
                    "peak_working_set_bytes": paired_ratios(collections, operation, "peak_working_set_bytes"),
                }
                for operation in operations
            },
        },
        "adapters": {
            adapter: {
                "input_bytes": workloads[adapter]["input_bytes"], "input_sha256": workloads[adapter]["input_sha256"],
                "operations": {
                    operation: summarize(collections[adapter][operation], QPC_ROWS) for operation in operations
                },
            }
            for adapter in ADAPTERS
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--candidate", type=Path, required=True, help="new tracescalpel.exe with both event adapters")
    parser.add_argument("--fixture", type=Path, required=True, help="sealed owned ETW marker directory")
    parser.add_argument("--work-dir", type=Path, default=Path.home(), help="existing parent directory on C: for disposable files")
    parser.add_argument("--repeats", type=int, default=7, help="measured pairs")
    parser.add_argument("--warmups", type=int, default=1, help="unmeasured pairs")
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("a Windows host is required")
    if args.repeats < 1 or args.warmups < 0:
        parser.error("provide positive repeats and nonnegative warmups")
    work_dir = args.work_dir.resolve(strict=True)
    if work_dir.drive.casefold() != "c:" or not work_dir.is_dir():
        parser.error("--work-dir must be an existing directory on C:")
    fixture = args.fixture.resolve(strict=True)
    if work_dir == fixture or fixture in work_dir.parents:
        parser.error("--work-dir must be outside the source fixture")
    executable = args.candidate.resolve(strict=True)
    try:
        memory = WorkingSet()
    except (OSError, AttributeError):
        memory = None
    with tempfile.TemporaryDirectory(prefix="tracescalpel-event-cost-", dir=work_dir) as temporary:
        report = benchmark(args, Path(temporary), fixture, executable, memory)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
