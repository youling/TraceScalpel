"""Compare packaged Windows runtimes with a sealed owned fixture and synthetic inputs.

Example:
    python validation/runtime_cost.py --baseline old/tracescalpel.exe \
        --candidate new/tracescalpel.exe --fixture evidence/etw-owned --repeats 7
"""

import argparse
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import statistics
import subprocess
import tempfile
import time


CAPABILITIES = "capabilities"
QPC_PLAN = "qpc_plan"
QPC_IMPORT = "qpc_import"
LEGACY_PLAN = "legacy_plan"
OPERATIONS = {
    CAPABILITIES: "camera.capabilities",
    QPC_PLAN: "camera.plan_runtime_import",
    QPC_IMPORT: "camera.import_runtime",
    LEGACY_PLAN: "camera.plan_runtime_import",
}
QPC_ADAPTER = "frida.timing.v1"
LEGACY_ADAPTER = "frida.diagnostics.v1"
QPC_ROWS = 30000
LEGACY_ROWS = 10000
TIMEOUT = 120


class ProcessMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("page_fault_count", wintypes.DWORD),
        ("peak_working_set", ctypes.c_size_t),
        ("working_set", ctypes.c_size_t),
        ("quota_peak_paged_pool", ctypes.c_size_t),
        ("quota_paged_pool", ctypes.c_size_t),
        ("quota_peak_non_paged_pool", ctypes.c_size_t),
        ("quota_non_paged_pool", ctypes.c_size_t),
        ("pagefile_usage", ctypes.c_size_t),
        ("peak_pagefile_usage", ctypes.c_size_t),
    ]


class WorkingSet:
    def __init__(self):
        kernel = ctypes.WinDLL("kernel32")
        self.open_process = kernel.OpenProcess
        self.open_process.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        self.open_process.restype = wintypes.HANDLE
        self.close = kernel.CloseHandle
        self.close.argtypes = (wintypes.HANDLE,)
        self.close.restype = wintypes.BOOL
        psapi = ctypes.WinDLL("psapi")
        self.get_info = psapi.GetProcessMemoryInfo
        self.get_info.argtypes = (
            wintypes.HANDLE, ctypes.POINTER(ProcessMemoryCounters), wintypes.DWORD,
        )
        self.get_info.restype = wintypes.BOOL

    def open(self, pid):
        return self.open_process(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION

    def peak_bytes(self, handle):
        counters = ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        if self.get_info(handle, ctypes.byref(counters), counters.cb):
            return counters.peak_working_set or None
        return None


def call(executable, root, method, params, memory=None):
    request = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    wire = (json.dumps(request) + "\n").encode()
    env = {**os.environ, "TRACESCALPEL_EVIDENCE_DIR": str(root)}
    started = time.perf_counter_ns()
    with subprocess.Popen(
        [str(executable)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, env=env,
    ) as process:
        handle = memory.open(process.pid) if memory else None
        try:
            stdout, stderr = process.communicate(wire, timeout=TIMEOUT)
            elapsed = time.perf_counter_ns() - started
            peak = memory.peak_bytes(handle) if handle else None
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise
        finally:
            if handle:
                memory.close(handle)
        if process.returncode:
            raise ValueError(f"{method} exited with code {process.returncode}: {stderr!r}")
    lines = stdout.splitlines()
    if len(lines) != 1:
        raise ValueError(f"{method} returned {len(lines)} lines")
    reply = json.loads(lines[0])
    if reply.get("jsonrpc") != "2.0" or reply.get("id") != 1 or "result" not in reply:
        raise ValueError(f"{method} failed: {reply.get('error')}")
    return reply["result"], {
        "elapsed_ns": elapsed, "peak_working_set_bytes": peak, "stdout_bytes": len(stdout),
    }


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def require_fields(actual, expected):
    for key, value in expected.items():
        if key not in actual or actual[key] != value:
            raise ValueError(f"Unexpected value for {key}: {actual.get(key)!r}, expected {value!r}")


def owned_fixture(folder):
    manifest = json.loads((folder / "manifest.json").read_bytes())
    require_fields(manifest, {
        "capture_id": folder.name, "source": "etw_owned",
        "analysis_profile": "owned-etw-marker.v1", "backend": "sqlite",
    })
    for key, filename in [
        ("index", "events.sqlite"), ("raw", "source.etl"), ("etw_receipt", "etw-receipt.json"),
    ]:
        file = folder / filename
        require_fields(manifest[key], {
            "filename": filename, "bytes": file.stat().st_size, "sha256": digest(file),
        })
    wal = folder / "events.sqlite-wal"
    if wal.exists() and wal.stat().st_size:
        raise ValueError("The owned fixture must be sealed with an empty or absent WAL")
    return manifest


def prepare_root(root, fixture, inputs):
    parent = root / fixture.name
    parent.mkdir(parents=True)
    for filename in ("manifest.json", "events.sqlite", "source.etl", "etw-receipt.json"):
        shutil.copyfile(fixture / filename, parent / filename)
    for file in inputs:
        shutil.copyfile(file, root / file.name)


def legacy_epoch_ms(manifest, tick):
    first, last = [anchor["utc_calibration"] for anchor in manifest["utc_anchors"]]
    q0, q1 = [(int(a["qpc_before"]) + int(a["qpc_after"])) // 2 for a in (first, last)]
    t0, t1 = [int(a["filetime_100ns_since_1601_utc"]) for a in (first, last)]
    if not q0 <= tick <= q1 or q0 == q1 or t1 <= t0:
        raise ValueError("The fixture must have valid UTC calibration bracketing its QPC midpoint")
    estimate = t0 + (tick - q0) * (t1 - t0) // (q1 - q0)
    return (estimate - 116444736000000000) // 10000


def write_inputs(folder, manifest):
    start, end = int(manifest["qpc_start"]), int(manifest["qpc_end"])
    span = min(end - start, 113)
    if span <= 0:
        raise ValueError("The fixture must have a non-empty QPC window")
    qpc = folder / "runtime-cost-qpc.jsonl"
    legacy = folder / "runtime-cost-legacy.jsonl"
    with qpc.open("w", encoding="utf-8", newline="\n") as output:
        for seq in range(1, QPC_ROWS + 1):
            tick = start + span - 1 - (seq - 1) % span
            output.write(f'{{"seq":{seq},"qpc":"{tick}"}}\n')
    epoch = legacy_epoch_ms(manifest, (start + end) // 2)
    with legacy.open("w", encoding="utf-8", newline="\n") as output:
        for seq in range(1, LEGACY_ROWS + 1):
            if seq % 2:
                record = {
                    "kind": "hook_event", "event": "first_hit", "epoch_ms": epoch,
                    "driver_pid": 101, "t_ms": seq, "sample": {"hit_index": 1},
                }
            else:
                record = {
                    "written_epoch_ms": epoch, "driver_pid": 101, "target_pid": 202,
                    "stats_seq": seq, "counts": {"A": seq}, "disabled": {"A": True},
                }
            output.write(json.dumps(record, separators=(",", ":")) + "\n")
    return (qpc, legacy), span


def validate_capabilities(result):
    require_fields(result["runtime"], {"os": "windows", "mode": "full", "token_elevated": False})
    require_fields(result["runtime_import"], {
        "mode": "offline", "plan": OPERATIONS[LEGACY_PLAN], "import": OPERATIONS[QPC_IMPORT],
        "query": "camera.query_timeline", "requires_elevation": False,
    })
    if not result["version"]:
        raise ValueError("Missing version")


def validate_workload(result, operation, workload, manifest):
    importing = operation == QPC_IMPORT
    require_fields(result, {
        "state": "sealed" if importing else "planned",
        "clock_state": "utc_ms_estimate" if operation == LEGACY_PLAN else "caller_attested_qpc",
    })
    require_fields(result["etw"], {"source": "etw_owned", "rows": manifest["rows"]})
    require_fields(result["receipt"], {
        "adapter": workload["params"]["adapter"],
        "input_bytes": workload["input_bytes"], "input_sha256": workload["input_sha256"],
    })
    require_fields(result["receipt"]["coverage"], {
        "rows": workload["rows"], "placed": workload["rows"], "sequence_gaps": 0,
        "missing_time": 0, "outside_capture": 0, "clock_unaligned": 0, "wrong_instance": 0,
        "unknown_instance": workload["rows"], "error_rows": 0,
    })
    timeline_id = result["timeline_id" if importing else "planned_timeline_id"]
    if not re.fullmatch(r"timeline-[0-9a-f]{64}", timeline_id):
        raise ValueError("Unexpected timeline ID")
    return timeline_id


def validate_readback(executable, root, timeline, workload, manifest, span):
    archive = root / timeline / "timeline.jsonl"
    if not archive.is_file() or timeline != "timeline-" + digest(archive):
        raise ValueError("The input was not published as a fresh, valid seal")
    (root / "runtime-cost-qpc.jsonl").unlink()
    start = int(manifest["qpc_start"])
    expected = list(range(span, workload["rows"] + 1, span))
    actual = []
    seen = set()
    params = {
        "timeline_id": timeline, "qpc_start": str(start), "qpc_end": str(start + 1), "limit": 128,
    }
    # Up to 64 fixture rows can share this tick. Each successful nonfinal page must be full.
    for _ in range((len(expected) + manifest["rows"]) // params["limit"] + 1):
        page, _ = call(executable, root, "camera.query_timeline", params)
        require_fields(page, {"timeline_id": timeline, "integrity": "verified"})
        require_fields(page["window_coverage"], {"runtime_placed_in_window": len(expected)})
        for event in page["events"]:
            require_fields(event, {"qpc": str(start)})
            if event["source"] == QPC_ADAPTER:
                seq = int(event["sequence"])
                require_fields(event["locator"], {"sha256": workload["input_sha256"], "line": seq})
                actual.append(seq)
            elif event["source"] != "etw_owned":
                raise ValueError("Unexpected readback source")
        cursor = page["next_cursor"]
        if cursor is None:
            break
        key = json.dumps(cursor, sort_keys=True)
        if len(page["events"]) != params["limit"] or key in seen:
            raise ValueError("Readback did not advance")
        seen.add(key)
        params["cursor"] = cursor
    else:
        raise ValueError("Readback exceeded expected page bound")
    if actual != expected:
        raise ValueError("QPC readback sequences differ from the synthetic input")


def summarize(samples, rows):
    times = [row["elapsed_ns"] for row in samples]
    peaks = [row["peak_working_set_bytes"] for row in samples if row["peak_working_set_bytes"] is not None]
    median = statistics.median(times)
    summary = {
        "median_ms": median / 1_000_000,
        "min_ms": min(times) / 1_000_000, "max_ms": max(times) / 1_000_000,
        "median_rows_per_second": rows * 1_000_000_000 / median if rows else None,
        "median_stdout_bytes": statistics.median(row["stdout_bytes"] for row in samples),
        "median_peak_working_set_bytes": statistics.median(peaks) if peaks else None,
        "max_peak_working_set_bytes": max(peaks) if peaks else None,
        "working_set_samples": len(peaks),
        "samples": samples,
    }
    if "seal_bytes" in samples[0]:
        summary["median_seal_bytes"] = statistics.median(row["seal_bytes"] for row in samples)
    return summary


def benchmark(args, folder, fixture, executables, memory):
    manifest = owned_fixture(fixture)
    files, span = write_inputs(folder, manifest)
    workloads = {}
    for operation, file, rows, extra in [
        (QPC_PLAN, files[0], QPC_ROWS, {
            "adapter": QPC_ADAPTER, "clock": {
                "domain": manifest["qpc_clock_domain"],
                "frequency_hz": manifest["frequency_hz"], "same_boot": True,
            },
        }),
        (LEGACY_PLAN, files[1], LEGACY_ROWS, {"adapter": LEGACY_ADAPTER, "same_host": True}),
    ]:
        workloads[operation] = {
            "params": {"capture_id": fixture.name, "input_id": file.stem.removeprefix("runtime-"), **extra},
            "rows": rows, "input_bytes": file.stat().st_size, "input_sha256": digest(file),
        }
    workloads[QPC_IMPORT] = workloads[QPC_PLAN]
    builds = {}
    collections = {label: {operation: [] for operation in OPERATIONS} for label in executables}
    orders = []
    for index in range(-args.warmups, args.repeats):
        order = list(executables)
        if index % 2:
            order.reverse()
        if index >= 0:
            orders.append(order)
        roots = {label: folder / f"run-{index}-{label}" for label in order}
        for root in roots.values():
            prepare_root(root, fixture, files)
        timelines = {}
        for operation, method in OPERATIONS.items():
            for label in order:
                exe, root = executables[label], roots[label]
                workload = workloads.get(operation)
                params = workload["params"] if workload else {}
                if operation == QPC_IMPORT:
                    params = {**params, "expected_sha256": workload["input_sha256"]}
                planning = operation in (QPC_PLAN, LEGACY_PLAN)
                before = set(root.iterdir()) if planning else None
                result, sample = call(exe, root, method, params, memory)
                if operation == CAPABILITIES:
                    validate_capabilities(result)
                    identity = {"version": result["version"], "runtime": result["runtime"]}
                    if label in builds and builds[label] != identity:
                        raise ValueError("Build identity changed between repetitions")
                    builds[label] = identity
                else:
                    timeline = validate_workload(result, operation, workload, manifest)
                    if operation == QPC_PLAN:
                        timelines[label] = timeline
                    if operation == QPC_IMPORT:
                        if timeline != timelines[label]:
                            raise ValueError("QPC plan and import disagreed on the timeline ID")
                        sample["seal_bytes"] = (root / timeline / "timeline.jsonl").stat().st_size
                    if planning and set(root.iterdir()) != before:
                        raise ValueError(f"{operation} wrote evidence")
                if index >= 0:
                    collections[label][operation].append(sample)
        for label in order:
            root, exe = roots[label], executables[label]
            validate_readback(exe, root, timelines[label], workloads[QPC_IMPORT], manifest, span)
            verified, _ = call(exe, root, "camera.verify_capture", {"capture_id": fixture.name})
            require_fields(verified, manifest)
            shutil.rmtree(root)
    if builds["baseline"]["version"] not in ("0.4.0", "0.5.0", "0.6.0", "0.7.0", "0.8.0"):
        raise ValueError("Expected a version 0.4.0 through 0.8.0 baseline")
    comparisons = {}
    for operation in OPERATIONS:
        baseline = collections["baseline"][operation]
        candidate = collections["candidate"][operation]
        ratios = [new["elapsed_ns"] / old["elapsed_ns"] for old, new in zip(baseline, candidate)]
        comparisons[operation] = {
            "median_paired_candidate_to_baseline_time": statistics.median(ratios),
            "min_paired_candidate_to_baseline_time": min(ratios),
            "max_paired_candidate_to_baseline_time": max(ratios),
        }
    return {
        "host": {"os": platform.system(), "release": platform.release(), "arch": platform.machine()},
        "repeats": args.repeats, "warmups_per_build": args.warmups, "measured_pair_order": orders,
        "timing_scope": "wall time from process launch through exit and stdio collection, one RPC per process",
        "cache_scope": (
            "fresh evidence directory per build and repetition; "
            "QPC plan precedes import on the same input; no OS cache flush"
        ),
        "memory_scope": "Windows lifetime peak working set of the invoked process only; null if unavailable",
        "fixture": {"source": manifest["source"], "rows": manifest["rows"], "backend": manifest["backend"]},
        "workloads": {
            operation: {"method": OPERATIONS[operation], **{
                key: workload[key] for key in ("rows", "input_bytes", "input_sha256")
            }}
            for operation, workload in workloads.items()
        },
        "comparison": {
            "candidate_exe_bytes_delta": executables["candidate"].stat().st_size
            - executables["baseline"].stat().st_size,
            "operations": comparisons,
        },
        "builds": {
            label: {
                **builds[label], "exe_bytes": exe.stat().st_size, "exe_sha256": digest(exe),
                "operations": {
                    operation: summarize(samples, workloads.get(operation, {}).get("rows"))
                    for operation, samples in collections[label].items()
                },
            } for label, exe in executables.items()
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--baseline", type=Path, required=True, help="baseline tracescalpel.exe")
    parser.add_argument("--candidate", type=Path, required=True, help="candidate tracescalpel.exe")
    parser.add_argument("--fixture", type=Path, required=True, help="sealed owned ETW marker directory")
    parser.add_argument("--work-dir", type=Path, help="existing parent for disposable evidence directories")
    parser.add_argument("--repeats", type=int, default=7, help="measured pairs")
    parser.add_argument("--warmups", type=int, default=1, help="unmeasured pairs")
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("a Windows host is required")
    if args.repeats < 1 or args.warmups < 0:
        parser.error("provide positive repeats and nonnegative warmups")
    executables = {
        label: exe.resolve(strict=True) for label, exe in [
            ("baseline", args.baseline), ("candidate", args.candidate),
        ]
    }
    fixture = args.fixture.resolve(strict=True)
    try:
        memory = WorkingSet()
    except (OSError, AttributeError):
        memory = None
    with tempfile.TemporaryDirectory(prefix="tracescalpel-cost-", dir=args.work_dir) as temporary:
        report = benchmark(args, Path(temporary), fixture, executables, memory)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
