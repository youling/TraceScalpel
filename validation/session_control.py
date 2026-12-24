"""Windows CI only. Target an owned loopback fixture and verify immutable snapshots."""

import argparse
import ctypes
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager


def fixture():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    times = (ctypes.c_uint64 * 4)()
    if not kernel.GetProcessTimes(
        ctypes.c_void_p(kernel.GetCurrentProcess()),
        *(ctypes.byref(times, i * 8) for i in range(4)),
    ):
        raise ctypes.WinError(ctypes.get_last_error())

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        with socket.create_connection(listener.getsockname(), timeout=3) as client:
            server, _ = listener.accept()
            with server:
                server.settimeout(3)
                print(json.dumps({"pid": os.getpid(), "creation_filetime": str(times[0])}), flush=True)
                for line in sys.stdin:
                    assert line.strip() == "exchange"
                    for _ in range(4):
                        client.sendall(b"x")
                        if server.recv(1) != b"x":
                            raise ValueError("Loopback exchange failed")
                        server.sendall(b"y")
                        if client.recv(1) != b"y":
                            raise ValueError("Loopback reply failed")
                    print("ok", flush=True)


@contextmanager
def process(args, env):
    with subprocess.Popen(
        args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8", env=env,
    ) as child:
        try:
            yield child
        finally:
            child.stdin.close()
            if child.wait(timeout=45) != 0:
                raise RuntimeError(f"Child exited with {child.returncode}")


def send(child, line):
    print(line, file=child.stdin, flush=True)
    return child.stdout.readline().strip()


def rpc(child, method, params, expect_error=False):
    body = {"jsonrpc": "2.0", "id": method, "method": "camera." + method, "params": params}
    reply = json.loads(send(child, json.dumps(body)))
    assert reply.get("id") == method, reply
    if expect_error:
        assert "error" in reply, reply
        return
    assert "result" in reply, reply
    return reply["result"]


def wait(worker, identity, wanted):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        status = rpc(worker, "capture_status", identity)
        assert status["observation_id"] == identity["observation_id"]
        if status["state"] == wanted:
            return status
        if status["state"] in ("failed", "sealed"):
            raise AssertionError(status)
        time.sleep(0.04)
    raise TimeoutError(wanted)


def exchange(child):
    if send(child, "exchange") != "ok":
        raise AssertionError("Fixture failed")
    time.sleep(0.12)


def capture(worker, env):
    with process([sys.executable, "-B", __file__, "--fixture"], env) as child:
        target = json.loads(child.stdout.readline())
        assert target["pid"] == child.pid
        plan = {"backend": "sqlite", "capture": {
            "seconds": 20, "processes": [target], "max_rows": 512,
            "modules": [{"id": "windows.etw.tcp"}],
        }}
        opened = rpc(worker, "start_capture", plan)
        identity = {"observation_id": opened["observation_id"]}
        wait(worker, identity, "recording")
        rpc(worker, "resume_capture", identity, expect_error=True)
        first_mark = {**identity, "marker_id": "first"}
        original = rpc(worker, "mark", first_mark)
        exchange(child)
        pause = rpc(worker, "pause_capture", identity)
        assert pause["state"] == "pausing"
        paused = wait(worker, identity, "paused")
        assert paused["capture_id"] and paused["session_id"]
        assert rpc(worker, "pause_capture", identity)["stop_qpc"] == pause["stop_qpc"]
        rpc(worker, "mark", {**identity, "marker_id": "gap"}, expect_error=True)
        rpc(worker, "start_capture", plan, expect_error=True)
        exchange(child)
        started = rpc(worker, "resume_capture", identity)
        assert started["state"] == "starting" and started["ready_qpc"] is None
        ready = wait(worker, identity, "recording")
        assert int(ready["ready_qpc"]) > int(paused["stop_qpc"])
        assert ready["session_id"] == paused["session_id"]
        retry = rpc(worker, "mark", first_mark)
        assert retry["persistence"] == "sealed" and retry["marker"] == original["marker"]
        rpc(worker, "mark", {**identity, "marker_id": "second"})
        exchange(child)
        rpc(worker, "stop_capture", identity)
        sealed = wait(worker, identity, "sealed")
        assert sealed["marker_count"] == 2 and len(sealed["segments"]) == 2
        assert sealed["session_id"] and sealed["session_id"] != paused["session_id"]
        assert sealed["segments"][0]["capture_id"] == paused["capture_id"]
        assert sealed["capture_id"] != paused["capture_id"]
        assert sealed["gaps"] == ready["gaps"] and len(sealed["gaps"]) == 1
        rpc(worker, "resume_capture", identity, expect_error=True)

        # Same connection, new observation. Exit the selected instance during
        # pause to test that a fresh selection is mandatory before publishing ready.
        opened = rpc(worker, "start_capture", plan)
        identity = {"observation_id": opened["observation_id"]}
        wait(worker, identity, "recording")
        exchange(child)
        rpc(worker, "pause_capture", identity)
        last = wait(worker, identity, "paused")
    rpc(worker, "resume_capture", identity)
    failed = wait(worker, identity, "failed")
    assert failed["failure"] and failed["segments"] == last["segments"]
    assert failed["ready_qpc"] is None and failed["capture_id"] is None
    assert failed["session_id"] and failed["session_id"] != last["session_id"]
    return paused, sealed, failed, target


def verify(reader, paused, sealed, failed, target):
    def query(status, **kwargs):
        result = rpc(reader, "query_session", {"session_id": status["session_id"], **kwargs})
        assert result["phase"] == status["state"] and result["integrity"] == "verified"
        assert result["observation_id"] == status["observation_id"]
        assert result["session_id"] == status["session_id"]
        assert result["gaps"] == status["gaps"]
        assert len(result["segments"]) == len(status["segments"])
        for segment, expected in zip(result["segments"], status["segments"]):
            for key in ("capture_id", "start_qpc", "ready_qpc", "stop_qpc", "coverage_complete"):
                assert segment[key] == expected[key]
        return result

    assert (paused["state"], sealed["state"], failed["state"]) == ("paused", "sealed", "failed")
    assert paused["observation_id"] == sealed["observation_id"] != failed["observation_id"]
    assert len(paused["segments"]) == len(failed["segments"]) == 1
    assert len(sealed["segments"]) == 2 and paused["segments"][0] == sealed["segments"][0]
    query(paused)
    query(failed)
    result = query(sealed)
    assert result["coverage"] == "partial"
    gap, = result["gaps"]
    assert gap["start_qpc"] == paused["stop_qpc"]
    assert gap["end_qpc"] == sealed["ready_qpc"]
    empty = query(sealed, qpc_start=gap["start_qpc"], qpc_end=gap["end_qpc"])
    assert not empty["events"] and empty["coverage"] == "partial"
    page_cursor = query(sealed, limit=1)["next_cursor"]
    assert page_cursor
    for invalid in ({"session_id": paused["session_id"]},
                    {"session_id": sealed["session_id"], "qpc_end": gap["start_qpc"]}):
        rpc(reader, "query_session", {**invalid, "cursor": page_cursor}, expect_error=True)
    for segment in result["segments"]:
        source, = rpc(reader, "observation_receipt", {
            "capture_id": segment["capture_id"], "qpc_start": segment["ready_qpc"],
            "qpc_end": segment["stop_qpc"],
        })["sources"]
        assert source["bounds"]["ready_qpc"] == segment["ready_qpc"]
        assert source["loss"]["queue_dropped"] == 0
        assert source["provenance"]["segment_index"] == segment["segment_index"]
        assert source["rows"]["in_window"] > 0 and source["outside_scope"] is False
    cursor = None
    seen = set()
    for _ in range(150):
        page = query(sealed, limit=7, cursor=cursor)
        for row in page["events"]:
            segment = sealed["segments"][row["segment_index"]]
            assert row["capture_id"] == segment["capture_id"]
            assert row["process_id"] == target["pid"]
            assert row["details"]["process_creation_filetime"] == target["creation_filetime"]
            assert int(segment["ready_qpc"]) <= int(row["qpc"]) < int(segment["stop_qpc"])
            locator = (row["capture_id"], row["sequence"])
            assert locator not in seen
            seen.add(locator)
        cursor = page["next_cursor"]
        if cursor is None:
            break
    else:
        raise AssertionError("Unbounded paging")
    assert {key[0] for key in seen} == {s["capture_id"] for s in sealed["segments"]}
    return len(seen)


def export(root, destination, paused, sealed, failed, target):
    # Copy only linked, independently replayed artifacts. No ETLs, scratch files,
    # environment, worker diagnostics or native failure strings leave the job.
    files = []
    report = {"target": target}
    for status in (paused, sealed, failed):
        report[status["state"]] = {key: status[key] for key in (
            "session_id", "observation_id", "state", "segments", "gaps", "ready_qpc", "stop_qpc",
        )}
        files.append(Path(status["session_id"]) / "session.json")
    for segment in sealed["segments"] + failed["segments"]:
        folder = Path(segment["capture_id"])
        receipt = json.loads((root / folder / "etw-receipt.json").read_bytes())
        selectors = receipt["selectors"]
        if selectors["processes"] != [target] or selectors["event_kinds"] != ["tcp"]:
            raise ValueError("Unexpected selection")
        for line in (root / folder / "source.jsonl").read_bytes().splitlines():
            row = json.loads(line)
            d = row["details"]
            if not (row["kind"] == "tcp" and row["process_id"] == target["pid"]
                    and d["process_creation_filetime"] == target["creation_filetime"]
                    and d["source_address"] == d["destination_address"] == "127.0.0.1"
                    and set(d) == {"opcode", "event_id", "version", "process_creation_filetime",
                                   "source_address", "source_port", "destination_address",
                                   "destination_port", "reported_size_bytes"}):
                raise ValueError("Unexpected retained row")
        files.extend(folder / name for name in (
            "manifest.json", "source.jsonl", "events.sqlite", "etw-receipt.json",
        ))
    destination.mkdir()
    for name in files:
        output = destination / "evidence" / name
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / name, output)
    (destination / "results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")


def replay(binary, root, results):
    env = {**os.environ, "TRACESCALPEL_EVIDENCE_DIR": str(root)}
    with process([binary / "tracescalpel.exe"], env) as reader:
        token = rpc(reader, "capabilities", {})["runtime"]["token_elevated"]
        if not isinstance(token, bool):
            raise ValueError("Reader token unavailable")
        count = verify(reader, *results)
    print(json.dumps({"reader_elevated": token, "events": count,
                      "segments": 2, "gap_checked": True, "failed_snapshot_checked": True}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", nargs="?", type=Path, default=Path("target/debug"))
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--export", type=Path, help="new directory for a verified fixture bundle")
    modes.add_argument("--verify", type=Path, help="read an existing bundle without capture")
    args = parser.parse_args()
    binary = args.binary.resolve()
    if args.verify:
        report = json.loads((args.verify / "results.json").read_bytes())
        results = [report[key] for key in ("paused", "sealed", "failed", "target")]
        replay(binary, args.verify / "evidence", results)
        return
    if args.export and args.export.exists():
        parser.error("Export requires a fresh directory")
    with tempfile.TemporaryDirectory(prefix="ts-session-") as root:
        env = {**os.environ, "TRACESCALPEL_EVIDENCE_DIR": root}
        with process([binary / "tracescalpel-capture.exe"], env) as worker:
            results = capture(worker, env)
        replay(binary, Path(root), results)
        if args.export:
            export(Path(root), args.export, *results)
            replay(binary, args.export / "evidence", results)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without -O so verification checks are enabled")
    if sys.argv[1:] == ["--fixture"]:
        fixture()
    else:
        main()
