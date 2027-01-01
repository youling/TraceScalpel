"""Exercise the packaged reader with project-owned inputs only. No live ETW."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time


def require(ok, context):
    if not ok:
        raise ValueError(context)


def run(exe, root, handoff, ordinary):
    calls = 0

    def rpc(name, expected=None, **params):
        nonlocal calls
        calls += 1
        req = dict(jsonrpc="2.0", method="camera."+name, id=calls, params=params)
        p = subprocess.run([exe], input=(json.dumps(req)+"\n").encode(),
                           capture_output=True, timeout=15, check=True,
                           env=dict(os.environ, TRACESCALPEL_EVIDENCE_DIR=str(root)))
        msg = json.loads(p.stdout)
        require(msg["id"] == calls, "id")
        if expected is not None:
            require(msg.get("error", {}).get("code") == expected, msg)
            return
        require("result" in msg, msg)
        return msg["result"]

    cap = rpc("capabilities")
    require(len(cap["methods"]) == 31 and cap["owned_sources"]["version"] == 1, "discovery")
    if ordinary:
        require(cap["runtime"]["token_elevated"] is False, "ordinary reader required")
    def spec(name, scenario="normal", rows=10, required=True):
        return dict(id="owned.counter.v1", name=name, required=required, scenario=scenario, rows=rows)

    def record(name, items):
        action = rpc("record_sources", action_ref=name, sources=items)
        require(rpc("verify_action", action_id=action["action_id"]) == action, "fresh replay")
        return action

    batch = [spec("a", rows=256), spec("b", rows=0), spec("c", "missing", required=False)]
    require(rpc("plan_sources", sources=batch)["ready"] is False, "plan")
    for bad in [[], [spec("b", rows=257)], [spec("a")]*2, [dict(spec("a"), id="owned.counter.v2")],
                [dict(spec("a"), path="other")], [spec(str(i)) for i in range(5)]]:
        rpc("plan_sources", -32602, sources=bad)
    rpc("record_sources", -32602, action_ref="not a reference", sources=batch)
    require(not list(root.iterdir()), "plan or invalid request wrote files")
    t = time.perf_counter()
    sample = record("demo", batch)
    ms = round((time.perf_counter()-t)*1000, 3)
    a, b, c = sample["sources"]
    require(sample["ready"] and [s["status"] for s in (a,b,c)] ==
            ["observed","zero_match","unavailable"], sample)
    require("receive_qpc" not in a and a["timing"]["samples"] == 256, "summary budget")
    a = rpc("verify_action", action_id=sample["action_id"], include_timing=True)["sources"][0]
    source = a["source_seal_id"]
    single = rpc("observation_receipt", source_seal_id=source)["sources"][0]
    require(single["clock"]["state"] == "unattested" and a["clock"]["state"] == "native", "clock basis")
    page = rpc("query_source", source_seal_id=source, limit=128)
    rows = page["events"] + rpc("query_source", source_seal_id=source, cursor=page["next_cursor"])["events"]
    require(len(rows) == len(a["receive_qpc"]) == 256, "page count")
    for i, (row, rx) in enumerate(zip(rows, a["receive_qpc"])):
        require(row["locator"]["line"] == i+2 and row["event_id"] == i+1 and
                int(sample["qpc_start"]) <= int(row["qpc"]) <= int(rx) < int(sample["qpc_end"]), "timing")
    for mode in ("version", "late", "missing"):
        failed = record(mode, [spec("a"), spec("b", mode)])
        require(not failed["ready"] and all(not s["source_seal_id"] for s in failed["sources"]), mode)
    faults = record("faults", [spec(mode,mode) for mode in ("exit","interrupt","overflow")])
    for item in faults["sources"][:2]:
        require(item["coverage"] == "partial" and item["rows"]["in_window"] == 5, item)
    require(faults["sources"][2]["state"] == "invalid_or_over_limit", "overflow")
    prefix = faults["sources"][2]
    require(prefix["coverage"] == "partial" and
            len(rpc("query_source", source_seal_id=prefix["source_seal_id"])["events"]) == 10, "overflow prefix")
    marked = None
    if handoff:
        folder, = handoff.glob("etw-*/action-handoff.json")
        capture = folder.parent.name
        shutil.copytree(folder.parent, root/capture)
        # Two synthetic points on the exact boundaries of the owned CI action.
        manifest = json.loads((folder.parent/"manifest.json").read_bytes())
        native = json.loads((folder.parent/"etw-receipt.json").read_bytes())
        target = native["selectors"]["processes"][0]
        header = dict(schema="trace_scalpel.runtime_event.v1", source="fixture", source_id="demo",
                      pid=target["pid"], target_creation_filetime=target["creation_filetime"],
                      clock_domain=manifest["qpc_clock_domain"], frequency_hz=manifest["frequency_hz"])
        events = [dict(seq=str(i), qpc=m["qpc"], tid=1, event_id=i)
                  for i, m in enumerate(native["observation"]["markers"], 1)]
        (root/"runtime-pair.jsonl").write_text(
            "".join(json.dumps(row)+"\n" for row in [header, *events]), encoding="utf8")
        args = dict(capture_id=capture, input_id="pair", adapter="runtime.events.v1",
                    clock=dict(domain=header["clock_domain"], frequency_hz=header["frequency_hz"],
                               same_boot=True))
        timeline = rpc("import_runtime", **args)["timeline_id"]
        params = dict(capture_id=capture, action_ref="owned-udp",
                      sources=[{"source_seal_id":source},{"unavailable":"optional"},{"timeline_id":timeline}])
        marked = rpc("action_receipt", **params)
        require(marked == rpc("verify_action", action_id=marked["action_id"]), "marked action")
        require(marked["sources"][0]["rows"]["in_window"] > 0 and
                marked["sources"][1]["rows"]["in_window"] is None and
                marked["sources"][1]["status"] == "unaligned", "false placement")
        require(marked["sources"][3]["rows"]["in_window"] == 1, "half-open window")
        require(marked == rpc("action_receipt", **params), "idempotent publish")
        rpc("action_receipt", -32602, **dict(params, action_ref="wrong"))
        rpc("action_receipt", -32602, **dict(params, sources=params["sources"][:1]*2))
    # Only alter the files created in this disposable folder.
    path = root/source/"source.jsonl"
    saved = path.read_bytes()
    require(a["provenance"]["input_sha256"] == hashlib.sha256(saved.split(b"\n",1)[1]).hexdigest(), "digest")
    path.write_bytes(saved[:-1])
    rpc("verify_action", -32010, action_id=sample["action_id"])
    if marked:
        rpc("verify_action", -32010, action_id=marked["action_id"])
    path.write_bytes(saved)
    recipe = root/sample["action_id"]/"action.json"
    recipe.write_bytes(recipe.read_bytes()+b" ")
    rpc("verify_action", -32010, action_id=sample["action_id"])
    print(json.dumps(dict(version=cap["version"], elevated=cap["runtime"]["token_elevated"],
                          checked_calls=calls, marked=bool(marked), fixture_and_replay_ms=ms,
                          rows_checked=len(rows), result="pass")))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("package", type=Path)
    parser.add_argument("--handoff", type=Path, help="owned UDP CI handoff root")
    parser.add_argument("--require-ordinary", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        run(args.package.resolve()/"tracescalpel.exe", Path(temp), args.handoff, args.require_ordinary)
