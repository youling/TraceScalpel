"""Validate the owned module-anchor control after blind queries have completed."""

import argparse
import hashlib
import json
import math
from pathlib import Path
import subprocess
import sys

from anchor_report import (
    Capture,
    Client,
    RADII_MS,
    canonical,
    classify,
    location,
    read_bounded,
    split,
)


def leaf(path):
    return path.rsplit("\\", 1)[-1]


def distribution(values, frequency):
    values = sorted(values)
    if not values:
        return {"n": 0}

    def point(index):
        tick = values[index]
        return {"ticks": str(tick), "microseconds": round(tick * 1e6 / frequency, 3)}

    return {"n": len(values), "p50": point(math.ceil(len(values) * 0.5) - 1),
            "p95": point(math.ceil(len(values) * 0.95) - 1), "max": point(-1)}


def build_blind(reader, root, cases, ordinary):
    data = []
    with Client(reader, root / "evidence") as client:
        token = client.call("camera.capabilities")["runtime"]["token_elevated"]
        if ordinary and token is not False:
            raise ValueError("Expected an ordinary-token evidence reader")
        for case in cases:
            capture = Capture(client, case["capture_id"])
            blind = []
            for anchor in capture.anchors():
                observed = {}
                for side, events, page in split(capture, anchor, RADII_MS[0]):
                    if page["next_cursor"]:
                        raise ValueError("The fixture's anchored interval exceeded its page budget")
                    owned, parallel, ambiguous, unknown = classify(events, anchor)
                    observed[side] = {"own": owned, "parallel": parallel,
                                      "ambiguous": ambiguous, "unknown": unknown}
                blind.append({"anchor": anchor, "observed": observed})
            data.append({"condition": case["condition"], "capture": capture, "blind": blind})
    return data, token


def replay(reader, root, case, external, ordinary):
    capture, blind = case["capture"], case["blind"]
    anchor = blind[0]["anchor"]
    args = [sys.executable, str(Path(__file__).with_name("anchor_report.py")),
            str(reader), str(root / "evidence"), capture.id,
            "--sequence", anchor["sequence"], "--qpc", anchor["qpc"],
            "--external", str(external)]
    if ordinary:
        args.append("--require-ordinary")
    runs = [subprocess.run(args, check=True, capture_output=True, timeout=30).stdout
            for _ in range(2)]
    if runs[0] != runs[1]:
        raise ValueError("Independent readers did not reconstruct byte-identical reports")
    report = json.loads(runs[0])
    if report["coverage"]["sources"]["tcp"] != "not_collected":
        raise ValueError("Disabled source did not retain its state")
    refs = {ref["source"]: ref["state"] for ref in report["external_sources"]}
    if refs != {"external-counter-control": "unaligned", "unavailable-control": "unavailable"}:
        raise ValueError("External clock and missing source controls disagree")
    for side in ("before", "after"):
        counts = [sum(row[side]["same_instance"].values()) for row in report["rounds"]]
        if counts != sorted(counts, reverse=True) or any(row[side]["truncated"] for row in report["rounds"]):
            raise ValueError("Narrowed QPC intervals are not subsets of wider intervals")
    return report, {"sha256": hashlib.sha256(runs[0].rstrip(b"\r\n")).hexdigest(),
                    "summary_bytes": len(runs[0].rstrip(b"\r\n")),
                    "window_rpc_calls": report["window_rpc_calls"],
                    "window_rpc_response_bytes": report["window_rpc_response_bytes"]}


def verify_truth(case, truth):
    capture, blind = case["capture"], case["blind"]
    indexed = {sample["module_name"]: sample for sample in truth["samples"]}
    if len(indexed) < 30 or len(indexed) != len(truth["samples"]) or len(blind) != len(indexed):
        raise ValueError(
            f'{case["condition"]}: {len(blind)} captured anchors for {len(indexed)} distinct fixture loads'
            f' with counts {capture.receipt["counts"]}'
        )
    delays = {"call_to_event": [], "event_to_recorder_visible": [], "call_to_return": [],
              "call_to_handler": [], "event_to_handler": []}
    expected_before, expected_after, post_udp, parallel = 0, 0, 0, 0
    seen = set()
    background_pid = truth.get("background_pid")
    for item in blind:
        anchor, observed = item["anchor"], item["observed"]
        path = anchor["details"]["module_path"]
        module = leaf(path)
        if module in seen or module not in indexed:
            raise ValueError("Repeated or unauthorized module appeared in the anchor catalogue")
        seen.add(module)
        sample = indexed[module]
        if anchor["process_id"] != sample["process_id"] or not anchor["details"]["process_creation_filetime"]:
            raise ValueError("Module load attribution differs from the owned fixture")
        tick, begin, end = int(anchor["qpc"]), int(sample["action_before_qpc"]), int(sample["load_return_qpc"])
        if not begin - 1 <= tick <= end + 1:
            raise ValueError("Image Load timestamp lies outside the independently measured load call")
        delays["call_to_event"].append(tick - begin)
        delays["call_to_return"].append(end - begin)
        if enter := sample.get("handler_enter_qpc"):
            delays["call_to_handler"].append(int(enter) - begin)
            delays["event_to_handler"].append(int(enter) - tick)
        visible = int(anchor["details"]["recorder_visible_qpc"])
        if visible < tick - 1:
            raise ValueError("Visible timestamp precedes ETW event in the shared clock domain")
        delays["event_to_recorder_visible"].append(visible - tick)
        for side, key in (("before", "before_file_leaf"), ("after", "after_file_leaf")):
            lower = int(sample[f"{side}_file_enter_qpc"]) - 1
            upper = int(sample[f"{side}_file_return_qpc"]) + 1
            matching = any(
                e["kind"] == "file_open" and leaf(e["details"]["open_path"]) == sample[key]
                and e["details"]["issuing_thread_id"] == sample["thread_id"]
                and lower <= int(e["qpc"]) <= upper
                for e in observed[side]["own"]
            )
            if matching:
                if side == "before":
                    expected_before += 1
                else:
                    expected_after += 1
        ports = {sample["source_port"], sample["destination_port"]}
        udp_begin = int(sample["after_udp_send_enter_qpc"]) - 1
        udp_end = int(sample["after_udp_receive_return_qpc"]) + 1
        post_udp += any(
            e["kind"] == "udp" and {e["details"]["source_port"], e["details"]["destination_port"]} == ports
            and udp_begin <= int(e["qpc"]) <= udp_end
            for e in observed["after"]["own"]
        )
        parallel += sum(
            e["process_id"] == background_pid for side in observed.values() for e in side["parallel"]
        )
    if min(expected_before, expected_after, post_udp) != len(blind):
        raise ValueError(f"Independent fixture misses: before={expected_before} after={expected_after} udp={post_udp}")
    if (case["condition"] == "parallel" and parallel == 0) or (case["condition"] == "quiet" and parallel != 0):
        raise ValueError("Parallel activity control did not discriminate the two conditions")
    session = capture.receipt["session"]
    if session["cleanup"] != "confirmed" or session["stop_stats"] is None:
        raise ValueError("Native cleanup or loss accounting was unavailable")
    clock = truth.get("clock")
    if clock and int(clock["frequency_hz"]) != capture.frequency:
        raise ValueError("Fixture and recorder QPC frequencies differ")
    return {"capture_id": capture.id, "condition": case["condition"], "samples": len(blind),
            "file_before_hits": expected_before, "file_after_hits": expected_after,
            "udp_after_hits": post_udp, "parallel_rows": parallel,
            "frequency_hz": str(capture.frequency),
            "qpc_tick_microseconds": round(1e6 / capture.frequency, 6),
            "fixture_clock_probe": clock,
            "native_loss": session["stop_stats"],
            "coverage_complete": capture.manifest["coverage_complete"],
            "partial_reasons": capture.receipt["partial_reasons"],
            "measurements": {name: distribution(values, capture.frequency) for name, values in delays.items()},
            "representative_anchor": location(blind[0]["anchor"])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reader", type=Path)
    parser.add_argument("data", type=Path)
    parser.add_argument("--require-ordinary", action="store_true")
    args = parser.parse_args()
    root = args.data.resolve(strict=True)
    cases = json.loads(read_bounded(root / "captures.json", 8_192))["cases"]
    if sorted(case["condition"] for case in cases) != ["parallel", "quiet"]:
        raise ValueError("Expected exactly the quiet and parallel controls")
    blind, token = build_blind(args.reader, root, cases, args.require_ordinary)
    for case in blind:
        if not case["blind"]:
            raise ValueError(
                f'{case["condition"]}: no module load anchor with counts {case["capture"].receipt["counts"]}'
            )
    references = [{"source": "external-counter-control", "state": "observed",
                   "clock_domain": "fixture-counter:uncalibrated",
                   "tick": blind[0]["blind"][0]["anchor"]["qpc"]},
                  {"source": "unavailable-control", "state": "unavailable"}]
    external = root / "external.json"
    expected = canonical(references).encode("utf-8")
    if external.exists():
        if read_bounded(external, 8_192) != expected:
            raise ValueError("The external fixture references changed")
    else:
        with external.open("xb") as output:
            output.write(expected)
    reports = [replay(args.reader, root, case, external, args.require_ordinary) for case in blind]
    # The expected action times, identities and file names are first loaded here.
    truths = json.loads(read_bounded(root / "truth.json", 512 * 1024))["cases"]
    keyed = {case["capture_id"]: case for case in truths}
    result = {"schema_version": 1, "reader_token_elevated": token, "cases": []}
    for case, (summary, replay_stats) in zip(blind, reports):
        receipt = verify_truth(case, keyed[case["capture"].id])
        receipt["independent_replay"] = replay_stats
        result["cases"].append(receipt)
        path = root / f'{case["condition"]}.anchor-summary.json'
        if not path.exists():
            with path.open("x", encoding="utf-8") as output:
                output.write(canonical(summary) + "\n")
        elif json.loads(read_bounded(path, 8_192)) != summary:
            raise ValueError("The original summary differs from this reconstruction")
    print(canonical(result))


if __name__ == "__main__":
    main()
