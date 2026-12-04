"""Build a bounded, independent anchor report from the existing Agent API."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

KINDS = ("module_load", "file_open", "tcp", "udp")
RADII_MS = (32, 12, 2)
PAGE_ROWS = 64
MAX_CATALOG_PAGES = 128  # The recorder retains at most 8,192 events.
MAX_WINDOW_PAGES = 4
MAX_LINE_BYTES = 1_048_576
MAX_REPORT_BYTES = 8_192
MAX_RECEIPT_BYTES = 16 * 1024 * 1024
CAPTURE_ID = re.compile(r"etw-[0-9]+-[0-9]+\Z")


def canonical(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def read_bounded(path, limit):
    with Path(path).open("rb") as file:
        data = file.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"Artifact exceeds the byte budget: {path.name}")
    return data


class Client:
    def __init__(self, executable, evidence):
        self.evidence = Path(evidence).resolve(strict=True)
        self.calls = 0
        self.response_bytes = 0
        self.process = subprocess.Popen(
            [str(Path(executable).resolve(strict=True))],
            env={**os.environ, "TRACESCALPEL_EVIDENCE_DIR": str(self.evidence)},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.process.stdin.close()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)
        finally:
            self.process.stdout.close()

    def call(self, method, params=None):
        self.calls += 1
        request = {"jsonrpc": "2.0", "id": self.calls, "method": method}
        if params is not None:
            request["params"] = params
        self.process.stdin.write(canonical(request).encode("utf-8") + b"\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline(MAX_LINE_BYTES + 1)
        self.response_bytes += len(line)
        if not line.endswith(b"\n") or len(line) > MAX_LINE_BYTES:
            raise ValueError(f"Missing or oversized response to {method}")
        reply = json.loads(line)
        if reply.get("id") != self.calls or "result" not in reply:
            raise ValueError(f"{method}: {reply.get('error', 'mismatched response')}")
        return reply["result"]


class Capture:
    def __init__(self, client, capture_id):
        if not CAPTURE_ID.fullmatch(capture_id):
            raise ValueError("Expected an ETW capture ID")
        self.client = client
        self.id = capture_id
        self.manifest = client.call("camera.verify_capture", {"capture_id": capture_id})
        if self.manifest["source"] != "etw_target":
            raise ValueError("An anchor report requires target ETW evidence")
        capture = client.evidence / capture_id
        raw_manifest = read_bounded(capture / "manifest.json", 32 * 1024)
        if json.loads(raw_manifest) != self.manifest:
            raise ValueError("The manifest differs from the independently verified snapshot")
        self.digest = hashlib.sha256(raw_manifest).hexdigest()
        expected = self.manifest["etw_receipt"]
        raw_receipt = read_bounded(capture / "etw-receipt.json", MAX_RECEIPT_BYTES)
        if (hashlib.sha256(raw_receipt).hexdigest() != expected["sha256"]
                or len(raw_receipt) != expected["bytes"]):
            raise ValueError("Receipt digest or size mismatch")
        self.receipt = json.loads(raw_receipt)
        self.start = int(self.manifest["qpc_start"])
        self.end = int(self.manifest["qpc_end"])
        self.frequency = int(self.manifest["frequency_hz"])

    def scan(self, lo, hi, pages=MAX_WINDOW_PAGES):
        params = {"capture_id": self.id, "qpc_start": str(lo), "qpc_end": str(hi),
                  "limit": PAGE_ROWS}
        events = []
        cursor = None
        query_id = None
        for _ in range(pages):
            request = params | ({"cursor": cursor} if cursor else {})
            reply = self.client.call("camera.query_events", request)
            if reply["qpc_clock_domain"] != self.manifest["qpc_clock_domain"]:
                raise ValueError("Query returned a different clock domain")
            if query_id is None:
                query_id = reply["query_id"]
            elif reply["query_id"] != query_id:
                raise ValueError("Query snapshot changed while paging")
            events.extend(reply["events"])
            previous = cursor
            cursor = reply["next_cursor"]
            if cursor is None:
                break
            if cursor == previous:
                raise ValueError("Query cursor did not advance")
        return events, {"query": params, "query_id": query_id, "next_cursor": cursor}

    def anchors(self):
        events, page = self.scan(self.start, self.end, MAX_CATALOG_PAGES)
        if page["next_cursor"] is not None:
            raise ValueError("Module discovery exceeded its row budget")
        return [event for event in events if event["kind"] == "module_load"]


def instance(event):
    return event["process_id"], event["details"].get("process_creation_filetime")


def location(event):
    return {"sequence": event["sequence"], "qpc": event["qpc"],
            "locator": event["locator"]}


def split(capture, anchor, milliseconds):
    radius = capture.frequency * milliseconds // 1000
    center = int(anchor["qpc"])
    bounds = ((max(capture.start, center - radius), center),
              (center, min(capture.end, center + radius)))
    for (left, right), side in zip(bounds, ("before", "after")):
        events, page = capture.scan(left, right) if left < right else ([], {
            "query": None, "query_id": None, "next_cursor": None,
        })
        yield side, [e for e in events if e["sequence"] != anchor["sequence"]], page


def classify(events, anchor):
    own, parallel, ambiguous, unknown = [], [], [], []
    center = int(anchor["qpc"])
    actor = instance(anchor)
    for event in events:
        if abs(int(event["qpc"]) - center) <= 1:
            ambiguous.append(event)
        elif not instance(event)[1]:
            unknown.append(event)
        elif instance(event) == actor:
            own.append(event)
        else:
            parallel.append(event)
    return own, parallel, ambiguous, unknown


def summarize(capture, anchor, external=None, radii=RADII_MS):
    if anchor["kind"] != "module_load" or not instance(anchor)[1]:
        raise ValueError("An anchor requires a module load and a verified process instance")
    if anchor["locator"]["sha256"] != capture.manifest["retained_metadata"]["sha256"]:
        raise ValueError("Anchor locator does not bind to the sealed source")
    selected = capture.receipt["selectors"]["event_kinds"]
    absent = capture.receipt["unobserved_event_kinds"]
    sources = {kind: ("not_collected" if kind not in selected else
                      "unobserved" if kind in absent else "observed") for kind in KINDS}
    start_calls, start_bytes = capture.client.calls, capture.client.response_bytes
    rounds = []
    representatives = {}
    for radius in radii:
        record = {"radius_ms": radius}
        for side, events, page in split(capture, anchor, radius):
            own, parallel, ambiguous, unknown = classify(events, anchor)
            record[side] = {
                "same_instance": {kind: sum(e["kind"] == kind for e in own) for kind in KINDS},
                "parallel_instances": len(parallel),
                "unknown_instance": len(unknown),
                "ordering_ambiguous": len(ambiguous),
                "truncated": page["next_cursor"] is not None,
                **page,
            }
            if radius == radii[0]:
                representatives[side] = {
                    kind: location(event)
                    for kind in KINDS
                    if (event := next((e for e in own if e["kind"] == kind), None)) is not None
                }
        rounds.append(record)
    visible = anchor["details"].get("recorder_visible_qpc")
    return {
        "schema_version": 1,
        "capture_id": capture.id,
        "manifest_sha256": capture.digest,
        "analysis_profile": capture.manifest["analysis_profile"],
        "receipt_schema_version": capture.receipt["schema_version"],
        "receipt_sha256": capture.manifest["etw_receipt"]["sha256"],
        "capture_qpc_range": [str(capture.start), str(capture.end)],
        "qpc_clock_domain": capture.manifest["qpc_clock_domain"],
        "frequency_hz": str(capture.frequency),
        "ordering_ambiguity_ticks": 1,
        "utc_anchor_width_ticks": [
            str(int(pair["qpc_after"]) - int(pair["qpc_before"]))
            for point in capture.manifest["utc_anchors"]
            for pair in [point["utc_calibration"]]
        ],
        "anchor": {**location(anchor), "kind": anchor["kind"],
                   "instance": list(instance(anchor)), "module_path": anchor["details"]["module_path"],
                   "recorder_visible_qpc": visible},
        "evidence_relation": "same_instance_temporal_cooccurrence",
        "coverage": {
            "sources": sources,
            "loss_scope": capture.receipt["loss_scope"],
            "session_stop_stats": capture.receipt["session"]["stop_stats"],
            "counts": capture.receipt["counts"],
            "effective_enable_flags": capture.receipt["session"]["effective_enable_flags"],
            "coverage_complete": capture.manifest["coverage_complete"],
            "partial_reasons": capture.receipt["partial_reasons"],
        },
        "rounds": rounds,
        "representatives": representatives,
        "external_sources": external or [],
        "window_rpc_calls": capture.client.calls - start_calls,
        "window_rpc_response_bytes": capture.client.response_bytes - start_bytes,
    }


def external_refs(path):
    if path is None:
        return []
    raw = read_bounded(path, 8_192)
    entries = json.loads(raw)
    if not isinstance(entries, list) or len(entries) > 8:
        raise ValueError("External source list exceeds its budget")
    refs = []
    sha256 = hashlib.sha256(raw).hexdigest()
    for index, entry in enumerate(entries):
        state = entry["state"]
        source, domain = entry["source"], entry.get("clock_domain")
        if (not isinstance(source, str) or not 1 <= len(source) <= 80
                or (domain is not None and (not isinstance(domain, str) or len(domain) > 96))
                or state not in ("observed", "unavailable")):
            raise ValueError("Invalid external source reference")
        refs.append({
            "source": source, "clock_domain": domain,
            "state": "unaligned" if state == "observed" else "unavailable",
            "locator": {"sha256": sha256, "index": index},
        })
    return refs


def render(report):
    result = canonical(report)
    if len(result.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ValueError("Anchor report exceeds its first-screen budget")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reader", type=Path)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("capture_id")
    parser.add_argument("--sequence")
    parser.add_argument("--qpc", type=int)
    parser.add_argument("--external", type=Path)
    parser.add_argument("--require-ordinary", action="store_true")
    args = parser.parse_args()
    if args.qpc is not None and args.sequence is None:
        parser.error("--qpc requires --sequence to identify an event")
    with Client(args.reader, args.evidence) as client:
        token = client.call("camera.capabilities")["runtime"]["token_elevated"]
        if args.require_ordinary and token is not False:
            raise ValueError("The reader is not running with an ordinary token")
        capture = Capture(client, args.capture_id)
        if args.qpc is None:
            anchors = capture.anchors()
        else:
            anchors, _ = capture.scan(args.qpc, args.qpc + 1)
        anchor = next((row for row in anchors if args.sequence in (None, row["sequence"])), None)
        if anchor is None:
            raise ValueError("Requested module anchor was not found")
        print(render(summarize(capture, anchor, external_refs(args.external))))


if __name__ == "__main__":
    main()
