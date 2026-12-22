"""Offline synthetic runtime-event JSONL example; no machine data is read.

Usage: python examples/runtime_events.py [--envelope] > demo.jsonl
The first line is always a plain header; --envelope wraps event lines only.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Iterable, TextIO, TypedDict


class StreamIdentity(TypedDict):
    schema: str
    source: str
    source_id: str
    clock_domain: str
    frequency_hz: str
    pid: int
    target_creation_filetime: str


class Header(StreamIdentity, total=False):
    events_dropped: str
    samples_dropped: str
    count: str
    sample_count: str
    rate_limited: bool


class Event(TypedDict):
    seq: str
    qpc: str
    tid: int
    event_id: int


def write_events(output: TextIO, header: Header, events: Iterable[Event], *,
                 envelope: bool = False) -> None:
    """Write a supplied synthetic header and rows; caller validates inputs."""
    def write(row: object) -> None:
        output.write(json.dumps(row, separators=(",", ":")) + "\n")

    write(header)
    for event in events:
        write({"type": "send", "payload": event} if envelope else event)


def main() -> None:
    parser = argparse.ArgumentParser(description="Emit offline synthetic JSONL")
    parser.add_argument("--envelope", action="store_true", help="wrap event rows")
    args = parser.parse_args()
    header: Header = {
        "schema": "trace_scalpel.runtime_event.v1", "source": "demo",
        "source_id": "run-1", "clock_domain": "etw-demo:qpc",
        "frequency_hz": "10000000", "pid": 777,
        "target_creation_filetime": "133456789012345678",
        "events_dropped": "0", "samples_dropped": "2", "count": "100",
        "sample_count": "30", "rate_limited": True,
    }
    events: Iterable[Event] = (
        {"seq": str(i), "qpc": str(15000 + (i - 1) * 100),
         "tid": 7 if i % 2 else 8, "event_id": 9}
        for i in range(1, 101)
    )
    write_events(sys.stdout, header, events, envelope=args.envelope)


if __name__ == "__main__":
    main()
