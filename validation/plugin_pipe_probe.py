"""Measure two stdio layouts with synthetic events. No live sources are opened."""

import json
import platform
import statistics
import subprocess
import sys
from threading import Timer
from time import perf_counter_ns


EVENT_COUNT = 32_768
LINE_LIMIT = 16 * 1024
REPETITIONS = 3


def consume():
    print(perf_counter_ns(), flush=True)
    expected_sequence = 0
    while line := sys.stdin.buffer.readline(LINE_LIMIT + 1):
        if len(line) > LINE_LIMIT or not line.endswith(b"\n"):
            raise ValueError("invalid fixture frame size")
        frame = json.loads(line)
        events = frame if isinstance(frame, list) else [frame]
        for event in events:
            if event["sequence"] != expected_sequence or event["tick"] != expected_sequence * 17:
                raise ValueError("unexpected fixture event")
            expected_sequence += 1
    if expected_sequence != EVENT_COUNT:
        raise ValueError("incomplete fixture delivery")
    print(expected_sequence, flush=True)


def measure(events, batch_size):
    before_spawn = perf_counter_ns()
    with subprocess.Popen(
        [sys.executable, "-u", __file__, "--consume"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    ) as process:
        deadline = Timer(15, process.kill)
        deadline.start()
        try:
            child_ready = int(process.stdout.readline())
            after_ready = perf_counter_ns()
            if not before_spawn <= child_ready <= after_ready:
                raise RuntimeError("child timestamp outside parent bracket")
            wire_bytes = 0
            for offset in range(0, len(events), batch_size):
                frame = events[offset] if batch_size == 1 else events[offset : offset + batch_size]
                packet = json.dumps(frame, separators=(",", ":")).encode("ascii") + b"\n"
                wire_bytes += process.stdin.write(packet)
            process.stdin.close()
            consumed = int(process.stdout.readline())
            if process.wait() != 0 or consumed != len(events):
                raise RuntimeError("child did not accept the full fixture")
            transfer_ms = (perf_counter_ns() - after_ready) / 1_000_000
        finally:
            deadline.cancel()
            if process.poll() is None:
                process.kill()
        return {
            "transfer_ms": transfer_ms,
            "startup_bracket_ms": (after_ready - before_spawn) / 1_000_000,
            "wire_bytes": wire_bytes,
            "consumed": consumed,
        }


def main():
    events = [
        {"sequence": index, "tick": index * 17, "kind": "fixture", "size": 384}
        for index in range(EVENT_COUNT)
    ]
    samples = {1: [], 64: []}
    for repetition in range(REPETITIONS):
        order = (1, 64) if repetition % 2 == 0 else (64, 1)
        for batch_size in order:
            samples[batch_size].append(measure(events, batch_size))
    print(json.dumps({
        "os": platform.platform(),
        "python": platform.python_version(),
        "samples": samples,
        "median_transfer_ms": {
            size: statistics.median(sample["transfer_ms"] for sample in runs)
            for size, runs in samples.items()
        },
    }, indent=2))


if __name__ == "__main__":
    if sys.argv[1:] == ["--consume"]:
        consume()
    else:
        main()
