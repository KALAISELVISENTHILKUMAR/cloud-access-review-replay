"""Bound local JSONL framing and live structured output."""
import json
import sys


def emit(status, **fields):
    print(json.dumps({"status": status, **fields}, sort_keys=True, allow_nan=False), flush=True)


def unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate JSON property")
        out[key] = value
    return out


def events(update):
    failures = 0
    emit("ready", transport="stdin-jsonl")
    while True:
        raw = sys.stdin.buffer.readline(32769)
        if not raw:
            break
        if len(raw) > 32768:
            while raw and not raw.endswith(b"\n"):
                raw = sys.stdin.buffer.readline(32769)
            failures += 1
            emit("rejected", reason="line exceeds byte limit")
            continue
        if not raw.endswith(b"\n"):
            failures += 1
            emit("rejected", reason="unfinished line at EOF")
            break
        try:
            value = json.loads(raw, object_pairs_hook=unique)
            if not isinstance(value, dict):
                raise ValueError("object required")
            emit("update", **update(value))
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
            failures += 1
            emit("rejected", reason="invalid input or disallowed transition; previous state retained")
    emit("stopped", rejected=failures)
    return 2 if failures else 0
