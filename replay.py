"""Replay a synthetic access-review ledger completely offline."""
import argparse
from collections import defaultdict
from datetime import datetime, timezone
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
import re
import sys

ZERO = "0" * 64
HEX = re.compile(r"[0-9a-f]{64}")
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}")
FIELDS = {
    "grant": {"subject", "role", "expires_at"},
    "revoke": {"grant_id"},
    "decision": {"grant_id", "owner", "verdict"},
}
BASE = {"sequence", "id", "at", "type", "prev_hash", "hash"}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=unique_object)


def ident(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise ValueError(f"invalid identifier: {value!r}")
    return value


def stamp(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})", value
    ):
        raise ValueError("expected an ISO 8601 timestamp with explicit offset")
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def digest(event):
    raw = json.dumps({k: v for k, v in event.items() if k != "hash"}, sort_keys=True,
                     separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return sha256(raw.encode("ascii")).hexdigest()


def rules(policy):
    if not isinstance(policy, dict) or set(policy) != {"owners", "conflicts"}:
        raise ValueError("policy needs owners and conflicts")
    owners, conflicts = policy["owners"], policy["conflicts"]
    if not isinstance(owners, dict) or not owners or not isinstance(conflicts, list):
        raise ValueError("invalid owners or conflicts")
    for role, owner in owners.items():
        ident(role)
        ident(owner)
    forbidden = set()
    for pair in conflicts:
        if not isinstance(pair, list) or len(pair) != 2:
            raise ValueError("conflicts require two distinct known roles")
        a, b = map(ident, pair)
        if a == b or a not in owners or b not in owners:
            raise ValueError("conflicts require two distinct known roles")
        key = tuple(sorted((a, b)))
        if key in forbidden:
            raise ValueError("duplicate policy conflict")
        forbidden.add(key)
    return owners, forbidden


def replay(events, policy, as_of, anchor=None, checkpoint=None):
    owners, forbidden = rules(policy)
    cutoff = stamp(as_of)
    if not isinstance(events, list):
        raise ValueError("ledger must be an array")
    if anchor is not None and (not isinstance(anchor, str) or not HEX.fullmatch(anchor)):
        raise ValueError("expected head must be a 64-character lowercase SHA-256 hex digest")
    ledger_at, previous, seen, indexed = None, ZERO, set(), []
    for seq, event in enumerate(events, 1):
        if not isinstance(event, dict) or not isinstance(event.get("type"), str):
            raise ValueError(f"event {seq}: expected a typed object")
        kind = event["type"]
        if kind not in FIELDS or set(event) != BASE | FIELDS[kind]:
            raise ValueError(f"event {seq}: unexpected type or fields")
        if type(event["sequence"]) is not int or event["sequence"] != seq:
            raise ValueError(f"event {seq}: nonconsecutive sequence")
        event_id, at = ident(event["id"]), stamp(event["at"])
        if event_id in seen or (ledger_at is not None and at < ledger_at):
            raise ValueError(f"event {seq}: repeated ID or backwards time")
        if event["prev_hash"] != previous or event["hash"] != digest(event):
            raise ValueError(f"event {seq}: broken hash chain")
        seen.add(event_id)
        ledger_at, previous = at, event["hash"]
        indexed.append((at, event))
    if anchor is not None and previous != anchor:
        raise ValueError("ledger head does not match trusted pin")
    if checkpoint is not None:
        if not isinstance(checkpoint, dict) or set(checkpoint) != {"sequence", "head"}:
            raise ValueError("checkpoint needs sequence and head")
        seq = checkpoint["sequence"]
        if type(seq) is not int or not 0 <= seq <= len(indexed):
            raise ValueError("checkpoint sequence outside ledger")
        if checkpoint["head"] != (indexed[seq - 1][1]["hash"] if seq else ZERO):
            raise ValueError("checkpoint does not match ledger prefix")
        if seq and indexed[seq - 1][0] > cutoff:
            raise ValueError("checkpoint comes after review cutoff")

    grants, current, approved, revoked = {}, {}, {}, set()
    included = 0
    report_head = ZERO
    # Validate the entire ledger, but retain the state before the first future event.
    snapshot = None
    for at, event in indexed:
        if at > cutoff and snapshot is None:
            snapshot = (dict(grants), dict(current), dict(approved), set(revoked))
        if at <= cutoff:
            included, report_head = event["sequence"], event["hash"]
        kind, event_id = event["type"], event["id"]
        if kind == "grant":
            subject, role = ident(event["subject"]), ident(event["role"])
            end = stamp(event["expires_at"]) if event["expires_at"] is not None else None
            if role not in owners or (end is not None and end <= at):
                raise ValueError(f"{event_id}: unknown role or invalid expiry")
            slot = subject, role
            if slot in current:
                old_end = grants[current[slot]][2]
                if old_end is None or old_end > at:
                    raise ValueError(f"{event_id}: overlapping grant for {subject}/{role}")
            grants[event_id] = (subject, role, end)
            current[slot] = event_id
            continue
        grant_id = ident(event["grant_id"])
        if grant_id not in grants:
            raise ValueError(f"{event_id}: unknown grant {grant_id}")
        subject, role, end = grants[grant_id]
        slot = subject, role
        if current.get(slot) != grant_id or (end is not None and at >= end):
            raise ValueError(f"{event_id}: grant {grant_id} not active")
        if kind == "revoke":
            del current[slot]
            revoked.add(grant_id)
        else:
            if ident(event["owner"]) != owners[role] or event["verdict"] not in ("keep", "remove"):
                raise ValueError(f"{event_id}: invalid review owner or verdict")
            approved[grant_id] = (event["verdict"], event_id)
    if snapshot is not None:
        grants, current, approved, revoked = snapshot

    active = defaultdict(set)
    review_owners = {owner: [] for owner in set(owners.values())}
    entitlements = []
    for grant_id, (subject, role, end) in sorted(grants.items()):
        status = "revoked" if grant_id in revoked else (
            "expired" if end is not None and end <= cutoff else "active"
        )
        result = {"grant": grant_id, "subject": subject, "role": role, "status": status}
        entitlements.append(result)
        if status == "active":
            active[subject].add(role)
            verdict, event_id = approved.get(grant_id, ("pending", None))
            review_owners[owners[role]].append({**result, "decision": verdict, "decision_event": event_id})
    findings = [{"subject": subject, "roles": list(pair)}
                for subject, roles in sorted(active.items())
                for pair in combinations(sorted(roles), 2) if pair in forbidden]
    return {"as_of": cutoff.isoformat(), "integrity": "pinned" if anchor is not None else "chain-only",
            "checkpoint": {"sequence": included, "head": report_head},
            "entitlements": entitlements, "conflicts": findings, "owner_reviews": review_owners}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ledger")
    parser.add_argument("policy")
    parser.add_argument("--as-of", required=True)
    pins = parser.add_mutually_exclusive_group()
    pins.add_argument("--expected-head")
    pins.add_argument("--expected-head-file")
    parser.add_argument("--checkpoint", help="JSON with the sequence and head from a prior review")
    parser.add_argument("--fail-on-findings", action="store_true", help="exit 1 for conflicts or active remove decisions")
    args = parser.parse_args(argv)
    try:
        pin = (Path(args.expected_head_file).read_text(encoding="utf-8").strip()
               if args.expected_head_file else args.expected_head)
        checkpoint = read(args.checkpoint) if args.checkpoint else None
        if args.checkpoint and checkpoint is None:
            raise ValueError("checkpoint cannot be null")
        report = replay(read(args.ledger), read(args.policy), args.as_of, pin, checkpoint)
    except (OSError, ValueError, OverflowError, RecursionError) as exc:
        print(f"Review failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return int(args.fail_on_findings and (bool(report["conflicts"]) or any(
        row["decision"] == "remove" for rows in report["owner_reviews"].values() for row in rows
    )))


if __name__ == "__main__":
    sys.exit(main())
