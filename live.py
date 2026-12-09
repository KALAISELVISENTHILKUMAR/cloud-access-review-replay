"""Observe local chained access evidence; never grant, revoke or approve cloud access."""
import argparse

from replay import read, replay, rules, stamp
from stream_io import emit, events


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("policy")
    p.add_argument("--seed",help="optional starting ledger JSON")
    p.add_argument("--checkpoint",help="optional independently trusted prefix JSON")
    p.add_argument("--at",required=True,help="initial review clock")
    p.add_argument("--limit",type=int,default=300)
    a=p.parse_args()
    if not 1<=a.limit<=1200:
        p.error("invalid event limit")
    try:
        policy=read(a.policy)
        rules(policy)
        seed=read(a.seed) if a.seed else []
        if not isinstance(seed,list) or len(seed)>a.limit:
            raise ValueError("invalid starting ledger")
        checkpoint=read(a.checkpoint) if a.checkpoint else None
        if a.checkpoint and checkpoint is None:
            raise ValueError("checkpoint cannot be null")
        now=stamp(a.at)
        replay(seed,policy,now.isoformat(),checkpoint=checkpoint)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        emit("fatal",reason="could not validate start time, ledger prefix or review policy")
        return 2

    def update(document):
        nonlocal seed, now
        kind=document.get("kind")
        if kind=="entry" and set(document)=={"kind","event"}:
            if len(seed)>=a.limit:
                raise ValueError("live evidence limit")
            e=document["event"]
            cutoff=max(now,stamp(e["at"]))
            staged=seed+[e]
        elif kind=="tick" and set(document)=={"kind","at"}:
            staged,cutoff=seed,stamp(document["at"])
            if cutoff<now:
                raise ValueError("cannot rewind")
        else:
            raise ValueError("invalid evidence message")
        report=replay(staged,policy,cutoff.isoformat(),checkpoint=checkpoint)
        seed,now=staged,cutoff
        return {"kind":kind,"report":report,"trusted_prefix":checkpoint is not None}

    return events(update)


if __name__=="__main__":
    raise SystemExit(main())
