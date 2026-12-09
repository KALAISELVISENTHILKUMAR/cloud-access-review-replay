# Cloud Access Review Replay

Reconstruct who held which synthetic cloud entitlement at a selected time and hand each role owner an actionable review queue. The ledger records grants, explicit revocations and owner decisions; expiry is derived at review time. A segregation-of-duties conflict is a prohibited role pair held simultaneously by one subject.

## Run the demo

Python 3.10+. Standard library only. No credentials or internet.

```sh
python replay.py ledger.json policy.json --as-of 2026-12-05T00:00:00Z --expected-head-file trusted-head.txt --checkpoint checkpoint.json
python replay.py ledger.json policy.json --as-of 2026-12-09T00:00:00Z --fail-on-findings
python -m unittest -v
```

The first command finds one author/deployer conflict for the synthetic subject `demo`, an expired viewer grant, and a release-owner decision to remove the deployer grant. A decision does not change access. The second review sees the later explicit revocation and a fresh viewer grant: no active conflict. Add `--fail-on-findings` to return 1 on active conflict or remove decision while still printing JSON. Invalid inputs return 2 with stderr and no report; ordinary successful reports return 0.

## Input and checkpoint contract

- The policy maps each role to an owner and lists unordered incompatible role pairs. Each subject may have at most one live grant for a given role; events at the same timestamp resolve by sequence. Access expires at the expiry instant.
- Every event carries its sequence starting at 1, unique ID, explicit-offset timestamp, type, previous SHA-256 and event SHA-256. Event hashes are computed over UTF-8 compatible ASCII JSON with sorted keys, compact separators, and the `hash` field omitted. The first previous hash is 64 zeroes.
- `grant` includes `subject`, `role` and optional-in-effect `expires_at` (use JSON null if perpetual); `revoke` names `grant_id`; `decision` names a grant, the owner named in the policy, and either `keep` or `remove`. Only active grants can be revoked or reviewed; the last valid decision wins.
- Save the `checkpoint` object from a report as its own JSON file and pass it on the next review. It validates a previous prefix, not a resume cache: the whole ledger is still parsed and checked. A checkpoint beyond the new cutoff is rejected.
- `--expected-head-file` or `--expected-head` pins the **full** ledger head. An independently trusted head detects rewriting or truncation; an unpinned chain cannot prevent an attacker resealing the chain. The bundled head is a demo only, not an authentication mechanism.

## Limits

The policy and pins must be supplied from trusted sources; the program does not authenticate actors or sign inputs. This is not an IAM simulator: it understands no wildcards, inheritance, provider policy semantics, real accounts or deployment. It loads the full ledger in memory and enumerates role pairs per subject. Synthetic fixtures and AI-assisted implementation, verified locally.

## Live local monitor

Start in the foreground, then paste a JSONL message from `live-demo.jsonl`
followed by Enter. Repeat with the next line to see the next update before EOF.
On most POSIX terminals Ctrl+D closes the input stream; Ctrl+C interrupts the
process without saving state. Reproducible batch-fed live session:

```sh
python live.py policy.json --at 2026-12-01T00:00:00Z < live-demo.jsonl
python -m unittest -v
```

Replay local recorded ledger entries as they arrive. A tick can advance the review clock to reveal expirations. Reject wrong sequences, broken hashes and disallowed recorded transitions without changing accepted state. To resume a trusted prefix, pass --seed and --checkpoint with an independently held prefix checkpoint. Updates emit the candidate head and current entitlement findings.

Input is limited to complete lines of at most 32 KiB, with a bounded number
of accepted records per session. Invalid records produce a structured
`rejected` result without committing the proposed state; exit 2 indicates at
least one rejection. Valid reports, including policy findings, are evidence for
operator review and are not incident or access-management actions.

**Interview tradeoff:** A hash chain proves consistency against a trusted prefix, not the identity of the producer. An untrusted suffix can still be fabricated by a party able to produce hashes. Replaying the bounded ledger after every event is intentionally clear rather than optimized. Never upload live cloud credentials or permission logs; no grant or revoke calls are made.

AI-assisted implementation, verified locally with an active subprocess and
synthetic inputs only; no cloud or production deployment.
