import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from replay import digest, ZERO

ROOT = Path(__file__).resolve().parent


def cli(*args):
    return subprocess.run([sys.executable, "replay.py", *map(str, args)],
                          cwd=ROOT, capture_output=True, text=True, timeout=5)


def common(as_of=5):
    return ("ledger.json", "policy.json", "--as-of", f"2026-12-{as_of:02d}T00:00:00Z")


def reseal(rows):
    head = ZERO
    for row in rows:
        row["prev_hash"] = head
        head = row["hash"] = digest(row)


class ReviewTests(unittest.TestCase):
    def modified(self, mutator, expected, reseal_after=True, *extra):
        with TemporaryDirectory() as directory:
            rows = json.loads((ROOT / "ledger.json").read_text())
            mutator(rows)
            if reseal_after:
                reseal(rows)
            path = Path(directory) / "changed.json"
            path.write_text(json.dumps(rows))
            result = cli(path, *common()[1:], *extra)
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertEqual(result.stdout, "")
        self.assertIn(expected, result.stderr)

    def test_demo_report_and_pin(self):
        result = cli(*common(), "--expected-head-file", "trusted-head.txt", "--checkpoint", "checkpoint.json")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["integrity"], "pinned")
        self.assertEqual(report["conflicts"], [{"subject": "demo", "roles": ["author", "deployer"]}])
        self.assertEqual(report["checkpoint"]["sequence"], 4)
        self.assertEqual(report["owner_reviews"]["release-owner"][0]["decision"], "remove")
        self.assertEqual({r["grant"]: r["status"] for r in report["entitlements"]},
                         {"g1": "active", "g2": "active", "g3": "expired"})

    def test_revocation_and_regrant(self):
        result = cli(*common(9), "--fail-on-findings")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertFalse(report["conflicts"])
        self.assertEqual({r["grant"]: r["status"] for r in report["entitlements"]},
                         {"g1": "active", "g2": "revoked", "g3": "expired", "g4": "active"})

    def test_fail_on_findings(self):
        self.assertEqual(cli(*common(), "--fail-on-findings").returncode, 1)

    def test_tamper_breaks_hash(self):
        self.modified(lambda rows: rows[0].update(subject="other"), "broken hash chain", False)

    def test_rehashed_tamper_still_fails_pin(self):
        self.modified(lambda rows: rows[0].update(subject="other"), "trusted pin",
                      True, "--expected-head-file", "trusted-head.txt")

    def test_rehashed_tamper_still_fails_checkpoint(self):
        self.modified(lambda rows: rows[0].update(subject="other"), "ledger prefix",
                      True, "--checkpoint", "checkpoint.json")

    def test_backwards_time(self):
        self.modified(lambda rows: rows[-1].update(at="2026-12-01T00:00:00Z"), "backwards time")

    def test_nonconsecutive_sequence(self):
        self.modified(lambda rows: rows[-1].update(sequence=9), "nonconsecutive sequence")

    def test_substituted_review_owner(self):
        self.modified(lambda rows: rows[3].update(owner="app-owner"), "invalid review owner")

    def test_future_bad_revoke_still_rejected(self):
        self.modified(lambda rows: rows[4].update(grant_id="g3"), "not active")

    def test_checkpoint_after_cutoff(self):
        result = cli(*common(1), "--checkpoint", "checkpoint.json")
        self.assertEqual(result.returncode, 2)
        self.assertIn("after review cutoff", result.stderr)


if __name__ == "__main__":
    unittest.main()
