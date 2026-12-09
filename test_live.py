"""Exercise actual records arriving while the CLI is still running."""
import json
from pathlib import Path
from queue import Queue
import subprocess
import sys
from threading import Thread
import unittest

HERE = Path(__file__).resolve().parent


class LiveTest(unittest.TestCase):
    def setUp(self):
        self.proc = subprocess.Popen([sys.executable,"live.py",*['policy.json', '--at', '2026-12-01T00:00:00Z']],cwd=HERE,
                                     stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        self.queue = Queue()

        def read():
            for line in self.proc.stdout:
                self.queue.put(json.loads(line))

        Thread(target=read,daemon=True).start()

        def cleanup():
            if self.proc.poll() is None:
                self.proc.terminate()
                self.proc.wait(timeout=4)
            self.proc.stdin.close()
            self.proc.stdout.close()
            self.proc.stderr.close()

        self.addCleanup(cleanup)
        self.assertEqual(self.queue.get(timeout=5)["status"],"ready")

    def feed(self,value):
        self.proc.stdin.write(json.dumps(value)+"\n")
        self.proc.stdin.flush()
        return self.queue.get(timeout=5)

    def finish(self):
        self.proc.stdin.close()
        self.assertEqual(self.queue.get(timeout=5)["status"],"stopped")
        return self.proc.wait(timeout=5)

    def test_live_arrivals_and_rejection(self):
        rows=json.loads((HERE/"ledger.json").read_text())
        first=self.feed({"kind":"entry","event":rows[0]})
        self.assertEqual(first["report"]["checkpoint"]["sequence"],1)
        broken={**rows[1],"prev_hash":"f"*64}
        self.assertEqual(self.feed({"kind":"entry","event":broken})["status"],"rejected")
        next=self.feed({"kind":"entry","event":rows[1]})
        self.assertEqual(next["report"]["checkpoint"]["sequence"],2)
        self.assertTrue(next["report"]["conflicts"])
        self.assertEqual(self.finish(),2)
