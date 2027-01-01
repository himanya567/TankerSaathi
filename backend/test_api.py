"""End-to-end tests for TankerSaathi Python FastAPI + SQLite backend.

Runs cleanly with stdlib unittest + urllib (no pytest or httpx needed).
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TankerSaathiApiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.db_path = Path(cls.tmpdir.name) / "test.db"
        cls.port = _free_port()
        cls.base = f"http://127.0.0.1:{cls.port}"
        env = {**os.environ, "TANKERSAATHI_DB_PATH": str(cls.db_path)}
        cls.proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", str(cls.port)],
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for _ in range(40):
            try:
                cls._get("/api/health")
                return
            except Exception:
                time.sleep(0.15)
        raise RuntimeError("uvicorn test server did not start in time")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.proc.terminate()
        try:
            cls.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.proc.kill()
        cls.tmpdir.cleanup()

    @classmethod
    def _get(cls, path: str) -> dict:
        with urllib.request.urlopen(cls.base + path, timeout=5) as r:
            return json.loads(r.read().decode("utf-8"))

    @classmethod
    def _post(cls, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body or {}).encode("utf-8")
        req = urllib.request.Request(
            cls.base + path,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read().decode("utf-8"))

    def setUp(self) -> None:
        self._post("/api/reset")

    def test_health_and_static_ui(self) -> None:
        h = self._get("/api/health")
        self.assertEqual(h["status"], "ok")
        self.assertEqual(h["mode"], "fastapi-sqlite")
        with urllib.request.urlopen(self.base + "/", timeout=5) as r:
            self.assertEqual(r.status, 200)
            self.assertIn("TankerSaathi", r.read().decode("utf-8"))

    def test_dedup_misuse_leak_unregistered_and_undo(self) -> None:
        # 1. Dedup on HH-101 2nd phone
        r_dup = self._post("/api/ivr/report", {"phone": "+91 98101-1102", "key": "1", "zoneId": "Z1"})
        self.assertFalse(r_dup["ok"])
        self.assertEqual(r_dup["state"]["stats"]["duplicatesBlocked"], 1)

        # 2. False empty (<15m) on Z8
        r_mis = self._post("/api/ivr/report", {"phone": "+91 98801-8801", "key": "1", "zoneId": "Z8"})
        self.assertEqual(r_mis["state"]["stats"]["misuseCaught"], 1)

        # 3. Unregistered caller -> provisional
        r_un = self._post("/api/ivr/report", {"phone": "+91 90000-0099", "key": "1", "zoneId": "Z6"})
        self.assertEqual(len(r_un["state"]["provisionalReports"]), 1)

        # 4. Key 9 undo on Z3
        self._post("/api/ivr/report", {"phone": "+91 98308-3301", "key": "2", "zoneId": "Z3"})
        r_undo = self._post("/api/ivr/report", {"phone": "+91 98308-3301", "key": "9", "zoneId": "Z3"})
        self.assertTrue(r_undo["ok"])
        z3 = next(z for z in r_undo["state"]["zones"] if z["id"] == "Z3")
        self.assertEqual(z3["status"], "ok")

    def test_split_dispatch_partial_fill_and_replay_block(self) -> None:
        d1 = self._post("/api/tankers/dispatch", {"zoneId": "Z2"})
        d2 = self._post("/api/tankers/dispatch", {"zoneId": "Z2"})
        self.assertTrue(d1["ok"] and d2["ok"])
        otp1, otp2 = d1["extra"]["otp"], d2["extra"]["otp"]

        v1 = self._post("/api/deliveries/verify", {"code": otp1, "phone": "+91 98204-2201", "zoneId": "Z2"})
        self.assertTrue(v1["ok"])
        z2_mid = next(z for z in v1["state"]["zones"] if z["id"] == "Z2")
        self.assertAlmostEqual(z2_mid["reservePct"], 59.3, delta=0.5)

        # Replay of otp1 must be blocked
        rep = self._post("/api/deliveries/verify", {"code": otp1, "phone": "+91 98204-2201", "zoneId": "Z2"})
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["state"]["stats"]["replaysBlocked"], 1)

        v2 = self._post("/api/deliveries/verify", {"code": otp2, "phone": "+91 98204-2201", "zoneId": "Z2"})
        self.assertTrue(v2["ok"])
        z2_end = next(z for z in v2["state"]["zones"] if z["id"] == "Z2")
        self.assertEqual(z2_end["reservePct"], 100.0)
        self.assertEqual(z2_end["status"], "ok")

    def test_otp_lockout_and_backup_verify(self) -> None:
        self._post("/api/tankers/dispatch", {"zoneId": "Z1"})
        for _ in range(3):
            last = self._post("/api/deliveries/verify", {"code": "0000", "phone": "+91 98101-1101", "zoneId": "Z1"})
        self.assertFalse(last["ok"])
        self.assertIn("LOCKED", last["screenText"])

        bv = self._post("/api/deliveries/verify", {"backupOverride": True, "phone": "+91 98101-1101", "zoneId": "Z1"})
        self.assertTrue(bv["ok"])

    def test_otp_expiry_and_ghost_tanker(self) -> None:
        d = self._post("/api/tankers/dispatch", {"zoneId": "Z1"})
        otp = d["extra"]["otp"]
        self._post("/api/sim/tick", {"mins": 50})
        exp = self._post("/api/deliveries/verify", {"code": otp, "phone": "+91 98101-1101", "zoneId": "Z1"})
        self.assertFalse(exp["ok"])
        self.assertIn("Expired", exp["screenText"])

        d5 = self._post("/api/tankers/dispatch", {"zoneId": "Z5"})
        tid = d5["extra"]["tankerId"]
        gh = self._post(f"/api/tankers/{tid}/ghost-claim")
        self.assertEqual(len(gh["state"]["ghostAlerts"]), 1)

    def test_audit_chain_tamper_restore_and_benchmarks(self) -> None:
        self.assertTrue(self._get("/api/audit/verify")["valid"])
        tamp = self._post("/api/audit/tamper")
        self.assertFalse(tamp["extra"]["auditVerify"]["valid"])
        self.assertEqual(tamp["extra"]["auditVerify"]["brokenIdx"], 2)
        rest = self._post("/api/audit/restore")
        self.assertTrue(rest["extra"]["auditVerify"]["valid"])

        for key in ("heatwave", "hospital_block", "spam_ghost"):
            b = self._get(f"/api/benchmark/{key}")
            self.assertLessEqual(b["smart"]["totalEta"], b["naive"]["totalEta"])
            self.assertEqual(b["smart"]["wastedDispatches"], 0)

    def test_jal_leak_link_and_webhook(self) -> None:
        jal = self._post("/api/jal", {"action": "open_for_zone", "zoneId": "Z8"})
        self.assertEqual(jal["state"]["jal"]["linkedZoneId"], "Z8")
        self.assertEqual(jal["state"]["jal"]["dirtyHomes"], ["H1", "H2", "H3"])

        wh = self._post("/api/webhooks/ivr", {"From": "+91 98101-1102", "Digits": "1", "zoneId": "Z1"})
        self.assertEqual(wh["state"]["stats"]["duplicatesBlocked"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
