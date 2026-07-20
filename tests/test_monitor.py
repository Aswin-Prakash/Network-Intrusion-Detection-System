import unittest
from pathlib import Path

from ids.monitor import process_line
from ids.responder import Responder
from ids.storage import connect


class MonitorTests(unittest.TestCase):
    def test_alert_is_saved_and_quarantined(self):
        fixture = Path("tests/fixtures/eve-alerts.jsonl").read_text().splitlines()[0]
        base = Path("data")
        base.mkdir(exist_ok=True)
        quarantine = base / ".test-quarantine.txt"
        audit = base / ".test-actions.jsonl"
        quarantine.unlink(missing_ok=True)
        audit.unlink(missing_ok=True)
        config = {"database": ":memory:", "quarantine_file": str(quarantine),
                  "response_audit_log": str(audit), "response_mode": "quarantine",
                  "dry_run": True, "minimum_response_severity": 2, "allow_public_blocking": False}
        conn = connect(config["database"])
        self.assertTrue(process_line(fixture, conn, Responder(config)))
        self.assertFalse(process_line(fixture, conn, Responder(config)))
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 1)
        self.assertIn("192.168.1.50", quarantine.read_text())
        conn.close()
        quarantine.unlink()
        audit.unlink()


if __name__ == "__main__":
    unittest.main()
