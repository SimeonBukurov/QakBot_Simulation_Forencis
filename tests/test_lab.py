import csv
import hashlib
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from engine import Simulator, DURATION, verify_chain, file_sha
from forensics import generate_report, load_case


class FiveMinuteLabTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def generate(self, seed=2026):
        sim = Simulator(self.root)
        sim.run_demo(seed=seed, start_time=datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc))
        return sim

    def test_is_300_seconds_and_finishes_automatically(self):
        sim = self.generate()
        self.assertTrue(sim.finished)
        self.assertEqual(sim.elapsed, DURATION)
        self.assertEqual(sim.events[-1]["type"], "FINALIZE")
        self.assertEqual(sim.events[-1]["timestamp_utc"], "2026-11-30T10:05:00Z")

    def test_minimum_five_accounts_are_read_and_local_copy(self):
        sim = self.generate()
        reads = [e for e in sim.events if e["type"] == "ACCOUNT_READ"]
        self.assertGreaterEqual(len(reads), 5)
        self.assertEqual(len({e['details']['account_id'] for e in reads}), len(reads))
        copy_path = sim.case_dir / "evidence" / "training_artifacts" / "copied_accounts.json"
        output = json.loads(copy_path.read_text(encoding="utf-8"))
        self.assertEqual(output["account_count"], len(reads))
        self.assertFalse(output["sent_via_network"])

    def test_fake_leak_in_local_sink(self):
        sim = self.generate()
        sink = sim.case_dir / "evidence" / "mock_external_sink" / "received_accounts.json"
        copy = sim.case_dir / "evidence" / "training_artifacts" / "copied_accounts.json"
        self.assertTrue(sink.exists())
        self.assertEqual(file_sha(sink), file_sha(copy))
        event = next(e for e in sim.events if e["type"] == "DATA_EGRESS")
        self.assertFalse(event["details"]["real_network_transfer"])
        self.assertGreaterEqual(event["details"]["simulated_leaked_count"], 5)

    def test_ip_user_provenance(self):
        sim = self.generate()
        open_event = next(e for e in sim.events if e["type"] == "EMAIL_OPENED")
        received = next(e for e in sim.events if e["type"] == "EMAIL_RECEIVED")
        self.assertEqual(open_event["user_id"], sim.victim["user_id"])
        self.assertEqual(open_event["source_ip"], sim.victim["ip"])
        self.assertEqual(received["source_ip"], sim.source_ip)
        self.assertTrue(sim.source_ip.startswith("203.0.113."))

    def test_event_chronology_and_integrity(self):
        sim = self.generate()
        ok, why = verify_chain(sim.events)
        self.assertTrue(ok, why)
        self.assertEqual([e["sequence"] for e in sim.events], list(range(1, len(sim.events)+1)))
        times = [e["offset_seconds"] for e in sim.events]
        self.assertEqual(times, sorted(times))
        data = load_case(sim.case_dir)
        self.assertTrue(data["chain_ok"])
        self.assertFalse(data["hash_errors"])

    def test_tampering_detected(self):
        sim = self.generate()
        evidence_file = sim.case_dir / "evidence" / "audit_events.jsonl"
        text = evidence_file.read_text(encoding="utf-8").replace("учебно", "променено", 1)
        if text == evidence_file.read_text(encoding="utf-8"):
            text = evidence_file.read_text(encoding="utf-8").replace("CASE_STARTED", "CASE_CHANGED", 1)
        evidence_file.write_text(text, encoding="utf-8")
        data = load_case(sim.case_dir)
        self.assertFalse(data["chain_ok"])
        self.assertIn("evidence/audit_events.jsonl", data["hash_errors"])

    def test_banking_transactions_with_30_sec_ticks(self):
        sim = self.generate()
        normal = [e for e in sim.events if e["type"] == "BANK_TRANSACTION" and e["phase"] == "Нормална работа"]
        self.assertEqual(len(normal), 9)  # 30 through 270 seconds
        with (sim.case_dir / "evidence" / "transactions.csv").open(encoding="utf-8", newline="") as f:
            transactions = list(csv.DictReader(f))
        self.assertEqual(len(transactions), 11)  # plus rejected + fictitious posted anomaly

    def test_random_variation_does_not_change_minimum_evidence(self):
        a, b = self.generate(2026), self.generate(8675309)
        self.assertNotEqual(a.case_dir,b.case_dir)
        self.assertTrue(any(x != y for x,y in [(a.victim,b.victim), (a.selected_accounts,b.selected_accounts), (a.attachment,b.attachment)]))
        for sim in (a,b):
            self.assertGreaterEqual(len([e for e in sim.events if e["type"] == "ACCOUNT_READ"]),5)
            self.assertTrue(sim.finished)

    def test_pdf_bulgarian_and_author(self):
        sim = self.generate()
        pdf, md, htm = generate_report(sim.case_dir)
        self.assertTrue(pdf.exists())
        self.assertTrue(md.exists())
        self.assertTrue(htm.exists())
        self.assertIn("Симеон Чавдаров Букуров", md.read_text(encoding="utf-8"))
        self.assertIn("626426116", md.read_text(encoding="utf-8"))
        try:
            import fitz
        except ImportError:
            self.skipTest("PyMuPDF is optional for text extraction verification")
        doc = fitz.open(str(pdf))
        pdf_text = "\n".join(page.get_text() for page in doc)
        self.assertIn("Симеон Чавдаров Букуров", pdf_text)
        self.assertIn("626426116", pdf_text)
        self.assertIn("TEST-ACC-", pdf_text)
        self.assertGreater(len(doc),5)

    def test_running_in_small_increments_equals_fast_demo(self):
        sim=Simulator(self.root)
        sim.start(seed=33, start_time=datetime(2026,11,30,10,0,tzinfo=timezone.utc))
        for t in range(0,301,7):
            sim.advance(t)
        sim.advance(300)
        self.assertEqual(sim.elapsed, 300)
        self.assertTrue(sim.finished)
        self.assertTrue(verify_chain(sim.events)[0])

if __name__ == "__main__":
    unittest.main()
