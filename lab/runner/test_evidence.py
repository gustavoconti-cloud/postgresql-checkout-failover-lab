"""Offline checks for the probe and evidence rules."""

from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

import evidence
import lab


EPOCH = datetime(2026, 1, 1, tzinfo=timezone.utc)
CONFIG = {"target": "rds", "endpoint": "example.invalid", "marker": str(uuid4())}


def timestamp(at_ns):
    return (EPOCH + timedelta(microseconds=at_ns // 1000)).isoformat()


def fixture(path, kind="failover", blocked=(), unknown=(), missing=None, end=420, complete=True):
    rows, order_ids = [], []
    run_id = str(uuid4())

    def event(name, at_ns, **values):
        rows.append(dict(event=name, run_id=run_id, utc=timestamp(at_ns), mono_ns=at_ns, **values))

    event("start", 0, target="rds", label="rds-01", kind=kind, seconds=evidence.WINDOW_SECONDS[kind],
          metadata={"clock": {"synchronized": True}}, clock_epoch="test-boot")
    for i in range(end):
        order_id = str(uuid4())
        order_ids.append(order_id)
        event("attempt", i * evidence.SECOND, order_id=order_id)
        if i == missing:
            break
        outcome = "blocked" if i in blocked else "unknown" if i in unknown else "ack"
        event("result", i * evidence.SECOND + 5_000_000, order_id=order_id, outcome=outcome, stage="commit")
    if complete:
        event("end", end * evidence.SECOND, complete=True, reason="window_elapsed")
    path.write_text("\n".join(map(json.dumps, rows)) + "\n", encoding="utf-8")
    return order_ids


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.path = self.folder / "rds-01.jsonl"
        self.trigger = EPOCH + timedelta(seconds=62)
        self.transition = EPOCH + timedelta(seconds=77)

    def test_baseline(self):
        ids = fixture(self.path, kind="baseline", end=60)
        log = evidence.load_log(self.path)
        report = evidence.reconcile_report(evidence.summarize(log), log, set(ids))
        self.assertTrue(report["protocol_eligible"])
        self.assertEqual(report["reconciliation_counts"], {"ack:present": 60})

    def test_short_cleanup_marker_is_incomplete(self):
        fixture(self.path, end=120)
        log = evidence.load_log(self.path)
        self.assertFalse(log.complete)
        self.assertIn("incomplete_window", evidence.summarize(log, self.trigger)["protocol_issues"])

    def test_missing_and_truncated_events_are_ambiguous(self):
        ids = fixture(self.path, missing=80, end=81, complete=False)
        with self.path.open("a", encoding="utf-8") as file:
            file.write('{"event":"res')
        log = evidence.load_log(self.path)
        report = evidence.reconcile_report(evidence.summarize(log, self.trigger), log, None)
        self.assertEqual(report["missing_result_ids"], [ids[-1]])
        self.assertEqual(report["reconciliation"][-1]["client"], "unknown")
        self.assertEqual(report["reconciliation"][-1]["database"], "unknown")
        self.assertIsNone(report["unexpected_ids"])
        self.assertFalse(report["complete"])

    def test_failover_keeps_first_recovery_and_later_gap(self):
        blocked = set(range(65, 75)) | set(range(95, 118))
        ids = fixture(self.path, blocked=blocked, unknown={75})
        log = evidence.load_log(self.path)
        actual = {order_id for i, order_id in enumerate(ids) if i not in blocked}
        report = evidence.reconcile_report(evidence.summarize(log, self.trigger, True, self.transition), log, actual)
        self.assertTrue(report["protocol_eligible"])
        self.assertEqual(report["observed_ack_gap_s"], 12)
        self.assertEqual(report["max_completed_ack_gap_crossing_or_after_trigger_s"], 24)
        self.assertEqual(report["reconciliation_counts"]["unknown:present"], 1)

    def test_recurring_outage_is_censored(self):
        fixture(self.path, blocked=set(range(65, 75)) | set(range(398, 420)))
        report = evidence.summarize(evidence.load_log(self.path), self.trigger, True, self.transition)
        self.assertTrue(report["complete"])
        self.assertGreater(report["unrecovered_lower_bound_s"], 22)
        self.assertIn("insufficient_stable_ack_after_transition", report["protocol_issues"])

    def test_no_non_ack_is_not_zero_outage(self):
        ids = fixture(self.path)
        log = evidence.load_log(self.path)
        report = evidence.reconcile_report(evidence.summarize(log, self.trigger, True, self.transition), log, set(ids))
        self.assertIsNone(report["observed_ack_gap_s"])
        self.assertEqual(report["max_completed_ack_gap_crossing_or_after_trigger_s"], 1)
        self.assertTrue(report["protocol_eligible"])

    def test_no_non_ack_still_needs_coverage_after_aws_transition(self):
        fixture(self.path)
        log = evidence.load_log(self.path)
        transition = EPOCH + timedelta(seconds=410)
        report = evidence.summarize(log, self.trigger, True, transition)
        self.assertIn("insufficient_stable_ack_after_transition", report["protocol_issues"])
        self.assertLess(report["post_recovery_stable_ack_s"], 10)

    def test_verified_divergences_fail_the_gate(self):
        ids = fixture(self.path)
        log = evidence.load_log(self.path)
        unexpected = str(uuid4())
        actual = set(ids[1:]) | {unexpected}
        report = evidence.reconcile_report(evidence.summarize(log, self.trigger, True, self.transition), log, actual)
        self.assertEqual(report["ack_missing_ids"], ids[:1])
        self.assertEqual(report["unexpected_ids"], [unexpected])
        self.assertFalse(report["protocol_eligible"])

    def test_mismatched_binding_is_rejected(self):
        fixture(self.path)
        args = SimpleNamespace(target="rds", label="rds-01")
        with self.assertRaisesRegex(evidence.EvidenceError, "database binding"):
            lab.require_binding(evidence.load_log(self.path), args, CONFIG)

    def test_live_status_changes_with_ack_coverage_and_freshness(self):
        fixture(self.path, end=64, complete=False)
        args = SimpleNamespace(target="rds", label="rds-01", out=self.folder)
        for now, boot, expected in ((64, "test-boot", True), (61, "test-boot", False),
                                    (67, "test-boot", False), (64, "new-boot", False)):
            with self.subTest(now=now, boot=boot), patch.object(lab, "clock_epoch", return_value=boot), patch.object(
                lab.time, "monotonic_ns", return_value=now * evidence.SECOND
            ):
                with redirect_stdout(StringIO()) as output:
                    self.assertEqual(lab.status(args), 0)
                self.assertEqual(json.loads(output.getvalue())["ready_for_trigger"], expected)


class FakeConnection:
    def __init__(self, persisted):
        self.closed = False
        self.pending = None
        self.persisted = persisted

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def execute(self, _, values):
        self.pending = values[0]

    def commit(self):
        self.persisted.add(str(self.pending))
        self.pending = None

    def close(self):
        self.closed = True


class ProbeTests(unittest.TestCase):
    def run_offline(self, out, kind, interrupt=False):
        args = SimpleNamespace(target="rds", label="rds-01", out=out, kind=kind)
        persisted = set()
        mono = 0

        def sleep(seconds):
            nonlocal mono
            if interrupt:
                raise lab.Interrupted
            mono += round(seconds * evidence.SECOND)

        with patch.object(lab, "connect", side_effect=lambda *a, **kw: FakeConnection(persisted)) as connect:
            with patch.object(lab, "check_writer"), patch.object(lab, "describe", return_value={"clock": {"synchronized": True}}):
                with patch.object(lab, "driver", return_value=SimpleNamespace(Error=RuntimeError)):
                    with patch.object(lab.time, "monotonic_ns", side_effect=lambda: mono):
                        with patch.object(lab.time, "sleep", side_effect=sleep):
                            with patch.object(lab, "utc_now", side_effect=lambda: timestamp(mono)), patch.object(
                                lab, "clock_epoch", return_value="test-boot"
                            ):
                                result = lab.run_probe(args, CONFIG)
        return result, evidence.load_log(lab.log_path(args)), persisted, connect.call_count

    def test_baseline_reuses_connection_and_stops_at_window(self):
        with tempfile.TemporaryDirectory() as folder:
            status, log, persisted, calls = self.run_offline(Path(folder), "baseline")
        self.assertEqual(status, 0)
        self.assertTrue(log.complete)
        self.assertEqual(len(persisted), 60)
        self.assertEqual(calls, 2)

    def test_interruption_does_not_mark_window_complete(self):
        with tempfile.TemporaryDirectory() as folder:
            status, log, _, _ = self.run_offline(Path(folder), "baseline", interrupt=True)
        self.assertEqual(status, 3)
        self.assertFalse(log.complete)
        self.assertEqual(log.end["reason"], "interrupted")

    def test_demo_loses_response_after_commit(self):
        with tempfile.TemporaryDirectory() as folder:
            status, log, persisted, _ = self.run_offline(Path(folder), "demo")
        report = evidence.reconcile_report(evidence.summarize(log), log, persisted)
        self.assertEqual(status, 0)
        self.assertFalse(report["protocol_eligible"])
        self.assertEqual(report["protocol_issues"], [])
        self.assertTrue(report["simulated_timeout_delivered"])
        self.assertEqual(report["reconciliation_counts"], {"unknown:present": 1})


if __name__ == "__main__":
    unittest.main()
