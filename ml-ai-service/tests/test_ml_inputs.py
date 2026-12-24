"""The ML model must judge behaviour on its own, without help from the rules."""
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.ml_scorer import ANOMALY_CUTOFF, IsolationForestScorer
from app.models import EventMetrics, NormalizedEventInput


def event(rows=0, sent=0, **extra):
    fields = dict(event_id="E", timestamp="2026-12-21T10:15:00Z", source_system="database", raw_actor="a",
                  resolved_entity_id="a", target_asset_id="DB", action="Select", outcome="success",
                  kill_chain_stage="benign", metrics=EventMetrics(rows_read=rows, bytes_out=sent))
    return NormalizedEventInput(**{**fields, **extra})


class MlInputs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scorer = IsolationForestScorer()

    def score(self, ev):
        return self.scorer.score_batch([ev])[0]

    def test_rule_results_do_not_change_the_score(self):
        plain = self.score(event(rows=30))
        flagged = self.score(event(rows=30, rule_score=0.92, kill_chain_stage="exfiltration", mitre_technique="T1048"))
        self.assertEqual(plain.ml_anomaly_score, flagged.ml_anomaly_score)

    def test_missing_counts_are_neutral(self):
        res = self.score(event())
        self.assertEqual((res.features["log1p_bytes_out_z"], res.features["log1p_rows_read_z"]), (0.0, 0.0))
        self.assertFalse(res.is_anomaly)

    def test_users_are_compared_with_themselves(self):
        light = self.score(event(rows=3000, rows_mean=2.5, rows_std=0.6)).features["log1p_rows_read_z"]
        heavy = self.score(event(rows=3000, rows_mean=8.0, rows_std=0.6)).features["log1p_rows_read_z"]
        self.assertGreater(light, 5)
        self.assertLess(abs(heavy), 0.5)

    def test_stolen_account_pattern_is_unusual(self):
        res = self.score(event(rows=4000, rows_mean=3.0, rows_std=0.7, timestamp="2026-12-21T02:00:00Z",
                               is_new_source_ip_for_entity=1, is_new_target_asset=1, distinct_hosts_touched_1h=4))
        self.assertGreaterEqual(res.ml_anomaly_score, ANOMALY_CUTOFF)


if __name__ == "__main__":
    unittest.main()
