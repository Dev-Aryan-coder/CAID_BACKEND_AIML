import asyncio
import sys
import os
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.ml_scorer import IsolationForestScorer
from app.models import EventMetrics, InvestigateRequest, NormalizedEventInput
from app.falsifiers import run_plain_code_falsifiers
from app.groq_orchestrator import run_investigation


class TestMLAndFalsifiers(unittest.TestCase):
    def test_isolation_forest_scores_anomaly_higher_than_normal(self):
        scorer = IsolationForestScorer()
        normal = NormalizedEventInput(
            event_id="EVT-N1",
            timestamp="2026-12-20T13:15:00Z",
            source_system="identity",
            raw_actor="john.doe",
            resolved_entity_id="ENT-EMP-042",
            source_ip="10.10.1.5",
            target_asset_id="AST-IDP-OKTA",
            action="UserLogin",
            outcome="success",
            kill_chain_stage="benign",
            metrics=EventMetrics(bytes_out=1200, rows_read=10, failed_streak=0),
            is_new_source_ip_for_entity=0,
            is_new_target_asset=0,
            failed_logins_last_15m=0,
            distinct_hosts_touched_1h=1,
        )
        anomalous = NormalizedEventInput(
            event_id="EVT-A1",
            timestamp="2026-12-20T03:15:00Z",
            source_system="database",
            raw_actor="db_svc_jdoe",
            resolved_entity_id="ENT-EMP-042",
            source_ip="185.220.101.14",
            target_asset_id="AST-DB-CUST-01",
            action="BulkSelectExport",
            outcome="success",
            kill_chain_stage="exfiltration",
            metrics=EventMetrics(bytes_out=55_000_000, rows_read=50000, failed_streak=8),
            is_new_source_ip_for_entity=1,
            is_new_target_asset=1,
            failed_logins_last_15m=8,
            distinct_hosts_touched_1h=7,
        )
        res = scorer.score_batch([normal, anomalous])
        self.assertEqual(len(res), 2)
        self.assertGreater(res[1].ml_anomaly_score, res[0].ml_anomaly_score)
        self.assertGreaterEqual(res[1].ml_anomaly_score, 0.65)

    def test_falsifiers_catch_fabricated_id_wrong_order_and_unsupported_exfil(self):
        ev1 = NormalizedEventInput(
            event_id="EVT-410",
            timestamp="2026-12-20T09:10:00Z",
            source_system="identity",
            raw_actor="john.doe",
            resolved_entity_id="ENT-EMP-042",
            source_ip="185.220.101.14",
            target_asset_id="AST-IDP-OKTA",
            action="ConsoleLogin",
            outcome="success",
            kill_chain_stage="initial_access",
            mitre_technique="T1078",
            rule_score=0.75,
            ml_anomaly_score=0.82,
        )
        ev2 = NormalizedEventInput(
            event_id="EVT-412",
            timestamp="2026-12-20T09:15:00Z",
            source_system="cloud_iam",
            raw_actor="john-admin",
            resolved_entity_id="ENT-EMP-042",
            source_ip="185.220.101.14",
            target_asset_id="AST-AWS-PROD-IAM",
            action="AttachUserPolicy",
            outcome="success",
            kill_chain_stage="privilege_escalation",
            mitre_technique="T1098",
            rule_score=0.85,
            ml_anomaly_score=0.84,
        )
        req = InvestigateRequest(
            incident_id="CT-TEST",
            title="Test Incident",
            primary_entity_id="ENT-EMP-042",
            risk_score=78,
            severity="HIGH",
            blast_radius_hops=1,
            visibility_score=1.0,
            stages=["initial_access", "privilege_escalation"],
            events=[ev1, ev2],
        )
        hyp = {
            "hypothesis": "Data exfiltration confirmed.",
            "cited_event_ids": ["EVT-410", "EVT-FAKE-999"],
        }
        rep = {
            "executive_summary": "Data exfiltration confirmed from prod DB.",
            "cited_event_ids": ["EVT-410", "EVT-FAKE-999"],
            "stage_sequence": ["privilege_escalation", "initial_access"],
            "reported_risk_score": 99,
        }
        audit, fixed = run_plain_code_falsifiers(req, hyp, rep)
        self.assertFalse(audit.overall_passed)
        self.assertEqual(len(audit.checks), 4)
        self.assertNotIn("EVT-FAKE-999", fixed["cited_event_ids"])
        self.assertEqual(fixed["stage_sequence"], ["initial_access", "privilege_escalation"])
        self.assertEqual(fixed["exfiltration_status"], "Suspected / Unconfirmed")
        self.assertGreater(len(audit.downgraded_claims), 0)

    def test_orchestrator_fallback_works_offline(self):
        ev = NormalizedEventInput(
            event_id="EVT-1",
            timestamp="2026-12-20T09:10:00Z",
            source_system="identity",
            raw_actor="john.doe",
            resolved_entity_id="ENT-EMP-042",
            source_ip="185.220.101.14",
            target_asset_id="AST-IDP-OKTA",
            action="ConsoleLogin",
            outcome="success",
            kill_chain_stage="initial_access",
            mitre_technique="T1078",
            rule_score=0.75,
            ml_anomaly_score=0.80,
        )
        req = InvestigateRequest(
            incident_id="CT-OFFLINE",
            title="Offline Fallback Test",
            primary_entity_id="ENT-EMP-042",
            risk_score=65,
            severity="MEDIUM",
            blast_radius_hops=2,
            visibility_score=0.8,
            missing_sources=["database"],
            stages=["initial_access"],
            events=[ev],
        )
        res = asyncio.run(run_investigation(req))
        self.assertEqual(res.incident_id, "CT-OFFLINE")
        self.assertTrue(res.used_fallback)
        self.assertTrue(len(res.recommended_actions) >= 1)
        self.assertIn("Visibility capped at 80%", res.template_fallback_text)


if __name__ == "__main__":
    unittest.main()
