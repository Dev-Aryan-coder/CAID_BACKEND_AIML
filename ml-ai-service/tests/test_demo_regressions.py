"""Regression tests for problems found in the demo review (24 Dec 2026)."""
import asyncio
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import groq_orchestrator as orch
from app.falsifiers import recompute_deterministic_risk, run_plain_code_falsifiers
from app.models import EventMetrics, InvestigateRequest, NormalizedEventInput

KEY_NAMES = ("GROQ_API_KEY", "AI_ROUTER_API_KEY", "AI_INVESTIGATOR_API_KEY", "AI_CHALLENGER_API_KEY",
             "AI_GUARD_API_KEY", "AI_FALLBACK_API_KEY")
# The hero attack gains admin rights BEFORE running code, which is not the textbook order.
HERO_ORDER = ["initial_access", "privilege_escalation", "execution", "lateral_movement", "exfiltration"]


def make_request(prefix="EVT", stages=HERO_ORDER, same_time=False):
    events = [
        NormalizedEventInput(
            event_id=f"{prefix}-{i}", timestamp=f"2026-12-20T09:{0 if same_time else i * 5:02d}:00Z",
            source_system="identity", raw_actor="john.doe", resolved_entity_id="ENT-EMP-042",
            target_asset_id="AST-1", action=stage, outcome="success", kill_chain_stage=stage, rule_score=0.8,
            metrics=EventMetrics(rows_read=5000 if stage == "exfiltration" else 0),
        )
        for i, stage in enumerate(stages)
    ]
    req = InvestigateRequest(incident_id="CT-1", title="t", primary_entity_id="ENT-EMP-042", risk_score=0,
                             severity="HIGH", stages=list(stages), events=events)
    return req.model_copy(update={"risk_score": recompute_deterministic_risk(req)})


def order_check(req, claimed):
    ids = [e.event_id for e in req.events]
    audit, report = run_plain_code_falsifiers(req, {"cited_event_ids": ids},
                                              {"cited_event_ids": ids, "stage_sequence": claimed})
    return audit.checks[1], report["stage_sequence"]


class TemporalFalsifier(unittest.TestCase):
    def test_true_order_passes_even_if_not_textbook(self):
        self.assertTrue(order_check(make_request(), HERO_ORDER)[0].passed)

    def test_textbook_order_fails_when_events_disagree(self):
        wrong = ["initial_access", "execution", "privilege_escalation", "lateral_movement", "exfiltration"]
        check, fixed = order_check(make_request(), wrong)
        self.assertFalse(check.passed)
        self.assertEqual(fixed, HERO_ORDER)

    def test_event_ids_and_loose_names_are_understood(self):
        self.assertTrue(order_check(make_request(), ["EVT-0", "Privilege Escalation", "EVT-2"])[0].passed)
        self.assertFalse(order_check(make_request(), ["EVT-2", "EVT-0"])[0].passed)

    def test_unknown_or_unsupported_stage_fails(self):
        self.assertFalse(order_check(make_request(), ["S1", "S2"])[0].passed)
        self.assertFalse(order_check(make_request(stages=HERO_ORDER[:2]), ["initial_access", "exfiltration"])[0].passed)

    def test_simultaneous_events_accept_either_order(self):
        req = make_request(stages=HERO_ORDER[:2], same_time=True)
        self.assertTrue(order_check(req, HERO_ORDER[:2])[0].passed)
        self.assertTrue(order_check(req, HERO_ORDER[:2][::-1])[0].passed)


class AnswerSource(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        for patcher in (
            mock.patch.object(orch, "HERO_CACHE_PATH", os.path.join(self.tmp.name, "cache.json")),
            mock.patch.dict(os.environ, {k: "" for k in KEY_NAMES}),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def investigate(self, req):
        return asyncio.run(orch.run_investigation(req))

    def save_answer_for(self, req):
        ids = [e.event_id for e in req.events]
        orch._save_hero_cache(orch._evidence_key(req, "teamwork"), {
            "models_used": ["some-model"], "hypothesis_json": {"hypothesis": "h", "cited_event_ids": ids},
            "final_report_json": {"executive_summary": "saved text", "cited_event_ids": ids, "stage_sequence": HERO_ORDER},
        })

    def test_saved_answer_for_same_evidence_is_labelled(self):
        self.save_answer_for(make_request())
        res = self.investigate(make_request())
        self.assertEqual(res.answer_source, "cached")
        self.assertTrue(res.used_fallback)
        self.assertEqual(res.router_json["answer_source"], "cached")
        self.assertEqual(res.final_report_json["executive_summary"], "saved text")
        self.assertTrue(res.falsifier_results_json.overall_passed)

    def test_saved_answer_is_not_reused_for_other_events(self):
        self.save_answer_for(make_request(prefix="OLD"))
        res = self.investigate(make_request(prefix="NEW"))
        self.assertEqual(res.answer_source, "template")
        self.assertNotIn("OLD-", res.model_dump_json())
        self.assertTrue(res.falsifier_results_json.overall_passed)
        self.assertEqual(res.challenger_notes_json["challenge_verdict"], "NOT_RUN")

    def test_slow_ai_falls_back_instead_of_timing_out(self):
        async def never_answers(*_args, **_kwargs):
            await asyncio.sleep(60)

        with mock.patch.dict(os.environ, {"GROQ_API_KEY": "test"}), \
                mock.patch.object(orch, "_call_groq_json", never_answers), \
                mock.patch.object(orch, "AI_DEADLINE_SECONDS", 0.1):
            res = asyncio.run(orch.investigate_with_deadline(make_request()))
        self.assertEqual(res.answer_source, "template")

    def test_cache_stays_small(self):
        for i in range(orch.MAX_CACHED_ANSWERS + 5):
            orch._save_hero_cache(f"k{i}", {})
        self.assertEqual(len(orch._load_hero_cache()), orch.MAX_CACHED_ANSWERS)


if __name__ == "__main__":
    unittest.main()
