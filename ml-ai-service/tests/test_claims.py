"""Every AI sentence must match the evidence."""
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.claims import check_text
from app.models import EventMetrics, InvestigateRequest, NormalizedEventInput

EVENTS = [NormalizedEventInput(
    event_id="EVT-7", timestamp="2026-12-20T09:30:00Z", source_system="network", raw_actor="CORP\\jdoe",
    resolved_entity_id="ENT-EMP-042", source_ip="10.1.2.3", target_asset_id="AST-SRV-APP-02", action="HttpsTraffic",
    outcome="success", kill_chain_stage="execution", mitre_technique="T1059.001", metrics=EventMetrics(bytes_out=68_500_000))]
REQUEST = InvestigateRequest(incident_id="C", title="t", primary_entity_id="ENT-EMP-042", risk_score=50, severity="HIGH", events=EVENTS)


class Claims(unittest.TestCase):
    def supported(self, text):
        return all(c["supported"] for c in check_text(text, REQUEST, "summary"))

    def test_true_details_pass(self):
        for text in ("ENT-EMP-042 was active on AST-SRV-APP-02 (EVT-7).", "User CORP\\jdoe sent 68.5 MB at 09:30 from 10.1.2.3.",
                     "Technique T1059 was seen (EVT\u20117).", "No lateral movement was observed."):
            self.assertTrue(self.supported(text), text)

    def test_invented_details_fail(self):
        for text in ("See EVT-8.", "User CORP\\bob sent it.", "It came from 10.1.2.4.", "It sent 900 MB.", "It ran at 09:31.",
                     "Technique T1003 was seen.", "The attacker moved laterally.", "Files were encrypted; this is ransomware."):
            self.assertFalse(self.supported(text), text)

    def test_only_the_wrong_sentence_is_flagged(self):
        claims = check_text("Traffic left AST-SRV-APP-02. The source was 8.8.8.8.", REQUEST, "summary")
        self.assertEqual([c["supported"] for c in claims], [True, False])


if __name__ == "__main__":
    unittest.main()
