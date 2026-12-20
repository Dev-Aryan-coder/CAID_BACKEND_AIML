from datetime import datetime
from typing import Any, Dict, List, Tuple

from .models import (
    FalsifierAudit,
    FalsifierCheckResult,
    InvestigateRequest,
    NormalizedEventInput,
)

STAGE_ORDER = {
    "initial_access": 1,
    "execution": 2,
    "privilege_escalation": 3,
    "lateral_movement": 4,
    "exfiltration": 5,
}


def _parse_ts(ts: str) -> float:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except Exception:
        return 0.0


def recompute_deterministic_risk(req: InvestigateRequest) -> int:
    """Independently recompute blueprint Section 7.3 risk score from raw event metrics."""
    if not req.events:
        return 0

    mean_severity = sum(max(ev.rule_score, ev.ml_anomaly_score) for ev in req.events) / len(req.events)
    blast_factor = 1.0 if req.blast_radius_hops <= 1 else (0.7 if req.blast_radius_hops == 2 else 0.3)

    ordered_events = sorted(req.events, key=lambda e: _parse_ts(e.timestamp))
    stage_nums = [STAGE_ORDER.get(e.kill_chain_stage, 0) for e in ordered_events if STAGE_ORDER.get(e.kill_chain_stage, 0) > 0]
    transitions = 0
    if stage_nums:
        prev = stage_nums[0]
        for s in stage_nums[1:]:
            if s > prev:
                transitions += 1
                prev = s
    stage_progression = min(1.0, transitions / 4.0)
    max_ml = max((ev.ml_anomaly_score for ev in req.events), default=0.0)
    vis_penalty = max(0.6, min(1.0, req.visibility_score))

    raw_score = (mean_severity * 30.0 + blast_factor * 25.0 + stage_progression * 30.0 + max_ml * 15.0) * vis_penalty
    return int(max(0, min(100, round(raw_score))))


def run_plain_code_falsifiers(
    req: InvestigateRequest,
    hypothesis_json: Dict[str, Any],
    final_report_json: Dict[str, Any],
) -> Tuple[FalsifierAudit, Dict[str, Any]]:
    """
    4 Plain-Code Deterministic Falsifiers (Blueprint Section 8.3):
      1. Citation Existence & Ownership
      2. Temporal Causality Check
      3. Claim-vs-Evidence Gate
      4. Risk Score Re-computation
    """
    events_by_id: Dict[str, NormalizedEventInput] = {ev.event_id: ev for ev in req.events}
    checks: List[FalsifierCheckResult] = []
    downgraded_claims: List[str] = []
    report = dict(final_report_json)

    # 1. Citation Existence & Ownership
    cited_ids: List[str] = []
    for src in (hypothesis_json.get("cited_event_ids") or [], report.get("cited_event_ids") or []):
        for eid in src:
            if eid not in cited_ids:
                cited_ids.append(eid)

    invalid_ids = [eid for eid in cited_ids if eid not in events_by_id]
    if not cited_ids:
        checks.append(
            FalsifierCheckResult(
                check_name="1. Citation Existence & Ownership",
                passed=False,
                detail="AI output cited zero event IDs; auto-populated verified cluster event IDs.",
                override_applied="Attached verified cluster event IDs",
            )
        )
        report["cited_event_ids"] = list(events_by_id.keys())
    elif invalid_ids:
        valid_ids = [eid for eid in cited_ids if eid in events_by_id]
        report["cited_event_ids"] = valid_ids or list(events_by_id.keys())
        checks.append(
            FalsifierCheckResult(
                check_name="1. Citation Existence & Ownership",
                passed=False,
                detail=f"Rejected fabricated/out-of-cluster event IDs: {invalid_ids}",
                override_applied=f"Stripped {len(invalid_ids)} invalid ID(s)",
            )
        )
    else:
        checks.append(
            FalsifierCheckResult(
                check_name="1. Citation Existence & Ownership",
                passed=True,
                detail=f"PASS ({len(cited_ids)}/{len(cited_ids)} cited IDs verified in cluster {req.primary_entity_id})",
            )
        )

    # 2. Temporal Causality Check
    claimed_timeline = report.get("stage_sequence") or []
    ordered_events = sorted(req.events, key=lambda e: _parse_ts(e.timestamp))
    actual_stages_in_order = []
    for ev in ordered_events:
        if ev.kill_chain_stage in STAGE_ORDER and ev.kill_chain_stage not in actual_stages_in_order:
            actual_stages_in_order.append(ev.kill_chain_stage)

    if claimed_timeline:
        claimed_ranks = [STAGE_ORDER.get(s, 0) for s in claimed_timeline if s in STAGE_ORDER]
        is_monotonic = all(claimed_ranks[i] <= claimed_ranks[i + 1] for i in range(len(claimed_ranks) - 1))
        if not is_monotonic:
            report["stage_sequence"] = actual_stages_in_order
            checks.append(
                FalsifierCheckResult(
                    check_name="2. Temporal Causality Check",
                    passed=False,
                    detail=f"AI claimed out-of-order stages {claimed_timeline}; enforced chronological order {actual_stages_in_order}.",
                    override_applied="Restored chronological stage order",
                )
            )
        else:
            checks.append(
                FalsifierCheckResult(
                    check_name="2. Temporal Causality Check",
                    passed=True,
                    detail=f"PASS (chronological order verified: {' -> '.join(claimed_timeline)})",
                )
            )
    else:
        report["stage_sequence"] = actual_stages_in_order
        checks.append(
            FalsifierCheckResult(
                check_name="2. Temporal Causality Check",
                passed=True,
                detail=f"PASS (verified event timeline: {' -> '.join(actual_stages_in_order)})",
            )
        )

    # 3. Claim-vs-Evidence Gate (Exfiltration / Bulk Read check)
    summary_text = (
        str(report.get("executive_summary", "")) + " " + str(hypothesis_json.get("hypothesis", ""))
    ).lower()
    claims_exfil = any(
        phrase in summary_text
        for phrase in ("data exfiltration confirmed", "confirmed exfiltration", "data was exfiltrated", "exfiltrated sensitive")
    )
    has_exfil_evidence = any(
        (ev.source_system == "network" and ev.metrics.bytes_out >= 10_000_000)
        or (ev.source_system == "database" and ev.metrics.rows_read >= 1000)
        or (ev.kill_chain_stage == "exfiltration" and (ev.metrics.bytes_out > 0 or ev.metrics.rows_read > 0))
        for ev in req.events
    )

    if claims_exfil and not has_exfil_evidence:
        downgrade_note = "Downgraded 'Data Exfiltration Confirmed' -> 'Suspected Data Staging (no outbound egress/bulk-read telemetry)'"
        downgraded_claims.append(downgrade_note)
        report["exfiltration_status"] = "Suspected / Unconfirmed"
        report["executive_summary"] = (
            str(report.get("executive_summary", ""))
            + " [FALSIFIER OVERRIDE: No network egress >=10MB or DB bulk-read >=1000 rows observed; exfiltration status downgraded to Suspected / Unconfirmed.]"
        )
        checks.append(
            FalsifierCheckResult(
                check_name="3. Claim-vs-Evidence Gate",
                passed=False,
                detail="FAIL -> AI claimed confirmed exfiltration without supporting network egress or bulk DB read event.",
                override_applied=downgrade_note,
            )
        )
    else:
        status_label = "Confirmed with telemetry" if has_exfil_evidence else "No unsupported exfiltration claim"
        checks.append(
            FalsifierCheckResult(
                check_name="3. Claim-vs-Evidence Gate",
                passed=True,
                detail=f"PASS ({status_label})",
            )
        )

    # 4. Risk Score Re-computation
    recomputed = recompute_deterministic_risk(req)
    ai_risk = report.get("reported_risk_score")
    if ai_risk is not None and abs(int(ai_risk) - recomputed) > 10:
        report["reported_risk_score"] = recomputed
        checks.append(
            FalsifierCheckResult(
                check_name="4. Risk Score Re-computation",
                passed=False,
                detail=f"AI reported risk={ai_risk}, deterministic formula={recomputed}. Overrode with deterministic score.",
                override_applied=f"Risk overridden to {recomputed}/100",
            )
        )
    else:
        report["reported_risk_score"] = req.risk_score if req.risk_score > 0 else recomputed
        checks.append(
            FalsifierCheckResult(
                check_name="4. Risk Score Re-computation",
                passed=True,
                detail=f"PASS (deterministic={req.risk_score}/100, independent_check={recomputed}/100)",
            )
        )

    audit = FalsifierAudit(
        overall_passed=all(c.passed for c in checks),
        checks=checks,
        recomputed_risk_score=recomputed,
        downgraded_claims=downgraded_claims,
    )
    return audit, report
