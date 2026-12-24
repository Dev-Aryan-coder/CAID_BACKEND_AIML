from datetime import datetime
from typing import Any, Dict, List, Tuple

from .claims import check_text, claims_theft, clean, has_theft_evidence, split_sentences
from .models import (
    ClaimCheck,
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


def _normalize_claimed_stages(
    claimed: List[Any], events_by_id: Dict[str, NormalizedEventInput]
) -> Tuple[List[str], List[str]]:
    """Turn the AI's entries (stage names or event IDs) into stage names, keeping first mentions only."""
    stages: List[str] = []
    unknown: List[str] = []
    for item in claimed:
        text = str(item).strip()
        stage = text.lower().replace("-", "_").replace(" ", "_")
        if text in events_by_id:
            stage = events_by_id[text].kill_chain_stage
        if stage not in STAGE_ORDER:
            unknown.append(text)
        elif stage not in stages:
            stages.append(stage)
    return stages, unknown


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
    Plain-code deterministic Falsifiers (Blueprint Section 8.3, plus the claim-by-claim check):
      1. Citation Existence & Ownership
      2. Temporal Causality Check
      3. Claim-vs-Evidence Gate
      4. Risk Score Re-computation
      5. Claim-by-Claim Check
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

    # 2. Temporal Causality Check: compare the claimed order with the real event times.
    #    Attackers do not always follow the textbook stage order, so that order is not used here.
    claimed_timeline = report.get("stage_sequence") or []
    first_seen: Dict[str, float] = {}
    for ev in sorted(req.events, key=lambda e: _parse_ts(e.timestamp)):
        if ev.kill_chain_stage in STAGE_ORDER:
            first_seen.setdefault(ev.kill_chain_stage, _parse_ts(ev.timestamp))
    actual_stages_in_order = list(first_seen)

    if claimed_timeline:
        claimed, unknown = _normalize_claimed_stages(claimed_timeline, events_by_id)
        not_in_evidence = unknown + [s for s in claimed if s not in first_seen]
        times = [first_seen[s] for s in claimed if s in first_seen]
        in_order = all(a <= b for a, b in zip(times, times[1:]))
        if not_in_evidence or not in_order:
            problem = (
                f"AI claimed stages with no supporting event: {not_in_evidence}"
                if not_in_evidence
                else f"AI claimed the order {' -> '.join(claimed)}, which contradicts the event times"
            )
            report["stage_sequence"] = actual_stages_in_order
            checks.append(
                FalsifierCheckResult(
                    check_name="2. Temporal Causality Check",
                    passed=False,
                    detail=f"{problem}. Event times show: {' -> '.join(actual_stages_in_order)}.",
                    override_applied="Restored the order shown by the event times",
                )
            )
        else:
            report["stage_sequence"] = claimed
            checks.append(
                FalsifierCheckResult(
                    check_name="2. Temporal Causality Check",
                    passed=True,
                    detail=f"PASS (order matches the event times: {' -> '.join(claimed)})",
                )
            )
    else:
        report["stage_sequence"] = actual_stages_in_order
        checks.append(
            FalsifierCheckResult(
                check_name="2. Temporal Causality Check",
                passed=True,
                detail=f"PASS (no order claimed; event times show: {' -> '.join(actual_stages_in_order)})",
            )
        )

    # 3. Claim-vs-Evidence Gate (Exfiltration / Bulk Read check)
    ai_text = [report.get("executive_summary", ""), hypothesis_json.get("hypothesis", "")]
    claims_exfil = any(claims_theft(s) for text in ai_text for s in split_sentences(clean(text)))
    has_exfil_evidence = has_theft_evidence(req.events)
    stated = str(report.get("exfiltration_status", "")).strip().lower()
    if stated.startswith("confirmed") or hypothesis_json.get("exfiltration_confirmed") is True:
        claims_exfil = True

    if claims_exfil and not has_exfil_evidence:
        downgrade_note = "Downgraded 'Data Exfiltration Confirmed' -> 'Suspected Data Staging (no outbound egress/bulk-read telemetry)'"
        downgraded_claims.append(downgrade_note)
        report["exfiltration_status"] = "Suspected / Unconfirmed"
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

    # 5. Claim-by-Claim Check: every sentence of the report and hypothesis against the events
    claims = [
        ClaimCheck(**c)
        for text, source in ((ai_text[0], "summary"), (ai_text[1], "hypothesis"))
        for c in check_text(text, req, source)
    ]
    unsupported = [c for c in claims if not c.supported]
    if unsupported:
        kept = " ".join(c.text for c in claims if c.source == "summary" and c.supported)
        report["executive_summary"] = kept or "No sentence of the AI summary could be confirmed by the evidence."
        checks.append(
            FalsifierCheckResult(
                check_name="5. Claim-by-Claim Check",
                passed=False,
                detail=f"{len(unsupported)} of {len(claims)} sentences not supported: "
                + "; ".join(dict.fromkeys(p for c in unsupported for p in c.problems)),
                override_applied="Removed unsupported sentences from the summary",
            )
        )
    else:
        checks.append(
            FalsifierCheckResult(
                check_name="5. Claim-by-Claim Check",
                passed=True,
                detail=f"PASS ({len(claims)} sentences checked against the evidence)",
            )
        )

    audit = FalsifierAudit(
        overall_passed=all(c.passed for c in checks),
        checks=checks,
        recomputed_risk_score=recomputed,
        downgraded_claims=downgraded_claims,
        claims=claims,
    )
    return audit, report
