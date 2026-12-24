from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class EventMetrics(BaseModel):
    bytes_out: float = 0.0
    rows_read: float = 0.0
    failed_streak: int = 0


class NormalizedEventInput(BaseModel):
    event_id: str
    timestamp: str
    source_system: str
    raw_actor: str
    resolved_entity_id: str
    source_ip: Optional[str] = None
    source_host: Optional[str] = None
    target_asset_id: str
    action: str
    outcome: str
    kill_chain_stage: str
    mitre_technique: Optional[str] = None
    rule_score: float = 0.0
    ml_anomaly_score: float = 0.0
    metrics: EventMetrics = Field(default_factory=EventMetrics)
    # Behavioral context computed by normalizer/correlation pre-pass
    is_new_source_ip_for_entity: int = 0
    is_new_target_asset: int = 0
    failed_logins_last_15m: int = 0
    distinct_hosts_touched_1h: int = 1
    # The user's own usual volume, as mean and spread of log(1 + value). None = too little history.
    bytes_mean: Optional[float] = None
    bytes_std: Optional[float] = None
    rows_mean: Optional[float] = None
    rows_std: Optional[float] = None


class ScoreRequest(BaseModel):
    events: List[NormalizedEventInput]


class EventScoreResult(BaseModel):
    event_id: str
    ml_anomaly_score: float
    is_anomaly: bool
    top_contributors: List[str]
    features: Dict[str, float]


class ScoreResponse(BaseModel):
    scores: List[EventScoreResult]


class PitfallItem(BaseModel):
    pitfall_id: str
    pattern_signature: str
    entity_or_ip: Optional[str] = None
    reason: str


class InvestigateRequest(BaseModel):
    incident_id: str
    title: str
    primary_entity_id: str
    risk_score: int
    severity: str
    blast_radius_hops: int = 99
    visibility_score: float = 1.0
    missing_sources: List[str] = Field(default_factory=list)
    stages: List[str] = Field(default_factory=list)
    events: List[NormalizedEventInput]
    pitfalls: List[PitfallItem] = Field(default_factory=list)
    force_mode: Optional[str] = None  # "boost" | "teamwork" | None (auto)


class FalsifierCheckResult(BaseModel):
    check_name: str
    passed: bool
    detail: str
    override_applied: Optional[str] = None


class ClaimCheck(BaseModel):
    source: str  # "summary" | "hypothesis"
    text: str
    supported: bool
    problems: List[str] = Field(default_factory=list)
    event_ids: List[str] = Field(default_factory=list)


class FalsifierAudit(BaseModel):
    overall_passed: bool
    checks: List[FalsifierCheckResult]
    recomputed_risk_score: int
    downgraded_claims: List[str] = Field(default_factory=list)
    claims: List[ClaimCheck] = Field(default_factory=list)


class RecommendedActionItem(BaseModel):
    action_type: str
    target: str
    rationale: str


class InvestigateResponse(BaseModel):
    incident_id: str
    mode: str  # "boost" | "teamwork"
    used_fallback: bool
    answer_source: str = "live"  # "live" | "cached" | "template"
    models_used: List[str]
    router_json: Dict[str, Any]
    hypothesis_json: Dict[str, Any]
    attck_map_json: Dict[str, Any]
    impact_resp_json: Dict[str, Any]
    challenger_notes_json: Dict[str, Any]
    falsifier_results_json: FalsifierAudit
    final_report_json: Dict[str, Any]
    recommended_actions: List[RecommendedActionItem]
    template_fallback_text: str
