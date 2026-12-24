import os

# Must be set before numpy loads. Our model does not use these threads, and each one reserves memory.
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")

from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

load_dotenv(os.path.join(os.path.dirname(__file__), "..", "..", ".env"))

from .falsifiers import run_plain_code_falsifiers
from .groq_orchestrator import investigate_with_deadline
from .ml_scorer import IsolationForestScorer
from .models import (
    InvestigateRequest,
    InvestigateResponse,
    ScoreRequest,
    ScoreResponse,
)

app = FastAPI(
    title="CAID (Cyber AI Defence) — ML & Groq Investigation Service",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

scorer = IsolationForestScorer()


@app.get("/health")
def health():
    groq_ok = any(
        os.getenv(k, "").strip()
        for k in (
            "GROQ_API_KEY",
            "AI_ROUTER_API_KEY",
            "AI_INVESTIGATOR_API_KEY",
            "AI_CHALLENGER_API_KEY",
            "AI_FALLBACK_API_KEY",
        )
    )
    return {
        "status": "ok",
        "service": "ml-ai-service",
        "groq_configured": groq_ok,
        "iforest_ready": True,
        "hero_cache_present": os.path.exists(
            os.path.join(os.path.dirname(__file__), "hero_cache.json")
        ),
    }


@app.post("/ml/score", response_model=ScoreResponse)
def score_events(req: ScoreRequest):
    # Set only while simulator/train_baseline.py collects normal events.
    record_to = os.getenv("CAID_RECORD_EVENTS")
    if record_to:
        with open(record_to, "a", encoding="utf-8") as f:
            f.writelines(ev.model_dump_json() + "\n" for ev in req.events)
    return ScoreResponse(scores=scorer.score_batch(req.events))


@app.post("/ai/investigate", response_model=InvestigateResponse)
async def investigate_incident(req: InvestigateRequest):
    return await investigate_with_deadline(req)


@app.post("/ai/test-falsifier")
def test_falsifier_catch(req: InvestigateRequest):
    """Demonstrates the 4 Plain-Code Falsifiers catching an unsupported exfiltration claim."""
    bogus_hypothesis = {
        "hypothesis": "Data exfiltration confirmed via stolen credentials.",
        "cited_event_ids": [ev.event_id for ev in req.events] + ["EVT-FABRICATED-999"],
    }
    bogus_report = {
        "executive_summary": f"The incident involves {req.primary_entity_id}. The account ghost.admin signed in from "
        "203.0.113.250. It read 9,000,000 rows at 04:44.",
        "cited_event_ids": [ev.event_id for ev in req.events] + ["EVT-FABRICATED-999"],
        "stage_sequence": ["exfiltration", "initial_access"],
        "reported_risk_score": 99,
    }
    audit, fixed_report = run_plain_code_falsifiers(req, bogus_hypothesis, bogus_report)
    return {"falsifier_audit": audit, "corrected_report": fixed_report}
