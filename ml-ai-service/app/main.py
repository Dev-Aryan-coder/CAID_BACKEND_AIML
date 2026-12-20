import os
from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

load_dotenv(os.path.join(os.path.dirname(__file__), "..", "..", ".env"))

from .falsifiers import run_plain_code_falsifiers
from .groq_orchestrator import run_investigation
from .ml_scorer import IsolationForestScorer
from .models import (
    InvestigateRequest,
    InvestigateResponse,
    ScoreRequest,
    ScoreResponse,
)

app = FastAPI(
    title="CyberTrace AI — ML & Groq Investigation Service",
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
    return ScoreResponse(scores=scorer.score_batch(req.events))


@app.post("/ai/investigate", response_model=InvestigateResponse)
async def investigate_incident(req: InvestigateRequest):
    return await run_investigation(req)


@app.post("/ai/test-falsifier")
def test_falsifier_catch(req: InvestigateRequest):
    """Demonstrates the 4 Plain-Code Falsifiers catching an unsupported exfiltration claim."""
    bogus_hypothesis = {
        "hypothesis": "Data exfiltration confirmed via stolen credentials.",
        "cited_event_ids": [ev.event_id for ev in req.events] + ["EVT-FABRICATED-999"],
    }
    bogus_report = {
        "executive_summary": "Data exfiltration confirmed from production database.",
        "cited_event_ids": [ev.event_id for ev in req.events] + ["EVT-FABRICATED-999"],
        "stage_sequence": ["exfiltration", "initial_access"],
        "reported_risk_score": 99,
    }
    audit, fixed_report = run_plain_code_falsifiers(req, bogus_hypothesis, bogus_report)
    return {"falsifier_audit": audit, "corrected_report": fixed_report}
