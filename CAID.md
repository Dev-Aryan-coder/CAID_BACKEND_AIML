# CAID (Cyber AI Defence) — Project Paths & Folder Structure

## Project Locations
- **Spring Boot Backend:** `C:\Users\Aryan\Documents\workspace-spring-tools-for-eclipse-5.1.1.RELEASE\CAID`
- **React Frontend (`CAID`):** `c:\Users\Aryan\Desktop\Hackcrypt-dectraac\CAID`
- **Python ML & Groq AI Service:** `c:\Users\Aryan\Desktop\Hackcrypt-dectraac\ml-ai-service`
- **MySQL 8.0 Schema & Seed:** `c:\Users\Aryan\Desktop\Hackcrypt-dectraac\db`
- **Log Simulator & Public Dataset Eval:** `c:\Users\Aryan\Desktop\Hackcrypt-dectraac\simulator`

## GitHub Repositories
- **Frontend Repository:** https://github.com/Dev-Aryan-coder/CAID_FRONTEND.git
- **Backend, ML/AI & Simulator Repository:** https://github.com/Dev-Aryan-coder/CAID_BACKEND_AIML.git

---

## Frontend Structure (`CAID/src/`)
```text
CAID/src/
├── api/                     # Backend REST & SSE client modules
├── components/
│   ├── ai/                  # CaseFilePanel, FalsifierAuditList, ContainmentActions, PitfallFeedback
│   ├── dashboard/           # KPIStrip, AlertCompressionChart (Recharts)
│   ├── graph/               # AttackGraph (@xyflow/react), EvidenceDrawer
│   ├── incidents/           # IncidentQueue, IncidentFilters
│   ├── layout/              # Topbar, TelemetryVisibilityBar
│   └── timeline/            # AttackTimeline, ContextTrailToggle (±15m)
├── hooks/                   # SSE live stream & incident state hooks
├── pages/                   # SocDashboard, InvestigationHistory
└── utils/                   # Severity badges, MITRE tags, timestamp helpers
```

## Spring Boot Backend Structure (`com.example.CAID`)
```text
CAID/src/main/java/com/example/CAID/
├── config/                  # CORS, HTTP client for FastAPI, Jackson
├── controller/              # Ingest, Incident, SSE Stream, Visibility, Simulation APIs
├── dto/                     # Request/Response & FastAPI ML/AI client DTOs
├── entity/                  # JPA entities for 9 MySQL tables
├── exception/               # Global REST error handling
├── repository/              # Spring Data JPA repositories
└── service/
    ├── ai/                  # FastAPI /ai/investigate orchestrator client
    ├── correlation/         # Sliding-window graph, Blast Radius, known_changes, ±15m trail, Risk Scorer
    ├── detection/           # ATT&CK rule tagger + FastAPI /ml/score client
    ├── normalization/       # 5-source ECS normalizer & entity_aliases resolver
    └── sse/                 # Server-Sent Events live broadcaster
```

---Terminal 1 — FastAPI ML & Groq AI Service (http://localhost:8001)

cd "c:\Users\Aryan\Desktop\Hackcrypt-dectraac\ml-ai-service"
python -m uvicorn app.main:app --host 0.0.0.0 --port 8001

