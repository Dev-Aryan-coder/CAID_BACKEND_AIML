# CAID Backend & AI/ML Engine — Cyber AI Defence

**CAID (Cyber AI Defence)** is an entity-aware, cross-platform multi-stage cyberattack correlation, kill-chain graph reconstruction, and falsifier-verified AI investigation platform built for **PS-01 // Cybersecurity**.

This repository (`CAID_BACKEND_AIML`) contains the **Spring Boot 4.2.1 (Java 17)** ingestion & correlation engine, the **Python FastAPI** Isolation Forest + Groq Multi-LLM investigation service, the **MySQL 8.0** schema/seed scripts, and the **log simulator & public dataset evaluator**.

- **Backend + AI/ML Repository:** `https://github.com/Dev-Aryan-coder/CAID_BACKEND_AIML.git`
- **Frontend Repository:** `https://github.com/Dev-Aryan-coder/CAID_FRONTEND.git`

---

## System Architecture

```text
Heterogeneous Logs (Auth / Cloud / Endpoint / Database / Network)
        │
        ▼
[Spring Boot 4.2.1 — :8080]
  ├── EcsNormalizationService       (Normalizes heterogeneous logs -> ECS schema)
  ├── EntityAlias + AssetRegistry   (Resolves identities across systems + asset criticality)
  ├── RuleAndMlDetectionService     (MITRE ATT&CK rules + calls FastAPI Isolation Forest)
  ├── CorrelationEngineService      (Sliding-window entity correlation + stage progression risk)
  ├── SseService                    (Pushes correlated incidents in real time via SSE)
  └── AiInvestigationClientService  (Calls FastAPI Groq Multi-LLM + Falsifier pipeline)
        │
        ▼ (HTTP/1.1 JSON)
[Python FastAPI ML & AI Service — :8001]
  ├── /ml/score                     (8-feature scikit-learn Isolation Forest anomaly scorer)
  ├── /ai/investigate               (Boost & Teamwork modes with 4-key Groq routing + fallback)
  ├── /ai/test-falsifier            (Demonstrates deterministic falsifier catching hallucination)
  └── 4 Plain-Code Falsifiers       (Citation, Temporal Causality, Claim-vs-Evidence, Risk Recompute)
        │
        ▼
[MySQL 8.0 — CAID_db]
  └── 9 Tables (raw_logs, normalized_events, entity_aliases, asset_registry,
                known_changes, incidents, case_files, pitfall_registry, response_actions)
```

---

## Repository Structure

```text
CAID_BACKEND_AIML/
├── backend/                        # Spring Boot 4.2.1 (Java 17) Maven project
│   ├── pom.xml
│   ├── mvnw / mvnw.cmd
│   └── src/main/
│       ├── java/com/example/CAID/
│       │   ├── CaidApplication.java
│       │   ├── config/             # CorsConfig, RestClientConfig (HTTP/1.1), DataInitializer
│       │   ├── controller/         # Ingest, Incident, Stream (SSE), Visibility, Simulation
│       │   ├── entity/             # 9 JPA entities
│       │   ├── exception/          # GlobalExceptionHandler
│       │   ├── repository/         # 9 Spring Data JPA repositories
│       │   └── service/            # Normalization, Detection, Correlation, AI Client, SSE
│       └── resources/
│           ├── application.properties          # Env-placeholder config (safe to commit)
│           └── application-local.properties    # Gitignored local DB/SMTP overrides
├── ml-ai-service/                  # Python FastAPI ML & Multi-LLM service
│   ├── requirements.txt
│   ├── app/
│   │   ├── main.py                 # FastAPI endpoints (/health, /ml/score, /ai/investigate, /ai/test-falsifier)
│   │   ├── models.py               # Pydantic request/response schemas
│   │   ├── ml_scorer.py            # 8-feature IsolationForest anomaly scorer
│   │   ├── sanitizer.py            # Prompt-injection sanitizer (<untrusted_log_data>)
│   │   ├── falsifiers.py           # 4 deterministic plain-code Falsifiers
│   │   └── groq_orchestrator.py    # Boost & Teamwork Groq orchestrator + template fallback
│   └── tests/                      # Unit tests for ML scorer, sanitizer, and falsifiers
├── db/
│   ├── schema.sql                  # MySQL 8.0 DDL (9 tables)
│   └── seed.sql                    # Initial entity aliases, assets, known changes, pitfalls
├── simulator/
│   ├── generate_and_replay.py      # Generates normal noise + multi-stage Hero + decoy scenarios
│   └── evaluate_public_datasets.py # Evaluates correlation + ablation + falsifier gates
├── .env.example                    # Template for Groq Multi-AI keys, DB, and Admin seeding
├── .gitignore
├── CAID.md                         # Workspace paths & architecture reference
└── CAID_PS01_Blueprint.pdf
```

---

## Prerequisites

- **Java 17** (`JAVA_HOME` pointing to JDK 17; Spring Boot `4.2.1` via included Maven wrapper `mvnw.cmd` / `mvnw`)
- **Python 3.10+** (`pip install -r ml-ai-service/requirements.txt`)
- **MySQL 8.0+** running on `localhost:3306`
- *(Optional)* **Groq API key(s)** for live LLM investigation (if omitted, the service automatically falls back to deterministic template-based investigation)

---

## Configuration & Environment Setup

### 1. Environment Variables (`.env`)

Copy `.env.example` to `.env` in the repo root and fill in your credentials:

```bash
cp .env.example .env
```

Key variables supported:
- **4-Key Multi-AI Groq Configuration** (supports separate keys per role + shared fallback on `429` rate limits, or a single `GROQ_API_KEY`):
  - `AI_ROUTER_API_KEY`, `AI_ROUTER_MODEL` (e.g., `openai/gpt-oss-20b`)
  - `AI_INVESTIGATOR_API_KEY`, `AI_INVESTIGATOR_MODEL` (e.g., `openai/gpt-oss-120b`)
  - `AI_CHALLENGER_API_KEY`, `AI_CHALLENGER_MODEL` (e.g., `qwen/qwen3-32b`)
  - `AI_GUARD_API_KEY`, `AI_GUARD_MODEL` (e.g., `meta-llama/llama-guard-4-12b`)
  - `AI_FALLBACK_API_KEY`
  - `GROQ_API_KEY`
- **Database & Mail:** `DB_USERNAME`, `DB_PASSWORD`, `MAIL_USERNAME`, `MAIL_PASSWORD`
- **Admin Seeding:** `ADMIN_SEED_ENABLED`, `ADMIN_NAME`, `ADMIN_EMAIL`, `ADMIN_PASSWORD`

### 2. Spring Boot Local Properties

`backend/src/main/resources/application.properties` imports `optional:classpath:application-local.properties` and contains **no hardcoded secrets**.
For local runs without setting shell env vars, create a gitignored `backend/src/main/resources/application-local.properties`:

```properties
spring.datasource.username=root
spring.datasource.password=YOUR_MYSQL_PASSWORD
```

### 3. Database Initialization

`spring.datasource.url` includes `createDatabaseIfNotExist=true` and `spring.jpa.hibernate.ddl-auto=update`. You can also initialize/seed manually:

```bash
mysql -u root -p < db/schema.sql
mysql -u root -p CAID_db < db/seed.sql
```

---

## Running the Services

### 1. Start the Python ML & AI Service (`:8001`)

```bash
cd ml-ai-service
pip install -r requirements.txt
python -m uvicorn app.main:app --host 0.0.0.0 --port 8001
```

Verify health: `GET http://localhost:8001/health`

### 2. Start the Spring Boot Backend (`:8080`)

On Windows PowerShell (ensure `JAVA_HOME` points to JDK 17):

```powershell
$env:JAVA_HOME = "C:\Program Files\Microsoft\jdk-17.0.21.103-hotspot"
cd backend
.\mvnw.cmd clean spring-boot:run
```

On macOS/Linux:

```bash
cd backend
./mvnw clean spring-boot:run
```

### 3. Run Simulator / Replay Scenarios

With both services running, trigger the Hero multi-stage attack scenario via API or Python script:

```bash
# Via API
curl -X POST http://localhost:8080/api/simulate/hero

# Or via simulator script
python simulator/generate_and_replay.py
```

---

> **API key:** every backend request needs an `X-API-Key` header. See [LIVE_DATA_GUIDE.md](LIVE_DATA_GUIDE.md) for the key, real recordings and live Windows logs.

## API Reference

### Spring Boot Backend (`http://localhost:8080`)

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/ingest/batch` | Ingest a batch of raw heterogeneous logs for normalization, ML scoring, and correlation |
| `POST` | `/api/simulate/hero` | Replay simulated normal noise + multi-stage Hero attack + benign decoy |
| `GET` | `/api/incidents` | List all correlated incidents sorted by risk score |
| `GET` | `/api/incidents/{id}` | Get incident details, correlated ECS events, and AI case file |
| `POST` | `/api/incidents/{id}/approve-action` | Approve a recommended defensive containment action |
| `POST` | `/api/incidents/{id}/mark-false-positive` | Mark incident as false positive and log to `pitfall_registry` |
| `POST` | `/api/incidents/{id}/simulate-falsifier` | Run Falsifier check against a synthetic unsupported exfiltration claim |
| `GET` | `/api/visibility` | Return connected vs. missing log source telemetry coverage |
| `GET` | `/api/metrics` | Return total raw logs, suspicious triggers, incidents, and compression ratio |
| `GET` | `/api/stream/incidents` | Server-Sent Events (SSE) stream of newly correlated incidents |

### FastAPI ML & AI Service (`http://localhost:8001`)

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Service status, Groq key detection, Isolation Forest readiness |
| `POST` | `/ml/score` | Score normalized events with the 8-feature Isolation Forest model |
| `POST` | `/ai/investigate` | Run Boost/Teamwork Groq Multi-LLM investigation + 4 Plain-Code Falsifiers |
| `POST` | `/ai/test-falsifier` | Demonstrate plain-code falsifiers catching fabricated citations & unsupported claims |

---

## Testing & Verification

### Python Unit Tests (ML Scorer, Sanitizer, Falsifiers)

```bash
python -m unittest discover -s ml-ai-service/tests -v
```

### Public Dataset & Ablation Evaluation

```bash
python simulator/evaluate_public_datasets.py
```

### Spring Boot Compile Check

```powershell
cd backend
.\mvnw.cmd test-compile
```
