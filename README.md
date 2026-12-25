# CAID: Cyber AI Defence

CAID turns scattered security alerts into one attack story, and plain code checks everything the AI says about it. Built for hackathon problem statement **PS-01, Cybersecurity**.

This repository holds the backend, the ML and AI service, the detection rules and the test tools. The dashboard is in [CAID_FRONTEND](https://github.com/Dev-Aryan-coder/CAID_FRONTEND).

## What it does

- **Reads real logs:** Windows Security, Sysmon, PowerShell and AWS CloudTrail, plus a simple JSON format for other sources.
- **Finds suspicious events:** 53 readable rules, 7 behaviour checks such as password spraying, and an ML model that compares each user with their own past.
- **Joins them into one incident:** by account (including aliases), IP address and computer, within a 60-minute window. The result is the same however the logs arrive.
- **Explains the score:** every risk score shows the four parts it is made of.
- **Investigates with AI:** several Groq models write and challenge a report. If Groq is unavailable, CAID uses a rule-based summary and says so.
- **Checks the AI:** five Falsifiers, written in plain code, compare the report with the evidence. Unsupported sentences are crossed out.
- **Keeps people in charge:** an analyst approves or rejects each recommended action. CAID records the decision and does not block or isolate anything itself.

## How it works

### Architecture

![CAID System Architecture](diagrams/caid_architecture.png)

### Investigation workflow

![CAID Investigation Workflow](diagrams/caid_workflow.png)

```text
Windows / AWS / other logs
        |
        v
Spring Boot backend :8080
  read format -> match rules -> score behaviour -> link events -> risk score
        |                            |                               |
        |                            v                               v
        |                 FastAPI service :8001              live updates (SSE)
        |                   Isolation Forest                          |
        |                   Groq models + 5 Falsifiers                v
        v                                                    React dashboard :5173
MySQL (9 tables)
```

### The five Falsifiers

| Check | Question it answers |
|---|---|
| 1. Citation | Do the cited events exist, and do they belong to this incident? |
| 2. Time order | Does the claimed order match the event times? |
| 3. Claim vs evidence | Is there proof that data really left? |
| 4. Risk score | Does the score match the formula? |
| 5. Claim by claim | Does every sentence match the accounts, addresses, techniques, amounts and times in the evidence? |

### Risk score

| Part | Most points |
|---|---|
| How serious the events are | 30 |
| Closeness to critical systems | 25 |
| How far the attack progressed | 30 |
| Unusual behaviour (ML) | 15 |

Missing log sources lower the score, but they never hide an incident.

## Results

We wrote the first round of cases, fixed what it showed, froze the code, then wrote and ran a second round once.

| Test | Round 1 | Round 2, new cases |
|---|---|---|
| Attacks found | 23 of 30 | **25 of 30** |
| False alarms on harmless cases | 6 of 30 | **0 of 30** |
| False AI claims caught | 11 of 20 | **18 of 20** |
| True AI claims wrongly rejected | 2 of 20 | **0 of 20** |

- **Aliases matter:** when one person used 4 account names, the whole attack was joined in 10 of 10 cases with alias matching and 0 of 10 without.
- **Rules and ML find different attacks:** on 30 quiet data thefts written to avoid the rules, rules found 0 and ML found 26, with 2 false incidents in the first run. On a real recording of Windows password theft, the rules found the attack and ML did not.
- **Real attack recordings:** both Windows password theft recordings and the AWS policy deletion recording raise incidents. The Golden SAML recording does not.

These are our own test cases, not a measure of real-world accuracy. Full results are in `simulator/data/phase4_round1_results.json` and `phase4_round2_results.json`.

### Known limits

- No rules yet for web shells, startup registry keys, DCOM, browser password theft or Microsoft 365 logs.
- Attacks with gaps longer than 60 minutes can be split into several incidents.
- ML needs 24 hours of history for a user before it can call anything new.
- The AI Challenger's comments are shown but not checked by the Falsifiers.
- Aliases are kept in a table by hand. There is one shared API key and no user login.

## Set up

You need **Java 17**, **Python 3.11 or newer**, **MySQL 8** and, for AI reports, free [Groq](https://console.groq.com) API keys. The commands are for Windows PowerShell and start from the repository folder.

### 1. Settings

```powershell
Copy-Item .env.example .env
```

In `.env`, fill in:

- `CAID_API_KEY`: any long random text
- `GROQ_API_KEY`: one key for every AI role, or use the separate `AI_..._API_KEY` settings. Leave them empty to run without AI.

Then create `backend/src/main/resources/application-local.properties`:

```properties
spring.datasource.username=root
spring.datasource.password=YOUR_MYSQL_PASSWORD
caid.api-key=THE_SAME_CAID_API_KEY
```

Git ignores both files. Never commit them.

### 2. ML and AI service

```powershell
cd ml-ai-service
pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8001
```

### 3. Backend

In a second terminal:

```powershell
cd backend
.\mvnw.cmd spring-boot:run
```

The first start creates the `CAID_db` database, its tables and the demo accounts. `db/schema.sql` and `db/seed.sql` are for reference.

### 4. Dashboard

Follow the [CAID_FRONTEND README](https://github.com/Dev-Aryan-coder/CAID_FRONTEND#set-up), open http://localhost:5173 and click **Replay attack**. The score climbs from 57 to 83 as the attack unfolds.

Free Groq keys allow about 100 requests per model per day, which is roughly 10 replays.

## Send data

Replay a real attack recording, or collect live events from a Windows PC. [LIVE_DATA_GUIDE.md](LIVE_DATA_GUIDE.md) explains both.

```powershell
python simulator/replay_recording.py windows2 --fast --as-live
```

The recordings are too large for Git. Download them from [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT) and [Splunk Attack Data](https://github.com/splunk/attack_data) (Apache 2.0), and place the unpacked files here:

```text
simulator/data/public/otrf_lsass/metasploit_logonpasswords_lsass_memory_dump.json
simulator/data/public/otrf_lsass_procdump/metasploit_procdump_lsass_memory_dump.json
simulator/data/public/splunk_cloudtrail/aws_iam_delete_policy.json
```

## API

Every backend request needs an `X-API-Key` header. If no key is set, the backend accepts requests from its own computer only.

| Method | Address | Purpose |
|---|---|---|
| POST | `/api/ingest/batch` | Send logs: `{"logs": [...]}` |
| GET | `/api/incidents` | List incidents, highest risk first |
| GET | `/api/incidents/{id}` | Events, score parts, AI report and actions |
| POST | `/api/incidents/{id}/approve-action` | Approve or reject an action |
| POST | `/api/incidents/{id}/mark-false-positive` | Dismiss an incident and treat its events as normal |
| POST | `/api/incidents/{id}/simulate-falsifier` | Test the Falsifiers with a fake claim, saving nothing |
| GET | `/api/stream/incidents` | Live updates |
| GET | `/api/visibility`, `/api/metrics` | Connected log sources and totals |
| POST | `/api/simulate/live` | Replay the demo attack step by step |
| POST | `/api/simulate/hero` | Send the demo attack at once |

The ML service on port 8001 has no key, so keep it on your own computer.

## Test

```powershell
python -m unittest discover -s ml-ai-service/tests
python simulator/evaluate_round2.py claims
```

The detection tests store incidents, so run them against a separate test database:

```powershell
python simulator/check_real_log_rules.py 8080
python simulator/evaluate_round2.py detect --url http://localhost:8080
python simulator/compare_detection.py --seed 5
```

## Folders

| Folder | Contents |
|---|---|
| `backend/` | Spring Boot backend. Rules are in `src/main/resources/detection-rules.json` |
| `ml-ai-service/` | ML model, Groq investigation and Falsifiers |
| `simulator/` | Demo data, recording replay and evaluation scripts |
| `collector/` | Live event collector for Windows |
| `diagrams/` | Architecture and workflow diagrams (`.png` and Mermaid `.mmd` sources) |
| `db/` | Database schema and demo data for reference |

`CAID_PS01_Blueprint.pdf` is the original plan. Where it differs, this README is correct.
