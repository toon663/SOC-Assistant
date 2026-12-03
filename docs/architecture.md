# SOC Assistant architecture

Implemented workflow with human approval enabled (the default). Response actions run against simulated SIEM, EDR, IAM and ticketing adapters. Offline training and evaluation are separate entry points.

```mermaid
flowchart TB
    subgraph INPUT["Event sources and ingestion"]
        WIN["Windows host running the backend<br/>Security · System · Application logs"]
        GATHER["Event_Gatherer/gatherer.py<br/>POST /ingest/windows · live detection every 30 s"]
        DOC["Saved gatherer export<br/>POST /ingest/document"]
        JSON["Event JSON<br/>POST /events"]
        FILE["Executables from 4688 / Sysmon 1<br/>POST /scan/path · /scan/upload"]
        WIN --> GATHER
    end

    subgraph CORE["SOC incident workflow — backend/agents.py"]
        S["1 · Sentinel Agent<br/>Random Forest event anomaly (Sentinel_Agent)<br/>LightGBM static malware scan (file_scan.py)<br/>Grouping, severity, repetition"]
        A["2 · Analyst Agent<br/>Rule triage (analyst.py): verdict, P1–P4, ATT&CK<br/>Correlation with host activity"]
        C["Claude review (llm_analyst.py, optional)<br/>Unresolved incidents only · read-only tools<br/>Can raise a verdict, never lower it"]
        P["3 · Prognostic Agent<br/>Forecast score: 0.7 × triage + 0.3 × IP reputation<br/>Risk path or malware family tactics"]
        O["4 · Orchestrator Agent<br/>Trained MLP scores each action (orchestrator_model.py)<br/>Inputs include past decisions on matching incidents<br/>playbooks.py targets + policy_engine.py checks"]
        AF["Act-first tier<br/>High model score, not a high-importance target,<br/>not benign: runs before review"]
        H{"Human verification gate<br/>Reviewer + reason"}
        EXEC["Approve: run stored plan<br/>Policy re-check, validate each result"]
        RE["Reject: revert act-first actions, re-triage + Claude review<br/>Rejected actions are never proposed again<br/>Benign: resolved automatically"]
        S --> A --> P --> O --> H
        O -->|"Qualifying steps"| AF
        AF -->|"Verify or revert"| H
        A -.->|"Unresolved"| C
        C -.->|"Merged verdict, re-run"| P
        H -->|"Approve"| EXEC
        H -->|"Reject"| RE
        RE -->|"New plan"| A
    end

    subgraph SERVICES["Application services and persistence"]
        UI["Analyst dashboard<br/>backend/frontend/"]
        API["FastAPI · api.py"]
        DB[("SQLite · database.py<br/>backend/soc_agents.db<br/>Incidents, decisions, audit log")]
        HUB["IntegrationHub (simulated)<br/>Asset and IP lookups, tickets,<br/>isolate / disable / block / quarantine"]
        FB["Orchestrator_Agent/feedback/decisions.jsonl<br/>Every decision is also a partial_fit step"]
        UI <-->|"HTTP / JSON"| API
        API <-->|"Save / read / decision transaction"| DB
    end

    subgraph SHADOW["Prognostic_Agent (shadow mode, SOC_PROGNOSTIC_MODE=shadow)"]
        PA["Standalone forecaster<br/>Asset context, guarded transition rules,<br/>technical impact from asset criticality"]
        PD["Read-only forecast display<br/>/prognostic/summaries · /incidents/{id}/prognostic"]
        PA --> PD
    end

    GATHER --> S
    DOC --> S
    JSON --> S
    FILE --> S
    API -.->|"Invoke pipeline"| S
    API -.->|"Submit decision"| H
    A -.->|"Asset lookup"| HUB
    P -.->|"IP lookup"| HUB
    O -.->|"Ticket"| HUB
    EXEC -.->|"Simulated response calls"| HUB
    H -.->|"Decision as training label"| FB
    O -.->|"Detached incident snapshot,<br/>never changes the plan"| PA
    PD -.-> UI

    subgraph OFFLINE["Offline training and evaluation"]
        ORCH["Orchestrator_Agent/train_orchestrator.py<br/>Mordor attacks + WitFoo production traffic + EMBER2024 malware<br/>Labels from MITRE D3FEND · GroupKFold"]
        MAL["Sentinel_Agent/malware_classifier<br/>LightGBM detector + family classifier (EMBER2024)"]
        ADFA["benchmark_adfa.py<br/>ADFA-LD partial-trace classification"]
    end

    ORCH -.->|"orchestrator_mlp.joblib"| O
    MAL -.->|"Models"| S

    subgraph FUTURE["Future work — not wired into the live pipeline"]
        RAG["Retrieval-augmented generation (RAG)<br/>retrieval.py: lexical MITRE / NIST / D3FEND documents<br/>memory.py: investigation memory and reasoning graph"]
        ML["ml_models.py<br/>Standalone baseline models"]
    end

    classDef source fill:#eee5f3,stroke:#816291,color:#27212d;
    classDef agent fill:#e0efdc,stroke:#6e9861,color:#20331c;
    classDef llm fill:#ece4f7,stroke:#8a6bbf,color:#2a1f3d;
    classDef service fill:#e6efff,stroke:#6c8fbc,color:#1b304d;
    classDef human fill:#ffffff,stroke:#677280,color:#202a35;
    classDef evaluation fill:#fff0ce,stroke:#bc913a,color:#493812;
    classDef support fill:#f0f1f3,stroke:#9199a3,stroke-dasharray:5 4,color:#414b57;
    class WIN,DOC,JSON,FILE source;
    class GATHER,S,A,P,O,AF,EXEC,RE agent;
    class C llm;
    class UI,API,DB,HUB,FB,PA,PD service;
    class H human;
    class ORCH,MAL,ADFA evaluation;
    class RAG,ML support;
```

## Implementation notes

- Solid arrows carry events, incidents, decisions or results. Dashed arrows are invocation, lookup, training or persistence relationships.
- The Prognostic Agent produces the risk score (forecast). The Orchestrator does not score risk: its trained model reads the triage, forecast, ATT&CK tactics and available targets, and gives a probability for each response action. Without a model file, fixed thresholds on the forecast decide: isolate the host at 60 or more. The 85 threshold for also disabling the account is almost never reached: a public source address caps the forecast at 76.
- Every approve or reject is stored per action and target in a `decisions` table. When the Orchestrator plans, it looks up how analysts decided earlier incidents with the same rule and target, and the model reads those counts as inputs. They gain weight as decisions accumulate, since the training datasets contain none.
- Act-first tier: a step runs before review when the trained model decided the plan, its score reaches the act-first level in `playbooks.ACT_FIRST_MIN_SCORE` (0.85 for quarantine and block IP, 0.90 for isolate and disable user), the Analyst did not rate the incident benign, and the target is not a high-importance asset. Guardrail steps and the no-model fallback always wait. Approve verifies and keeps what ran; reject reverts each action through the integration's undo (release, enable, unblock, restore), confirms it, and re-triages. A failed undo is surfaced for manual follow-up. A kill switch (dashboard or `POST /orchestrator/act-first`, kept across restarts; `SOC_ACT_FIRST=0` as a hard override) and an hourly cap (`SOC_ACT_FIRST_MAX_PER_HOUR`) send act-first steps back to waiting for approval.
- Response connectors are simulated by default. With `SOC_RESPONSE_MODE=windows`, `windows_response.py` runs real actions on the hosts in `SOC_RESPONSE_TARGETS` through PowerShell remoting, using only the Windows Firewall and local Windows tools: firewall isolation that keeps the SOC server reachable (with manual release instructions shown on the incident and saved on the host), firewall IP blocks, local account disable, and file quarantine to a locked folder. Each has an undo that uses what the action recorded.
- Act-first is turned on per action (the backend starts with quarantine only; the dashboard widens it one action at a time, kept across restarts). Each act-first response gets a verification deadline (`SOC_VERIFY_DEADLINE_MINUTES`); `verification.py` checks every minute and escalates an overdue incident once (audit entry, escalation ticket, overdue flag), leaving the actions in place.
- The safety policy never isolates a protected host, with or without approval: the machine running the SOC Assistant (found from its hostname) and any host in `SOC_PROTECTED_HOSTS`. It never disables a protected account either: the account the SOC Assistant runs as and any account in `SOC_PROTECTED_ACCOUNTS`.
- If the Analyst confirms a threat (malicious, confidence 0.8 or more) and the model proposes no containment, isolating the host is proposed as a guardrail. It still needs policy and human approval.
- With default settings, every plan waits at the human verification gate. Approve resumes the stored plan without repeating detection; SQLite serializes decisions, so a second decision on the same plan is refused.
- Reject re-triages the incident: the Analyst re-runs triage with recent host activity, the forecast is redone, and the Orchestrator proposes a new plan that leaves out every action rejected so far for that incident. If Claude review is on, a rejected incident is always reviewed, with the reviewer's reason and the rejected actions in its context. If re-triage or that review finds the incident benign, it is resolved automatically. Repeats of the same events keep the rejections and the audit trail.
- Claude review is off by default because it sends incident evidence to the Claude API (`SOC_LLM_TRIAGE=auto`).
- The `Prognostic_Agent` package runs only in shadow mode: it forecasts from a detached copy of each incident and its output is shown on the dashboard, but it never changes a plan or runs an action. The live forecast still comes from `PrognosticAgent` in `agents.py`.
- There is no Business Impact agent. Asset criticality is counted by the Analyst (a high-criticality asset adds to the triage score) and by the shadow `Prognostic_Agent`.
- RAG is future work. `retrieval.py` and `memory.py` exist but nothing in the live workflow imports them, and there is no embedding pipeline or vector database.

## Edit and export

Edit this Mermaid block to change groups, labels or arrows. GitHub renders Mermaid in Markdown. To export for a report, paste the block contents into a Mermaid editor that supports SVG/PNG export. SVG preserves sharp text at different sizes.

## Source map

| Component | Implementation |
| --- | --- |
| Windows event collection | `Event_Gatherer/gatherer.py`, `backend/windows_ingest.py`, `backend/live_detection.py` |
| Event anomaly detection | `Sentinel_Agent/anomaly_agent.py`, `backend/anomaly.py` |
| Malware scanning | `Sentinel_Agent/malware_classifier/`, `backend/file_scan.py` |
| Agents, human gate and re-triage | `backend/agents.py` |
| Analyst triage rules | `backend/analyst.py` |
| Claude review | `backend/llm_analyst.py` |
| Orchestrator model, plans and policy | `backend/orchestrator_model.py`, `backend/playbooks.py`, `backend/policy_engine.py` |
| Orchestrator training | `Orchestrator_Agent/` |
| Shadow Prognostic forecasts | `Prognostic_Agent/`, `backend/prognostic_bridge.py`, `backend/prognostic_display.py` |
| API and dashboard | `backend/api.py`, `backend/frontend/` |
| Persistent incidents and decisions | `backend/database.py` |
| Simulated integrations | `backend/integrations.py` |
| Offline evaluation | `backend/benchmark_adfa.py`, `backend/evaluation.py` |
| Future work (RAG) | `backend/retrieval.py`, `backend/memory.py` |
