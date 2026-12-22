# SOC Assistant architecture

Implemented workflow with default human approval enabled. Sentinel, the Analyst and the Orchestrator are agents; the Prognostic stage is a fixed formula. Claude review is optional. Response actions, asset lookups and IP reputation are simulated. The ADFA experiment is a separate offline entry point.

```mermaid
flowchart TB
    subgraph INPUT["Event sources and detection"]
        WIN["Windows host running the backend<br/>Security, System and Application logs"]
        READ["Event_Gatherer/gatherer.py<br/>POST /ingest/windows or live detection every 30 s"]
        DOC["Saved gatherer export<br/>POST /ingest/document"]
        DETECT["windows_ingest.py + Sentinel_Agent<br/>Rules, threat intel and Random Forest<br/>LightGBM scan of launched programs"]
        FILE["File scan<br/>POST /scan/path or /scan/upload"]
        JSON["Event JSON<br/>POST /events"]
        WIN --> READ --> DETECT
        DOC --> DETECT
    end

    subgraph CORE["SOC incident workflow"]
        S["1 · Sentinel Agent<br/>Investigates each alert with checks it chooses"]
        HOLD["Watched or dismissed<br/>Stored with reasons; a person can open it"]
        A["2 · Analyst Agent<br/>Triage rules, verdict network and memory,<br/>then its own investigation over recorded events"]
        P["3 · Prognostic stage<br/>Incident risk + IP reputation<br/>Predefined risk path"]
        O["4 · Orchestrator Agent<br/>Trained model scores response actions"]
        POLICY["policy_engine.py<br/>Checks each proposed action"]
        WAIT["Pending incident stored<br/>Approval required"]
        H{"Human review<br/>Reviewer + reason"}
        EXEC["Approve: policy re-check, then<br/>simulated response and validation"]
        DENY["Deny: no response<br/>Returned for re-triage"]
        FALSE["False alarm: closed<br/>No response"]
        S -->|"Open incident"| A --> P --> O --> POLICY --> WAIT --> H
        S -->|"Withhold"| HOLD
        HOLD -.->|"New evidence or a person opens it"| S
        H -->|"Approve"| EXEC
        H -->|"Deny"| DENY
        H -->|"False alarm"| FALSE
    end

    subgraph SERVICES["Application services and persistence"]
        UI["Analyst dashboard<br/>frontend/index.html + app.js"]
        API["FastAPI · api.py<br/>Collect, scan, submit, list, record decisions"]
        DB[("SQLite · database.py<br/>Incidents, withheld alerts, recorded events,<br/>decisions and audit entries")]
        HUB["IntegrationHub<br/>Simulated asset and IP lookups,<br/>tickets and response adapters"]
        CLAUDE["llm_analyst.py · optional<br/>Claude reviews unresolved incidents"]
        UI <-->|"HTTP / JSON"| API
        API <-->|"Save / read / decision transaction"| DB
    end

    DETECT -->|"Grouped alerts"| S
    DETECT -.->|"Record ordinary events"| DB
    FILE -->|"Flagged file: scored, not investigated"| A
    JSON -->|"Scored, not investigated"| A
    API -.->|"Submit analyst decision"| H
    A -.->|"Event search"| DB
    A -.->|"Asset lookup"| HUB
    P -.->|"IP lookup"| HUB
    O -.->|"Ticket creation"| HUB
    EXEC -.->|"Simulated response calls"| HUB
    WAIT -.->|"Persist"| DB
    WAIT -.->|"If enabled"| CLAUDE
    CLAUDE -.->|"Updated triage"| P
    H -.->|"Decisions adjust later scores"| S
    H -.->|"Decisions update the model"| O
    H -.->|"Decisions are remembered and<br/>update the network"| A

    subgraph OFFLINE["Offline evaluation — benchmark_adfa.py"]
        DATA["ADFA-LD call traces<br/>Training / calibration / held-out test"]
        DET["Benign call-pair baseline<br/>25%, 50%, 75%, 100% prefixes"]
        BP["PrognosticAgent.forecast_risk<br/>Neutral event + detector risk<br/>No IP evidence"]
        REPORT["report.json + predictions.csv<br/>Precision, recall, F1, FPR, average precision"]
        DATA --> DET --> BP --> REPORT
        DET -->|"Baseline comparison"| REPORT
    end

    classDef source fill:#eee5f3,stroke:#816291,color:#27212d;
    classDef agent fill:#e0efdc,stroke:#6e9861,color:#20331c;
    classDef service fill:#e6efff,stroke:#6c8fbc,color:#1b304d;
    classDef human fill:#ffffff,stroke:#677280,color:#202a35;
    classDef evaluation fill:#fff0ce,stroke:#bc913a,color:#493812;
    classDef optional fill:#f0f1f3,stroke:#9199a3,stroke-dasharray:5 4,color:#414b57;
    class WIN,DOC,FILE,JSON,DATA source;
    class S,A,P,O,POLICY,EXEC,DENY,FALSE,DETECT agent;
    class READ,HOLD,WAIT,UI,API,DB,HUB service;
    class H human;
    class DET,BP,REPORT evaluation;
    class CLAUDE optional;
```

## Implementation notes

- Solid arrows carry events, incidents, decisions or results. Dashed arrows indicate invocation, enrichment or persistence relationships.
- `/ingest/windows` and live detection read the computer running the backend. Running the backend inside a VM makes that VM the collection host; RustDesk supplies desktop access.
- Collected alerts are grouped by host, event and user. Sentinel investigates a group unless it already has an open incident, which the repeat joins. Submitted `/events` payloads and newly flagged files skip the investigation and go straight to an incident.
- The Analyst applies its triage rules first. Its investigation then searches the recorded events and can change the verdict.
- The Analyst remembers human decisions, and matching incidents start their investigation from them. A rule's verdict is never lowered.
- A neural network trained on Microsoft GUIDE also moves those starting odds, for incidents with a confirmed technique, and learns from human decisions. It has not improved verdicts on our recordings so far; see the README. `SOC_ANALYST_NETWORK=false` turns it off.
- With default settings, the Orchestrator pauses for review. The decision API restores the stored pending incident and acts on its stored plan without repeating detection. SQLite serializes decision updates.
- The Orchestrator's risk score is the higher of the Analyst's risk score and the Prognostic forecast, which is first raised by 40% (capped at 100) when the asset is high-criticality.
- `PolicyEngine` checks every proposed action when the plan is built and again before it runs.
- If the trained response model is unavailable, the Orchestrator falls back to fixed rules.
- The ADFA lane uses the same Prognostic Agent class, instantiated separately. It bypasses Sentinel, Analyst, Orchestrator, the API and SQLite. With no IP evidence, its prognostic score is 0.7 times the detector score, rounded. The experiment measures partial-trace attack classification, not attack-onset forecasting.
- Claude review is off unless `SOC_LLM_TRIAGE` is set to `auto` or `all`; `run_backend_admin.bat` sets it to `auto`. It needs `ANTHROPIC_API_KEY` and sends incident evidence to the Claude API. There is no embedding pipeline or vector database.
- `Prognostic_Agent/` holds a separate forecasting component that can run alongside this workflow as an observer. It is off by default (`SOC_PROGNOSTIC_MODE`) and is described in its own README.

## Edit and export

Edit this Mermaid block to change groups, labels or arrows. GitHub renders Mermaid in Markdown. To export for a report, paste the block contents into a Mermaid editor that supports SVG/PNG export. SVG preserves sharp text at different sizes.

To resemble the reference image, retain a vertical green agent lane, blue application services, purple input sources, a white decision diamond, and an amber evaluation lane. Use an amber RAG lane only for a clearly labeled future design.

## Source map

| Component | Implementation |
| --- | --- |
| Collection | `Event_Gatherer/gatherer.py`, `backend/live_detection.py` |
| Detection and grouping | `Sentinel_Agent/`, `backend/windows_ingest.py`, `backend/file_scan.py` |
| Workflow and human review | `backend/agents.py` |
| Sentinel investigation and learning | `backend/sentinel_investigation.py`, `backend/sentinel_learning.py` |
| Analyst triage and investigation | `backend/analyst.py`, `backend/analyst_investigation.py`, `backend/event_search.py`, `backend/analyst_memory.py`, `backend/analyst_model.py`, `Analyst_Agent/` |
| Response model, plans and policy | `backend/orchestrator_model.py`, `backend/playbooks.py`, `backend/policy_engine.py` |
| Optional Claude review | `backend/llm_analyst.py` |
| API and dashboard | `backend/api.py`, `backend/frontend/` |
| Persistence | `backend/database.py` |
| Simulated integrations | `backend/integrations.py`, `DemoExternalSystems` |
| Offline evaluation | `backend/benchmark_adfa.py`, `backend/evaluation.py` |
