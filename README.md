# SOC-Assistant
A multi-agent cybersecurity framework that combines Agentic AI, RAG, adaptive context engineering, MITRE ATT&amp;CK mapping, and human-in-the-loop safeguards to automate SOC alert triage and incident analysis.

# SOC Multi-Agent Cybersecurity Platform

See the [editable architecture diagram](docs/architecture.md) for the implemented workflow, human review gate, offline ADFA-LD evaluation, and integration status of supporting modules.

This project models a human-supervised security operations workflow:

SIEM/EDR/IAM/TI -> Sentinel -> Analyst -> Prognostic -> Orchestrator
                                      |                         |
                               memory/retrieval          policy + approval

The system is designed to reduce alert fatigue while preserving analyst control. High-impact actions such as endpoint isolation, account disabling, and IP blocking require approval. Destructive data deletion is prohibited by the default policy.

Modules

agents.py — end-to-end Sentinel, Analyst, Prognostic, and Orchestrator workflow

analyst.py — Analyst agent triage rules: verdict, priority, correlation, and next steps

llm_analyst.py — Claude review of incidents the rules leave unresolved (optional)

models.py — validated boundary models

ml_models.py — local baselines for anomaly scoring, triage, deduplication, and forecasting

memory.py — short-term, long-term, and reasoning-graph memory (future work: RAG, not used by the pipeline)

retrieval.py — evidence retrieval with MITRE ATT&CK, NIST, and D3FEND examples (future work: RAG, not used by the pipeline)

integrations.py — safe mock SIEM, EDR, IAM, and ticketing adapters

database.py — SQLite incident and audit persistence

policy_engine.py — deterministic safety and approval controls

evaluation.py — precision, recall, F1, false-positive rate, alert reduction, MTTR, and action safety

api.py — optional FastAPI service

config.py — environment-backed settings

windows_ingest.py — connects Event_Gatherer and Sentinel_Agent to the agent workflow

file_scan.py — static malware scanning of executables for the Sentinel agent

Windows event pipeline

Event_Gatherer -> Sentinel_Agent Random Forest -> windows_ingest.py -> Sentinel -> Analyst -> Prognostic -> Orchestrator -> SQLite and dashboard

Start the API from backend/ and use Collect and investigate on the dashboard, or call the API directly. Reading the Security log requires Administrator rights: double-click run_backend_admin.bat in the repository root, which requests elevation and serves the dashboard at http://127.0.0.1:8000/app/. Without elevation, System and Application are still collected and the response lists the Security error. Repeats are grouped into one incident per host, event, and user, and the alert shows the occurrence count and first and last seen times. Repeats in later scans update the open incident; once an incident has been acted on, a repeat opens a new one. Each incident stores its newest 50 events as evidence while the count stays exact. Events that were already processed are skipped, so lookback windows can overlap. Severity comes from Windows and threat-intel evidence; the Random Forest probability only adjusts the anomaly score. Threat intel is read from Sentinel_Agent/intel_cache and is never downloaded during a request.

Event_Gatherer/gatherer.py and Sentinel_Agent/anomaly_agent.py still work as standalone command-line tools.

Analyst triage

Sentinel incident -> analyst.py rule for the event (by log name and event ID) -> correlation with other activity on the host -> verdict, priority, and next steps -> Prognostic

The Analyst decides what each Sentinel incident actually is. It reads the Windows message fields (accounts, logon type, source address, command line, service path, group name) and gives a verdict: malicious, suspicious, or benign. It also assigns a priority from P1 to P4, a decision (escalate, investigate, or close), the ATT&CK techniques the evidence supports, and recommended next steps. The triage score is the sum of the listed findings, so every verdict can be traced to evidence. Rules cover failed and successful logons, privileged logons, log clearing, account creation, privileged group changes, service installs, scheduled tasks, process command lines (encoded PowerShell is decoded and scored), group enumeration, clock changes, Defender detections, and scanner malware hits. Other channels with no security indicators are classed as operational noise. Benign incidents are capped at a low score, so they forecast low and get the monitor playbook.

During ingest, each incident is correlated with the rest of the same collection and with recent incidents on the host. Related incidents are linked by ID: failed logons followed by a success from the same source, a new account added to Administrators, or a log cleared after other suspicious activity. The dashboard shows the verdict on each row and hides benign incidents by default (verdict filter), and the incident drawer shows the score breakdown, linked incidents, and next steps.

Claude review (hybrid triage)

Rules triage every incident -> unresolved ones (suspicious, no matching rule, or low confidence) -> Claude investigates with read-only tools -> merged verdict -> Prognostic, Orchestrator re-run

Claude reviews only what the rules cannot settle. It investigates with read-only tools: the incident's own events, other activity on the same host, linked incidents, PowerShell decoding, and IP reputation. It returns a verdict, its reasoning, the evidence it cited, and next steps. The dashboard shows each review in the incident drawer, including the tool calls Claude made, and the drawer has an "Ask Claude to review" button for any incident.

Guardrails are enforced in code, not left to the model. Claude can raise a verdict, or decide one where no rule applies, but it never lowers a verdict a rule reached: log text is partly attacker-controlled. A disagreement is flagged "needs human decision" instead. Reviews run in a background worker, so ingest and live detection never wait on the API. Repeats of a reviewed incident reuse its review, and an hourly cap limits spend. If the API refuses or fails, the rule verdict stands.

Claude review is off by default because it sends incident evidence (log messages, usernames, hostnames, IPs) to the Claude API. To turn it on, install requirements.txt, set ANTHROPIC_API_KEY, and start the backend with:

SOC_LLM_TRIAGE=auto — review unresolved incidents (all reviews every incident; off is the default)

SOC_LLM_MODEL=claude-opus-5-5, SOC_LLM_EFFORT=medium, SOC_LLM_MAX_REVIEWS_PER_HOUR=30 — optional

GET /llm/status reports the mode, queue, and outcomes; POST /incidents/{incident_id}/review asks for a review of one incident.

Malware scanning

Process-creation events (Security 4688, Sysmon 1) -> file_scan.py -> Sentinel_Agent/malware_classifier (LightGBM) -> malware_detected incident

During an ingest, the executables named in process-creation events are read (never executed) and scored by a LightGBM detector trained on the EMBER2024 Windows PE dataset. Files above the 1% false-positive threshold are "suspicious" (high severity) and above the 0.1% threshold "malicious" (critical). Flagged files are also classified into one of the 100 most common malware families (or "other"), and the family's typical MITRE ATT&CK techniques and tactics are attached for the Analyst and Prognostic agents. One incident is opened per host and file hash. Process-creation auditing (event 4688) must be enabled in Windows for this to see launches. If the models are not installed, ingest continues without malware scanning.

Dev mode (testing and demos)

Start the backend with run_backend_dev.bat (or set SOC_DEV_MODE=1) to show a Test scenarios panel on the dashboard. It injects synthetic Windows attack scenarios (brute force, log cleared, new admin account, service install, encoded PowerShell) through the full pipeline, with fresh record IDs each run, so nothing happens on the machine itself. A malware launch demo scores stored EMBER2024 test-set feature vectors (models/demo_vectors.npz, built by build_demo_vectors.py) with the real models, so no malware file is needed. Two resets are available: forget processed events (the next collection re-reports log records already seen) and wipe all incidents. Without dev mode the /dev endpoints are not registered. Never enable dev mode outside testing.

The models are not in git. To rebuild them (about 25 GB download, 105 GB extracted data, several hours of compute), install Sentinel_Agent/malware_classifier/requirements.txt and run, from the repository root: download_ember2024.py, build_features.py, train_detector.py, train_family.py, then build_family_profiles.py (all in Sentinel_Agent/malware_classifier). Test metrics are written to models/detector_metrics.json and models/family_metrics.json.

Orchestrator agent (trained response model)

Analyst triage + Prognostic forecast -> orchestrator_model.py (MLP) -> playbooks.py (targets, policy) -> human verification gate -> external systems -> validation

The Orchestrator is a multi-label neural network (scikit-learn MLPClassifier) that scores four response actions for every incident: isolate the endpoint, disable the user, block the source IP, quarantine the file. An action is proposed when its score reaches the model's threshold and the incident names a target for it (a host, a human account, a remote source IP, or a file that is not a Windows system binary). Every proposed action is checked by policy_engine.py, with the model's score as its confidence. Most then wait at the human verification gate. Act-first tier: an action runs immediately, before review, when the trained model decided the plan, its score reaches the act-first level (quarantine file and block IP 0.85, isolate endpoint and disable user 0.90, set in playbooks.py as ACT_FIRST_MIN_SCORE), the Analyst did not rate the incident benign, the target is not a high-importance asset, and the step is not a guardrail fallback. The incident then waits for verification: approve keeps what was done and runs any remaining steps; reject reverts it (release the endpoint, re-enable the account, unblock the IP, restore the file), confirms each undo, and re-triages. A failed undo is shown so it can be fixed by hand. Act-first has a kill switch on the dashboard (next to live detection) and at POST /orchestrator/act-first with {"enabled": false, "changed_by", "reason"}: it takes effect at once, is kept in the database across restarts, and records who changed it and why. SOC_ACT_FIRST=0 turns act-first off in a way the dashboard cannot undo, and SOC_ACT_FIRST_MAX_PER_HOUR (default 10) caps how many actions may run before review per hour; a step held back by either waits for approval and says why. The machine running the SOC Assistant is never isolated, with or without approval, since that would cut it off; add other hosts that must never be isolated (domain controllers, critical servers) with SOC_PROTECTED_HOSTS as a comma-separated list. Likewise the account the SOC Assistant runs as is never disabled; add break-glass, admin or service accounts that must never be disabled with SOC_PROTECTED_ACCOUNTS (comma-separated; CORP
ame, name@corp.local and name all match). GET /orchestrator/act-first shows the switch, the hourly use, and the protected hosts and accounts. Act-first is widened one action at a time: the backend starts with only quarantine allowed to act before review (SOC_ACT_FIRST_ACTIONS, default quarantine_file), and the dashboard's "May act before review" checkboxes (or POST /orchestrator/act-first/actions with {"actions": [...], "changed_by", "reason"}) turn on block IP, isolate or disable account when the team trusts them; the choice is kept across restarts. A step whose action is not turned on waits for approval and says why. Verification deadlines: when an action runs before review, the incident must be verified within SOC_VERIFY_DEADLINE_MINUTES (default 60). A background check runs every minute (or on demand with POST /orchestrator/verification/check); an unverified incident is escalated once, marked overdue on the dashboard, recorded in the audit log and given an escalation ticket. The actions stay in place until a reviewer decides. Repeats of the same events never run an act-first action twice, and an incident resolved as benign has any act-first action still in effect reverted first. Approve runs the plan, re-checks policy, and confirms each action. Reject runs nothing and re-triages the incident: the Analyst re-runs triage, the Prognostic forecast is redone, and the Orchestrator proposes a new plan that never includes an action a reviewer rejected for this incident (the guardrail cannot bring one back either). The new plan waits at the gate again. With Claude review on, a rejected incident is always reviewed, whatever the rules decided, and Claude sees the reviewer's reason and the rejected actions. If re-triage or that review finds the incident benign, it is resolved automatically with a note saying why, so it needs no further decision. Claude still never lowers a rule verdict on its own; it closes an incident only after a human has rejected the response. Either decision is also a training step (partial_fit), and is logged to Orchestrator_Agent/feedback/decisions.jsonl (not in git) for the next full retrain. Online updates are saved to Orchestrator_Agent/models/orchestrator_mlp.local.joblib on that machine (not in git), never to the shared model, so analysts' decisions never change the file in the repository. The local copy is used while it matches the shared model's training run; after a retrain it is ignored. Each decision is also stored per action and target, and the model reads that decision history as input: for every action it is given how often analysts approved or rejected that action on earlier incidents with the same rule and the same target (host, account, source IP or file). The incident drawer lists that history under the response. The training datasets have no human decisions, so these inputs only start to carry weight as analyst decisions accumulate through online updates and retrains. If the Analyst confirms a threat (malicious, confidence 0.8 or more) and the model proposes no containment, isolating the host is still proposed and marked as a guardrail. Without a model file, the former score thresholds on the Prognostic forecast decide and the dashboard says so. They isolate the host at a forecast of 60 or more. The 85 threshold for also disabling the account is almost never reached without the removed Business Impact agent: a public source address caps the forecast at 76. GET /orchestrator/status shows which is in use; POST /incidents/{incident_id}/decision takes {"decision": "approve" | "deny", "reviewer", "reason"}.

Training data: the OTRF Security-Datasets (Mordor) Windows recordings are replayed through this pipeline, so each example is an incident exactly as the Orchestrator sees it live. Mordor labels whole recordings with ATT&CK techniques, not responses. Labels therefore come from MITRE D3FEND, which lists the countermeasures for each technique (for example, Account Locking -> disable_user, Inbound Traffic Filtering -> block_ip). An incident gets those labels only if the Analyst rates it actionable and its own ATT&CK evidence shares a tactic with the recording. Mordor is almost all attack recordings, so the model also needs to learn when not to act. WitFoo Precinct6 supplies that: 758,000 Windows Security events of live production traffic from its 2M-signal release, replayed the same way. Every incident our pipeline raises on that traffic (4,065 from 161 host-days, most of them rated "suspicious" by the Analyst) is a "no containment" example, because WitFoo's own correlation engine found nothing there worth an incident. Incidents built from rows WitFoo marked malicious are left out, and so are the few our Analyst rated malicious (the two disagree, so neither label is trusted). WitFoo's malicious rows are mostly firewall and cloud flow logs, which this pipeline does not ingest, so they are not used as attack examples.

Neither Mordor nor WitFoo contains a malware drop, so file responses come from the EMBER2024 test split that the Sentinel malware classifier was evaluated on. 2,000 malware files and 60,000 benign files are scored by Sentinel's real scanner, and every flagged file is opened as an incident. Malware gets the D3FEND countermeasures for its family's ATT&CK techniques and for T1204.002 (User Execution: Malicious File), which include quarantining the file. The 623 benign files the scanner flagged by mistake get "no action". Malware folds are grouped by family, so results are on families the model has not seen.

The three datasets carry equal total weight in training, and each action's threshold is tuned for its average F1 across the datasets that contain it, each scored together with the WitFoo traffic. Evaluation holds out whole recordings, host-days and malware families (5-fold GroupKFold):

- Real production traffic (WitFoo): containment proposed for 0.9% of incidents, against 21% for the former thresholds.
- Malware from unseen families: quarantine precision 1.00, recall 0.94.
- Mordor attacks: micro F1 0.60 against 0.20 for the former thresholds (isolate 0.62, block IP 0.62, disable user 0.48).
- Benign files the scanner flagged by mistake: 12% get a quarantine proposal. These are the files the scanner rated "malicious" with high confidence, which the Orchestrator cannot tell apart from real malware; the human verification gate is where they are caught. For files rated only "suspicious", quarantine is never proposed.

Brute force from the internet is still thin: the model isolates the host but does not yet propose blocking the IP or disabling the account.

To rebuild, install Orchestrator_Agent/requirements.txt and run, from the repository root (all in Orchestrator_Agent): download_mordor.py and build_dataset.py (about 60 MB, a few minutes), download_witfoo.py and build_witfoo_dataset.py (about 125 MB, about 7 minutes), build_malware_dataset.py (needs the vectorized EMBER2024 features from Sentinel_Agent/malware_classifier/build_features.py, set with EMBER2024_DIR; about 15 minutes), then train_orchestrator.py. Metrics are written to Orchestrator_Agent/models/orchestrator_metrics.json.

Run locally

Run these commands from backend/. The core workflow uses only the Python standard library:

python agents.py
python -m unittest discover -s tests -v

Install optional runtime dependencies and start the API:

python -m pip install -r requirements.txt
uvicorn api:app --reload

The API exposes:

GET /health

POST /events

POST /ingest/windows — collect from this host, detect anomalies, and open incidents

POST /ingest/document — do the same for a saved gatherer JSON export

GET /incidents

GET /incidents/{incident_id}

POST /live/start, POST /live/stop, GET /live/status — live detection: poll this host's Event Viewer every 30 seconds and ingest new events (the "Start live detection" button on the dashboard)

GET /scan/status — whether the malware scanner and its models are loaded

POST /scan/path — scan a file on the server, e.g. {"path": "C:\\Users\\bob\\Downloads\\setup.exe"}

POST /scan/upload?filename=setup.exe — scan a file sent as the raw request body (application/octet-stream)

Offline ADFA-LD benchmark

Download and extract **ADFA-LD** from the [UNSW dataset page](https://research.unsw.edu.au/projects/adfa-ids-datasets).
The old ADFA link may redirect to the university homepage. This benchmark supports the Linux integer system-call traces, not ADFA-WD or Windows Security event exports.
If the official download is unavailable, a [community mirror](https://github.com/verazuo/a-labelled-version-of-the-ADFA-LD-dataset) contains `ADFA-LD.zip`. It is not an authenticated UNSW distribution. From the repository root:

```powershell
New-Item -ItemType Directory -Path datasets -Force | Out-Null
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/verazuo/a-labelled-version-of-the-ADFA-LD-dataset/master/ADFA-LD.zip" -OutFile "datasets/ADFA-LD.zip"
Expand-Archive -LiteralPath "datasets/ADFA-LD.zip" -DestinationPath "datasets"
```

The inspected mirror archive has SHA-256 `58D625470749344843A7F730B0875CE9B8769F6FA48F18DC4A92BD07C342EAD5`. This records the tested copy, not authenticity against the publisher. Its traces include two distinct contents with conflicting benign/attack labels. To exclude those contents from every split and record the exclusions, run:

```powershell
python backend/benchmark_adfa.py --data "datasets/ADFA-LD" --output "benchmark-results/adfa-ld" --exclude-label-conflicts
```

The default remains to stop on conflicting labels. Reports after exclusion and deduplication describe a filtered dataset, not the unmodified original benchmark.
The publisher grants academic research use and prohibits commercial use; consult its terms and cite the listed papers when reporting research.

Place the extracted files under a directory such as:

```text
datasets/ADFA-LD/
  Training_Data_Master/
  Validation_Data_Master/
  Attack_Data_Master/
```

From the repository root, run (Python standard library only):

```powershell
python backend/benchmark_adfa.py --data "datasets/ADFA-LD" --output "benchmark-results/adfa-ld"
```

If extraction adds an extra directory level, point `--data` at the directory directly containing those three folders. No backend server, administrator access, VM, or RustDesk connection is required.

The runner fits an unseen-system-call-pair baseline on normal training traces. It splits unique normal validation traces into benign calibration and held-out test subsets by content hash, then evaluates the held-out benign traces and all attack traces. Exact duplicates are excluded across partitions; conflicting labels fail explicitly. Related benign sessions may remain across splits, since this runner does not infer their session identities. All prefixes from a trace stay in the same split. Attack traces are never used for fitting or threshold selection.

At 25%, 50%, 75%, and 100% of each trace, it selects separate detector and prognostic thresholds on benign calibration data with a default target false-positive rate of 5%. Decisions use `score > threshold`; ties may make the achieved calibration rate lower. Held-out false-positive rates can differ. Change the target with `--target-fpr 0.01` before evaluating, rather than tuning it on test results.

Inspect `report.json` for precision, recall, F1, false-positive rate, average precision (a non-interpolated PR summary), confusion counts, and per-family recall. `predictions.csv` records each trace, prefix, label, scores, decisions, risk path, and confidence. Family names are inferred by removing trailing run numbers from attack directory names; verify these against your archive. Dataset labels and paths stay outside the agent input.

The real `PrognosticAgent` receives one neutral event per trace and the detector score as incident risk. There is no IP evidence, so its score is the detector score multiplied by 0.7 and rounded; it should not add ranking value and rounding may create ties. Its fixed path templates and constant 0.60 confidence are not learned predictions or calibrated probabilities. This measures **attack classification from partial traces**, not attack onset, elapsed-time lead, or future attack stages. The adapter deliberately bypasses Sentinel/Analyst severity heuristics to isolate this comparison and never invokes response actions.

Benchmark verification with small synthetic fixtures:

```powershell
cd backend
python -m unittest tests.test_benchmark_adfa -v
```

Real responses on a lab VM (Windows Firewall and PowerShell)

By default every response action is simulated. With SOC_RESPONSE_MODE=windows the Orchestrator's actions really run, using only the Windows Firewall and PowerShell, on the hosts listed in SOC_RESPONSE_TARGETS (for example your lab VM). Every other host stays simulated, and results say which connector ran (real or simulated). The backend reaches the VM with PowerShell remoting (WinRM), so run it on a separate machine from the VM: the machine running the SOC Assistant is never isolated.

What each action does, and its undo:

- Isolate / release: Windows Firewall rules in the group "SOC Assistant isolation" block all traffic except to and from the SOC server, which can still release the machine. The firewall is switched on for every profile and its previous state is saved, so release restores it.
- Block / unblock an IP: Windows Firewall block rules on the affected machine. The SOC server's own address and loopback are never blocked.
- Disable / enable an account: local Windows accounts on the affected machine (domain accounts are refused). Undo re-enables only an account that was enabled before.
- Quarantine / restore a file: the file is moved to C:\ProgramData\SOCAssistant\Quarantine\<sha256>\ on that machine, in a folder only SYSTEM and Administrators can open, renamed with a .quarantined extension so it cannot be started by mistake. Its original path and permissions are recorded, and restore puts it back exactly.

Undoing an isolation by hand. Whenever a machine is isolated, the incident shows the steps under "If you need to undo the isolation by hand", and the same steps are saved on the machine at C:\ProgramData\SOCAssistant\HOW-TO-RELEASE-ISOLATION.txt:

1. Open the machine's own console. For a VM, use the Hyper-V, VMware or VirtualBox console window, which works without a network.
2. Open PowerShell as Administrator.
3. Run: powershell -ExecutionPolicy Bypass -File C:\ProgramData\SOCAssistant\release-isolation.ps1
   If that file is missing: Remove-NetFirewallRule -Group 'SOC Assistant isolation'
   Or open wf.msc and delete the inbound and outbound rules named "SOC Assistant isolation - ...".

From the dashboard, rejecting the response runs the same release remotely.

Setting up the lab VM (once, in PowerShell as Administrator on the VM):

    Enable-PSRemoting -Force
    # Workgroup VM with a local admin account: let remote admin sessions run elevated
    Set-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System -Name LocalAccountTokenFilterPolicy -Value 1
    # Allow WinRM from the SOC server on every network profile
    Set-NetFirewallRule -Name WINRM-HTTP-In-TCP* -RemoteAddress Any

And on the SOC server (PowerShell as Administrator), trust the VM and test the connection:

    Start-Service WinRM
    Set-Item WSMan:\localhost\Client\TrustedHosts -Value '<VM name or IP>' -Force
    Invoke-Command -ComputerName <VM name or IP> -Credential (Get-Credential) { hostname }

Then start the backend with:

    SOC_RESPONSE_MODE=windows
    SOC_RESPONSE_TARGETS=<VM name>          (comma-separated; must match the host name in the VM's events)
    SOC_REMOTE_USER=<VM name>\<admin user>  (optional: otherwise the current Windows account is used)
    SOC_REMOTE_PASSWORD=<password>          (lab only; it is passed to PowerShell through an environment variable)
    SOC_SERVER_ADDRESSES=<SOC server IP>    (optional: the address the VM sees; otherwise worked out from the route to the VM)

GET /response/status shows the mode and target hosts, and POST /response/check?host=<VM> runs a read-only check (connection, administrator rights, firewall state, whether it is isolated). To try it without an attack, use dev mode: the test scenarios and malware demo take a host parameter, so running them with host=<VM name> sends real actions to the VM (the malware demo quarantines a file path that does not exist on the VM, so that step reports file not found).

A real action that fails (VM unreachable, missing rights, file not found) is shown on the incident with its error; approving the response retries it.

Future work: observation mode. Before trusting act-first on a real network, run in an observe-only mode for a few weeks, record what the Orchestrator would have done, have analysts decide those cases, and set the act-first levels from the results.

Safety and governance

Adapters are simulated unless SOC_RESPONSE_MODE=windows (see Real responses on a lab VM). Connectors should be added only behind the policy engine and audit log. Production deployments should add authentication, authorization, secret management, rate limiting, approval identity verification, two-person approval for high-impact actions, rollback procedures, data minimization, and adversarial testing.

Recommended governance mappings include MITRE ATT&CK for adversary behavior, MITRE D3FEND for defensive techniques, and NIST CSF Respond/Recover functions for incident handling.

Replacing the baselines

ml_models.py intentionally provides explainable local baselines. A production experiment can replace them with Isolation Forest or XGBoost, calibrate confidence on held-out data, version the artifacts, and evaluate drift. LlamaIndex can replace lexical retrieval, while Cognee can replace the lightweight reasoning graph. The interfaces should remain bounded by the deterministic policy engine.
