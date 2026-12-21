# SOC-Assistant
A multi-agent cybersecurity framework that combines Agentic AI, RAG, adaptive context engineering, MITRE ATT&amp;CK mapping, and human-in-the-loop safeguards to automate SOC alert triage and incident analysis.

# SOC Multi-Agent Cybersecurity Platform

See the [editable architecture diagram](docs/architecture.md) for the implemented workflow, human review gate and offline ADFA-LD evaluation.

This project models a human-supervised security operations workflow:

SIEM/EDR/IAM/TI -> Sentinel -> Analyst -> Prognostic -> Orchestrator
                                      |                         |
                                                         policy + approval

The system is designed to reduce alert fatigue while preserving analyst control. High-impact actions such as endpoint isolation, account disabling, and IP blocking require approval. Destructive data deletion is prohibited by the default policy.

Modules

agents.py — end-to-end Sentinel, Analyst, Prognostic, and Orchestrator workflow

analyst.py — Analyst agent triage rules: verdict, priority, correlation, and next steps

analyst_investigation.py — the Analyst's investigation: weighs explanations, chooses questions, follows the trail

analyst_memory.py — the Analyst's memory of how people decided matching incidents

analyst_model.py — the Analyst's verdict network: rates incidents and learns from human decisions

event_search.py — searchable record of ordinary events that the Analyst investigates with

sentinel_investigation.py — Sentinel's investigation loop: chooses checks, then opens, watches or dismisses an alert

sentinel_learning.py — adjusts Sentinel's anomaly score from analyst decisions

llm_analyst.py — Claude review of incidents the rules leave unresolved (optional)

models.py — validated boundary models

integrations.py — safe mock SIEM, EDR, IAM, and ticketing adapters

database.py — SQLite incident and audit persistence

policy_engine.py — deterministic safety and approval controls

evaluation.py — precision, recall, F1, false-positive rate, alert reduction, MTTR, and action safety

api.py — optional FastAPI service

config.py — environment-backed settings

windows_ingest.py — connects Event_Gatherer and Sentinel_Agent to the agent workflow

file_scan.py — static malware scanning of executables for the Sentinel agent

Windows event pipeline

Event_Gatherer -> Sentinel_Agent rules and Random Forest -> windows_ingest.py -> Sentinel investigation -> Analyst -> Prognostic -> Orchestrator -> SQLite and dashboard

Start the API from backend/ and use Collect and investigate on the dashboard, or call the API directly. Reading the Security log requires Administrator rights: double-click run_backend_admin.bat in the repository root, which requests elevation and serves the dashboard at http://127.0.0.1:8000/app/. Without elevation, System and Application are still collected and the response lists the Security error. Repeats are grouped into one incident per host, event, and user, and the alert shows the occurrence count and first and last seen times. Repeats in later scans update the open incident; once an incident has been acted on, a repeat opens a new one. Each incident stores its newest 50 events as evidence while the count stays exact. Events that were already processed are skipped, so lookback windows can overlap. Severity comes from Windows and threat-intel evidence; a Random Forest probability, when there is one, only adjusts the anomaly score. Threat intel is read from Sentinel_Agent/intel_cache and is never downloaded during a request.

Event_Gatherer/gatherer.py and Sentinel_Agent/anomaly_agent.py still work as standalone command-line tools.

Sentinel's Random Forest is trained once, offline, and saved in Sentinel_Agent/models. Collections load that file and never train. It scores process launches (Security event 4688) only, so Windows must be auditing process creation for it to run; every other event is judged by the rules alone and has no model score. A launch the model scores 0.8 or higher opens an incident even when no rule matches. If the model file is missing, the rules still run.

The training labels are inferred, not confirmed: attack launches come from Mordor recordings of known techniques, and normal ones from lab background and WitFoo production traffic. On attack families and production computers left out of training, the 0.8 threshold flags about 40% of attack launches and 3% of production launches. Sentinel_Agent/models/random_forest_metrics.json has the full results. To retrain, with Orchestrator_Agent/requirements.txt installed:

# The dataset scripts (download_*.py and build_*.py) are kept local and are not in git.
python Orchestrator_Agent/download_mordor.py
python Orchestrator_Agent/download_witfoo.py
python Sentinel_Agent/train_random_forest.py

Sentinel investigation

Alert -> pick the most useful check -> update the suspicion -> repeat -> open an incident, watch, or dismiss

Sentinel investigates each new alert before it opens an incident (sentinel_investigation.py). It starts from a probability that the alert is part of an attack, based on its severity. It then chooses the check expected to remove the most uncertainty for its cost, runs it, updates the probability with Bayes' rule, and repeats. It stops when the probability reaches 60% or falls to 5%, when its budget runs out, or when no check would tell it much. The checks are: signs of attacker tooling in the command lines, serious activity on the same computer within 30 minutes or a day, whether the same event, account and program (and, for file, share and process access, the same object) are normal for that computer, earlier analyst decisions, serious activity by the same account on other computers, the source address's reputation, and a malware scan of the program involved. The scan also covers programs installed as services or scheduled tasks; it only reads files on this computer, and a flagged file gets its own incident.

At 60% the alert opens an incident. At 5% it is dismissed, but a high-severity alert only if a check shows it is normal: a routine history, or past false alarms. Otherwise a high-severity alert opens an incident and any other is watched. Watched alerts are investigated again when they repeat or when something serious happens on the same computer. Some alerts always open an incident, whatever the checks find: critical events, cleared logs, audit policy changes, high-risk event types (SEED_SUSPICIOUS_EVENT_IDS), malware, known-exploited-vulnerability matches, launches the Random Forest flags, and patterns an analyst has called a real threat. Repeats of an alert with an open incident join it without a new investigation.

Every check, result and decision is stored. Incidents show them under How the Sentinel investigated. Withheld alerts are listed under Alerts held back on the dashboard, where an analyst can open any of them (GET /sentinel/withheld, POST /sentinel/withheld/{withheld_id}/open with {"reviewer"}).

Replayed on recorded logs, compared with opening an incident for every alert: on 97 Mordor attack recordings (2,861 alerts), Sentinel opened 1,610, watched 1,051 and dismissed 200. All 47 alerts the Analyst rates malicious and all 142 others with a containment proposal opened an incident; 260 of the other 849 suspicious ones were held back, and one recording (SharpView) opened no incident because its 7 alerts were only watched. On 13 WitFoo production computers with 6 or 7 days of logs, with incidents closed daily, Sentinel dismissed 27% of alerts in the first 3 days and 52% after that, none of them rated malicious or with a containment proposal. As a worst case, if everything on the attacked Mordor computers had already looked routine, the 47 malicious alerts would still open, but 32 of the 142 would be dismissed.

Limits: the starting probabilities and the weight of each check are set by hand, because no data set here labels single alerts as attack or normal. Sentinel needs 3 earlier days of history before it can call anything normal for a computer, and an attacker who repeats the same low-key action for days can come to look normal. Alerts sent straight to POST /events are not investigated and always open an incident.

Analyst triage

Sentinel incident -> analyst.py rule for the event (by log name and event ID) -> correlation with other activity on the host -> verdict, priority, and next steps -> Prognostic

The Analyst decides what each Sentinel incident actually is. It reads the Windows message fields (accounts, logon type, source address, command line, service path, group name) and gives a verdict: malicious, suspicious, or benign. It also assigns a priority from P1 to P4, a decision (escalate, investigate, or close), the ATT&CK techniques the evidence supports, and recommended next steps. The triage score is the sum of the listed findings, so every verdict can be traced to evidence. Rules cover failed and successful logons, privileged logons, log clearing, account creation, privileged group changes, service installs, scheduled tasks, process command lines (encoded PowerShell is decoded and scored), group enumeration, clock changes, Defender detections, and scanner malware hits. Other channels with no security indicators are classed as operational noise. Benign incidents are capped at a low score, so they forecast low and get the monitor playbook.

During ingest, each incident is correlated with the rest of the same collection and with recent incidents on the host. Related incidents are linked by ID: failed logons followed by a success from the same source, a new account added to Administrators, or a log cleared after other suspicious activity. The dashboard shows the verdict on each row and hides benign incidents by default (verdict filter), and the incident drawer shows the score breakdown, linked incidents, and next steps.

Analyst investigation

Rule verdict -> starting odds for each explanation -> ask the most useful question -> search the recorded events -> update the odds and follow new leads -> explanation, timeline and verdict

After the rule, the Analyst investigates incidents that name an account or a program (analyst_investigation.py). It weighs several explanations at once. For logons: someone is guessing the password, someone else is using the account, the user mistyped it, a service keeps using an old password, or normal use. For programs: an attacker's program, commands sent from another computer, an administrator at work, or normal activity. It asks the question expected to separate them best, such as whether a logon succeeded after the failures, what the session ran, what started a program, or where it connected. Answers add new leads to follow: from a program to its parent and its logon session, and from an account to its sessions on other computers. Once an attack looks likely, it also asks how far it went. It stops after 14 answers, or when no question is worth asking.

The incident drawer shows the likely explanation, each question and answer, the timeline, what was ruled out and why, and what the logs could not answer. If the evidence does not show whether it was an attack, the incident is marked undecided for a person (and goes to Claude, if Claude review is on). When later events involve an account, session, program or address the Analyst followed, it looks at undecided incidents from the past hour again.

Safeguards, enforced in code: the investigation only reads, and it never lowers a verdict a rule reached. It can raise one, if at least two separate clues point to an attack (three for malicious, or guessing followed by a logon). It can settle an incident no rule covers as benign only if its program is a recorded, ordinary launch of a fixed-purpose program from a protected folder, or the account signed in the way it usually does; shells, script hosts, administration tools and Office programs never qualify. The same command line counts as one clue however it was found, and "nothing found" counts only where that kind of event is recorded. Claude cannot lower a verdict the investigation raised.

Event store: every collection also saves a compact row for each event that could help explain an incident, whether or not Sentinel flagged it (event_search.py, the events table of the SQLite database). Rows hold fields such as the account, logon session, program, command line, target and address, not the full message. Command lines can contain passwords, so protect the database file. Rows are kept for 30 days, up to 300,000. Deleting all data with POST /dev/reset?scope=all also clears them. Nothing in the store is sent anywhere, with one exception: if Claude review is on, the short reason for a raised verdict is among the findings Claude receives.

Results on recorded logs. The questions and odds were developed on 65 Mordor attack recordings; 35 others were held back and run once at the end. On the held-back recordings with usable events (33), the Analyst named the recording's exact ATT&CK technique in 3, against 0 for the rules alone. On the development recordings (64) it was 19 against 2, so expect results like the held-back ones on new attacks. It raised 11 held-back incidents and all 11 were attack activity. It settled 21 as benign; 2 of those were wrong (Excel driven remotely by an attacker), which is why Office programs no longer qualify. On a random sample of normal WitFoo production traffic (30 computer-days, 88,552 events) it raised none of 202 incidents, and settled none. Across all Mordor recordings, incidents rated malicious rose from 47 to 93, and containment proposals from 189 to 211; on the WitFoo sample proposals fell from 9 to 7.

Limits: the odds are set by hand, because no data set here labels incidents with these explanations, so the percentages are estimates. The Analyst can only follow what Windows records. Program launches need process-creation auditing with command lines (event 4688), and connections, file writes and credential access mostly need Sysmon, whose log is not collected by default. The recordings hold few failed logons, so the logon explanations are checked mainly by unit tests. The Orchestrator's model was trained before this investigation existed and has not been retrained on its verdicts.

Analyst memory

Human decision -> stored with the kind of incident -> the next matching incident starts from those decisions

The Analyst remembers how people decided earlier incidents of the same kind (analyst_memory.py). Two incidents match when the same triage rule reached the same verdict and category for the same Windows event, program and confirmed ATT&CK techniques. The computer and account may differ, so a decision on one computer helps on the others. The hand-set starting odds count as one decision, and each real decision is added to them. False alarm counts as one decision; approving a plan that contains a response action counts as half a decision for a real threat, since someone may approve it to be safe. A rejected response is not remembered. The incident drawer lists the remembered decisions, with the reviewer and the reason, under What the Analyst remembers.

Safeguards, enforced in code: memory only moves the starting odds, within 15% to 75%. The investigation still needs evidence to change a verdict, and a rule's verdict is never lowered. Once a kind of incident has been a real threat, its odds are not lowered. Decisions are forgotten after 90 days. They are stored in the sentinel_feedback table of the SQLite database, so they survive a restart, and they are not sent to Claude. GET /analyst/status shows how many there are.

Results. On 60 GUIDE organisations in time order, starting every incident from the same odds (35%), memory alone separates real threats from the rest with an AUC of 0.91, or 0.85 if each grade arrives a day late (0.5 is guessing). That test matched incidents on the details GUIDE has and counted every grade as a full decision. On our recordings, the memory was taught with the 65 development Mordor recordings and 15 WitFoo computer-days, and tested on the held-back recordings and 15 other computer-days. It changed no verdict. Among incidents it remembered something about, the average final chance of an attack fell from 18% to 7% on normal traffic, and rose from 20% to 23% on attack recordings. The decisions in that test were derived from what each recording holds, not made by people.

Analyst verdict network

Rule-confirmed techniques -> neural network trained on Microsoft GUIDE -> chance of a real threat -> starting odds of the investigation; human decisions -> one training step each

The network (analyst_model.py, a scikit-learn MLPClassifier with layers of 64 and 32) learned from 602,984 incidents that security teams graded as a true positive, a benign positive or a false positive. It sees only what GUIDE and Windows incidents share: ATT&CK techniques and tactics, the kinds of things involved, and the number of alerts. Its rating moves the hand-set starting odds, within 15% to 75%. The safeguards of the investigation still apply. An incident without a confirmed technique is not rated. The Analyst's memory is applied after it. It is on by default; set SOC_ANALYST_NETWORK=false to turn it off. GET /analyst/status shows its state.

Learning: approving a plan that contains a response action teaches it a real threat, and False alarm a false positive. A rejected response teaches nothing, because it does not say what the incident was. Each decision is one training step (partial_fit) mixed with 300 stored GUIDE incidents, so that earlier learning is kept. The updated network is saved to Analyst_Agent/models/verdict_mlp.joblib and the decision is logged to Analyst_Agent/feedback/decisions.jsonl (not in git) for the next full training. It learns only while it is turned on.

Results on GUIDE's test set. Every organisation counts equally; a threat AUC of 0.5 is guessing.

| Test | Network | Logistic regression |
| --- | --- | --- |
| All test incidents (303,220) | 0.740 | 0.726 |
| Organisations not used to fit it (1,193) | 0.753 | 0.739 |
| Those organisations, incidents naming a computer (12,032) | 0.674 | 0.649 |
| Those organisations, every incident counted equally | 0.578 | 0.560 |
| Inside one of those organisations, on average | 0.644 | 0.623 |

Learning from decisions, on 60 of those organisations in time order: the AUC rises from 0.61 without learning to 0.88 with it, or 0.83 if each grade arrives a day late. A plain lookup table of earlier grades for incidents with the same features ranks them better still (0.93 and 0.88), so most of the gain comes from similar incidents repeating. That is why the Analyst also has the memory above. Two cautions. First, 814 of the 1,193 organisations, including all 60 in the learning test, helped choose settings through their earlier incidents; on the other 379, which nothing had seen, the network's AUC is 0.83, but that is only 465 incidents. Second, the choice to count organisations equally was made after a first test showed that the network did not carry over to new ones.

Effect on our own recordings: it has not improved verdicts so far. On the 32 held-back Mordor recordings and on the WitFoo sample it changed no verdict. On the 64 development recordings it changed 4 of 1,148 verdicts, lowering 3 attack incidents from malicious to suspicious and raising 1. Those recordings were used to develop the hand-set odds, so they favour the investigation without the network. Only 73 of 1,610 Mordor incidents have a confirmed technique to rate, and it rated all of them below GUIDE's average chance of a threat: GUIDE holds Microsoft Defender alerts, not Windows events.

To rebuild it, install Analyst_Agent/requirements.txt, then run build_guide_incidents.py (local only, not in git; with --guide-dir pointing to the GUIDE CSV files) and train_verdict.py from the repository root. All results are in Analyst_Agent/models/verdict_metrics.json.

Claude review (hybrid triage)

Rules triage every incident -> unresolved ones (suspicious, no matching rule, or low confidence) -> Claude investigates with read-only tools -> merged verdict -> Prognostic and Orchestrator re-run

Claude reviews only what the rules cannot settle. It investigates with read-only tools: the incident's own events, other activity on the same host, linked incidents, PowerShell decoding, and IP reputation. It returns a verdict, its reasoning, the evidence it cited, and next steps. The dashboard shows each review in the incident drawer, including the tool calls Claude made, and the drawer has an "Ask Claude to review" button for any incident.

Guardrails are enforced in code, not left to the model. Claude can raise a verdict, or decide one where no rule applies, but it never lowers a verdict a rule reached, even a low-confidence one: log text is partly attacker-controlled. A disagreement is flagged "needs human decision" instead. Reviews run in a background worker, so ingest and live detection never wait on the API. Repeats of a reviewed incident reuse its review, and an hourly cap limits spend. If the API refuses or fails, the rule verdict stands.

Claude review is off by default because it sends incident evidence (log messages, usernames, hostnames, IPs) to the Claude API. To turn it on, install requirements.txt, set ANTHROPIC_API_KEY, and start the backend with:

SOC_LLM_TRIAGE=auto — review unresolved incidents (all reviews every incident; off is the default)

SOC_LLM_MODEL=claude-opus-5-5, SOC_LLM_EFFORT=medium, SOC_LLM_MAX_REVIEWS_PER_HOUR=30 — optional

GET /llm/status reports the mode, queue, and outcomes; POST /incidents/{incident_id}/review asks for a review of one incident.

Malware scanning

Process-creation events (Security 4688, Sysmon 1) -> file_scan.py -> Sentinel_Agent/malware_classifier (LightGBM) -> malware_detected incident

During an ingest, the executables named in process-creation events are read (never executed) and scored by a LightGBM detector trained on the EMBER2024 Windows PE dataset. Files above the 1% false-positive threshold are "suspicious" (high severity) and above the 0.1% threshold "malicious" (critical). Flagged files are also classified into one of the 100 most common malware families (or "other"), and the family's typical MITRE ATT&CK techniques and tactics are attached for the Analyst and Prognostic agents. One incident is opened per host and file hash. Process-creation auditing (event 4688) must be enabled in Windows for this to see launches. If the models are not installed, ingest continues without malware scanning.

Dev mode (testing and demos)

Start the backend with run_backend_dev.bat (or set SOC_DEV_MODE=1) to show a Test scenarios panel on the dashboard. It injects synthetic Windows attack scenarios (brute force, log cleared, new admin account, service install, encoded PowerShell) through the full pipeline, with fresh record IDs each run, so nothing happens on the machine itself. A malware launch demo scores stored EMBER2024 test-set feature vectors (models/demo_vectors.npz, built by build_demo_vectors.py) with the real models, so no malware file is needed. Two resets are available: forget processed events (the next collection re-reports log records already seen) and wipe all incidents. Without dev mode the /dev endpoints are not registered. Never enable dev mode outside testing.

The models are not in git. To rebuild them (about 25 GB download, 105 GB extracted data, several hours of compute), install Sentinel_Agent/malware_classifier/requirements.txt and run, from the repository root: download_ember2024.py, build_features.py, train_detector.py, train_family.py, then build_family_profiles.py (all in Sentinel_Agent/malware_classifier). The download_*.py and build_*.py scripts are kept local and are not in git. Test metrics are written to models/detector_metrics.json and models/family_metrics.json.

Orchestrator agent (trained response model)

Analyst triage + Prognostic forecast + asset criticality -> orchestrator_model.py (MLP) -> playbooks.py (targets, policy) -> human verification gate -> external systems -> validation

The Orchestrator is a multi-label neural network (scikit-learn MLPClassifier) that scores four response actions for every incident: isolate the endpoint, disable the user, block the source IP, quarantine the file. An action is proposed when its score reaches the model's threshold and the incident names a target for it (a host, a human account, a remote source IP, or a file that is not a Windows system binary). Every proposed action is checked by policy_engine.py, with the model's score as its confidence, and waits at the human verification gate. Approve runs the plan, re-checks policy, and confirms each action. Reject runs nothing and sends the incident back for re-triage. False alarm runs nothing and closes the incident. Each decision is also a training step (partial_fit), and is logged to Orchestrator_Agent/feedback/decisions.jsonl (not in git) for the next full retrain. If the Analyst confirms a threat (malicious, confidence 0.8 or more) and the model proposes no containment, isolating the host is still proposed and marked as a guardrail. Without a model file, the former score thresholds decide and the dashboard says so. GET /orchestrator/status shows which is in use; POST /incidents/{incident_id}/decision takes {"decision": "approve" | "deny" | "false_alarm", "reviewer", "reason"}.

The same decision labels Sentinel's detection, in the sentinel_feedback table of the SQLite database. False alarm records "false_alarm" (weight 1.0). Approving a plan that contains a response action records "real_threat" (weight 0.5, since someone may approve only to be cautious). Rejecting a response, or approving a plan that only monitors, records nothing, because neither says whether the alert was right. Sentinel learns from these labels (sentinel_learning.py). It groups them by alert pattern: the same event type, source, host and user, or the same file for malware. After 3 decisions on a pattern, it raises or lowers the anomaly score of that pattern's next alert by up to 15 points, depending on how often the pattern was a real threat. This adjustment never suppresses an alert. In the investigation, 3 false alarms with no real threat count as evidence that an alert is normal, but cannot hold back the alerts that always open. One real-threat label stops a pattern from being lowered, and critical events, cleared logs and known-exploited-vulnerability matches are never lowered. Labels expire after 90 days. The adjustment reaches triage only for events no Analyst rule covers; for the others it changes only an input to the Orchestrator's model. The Random Forest and LightGBM models are not retrained, and labels cover only the incidents Sentinel opened, so they cannot show attacks it missed. GET /sentinel/feedback returns the label counts and what each pattern has learned.

Training data: the OTRF Security-Datasets (Mordor) Windows recordings are replayed through this pipeline, so each example is an incident exactly as the Orchestrator sees it live. Mordor labels whole recordings with ATT&CK techniques, not responses. Labels therefore come from MITRE D3FEND, which lists the countermeasures for each technique (for example, Account Locking -> disable_user, Inbound Traffic Filtering -> block_ip). An incident gets those labels only if the Analyst rates it actionable and its own ATT&CK evidence shares a tactic with the recording. Mordor is almost all attack recordings, so the model also needs to learn when not to act. WitFoo Precinct6 supplies that: 758,000 Windows Security events of live production traffic from its 2M-signal release, replayed the same way. Every incident our pipeline raises on that traffic (4,065 from 161 host-days, most of them rated "suspicious" by the Analyst) is a "no containment" example, because WitFoo's own correlation engine found nothing there worth an incident. Incidents built from rows WitFoo marked malicious are left out, and so are the few our Analyst rated malicious (the two disagree, so neither label is trusted). WitFoo's malicious rows are mostly firewall and cloud flow logs, which this pipeline does not ingest, so they are not used as attack examples.

Neither Mordor nor WitFoo contains a malware drop, so file responses come from the EMBER2024 test split that the Sentinel malware classifier was evaluated on. 2,000 malware files and 60,000 benign files are scored by Sentinel's real scanner, and every flagged file is opened as an incident. Malware gets the D3FEND countermeasures for its family's ATT&CK techniques and for T1204.002 (User Execution: Malicious File), which include quarantining the file. The 623 benign files the scanner flagged by mistake get "no action". Malware folds are grouped by family, so results are on families the model has not seen.

The three datasets carry equal total weight in training, and each action's threshold is tuned for its average F1 across the datasets that contain it, each scored together with the WitFoo traffic. Evaluation holds out whole recordings, host-days and malware families (5-fold GroupKFold):

- Real production traffic (WitFoo): containment proposed for 0.9% of incidents, against 21% for the former thresholds.
- Malware from unseen families: quarantine precision 1.00, recall 0.94.
- Mordor attacks: micro F1 0.60 against 0.20 for the former thresholds (isolate 0.61, block IP 0.64, disable user 0.50).
- Benign files the scanner flagged by mistake: 12% get a quarantine proposal. These are the files the scanner rated "malicious" with high confidence, which the Orchestrator cannot tell apart from real malware; the human verification gate is where they are caught. For files rated only "suspicious", quarantine is never proposed.

Brute force from the internet is still thin: the model isolates the host but does not yet propose blocking the IP or disabling the account.

To rebuild, install Orchestrator_Agent/requirements.txt and run, from the repository root (all in Orchestrator_Agent): download_mordor.py and build_dataset.py (about 60 MB, a few minutes), download_witfoo.py and build_witfoo_dataset.py (about 125 MB, about 7 minutes), build_malware_dataset.py (needs the vectorized EMBER2024 features from Sentinel_Agent/malware_classifier/build_features.py, set with EMBER2024_DIR; about 15 minutes), then train_orchestrator.py. The download_*.py and build_*.py scripts are kept local and are not in git. Metrics are written to Orchestrator_Agent/models/orchestrator_metrics.json.

Run locally

Run these commands from backend/. The core workflow uses only the Python standard library:

python agents.py
python -m unittest discover -s tests -v

Install optional runtime dependencies and start the API (the same file covers the Sentinel_Agent command-line tools):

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

Safety and governance

The current adapters are simulated. Connectors should be added only behind the policy engine and audit log. Production deployments should add authentication, authorization, secret management, rate limiting, approval identity verification, two-person approval for high-impact actions, rollback procedures, data minimization, and adversarial testing.

Recommended governance mappings include MITRE ATT&CK for adversary behavior, MITRE D3FEND for defensive techniques, and NIST CSF Respond/Recover functions for incident handling.
