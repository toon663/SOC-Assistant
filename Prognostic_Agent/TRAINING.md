# Progression training data

The first target is analyst-confirmed escalation in the 24 hours after the
initial forecast, before any recorded containment. The agent-local CLI stores
snapshots and review annotations in a separate SQLite database under
`Prognostic_Agent/private/training`. Capture the snapshot when the forecast is
issued. Reconstructing one from a later incident record can leak future evidence.
This CLI currently takes explicitly supplied records.

Save an initial snapshot as `Prognostic_Agent/private/training/snapshot.json`.
Use opaque IDs, with the same `group_id` for related incidents so evaluation can
keep them together.

```json
{
  "incident_id": "incident-1",
  "group_id": "case-1",
  "forecast_at": "2026-01-01T00:00:00Z",
  "features": {"triage_score": 64, "detector_score": 0.6, "event_count": 3},
  "baseline_score": 48
}
```

Supported features are `triage_score` and `ip_reputation_score` (0–100),
`detector_score` (0–1), and nonnegative integer `event_count` and
`correlation_count`. Omit unavailable features. The optional 0–100
`baseline_score` is the rule score for later comparison.

Save an analyst review as `Prognostic_Agent/private/training/outcome.json`.
Use an opaque evidence reference. The following is a full-window negative
review with no confirmed escalation and no containment in the window.

```json
{
  "incident_id": "incident-1",
  "recorded_at": "2026-01-02T08:00:00Z",
  "evidence_ref": "review-1",
  "continuous_observation_through": "2026-01-02T00:00:00Z"
}
```

For a confirmed escalation, supply both `escalation_at` and `observed_stage`.
For containment, supply `contained_at`. Only set
`continuous_observation_through` if monitoring ran without gaps from the
forecast through that timestamp. An outcome revision contains the full
current annotation and uses a new `recorded_at`, which represents when the
review became available.

```powershell
python -B -m Prognostic_Agent.training_dataset --environment test record-snapshot Prognostic_Agent/private/training/snapshot.json
python -B -m Prognostic_Agent.training_dataset --environment test record-outcome Prognostic_Agent/private/training/outcome.json
python -B -m Prognostic_Agent.training_dataset --environment test export --as-of 2026-01-03T00:00:00Z --output Prognostic_Agent/private/training/dataset.json
```

The export contains only positive and negative examples. Summary counts show
pending windows, incomplete coverage, and containment-censored cases. Evidence
references and review fields stay in the local database. Exact retries are
idempotent and exports use new filenames.
