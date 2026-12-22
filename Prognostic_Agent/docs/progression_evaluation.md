# Prognostic progression evaluation

The 24-hour progression model predicts `escalates_within_24h`. Evaluation is
offline and uses a chronological group holdout so related campaigns/entities do
not cross the train/test boundary.

Run the benchmark with:

```powershell
python -B -m Prognostic_Agent.evaluate_progression `
  --input Prognostic_Agent/private/training/lanl-cyber1.json `
  --output Prognostic_Agent/private/models/progression_benchmark.json
```

The report compares the majority prevalence predictor, the existing
deterministic baseline, a reduced logistic model, and the full shared-feature
logistic model. It reports ROC-AUC, PR-AUC, precision, recall, F1, Brier score,
calibration error, and test inference timing.

LANL is an external/pretraining source. Promotion requires a separate reviewed
project-outcome test set and a human approval manifest.
