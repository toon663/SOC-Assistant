# LANL Cyber1 converter

This is an offline converter for the official [LANL Comprehensive Multi-Source Cyber-Security Events](https://csr.lanl.gov/data/cyber1/) release. It does not download data.

Place these files in one directory:

```text
auth.txt.gz
proc.txt.gz
dns.txt.gz
flows.txt.gz
redteam.txt.gz
```

Run from the repository root:

```powershell
python -m Prognostic_Agent.datasets.lanl_cyber1.converter `
  --input-dir datasets/lanl-cyber1 `
  --output Prognostic_Agent/private/training/lanl-cyber1.json
```

The converter writes the dataset, a `.manifest.json`, and a `.split.json` file beside the output. Rows use the Prognostic training contract and are labeled only when a matching red-team event is observed within the future 24-hour horizon. Windows without complete future coverage are counted as `unknown` and excluded from the labeled rows.

Features are computed from events at or before each snapshot. The converter uses hourly windows, a 24-hour lookback, and a 24-hour horizon by default. Campaign/entity groups are assigned chronologically to train, validation, and test splits; a group never appears in more than one split.

The LANL-derived `triage_score` and `detector_score` are documented proxies, not production Analyst scores. Use this dataset for pretraining and temporal validation, then retrain or calibrate with reviewed project-specific outcomes before promotion.

## Checkpoints and recovery

The converter now keeps a persistent SQLite workspace beside the output. For
`lanl-cyber1.json`, this is `lanl-cyber1.checkpoint.sqlite3`. Re-run the same
command after an interruption to resume automatically. No `--resume` flag is
needed. Do not delete the workspace or its SQLite journal while recovering.

- Aggregates, input position, counts and maximum event time commit together
  every **100,000 normalized events**, and at each source boundary. At most the
  uncommitted interval needs re-aggregation after a crash.
- `--checkpoint-every N` changes this interval. Smaller intervals trade more
  disk synchronization for less lost work and smaller transactions.
- `--checkpoint-db PATH` places the persistent workspace on another local
  drive. Keep this path the same when resuming. Use a **new** path to start a
  fresh run; existing checkpoints are never automatically deleted.
- Restart validation checks input absolute paths, sizes and modification times,
  feature mapping version, aggregation window and event limit. These must match.
  Inputs must remain immutable; size/mtime validation is not a content hash.
- Completed sources are skipped. Seeking within a gzip source can still take
  time to decompress the prefix, but those events are not aggregated again.
- Completed aggregation is retained even if row building or export fails.
  Row building stores generated rows and commits progress per entity in the same
  workspace. It resumes after the last committed entity. Label counts and group
  assignments commit with the rows, so interrupted entities are retried without
  duplicates. Export restarts using the stored rows.
- A separate `.lock` SQLite file prevents simultaneous writers to the same
  checkpoint. Its OS lock is automatically released when the process exits.

SQLite uses rollback journaling, full synchronization, a 64 MiB suggested page
cache and disk-backed temporary tables instead of the old unsafe journaling-off
configuration. Row building uses rolling lookback windows rather than loading
each entity's full history. Output rows and their canonical hash are streamed
from SQLite rather than materializing all rows or a full JSON string in memory.
Memory still depends on the active lookback window and group/split metadata.

Failures emit a full traceback plus SQLite extended error name/code (when
available), stage, operation, source, attempted and last committed event counts,
checkpoint path/size, free disk bytes (when available), SQLite version and UTC
timestamp. The same diagnostic is appended to
`lanl-cyber1.checkpoint.sqlite3.errors.jsonl`, independently of redirected console
logs. If this log cannot be written, diagnostics still go to stderr. A forced
process kill cannot write an error log, but previously committed checkpoints
remain recoverable.

Old temporary databases from the previous converter are not compatible
checkpoints. This change cannot restore progress from the earlier failed run.

## Training large completed conversions

The standard `train_progression` trainer loads exported JSON in memory. For full
LANL conversions, reuse the completed SQLite rows instead:

```powershell
python -u -B -m Prognostic_Agent.train_progression_stream `
  --checkpoint-db Prognostic_Agent/private/training/lanl-cyber1.checkpoint.sqlite3 `
  --manifest Prognostic_Agent/private/training/lanl-cyber1.manifest.json `
  --test-fraction 0.25 `
  --split-note Exploratory_holdout_adjusted_after_label_support_check `
  --model-output Prognostic_Agent/private/models/lanl-cyber1-progression.joblib `
  --metadata-output Prognostic_Agent/private/models/lanl-cyber1-progression.metadata.json
```

This opens the conversion read-only and processes 25,000 rows per batch
(`--batch-size`), using all training rows rather than subsampling. Memory grows
with batch size and the group map, not the full evidence/row count. It uses a
chronological whole-group 80/20 holdout (ties ordered by group ID), fits scaling
and balanced class weights on training data only, and runs incremental logistic
SGD (`SGDClassifier(loss="log_loss")`, not the standard trainer's batch optimizer).
Missing values are zero-imputed with a separate missing indicator for every
feature. No held-out data is used to fit preprocessing or the classifier.

There are three full sequential passes: validation/scaling, fitting, evaluation.
`--epochs` controls fitting passes (default 1). Interrupted training restarts;
conversion and generated rows remain intact. The dataset fingerprint is taken
from the converter manifest and is explicitly marked as not recomputed.

Confusion-matrix, threshold and Brier metrics are exact streaming accumulations.
ROC AUC and average precision use 65,536 probability bins and are explicitly
identified as approximations in metadata. Model artifacts remain uncalibrated
offline candidates; training never deploys them. Inspect minority-class recall
and precision, not accuracy alone, for the extremely imbalanced LANL labels.

For the current full conversion, the newest 20% of groups contain no positive
labels. The newest 25% contain 50 positives, leaving 284 in training. The command
above uses that adjusted cutoff without shuffling or splitting groups. Because
the cutoff was selected after inspecting label support, treat these metrics as
exploratory, not an untouched final test. `--split-note` preserves this rationale
in the saved model metadata. Other exports must check their own label support;
the trainer still refuses single-class training or evaluation partitions.

