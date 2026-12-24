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

