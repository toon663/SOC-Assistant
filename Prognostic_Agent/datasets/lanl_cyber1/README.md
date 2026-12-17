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

