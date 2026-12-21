"""Group Microsoft's GUIDE dataset into one row per incident for the Analyst's verdict network.

GUIDE (Freitas et al., arXiv 2407.09017, CDLA-2.0) has one row per piece of evidence. Security
teams graded its incidents TruePositive, BenignPositive or FalsePositive. Incidents with no
grade are left out.

Usage (from the repository root; the Kaggle download holds GUIDE_Train.csv and GUIDE_Test.csv):
    python Analyst_Agent/build_guide_incidents.py --guide-dir C:/path/to/archive
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

import pandas as pd

DATA_DIR = Path(__file__).resolve().parent / "data"
KEY = ["OrgId", "IncidentId"]
# GUIDE fills an absent value with one fixed ID per column; any other value means it is present.
PLACEHOLDERS = {
    "host": {"DeviceId": "98799", "DeviceName": "153085"},
    "user": {"AccountSid": "441377", "AccountUpn": "673934", "AccountObjectId": "425863", "AccountName": "453297"},
    "source_ip": {"IpAddress": "360606"},
    "file": {"Sha256": "138268", "FileName": "289573"},
    "registry": {"RegistryKey": "1631"},
}
COLUMNS = [*KEY, "AlertId", "Timestamp", "Category", "MitreTechniques", "IncidentGrade", "EntityType", *(c for group in PLACEHOLDERS.values() for c in group)]


def kebab(name: str) -> str:
    """'CommandAndControl' -> 'command-and-control', as ATT&CK writes its tactics."""
    return re.sub(r"(?<!^)(?=[A-Z])", "-", name).lower()


def joined(pairs: list[pd.DataFrame], column: str) -> pd.Series:
    """The distinct values of a column for each incident, separated by semicolons."""
    return pd.concat(pairs).drop_duplicates().sort_values(column).groupby(KEY)[column].agg(";".join)


def build(path: Path) -> pd.DataFrame:
    parts, techniques, categories, alerts = [], [], [], []
    for chunk in pd.read_csv(path, usecols=COLUMNS, dtype=str, chunksize=1_000_000):
        chunk = chunk[chunk["IncidentGrade"].notna()]
        frame = chunk[[*KEY, "Timestamp", "IncidentGrade"]].copy()
        for name, columns in PLACEHOLDERS.items():
            frame[name] = pd.concat([chunk[c].notna() & (chunk[c] != absent) for c, absent in columns.items()], axis=1).any(axis=1)
        frame["process"] = chunk["EntityType"] == "Process"
        parts.append(frame.groupby(KEY).agg({"Timestamp": "min", "IncidentGrade": "first", **{n: "max" for n in [*PLACEHOLDERS, "process"]}}))
        named = chunk.loc[chunk["MitreTechniques"].notna(), [*KEY, "MitreTechniques"]].drop_duplicates()
        techniques.append(named.assign(MitreTechniques=named["MitreTechniques"].str.split(";")).explode("MitreTechniques").drop_duplicates())
        categories.append(chunk.loc[chunk["Category"].notna(), [*KEY, "Category"]].drop_duplicates())
        alerts.append(chunk[[*KEY, "AlertId"]].drop_duplicates())
        print(f"  {path.name}: {sum(map(len, parts)):,} partial incidents", flush=True)
    merged = pd.concat(parts).groupby(level=[0, 1]).agg({"Timestamp": "min", "IncidentGrade": "first", **{n: "max" for n in [*PLACEHOLDERS, "process"]}})
    merged["techniques"] = joined(techniques, "MitreTechniques")
    merged["tactics"] = joined(categories, "Category").map(lambda v: ";".join(map(kebab, v.split(";"))))
    merged["alerts"] = pd.concat(alerts).drop_duplicates().groupby(KEY).size()
    return merged.fillna({"techniques": "", "tactics": ""}).reset_index()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--guide-dir", type=Path, required=True, help="folder holding GUIDE_Train.csv and GUIDE_Test.csv")
    args = parser.parse_args()
    DATA_DIR.mkdir(exist_ok=True)
    for split in ("Train", "Test"):
        rows = build(args.guide_dir / f"GUIDE_{split}.csv")
        rows.to_csv(DATA_DIR / f"guide_incidents_{split.lower()}.csv.gz", index=False)
        print(f"{split}: {len(rows):,} incidents from {rows['OrgId'].nunique():,} organisations {rows['IncidentGrade'].value_counts().to_dict()}", flush=True)


if __name__ == "__main__":
    main()
