import json
from pathlib import Path
import tempfile
import uuid
import unittest

from Prognostic_Agent.train_progression import chronological_group_split, load_training_rows, train


def dataset_rows():
    rows = []
    for index in range(10):
        rows.append({
            "incident_id": f"incident-{index}",
            "group_id": f"group-{index}",
            "forecast_at": f"2026-01-{index + 1:02d}T00:00:00Z",
            "features": {"triage_score": 20 + index * 5, "event_count": index + 1},
            "escalates_within_24h": index % 2,
        })
    return {"schema_version": 1, "environment": "test", "as_of": "2026-02-01T00:00:00Z", "rows": rows}


class ProgressionTrainingTests(unittest.TestCase):
    def test_split_is_chronological_and_group_disjoint(self):
        rows = load_training_rows(self._write_dataset())[1]
        train_rows, test_rows = chronological_group_split(rows, 0.2)
        self.assertTrue(max(row["forecast_at"] for row in train_rows) < min(row["forecast_at"] for row in test_rows))
        self.assertTrue({row["group_id"] for row in train_rows}.isdisjoint({row["group_id"] for row in test_rows}))

    def test_trains_model_and_writes_provenance(self):
        source = self._write_dataset()
        stem = Path.cwd() / (".phase3-test-" + uuid.uuid4().hex)
        try:
            metadata = train(source, stem.with_suffix(".joblib"), stem.with_suffix(".json"))
            self.assertEqual(metadata["label"], "escalates_within_24h")
            self.assertEqual(metadata["split"]["method"], "chronological_group_holdout")
            self.assertTrue(stem.with_suffix(".joblib").is_file())
            self.assertTrue(stem.with_suffix(".json").is_file())
        finally:
            for path in (stem.with_suffix(".joblib"), stem.with_suffix(".json"), Path(source)):
                try:
                    path.unlink()
                except FileNotFoundError:
                    pass

    def test_rejects_single_class_dataset(self):
        path = self._write_dataset()
        try:
            payload = json.loads(Path(path).read_text())
            for row in payload["rows"]:
                row["escalates_within_24h"] = 0
            Path(path).write_text(json.dumps(payload))
            with self.assertRaisesRegex(ValueError, "both positive and negative"):
                load_training_rows(path)
        finally:
            Path(path).unlink(missing_ok=True)

    @staticmethod
    def _write_dataset():
        handle = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8")
        json.dump(dataset_rows(), handle)
        handle.close()
        return handle.name


if __name__ == "__main__":
    unittest.main()

