import sqlite3
import unittest

from Prognostic_Agent.training_dataset import (
    build_dataset,
    initialize,
    record_outcome,
    record_snapshot,
)


START = "2026-01-01T00:00:00Z"
END = "2026-01-02T00:00:00Z"
LATE = "2026-01-03T00:00:00Z"


class TrainingDatasetTests(unittest.TestCase):
    def setUp(self):
        self.connection = sqlite3.connect(":memory:")
        self.addCleanup(self.connection.close)
        initialize(self.connection)

    def snapshot(self, incident, environment="test", **changes):
        record_snapshot(self.connection, environment, {
            "incident_id": incident, "group_id": "case-1", "forecast_at": START,
            "features": {"triage_score": 42, "event_count": 2}, "baseline_score": 35,
        } | changes)

    def outcome(self, incident, **changes):
        record_outcome(self.connection, "test", {
            "incident_id": incident, "recorded_at": END, "evidence_ref": "review-1",
        } | changes)

    def dataset(self, as_of=END):
        return build_dataset(self.connection, "test", as_of=as_of)

    def test_labels_require_observed_evidence_and_precontainment_escalation(self):
        for incident in ("positive", "negative", "unknown", "censored", "outside"):
            self.snapshot(incident)
        self.outcome("positive", escalation_at=END, observed_stage="persistence")
        self.outcome("negative", continuous_observation_through=END)
        self.outcome("unknown", continuous_observation_through="2026-01-01T12:00:00Z")
        self.outcome("censored", continuous_observation_through=END, escalation_at=END,
                     observed_stage="persistence", contained_at="2026-01-01T05:00:00Z")
        self.outcome("outside", recorded_at=LATE, escalation_at=LATE,
                     observed_stage="persistence", continuous_observation_through=LATE)

        dataset = self.dataset(LATE)
        self.assertEqual(dataset["label_counts"], {
            "censored_containment": 1, "negative": 2, "positive": 1, "unknown_coverage": 1,
        })
        self.assertEqual({row["incident_id"]: row["escalates_within_24h"] for row in dataset["rows"]},
                         {"negative": 0, "outside": 0, "positive": 1})
        self.assertNotIn("observed_stage", dataset["rows"][0])

    def test_cutoff_blocks_late_evidence_and_corrections(self):
        self.snapshot("case")
        self.assertEqual(self.dataset(START)["label_counts"], {"pending_window": 1})
        self.outcome("case", continuous_observation_through=END)
        self.outcome("case", recorded_at=LATE, escalation_at=END, observed_stage="persistence")
        self.assertEqual(self.dataset()["rows"][0]["escalates_within_24h"], 0)
        self.assertEqual(self.dataset(LATE)["rows"][0]["escalates_within_24h"], 1)

    def test_immutable_retries_and_environment_isolation(self):
        self.snapshot("case")
        self.snapshot("case", forecast_at="2025-12-31T16:00:00-08:00")
        self.snapshot("case", environment="demo", baseline_score=12)
        with self.assertRaisesRegex(ValueError, "different content"):
            self.snapshot("case", baseline_score=99)
        self.outcome("case", continuous_observation_through=END)
        self.outcome("case", continuous_observation_through=END)
        with self.assertRaisesRegex(ValueError, "different content"):
            self.outcome("case", escalation_at=END, observed_stage="persistence")
        self.assertEqual(self.dataset()["rows"][0]["baseline_score"], 35)
        self.assertEqual(build_dataset(self.connection, "demo", as_of=END)["rows"], [])

    def test_rejects_non_prediction_features_and_invalid_outcomes(self):
        with self.assertRaisesRegex(ValueError, "features"):
            self.snapshot("case", features={"final_disposition": 1})
        self.snapshot("case")
        with self.assertRaisesRegex(ValueError, "at or before recorded_at"):
            self.outcome("case", continuous_observation_through=LATE)
        with self.assertRaisesRegex(ValueError, "after forecast_at"):
            self.outcome("case", escalation_at=START, observed_stage="persistence")
        with self.assertRaisesRegex(ValueError, "supplied together"):
            self.outcome("case", escalation_at=END)
        with self.assertRaisesRegex(ValueError, "initial snapshot"):
            self.outcome("missing")
        self.assertEqual(self.dataset()["label_counts"], {"unknown_coverage": 1})
