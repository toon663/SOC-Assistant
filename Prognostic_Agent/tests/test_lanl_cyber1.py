import unittest

from Prognostic_Agent.datasets.lanl_cyber1.converter import derive_campaigns, split_groups


class LanlCyber1Tests(unittest.TestCase):
    def test_campaigns_join_shared_entities_within_time_gap(self):
        events = [
            {"time": 10, "user": "U1", "source": "C1", "destination": "C2", "entity": "U1|C1"},
            {"time": 20, "user": "U1", "source": "C1", "destination": "C3", "entity": "U1|C1"},
            {"time": 100000, "user": "U2", "source": "C9", "destination": "C8", "entity": "U2|C9"},
        ]
        result = derive_campaigns(events, gap_seconds=100)
        self.assertEqual(result[0]["campaign_id"], result[1]["campaign_id"])
        self.assertNotEqual(result[0]["campaign_id"], result[2]["campaign_id"])

    def test_split_keeps_groups_disjoint(self):
        groups = {f"g{index}": index for index in range(10)}
        result = split_groups(groups, train_fraction=0.6, validation_fraction=0.2)
        self.assertEqual(set(result.values()), {"train", "validation", "test"})
        self.assertEqual([result[f"g{index}"] for index in range(6)], ["train"] * 6)
        self.assertEqual([result[f"g{index}"] for index in range(6, 8)], ["validation"] * 2)
        self.assertEqual([result[f"g{index}"] for index in range(8, 10)], ["test"] * 2)

