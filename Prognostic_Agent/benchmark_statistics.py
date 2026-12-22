"""Uncertainty estimates for grouped Prognostic benchmark results."""

from __future__ import annotations

import random
from collections import defaultdict


def grouped_bootstrap(labels, scores, groups, *, iterations=1000, seed=0, threshold=0.5):
    """Return percentile confidence intervals by resampling whole groups."""
    from sklearn.metrics import average_precision_score, brier_score_loss, f1_score, roc_auc_score

    grouped = defaultdict(list)
    for label, score, group in zip(labels, scores, groups):
        grouped[group].append((label, score))
    names = list(grouped)
    if len(names) < 2:
        return {}
    rng = random.Random(seed)
    values = defaultdict(list)
    for _ in range(iterations):
        sample = [names[rng.randrange(len(names))] for _ in names]
        pairs = [pair for name in sample for pair in grouped[name]]
        sampled_labels = [pair[0] for pair in pairs]
        sampled_scores = [pair[1] for pair in pairs]
        if len(set(sampled_labels)) < 2:
            continue
        decisions = [int(score >= threshold) for score in sampled_scores]
        values["roc_auc"].append(float(roc_auc_score(sampled_labels, sampled_scores)))
        values["average_precision"].append(float(average_precision_score(sampled_labels, sampled_scores)))
        values["f1"].append(float(f1_score(sampled_labels, decisions, zero_division=0)))
        values["brier_score"].append(float(brier_score_loss(sampled_labels, sampled_scores)))
    return {
        name: {"lower": round(sorted(items)[int(len(items) * 0.025)], 6),
               "upper": round(sorted(items)[max(0, int(len(items) * 0.975) - 1)], 6),
               "samples": len(items)}
        for name, items in values.items() if items
    }
