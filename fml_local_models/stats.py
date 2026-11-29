# SPDX-License-Identifier: GPL-3.0-or-later
"""Small statistics helpers (standard library only)."""

import math
import random


def wilson(k, n, z=1.96):
    """Wilson 95 percent interval for k successes in n independent trials."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (max(0.0, (c - m) / d), min(1.0, (c + m) / d))


def cluster_bootstrap(groups, resamples=2000, seed=1):
    """Mean and 95 percent percentile interval of a 0/1 score, resampling whole groups.

    groups maps a group id (a fixture) to the list of scores for that fixture. Several prompt
    variants of one fixture are not independent, so the fixture, not the call, is the unit.
    """
    keys = sorted(groups)
    allv = [v for k in keys for v in groups[k]]
    if not allv:
        return {"n": 0, "mean": 0.0, "lo": 0.0, "hi": 0.0}
    rng = random.Random(seed)
    means = []
    for _ in range(resamples):
        vals = []
        for _k in keys:
            vals.extend(groups[rng.choice(keys)])
        means.append(sum(vals) / len(vals))
    means.sort()
    lo = means[int(0.025 * resamples)]
    hi = means[min(resamples - 1, int(0.975 * resamples))]
    return {"n": len(allv), "mean": sum(allv) / len(allv), "lo": lo, "hi": hi}


def kappa(a, b):
    """Cohen's kappa for two equal-length lists of category labels."""
    if len(a) != len(b) or not a:
        return None
    n = len(a)
    po = sum(x == y for x, y in zip(a, b)) / n
    cats = set(a) | set(b)
    pe = sum((a.count(c) / n) * (b.count(c) / n) for c in cats)
    if pe == 1:
        return 1.0 if po == 1 else 0.0
    return (po - pe) / (1 - pe)


def best_f1(scores, labels):
    """Best F1 over every cosine threshold (in sample). Returns (f1, threshold)."""
    best = (0.0, 0.0)
    for t in sorted(set(scores)):
        tp = sum(1 for s, y in zip(scores, labels) if s >= t and y)
        fp = sum(1 for s, y in zip(scores, labels) if s >= t and not y)
        fn = sum(1 for s, y in zip(scores, labels) if s < t and y)
        if tp == 0:
            continue
        p, r = tp / (tp + fp), tp / (tp + fn)
        f1 = 2 * p * r / (p + r)
        if f1 > best[0]:
            best = (f1, t)
    return best


def f1_bootstrap(scores, labels, resamples=500, seed=1):
    """Percentile interval of the best-threshold F1, resampling pairs."""
    rng = random.Random(seed)
    idx = list(range(len(scores)))
    vals = []
    for _ in range(resamples):
        pick = [rng.choice(idx) for _ in idx]
        vals.append(best_f1([scores[i] for i in pick], [labels[i] for i in pick])[0])
    vals.sort()
    return vals[int(0.025 * resamples)], vals[min(resamples - 1, int(0.975 * resamples))]
