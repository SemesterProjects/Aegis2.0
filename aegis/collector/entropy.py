"""Shannon entropy helper for telemetry analysis."""

from __future__ import annotations

import math
from collections import Counter


def shannon_entropy(sample: bytes) -> float:
    """Compute Shannon entropy in bits per byte for a byte sequence."""
    if not sample:
        return 0.0
    total = float(len(sample))
    counts = Counter(sample)
    entropy = 0.0
    for count in counts.values():
        probability = count / total
        entropy -= probability * math.log2(probability)
    return entropy
