from datetime import datetime
import json
import math
import os
from typing import Any, Dict, List, Optional, Tuple
import numpy as np
from sklearn.ensemble import IsolationForest

from .models import EventScoreResult, NormalizedEventInput


FEATURE_NAMES = [
    "hour_of_day_sin",
    "hour_of_day_cos",
    "is_new_source_ip_for_entity",
    "is_new_target_asset",
    "failed_logins_last_15m",
    "distinct_hosts_touched_1h",
    "log1p_bytes_out_z",
    "log1p_rows_read_z",
]

BASELINE_PATH = os.path.join(os.path.dirname(__file__), "baseline_features.json")
ANOMALY_CUTOFF = 0.65


def _volume_z(value: float, mean: Optional[float], std: Optional[float], usual: Dict[str, float]) -> float:
    """How far a volume is from the user's own normal, or from everyone's if the user is new."""
    if value <= 0:
        return 0.0  # The log has no such count, which says nothing about behaviour.
    if mean is None or not std:
        mean, std = usual["mean"], usual["std"]
    return max(-6.0, min(6.0, (math.log1p(value) - mean) / std))


def _parse_hour(ts: str) -> float:
    try:
        cleaned = ts.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        return dt.hour + dt.minute / 60.0
    except Exception:
        return 12.0


def extract_features(ev: NormalizedEventInput, usual: Dict[str, Dict[str, float]]) -> Dict[str, float]:
    hour = _parse_hour(ev.timestamp)
    angle = 2.0 * math.pi * (hour / 24.0)
    bytes_z = _volume_z(ev.metrics.bytes_out, ev.bytes_mean, ev.bytes_std, usual["bytes"])
    rows_z = _volume_z(ev.metrics.rows_read, ev.rows_mean, ev.rows_std, usual["rows"])
    return {
        "hour_of_day_sin": round(math.sin(angle), 4),
        "hour_of_day_cos": round(math.cos(angle), 4),
        "is_new_source_ip_for_entity": float(ev.is_new_source_ip_for_entity),
        "is_new_target_asset": float(ev.is_new_target_asset),
        "failed_logins_last_15m": float(ev.failed_logins_last_15m),
        "distinct_hosts_touched_1h": float(ev.distinct_hosts_touched_1h),
        "log1p_bytes_out_z": round(bytes_z, 4),
        "log1p_rows_read_z": round(rows_z, 4),
    }


class IsolationForestScorer:
    """Scores how unusual an event is, trained on normal events that went through the CAID backend.

    baseline_features.json is written by simulator/train_baseline.py.
    """

    def __init__(self, baseline: Optional[Dict[str, Any]] = None) -> None:
        if baseline is None:
            with open(BASELINE_PATH, "r", encoding="utf-8") as f:
                baseline = json.load(f)
        if baseline["features"] != FEATURE_NAMES:
            raise ValueError("baseline_features.json does not match this version. Run simulator/train_baseline.py.")
        self.usual = baseline["usual_volume"]
        x = np.array(baseline["rows"], dtype=float)
        self.model = IsolationForest(n_estimators=200, random_state=42).fit(x)
        self._baseline_mean = x.mean(axis=0)
        # Rare yes/no inputs need a floor, or one occurrence looks infinitely unusual.
        self._baseline_std = np.maximum(x.std(axis=0), 0.1)
        # The cutoff has a plain meaning: more unusual than 99.5% of normal events.
        normal = self.model.score_samples(x)
        self._scale = ([-1.0, float(np.quantile(normal, 0.005)), float(np.median(normal)), float(normal.max()) + 1e-9],
                       [0.99, ANOMALY_CUTOFF, 0.20, 0.01])

    def score_batch(self, events: List[NormalizedEventInput]) -> List[EventScoreResult]:
        if not events:
            return []

        feat_dicts = [extract_features(ev, self.usual) for ev in events]
        matrix = np.array([[fd[name] for name in FEATURE_NAMES] for fd in feat_dicts], dtype=float)
        # Lower raw values are more unusual.
        scores = np.interp(self.model.score_samples(matrix), *self._scale)

        results: List[EventScoreResult] = []
        for idx, ev in enumerate(events):
            score = round(float(scores[idx]), 4)

            contributors = self._top_contributors(matrix[idx], feat_dicts[idx])
            results.append(
                EventScoreResult(
                    event_id=ev.event_id,
                    ml_anomaly_score=score,
                    is_anomaly=score >= ANOMALY_CUTOFF,
                    top_contributors=contributors,
                    features=feat_dicts[idx],
                )
            )
        return results

    def _top_contributors(self, vec: np.ndarray, fd: Dict[str, float]) -> List[str]:
        z_devs = np.abs((vec - self._baseline_mean) / self._baseline_std)
        ranked: List[Tuple[float, str]] = []
        for i, name in enumerate(FEATURE_NAMES):
            if z_devs[i] >= 1.2:
                ranked.append((float(z_devs[i]), f"{name}={fd[name]} (z={z_devs[i]:.1f})"))
        ranked.sort(key=lambda item: item[0], reverse=True)
        # Unusual volume is always listed, because the backend relies on it when no rule matched.
        volume = [item for item in ranked[3:] if "log1p_" in item[1]]
        return [item[1] for item in ranked[:3] + volume] or ["within_baseline_profile"]
