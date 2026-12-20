from datetime import datetime
import math
from typing import Dict, List, Tuple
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

# Realistic enterprise baseline statistics (business-hours normal behavior)
BASELINE_BYTES_LOG_MEAN = 7.5   # ~1.8 KB
BASELINE_BYTES_LOG_STD = 1.6
BASELINE_ROWS_LOG_MEAN = 2.8    # ~15 rows
BASELINE_ROWS_LOG_STD = 1.2


def _parse_hour(ts: str) -> float:
    try:
        cleaned = ts.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        return dt.hour + dt.minute / 60.0
    except Exception:
        return 12.0


def extract_features(ev: NormalizedEventInput) -> Dict[str, float]:
    hour = _parse_hour(ev.timestamp)
    angle = 2.0 * math.pi * (hour / 24.0)
    bytes_z = (math.log1p(max(0.0, ev.metrics.bytes_out)) - BASELINE_BYTES_LOG_MEAN) / BASELINE_BYTES_LOG_STD
    rows_z = (math.log1p(max(0.0, ev.metrics.rows_read)) - BASELINE_ROWS_LOG_MEAN) / BASELINE_ROWS_LOG_STD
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
    """Unsupervised 8-feature behavioral scorer trained solely on baseline normal telemetry."""

    def __init__(self) -> None:
        self.model = IsolationForest(
            n_estimators=150,
            contamination=0.04,
            random_state=42,
        )
        self._baseline_mean: np.ndarray
        self._baseline_std: np.ndarray
        self._train_on_baseline()

    def _train_on_baseline(self) -> None:
        rng = np.random.default_rng(42)
        n = 600
        # Normal business hours (8am-7pm mostly)
        hours = np.clip(rng.normal(13.5, 3.0, size=n), 0.0, 23.9)
        angles = 2.0 * math.pi * (hours / 24.0)
        x = np.column_stack([
            np.sin(angles),
            np.cos(angles),
            rng.binomial(1, 0.03, size=n),          # rare new IP
            rng.binomial(1, 0.05, size=n),          # rare new asset
            rng.poisson(0.15, size=n),              # 0-1 failed logins
            np.clip(rng.poisson(1.4, size=n), 1, 4),  # 1-4 hosts/hr
            rng.normal(0.0, 0.9, size=n),           # normal egress z
            rng.normal(0.0, 0.9, size=n),           # normal rows z
        ])
        self._baseline_mean = x.mean(axis=0)
        self._baseline_std = np.where(x.std(axis=0) < 1e-6, 1.0, x.std(axis=0))
        self.model.fit(x)

    def score_batch(self, events: List[NormalizedEventInput]) -> List[EventScoreResult]:
        if not events:
            return []

        feat_dicts = [extract_features(ev) for ev in events]
        matrix = np.array([[fd[name] for name in FEATURE_NAMES] for fd in feat_dicts], dtype=float)

        # decision_function: >0 is normal, <0 is anomalous (typically in [-0.35, +0.25])
        raw_decisions = self.model.decision_function(matrix)
        preds = self.model.predict(matrix)

        results: List[EventScoreResult] = []
        for idx, ev in enumerate(events):
            # Map decision_function smoothly to [0.0, 1.0] where negative -> >0.65
            raw = float(raw_decisions[idx])
            score = 1.0 / (1.0 + math.exp(7.5 * (raw + 0.02)))
            score = round(min(0.99, max(0.01, score)), 4)

            contributors = self._top_contributors(matrix[idx], feat_dicts[idx])
            results.append(
                EventScoreResult(
                    event_id=ev.event_id,
                    ml_anomaly_score=score,
                    is_anomaly=(int(preds[idx]) == -1 or score >= 0.65),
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
        return [item[1] for item in ranked[:3]] or ["within_baseline_profile"]
