"""Builds the ML baseline from normal events recorded by the ML service.

1. Start the ML service with CAID_RECORD_EVENTS=<file>, and the backend on an empty test database.
2. python simulator/train_baseline.py send --url http://localhost:8080
3. python simulator/train_baseline.py build <file>
4. Restart the ML service without CAID_RECORD_EVENTS.

Normal data: 25 generated users over 14 days (seed 1), plus Windows recording 1 without its attack events.
Windows recording 2 and all other seeds are kept for testing.
"""
import argparse
import json
import math
import os
import random
import statistics
import sys

from caid_client import DEFAULT_URL, client, send_batch
from normal_activity import company
from replay_recording import event_time, load, used_by_rules

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ml-ai-service"))
ATTACK_WORDS = ("winx64_payload", "happy_image", "procdump", "lsass_dump")
MAX_ROWS = 4000


def is_attack(log: dict) -> bool:
    return any(word in json.dumps(log).lower() for word in ATTACK_WORDS)


def windows_sample(name: str) -> list:
    """Every event type the rules use, plus one in ten of the rest."""
    logs = sorted(load(name), key=event_time)
    return [log for i, log in enumerate(logs) if used_by_rules(log) or i % 10 == 0]


def send(url: str) -> None:
    logs = company(seed=1)[0] + [log for log in windows_sample("windows1") if not is_attack(log)]
    with client(url) as http:
        for i in range(0, len(logs), 1000):
            send_batch(http, logs[i:i + 1000])
    print(f"Sent {len(logs)} normal events")


def build(path: str) -> None:
    from app.ml_scorer import BASELINE_PATH, FEATURE_NAMES, extract_features
    from app.models import NormalizedEventInput

    with open(path, encoding="utf-8") as f:
        events = [NormalizedEventInput(**json.loads(line)) for line in f]
    usual = {}
    for name, field in (("bytes", "bytes_out"), ("rows", "rows_read")):
        logs = [math.log1p(getattr(e.metrics, field)) for e in events if getattr(e.metrics, field) > 0]
        usual[name] = {"mean": round(statistics.fmean(logs), 4), "std": round(statistics.stdev(logs), 4)}
    windows = [e for e in events if e.action.startswith(("Windows ", "Logon"))]
    other = [e for e in events if not e.action.startswith(("Windows ", "Logon"))]
    rng = random.Random(1)
    chosen = [e for group in (windows, other) for e in rng.sample(group, min(MAX_ROWS, len(group)))]
    rows = [list(extract_features(e, usual).values()) for e in chosen]
    with open(BASELINE_PATH, "w", encoding="utf-8") as f:
        json.dump({"features": FEATURE_NAMES, "usual_volume": usual, "rows": rows}, f, separators=(",", ":"))
    print(f"Saved {len(rows)} normal events ({min(MAX_ROWS, len(windows))} from Windows) to {BASELINE_PATH}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("step", choices=["send", "build"])
    parser.add_argument("file", nargs="?")
    parser.add_argument("--url", default=DEFAULT_URL)
    args = parser.parse_args()
    if args.step == "send":
        send(args.url)
    elif args.file:
        build(args.file)
    else:
        parser.error("build needs the recorded file")
