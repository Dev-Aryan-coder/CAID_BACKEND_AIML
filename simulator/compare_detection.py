"""Compares rules only, ML only and both, on users the ML model has never seen, through the running backend.

Use an empty test database:  python simulator/compare_detection.py --seed 5 --url http://localhost:8080
Seed 1 trained the model and seeds 2 and 3 chose the cutoffs, so report results only from seed 5 upwards.
"""
import argparse
from datetime import datetime

from caid_client import DEFAULT_URL, client, send_batch
from normal_activity import company, quiet_attacks

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("--seed", type=int, default=5)
parser.add_argument("--url", default=DEFAULT_URL)
args = parser.parse_args()

normal, staff = company(args.seed)
attacks = quiet_attacks(args.seed, staff, "2026-11-13")
logs = sorted(normal + attacks, key=lambda log: log["timestamp"])
attacked = {log["username"] for log in attacks}
attack_ids = {log["event_id"] for log in attacks}

rules, ml, false_rules, false_ml = set(), set(), 0, 0
with client(args.url) as http:
    before = {i["incident_id"] for i in http.get("/api/incidents").json()}
    for i in range(0, len(logs), 1000):
        send_batch(http, logs[i:i + 1000])
    for incident in http.get("/api/incidents").json():
        if incident["incident_id"] in before:
            continue
        events = http.get(f"/api/incidents/{incident['incident_id']}").json()["events"]
        by_rule = any(e["rule_score"] >= 0.70 for e in events)
        caught = {e["raw_actor"] for e in events if e["event_id"] in attack_ids}
        if caught:
            (rules if by_rule else ml).update(caught)
        else:
            false_rules, false_ml = false_rules + by_rule, false_ml + (not by_rule)

print(f"Seed {args.seed}: {len(normal)} normal events, {len(staff)} users over 14 days, {len(attacked)} stolen accounts")
print(f"  Raised by rules:             {len(rules)}/{len(attacked)} accounts, {false_rules} false incidents")
print(f"  Raised by unusual behaviour: {len(ml)}/{len(attacked)} accounts, {false_ml} false incidents")
print(f"  Together:                    {len(rules | ml)}/{len(attacked)} accounts, {false_rules + false_ml} false incidents")
