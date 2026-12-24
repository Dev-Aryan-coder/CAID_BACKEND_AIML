"""Generates ordinary company activity, and quiet attacks that match no detection rule.

Different seeds give different users, so training, tuning and test data never share anyone.
"""
import math
import random
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Tuple


def _log(n: int, prefix: str, when: datetime, source: str, user: str, ip: str, asset: str, action: str, **extra) -> Dict[str, Any]:
    return {"event_id": f"{prefix}-{n:06d}", "timestamp": when.strftime("%Y-%m-%dT%H:%M:%SZ"), "source_system": source,
            "username": user, "ip_address": ip, "target": asset, "event_name": action, "outcome": "success", **extra}


def company(seed: int, users: int = 25, days: int = 14, start: str = "2026-11-02") -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Returns (normal logs, staff). Includes typos, late work, travel, new servers and busy days."""
    rng = random.Random(seed)
    first = datetime.fromisoformat(start).replace(tzinfo=timezone.utc)
    prefix, logs, staff = f"N{seed}", [], []
    for u in range(users):
        staff.append({
            "name": f"s{seed}.user{u:02d}", "ip": f"10.{seed % 200}.{u}.15", "home_ip": f"100.{64 + seed % 60}.{u}.7",
            "start": rng.gauss(9, 0.8), "hours": rng.uniform(7, 10), "night": rng.random() < 0.08,
            "assets": rng.sample([f"SRV-{seed}-{i:02d}" for i in range(20)], rng.randint(2, 5)),
            "bytes": rng.gauss(8, 1.0), "rows": rng.gauss(3.5, 0.9), "database": rng.random() < 0.5,
        })
    for person in staff:
        for d in range(days):
            day = first + timedelta(days=d)
            if day.weekday() >= 5 and rng.random() < 0.9:
                continue
            begin = person["start"] + (12 if person["night"] else 0) + rng.gauss(0, 0.4)
            ip = person["home_ip"] if rng.random() < 0.25 else person["ip"]
            if rng.random() < 0.02:
                ip = f"198.51.100.{rng.randint(1, 250)}"  # travelling
            now = day + timedelta(hours=begin)
            for _ in range(rng.choices([0, 1, 2, 3], [85, 11, 3, 1])[0]):
                logs.append({**_log(len(logs), prefix, now - timedelta(seconds=40), "identity", person["name"], ip, "IDP", "UserLogin"), "outcome": "failure"})
            logs.append(_log(len(logs), prefix, now, "identity", person["name"], ip, "IDP", "UserLogin"))
            busy = rng.random() < 0.05
            for _ in range(rng.randint(15, 35)):
                when = now + timedelta(hours=rng.uniform(0, person["hours"] + (4 if rng.random() < 0.05 else 0)))
                asset = rng.choice(person["assets"]) if rng.random() < 0.99 else f"SRV-{seed}-{rng.randint(0, 19):02d}"
                if person["database"] and rng.random() < 0.4:
                    rows = int(math.exp(rng.gauss(person["rows"] + (1.5 if busy else 0), 0.8))) + 1
                    logs.append(_log(len(logs), prefix, when, "database", person["name"], ip, asset, "Select", rows_read=min(rows, 4000)))
                else:
                    size = int(math.exp(rng.gauss(person["bytes"] + (2 if busy else 0), 1.0))) + 60
                    logs.append(_log(len(logs), prefix, when, "network", person["name"], ip, asset, "HttpsTraffic", bytes_out=min(size, 9_000_000)))
    return sorted(logs, key=lambda x: x["timestamp"]), staff


def quiet_attacks(seed: int, staff: List[Dict[str, Any]], day: str, count: int = 10) -> List[Dict[str, Any]]:
    """Stolen accounts used from a new address to copy data. Volumes stay under the rule limits on purpose."""
    rng = random.Random(seed * 7919)
    logs: List[Dict[str, Any]] = []
    base = datetime.fromisoformat(day).replace(tzinfo=timezone.utc)
    for k, person in enumerate(rng.sample(staff, count)):
        ip = f"203.0.113.{k + 10}"
        now = base + timedelta(hours=rng.choice([1, 2, 3, 11, 14, 22]), minutes=rng.randint(0, 50))
        p = f"A{seed}"
        logs.append(_log(len(logs), p, now, "identity", person["name"], ip, "IDP", "UserLogin"))
        for _ in range(rng.randint(3, 6)):
            now += timedelta(minutes=rng.randint(2, 7))
            asset = f"SRV-{seed}-{rng.randint(0, 19):02d}"
            if rng.random() < 0.5:
                logs.append(_log(len(logs), p, now, "database", person["name"], ip, asset, "Select", rows_read=rng.randint(1500, 4900)))
            else:
                logs.append(_log(len(logs), p, now, "network", person["name"], ip, asset, "HttpsTraffic", bytes_out=rng.randint(2_000_000, 9_500_000)))
    return logs
