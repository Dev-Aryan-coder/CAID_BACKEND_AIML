"""Replays real attack recordings through the CAID API, in time order.

  python simulator/replay_recording.py windows2 --fast --speed 20
  python simulator/replay_recording.py cloudtrail

--fast       send only the event types the detection rules use, like a real log collector would
--speed 20   play 20 times faster than the recording (default: as fast as the backend accepts)
--as-live    move all times so the recording ends now. Gaps between events stay the same.
"""
import argparse
import json
import os
import time
from datetime import datetime, timedelta, timezone

from caid_client import DEFAULT_URL, client, send_batch

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "public")
RECORDINGS = {
    "windows1": "otrf_lsass/metasploit_logonpasswords_lsass_memory_dump.json",
    "windows2": "otrf_lsass_procdump/metasploit_procdump_lsass_memory_dump.json",
    "cloudtrail": "splunk_cloudtrail/aws_iam_delete_policy.json",
}
USED_BY_RULES = {"1", "3", "11", "1102", "4104", "4624", "4625", "4688", "4697", "4662", "4720", "4728", "4732", "4756", "4769", "7045"}


def load(name: str) -> list:
    with open(os.path.join(DATA, RECORDINGS[name]), encoding="utf-8-sig", errors="ignore") as f:
        text = f.read()
    try:
        data = json.loads(text)
        return data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        return [json.loads(line) for line in text.splitlines() if line.strip()]


def event_time(log: dict) -> datetime:
    return datetime.fromisoformat((log.get("eventTime") or log["@timestamp"]).replace("Z", "+00:00"))


def used_by_rules(log: dict) -> bool:
    if "eventName" in log:
        return True
    event_id = str(log.get("EventID"))
    return event_id in USED_BY_RULES or (event_id == "10" and "lsass" in str(log.get("TargetImage")).lower())


def shifted(log: dict, by: timedelta, run: str) -> dict:
    stamp = (event_time(log) + by).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    if "eventName" in log:
        return {**log, "eventTime": stamp, "eventID": f"{log.get('eventID')}-{run}"}
    return {**log, "@timestamp": stamp, "TimeCreated": stamp}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("recording", choices=RECORDINGS)
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--batch", type=int, default=500)
    parser.add_argument("--speed", type=float, default=0)
    parser.add_argument("--fast", action="store_true")
    parser.add_argument("--as-live", action="store_true")
    args = parser.parse_args()
    if args.batch < 1 or args.speed < 0:
        parser.error("--batch must be at least 1 and --speed cannot be negative")

    logs = sorted(load(args.recording), key=event_time)
    total = len(logs)
    if args.fast:
        logs = [log for log in logs if used_by_rules(log)]
    if args.as_live:
        by, run = datetime.now(timezone.utc) - event_time(logs[-1]), str(int(time.time()))
        logs = [shifted(log, by, run) for log in logs]
    print(f"{args.recording}: sending {len(logs)} of {total} real logs to {args.url}")

    incidents, stored, sent = set(), 0, 0
    first, started = event_time(logs[0]), time.time()
    with client(args.url) as http:
        while sent < len(logs):
            batch = logs[sent:sent + args.batch]
            if args.speed:
                # Send everything that is due by now on the sped-up clock.
                clock = first + timedelta(seconds=(time.time() - started) * args.speed)
                due = [log for log in batch if event_time(log) <= clock]
                if not due:
                    wait = (event_time(batch[0]) - clock).total_seconds() / args.speed
                    time.sleep(min(max(wait, 0.2), 5))
                    continue
                batch = due
            result = send_batch(http, batch)
            sent += len(batch)
            stored += result["ingested"]
            new = set(result["incidentIds"]) - incidents
            incidents |= new
            note = f"  NEW INCIDENT {', '.join(sorted(new))}" if new else ""
            print(f"  {event_time(batch[-1]):%Y-%m-%d %H:%M:%S}  {sent}/{len(logs)} sent{note}")
    print(f"Done in {time.time() - started:.0f}s. Stored {stored} new logs, incidents: {', '.join(sorted(incidents)) or 'none'}")
    if stored < len(logs):
        print(f"{len(logs) - stored} logs were exact repeats or already stored.")


if __name__ == "__main__":
    main()
