"""Checks AI text sentence by sentence against the incident's events. Plain code, no AI.

A sentence is unsupported when it names an event, account, address, technique, amount or time that is not in
the evidence, or states that something happened (such as data theft) that no event shows.
"""
import re
from datetime import datetime
from typing import Any, Dict, List

from .models import InvestigateRequest, NormalizedEventInput

BULK_ROWS = 1000
BULK_BYTES = 10_000_000

_EVENT_ID = re.compile(r"\b(?:(?:EVT|LOG|FW|P4|CTR)-[A-Za-z0-9]+(?:-[A-Za-z0-9.]*[A-Za-z0-9])*|E\d+|"
                       r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b")
_IP = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\d)")
_TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_CLOCK = re.compile(r"\b([01]?\d|2[0-3]):([0-5]\d)(?::[0-5]\d)?\b")
_ROWS = re.compile(r"\b(\d[\d,.]*)\s*(k|thousand|m|million)?\s+(?:\w+\s+){0,2}?(?:rows|records)\b", re.I)
_SIZE = re.compile(r"\b(\d[\d,.]*)\s*(bytes|kb|mb|gb|tb|kilobytes|megabytes|gigabytes|terabytes)\b", re.I)
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
_DOMAIN_USER = re.compile(r"\b[A-Za-z][\w-]*\\[\w.$-]+")
_DOTTED_NAME = re.compile(r"(?<![\w.@\\/-])[a-z]{2,}\.[a-z]{2,}\d*(?![\w@\\/-]|\.\w)")
_NAMED_ACCOUNT = re.compile(r"\b(?:account|accounts|user|users|username|identity)\s+(?:named\s+|called\s+)?[\"'`(]*([A-Za-z][\w.\-@\\]*[\w])")
_NOT_NAMES = {"exe", "dll", "ps1", "bat", "com", "net", "org", "io", "sys", "json", "js", "txt", "zip", "log", "html"}

_THING = r"(?:data|files?|records?|rows?|databases?|information|documents?|pii|customers?|credentials|secrets)"
_TAKEN = (r"(?:exfiltrat\w*|stole\w*|steal\w*|theft|extract\w*|leak\w*|siphon\w*|smuggl\w*|export\w*|"
          r"(?:copied|moved|sent|transferred|uploaded|taken)\s+(?:\w+\s+){0,3}(?:out|outside|away|external\w*|offsite|attacker\w*))")
_THEFT = re.compile(rf"\b{_THING}\b.*\b{_TAKEN}|\b{_TAKEN}.*\b{_THING}\b|\bexfiltrat\w*", re.I)
_LATERAL = re.compile(r"\blateral\w*|\b(?:moved|pivot\w*|spread|hopped)\b.*\b(?:hosts?|servers?|machines?|computers?|systems?|network)\b", re.I)
_ESCALATION = re.compile(r"\bprivileges?\W+escalat\w*|\bescalat\w*\W+(?:\w+\W+)?privileges?|\b(?:gained|obtained|granted)\b.*\b(?:admin\w*|root)\b", re.I)
_RANSOM = re.compile(r"\bransomware\b|\bencrypted\s+(?:\w+\s+){0,2}(?:files|disks?|drives?|servers?)\b", re.I)
_DUMP = re.compile(r"\b(?:dump\w*|harvest\w*|scrap\w*)\b.*\b(?:passwords?|credentials?|lsass|hashes)\b|\b(?:passwords?|credentials?|lsass|hashes)\b.*\bdump\w*", re.I)
# A sentence that denies or doubts something is not claiming it.
_DOUBT = re.compile(
    r"\b(?:no|not|never|none|without|neither|nor|cannot|can't|didn't|wasn't|isn't|unconfirmed|suspected|possible|possibly|"
    r"potential\w*|may|might|could|would|likely|attempt\w*|unclear|unknown|unproven|if|whether|risk of|at risk|prevent\w*|"
    r"recommend\w*|should|exposure)\b", re.I)


def split_sentences(text: str) -> List[str]:
    parts = re.split(r"(?<=[.!?;])\s+(?=[A-Z0-9\"'(])", " ".join(text.split()))
    return [p.strip() for p in parts if p.strip()]


def clean(text: Any) -> str:
    """Models like typographic dashes and spaces, which would hide IDs from the checks."""
    return re.sub(r"[\u2010-\u2015\u2212]", "-", re.sub(r"[\u00a0\u2009\u202f]", " ", str(text or "")))


def has_theft_evidence(events: List[NormalizedEventInput]) -> bool:
    return any(
        (e.source_system == "network" and e.metrics.bytes_out >= BULK_BYTES)
        or (e.source_system == "database" and e.metrics.rows_read >= BULK_ROWS)
        or (e.kill_chain_stage == "exfiltration" and (e.metrics.bytes_out > 0 or e.metrics.rows_read > 0))
        or (e.kill_chain_stage == "exfiltration" and e.source_system in ("endpoint", "cloud_iam"))
        for e in events
    )


def claims_theft(sentence: str) -> bool:
    return bool(_THEFT.search(sentence)) and not _DOUBT.search(sentence)


def check_text(text: Any, req: InvestigateRequest, source: str) -> List[Dict[str, Any]]:
    return [_check(s, req, source) for s in split_sentences(clean(text))]


def _check(sentence: str, req: InvestigateRequest, source: str) -> Dict[str, Any]:
    events = req.events
    problems: List[str] = []
    linked: set = set()

    ids = {e.event_id: e for e in events}
    for found in _EVENT_ID.findall(sentence):
        if found in ids:
            linked.add(found)
        elif not any(found in str(v) for e in events for v in (e.action, e.target_asset_id, e.source_host, e.raw_actor)):
            problems.append(f"event {found} is not in this incident")

    for ip in _IP.findall(sentence):
        hits = [e.event_id for e in events if ip in (e.source_ip, e.target_asset_id)]
        linked.update(hits)
        if not hits:
            problems.append(f"address {ip} does not appear in the evidence")

    for name in _accounts(sentence):
        hits = [e.event_id for e in events if _same_account(name, e)]
        linked.update(hits)
        if not hits:
            problems.append(f"account {name} does not appear in the evidence")

    for technique in _TECHNIQUE.findall(sentence):
        hits = [e.event_id for e in events if e.mitre_technique and e.mitre_technique.split(".")[0] == technique.split(".")[0]]
        linked.update(hits)
        if not hits:
            problems.append(f"technique {technique} matches no event")

    for number, scale in _ROWS.findall(sentence):
        value = _number(number) * {"k": 1e3, "thousand": 1e3, "m": 1e6, "million": 1e6}.get(scale.lower(), 1)
        _amount(value, [(e.event_id, e.metrics.rows_read) for e in events], 0.05, f"{number}{' ' + scale if scale else ''} rows", problems, linked)
    for number, unit in _SIZE.findall(sentence):
        power = {"b": 0, "k": 1, "m": 2, "g": 3, "t": 4}[unit[0].lower()]
        _amount(_number(number) * 1000 ** power, [(e.event_id, e.metrics.bytes_out) for e in events], 0.12, f"{number} {unit}", problems, linked)

    times = {e.event_id: _time(e.timestamp) for e in events}
    for hour, minute in _CLOCK.findall(sentence):
        hits = [i for i, t in times.items() if t and (t.hour, t.minute) == (int(hour), int(minute))]
        linked.update(hits)
        if not hits:
            problems.append(f"no event happened at {hour}:{minute}")

    if not _DOUBT.search(sentence):
        stages = {e.kill_chain_stage: [x.event_id for x in events if x.kill_chain_stage == e.kill_chain_stage] for e in events}
        techniques = {(e.mitre_technique or "").split(".")[0] for e in events}
        if claims_theft(sentence):
            if has_theft_evidence(events):
                linked.update(stages.get("exfiltration", []))
            else:
                problems.append("no large read or transfer shows that data left")
        for pattern, stage, label in ((_LATERAL, "lateral_movement", "movement to another host"),
                                      (_ESCALATION, "privilege_escalation", "raised permissions")):
            if pattern.search(sentence):
                linked.update(stages.get(stage, []))
                if stage not in stages:
                    problems.append(f"no event shows {label}")
        if _RANSOM.search(sentence) and "T1486" not in techniques:
            problems.append("no event shows files being encrypted")
        if _DUMP.search(sentence) and "T1003" not in techniques:
            problems.append("no event shows passwords being dumped")

    return {"source": source, "text": sentence, "supported": not problems,
            "problems": list(dict.fromkeys(problems)), "event_ids": sorted(linked)}


def _accounts(sentence: str) -> List[str]:
    names = set(_EMAIL.findall(sentence)) | set(_DOMAIN_USER.findall(sentence))
    rest = _DOMAIN_USER.sub(" ", _EMAIL.sub(" ", sentence))
    names |= {n for n in _DOTTED_NAME.findall(rest) if n.rsplit(".", 1)[1] not in _NOT_NAMES}
    # Plain words after "account" are usually ordinary English, so a name must look like one.
    names |= {n for n in _NAMED_ACCOUNT.findall(rest) if re.search(r"[.\-_@\\\d]", n)}
    return sorted(n for n in names if not _IP.fullmatch(n) and not _EVENT_ID.fullmatch(n))


def _same_account(name: str, e: NormalizedEventInput) -> bool:
    wanted = name.lower()
    known = {str(v).lower() for v in (e.raw_actor, e.resolved_entity_id, e.target_asset_id, e.source_host, e.action) if v}
    return wanted in known or wanted.split("\\")[-1] in known or any(k.split("\\")[-1] == wanted for k in known) \
        or any(wanted in k for k in known if len(wanted) > 5)


def _amount(value: float, actual: List[Any], tolerance: float, label: str, problems: List[str], linked: set) -> None:
    hits = [i for i, v in actual if v > 0 and abs(v - value) <= tolerance * v]
    total = sum(v for _, v in actual)
    if not hits and total > 0 and abs(total - value) <= tolerance * total:
        hits = [i for i, v in actual if v > 0]
    linked.update(hits)
    if not hits:
        problems.append(f"{label} matches no recorded amount")


def _number(text: str) -> float:
    try:
        return float(text.replace(",", "").rstrip("."))
    except ValueError:
        return 0.0


def _time(stamp: str):
    try:
        return datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except ValueError:
        return None
