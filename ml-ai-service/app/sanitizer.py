import re
from typing import Any, Dict, List

# Control tokens and classic prompt-injection markers to strip from untrusted log strings
_CONTROL_PATTERNS = [
    re.compile(r"<\|[^|>]{1,40}\|>", re.IGNORECASE),
    re.compile(r"\[/?INST\]", re.IGNORECASE),
    re.compile(r"###\s*(system|instruction|assistant)\s*:", re.IGNORECASE),
    re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions?", re.IGNORECASE),
    re.compile(r"</?untrusted_log_data>", re.IGNORECASE),
]


def sanitize_log_text(value: str, max_len: int = 240) -> str:
    """Strip control tokens and wrap untrusted log text safely."""
    if not value:
        return ""
    cleaned = str(value)
    for pat in _CONTROL_PATTERNS:
        cleaned = pat.sub("[REDACTED_INJECTION]", cleaned)
    cleaned = re.sub(r"[\r\n\t]+", " ", cleaned).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "..."
    return cleaned


def wrap_untrusted_events(events: List[Dict[str, Any]]) -> str:
    """Serialize sanitized event fields inside explicit XML data delimiters."""
    lines: List[str] = ["<untrusted_log_data>"]
    for ev in events:
        actor = sanitize_log_text(ev.get("raw_actor", ""))
        action = sanitize_log_text(ev.get("action", ""))
        asset = sanitize_log_text(ev.get("target_asset_id", ""))
        ip = sanitize_log_text(ev.get("source_ip") or "")
        lines.append(
            f'  <event id="{sanitize_log_text(ev.get("event_id", ""))}" '
            f'ts="{sanitize_log_text(ev.get("timestamp", ""))}" '
            f'src="{sanitize_log_text(ev.get("source_system", ""))}" '
            f'entity="{sanitize_log_text(ev.get("resolved_entity_id", ""))}" '
            f'actor="{actor}" ip="{ip}" asset="{asset}" '
            f'action="{action}" outcome="{sanitize_log_text(ev.get("outcome", ""))}" '
            f'stage="{sanitize_log_text(ev.get("kill_chain_stage", ""))}" '
            f'mitre="{sanitize_log_text(ev.get("mitre_technique") or "")}" '
            f'rule_score="{ev.get("rule_score", 0.0)}" '
            f'ml_score="{ev.get("ml_anomaly_score", 0.0)}" '
            f'bytes_out="{ev.get("metrics", {}).get("bytes_out", 0)}" '
            f'rows_read="{ev.get("metrics", {}).get("rows_read", 0)}" />'
        )
    lines.append("</untrusted_log_data>")
    return "\n".join(lines)
