"""Shared helper: sends log batches to the CAID backend with the API key from the environment or .env."""
import os
import time

import httpx
from dotenv import dotenv_values

ENV_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".env")
DEFAULT_URL = "http://localhost:8080"


def api_key() -> str:
    return (os.getenv("CAID_API_KEY") or dotenv_values(ENV_FILE).get("CAID_API_KEY") or "").strip()


def client(base_url: str = DEFAULT_URL, timeout: float = 200.0) -> httpx.Client:
    """The timeout is long because the backend waits for the AI report before it answers."""
    key = api_key()
    return httpx.Client(base_url=base_url, timeout=timeout, headers={"X-API-Key": key} if key else {})


def send_batch(http: httpx.Client, logs: list, attempts: int = 3) -> dict:
    """Send one batch. Retrying is safe because the backend ignores records it already has."""
    for attempt in range(1, attempts + 1):
        try:
            resp = http.post("/api/ingest/batch", json={"logs": logs})
        except httpx.ConnectError:
            if attempt == attempts:
                raise SystemExit(f"Cannot reach the backend at {http.base_url}. Is it running?")
            time.sleep(attempt)
            continue
        if resp.status_code == 401:
            raise SystemExit("The backend refused the API key. Check that CAID_API_KEY in .env matches the backend.")
        if resp.status_code != 200:
            raise SystemExit(f"The backend returned {resp.status_code}: {resp.text[:300]}")
        return resp.json()
    raise AssertionError("unreachable")
