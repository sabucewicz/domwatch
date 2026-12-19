"""Passive Certificate Transparency subdomain and cert-history collector using crt.sh."""

from __future__ import annotations

import re
import ssl
from datetime import datetime, timezone
from typing import Any

import certifi
import httpx

from domwatch import __version__
from domwatch.models import SubdomainsResult

_VALID_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$"
)


def _parse_ct_timestamp(raw: Any) -> datetime | None:
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_crtsh_entries(entries: list[dict[str, Any]], domain: str) -> list[str]:
    """Clean, deduplicate, and sort subdomains from crt.sh JSON entries."""
    base_domain = domain.strip().lower().rstrip(".")
    suffix = f".{base_domain}"
    unique: set[str] = set()

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        raw_names = entry.get("name_value")
        if not isinstance(raw_names, str):
            continue
        for line in raw_names.splitlines():
            candidate = line.strip().lower().rstrip(".")
            if candidate.startswith("*."):
                candidate = candidate[2:]
            if not candidate or candidate == base_domain:
                continue
            if not candidate.endswith(suffix):
                continue
            if _VALID_HOSTNAME_RE.match(candidate):
                unique.add(candidate)

    return sorted(unique)


def summarize_crtsh_history(entries: list[dict[str, Any]]) -> tuple[datetime | None, int]:
    """Return (earliest_cert_not_before, cert_entry_count) from crt.sh entries."""
    earliest: datetime | None = None
    count = 0
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        count += 1
        dt = _parse_ct_timestamp(entry.get("not_before")) or _parse_ct_timestamp(
            entry.get("entry_timestamp")
        )
        if dt is not None and (earliest is None or dt < earliest):
            earliest = dt
    return earliest, count


def collect_subdomains(
    domain: str,
    timeout: float = 8.0,
    skip: bool = False,
) -> SubdomainsResult:
    """Fetch subdomains and certificate history passively from crt.sh CT logs."""
    if skip:
        return SubdomainsResult(skipped=True)

    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    headers = {"User-Agent": f"domwatch/{__version__}"}

    try:
        with httpx.Client(
            timeout=timeout,
            follow_redirects=True,
            verify=ssl.create_default_context(cafile=certifi.where()),
            headers=headers,
        ) as client:
            response = client.get(url)
    except httpx.TimeoutException:
        return SubdomainsResult(error=f"crt.sh request timed out after {timeout:.1f}s.")
    except httpx.RequestError as exc:
        return SubdomainsResult(error=f"crt.sh request failed: {exc}")

    if response.status_code == 429:
        return SubdomainsResult(error="crt.sh rate limit exceeded (HTTP 429).")
    if response.status_code >= 500:
        return SubdomainsResult(
            error=f"crt.sh returned server error (HTTP {response.status_code})."
        )
    if response.status_code != 200:
        return SubdomainsResult(
            error=f"crt.sh returned unexpected HTTP {response.status_code}."
        )

    if not response.text.strip():
        return SubdomainsResult(subdomains=[])

    try:
        payload = response.json()
    except ValueError:
        return SubdomainsResult(error="crt.sh returned invalid JSON.")

    if not isinstance(payload, list):
        return SubdomainsResult(error="crt.sh returned unexpected JSON format.")

    earliest, cert_count = summarize_crtsh_history(payload)
    return SubdomainsResult(
        subdomains=parse_crtsh_entries(payload, domain),
        earliest_cert_at=earliest,
        cert_count=cert_count,
    )
