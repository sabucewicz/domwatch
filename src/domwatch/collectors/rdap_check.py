"""Passive RDAP domain registration, age, and EPP status collector."""

from __future__ import annotations

from datetime import datetime, timezone
import ssl
from typing import Any

import certifi
import httpx

from domwatch import __version__
from domwatch.models import RdapResult
from domwatch.url_analysis import extract_registrable_domain

_HOLD_STATUS_TOKENS: frozenset[str] = frozenset(
    {
        "clienthold",
        "serverhold",
        "redemptionperiod",
        "pendingdelete",
    }
)


def _parse_iso_dt(raw: str) -> datetime | None:
    """Parse an RDAP ISO-8601 timestamp into a UTC-aware datetime (Python 3.10+ safe)."""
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


def _extract_registrar(entities: Any) -> str | None:
    if not isinstance(entities, list):
        return None
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        roles = [str(r).lower() for r in entity.get("roles", []) if isinstance(r, str)]
        if "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if (
                    isinstance(prop, list)
                    and len(prop) >= 4
                    and str(prop[0]).lower() == "fn"
                    and isinstance(prop[3], str)
                    and prop[3].strip()
                ):
                    return prop[3].strip()
        handle = entity.get("handle")
        if isinstance(handle, str) and handle.strip():
            return handle.strip()
    return None


def parse_rdap_payload(payload: dict[str, Any], now: datetime | None = None) -> RdapResult:
    """Parse an RDAP JSON domain response into an RdapResult."""
    ref_now = now or datetime.now(timezone.utc)
    result = RdapResult()

    events = payload.get("events")
    if isinstance(events, list):
        for event in events:
            if not isinstance(event, dict):
                continue
            action = str(event.get("eventAction", "")).lower()
            date_str = event.get("eventDate")
            if not isinstance(date_str, str):
                continue
            parsed_dt = _parse_iso_dt(date_str)
            if parsed_dt is None:
                continue
            if action == "registration":
                result.registered_at = parsed_dt
                result.domain_age_days = max(0, (ref_now - parsed_dt).days)
            elif action == "expiration":
                result.expires_at = parsed_dt

    raw_statuses = payload.get("status")
    if isinstance(raw_statuses, list):
        statuses = [str(s).strip() for s in raw_statuses if isinstance(s, str) and s.strip()]
        result.statuses = statuses
        result.hold_statuses = [
            s for s in statuses if s.lower().replace(" ", "") in _HOLD_STATUS_TOKENS
        ]

    result.registrar = _extract_registrar(payload.get("entities"))

    secure_dns = payload.get("secureDNS")
    if isinstance(secure_dns, dict) and isinstance(secure_dns.get("delegationSigned"), bool):
        result.dnssec_signed = secure_dns["delegationSigned"]

    return result


def collect_rdap(
    domain: str,
    timeout: float = 8.0,
    skip: bool = False,
) -> RdapResult:
    """Query RDAP passively via rdap.org for registration date, age, and EPP status."""
    if skip:
        return RdapResult(skipped=True)

    reg_domain = extract_registrable_domain(domain)
    if reg_domain.endswith((".invalid", ".test", ".localhost", ".example")):
        return RdapResult(skipped=True)

    url = f"https://rdap.org/domain/{reg_domain}"
    headers = {
        "User-Agent": f"domwatch/{__version__}",
        "Accept": "application/rdap+json, application/json",
    }

    try:
        with httpx.Client(
            timeout=timeout,
            follow_redirects=True,
            verify=ssl.create_default_context(cafile=certifi.where()),
            headers=headers,
        ) as client:
            response = client.get(url)
    except httpx.TimeoutException:
        return RdapResult(error=f"RDAP lookup timed out after {timeout:.1f}s.")
    except httpx.RequestError as exc:
        return RdapResult(error=f"RDAP lookup failed: {exc}")

    if response.status_code == 404:
        return RdapResult(error="RDAP record unavailable for this domain/TLD.")
    if response.status_code == 429:
        return RdapResult(error="RDAP rate limit exceeded (HTTP 429).")
    if response.status_code >= 400:
        return RdapResult(error=f"RDAP returned HTTP {response.status_code}.")

    try:
        payload = response.json()
    except ValueError:
        return RdapResult(error="RDAP returned invalid JSON.")

    if not isinstance(payload, dict):
        return RdapResult(error="RDAP returned unexpected JSON format.")

    return parse_rdap_payload(payload)
