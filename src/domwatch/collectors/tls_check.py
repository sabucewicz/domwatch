"""Passive TLS certificate and protocol collector using ssl and certifi."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

import certifi

from domwatch.models import TlsResult

_DEPRECATED_TLS_VERSIONS: frozenset[str] = frozenset(
    {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
)


def _format_x509_name(name_tuple: tuple[tuple[tuple[str, str], ...], ...]) -> str | None:
    """Format an X.509 name tuple from getpeercert() into a compact string."""
    fields: dict[str, str] = {}
    for rdn in name_tuple:
        for key, value in rdn:
            fields[key] = value

    parts: list[str] = []
    for preferred in ("commonName", "organizationName", "countryName"):
        if preferred in fields:
            parts.append(fields[preferred])
    if parts:
        return ", ".join(parts)
    if fields:
        return ", ".join(f"{k}={v}" for k, v in fields.items())
    return None


def _parse_cert_time(timestamp: str) -> datetime | None:
    """Parse OpenSSL notBefore/notAfter timestamp into a UTC-aware datetime."""
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            dt = datetime.strptime(timestamp, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def collect_tls(domain: str, timeout: float = 8.0, port: int = 443) -> TlsResult:
    """Connect over TLS to the target port and inspect the server certificate."""
    result = TlsResult()
    context = ssl.create_default_context(cafile=certifi.where())

    try:
        with socket.create_connection((domain, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                result.valid = True
                result.protocol_version = ssock.version()
                result.deprecated_protocol = (
                    result.protocol_version in _DEPRECATED_TLS_VERSIONS
                )
                cert = ssock.getpeercert() or {}
    except ssl.SSLCertVerificationError as exc:
        reason = getattr(exc, "verify_message", None) or str(exc)
        result.valid = False
        result.error = f"Certificate verification failed: {reason}"
        return result
    except ssl.SSLError as exc:
        result.valid = False
        result.error = f"TLS handshake failed: {exc}"
        return result
    except (socket.timeout, TimeoutError):
        result.valid = False
        result.error = f"TLS connection timed out after {timeout:.1f}s."
        return result
    except socket.gaierror as exc:
        result.valid = False
        result.error = f"Could not resolve host for TLS check: {exc}"
        return result
    except OSError as exc:
        result.valid = False
        result.error = f"TLS connection failed: {exc}"
        return result

    result.issuer = _format_x509_name(cert.get("issuer", ()))
    result.subject = _format_x509_name(cert.get("subject", ()))

    now_utc = datetime.now(timezone.utc)

    not_before = cert.get("notBefore")
    if isinstance(not_before, str):
        nb_dt = _parse_cert_time(not_before)
        if nb_dt is not None:
            result.not_before = nb_dt
            result.cert_age_days = max(0, (now_utc - nb_dt).days)

    not_after = cert.get("notAfter")
    if isinstance(not_after, str):
        expires_at = _parse_cert_time(not_after)
        if expires_at is not None:
            result.expires_at = expires_at
            delta = expires_at - now_utc
            result.days_remaining = delta.days

    san_entries = cert.get("subjectAltName", ())
    sans: list[str] = []
    seen: set[str] = set()
    for san_type, san_value in san_entries:
        if san_type in ("DNS", "IP Address") and san_value not in seen:
            seen.add(san_value)
            sans.append(san_value)
    result.san_names = sans
    result.san_count = len(sans)

    return result
