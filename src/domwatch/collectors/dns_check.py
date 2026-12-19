"""Passive DNS, email-authentication, bogon-IP, and DNSBL collector using dnspython."""

from __future__ import annotations

import ipaddress
import re
from typing import Sequence

import dns.exception
import dns.resolver
import dns.reversename

from domwatch.models import DnsResult
from domwatch.url_analysis import extract_registrable_domain, is_reserved_example_domain

_DMARC_POLICY_RE = re.compile(r"(?:^|;)\s*p\s*=\s*([a-zA-Z]+)", re.IGNORECASE)

_SPAMHAUS_DBL_LABELS: dict[str, str] = {
    "127.0.1.2": "Spamhaus DBL (spam)",
    "127.0.1.4": "Spamhaus DBL (phishing)",
    "127.0.1.5": "Spamhaus DBL (malware)",
    "127.0.1.6": "Spamhaus DBL (botnet C&C)",
    "127.0.1.102": "Spamhaus DBL (abused legit spam)",
    "127.0.1.103": "Spamhaus DBL (abused spammed redirector)",
    "127.0.1.104": "Spamhaus DBL (abused legit phishing)",
    "127.0.1.105": "Spamhaus DBL (abused legit malware)",
    "127.0.1.106": "Spamhaus DBL (abused legit botnet)",
}


def parse_spf(txt_records: Sequence[str]) -> tuple[str | None, str | None]:
    """Extract the SPF record and evaluate its all-mechanism policy.

    Returns:
        Tuple of (spf_record, spf_policy). If no SPF record exists, returns
        (None, "missing").
    """
    for record in txt_records:
        normalized = record.strip()
        lower = normalized.lower()
        if lower == "v=spf1" or lower.startswith(("v=spf1 ", "v=spf1\t")):
            tokens = lower.split()
            for token in tokens[1:]:
                if token in ("-all", "~all", "+all", "?all"):
                    return normalized, token
            if "all" in tokens[1:]:
                return normalized, "+all"
            if any(tok.startswith("redirect=") for tok in tokens[1:]):
                return normalized, "redirect"
            return normalized, "unspecified"
    return None, "missing"


def count_spf_records(txt_records: Sequence[str]) -> int:
    """Count how many v=spf1 TXT records are published (RFC 7208 allows at most 1)."""
    count = 0
    for record in txt_records:
        lower = record.strip().lower()
        if lower == "v=spf1" or lower.startswith(("v=spf1 ", "v=spf1\t")):
            count += 1
    return count


def parse_dmarc(txt_records: Sequence[str]) -> tuple[str | None, str | None]:
    """Extract the DMARC record and its p= policy value.

    Returns:
        Tuple of (dmarc_record, dmarc_policy). If no DMARC record exists,
        returns (None, "missing").
    """
    for record in txt_records:
        normalized = record.strip()
        lower = normalized.lower()
        if lower.startswith("v=dmarc1"):
            match = _DMARC_POLICY_RE.search(normalized)
            policy = match.group(1).lower() if match else "unknown"
            return normalized, policy
    return None, "missing"


def _decode_txt_rdata(rdata: object) -> str:
    strings = getattr(rdata, "strings", None)
    if strings is not None:
        return b"".join(
            chunk if isinstance(chunk, bytes) else str(chunk).encode("utf-8")
            for chunk in strings
        ).decode("utf-8", errors="replace")
    return str(rdata).strip('"')


def _is_non_public_ip(ip_text: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    )


def _query_records(
    resolver: dns.resolver.Resolver,
    qname: str,
    rdtype: str,
) -> tuple[list[str], str | None]:
    """Query a single DNS record type safely.

    Returns:
        Tuple of (values, error_code) where error_code is None on success or
        no-answer, or a short status string like "NXDOMAIN" / "TIMEOUT" / error.
    """
    try:
        answer = resolver.resolve(qname, rdtype)
    except dns.resolver.NoAnswer:
        return [], None
    except dns.resolver.NXDOMAIN:
        return [], "NXDOMAIN"
    except dns.resolver.NoNameservers:
        return [], "NO_NAMESERVERS"
    except dns.exception.Timeout:
        return [], "TIMEOUT"
    except dns.exception.DNSException as exc:
        return [], f"DNS error: {exc}"

    results: list[str] = []
    if rdtype == "MX":
        mx_items = sorted(
            (
                (int(r.preference), str(r.exchange).rstrip(".") or ".")
                for r in answer
            ),
            key=lambda item: (item[0], item[1]),
        )
        results = [f"{pref} {host}" for pref, host in mx_items]
    elif rdtype in ("NS", "PTR", "CNAME"):
        results = sorted({str(r.target).rstrip(".") for r in answer})
    elif rdtype == "TXT":
        results = [_decode_txt_rdata(r) for r in answer]
    else:
        results = [str(r).strip() for r in answer]

    return results, None


def _check_spamhaus_dbl(resolver: dns.resolver.Resolver, reg_domain: str) -> list[str]:
    """Query Spamhaus DBL passively and return confirmed threat labels only.

    Explicitly ignores resolver-policy / error codes like 127.255.255.254.
    """
    if not reg_domain or is_reserved_example_domain(reg_domain):
        return []
    vals, err = _query_records(resolver, f"{reg_domain}.dbl.spamhaus.org", "A")
    if err or not vals:
        return []
    hits: list[str] = []
    for ip_val in vals:
        label = _SPAMHAUS_DBL_LABELS.get(ip_val)
        if label and label not in hits:
            hits.append(label)
    return hits


def collect_dns(domain: str, timeout: float = 8.0) -> DnsResult:
    """Perform passive DNS lookups for the target domain.

    Queries A, AAAA, CNAME, CAA, MX, NS, TXT, PTR, SPF, DMARC, and Spamhaus DBL.
    """
    result = DnsResult()

    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = timeout
        resolver.lifetime = timeout
    except dns.exception.DNSException as exc:
        result.error = f"Failed to initialize DNS resolver: {exc}"
        return result

    a_vals, a_err = _query_records(resolver, domain, "A")
    aaaa_vals, aaaa_err = _query_records(resolver, domain, "AAAA")
    mx_vals, mx_err = _query_records(resolver, domain, "MX")
    ns_vals, ns_err = _query_records(resolver, domain, "NS")
    txt_vals, txt_err = _query_records(resolver, domain, "TXT")
    cname_vals, _ = _query_records(resolver, domain, "CNAME")
    caa_vals, _ = _query_records(resolver, domain, "CAA")

    result.a_records = a_vals
    result.aaaa_records = aaaa_vals
    result.cname_records = cname_vals
    result.caa_records = caa_vals
    result.mx_records = mx_vals
    result.ns_records = ns_vals
    result.txt_records = txt_vals

    errors = {
        "A": a_err,
        "AAAA": aaaa_err,
        "MX": mx_err,
        "NS": ns_err,
        "TXT": txt_err,
    }

    if all(err == "NXDOMAIN" for err in errors.values()):
        result.error = f"Domain '{domain}' does not exist (NXDOMAIN)."
        return result

    for rtype, err in errors.items():
        if err and err != "NXDOMAIN":
            result.notes.append(f"{rtype} lookup issue: {err}")

    result.private_ips = [
        ip for ip in (a_vals + aaaa_vals) if _is_non_public_ip(ip)
    ]

    if result.a_records:
        first_ip = result.a_records[0]
        try:
            rev_name = dns.reversename.from_address(first_ip)
            ptr_vals, ptr_err = _query_records(resolver, str(rev_name), "PTR")
            if ptr_vals:
                result.ptr_record = ptr_vals[0]
            elif ptr_err and ptr_err != "NXDOMAIN":
                result.notes.append(f"PTR lookup issue: {ptr_err}")
        except dns.exception.DNSException as exc:
            result.notes.append(f"PTR lookup issue: {exc}")

    reg_domain = extract_registrable_domain(domain)
    result.spf_record, result.spf_policy = parse_spf(result.txt_records)
    result.multiple_spf = count_spf_records(result.txt_records) > 1
    if result.spf_policy == "missing" and reg_domain != domain:
        org_txt, _ = _query_records(resolver, reg_domain, "TXT")
        result.spf_record, result.spf_policy = parse_spf(org_txt)
        result.multiple_spf = count_spf_records(org_txt) > 1

    dmarc_vals, dmarc_err = _query_records(resolver, f"_dmarc.{domain}", "TXT")
    if dmarc_err and dmarc_err not in ("NXDOMAIN",):
        result.notes.append(f"DMARC lookup issue: {dmarc_err}")
    result.dmarc_record, result.dmarc_policy = parse_dmarc(dmarc_vals)

    # RFC 7489 organizational domain DMARC fallback for subdomains
    if result.dmarc_policy == "missing" and reg_domain != domain:
        org_dmarc_vals, _ = _query_records(resolver, f"_dmarc.{reg_domain}", "TXT")
        result.dmarc_record, result.dmarc_policy = parse_dmarc(org_dmarc_vals)

    # Best-effort passive DNSBL check only if domain resolved any records
    if any((a_vals, aaaa_vals, mx_vals, ns_vals, txt_vals)):
        try:
            dbl_resolver = dns.resolver.Resolver()
            dbl_resolver.timeout = min(timeout, 2.5)
            dbl_resolver.lifetime = min(timeout, 2.5)
            result.dnsbl_hits = _check_spamhaus_dbl(dbl_resolver, reg_domain)
        except dns.exception.DNSException:
            pass

    return result
