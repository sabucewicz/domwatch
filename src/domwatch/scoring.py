"""In-memory security scoring and link-safety verdict engine for domwatch."""

from __future__ import annotations

from datetime import datetime, timezone

from domwatch.collectors.http_check import SECURITY_HEADERS
from domwatch.models import AuditReport, Finding, ThreatSignal
from domwatch.threat_check import analyze_page_threats, analyze_static_threats
from domwatch.url_analysis import parse_target_url

_THREAT_CAUTION_CATEGORIES: frozenset[str] = frozenset(
    {"URL", "HOMO", "BRAND", "DOMAIN", "PAGE", "DNSBL"}
)
_THREAT_CAUTION_TITLES: frozenset[str] = frozenset(
    {
        "Cross-domain redirect",
        "Plaintext http:// link",
        "External redirect parameter in URL",
        "Destination domain unverified",
    }
)


def compute_verdict(report: AuditReport) -> tuple[str, str]:
    """Return (verdict_label, verdict_reason) summarizing link safety for the user."""
    if report.dns.error:
        return "HIGH RISK", "Domain does not exist or failed DNS lookup."
    if not report.tls.valid and not (report.parsed_target and report.parsed_target.is_private_ip):
        return "HIGH RISK", "HTTPS certificate is invalid, expired, or unreachable."
    if report.tls.days_remaining is not None and report.tls.days_remaining <= 0:
        return "HIGH RISK", "HTTPS certificate has expired."

    fail_findings = [f for f in report.findings if f.status == "FAIL"]
    if fail_findings:
        primary = fail_findings[0]
        return "HIGH RISK", f"{primary.title} - do not trust without independent verification."

    if report.score < 50:
        return "HIGH RISK", "Critical security protections are missing."

    caution_warns = [
        f
        for f in report.findings
        if f.status == "WARN"
        and (f.category in _THREAT_CAUTION_CATEGORIES or f.title in _THREAT_CAUTION_TITLES)
    ]
    if caution_warns:
        return "CAUTION", f"{caution_warns[0].title} - verify destination carefully."

    if report.score >= 80:
        return "SAFE", "Valid HTTPS encryption and trustworthy domain signals."

    return "CAUTION", "HTTPS works, but several security protections are missing."


def _apply_signal(
    signal: ThreatSignal,
    findings: list[Finding],
    penalties: list[int],
    caps: list[int],
) -> None:
    findings.append(
        Finding(
            status=signal.severity,
            category=signal.category,
            title=signal.title,
            detail=signal.detail,
        )
    )
    if signal.penalty > 0:
        penalties.append(signal.penalty)
    if signal.cap_score is not None:
        caps.append(signal.cap_score)


def _evaluate_domain_age_and_status(
    report: AuditReport,
    findings: list[Finding],
    penalties: list[int],
    caps: list[int],
) -> None:
    rdap = report.rdap
    if rdap.hold_statuses:
        holds = ", ".join(rdap.hold_statuses)
        findings.append(
            Finding(
                status="FAIL",
                category="DOMAIN",
                title="Domain suspended / on hold",
                detail=f"EPP status indicates registry/registrar hold ({holds}).",
            )
        )
        penalties.append(70)
        caps.append(20)

    if rdap.domain_age_days is not None:
        days = rdap.domain_age_days
        if days < 7:
            findings.append(
                Finding(
                    status="FAIL",
                    category="DOMAIN",
                    title="Newly registered domain (< 7 days)",
                    detail=f"Registered {days}d ago - extreme phishing/scam risk.",
                )
            )
            penalties.append(65)
            caps.append(25)
        elif days < 30:
            findings.append(
                Finding(
                    status="FAIL",
                    category="DOMAIN",
                    title="Very young domain (< 30 days)",
                    detail=f"Registered {days}d ago - high phishing/scam risk.",
                )
            )
            penalties.append(55)
            caps.append(35)
        elif days < 90:
            findings.append(
                Finding(
                    status="WARN",
                    category="DOMAIN",
                    title="Young domain (< 90 days)",
                    detail=f"Registered {days} days ago.",
                )
            )
            penalties.append(20)
            caps.append(75)
        elif days >= 365:
            years = days // 365
            reg_note = f" via {rdap.registrar}" if rdap.registrar else ""
            findings.append(
                Finding(
                    status="PASS",
                    category="DOMAIN",
                    title="Established domain",
                    detail=f"Registered {years}y+ ago ({days}d{reg_note}).",
                )
            )
        else:
            findings.append(
                Finding(
                    status="INFO",
                    category="DOMAIN",
                    title="Domain registration age",
                    detail=f"Registered {days} days ago.",
                )
            )
    elif not rdap.skipped and report.subdomains.earliest_cert_at is not None:
        age_days = max(0, (datetime.now(timezone.utc) - report.subdomains.earliest_cert_at).days)
        if age_days < 14 and report.subdomains.cert_count <= 2:
            findings.append(
                Finding(
                    status="WARN",
                    category="DOMAIN",
                    title="Very recent certificate history",
                    detail=f"First CT certificate logged only {age_days}d ago.",
                )
            )
            penalties.append(20)
            caps.append(75)
        elif age_days >= 365:
            findings.append(
                Finding(
                    status="PASS",
                    category="DOMAIN",
                    title="Established CT history",
                    detail=f"Certificates logged since {report.subdomains.earliest_cert_at.year}.",
                )
            )


def _evaluate_redirect_destination(
    report: AuditReport,
    findings: list[Finding],
    penalties: list[int],
    caps: list[int],
) -> None:
    dest = report.destination_domain
    if not dest:
        return
    try:
        dest_parsed = parse_target_url(dest)
    except ValueError:
        return

    dest_threat = analyze_static_threats(dest_parsed)
    for sig in dest_threat.signals:
        tagged = ThreatSignal(
            severity=sig.severity,
            category=sig.category,
            title=f"Destination: {sig.title}",
            detail=f"[{dest}] {sig.detail}",
            penalty=sig.penalty,
            cap_score=sig.cap_score,
            force_verdict=sig.force_verdict,
        )
        _apply_signal(tagged, findings, penalties, caps)

    if report.destination_dns:
        if report.destination_dns.private_ips:
            findings.append(
                Finding(
                    status="FAIL",
                    category="DNS",
                    title="Destination resolves to private IP",
                    detail=f"[{dest}] resolves to {', '.join(report.destination_dns.private_ips[:2])}.",
                )
            )
            penalties.append(75)
            caps.append(15)
        if report.destination_dns.dnsbl_hits:
            findings.append(
                Finding(
                    status="FAIL",
                    category="DNSBL",
                    title="Destination listed on blocklist",
                    detail=f"[{dest}] {', '.join(report.destination_dns.dnsbl_hits)}.",
                )
            )
            penalties.append(80)
            caps.append(15)

    if report.destination_rdap and report.destination_rdap.domain_age_days is not None:
        days = report.destination_rdap.domain_age_days
        if days < 30:
            findings.append(
                Finding(
                    status="FAIL",
                    category="DOMAIN",
                    title="Destination is newly registered",
                    detail=f"[{dest}] registered only {days}d ago.",
                )
            )
            penalties.append(60)
            caps.append(25)
        elif days < 90:
            findings.append(
                Finding(
                    status="WARN",
                    category="DOMAIN",
                    title="Destination domain is young",
                    detail=f"[{dest}] registered {days}d ago.",
                )
            )
            penalties.append(20)
            caps.append(75)


def evaluate_report(report: AuditReport) -> tuple[int, list[Finding]]:
    """Compute a realistic 0-100 link-safety score and prioritized findings."""
    score = 0
    findings: list[Finding] = []
    penalties: list[int] = []
    caps: list[int] = []

    parsed = report.parsed_target
    if parsed is None:
        try:
            parsed = parse_target_url(report.target or report.domain)
        except ValueError:
            parsed = None

    static_threat = report.threat
    if parsed is not None and not static_threat.signals:
        static_threat = analyze_static_threats(parsed)

    for sig in static_threat.signals:
        _apply_signal(sig, findings, penalties, caps)

    if parsed is not None:
        for sig in analyze_page_threats(parsed, report.http, static_threat):
            _apply_signal(sig, findings, penalties, caps)

        if parsed.scheme == "http" and report.http.http_redirects_to_https is False:
            findings.append(
                Finding(
                    status="WARN",
                    category="REDIR",
                    title="Plaintext http:// link",
                    detail="Explicit http:// link does not upgrade to encrypted HTTPS.",
                )
            )
            penalties.append(20)
            caps.append(70)

    # 1. DNS Resolution & Threat Checks (15 pts)
    if report.dns.error:
        findings.append(
            Finding(
                status="FAIL",
                category="DNS",
                title="Domain does not resolve",
                detail=report.dns.error,
            )
        )
    elif report.dns.private_ips:
        findings.append(
            Finding(
                status="FAIL",
                category="DNS",
                title="Resolves to private/internal IP",
                detail=", ".join(report.dns.private_ips[:2]),
            )
        )
        penalties.append(75)
        caps.append(15)
    elif report.dns.a_records or report.dns.aaaa_records:
        score += 15
        ips = ", ".join((report.dns.a_records + report.dns.aaaa_records)[:2])
        findings.append(
            Finding(
                status="PASS",
                category="DNS",
                title="Domain resolves",
                detail=ips,
            )
        )
    elif parsed is not None and parsed.is_ip:
        # IP-only link has no DNS resolution step
        pass
    else:
        score += 5
        findings.append(
            Finding(
                status="WARN",
                category="DNS",
                title="No web IP records",
                detail="Domain has no A or AAAA records.",
            )
        )

    if report.dns.dnsbl_hits:
        findings.append(
            Finding(
                status="FAIL",
                category="DNSBL",
                title="Domain listed on threat blocklist",
                detail=", ".join(report.dns.dnsbl_hits),
            )
        )
        penalties.append(80)
        caps.append(15)

    # 2. HTTPS & Certificate Trust (45 pts)
    if report.tls.valid:
        proto = report.tls.protocol_version or "TLS"
        issuer = report.tls.issuer or "Trusted CA"
        days = report.tls.days_remaining

        if report.tls.deprecated_protocol:
            score += 10
            findings.append(
                Finding(
                    status="FAIL",
                    category="HTTPS",
                    title="Deprecated TLS protocol",
                    detail=f"Uses insecure {proto} instead of TLS 1.2/1.3.",
                )
            )
            caps.append(35)
        else:
            score += 30
            if days is None or days >= 7:
                score += 15
                exp_note = f", {days}d left" if days is not None else ""
                findings.append(
                    Finding(
                        status="PASS",
                        category="HTTPS",
                        title="Trusted certificate",
                        detail=f"{proto} ({issuer}{exp_note})",
                    )
                )
            elif days >= 1:
                score += 8
                findings.append(
                    Finding(
                        status="WARN",
                        category="HTTPS",
                        title="Certificate expiring soon",
                        detail=f"{proto} ({issuer}, {days}d left)",
                    )
                )
            else:
                findings.append(
                    Finding(
                        status="FAIL",
                        category="HTTPS",
                        title="Certificate expired",
                        detail=f"Expired ({days}d remaining)",
                    )
                )
    else:
        findings.append(
            Finding(
                status="FAIL",
                category="HTTPS",
                title="Untrusted or missing HTTPS",
                detail=report.tls.error or "No valid TLS certificate on port 443.",
            )
        )

    # 3. HTTPS Reachability & Transport Redirect (20 pts)
    if report.http.status_code is not None and report.http.status_code < 500:
        score += 10

    has_hsts = bool(report.http.security_headers.get("Strict-Transport-Security"))
    if report.http.http_redirects_to_https is True or has_hsts:
        score += 10
        detail = (
            f"http:// upgrades to https:// ({report.http.http_initial_status or '3xx'})"
            if report.http.http_redirects_to_https is True
            else "HSTS forces browsers onto HTTPS"
        )
        findings.append(
            Finding(
                status="PASS",
                category="REDIR",
                title="HTTPS enforced",
                detail=detail,
            )
        )
    elif report.http.http_redirects_to_https is False:
        if report.http.status_code is not None:
            score += 4
        findings.append(
            Finding(
                status="WARN",
                category="REDIR",
                title="No automatic http:// redirect",
                detail="Plain http:// link does not auto-redirect to https://.",
            )
        )
    elif report.tls.valid:
        score += 6
        findings.append(
            Finding(
                status="INFO",
                category="REDIR",
                title="Port 80 closed",
                detail="Plain HTTP unreachable; HTTPS on port 443 active.",
            )
        )

    # 4. Web Security Headers (10 pts)
    if report.http.error and report.http.status_code is None:
        findings.append(
            Finding(
                status="WARN",
                category="HEADERS",
                title="Web endpoint unreachable",
                detail=report.http.error,
            )
        )
    else:
        present = [h for h in SECURITY_HEADERS if report.http.security_headers.get(h)]
        score += min(10, len(present) * 2)
        if len(present) >= 4:
            findings.append(
                Finding(
                    status="PASS",
                    category="HEADERS",
                    title=f"{len(present)}/{len(SECURITY_HEADERS)} security headers",
                    detail=", ".join(present),
                )
            )
        elif present:
            findings.append(
                Finding(
                    status="INFO",
                    category="HEADERS",
                    title=f"{len(present)}/{len(SECURITY_HEADERS)} security headers",
                    detail=", ".join(present),
                )
            )
        else:
            findings.append(
                Finding(
                    status="WARN",
                    category="HEADERS",
                    title="0/6 security headers",
                    detail="No extra browser security headers returned.",
                )
            )

    # 5. Domain Anti-Spoofing (SPF + DMARC, 10 pts)
    if not report.dns.error and not (parsed and parsed.is_ip):
        spf_policy = report.dns.spf_policy
        dmarc_policy = report.dns.dmarc_policy

        spf_pts = {"-all": 5, "~all": 4, "redirect": 4, "?all": 2, "unspecified": 2}.get(
            spf_policy or "", 0
        )
        dmarc_pts = {"reject": 5, "quarantine": 4, "none": 2}.get(
            dmarc_policy or "", 0
        )
        score += spf_pts + dmarc_pts

        mail_detail = f"SPF: {spf_policy or 'missing'} | DMARC: {dmarc_policy or 'missing'}"
        if report.dns.multiple_spf:
            findings.append(
                Finding(
                    status="WARN",
                    category="MAIL",
                    title="Multiple SPF records",
                    detail="Domain publishes >1 v=spf1 record (RFC 7208 PermError).",
                )
            )
            penalties.append(3)
        elif spf_pts >= 4 and dmarc_pts >= 4:
            findings.append(
                Finding(
                    status="PASS",
                    category="MAIL",
                    title="Anti-spoofing active",
                    detail=mail_detail,
                )
            )
        elif spf_pts > 0 or dmarc_pts > 0:
            findings.append(
                Finding(
                    status="INFO",
                    category="MAIL",
                    title="Partial anti-spoofing",
                    detail=mail_detail,
                )
            )
        else:
            findings.append(
                Finding(
                    status="WARN",
                    category="MAIL",
                    title="No email anti-spoofing",
                    detail=mail_detail,
                )
            )

    # 6. Domain Age / RDAP Status & Redirect Destination Audit
    _evaluate_domain_age_and_status(report, findings, penalties, caps)
    _evaluate_redirect_destination(report, findings, penalties, caps)

    final_score = score - sum(penalties)
    if caps:
        final_score = min(final_score, min(caps))

    clamped_score = max(0, min(100, final_score))
    return clamped_score, findings
