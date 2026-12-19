"""Unit tests for the in-memory safety scoring and link-safety verdict."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from domwatch.collectors.http_check import SECURITY_HEADERS
from domwatch.models import (
    AuditReport,
    DnsResult,
    HttpResult,
    SubdomainsResult,
    TlsResult,
)
from domwatch.scoring import compute_verdict, evaluate_report


def test_scoring_perfect_score_and_safe_verdict() -> None:
    report = AuditReport(
        target="example.com",
        domain="example.com",
        audited_at=datetime.now(timezone.utc),
        dns=DnsResult(
            a_records=["93.184.216.34"],
            spf_record="v=spf1 -all",
            spf_policy="-all",
            dmarc_record="v=DMARC1; p=reject;",
            dmarc_policy="reject",
        ),
        tls=TlsResult(
            valid=True,
            issuer="Example CA",
            expires_at=datetime.now(timezone.utc) + timedelta(days=90),
            days_remaining=90,
            protocol_version="TLSv1.3",
        ),
        http=HttpResult(
            http_redirects_to_https=True,
            http_initial_status=301,
            final_url="https://example.com/",
            status_code=200,
            security_headers={h: "configured" for h in SECURITY_HEADERS},
        ),
        subdomains=SubdomainsResult(),
    )

    score, findings = evaluate_report(report)
    report.score, report.findings = score, findings
    verdict, _ = compute_verdict(report)

    assert score == 100
    assert verdict == "SAFE"
    assert all(f.status == "PASS" for f in findings)


def test_scoring_google_like_domain_is_safe() -> None:
    report = AuditReport(
        target="google.com",
        domain="google.com",
        audited_at=datetime.now(timezone.utc),
        dns=DnsResult(
            a_records=["142.250.186.142"],
            spf_record="v=spf1 include:_spf.google.com ~all",
            spf_policy="~all",
            dmarc_record="v=DMARC1; p=reject;",
            dmarc_policy="reject",
        ),
        tls=TlsResult(
            valid=True,
            issuer="Google Trust Services",
            expires_at=datetime.now(timezone.utc) + timedelta(days=65),
            days_remaining=65,
            protocol_version="TLSv1.3",
        ),
        http=HttpResult(
            http_redirects_to_https=False,
            http_initial_status=200,
            final_url="https://www.google.com/",
            status_code=200,
            security_headers={
                **{h: None for h in SECURITY_HEADERS},
                "X-Frame-Options": "SAMEORIGIN",
            },
        ),
        subdomains=SubdomainsResult(),
    )

    score, findings = evaluate_report(report)
    report.score, report.findings = score, findings
    verdict, _ = compute_verdict(report)

    assert score >= 80
    assert verdict == "SAFE"


def test_scoring_weak_domain_gives_high_risk_verdict() -> None:
    report = AuditReport(
        target="weak.example.com",
        domain="weak.example.com",
        audited_at=datetime.now(timezone.utc),
        dns=DnsResult(
            spf_policy="+all",
            spf_record="v=spf1 +all",
            dmarc_policy="missing",
        ),
        tls=TlsResult(
            valid=False,
            error="Certificate verification failed: expired",
        ),
        http=HttpResult(
            http_redirects_to_https=False,
            http_initial_status=200,
            final_url="http://weak.example.com/",
            status_code=200,
            security_headers={h: None for h in SECURITY_HEADERS},
            tech_headers={"Server": "Apache/2.4.1"},
        ),
        subdomains=SubdomainsResult(),
    )

    score, findings = evaluate_report(report)
    report.score, report.findings = score, findings
    verdict, _ = compute_verdict(report)

    assert score < 50
    assert verdict == "HIGH RISK"
    assert any(f.status == "FAIL" for f in findings)
