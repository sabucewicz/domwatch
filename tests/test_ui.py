"""Tests for compact single-screen UI rendering under cp1250, non-TTY, and narrow screens."""

from __future__ import annotations

import io
from datetime import datetime, timedelta, timezone

from rich.console import Console

from domwatch.collectors.http_check import SECURITY_HEADERS
from domwatch.models import (
    AuditReport,
    DnsResult,
    HttpResult,
    SubdomainsResult,
    TlsResult,
)
from domwatch.scoring import evaluate_report
from domwatch.ui import render_report


def _sample_report(subdomain_count: int = 30) -> AuditReport:
    report = AuditReport(
        target="https://example.com",
        domain="example.com",
        audited_at=datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
        dns=DnsResult(
            a_records=["93.184.216.34"],
            mx_records=["10 mail.example.com"],
            ns_records=["ns1.example.com"],
            spf_record="v=spf1 ~all",
            spf_policy="~all",
            dmarc_record="v=DMARC1; p=none;",
            dmarc_policy="none",
        ),
        tls=TlsResult(
            valid=True,
            issuer="Example CA",
            subject="example.com",
            expires_at=datetime.now(timezone.utc) + timedelta(days=45),
            days_remaining=45,
            protocol_version="TLSv1.3",
            san_names=["example.com", "www.example.com"],
        ),
        http=HttpResult(
            http_redirects_to_https=True,
            http_initial_status=301,
            final_url="https://example.com/",
            status_code=200,
            tech_headers={"Server": "nginx"},
            security_headers={
                **{h: None for h in SECURITY_HEADERS},
                "Strict-Transport-Security": "max-age=31536000",
            },
        ),
        subdomains=SubdomainsResult(
            subdomains=[f"sub{i:02d}.example.com" for i in range(subdomain_count)]
        ),
    )
    report.score, report.findings = evaluate_report(report)
    return report


def test_render_report_cp1250_strict_no_unicode_error() -> None:
    raw_bytes = io.BytesIO()
    cp1250_stream = io.TextIOWrapper(
        raw_bytes,
        encoding="cp1250",
        errors="strict",
        newline="\n",
    )
    console = Console(
        file=cp1250_stream,
        width=100,
        force_terminal=False,
        no_color=True,
        safe_box=True,
    )
    report = _sample_report(subdomain_count=30)

    render_report(report, console=console)
    cp1250_stream.flush()
    rendered = raw_bytes.getvalue().decode("cp1250")

    assert "DOMWATCH // LINK SAFETY" in rendered
    assert "VERDICT : SAFE" in rendered
    assert "[PASS]" in rendered
    assert "30 found:" in rendered
    assert "+27 more" in rendered


def test_render_report_non_tty_utf8_stream_fits_single_screen() -> None:
    buf = io.StringIO()
    console = Console(
        file=buf,
        width=100,
        force_terminal=False,
        no_color=True,
        safe_box=True,
    )
    report = _sample_report(subdomain_count=3)

    render_report(report, console=console)
    output = buf.getvalue()
    lines = output.splitlines()

    assert "example.com" in output
    assert "sub00.example.com" in output
    assert "DMARC: none" in output
    assert "Verdict:" not in output or "VERDICT :" in output
    assert len(lines) <= 22


def test_render_report_narrow_terminal_no_border_overflow() -> None:
    buf = io.StringIO()
    width = 72
    console = Console(
        file=buf,
        width=width,
        force_terminal=False,
        no_color=True,
        safe_box=True,
    )
    report = _sample_report(subdomain_count=5)

    render_report(report, console=console)
    lines = buf.getvalue().splitlines()

    assert lines
    assert max(len(line) for line in lines) <= width
    assert len(lines) <= 26
