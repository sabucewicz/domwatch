"""Adversarial link-safety tests for deceptive links that look technically valid."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from domwatch.collectors.http_check import SECURITY_HEADERS
from domwatch.models import (
    AuditReport,
    DnsResult,
    HttpResult,
    RdapResult,
    SubdomainsResult,
    TlsResult,
)
from domwatch.scoring import compute_verdict, evaluate_report
from domwatch.threat_check import analyze_static_threats
from domwatch.url_analysis import parse_target_url


def _perfect_technical_report(
    target: str,
    *,
    rdap: RdapResult | None = None,
    http_override: HttpResult | None = None,
    dns_override: DnsResult | None = None,
    tls_override: TlsResult | None = None,
    dest_domain: str | None = None,
    dest_rdap: RdapResult | None = None,
    dest_dns: DnsResult | None = None,
) -> AuditReport:
    """Build an AuditReport where TLS, headers, redirects, and SPF/DMARC are 100% 'niby git'."""
    parsed = parse_target_url(target)
    return AuditReport(
        target=target,
        domain=parsed.domain,
        audited_at=datetime.now(timezone.utc),
        parsed_target=parsed,
        dns=dns_override
        or DnsResult(
            a_records=["104.21.10.20"],
            spf_record="v=spf1 -all",
            spf_policy="-all",
            dmarc_record="v=DMARC1; p=reject;",
            dmarc_policy="reject",
        ),
        tls=tls_override
        or TlsResult(
            valid=True,
            issuer="Let's Encrypt",
            expires_at=datetime.now(timezone.utc) + timedelta(days=85),
            days_remaining=85,
            protocol_version="TLSv1.3",
        ),
        http=http_override
        or HttpResult(
            http_redirects_to_https=True,
            http_initial_status=301,
            final_url=f"https://{parsed.domain}{parsed.path_and_query}",
            final_domain=parsed.domain,
            final_registrable_domain=parsed.registrable_domain,
            status_code=200,
            security_headers={h: "configured" for h in SECURITY_HEADERS},
        ),
        subdomains=SubdomainsResult(skipped=True),
        rdap=rdap or RdapResult(domain_age_days=1500, registrar="Trusted Registrar"),
        destination_domain=dest_domain,
        destination_rdap=dest_rdap,
        destination_dns=dest_dns,
    )


def _evaluate(report: AuditReport) -> tuple[int, str, str]:
    report.score, report.findings = evaluate_report(report)
    verdict, reason = compute_verdict(report)
    return report.score, verdict, reason


@pytest.mark.parametrize(
    "phishing_url",
    [
        "https://paypa1.com/login",
        "https://arnazon.com/account",
        "https://g00gle.com/signin",
        "https://allegro-lokalnie-platnosc.xyz/oferta/8812",
        "https://mbank-weryfikacja.pl/logowanie",
        "https://inpost-paczka24.top/odbior",
        "https://paypal.com.verify-session.xyz/auth",
        "https://login.mbank.pl.secure-check.top/",
        "https://xn--pple-43d.com/",  # Cyrillic 'а' + Latin 'pple'
        "https://аррӏе.com/",  # Full Cyrillic lookalike
        "https://mbank-login.github.io/auth",
        "https://paypal.com@totally-legit-looking.com/login",
        "https://clean-domain.com/faktura.pdf.exe",
        "https://clean-domain.com/paypal.com/login",
        "https://allegor.pl/",
        "https://inpsot.pl/",
    ],
)
def test_deceptive_links_with_perfect_https_caught_as_high_risk(phishing_url: str) -> None:
    report = _perfect_technical_report(phishing_url)
    score, verdict, _ = _evaluate(report)
    assert verdict == "HIGH RISK", f"Expected HIGH RISK for {phishing_url}, got {verdict} ({score})"
    assert score < 50


@pytest.mark.parametrize(
    "caution_url",
    [
        "https://random-9912.trycloudflare.com/",
        "https://my-project-123.web.app/",
        "https://my-home-server.duckdns.org/",
        "https://bit.ly/3xYz123",
        "https://normal-shop.xyz/",
        "https://example.com/go?redirect=https://other-host.org/offer",
    ],
)
def test_ambiguous_or_shared_links_never_rated_safe(caution_url: str) -> None:
    report = _perfect_technical_report(caution_url)
    _, verdict, _ = _evaluate(report)
    assert verdict in ("CAUTION", "HIGH RISK")
    assert verdict != "SAFE"


def test_newly_registered_domain_with_perfect_https_is_high_risk() -> None:
    report = _perfect_technical_report(
        "https://totally-innocent-name.com/portal",
        rdap=RdapResult(domain_age_days=4, registrar="Cheap Registrar"),
    )
    score, verdict, _ = _evaluate(report)
    assert verdict == "HIGH RISK"
    assert score <= 25

    young_report = _perfect_technical_report(
        "https://totally-innocent-name.com/portal",
        rdap=RdapResult(domain_age_days=45, registrar="Cheap Registrar"),
    )
    _, young_verdict, _ = _evaluate(young_report)
    assert young_verdict == "CAUTION"


def test_shortener_redirect_to_evil_destination_caught_as_high_risk() -> None:
    http = HttpResult(
        http_redirects_to_https=True,
        http_initial_status=301,
        final_url="https://verify-inpost24.top/paczka",
        final_domain="verify-inpost24.top",
        final_registrable_domain="verify-inpost24.top",
        cross_domain_redirect=True,
        status_code=200,
        security_headers={h: "configured" for h in SECURITY_HEADERS},
    )
    report = _perfect_technical_report(
        "https://bit.ly/3paczka",
        http_override=http,
        dest_domain="verify-inpost24.top",
        dest_rdap=RdapResult(domain_age_days=2),
    )
    score, verdict, _ = _evaluate(report)
    assert verdict == "HIGH RISK"
    assert score <= 25


def test_html_brand_mismatch_and_external_form_caught_as_high_risk() -> None:
    http = HttpResult(
        http_redirects_to_https=True,
        http_initial_status=301,
        final_url="https://unrelated-portal.com/auth",
        final_domain="unrelated-portal.com",
        final_registrable_domain="unrelated-portal.com",
        status_code=200,
        page_title="InPost - Odbierz przesyłkę",
        has_password_form=True,
        external_form_action="drop.evil.xyz",
        security_headers={h: "configured" for h in SECURITY_HEADERS},
    )
    report = _perfect_technical_report("https://unrelated-portal.com/auth", http_override=http)
    score, verdict, _ = _evaluate(report)
    assert verdict == "HIGH RISK"
    assert score <= 25


def test_executable_download_on_clean_domain_is_high_risk() -> None:
    http = HttpResult(
        http_redirects_to_https=True,
        http_initial_status=301,
        final_url="https://clean-blog.org/download",
        final_domain="clean-blog.org",
        final_registrable_domain="clean-blog.org",
        status_code=200,
        dangerous_download="filename '.exe'",
        security_headers={h: "configured" for h in SECURITY_HEADERS},
    )
    report = _perfect_technical_report("https://clean-blog.org/download", http_override=http)
    _, verdict, _ = _evaluate(report)
    assert verdict == "HIGH RISK"


def test_dnsbl_hit_or_deprecated_tls_is_high_risk() -> None:
    dnsbl_report = _perfect_technical_report(
        "https://compromised.org/",
        dns_override=DnsResult(
            a_records=["93.184.216.34"],
            spf_policy="-all",
            dmarc_policy="reject",
            dnsbl_hits=["Spamhaus DBL (phishing)"],
        ),
    )
    _, verdict, _ = _evaluate(dnsbl_report)
    assert verdict == "HIGH RISK"

    old_tls_report = _perfect_technical_report(
        "https://legacy.org/",
        tls_override=TlsResult(
            valid=True,
            protocol_version="TLSv1",
            deprecated_protocol=True,
            days_remaining=60,
        ),
    )
    score, tls_verdict, _ = _evaluate(old_tls_report)
    assert tls_verdict == "HIGH RISK"
    assert score <= 35


@pytest.mark.parametrize(
    "legit_url",
    [
        "https://google.com",
        "https://www.google.pl",
        "https://github.com/login",
        "https://mbank.pl",
        "https://online.mbank.pl",
        "https://ipko.pl",
        "https://ing.pl",
        "https://allegro.pl",
        "https://allegrolokalnie.pl",
        "https://inpost.pl",
        "https://olx.pl",
        "https://gov.pl",
        "https://apple.com",
        "https://microsoft.com",
        "https://login.microsoftonline.com",
        "https://paypal.com",
        "https://revolut.com",
        "https://dpd.com.pl",
        "https://king.com",
        "https://apply.org",
        "https://stream.org",
        "https://żółć.pl",
    ],
)
def test_legitimate_domains_have_zero_false_positives(legit_url: str) -> None:
    parsed = parse_target_url(legit_url)
    threat = analyze_static_threats(parsed)
    assert not any(s.severity in ("FAIL", "WARN") for s in threat.signals), (
        f"False positive on {legit_url}: {threat.signals}"
    )

    report = _perfect_technical_report(legit_url)
    score, verdict, reason = _evaluate(report)
    assert verdict == "SAFE", f"Expected SAFE for {legit_url}, got {verdict} ({reason})"
    assert score >= 95
