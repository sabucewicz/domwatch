"""Tests for CLI normalization, full URL parsing, options, and error handling."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from domwatch import __version__
from domwatch.cli import app, normalize_target, parse_target_url
from domwatch.models import DnsResult, HttpResult, RdapResult, SubdomainsResult, TlsResult

runner = CliRunner()


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "example.com"),
        ("  Example.COM.  ", "example.com"),
        ("https://sub.example.com:8443/path?a=1#frag", "sub.example.com"),
        ("http://EXAMPLE.org:80/login", "example.org"),
        ("api.example.com:443/v1", "api.example.com"),
    ],
)
def test_normalize_target_valid(raw: str, expected: str) -> None:
    assert normalize_target(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "not a domain",
        "localhost",
        "192.168.1.1",
        "https://",
        "https://example.123",
        "-bad.example.com",
    ],
)
def test_normalize_target_invalid(raw: str) -> None:
    with pytest.raises(ValueError):
        normalize_target(raw)


def test_parse_target_url_deception_features() -> None:
    userinfo = parse_target_url("https://paypal.com@evil-login.xyz/signin?next=https://steal.top")
    assert userinfo.domain == "evil-login.xyz"
    assert userinfo.has_userinfo is True
    assert userinfo.userinfo == "paypal.com"
    assert userinfo.suspicious_query_targets == ["next=steal.top"]

    backslash_spoof = parse_target_url(r"https://paypal.com\@evil.com/login")
    assert backslash_spoof.domain == "evil.com"
    assert backslash_spoof.has_userinfo is True

    hex_ip = parse_target_url("http://0x7f000001/admin")
    assert hex_ip.is_ip is True
    assert hex_ip.is_private_ip is True
    assert hex_ip.ip_obfuscated is True
    assert hex_ip.domain == "127.0.0.1"

    dword_ip = parse_target_url("http://2130706433/login")
    assert dword_ip.is_ip is True
    assert dword_ip.is_private_ip is True
    assert dword_ip.ip_obfuscated is True

    exe_link = parse_target_url("https://example.com/files/faktura.pdf.exe")
    assert exe_link.suspicious_extension == ".pdf.exe"

    pl_sub = parse_target_url("https://online.mbank.com.pl/login")
    assert pl_sub.registrable_domain == "mbank.com.pl"


def test_cli_version_flag() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert f"domwatch {__version__}" in result.stdout


def test_cli_help_shows_options() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "--timeout" in result.stdout
    assert "--skip-subdomains" in result.stdout
    assert "--skip-rdap" in result.stdout
    assert "--json" in result.stdout
    assert "--version" in result.stdout


def test_cli_invalid_target_exits_nonzero() -> None:
    result = runner.invoke(app, ["not_a_valid_domain"])
    assert result.exit_code != 0
    assert "[FAIL]" in result.stdout


def test_cli_private_ip_short_circuits_with_high_risk() -> None:
    result = runner.invoke(app, ["http://127.0.0.1/admin"])
    assert result.exit_code == 0
    assert "HIGH RISK" in result.stdout
    assert "Private/internal IP" in result.stdout


def test_cli_full_mocked_audit_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "domwatch.cli.collect_dns",
        lambda domain, timeout=8.0: DnsResult(
            a_records=["93.184.216.34"],
            spf_record="v=spf1 -all",
            spf_policy="-all",
            dmarc_record="v=DMARC1; p=reject;",
            dmarc_policy="reject",
        ),
    )
    monkeypatch.setattr(
        "domwatch.cli.collect_tls",
        lambda domain, timeout=8.0: TlsResult(
            valid=True,
            issuer="Example CA",
            days_remaining=90,
            protocol_version="TLSv1.3",
        ),
    )
    monkeypatch.setattr(
        "domwatch.cli.collect_http",
        lambda domain, timeout=8.0: HttpResult(
            http_redirects_to_https=True,
            http_initial_status=301,
            final_url=f"https://{domain}/",
            status_code=200,
            security_headers={
                "Strict-Transport-Security": "max-age=31536000",
                "Content-Security-Policy": "default-src 'self'",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin",
                "Permissions-Policy": "geolocation=()",
            },
        ),
    )
    monkeypatch.setattr(
        "domwatch.cli.collect_subdomains",
        lambda domain, timeout=8.0, skip=False: SubdomainsResult(
            skipped=skip,
            subdomains=[] if skip else ["www.example.com"],
        ),
    )
    monkeypatch.setattr(
        "domwatch.cli.collect_rdap",
        lambda domain, timeout=8.0, skip=False: RdapResult(skipped=True),
    )

    result = runner.invoke(app, ["https://example.com:443/test"])
    assert result.exit_code == 0
    assert "100/100" in result.stdout
    assert "www.example.com" in result.stdout


def test_cli_json_output_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "domwatch.cli.collect_dns",
        lambda domain, timeout=8.0: DnsResult(a_records=["93.184.216.34"], spf_policy="-all", dmarc_policy="reject"),
    )
    monkeypatch.setattr(
        "domwatch.cli.collect_tls",
        lambda domain, timeout=8.0, port=443: TlsResult(valid=True, days_remaining=90, protocol_version="TLSv1.3"),
    )
    monkeypatch.setattr(
        "domwatch.cli.collect_http",
        lambda domain, timeout=8.0, **kw: HttpResult(
            http_redirects_to_https=True,
            http_initial_status=301,
            final_url=f"https://{domain}/",
            status_code=200,
            security_headers={"Strict-Transport-Security": "max-age=31536000"},
        ),
    )
    monkeypatch.setattr(
        "domwatch.cli.collect_subdomains",
        lambda domain, timeout=8.0, skip=False: SubdomainsResult(skipped=True),
    )
    monkeypatch.setattr(
        "domwatch.cli.collect_rdap",
        lambda domain, timeout=8.0, skip=False: RdapResult(skipped=True),
    )

    result = runner.invoke(app, ["https://paypa1-secure.com/login", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["verdict"] == "HIGH RISK"
    assert data["report"]["score"] <= 25
