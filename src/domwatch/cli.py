"""CLI entry point, parallel collector orchestration, and target parsing for domwatch."""

from __future__ import annotations

import inspect
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any

import typer

from domwatch import __version__
from domwatch.collectors.ct_subdomains import collect_subdomains
from domwatch.collectors.dns_check import collect_dns
from domwatch.collectors.http_check import collect_http
from domwatch.collectors.rdap_check import collect_rdap
from domwatch.collectors.tls_check import collect_tls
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
from domwatch.ui import create_console, render_report
from domwatch.url_analysis import normalize_target, parse_target_url

__all__ = ["app", "main", "normalize_target", "parse_target_url"]

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Stateless CLI for passive domain reconnaissance and link-safety auditing.",
)


def configure_stdio() -> None:
    """Safely configure UTF-8 output on Windows consoles to prevent UnicodeEncodeError."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError, AttributeError):
                pass


def _call_tls(domain: str, timeout: float, port: int | None) -> TlsResult:
    params = inspect.signature(collect_tls).parameters
    if "port" in params and port is not None:
        return collect_tls(domain, timeout=timeout, port=port)
    return collect_tls(domain, timeout=timeout)


def _call_http(
    domain: str,
    timeout: float,
    scheme: str | None,
    port: int | None,
    path_and_query: str,
) -> HttpResult:
    params = inspect.signature(collect_http).parameters
    if "path_and_query" in params:
        return collect_http(
            domain,
            timeout=timeout,
            scheme=scheme,
            port=port,
            path_and_query=path_and_query,
        )
    return collect_http(domain, timeout=timeout)


def _serialize_report(report: AuditReport, verdict: str, verdict_reason: str) -> str:
    payload: dict[str, Any] = {
        "verdict": verdict,
        "verdict_reason": verdict_reason,
        "report": asdict(report),
    }
    return json.dumps(payload, indent=2, default=str)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"domwatch {__version__}")
        raise typer.Exit()


@app.command()
def main(
    target: str = typer.Argument(
        ...,
        help="Target domain name or URL (e.g. example.com or https://example.com/login).",
    ),
    timeout: float = typer.Option(
        8.0,
        "--timeout",
        "-t",
        min=0.5,
        max=60.0,
        help="Network timeout in seconds for each check.",
    ),
    skip_subdomains: bool = typer.Option(
        False,
        "--skip-subdomains",
        help="Skip passive Certificate Transparency lookup on crt.sh.",
    ),
    skip_rdap: bool = typer.Option(
        False,
        "--skip-rdap",
        help="Skip passive RDAP domain registration/age lookup.",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Print structured audit results as JSON to stdout.",
    ),
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show the domwatch version and exit.",
    ),
) -> None:
    """Run a passive, stateless link-safety and domain security audit."""
    del version  # Handled eagerly by _version_callback.
    configure_stdio()
    console = create_console()

    try:
        parsed = parse_target_url(target)
    except ValueError as exc:
        if json_output:
            typer.echo(json.dumps({"error": str(exc)}, indent=2))
        else:
            console.print(f"[bold red][FAIL][/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    domain = parsed.domain
    threat = analyze_static_threats(parsed)

    # Never issue outbound network probes to loopback/private/link-local targets.
    if parsed.is_private_ip:
        report = AuditReport(
            target=target,
            domain=domain,
            audited_at=datetime.now(timezone.utc),
            dns=DnsResult(private_ips=[domain]),
            tls=TlsResult(valid=False, error="Skipped for private/internal IP target."),
            http=HttpResult(error="Skipped for private/internal IP target."),
            subdomains=SubdomainsResult(skipped=True),
            rdap=RdapResult(skipped=True),
            parsed_target=parsed,
            threat=threat,
        )
        report.score, report.findings = evaluate_report(report)
        verdict, verdict_reason = compute_verdict(report)
        if json_output:
            typer.echo(_serialize_report(report, verdict, verdict_reason))
        else:
            render_report(report, console=console)
        return

    tls_port = parsed.port if (parsed.scheme == "https" or (parsed.scheme is None and parsed.port not in (None, 80))) else 443

    with ThreadPoolExecutor(max_workers=5) as pool:
        dns_fut = (
            None
            if parsed.is_ip
            else pool.submit(collect_dns, domain, timeout)
        )
        tls_fut = pool.submit(_call_tls, domain, timeout, tls_port)
        http_fut = pool.submit(
            _call_http,
            domain,
            timeout,
            parsed.scheme,
            parsed.port,
            parsed.path_and_query,
        )
        sub_fut = pool.submit(
            collect_subdomains,
            domain,
            timeout=timeout,
            skip=skip_subdomains or parsed.is_ip,
        )
        rdap_fut = pool.submit(
            collect_rdap,
            domain,
            timeout=timeout,
            skip=skip_rdap or parsed.is_ip,
        )

        dns_result = dns_fut.result() if dns_fut is not None else DnsResult()
        tls_result = tls_fut.result()
        http_result = http_fut.result()
        subdomains_result = sub_fut.result()
        rdap_result = rdap_fut.result()

    dest_domain: str | None = None
    dest_dns: DnsResult | None = None
    dest_tls: TlsResult | None = None
    dest_rdap: RdapResult | None = None

    # Follow cross-domain redirects with a secondary reputation/age audit on the real landing host.
    if (
        http_result.cross_domain_redirect
        and http_result.final_domain
        and http_result.final_domain != domain
    ):
        dest_domain = http_result.final_domain
        try:
            dest_parsed = parse_target_url(dest_domain)
            if not dest_parsed.is_private_ip:
                with ThreadPoolExecutor(max_workers=3) as pool:
                    d_dns_fut = (
                        None
                        if dest_parsed.is_ip
                        else pool.submit(collect_dns, dest_domain, timeout)
                    )
                    d_tls_fut = pool.submit(_call_tls, dest_domain, timeout, 443)
                    d_rdap_fut = pool.submit(
                        collect_rdap,
                        dest_domain,
                        timeout=timeout,
                        skip=skip_rdap or dest_parsed.is_ip,
                    )
                    dest_dns = d_dns_fut.result() if d_dns_fut is not None else DnsResult()
                    dest_tls = d_tls_fut.result()
                    dest_rdap = d_rdap_fut.result()
        except ValueError:
            pass

    report = AuditReport(
        target=target,
        domain=domain,
        audited_at=datetime.now(timezone.utc),
        dns=dns_result,
        tls=tls_result,
        http=http_result,
        subdomains=subdomains_result,
        rdap=rdap_result,
        parsed_target=parsed,
        threat=threat,
        destination_domain=dest_domain,
        destination_dns=dest_dns,
        destination_tls=dest_tls,
        destination_rdap=dest_rdap,
    )
    report.score, report.findings = evaluate_report(report)
    verdict, verdict_reason = compute_verdict(report)

    if json_output:
        typer.echo(_serialize_report(report, verdict, verdict_reason))
    else:
        render_report(report, console=console)

    if dns_result.error:
        raise typer.Exit(code=1)
