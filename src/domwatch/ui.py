"""Compact single-screen Rich terminal UI for domwatch (narrow & Windows/pipe safe)."""

from __future__ import annotations

import sys
from typing import TextIO

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from domwatch import __version__
from domwatch.models import AuditReport, FindingStatus
from domwatch.scoring import compute_verdict

MAX_SUBDOMAINS_DISPLAY = 25

_STATUS_STYLES: dict[FindingStatus, str] = {
    "PASS": "bold bright_green",
    "WARN": "bold bright_yellow",
    "FAIL": "bold bright_red",
    "INFO": "bold bright_cyan",
}

_VERDICT_STYLES: dict[str, str] = {
    "SAFE": "bold bright_green",
    "CAUTION": "bold bright_yellow",
    "HIGH RISK": "bold bright_red",
}

_SEVERITY_ORDER: dict[FindingStatus, int] = {
    "FAIL": 0,
    "WARN": 1,
    "PASS": 2,
    "INFO": 3,
}


def _supports_unicode(console: Console) -> bool:
    """Return True if the console stream encoding can represent Unicode box glyphs."""
    encoding = getattr(console, "encoding", None) or "ascii"
    try:
        "╭─│├└█░".encode(encoding, errors="strict")
        return True
    except (UnicodeEncodeError, LookupError):
        return False


def create_console(stream: TextIO | None = None) -> Console:
    """Create a Rich Console configured for safe stdout and redirected output."""
    target = stream if stream is not None else sys.stdout
    return Console(
        file=target,
        safe_box=True,
    )


def _score_style(score: int) -> str:
    if score >= 80:
        return "bold bright_green"
    if score >= 50:
        return "bold bright_yellow"
    return "bold bright_red"


def _posture_meter(score: int, unicode_ok: bool, width: int = 16) -> Text:
    """Build a compact cybernetic safety meter bar."""
    filled = max(0, min(width, round((score / 100) * width)))
    empty = width - filled
    style = _score_style(score)
    fill_char = "█" if unicode_ok else "#"
    empty_char = "░" if unicode_ok else "-"
    return Text.assemble(
        ("[", "dim cyan"),
        (fill_char * filled, style),
        (empty_char * empty, "dim"),
        ("] ", "dim cyan"),
        (f"{score}/100", style),
    )


def _format_subdomains_line(report: AuditReport) -> tuple[str, Text] | None:
    """Format subdomain CT summary into one concise line."""
    sub = report.subdomains
    if sub.skipped:
        return None
    if sub.error:
        return ("CT", Text(f"[INFO] {sub.error}", style="bright_cyan"))
    total = len(sub.subdomains)
    if total == 0:
        return ("CT", Text("[INFO] No subdomains in crt.sh", style="dim"))

    preview_count = min(3, total)
    preview = ", ".join(sub.subdomains[:preview_count])
    suffix = f" (+{total - preview_count} more)" if total > preview_count else ""
    return ("CT", Text(f"{total} found: {preview}{suffix}", style="white"))


def render_report(report: AuditReport, console: Console | None = None) -> None:
    """Render a compact, single-screen link-safety report to stdout."""
    out = console if console is not None else create_console()
    unicode_ok = _supports_unicode(out)
    hud_box = box.HEAVY if unicode_ok else box.ASCII
    table_box = box.ROUNDED if unicode_ok else box.ASCII

    verdict, verdict_reason = compute_verdict(report)
    verdict_style = _VERDICT_STYLES.get(verdict, "bold white")
    border_color = (
        "bright_red"
        if verdict == "HIGH RISK"
        else ("bright_yellow" if verdict == "CAUTION" else "bright_green")
    )

    # 1. Compact Cyber HUD (4 lines inside box)
    hud = Text()
    hud.append("TARGET  : ", style="dim cyan")
    hud.append(report.domain, style="bold white")
    if report.parsed_target and report.parsed_target.unicode_domain != report.domain:
        hud.append(f" ({report.parsed_target.unicode_domain})", style="bold yellow")
    if report.http.final_url and report.http.status_code is not None:
        hud.append(f" -> {report.http.final_url} ({report.http.status_code})", style="dim white")
    hud.append("\n")

    hud.append("VERDICT : ", style="dim cyan")
    hud.append(verdict, style=verdict_style)
    hud.append(f" - {verdict_reason}\n", style="white")

    hud.append("SCORE   : ", style="dim cyan")
    hud.append_text(_posture_meter(report.score, unicode_ok))
    hud.append(f"  |  DOMWATCH v{__version__}", style="dim cyan")

    out.print(
        Panel(
            hud,
            title="[bold bright_cyan]DOMWATCH // LINK SAFETY[/bold bright_cyan]",
            border_style=border_color,
            box=hud_box,
            expand=True,
        )
    )

    # 2. Key Checks Grid (single compact table that fits on one screen)
    table = Table(
        box=table_box,
        border_style="cyan",
        show_header=False,
        expand=True,
        padding=(0, 1),
    )
    table.add_column("Status", width=6, no_wrap=True)
    table.add_column("Area", style="bold cyan", width=7, no_wrap=True)
    table.add_column("Details", overflow="fold")

    ordered = sorted(
        report.findings,
        key=lambda item: _SEVERITY_ORDER.get(item.status, 99),
    )
    for finding in ordered:
        badge = Text(f"[{finding.status}]", style=_STATUS_STYLES.get(finding.status, "white"))
        msg = Text.assemble(
            (finding.title, "bold white"),
            (" - ", "dim"),
            (finding.detail, "white" if finding.status in ("FAIL", "WARN") else "dim white"),
        )
        table.add_row(badge, finding.category, msg)

    if report.http.tech_headers:
        tech = ", ".join(f"{k}: {v}" for k, v in report.http.tech_headers.items())
        table.add_row(Text("[INFO]", style="bold bright_cyan"), "SERVER", Text(tech, style="dim white"))

    sub_row = _format_subdomains_line(report)
    if sub_row is not None:
        area, sub_text = sub_row
        table.add_row(Text("[INFO]", style="bold bright_cyan"), area, sub_text)

    out.print(table)
