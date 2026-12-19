"""Passive HTTP/HTTPS redirect, header, download, and HTML-signal collector."""

from __future__ import annotations

import re
import ssl
from html.parser import HTMLParser
from pathlib import PurePosixPath
from urllib.parse import unquote, urljoin, urlparse

import certifi
import httpx

from domwatch import __version__
from domwatch.models import HttpResult
from domwatch.url_analysis import DANGEROUS_EXTENSIONS, extract_registrable_domain

MAX_BODY_BYTES = 262_144  # 256 KB cap to prevent unbounded memory usage

SECURITY_HEADERS: tuple[str, ...] = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)

TECH_HEADERS: tuple[str, ...] = (
    "Server",
    "X-Powered-By",
)

_DANGEROUS_MIME_TYPES: frozenset[str] = frozenset(
    {
        "application/x-msdownload",
        "application/x-msdos-program",
        "application/x-dosexec",
        "application/x-executable",
        "application/vnd.android.package-archive",
        "application/x-msi",
        "application/hta",
        "application/x-sh",
        "application/x-bat",
        "application/java-archive",
        "application/x-apple-diskimage",
        "application/x-iso9660-image",
    }
)

_FILENAME_RE = re.compile(
    r"""filename\*?=(?:UTF-8'')?["']?([^"';\r\n]+)["']?""",
    re.IGNORECASE,
)
_META_REFRESH_URL_RE = re.compile(r"url\s*=\s*['\"]?([^'\";\s>]+)", re.IGNORECASE)
_JS_REDIRECT_RE = re.compile(
    r"""(?:window\.)?location(?:\.href)?\s*=\s*['"](https?://[^'"]+)['"]|"""
    r"""(?:window\.)?location\.replace\(\s*['"](https?://[^'"]+)['"]\s*\)""",
    re.IGNORECASE,
)
_HIDDEN_STYLE_RE = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\D|$))",
    re.IGNORECASE,
)
_ANALYTICS_IFRAME_HOSTS: tuple[str, ...] = (
    "googletagmanager.com",
    "doubleclick.net",
    "googleadservices.com",
    "facebook.com",
)

_CREDENTIAL_LURE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("seed/recovery phrase", re.compile(r"\b(?:seed|recovery|mnemonic)\s+phrase\b", re.IGNORECASE)),
    ("BLIK code prompt", re.compile(r"\b(?:kod\s+blik|wpisz\s+blik|autoryzacja\s+blik)\b", re.IGNORECASE)),
    ("card/CVV prompt", re.compile(r"\b(?:cvv|cvc|numer\s+karty|card\s+number|expiration\s+date)\b", re.IGNORECASE)),
    ("PESEL prompt", re.compile(r"\bpesel\b", re.IGNORECASE)),
    ("account suspension lure", re.compile(r"\b(?:konto\s+zablokowane|account\s+(?:suspended|locked|restricted))\b", re.IGNORECASE)),
    ("parcel surcharge lure", re.compile(r"\b(?:dop[łl]a[ćc]\s+do\s+paczki|dop[łl]ata\s+do\s+przesy[łl]ki)\b", re.IGNORECASE)),
)


class _PageInspector(HTMLParser):
    """Lightweight single-pass HTML parser for phishing and redirect signals."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_title = False
        self._in_script_or_style = False
        self.title_parts: list[str] = []
        self.text_parts: list[str] = []
        self.script_parts: list[str] = []
        self.has_password_form = False
        self.form_actions: list[str] = []
        self.meta_refresh_url: str | None = None
        self.has_hidden_iframe = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if tag_l == "title":
            self._in_title = True
        elif tag_l in ("script", "style"):
            self._in_script_or_style = True
        elif tag_l == "input":
            if attr_map.get("type", "").strip().lower() == "password":
                self.has_password_form = True
        elif tag_l == "form":
            action = attr_map.get("action", "").strip()
            if action:
                self.form_actions.append(action)
        elif tag_l == "meta":
            if attr_map.get("http-equiv", "").strip().lower() == "refresh":
                content = attr_map.get("content", "")
                match = _META_REFRESH_URL_RE.search(content)
                if match:
                    self.meta_refresh_url = match.group(1).strip()
        elif tag_l == "iframe":
            style = attr_map.get("style", "")
            width = attr_map.get("width", "").strip()
            height = attr_map.get("height", "").strip()
            src = attr_map.get("src", "").strip().lower()
            is_hidden = (
                width in ("0", "0px", "1", "1px")
                or height in ("0", "0px", "1", "1px")
                or bool(_HIDDEN_STYLE_RE.search(style))
            )
            if is_hidden and not any(host in src for host in _ANALYTICS_IFRAME_HOSTS):
                self.has_hidden_iframe = True

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "title":
            self._in_title = False
        elif tag_l in ("script", "style"):
            self._in_script_or_style = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)
        elif self._in_script_or_style:
            self.script_parts.append(data)
        else:
            stripped = data.strip()
            if stripped:
                self.text_parts.append(stripped)


def _extract_headers(headers: httpx.Headers, result: HttpResult) -> None:
    """Populate tech and security header fields from an httpx response."""
    result.tech_headers = {}
    for name in TECH_HEADERS:
        val = headers.get(name)
        if val is not None and val.strip():
            result.tech_headers[name] = val.strip()

    result.security_headers = {}
    for name in SECURITY_HEADERS:
        val = headers.get(name)
        result.security_headers[name] = val.strip() if val is not None else None


def _read_bounded_get(client: httpx.Client, url: str) -> tuple[httpx.Response, bytes]:
    """Perform GET with bounded body read when streaming is supported."""
    stream_fn = getattr(client, "stream", None)
    if callable(stream_fn):
        with client.stream("GET", url) as resp:
            chunks: list[bytes] = []
            total = 0
            for chunk in resp.iter_bytes():
                remaining = MAX_BODY_BYTES - total
                if remaining <= 0:
                    break
                chunks.append(chunk[:remaining])
                total += len(chunks[-1])
                if total >= MAX_BODY_BYTES:
                    break
            return resp, b"".join(chunks)

    resp = client.get(url)
    body = resp.content[:MAX_BODY_BYTES] if getattr(resp, "content", None) else b""
    return resp, body


def _check_dangerous_download(
    headers: httpx.Headers,
    final_url: str,
) -> tuple[str | None, str | None, str | None]:
    """Return (content_type, disposition_filename, danger_reason)."""
    raw_ct = headers.get("content-type", "")
    mime = raw_ct.split(";", 1)[0].strip().lower() if raw_ct else None

    disp = headers.get("content-disposition", "")
    filename: str | None = None
    if disp:
        match = _FILENAME_RE.search(disp)
        if match:
            filename = unquote(match.group(1).strip())

    if mime in _DANGEROUS_MIME_TYPES:
        return mime, filename, f"MIME type {mime}"

    for label, candidate in (("filename", filename), ("URL", urlparse(final_url).path)):
        if not candidate:
            continue
        suffixes = [s.lower() for s in PurePosixPath(unquote(candidate)).suffixes]
        if suffixes and suffixes[-1] in DANGEROUS_EXTENSIONS:
            ext = "".join(suffixes[-2:]) if len(suffixes) >= 2 else suffixes[-1]
            return mime, filename, f"{label} '{ext}'"

    return mime, filename, None


def _inspect_html_body(
    body: bytes,
    final_url: str,
    content_type: str | None,
    status_code: int,
    result: HttpResult,
) -> None:
    """Inspect bounded HTML body for phishing, form, and client-redirect signals."""
    if not body:
        return
    is_html_mime = bool(content_type and ("html" in content_type or "xhtml" in content_type))
    sample_start = body[:256].lstrip().lower()
    looks_like_html = sample_start.startswith((b"<!doctype", b"<html", b"<head", b"<meta", b"<script", b"<title"))
    if not is_html_mime and not looks_like_html:
        return

    text = body.decode("utf-8", errors="replace")
    parser = _PageInspector()
    try:
        parser.feed(text)
        parser.close()
    except Exception:
        return

    title = " ".join(" ".join(parser.title_parts).split()).strip()
    if title:
        result.page_title = title[:160]

    # Detect WAF / Cloudflare JS challenge pages so we don't misread them
    title_l = title.lower()
    if status_code in (403, 429, 503) and (
        "just a moment" in title_l
        or "attention required" in title_l
        or "access denied" in title_l
    ):
        result.waf_blocked = True
        return

    result.has_password_form = parser.has_password_form
    result.form_actions = parser.form_actions[:10]
    result.has_hidden_iframe = parser.has_hidden_iframe

    final_parsed = urlparse(final_url)
    final_host = (final_parsed.hostname or "").lower()
    final_reg = extract_registrable_domain(final_host)

    # Check form submission destinations
    for action in parser.form_actions:
        if action.startswith("#") or action.lower().startswith("javascript:"):
            continue
        resolved = urljoin(final_url, action)
        act_parsed = urlparse(resolved)
        act_scheme = act_parsed.scheme.lower()
        act_host = (act_parsed.hostname or "").lower()
        if parser.has_password_form and act_scheme == "http":
            result.insecure_form_action = True
        if act_host:
            act_reg = extract_registrable_domain(act_host)
            if final_reg and act_reg and act_reg != final_reg:
                result.external_form_action = act_host

    # Check meta refresh to external domain
    if parser.meta_refresh_url:
        resolved_meta = urljoin(final_url, parser.meta_refresh_url)
        meta_host = (urlparse(resolved_meta).hostname or "").lower()
        meta_reg = extract_registrable_domain(meta_host)
        if meta_reg and final_reg and meta_reg != final_reg:
            result.meta_refresh_url = resolved_meta

    # Check JS redirect to external domain
    script_blob = "\n".join(parser.script_parts)
    js_match = _JS_REDIRECT_RE.search(script_blob)
    if js_match:
        js_target = js_match.group(1) or js_match.group(2)
        if js_target:
            js_host = (urlparse(js_target).hostname or "").lower()
            js_reg = extract_registrable_domain(js_host)
            if js_reg and final_reg and js_reg != final_reg:
                result.js_redirect_url = js_target

    # Check credential / payment lure keywords in visible text
    visible_text = " ".join(parser.text_parts)
    lures: list[str] = []
    for label, pattern in _CREDENTIAL_LURE_PATTERNS:
        if pattern.search(visible_text):
            lures.append(label)
    result.credential_lure_matches = lures


def _finalize_response(
    resp: httpx.Response,
    body: bytes,
    orig_domain: str,
    started_https: bool,
    result: HttpResult,
) -> None:
    final_url = str(resp.url)
    final_parsed = urlparse(final_url)
    final_host = (final_parsed.hostname or "").rstrip(".").lower()
    orig_reg = extract_registrable_domain(orig_domain)
    final_reg = extract_registrable_domain(final_host) if final_host else None

    result.final_url = final_url
    result.final_domain = final_host or None
    result.final_registrable_domain = final_reg
    result.cross_domain_redirect = bool(
        orig_reg and final_reg and orig_reg != final_reg
    )
    result.redirect_chain = [str(r.url) for r in resp.history] + [final_url]
    result.status_code = resp.status_code

    if started_https and final_parsed.scheme.lower() == "http":
        result.https_downgraded_to_http = True
    elif any(str(r.url).lower().startswith("https://") for r in resp.history) and final_parsed.scheme.lower() == "http":
        result.https_downgraded_to_http = True

    _extract_headers(resp.headers, result)
    mime, filename, danger = _check_dangerous_download(resp.headers, final_url)
    result.content_type = mime
    result.content_disposition_filename = filename
    result.dangerous_download = danger

    if danger is None:
        _inspect_html_body(body, final_url, mime, resp.status_code, result)


def _format_url(scheme: str, domain: str, port: int | None, path_and_query: str) -> str:
    host_part = f"[{domain}]" if ":" in domain else domain
    default_port = 443 if scheme == "https" else 80
    port_suffix = f":{port}" if port is not None and port != default_port else ""
    path_part = path_and_query if path_and_query.startswith("/") else f"/{path_and_query}"
    return f"{scheme}://{host_part}{port_suffix}{path_part}"


def collect_http(
    domain: str,
    timeout: float = 8.0,
    scheme: str | None = None,
    port: int | None = None,
    path_and_query: str = "/",
) -> HttpResult:
    """Inspect HTTP->HTTPS redirect behavior, security headers, downloads, and page signals."""
    result = HttpResult(
        security_headers={name: None for name in SECURITY_HEADERS}
    )
    request_headers = {
        "User-Agent": f"domwatch/{__version__}",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }

    https_response: httpx.Response | None = None
    https_body: bytes = b""
    http_response: httpx.Response | None = None
    http_body: bytes = b""
    http_error: str | None = None

    http_port = port if scheme == "http" else None
    https_port = port if (scheme == "https" or (scheme is None and port not in (None, 80))) else None

    http_url = _format_url("http", domain, http_port, path_and_query)
    https_url = _format_url("https", domain, https_port, path_and_query)

    tls_ctx = ssl.create_default_context(cafile=certifi.where())
    with httpx.Client(
        timeout=timeout,
        follow_redirects=True,
        verify=tls_ctx,
        headers=request_headers,
    ) as client:
        # Step 1: Test HTTP -> HTTPS redirect behavior (unless user explicitly requested non-443/80 HTTPS port)
        if not (scheme == "https" and port not in (None, 443)):
            try:
                http_resp, body = _read_bounded_get(client, http_url)
                result.http_initial_status = (
                    http_resp.history[0].status_code
                    if http_resp.history
                    else http_resp.status_code
                )
                final_scheme = http_resp.url.scheme.lower()
                result.http_redirects_to_https = final_scheme == "https"
                if final_scheme == "https":
                    https_response = http_resp
                    https_body = body
                else:
                    http_response = http_resp
                    http_body = body
                    _finalize_response(http_resp, body, domain, started_https=False, result=result)
            except httpx.TooManyRedirects:
                http_error = "HTTP redirect loop detected (too many redirects)."
            except httpx.TimeoutException:
                http_error = f"HTTP request timed out after {timeout:.1f}s."
            except httpx.RequestError as exc:
                # Check single-hop HTTP redirect in case target HTTPS cert failed.
                try:
                    with httpx.Client(
                        timeout=timeout,
                        follow_redirects=False,
                        verify=tls_ctx,
                        headers=request_headers,
                    ) as no_redir:
                        raw_http = no_redir.get(http_url)
                        result.http_initial_status = raw_http.status_code
                        location = raw_http.headers.get("location", "")
                        if raw_http.is_redirect and location.lower().startswith("https://"):
                            result.http_redirects_to_https = True
                        else:
                            result.http_redirects_to_https = False
                except httpx.HTTPError:
                    http_error = f"HTTP check failed: {exc}"

        # Step 2: Inspect HTTPS directly if step 1 did not yield an HTTPS response.
        if https_response is None:
            # If user explicitly supplied http:// and it served a page without redirecting, keep its findings unless HTTPS also works
            try:
                https_response, https_body = _read_bounded_get(client, https_url)
            except httpx.TooManyRedirects:
                if result.final_url is None:
                    result.error = "HTTPS redirect loop detected (too many redirects)."
                return result
            except httpx.TimeoutException:
                if result.final_url is None:
                    result.error = f"HTTPS request timed out after {timeout:.1f}s."
                return result
            except httpx.RequestError as exc:
                if result.final_url is None:
                    result.error = f"HTTPS check failed: {exc}"
                elif http_error:
                    result.error = http_error
                return result

    if https_response is not None:
        # Preserve HTTP-only cleartext page findings if user explicitly used http:// and no HTTPS redirect happened
        if scheme == "http" and result.http_redirects_to_https is False and http_response is not None:
            # Still extract security headers from HTTPS if available, or keep explicit http:// final_url?
            # Actually, keeping explicit http:// behavior clear: record HTTPS headers if needed, but don't erase insecure_form_action / dangerous_download from the http:// target!
            prev_insecure_form = result.insecure_form_action
            prev_has_pw = result.has_password_form
            prev_danger = result.dangerous_download
            _finalize_response(https_response, https_body, domain, started_https=True, result=result)
            result.insecure_form_action = result.insecure_form_action or prev_insecure_form
            result.has_password_form = result.has_password_form or prev_has_pw
            if prev_danger and not result.dangerous_download:
                result.dangerous_download = prev_danger
        else:
            _finalize_response(https_response, https_body, domain, started_https=True, result=result)

    return result
