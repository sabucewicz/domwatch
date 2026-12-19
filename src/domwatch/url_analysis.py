"""URL parsing, normalization, and lexical deception analysis for domwatch."""

from __future__ import annotations

import ipaddress
import re
from pathlib import PurePosixPath
from urllib.parse import parse_qs, unquote, urlparse

from domwatch.models import ParsedTarget

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_OCTAL_OR_HEX_PART_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)$", re.IGNORECASE)

DANGEROUS_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".msi",
        ".scr",
        ".bat",
        ".cmd",
        ".ps1",
        ".psm1",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".wsf",
        ".wsh",
        ".hta",
        ".lnk",
        ".iso",
        ".img",
        ".dmg",
        ".pkg",
        ".apk",
        ".xapk",
        ".dll",
        ".sys",
        ".jar",
        ".xlsm",
        ".docm",
        ".pptm",
        ".chm",
        ".reg",
        ".cpl",
        ".pif",
    }
)

_REDIRECT_PARAM_NAMES: frozenset[str] = frozenset(
    {
        "url",
        "u",
        "redirect",
        "redirect_uri",
        "redirect_url",
        "redir",
        "next",
        "goto",
        "dest",
        "destination",
        "return",
        "return_to",
        "returnto",
        "target",
        "continue",
        "link",
        "out",
        "forward",
        "callback",
    }
)

MULTI_PART_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        # United Kingdom
        "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk",
        # Poland (functional + regional)
        "com.pl", "net.pl", "org.pl", "info.pl", "biz.pl", "edu.pl", "gov.pl",
        "waw.pl", "krakow.pl", "poznan.pl", "wroclaw.pl", "gda.pl", "gdansk.pl",
        "lodz.pl", "katowice.pl", "szczecin.pl", "lublin.pl", "bialystok.pl",
        "rzeszow.pl", "olsztyn.pl", "opole.pl", "torun.pl", "bydgoszcz.pl",
        "slask.pl", "mazowsze.pl", "pomorze.pl", "malopolska.pl", "ngo.pl",
        "mil.pl", "agro.pl", "aid.pl", "atm.pl", "auto.pl", "gmina.pl", "gsm.pl",
        "mail.pl", "media.pl", "miasta.pl", "nieruchomosci.pl", "nom.pl", "pc.pl",
        "powiat.pl", "priv.pl", "realestate.pl", "rel.pl", "shop.pl", "sklep.pl",
        "sos.pl", "szkola.pl", "targi.pl", "tm.pl", "tourism.pl", "travel.pl",
        "turystyka.pl",
        # Australia, Japan, Brazil, China, India, NZ, ZA, TR, UA, etc.
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp",
        "com.br", "org.br", "net.br", "gov.br",
        "com.cn", "net.cn", "org.cn", "gov.cn",
        "co.in", "net.in", "org.in", "gov.in",
        "co.nz", "org.nz", "govt.nz",
        "co.za", "org.za", "gov.za",
        "com.tr", "org.tr", "gov.tr",
        "com.ua", "org.ua", "gov.ua", "in.ua", "kiev.ua",
        "com.mx", "com.ar", "com.es", "com.it", "co.il", "co.kr",
        "com.tw", "com.hk", "com.sg", "com.my", "co.id", "co.th",
        "com.vn", "com.ph", "eu.org", "uk.com", "us.com", "de.com",
    }
)


def extract_registrable_domain(hostname: str) -> str:
    """Return the eTLD+1 registrable domain for a normalized ASCII hostname."""
    clean = hostname.strip().lower().rstrip(".")
    if not clean:
        return clean
    try:
        ipaddress.ip_address(clean)
        return clean
    except ValueError:
        pass

    labels = clean.split(".")
    if len(labels) <= 2:
        return clean

    last_two = f"{labels[-2]}.{labels[-1]}"
    if last_two in MULTI_PART_PUBLIC_SUFFIXES:
        return ".".join(labels[-3:]) if len(labels) >= 3 else clean
    return last_two


_RESERVED_EXAMPLE_DOMAINS: frozenset[str] = frozenset(
    {"example.com", "example.org", "example.net", "example.edu"}
)


def is_reserved_example_domain(domain: str) -> bool:
    """Return True for IANA reserved example/testing domains."""
    clean = domain.strip().lower().rstrip(".")
    reg = extract_registrable_domain(clean)
    return reg in _RESERVED_EXAMPLE_DOMAINS or clean.endswith(
        (".example", ".invalid", ".test", ".localhost")
    )


def _parse_obfuscated_ip(hostname: str) -> tuple[str | None, bool]:
    """Detect standard and obfuscated IPv4/IPv6 forms (decimal, hex, octal).

    Returns (canonical_ip_str, is_obfuscated).
    """
    try:
        ip_obj = ipaddress.ip_address(hostname)
        return str(ip_obj), False
    except ValueError:
        pass

    # Single integer or hex dword IPv4 (e.g. 2130706433 or 0x7f000001)
    if "." not in hostname and _OCTAL_OR_HEX_PART_RE.match(hostname):
        try:
            base = 16 if hostname.lower().startswith("0x") else (8 if hostname.startswith("0") and len(hostname) > 1 else 10)
            val = int(hostname, base)
            if 0 <= val <= 0xFFFFFFFF:
                return str(ipaddress.IPv4Address(val)), True
        except ValueError:
            pass

    # Dotted IPv4 with octal or hex octets (e.g. 0177.0.0.1 or 0x7f.0.0.1)
    parts = hostname.split(".")
    if len(parts) == 4 and all(_OCTAL_OR_HEX_PART_RE.match(p) for p in parts):
        octets: list[int] = []
        has_obfuscation = False
        for p in parts:
            if p.lower().startswith("0x"):
                has_obfuscation = True
                val = int(p, 16)
            elif p.startswith("0") and len(p) > 1:
                has_obfuscation = True
                val = int(p, 8)
            else:
                val = int(p, 10)
            if not (0 <= val <= 255):
                return None, False
            octets.append(val)
        if has_obfuscation:
            return ".".join(str(o) for o in octets), True

    return None, False


def _decode_unicode_host(ascii_host: str) -> str:
    """Decode punycode domain back to Unicode for display and homograph checks."""
    try:
        return ascii_host.encode("ascii").decode("idna")
    except UnicodeError:
        return ascii_host


def _find_suspicious_query_targets(query: str, base_registrable: str) -> list[str]:
    """Identify redirect-like query parameters pointing to external domains."""
    if not query:
        return []
    found: list[str] = []
    parsed_qs = parse_qs(query, keep_blank_values=False)
    for key, values in parsed_qs.items():
        key_l = key.lower()
        for raw_val in values:
            val = unquote(raw_val).strip()
            val_l = val.lower()
            looks_like_url = val_l.startswith(("http://", "https://", "//"))
            if not looks_like_url and key_l not in _REDIRECT_PARAM_NAMES:
                continue
            if looks_like_url or ("." in val and "/" in val):
                candidate = val if "://" in val else (f"https:{val}" if val.startswith("//") else f"https://{val}")
                try:
                    sub_parsed = urlparse(candidate)
                    host = (sub_parsed.hostname or "").rstrip(".").lower()
                except ValueError:
                    continue
                if host:
                    target_reg = extract_registrable_domain(host)
                    if target_reg and target_reg != base_registrable:
                        found.append(f"{key}={host}")
    return found


def _extract_dangerous_extension(path: str) -> str | None:
    """Check whether URL path ends with a dangerous executable/macro extension."""
    if not path or path == "/":
        return None
    clean_path = unquote(path).split(";")[0]
    suffixes = [s.lower() for s in PurePosixPath(clean_path).suffixes]
    if not suffixes:
        return None
    if suffixes[-1] in DANGEROUS_EXTENSIONS:
        if len(suffixes) >= 2:
            return f"{suffixes[-2]}{suffixes[-1]}"
        return suffixes[-1]
    return None


def normalize_target(raw_target: str) -> str:
    """Extract and validate a clean lowercase domain name from a URL or hostname.

    Examples:
        "https://sub.example.com:8443/path?a=1#frag" -> "sub.example.com"
        " Example.COM. " -> "example.com"
    """
    cleaned = raw_target.strip()
    if not cleaned:
        raise ValueError("Target domain or URL cannot be empty.")

    if any(ch.isspace() for ch in cleaned):
        raise ValueError(f"Invalid target '{raw_target}': whitespace is not allowed.")

    to_parse = cleaned if "://" in cleaned else f"//{cleaned}"
    try:
        parsed = urlparse(to_parse)
    except ValueError as exc:
        raise ValueError(f"Invalid target '{raw_target}': {exc}") from exc

    hostname = parsed.hostname
    if not hostname:
        raise ValueError(f"Could not extract a hostname from '{raw_target}'.")

    hostname = hostname.rstrip(".").lower()
    if not hostname:
        raise ValueError(f"Invalid empty hostname in '{raw_target}'.")

    # Reject raw IP addresses; domwatch domain normalization expects domain names.
    try:
        ipaddress.ip_address(hostname)
        raise ValueError(f"Expected a domain name, got IP address '{hostname}'.")
    except ValueError as exc:
        if str(exc).startswith("Expected a domain name"):
            raise

    try:
        ascii_host = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Invalid internationalized domain '{hostname}': {exc}") from exc

    if len(ascii_host) > 253 or "." not in ascii_host:
        raise ValueError(f"Invalid domain name '{hostname}'.")

    labels = ascii_host.split(".")
    if any(not _LABEL_RE.match(label) for label in labels):
        raise ValueError(f"Invalid domain name '{hostname}'.")

    if labels[-1].isdigit():
        raise ValueError(f"Invalid top-level domain in '{hostname}'.")

    return ascii_host


def parse_target_url(raw_target: str) -> ParsedTarget:
    """Parse a full URL or domain into structured components including deception indicators."""
    cleaned = raw_target.strip()
    if not cleaned:
        raise ValueError("Target domain or URL cannot be empty.")

    if any(ch.isspace() for ch in cleaned):
        raise ValueError(f"Invalid target '{raw_target}': whitespace is not allowed.")

    explicit_scheme: str | None = None
    if "://" in cleaned:
        scheme_part = cleaned.split("://", 1)[0].lower()
        if scheme_part not in ("http", "https"):
            raise ValueError(
                f"Unsupported URL scheme '{scheme_part}'. Only http:// and https:// are supported."
            )
        explicit_scheme = scheme_part
        to_parse = cleaned
    else:
        lowered = cleaned.lower()
        if lowered.startswith(("javascript:", "data:", "vbscript:", "file:")):
            raise ValueError(f"Dangerous or unsupported URL scheme in '{raw_target}'.")
        to_parse = f"//{cleaned}"

    try:
        parsed = urlparse(to_parse)
    except ValueError as exc:
        raise ValueError(f"Invalid target '{raw_target}': {exc}") from exc

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in '{raw_target}': {exc}") from exc

    raw_hostname = parsed.hostname
    if not raw_hostname:
        raise ValueError(f"Could not extract a hostname from '{raw_target}'.")

    # Detect userinfo (@ or encoded %40 or backslash-@ spoofing in authority)
    authority = parsed.netloc
    has_userinfo = bool(parsed.username or parsed.password or "@" in authority or "%40" in authority.lower())
    userinfo: str | None = None
    if has_userinfo:
        userinfo = authority.rsplit("@", 1)[0] if "@" in authority else (parsed.username or "")

    hostname_clean = raw_hostname.rstrip(".").lower()
    if not hostname_clean:
        raise ValueError(f"Invalid empty hostname in '{raw_target}'.")

    canonical_ip, is_obfuscated = _parse_obfuscated_ip(hostname_clean)
    if canonical_ip is not None:
        ip_obj = ipaddress.ip_address(canonical_ip)
        is_priv = (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        )
        path_part = parsed.path or "/"
        path_and_query = f"{path_part}?{parsed.query}" if parsed.query else path_part
        return ParsedTarget(
            raw_target=raw_target,
            domain=canonical_ip,
            unicode_domain=canonical_ip,
            registrable_domain=canonical_ip,
            scheme=explicit_scheme,
            port=port,
            path_and_query=path_and_query,
            has_userinfo=has_userinfo,
            userinfo=userinfo,
            is_ip=True,
            is_private_ip=is_priv,
            ip_obfuscated=is_obfuscated,
            suspicious_query_targets=_find_suspicious_query_targets(parsed.query, canonical_ip),
            suspicious_extension=_extract_dangerous_extension(path_part),
        )

    try:
        ascii_host = hostname_clean.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Invalid internationalized domain '{hostname_clean}': {exc}") from exc

    if len(ascii_host) > 253 or "." not in ascii_host:
        raise ValueError(f"Invalid domain name '{hostname_clean}'.")

    labels = ascii_host.split(".")
    if any(not _LABEL_RE.match(label) for label in labels):
        raise ValueError(f"Invalid domain name '{hostname_clean}'.")

    if labels[-1].isdigit():
        raise ValueError(f"Invalid top-level domain in '{hostname_clean}'.")

    unicode_host = _decode_unicode_host(ascii_host)
    registrable = extract_registrable_domain(ascii_host)
    path_part = parsed.path or "/"
    path_and_query = f"{path_part}?{parsed.query}" if parsed.query else path_part

    return ParsedTarget(
        raw_target=raw_target,
        domain=ascii_host,
        unicode_domain=unicode_host,
        registrable_domain=registrable,
        scheme=explicit_scheme,
        port=port,
        path_and_query=path_and_query,
        has_userinfo=has_userinfo,
        userinfo=userinfo,
        is_ip=False,
        is_private_ip=False,
        ip_obfuscated=False,
        suspicious_query_targets=_find_suspicious_query_targets(parsed.query, registrable),
        suspicious_extension=_extract_dangerous_extension(path_part),
    )
