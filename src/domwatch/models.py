"""In-memory data models for domwatch audit results."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal, Optional

FindingStatus = Literal["PASS", "WARN", "FAIL", "INFO"]


@dataclass
class ParsedTarget:
    """Normalized URL and lexical breakdown of the user-supplied target."""

    raw_target: str
    domain: str
    unicode_domain: str
    registrable_domain: str
    scheme: Optional[str] = None
    port: Optional[int] = None
    path_and_query: str = "/"
    has_userinfo: bool = False
    userinfo: Optional[str] = None
    is_ip: bool = False
    is_private_ip: bool = False
    ip_obfuscated: bool = False
    suspicious_query_targets: list[str] = field(default_factory=list)
    suspicious_extension: Optional[str] = None


@dataclass
class DnsResult:
    """Results from passive DNS record, email-auth, and DNSBL lookups."""

    a_records: list[str] = field(default_factory=list)
    aaaa_records: list[str] = field(default_factory=list)
    cname_records: list[str] = field(default_factory=list)
    caa_records: list[str] = field(default_factory=list)
    mx_records: list[str] = field(default_factory=list)
    ns_records: list[str] = field(default_factory=list)
    txt_records: list[str] = field(default_factory=list)
    ptr_record: Optional[str] = None
    spf_record: Optional[str] = None
    spf_policy: Optional[str] = None
    multiple_spf: bool = False
    dmarc_record: Optional[str] = None
    dmarc_policy: Optional[str] = None
    private_ips: list[str] = field(default_factory=list)
    dnsbl_hits: list[str] = field(default_factory=list)
    error: Optional[str] = None
    notes: list[str] = field(default_factory=list)


@dataclass
class TlsResult:
    """Results from passive TLS handshake and certificate inspection."""

    valid: bool = False
    issuer: Optional[str] = None
    subject: Optional[str] = None
    not_before: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    cert_age_days: Optional[int] = None
    days_remaining: Optional[int] = None
    protocol_version: Optional[str] = None
    deprecated_protocol: bool = False
    san_names: list[str] = field(default_factory=list)
    san_count: int = 0
    error: Optional[str] = None


@dataclass
class HttpResult:
    """Results from passive HTTP/HTTPS header, redirect, and content inspection."""

    http_redirects_to_https: Optional[bool] = None
    http_initial_status: Optional[int] = None
    https_downgraded_to_http: bool = False
    final_url: Optional[str] = None
    final_domain: Optional[str] = None
    final_registrable_domain: Optional[str] = None
    cross_domain_redirect: bool = False
    redirect_chain: list[str] = field(default_factory=list)
    status_code: Optional[int] = None
    content_type: Optional[str] = None
    content_disposition_filename: Optional[str] = None
    dangerous_download: Optional[str] = None
    page_title: Optional[str] = None
    has_password_form: bool = False
    form_actions: list[str] = field(default_factory=list)
    insecure_form_action: bool = False
    external_form_action: Optional[str] = None
    meta_refresh_url: Optional[str] = None
    js_redirect_url: Optional[str] = None
    has_hidden_iframe: bool = False
    credential_lure_matches: list[str] = field(default_factory=list)
    waf_blocked: bool = False
    tech_headers: dict[str, str] = field(default_factory=dict)
    security_headers: dict[str, Optional[str]] = field(default_factory=dict)
    error: Optional[str] = None


@dataclass
class SubdomainsResult:
    """Results from passive Certificate Transparency subdomain lookup."""

    subdomains: list[str] = field(default_factory=list)
    earliest_cert_at: Optional[datetime] = None
    cert_count: int = 0
    skipped: bool = False
    error: Optional[str] = None


@dataclass
class RdapResult:
    """Results from passive RDAP domain registration and status lookup."""

    registrar: Optional[str] = None
    registered_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    domain_age_days: Optional[int] = None
    statuses: list[str] = field(default_factory=list)
    hold_statuses: list[str] = field(default_factory=list)
    dnssec_signed: Optional[bool] = None
    skipped: bool = False
    error: Optional[str] = None


@dataclass
class ThreatSignal:
    """Single passive threat-intelligence or deception finding."""

    severity: Literal["FAIL", "WARN", "INFO"]
    category: str
    title: str
    detail: str
    penalty: int = 0
    cap_score: Optional[int] = None
    force_verdict: Optional[Literal["HIGH RISK", "CAUTION"]] = None


@dataclass
class ThreatResult:
    """Aggregated deception, brand-impersonation, and link-risk signals."""

    signals: list[ThreatSignal] = field(default_factory=list)
    is_idn: bool = False
    is_homograph: bool = False
    impersonated_brand: Optional[str] = None
    is_url_shortener: bool = False
    is_tunnel_host: bool = False
    is_dynamic_dns: bool = False
    is_shared_hosting: bool = False
    is_high_risk_tld: bool = False


@dataclass
class Finding:
    """Single security finding with status and optional remediation."""

    status: FindingStatus
    category: str
    title: str
    detail: str
    recommendation: Optional[str] = None


@dataclass
class AuditReport:
    """Complete in-memory audit report for a target domain or URL."""

    target: str
    domain: str
    audited_at: datetime
    dns: DnsResult
    tls: TlsResult
    http: HttpResult
    subdomains: SubdomainsResult
    rdap: RdapResult = field(default_factory=RdapResult)
    parsed_target: Optional[ParsedTarget] = None
    threat: ThreatResult = field(default_factory=ThreatResult)
    destination_domain: Optional[str] = None
    destination_rdap: Optional[RdapResult] = None
    destination_tls: Optional[TlsResult] = None
    destination_dns: Optional[DnsResult] = None
    score: int = 0
    findings: list[Finding] = field(default_factory=list)
