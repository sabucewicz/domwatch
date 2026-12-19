# domwatch — Passive Link-Safety & Domain Security Audit CLI

[Wersja polska poniżej / Polish version below](#-wersja-polska)

---

## 🇬🇧 English Version

**domwatch** is a lightweight, stateless Python CLI (`>=3.10`) for passive link-safety verification, phishing/deception detection, and domain security auditing. It runs entirely in memory with zero disk writes (no databases, logs, caches, or config files) and prints a compact, color-coded single-screen report (or structured `--json`) on both **Windows** and **Linux (Kali / Debian / Ubuntu)**.

Designed for real-world link checking, `domwatch` does **not** confuse encrypted HTTPS with trustworthiness: modern phishing links with valid TLS certificates, security headers, and SPF/DMARC records are still caught via URL deception checks, IDN homograph detection, brand-impersonation analysis, RDAP domain age, redirect-chain inspection, and page content signals.

### 🚀 Key Features

- **Full-URL Lexical & Deception Analysis:**
  - Inspects the complete URL (`scheme`, `port`, `path`, `query`), not just the root domain.
  - Flags `@` / `\@` userinfo spoofing (`https://paypal.com@evil.com`), raw or obfuscated IP addresses (hex/octal/decimal), private/SSRF IP targets, direct executable/macro file links (`.exe`, `.apk`, `.ps1`, `.msi`, `.pdf.exe`), and external open-redirect query parameters.
- **IDN Homograph & Brand Impersonation Engine:**
  - Decodes Punycode (`xn--`) and detects mixed-script or non-Latin lookalike homograph attacks while keeping legitimate Latin IDNs (such as `.pl` diacritics) false-positive free.
  - Detects leet-speak visual lookalikes (`paypa1`, `arnazon`, `g00gle`), Damerau-Levenshtein typosquatting, subdomain spoofing (`paypal.com.evil.xyz`), combosquatting (`allegro-lokalnie-platnosc.xyz`, `mbank-weryfikacja.pl`, `inpost-paczka24.top`), and URL path brand lures.
- **Infrastructure & Redirect-Destination Auditing:**
  - Identifies URL shorteners (`bit.ly`, `tinyurl.com`), ephemeral tunnels (`trycloudflare.com`, `ngrok-free.app`), dynamic DNS (`duckdns.org`), shared hosting (`web.app`, `github.io`, `pages.dev`), and high-abuse TLDs.
  - Tracks full redirect chains, catches `HTTPS -> HTTP` downgrades, and performs a secondary DNS/TLS/RDAP reputation audit on cross-domain landing hosts.
- **Passive DNS, RDAP, TLS, HTTP & Certificate Transparency:**
  - **DNS & Threat Intel:** `A`, `AAAA`, `CNAME`, `CAA`, `MX`, `NS`, `TXT`, `PTR`, `SPF`, `DMARC` (with RFC 7489 organizational fallback), private-IP detection, and passive Spamhaus DBL lookups.
  - **RDAP Domain Age & Status:** Queries `rdap.org` for registration age (`< 30` days forced `HIGH RISK`), registrar metadata, DNSSEC status, and `clientHold`/`serverHold` flags.
  - **TLS Inspection:** Verifies certificate validity, expiry, age, SANs, and flags deprecated protocols (`TLSv1`, `TLSv1.1`, `SSLv3`).
  - **Bounded HTTP & HTML Inspection:** Streams up to `256 KB` to detect dangerous file downloads (`Content-Disposition` / MIME), credential forms submitting over `http://` or to external domains, meta-refresh / JS external redirects, and `<title>` brand mismatches.
  - **Certificate Transparency:** Queries `crt.sh` for subdomains and historical certificate timeline.

### 🛡️ Strictly Passive Scope

`domwatch` performs **no** port scanning, brute-forcing, directory fuzzing, or active exploitation. All collectors run concurrently in memory with strict timeouts and safe output encoding (UTF-8 & Windows `cp1250` fallback).

### 🧰 Tech Stack

- **Language:** Python `>=3.10`
- **CLI & Terminal UI:** `typer`, `rich`
- **Networking & DNS:** `httpx`, `dnspython`, `certifi`, stdlib `ssl` & `html.parser`
- **Testing & CI:** `pytest` (`99` automated tests), GitHub Actions (`ubuntu-latest` & `windows-latest`)

### 📁 Project Structure

```text
├── .github/workflows/ci.yml      # Cross-platform pytest CI (Linux & Windows)
├── src/domwatch/
│   ├── cli.py                    # Typer CLI, parallel collectors, JSON & terminal output
│   ├── models.py                 # In-memory dataclasses for audit results
│   ├── url_analysis.py           # Full-URL parser, obfuscated IP & eTLD+1 extraction
│   ├── threat_check.py           # IDN homograph, typosquatting & page-threat rules
│   ├── scoring.py                # Link-safety scoring & hard-veto verdict engine
│   ├── ui.py                     # Narrow/CP1250-safe Rich single-screen HUD
│   └── collectors/
│       ├── dns_check.py          # DNS records, SPF/DMARC, private IPs & Spamhaus DBL
│       ├── tls_check.py          # TLS handshake, cert metadata & deprecated-TLS checks
│       ├── http_check.py         # Redirect chains, headers, downloads & HTML parser
│       ├── rdap_check.py         # RDAP registration age, registrar & EPP hold status
│       └── ct_subdomains.py      # crt.sh passive subdomain & cert history lookup
├── tests/                        # Unit, collector, UI & adversarial link-safety tests
└── pyproject.toml                # Hatchling package metadata & dependencies
```

### ⚙️ Installation, Usage & Tests

```bash
# Install in a local virtual environment (or use pipx install .)
python -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"

# Audit a domain or full URL
domwatch example.com
domwatch "https://sub.example.com:8443/login?next=1"
domwatch https://example.com --timeout 5.0 --skip-subdomains --skip-rdap
domwatch https://example.com --json

# Run the automated test suite (99 tests)
python -m pytest -v
```

---

## 🇵🇱 Wersja Polska

**domwatch** to lekkie, bezstanowe narzędzie CLI w języku Python (`>=3.10`) do pasywnej weryfikacji bezpieczeństwa linków, wykrywania phishingu oraz audytu domen. Działa całkowicie w pamięci RAM bez zapisywania jakichkolwiek plików na dysk (brak baz danych, logów, cache i plików konfiguracyjnych) na **Windows** i **Linux (Kali / Debian / Ubuntu)**.

Narzędzie zostało zaprojektowane tak, aby nie mylić samego szyfrowania HTTPS z bezpieczeństwem strony: współczesne linki phishingowe posiadające ważny certyfikat SSL, nagłówki bezpieczeństwa i rekordy SPF/DMARC są wykrywane na podstawie analizy adresu URL, ataków homograficznych IDN, podszywania się pod marki, wieku domeny w RDAP, łańcucha przekierowań oraz sygnałów z treści strony.

### 🚀 Główne Funkcjonalności

- **Analiza pełnego linku (URL) i maskowania:**
  - Sprawdza cały adres (`schemat`, `port`, `ścieżkę`, `parametry`), a nie tylko samą domenę główną.
  - Wykrywa podszywanie przez `@` / `\@` (np. `https://paypal.com@evil.com`), surowe i zaciemnione adresy IP (hex/octal/decimal), cele prywatne/SSRF, bezpośrednie linki do plików wykonywalnych (`.exe`, `.apk`, `.ps1`, `.msi`, `.pdf.exe`) oraz parametry open-redirect.
- **Ochrona przed phishingiem, homografami IDN i podszywaniem pod marki:**
  - Dekoduje Punycode (`xn--`) i wyłapuje ataki homograficzne (mieszane alfabety lub cyrylicę/grekę imitującą łacinę, bez fałszywych alarmów dla polskich domen jak `żółć.pl`).
  - Wykrywa typosquatting (`paypa1`, `arnazon`, `g00gle`, odległość Damerau-Levenshteina), podszywanie w subdomenach (`paypal.com.evil.xyz`), combosquatting (`allegro-lokalnie-platnosc.xyz`, `mbank-weryfikacja.pl`, `inpost-paczka24.top`) oraz fałszywe ścieżki URL.
- **Klasyfikacja infrastruktury i analiza celu przekierowania:**
  - Oznacza skracacze linków (`bit.ly`, `tinyurl.com`), tymczasowe tunele (`trycloudflare.com`, `ngrok-free.app`), dynamiczny DNS (`duckdns.org`) i współdzielone platformy (`web.app`, `github.io`, `pages.dev`) — nigdy nie przyznaje im ślepego `SAFE`.
  - Śledzi pełny łańcuch przekierowań, wykrywa degradację `HTTPS -> HTTP` oraz wykonuje dodatkowy audyt DNS/TLS/RDAP dla docelowej domeny po przekierowaniu.
- **Pasywne sprawdzenia DNS, RDAP, TLS, HTTP i Certificate Transparency:**
  - **DNS i Threat Intel:** rekordy `A`, `AAAA`, `CNAME`, `CAA`, `MX`, `NS`, `TXT`, `PTR`, `SPF`, `DMARC` (z fallbackiem RFC 7489), wykrywanie prywatnych IP i pasywne odpytywanie Spamhaus DBL.
  - **RDAP (wiek i status domeny):** sprawdza datę rejestracji w `rdap.org` (nowe domeny `< 30` dni otrzymują `HIGH RISK`), statusy `clientHold`/`serverHold` i DNSSEC.
  - **TLS i HTTP:** weryfikuje certyfikat, wyklucza przestarzałe protokoły (`TLSv1`, `TLSv1.1`), pobiera maksymalnie `256 KB` odpowiedzi w celu wykrycia niebezpiecznych pobierań, formularzy logowania wysyłających hasła przez `http://` lub na obcą domenę oraz niezgodności tytułu strony (`<title>`) z domeną.

### ⚙️ Instalacja, użycie i testy

```powershell
# Instalacja w lokalnym środowisku wirtualnym (lub: pipx install .)
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"

# Sprawdzenie linku lub domeny
domwatch https://example.com/login
domwatch https://example.com --timeout 5.0 --skip-subdomains --skip-rdap
domwatch https://example.com --json

# Uruchomienie testów automatycznych (99 testów)
python -m pytest -v
```
