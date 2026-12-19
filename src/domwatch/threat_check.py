"""Passive link-deception, homograph, typosquatting, and brand-impersonation engine."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from domwatch.models import HttpResult, ParsedTarget, ThreatResult, ThreatSignal
from domwatch.url_analysis import extract_registrable_domain, is_reserved_example_domain

# Visual confusables (Cyrillic, Greek, IPA, Fullwidth, Latin lookalikes) -> ASCII skeleton.
_CONFUSABLE_CHAR_MAP: dict[str, str] = {
    # Cyrillic
    "\u0430": "a",  # а
    "\u0435": "e",  # е
    "\u0451": "e",  # ё
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0441": "c",  # с
    "\u0443": "y",  # у
    "\u0445": "x",  # х
    "\u0456": "i",  # і
    "\u0457": "i",  # ї
    "\u0458": "j",  # ј
    "\u0455": "s",  # ѕ
    "\u04bb": "h",  # һ
    "\u04cf": "l",  # ӏ
    "\u0501": "d",  # ԁ
    "\u051b": "q",  # ԛ
    "\u051d": "w",  # ԝ
    "\u043a": "k",  # к
    "\u043c": "m",  # м
    "\u0442": "t",  # т
    "\u0432": "b",  # в
    "\u043d": "h",  # н
    "\u0433": "r",  # г
    "\u043f": "n",  # п
    "\u0454": "e",  # є
    "\u0491": "r",  # ґ
    "\u0251": "a",  # ɑ
    "\u026f": "w",  # ɯ
    # Greek
    "\u03b1": "a",  # α
    "\u03b2": "b",  # β
    "\u03b5": "e",  # ε
    "\u03b6": "z",  # ζ
    "\u03b7": "n",  # η
    "\u03b9": "i",  # ι
    "\u03ba": "k",  # κ
    "\u03bd": "v",  # ν
    "\u03bf": "o",  # ο
    "\u03c1": "p",  # ρ
    "\u03c4": "t",  # τ
    "\u03c5": "u",  # υ
    "\u03c7": "x",  # χ
    # Latin / IPA lookalikes
    "\u0131": "i",  # ı dotless i
    "\u0261": "g",  # ɡ
    "\u026a": "i",  # ɪ
    "\u0280": "r",  # ʀ
    "\u0299": "b",  # ʙ
    "\u1d04": "c",  # ᴄ
    "\u1d05": "d",  # ᴅ
    "\u1d07": "e",  # ᴇ
    "\u1d0a": "j",  # ᴊ
    "\u1d0b": "k",  # ᴋ
    "\u029f": "l",  # ʟ
    "\u1d0d": "m",  # ᴍ
    "\u0274": "n",  # ɴ
    "\u1d0f": "o",  # ᴏ
    "\u1d18": "p",  # ᴘ
    "\u1d1b": "t",  # ᴛ
    "\u1d1c": "u",  # ᴜ
    "\u1d20": "v",  # ᴠ
    "\u1d21": "w",  # ᴡ
    "\u1d22": "z",  # ᴢ
}

_LEET_CHAR_MAP = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
    }
)

URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "v.gd",
        "rb.gy",
        "cutt.ly",
        "ow.ly",
        "shorturl.at",
        "rebrand.ly",
        "lnkd.in",
        "buff.ly",
        "clck.ru",
        "s.id",
        "tiny.cc",
        "t.ly",
        "surl.li",
        "u.to",
        "x.co",
        "aka.ms",
        "amzn.to",
        "goo.gl",
    }
)

TUNNEL_HOSTS: frozenset[str] = frozenset(
    {
        "trycloudflare.com",
        "ngrok.io",
        "ngrok.app",
        "ngrok-free.app",
        "ngrok-free.dev",
        "loca.lt",
        "serveo.net",
        "localhost.run",
        "pinggy.link",
        "lhr.life",
        "bore.pub",
    }
)

DYNAMIC_DNS_HOSTS: frozenset[str] = frozenset(
    {
        "duckdns.org",
        "no-ip.com",
        "no-ip.org",
        "no-ip.biz",
        "ddns.net",
        "hopto.org",
        "zapto.org",
        "dynu.net",
        "myftp.org",
        "freedns.afraid.org",
        "mooo.com",
        "chickenkiller.com",
        "strangled.net",
        "servehttp.com",
        "sytes.net",
    }
)

SHARED_HOSTING_HOSTS: frozenset[str] = frozenset(
    {
        "web.app",
        "firebaseapp.com",
        "pages.dev",
        "workers.dev",
        "netlify.app",
        "vercel.app",
        "github.io",
        "gitlab.io",
        "blogspot.com",
        "sites.google.com",
        "wixsite.com",
        "weebly.com",
        "herokuapp.com",
        "onrender.com",
        "fly.dev",
        "railway.app",
        "replit.app",
        "r2.dev",
        "storage.googleapis.com",
        "s3.amazonaws.com",
        "blob.core.windows.net",
        "ipfs.io",
        "dweb.link",
        "notion.site",
        "webflow.io",
        "carrd.co",
        "glitch.me",
    }
)

HIGH_RISK_TLDS: frozenset[str] = frozenset(
    {
        "zip",
        "mov",
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "top",
        "xyz",
        "click",
        "icu",
        "buzz",
        "cfd",
        "sbs",
        "quest",
        "rest",
        "fit",
        "loan",
        "win",
        "bid",
        "work",
        "cam",
        "bar",
        "monster",
        "cyou",
        "surf",
        "uno",
        "pw",
        "cc",
        "ws",
        "su",
    }
)

_REPUTABLE_STANDARD_TLDS: frozenset[str] = frozenset(
    {
        "com",
        "org",
        "net",
        "pl",
        "com.pl",
        "eu",
        "de",
        "uk",
        "co.uk",
        "fr",
        "it",
        "es",
        "nl",
        "cz",
        "sk",
        "at",
        "ch",
        "be",
        "se",
        "no",
        "dk",
        "fi",
        "ie",
        "pt",
        "ca",
        "com.au",
        "jp",
        "co.jp",
        "us",
        "io",
        "ai",
        "dev",
        "app",
        "bank",
        "gov.pl",
        "gov",
    }
)

_LURE_KEYWORDS: frozenset[str] = frozenset(
    {
        "login",
        "signin",
        "sign-in",
        "logowanie",
        "zaloguj",
        "verify",
        "verification",
        "weryfikacja",
        "confirm",
        "potwierdz",
        "potwierdzenie",
        "secure",
        "security",
        "bezpieczenstwo",
        "account",
        "konto",
        "update",
        "aktualizacja",
        "billing",
        "payment",
        "platnosc",
        "oplata",
        "doplata",
        "faktura",
        "invoice",
        "paczka",
        "przesylka",
        "kurier",
        "odbior",
        "zwrot",
        "blokada",
        "suspended",
        "unlock",
        "auth",
        "sso",
        "wallet",
        "portfel",
        "claim",
        "nagroda",
        "bonus",
        "support",
        "pomoc",
        "blik",
        "recovery",
        "seed",
        "webmail",
    }
)

_RESERVED_EXAMPLE_DOMAINS: frozenset[str] = frozenset(
    {"example.com", "example.org", "example.net", "example.edu"}
)


@dataclass(frozen=True)
class BrandProfile:
    """Definition of a high-value brand target for impersonation checks."""

    name: str
    tokens: tuple[str, ...]
    official_domains: frozenset[str]
    official_slds: frozenset[str]
    allow_edit_distance: bool = False
    title_markers: tuple[str, ...] = ()


PROTECTED_BRANDS: tuple[BrandProfile, ...] = (
    # Polish banks, payments, couriers, e-commerce, gov
    BrandProfile(
        name="mBank",
        tokens=("mbank",),
        official_domains=frozenset({"mbank.pl", "mbank.cz", "mbank.sk", "mbank.com.pl"}),
        official_slds=frozenset({"mbank"}),
        allow_edit_distance=False,
        title_markers=("mbank",),
    ),
    BrandProfile(
        name="PKO BP / iPKO",
        tokens=("pkobp", "ipko"),
        official_domains=frozenset({"pkobp.pl", "ipko.pl", "iko.pkobp.pl"}),
        official_slds=frozenset({"pkobp", "ipko"}),
        allow_edit_distance=True,
        title_markers=("pko bank polski", "ipko"),
    ),
    BrandProfile(
        name="Bank Pekao",
        tokens=("pekao24", "pekao"),
        official_domains=frozenset({"pekao.com.pl", "pekao24.pl"}),
        official_slds=frozenset({"pekao", "pekao24"}),
        allow_edit_distance=True,
        title_markers=("pekao24", "bank pekao"),
    ),
    BrandProfile(
        name="ING Bank",
        tokens=("ingbank", "mojeing"),
        official_domains=frozenset({"ing.pl", "ingbank.pl", "ing.com", "ing.de", "ing.nl"}),
        official_slds=frozenset({"ing", "ingbank"}),
        allow_edit_distance=True,
        title_markers=("moje ing", "ing bank"),
    ),
    BrandProfile(
        name="Santander",
        tokens=("santander",),
        official_domains=frozenset({"santander.pl", "santander.com", "santander.co.uk", "santander.es"}),
        official_slds=frozenset({"santander"}),
        allow_edit_distance=True,
        title_markers=("santander",),
    ),
    BrandProfile(
        name="Bank Millennium",
        tokens=("bankmillennium",),
        official_domains=frozenset({"bankmillennium.pl", "millenniumbcp.pt"}),
        official_slds=frozenset({"bankmillennium"}),
        allow_edit_distance=True,
        title_markers=("bank millennium", "millenet"),
    ),
    BrandProfile(
        name="Alior Bank",
        tokens=("aliorbank", "alior"),
        official_domains=frozenset({"aliorbank.pl"}),
        official_slds=frozenset({"aliorbank", "alior"}),
        allow_edit_distance=True,
        title_markers=("alior bank", "alior online"),
    ),
    BrandProfile(
        name="BNP Paribas",
        tokens=("bnpparibas",),
        official_domains=frozenset({"bnpparibas.pl", "bnpparibas.com", "mabanque.bnpparibas"}),
        official_slds=frozenset({"bnpparibas"}),
        allow_edit_distance=True,
        title_markers=("bnp paribas", "goonline"),
    ),
    BrandProfile(
        name="BLIK",
        tokens=("blik",),
        official_domains=frozenset({"blik.com", "blikmobile.pl"}),
        official_slds=frozenset({"blik"}),
        allow_edit_distance=False,
        title_markers=("blik",),
    ),
    BrandProfile(
        name="InPost",
        tokens=("inpost", "paczkomaty"),
        official_domains=frozenset({"inpost.pl", "paczkomaty.pl", "easypack24.net", "inpost.co.uk"}),
        official_slds=frozenset({"inpost", "paczkomaty"}),
        allow_edit_distance=True,
        title_markers=("inpost", "paczkomat"),
    ),
    BrandProfile(
        name="Allegro",
        tokens=("allegro", "allegrolokalnie"),
        official_domains=frozenset(
            {"allegro.pl", "allegrolokalnie.pl", "allegrostatic.com", "allegro.cz", "allegro.sk"}
        ),
        official_slds=frozenset({"allegro", "allegrolokalnie"}),
        allow_edit_distance=True,
        title_markers=("allegro lokalnie", "allegro.pl", "zaloguj się - allegro"),
    ),
    BrandProfile(
        name="OLX",
        tokens=("olx",),
        official_domains=frozenset({"olx.pl", "olx.ua", "olx.ro", "olx.bg", "olx.pt", "olx.com"}),
        official_slds=frozenset({"olx"}),
        allow_edit_distance=False,
        title_markers=("przesyłka olx", "olx.pl"),
    ),
    BrandProfile(
        name="Vinted",
        tokens=("vinted",),
        official_domains=frozenset({"vinted.pl", "vinted.com", "vinted.co.uk", "vinted.fr", "vinted.de"}),
        official_slds=frozenset({"vinted"}),
        allow_edit_distance=True,
        title_markers=("vinted",),
    ),
    BrandProfile(
        name="Poczta Polska",
        tokens=("pocztapolska", "poczta-polska"),
        official_domains=frozenset({"poczta-polska.pl"}),
        official_slds=frozenset({"poczta-polska"}),
        allow_edit_distance=True,
        title_markers=("poczta polska",),
    ),
    BrandProfile(
        name="DPD",
        tokens=("dpd",),
        official_domains=frozenset({"dpd.com.pl", "dpd.pl", "dpd.com", "dpd.co.uk", "dpd.de"}),
        official_slds=frozenset({"dpd"}),
        allow_edit_distance=False,
        title_markers=("dpd polska", "dpd tracking", "śledzenie przesyłki dpd"),
    ),
    BrandProfile(
        name="DHL",
        tokens=("dhl",),
        official_domains=frozenset({"dhl.com", "dhl.pl", "dhl.de", "dhl.co.uk"}),
        official_slds=frozenset({"dhl"}),
        allow_edit_distance=False,
        title_markers=("dhl express", "dhl tracking", "dhl parcel"),
    ),
    BrandProfile(
        name="Profil Zaufany / gov.pl",
        tokens=("profilzaufany", "epuap", "obywatel"),
        official_domains=frozenset({"gov.pl", "pz.gov.pl", "epuap.gov.pl", "zus.pl", "podatki.gov.pl"}),
        official_slds=frozenset({"gov", "zus"}),
        allow_edit_distance=True,
        title_markers=("profil zaufany", "epuap", "gov.pl", "zakład ubezpieczeń społecznych"),
    ),
    # Global payments, tech, cloud, crypto
    BrandProfile(
        name="PayPal",
        tokens=("paypal",),
        official_domains=frozenset({"paypal.com", "paypal.me", "paypalobjects.com"}),
        official_slds=frozenset({"paypal"}),
        allow_edit_distance=True,
        title_markers=("paypal",),
    ),
    BrandProfile(
        name="Google",
        tokens=("google", "gmail", "youtube"),
        official_domains=frozenset(
            {
                "google.com",
                "google.pl",
                "google.de",
                "google.co.uk",
                "google.fr",
                "googleapis.com",
                "gstatic.com",
                "googleusercontent.com",
                "gmail.com",
                "youtube.com",
                "youtu.be",
                "goo.gl",
            }
        ),
        official_slds=frozenset({"google", "gmail", "youtube"}),
        allow_edit_distance=True,
        title_markers=("sign in - google accounts", "zaloguj się - konta google", "google account"),
    ),
    BrandProfile(
        name="Microsoft",
        tokens=("microsoft", "microsoftonline", "office365", "onedrive", "outlook"),
        official_domains=frozenset(
            {
                "microsoft.com",
                "microsoftonline.com",
                "live.com",
                "outlook.com",
                "office.com",
                "office365.com",
                "azure.com",
                "msftauth.net",
                "aka.ms",
                "windows.com",
                "sharepoint.com",
                "onedrive.com",
                "xbox.com",
            }
        ),
        official_slds=frozenset({"microsoft", "microsoftonline", "office365", "onedrive", "outlook"}),
        allow_edit_distance=True,
        title_markers=("sign in to your microsoft account", "sign in to your account", "microsoft 365"),
    ),
    BrandProfile(
        name="Apple",
        tokens=("apple", "icloud", "appleid"),
        official_domains=frozenset({"apple.com", "icloud.com", "mzstatic.com", "apple.co"}),
        official_slds=frozenset({"apple", "icloud"}),
        allow_edit_distance=False,  # Avoid "apply" false positive
        title_markers=("apple id", "icloud", "sign in with apple"),
    ),
    BrandProfile(
        name="Amazon",
        tokens=("amazon",),
        official_domains=frozenset(
            {"amazon.com", "amazon.pl", "amazon.de", "amazon.co.uk", "amazon.fr", "amzn.to"}
        ),
        official_slds=frozenset({"amazon"}),
        allow_edit_distance=True,
        title_markers=("amazon sign-in", "amazon.com"),
    ),
    BrandProfile(
        name="Netflix",
        tokens=("netflix",),
        official_domains=frozenset({"netflix.com", "nflxext.com"}),
        official_slds=frozenset({"netflix"}),
        allow_edit_distance=True,
        title_markers=("netflix",),
    ),
    BrandProfile(
        name="Meta / Facebook",
        tokens=("facebook", "instagram", "whatsapp"),
        official_domains=frozenset(
            {"facebook.com", "fb.com", "instagram.com", "whatsapp.com", "meta.com", "messenger.com"}
        ),
        official_slds=frozenset({"facebook", "instagram", "whatsapp"}),
        allow_edit_distance=True,
        title_markers=("log into facebook", "facebook - log in", "instagram", "whatsapp web"),
    ),
    BrandProfile(
        name="Telegram",
        tokens=("telegram",),
        official_domains=frozenset({"telegram.org", "t.me", "telegram.me"}),
        official_slds=frozenset({"telegram"}),
        allow_edit_distance=True,
        title_markers=("telegram web", "telegram messenger"),
    ),
    BrandProfile(
        name="Discord",
        tokens=("discord",),
        official_domains=frozenset({"discord.com", "discord.gg", "discordapp.com"}),
        official_slds=frozenset({"discord"}),
        allow_edit_distance=True,
        title_markers=("discord",),
    ),
    BrandProfile(
        name="Steam",
        tokens=("steamcommunity", "steampowered"),
        official_domains=frozenset({"steampowered.com", "steamcommunity.com", "steamstatic.com", "s.team"}),
        official_slds=frozenset({"steampowered", "steamcommunity"}),
        allow_edit_distance=True,
        title_markers=("steam community", "sign in - steam"),
    ),
    BrandProfile(
        name="Revolut",
        tokens=("revolut",),
        official_domains=frozenset({"revolut.com"}),
        official_slds=frozenset({"revolut"}),
        allow_edit_distance=True,
        title_markers=("revolut",),
    ),
    BrandProfile(
        name="Binance",
        tokens=("binance",),
        official_domains=frozenset({"binance.com", "binance.us"}),
        official_slds=frozenset({"binance"}),
        allow_edit_distance=True,
        title_markers=("binance",),
    ),
    BrandProfile(
        name="Coinbase",
        tokens=("coinbase",),
        official_domains=frozenset({"coinbase.com"}),
        official_slds=frozenset({"coinbase"}),
        allow_edit_distance=True,
        title_markers=("coinbase",),
    ),
    BrandProfile(
        name="MetaMask",
        tokens=("metamask",),
        official_domains=frozenset({"metamask.io"}),
        official_slds=frozenset({"metamask"}),
        allow_edit_distance=True,
        title_markers=("metamask",),
    ),
    BrandProfile(
        name="DocuSign",
        tokens=("docusign",),
        official_domains=frozenset({"docusign.com", "docusign.net"}),
        official_slds=frozenset({"docusign"}),
        allow_edit_distance=True,
        title_markers=("docusign",),
    ),
    BrandProfile(
        name="GitHub",
        tokens=("github",),
        official_domains=frozenset({"github.com", "github.blog"}),
        official_slds=frozenset({"github"}),
        allow_edit_distance=True,
        title_markers=("sign in to github",),
    ),
)


def is_reserved_example_domain(domain: str) -> bool:
    """Return True for IANA reserved example/testing domains."""
    clean = domain.strip().lower().rstrip(".")
    reg = extract_registrable_domain(clean)
    return reg in _RESERVED_EXAMPLE_DOMAINS or clean.endswith(
        (".example", ".invalid", ".test", ".localhost")
    )


def _char_script(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    name = unicodedata.name(ch, "")
    for script in ("LATIN", "CYRILLIC", "GREEK", "ARABIC", "HEBREW", "HAN", "HANGUL", "HIRAGANA", "KATAKANA"):
        if script in name:
            return script
    return "OTHER"


def confusable_skeleton(text: str) -> str:
    """Convert Unicode homoglyphs and ASCII leet-speak into a normalized Latin skeleton."""
    out: list[str] = []
    for ch in unicodedata.normalize("NFKC", text.lower()):
        if ch in _CONFUSABLE_CHAR_MAP:
            out.append(_CONFUSABLE_CHAR_MAP[ch])
        else:
            # Strip diacritics on Latin extended characters (e.g. ó -> o, ł -> l)
            if ch == "ł":
                out.append("l")
                continue
            decomposed = unicodedata.normalize("NFD", ch)
            base = "".join(c for c in decomposed if unicodedata.category(c) != "Mn")
            out.append(base.translate(_LEET_CHAR_MAP))
    skeleton = "".join(out)
    skeleton = skeleton.replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return skeleton


def _damerau_levenshtein(a: str, b: str) -> int:
    """Compute Damerau-Levenshtein edit distance (supports adjacent transpositions)."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > 2:
        return abs(la - lb)
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(
                d[i - 1][j] + 1,
                d[i][j - 1] + 1,
                d[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]


def _is_official_for_brand(registrable_domain: str, brand: BrandProfile) -> bool:
    if registrable_domain in brand.official_domains:
        return True
    if "." not in registrable_domain:
        return False
    sld, tld = registrable_domain.split(".", 1)
    if sld in brand.official_slds and tld in _REPUTABLE_STANDARD_TLDS:
        return True
    return False


def _detect_brand_impersonation(
    domain: str,
    unicode_domain: str,
    registrable_domain: str,
) -> tuple[BrandProfile | None, str | None]:
    """Check whether a domain impersonates a protected brand via typosquatting, homoglyphs, or subdomains."""
    sld = registrable_domain.split(".", 1)[0] if "." in registrable_domain else registrable_domain
    sld_tokens = [tok for tok in re.split(r"[-_0-9]+", sld) if tok]
    sld_alpha_tokens = [tok for tok in re.split(r"[-_]+", sld) if tok]
    sld_skeleton = confusable_skeleton(sld)
    sld_token_skeletons = [confusable_skeleton(tok) for tok in sld_alpha_tokens]
    # Also strip digits after converting leet-speak on whole SLD
    sld_compact_skeleton = re.sub(r"[^a-z]", "", sld_skeleton)

    subdomain_prefix = (
        domain[: -len(registrable_domain)].rstrip(".")
        if len(domain) > len(registrable_domain)
        else ""
    )
    sub_skeleton = confusable_skeleton(subdomain_prefix) if subdomain_prefix else ""

    for brand in PROTECTED_BRANDS:
        if _is_official_for_brand(registrable_domain, brand):
            continue

        for token in brand.tokens:
            # 1. Subdomain embeds official domain (e.g. paypal.com.evil.xyz) or brand token
            if subdomain_prefix:
                for official in brand.official_domains:
                    if official in subdomain_prefix or official in sub_skeleton:
                        return brand, f"subdomain embeds official domain '{official}'"
                sub_parts = [p for p in re.split(r"[.\-_]+", sub_skeleton) if p]
                if token in sub_parts:
                    return brand, f"subdomain impersonates '{brand.name}' on unrelated domain '{registrable_domain}'"

            # 2. Exact brand token inside hyphenated/combosquatted SLD (e.g. allegro-lokalnie-24.xyz)
            if len(sld_tokens) > 1 and token in sld_tokens:
                return brand, f"combosquatting '{token}' in '{registrable_domain}'"

            # 3. Visual/leet-speak or Unicode homograph skeleton match on SLD or SLD token
            if sld_skeleton == token or sld_compact_skeleton == token:
                return brand, f"visual lookalike of '{brand.name}' ('{unicode_domain}')"
            if len(sld_alpha_tokens) > 1 and token in sld_token_skeletons:
                return brand, f"lookalike token impersonating '{brand.name}' in '{registrable_domain}'"

            # 4. Brand substring + lure keyword in SLD without hyphens (e.g. paypalverify.com)
            if len(token) >= 5 and token in sld_compact_skeleton and sld_compact_skeleton != token:
                if any(lure in sld_compact_skeleton for lure in _LURE_KEYWORDS):
                    return brand, f"brand + lure keyword '{token}' in '{registrable_domain}'"

            # 5. Damerau-Levenshtein edit distance == 1 for distinctive brands
            if brand.allow_edit_distance and len(token) >= 5 and len(sld) >= 4:
                if _damerau_levenshtein(sld, token) == 1 or _damerau_levenshtein(sld_compact_skeleton, token) == 1:
                    return brand, f"typosquatting '{brand.name}' ('{registrable_domain}')"

    return None, None


def analyze_static_threats(parsed: ParsedTarget) -> ThreatResult:
    """Analyze static URL, IDN/homograph, TLD, hosting, and brand-impersonation signals."""
    result = ThreatResult()
    domain = parsed.domain
    unicode_domain = parsed.unicode_domain
    reg = parsed.registrable_domain

    # 1. Raw / obfuscated IP URL
    if parsed.is_ip:
        if parsed.is_private_ip:
            result.signals.append(
                ThreatSignal(
                    severity="FAIL",
                    category="URL",
                    title="Private/internal IP target",
                    detail=f"Target '{domain}' points to private/loopback IP space (SSRF/LAN risk).",
                    penalty=80,
                    cap_score=15,
                    force_verdict="HIGH RISK",
                )
            )
        else:
            obf_note = " (obfuscated IP encoding)" if parsed.ip_obfuscated else ""
            result.signals.append(
                ThreatSignal(
                    severity="FAIL",
                    category="URL",
                    title="Raw IP address link",
                    detail=f"Uses raw IP '{domain}'{obf_note} instead of a domain name.",
                    penalty=55,
                    cap_score=35,
                    force_verdict="HIGH RISK",
                )
            )
        return result

    # 2. Userinfo '@' spoofing (e.g. https://paypal.com@evil.com)
    if parsed.has_userinfo:
        userinfo_display = parsed.userinfo or "@"
        result.signals.append(
            ThreatSignal(
                severity="FAIL",
                category="URL",
                title="Deceptive '@' userinfo in URL",
                detail=f"Authority contains '{userinfo_display}@' masking real host '{domain}'.",
                penalty=65,
                cap_score=25,
                force_verdict="HIGH RISK",
            )
        )

    # 3. Direct dangerous executable/macro extension in URL path
    if parsed.suspicious_extension:
        result.signals.append(
            ThreatSignal(
                severity="FAIL",
                category="URL",
                title="Executable/high-risk file link",
                detail=f"URL path targets '{parsed.suspicious_extension}' file.",
                penalty=65,
                cap_score=25,
                force_verdict="HIGH RISK",
            )
        )

    # 4. Suspicious open-redirect query parameters pointing off-domain
    if parsed.suspicious_query_targets:
        targets_str = ", ".join(parsed.suspicious_query_targets[:2])
        result.signals.append(
            ThreatSignal(
                severity="WARN",
                category="URL",
                title="External redirect parameter in URL",
                detail=f"Query forwards to external host ({targets_str}).",
                penalty=15,
                cap_score=70,
                force_verdict="CAUTION",
            )
        )

    # 5. IDN / Punycode & Unicode homograph checks
    labels_ascii = domain.split(".")
    labels_uni = unicode_domain.split(".")
    if any(lbl.startswith("xn--") for lbl in labels_ascii) or domain != unicode_domain:
        result.is_idn = True
        mixed_script = False
        pure_confusable = False
        for lbl_u in labels_uni:
            scripts = {s for ch in lbl_u if (s := _char_script(ch)) is not None}
            if len(scripts) > 1:
                mixed_script = True
            elif scripts and "LATIN" not in scripts:
                # Non-Latin label whose characters all map to Latin lookalikes
                alpha_chars = [ch for ch in lbl_u if ch.isalpha()]
                if alpha_chars and all(ch in _CONFUSABLE_CHAR_MAP for ch in alpha_chars):
                    pure_confusable = True

        if mixed_script or pure_confusable:
            result.is_homograph = True
            kind = "mixed-script" if mixed_script else "non-Latin lookalike"
            result.signals.append(
                ThreatSignal(
                    severity="FAIL",
                    category="HOMO",
                    title="IDN homograph attack detected",
                    detail=f"Punycode '{domain}' renders as '{unicode_domain}' ({kind} spoofing).",
                    penalty=75,
                    cap_score=20,
                    force_verdict="HIGH RISK",
                )
            )
        else:
            result.signals.append(
                ThreatSignal(
                    severity="INFO",
                    category="HOMO",
                    title="Internationalized domain (IDN)",
                    detail=f"Punycode '{domain}' decodes to '{unicode_domain}'.",
                )
            )

    # 6. Brand impersonation / typosquatting / subdomain spoofing
    brand, reason = _detect_brand_impersonation(domain, unicode_domain, reg)
    if brand is not None and reason is not None:
        result.impersonated_brand = brand.name
        result.signals.append(
            ThreatSignal(
                severity="FAIL",
                category="BRAND",
                title=f"Impersonates {brand.name}",
                detail=f"Suspicious {reason}.",
                penalty=75,
                cap_score=20,
                force_verdict="HIGH RISK",
            )
        )

    # 7. URL shorteners, ephemeral tunnels, dynamic DNS, shared hosting
    is_subdomain = domain != reg
    if reg in URL_SHORTENERS or domain in URL_SHORTENERS:
        result.is_url_shortener = True
        result.signals.append(
            ThreatSignal(
                severity="WARN",
                category="URL",
                title="URL shortener hides destination",
                detail=f"'{domain}' masks the true target URL.",
                penalty=20,
                cap_score=65,
                force_verdict="CAUTION",
            )
        )
    elif reg in TUNNEL_HOSTS or domain in TUNNEL_HOSTS:
        result.is_tunnel_host = True
        result.signals.append(
            ThreatSignal(
                severity="WARN",
                category="DOMAIN",
                title="Ephemeral tunneling host",
                detail=f"'{domain}' is a temporary tunnel commonly abused for phishing.",
                penalty=35,
                cap_score=55,
                force_verdict="CAUTION",
            )
        )
    elif reg in DYNAMIC_DNS_HOSTS or domain in DYNAMIC_DNS_HOSTS:
        result.is_dynamic_dns = True
        result.signals.append(
            ThreatSignal(
                severity="WARN",
                category="DOMAIN",
                title="Dynamic DNS domain",
                detail=f"'{domain}' uses user-controlled dynamic DNS ({reg}).",
                penalty=25,
                cap_score=65,
                force_verdict="CAUTION",
            )
        )
    elif reg in SHARED_HOSTING_HOSTS or (is_subdomain and reg in SHARED_HOSTING_HOSTS):
        result.is_shared_hosting = True
        result.signals.append(
            ThreatSignal(
                severity="WARN",
                category="DOMAIN",
                title="Shared user-content platform",
                detail=f"Hosted on '{reg}' where anyone can publish pages under valid HTTPS.",
                penalty=15,
                cap_score=75,
                force_verdict="CAUTION",
            )
        )

    # 8. High-abuse TLD
    tld = reg.rsplit(".", 1)[-1] if "." in reg else ""
    if tld in HIGH_RISK_TLDS:
        result.is_high_risk_tld = True
        result.signals.append(
            ThreatSignal(
                severity="WARN",
                category="DOMAIN",
                title=f"High-abuse TLD (.{tld})",
                detail=f"Top-level domain '.{tld}' is disproportionately used in phishing/spam.",
                penalty=12,
                cap_score=78,
                force_verdict="CAUTION",
            )
        )

    # 9. Multi-lure phishing domain structure (even without known brand match)
    sld = reg.split(".", 1)[0] if "." in reg else reg
    all_parts = set(re.split(r"[.\-_0-9]+", domain))
    lure_hits = sorted(all_parts & _LURE_KEYWORDS)
    if len(lure_hits) >= 2 and not result.impersonated_brand:
        joined = ", ".join(lure_hits[:3])
        if result.is_high_risk_tld or result.is_tunnel_host or result.is_dynamic_dns or len(lure_hits) >= 3:
            result.signals.append(
                ThreatSignal(
                    severity="FAIL",
                    category="URL",
                    title="Phishing-like lure keywords in domain",
                    detail=f"Domain combines high-risk lure terms ({joined}) on '{reg}'.",
                    penalty=45,
                    cap_score=40,
                    force_verdict="HIGH RISK",
                )
            )
        else:
            result.signals.append(
                ThreatSignal(
                    severity="WARN",
                    category="URL",
                    title="Sensitive lure terms in domain",
                    detail=f"Domain contains multiple account/payment terms ({joined}).",
                    penalty=15,
                    cap_score=75,
                    force_verdict="CAUTION",
                )
            )

    # 10. URL path brand spoofing (e.g. https://evil.com/paypal.com/login or /mbank-weryfikacja)
    path_lower = parsed.path_and_query.lower()
    if path_lower and path_lower != "/" and not result.impersonated_brand:
        path_tokens = set(re.split(r"[/.\-_?=&0-9]+", path_lower))
        has_path_lure = bool(path_tokens & _LURE_KEYWORDS)
        for brand in PROTECTED_BRANDS:
            if _is_official_for_brand(reg, brand):
                continue
            official_in_path = next((od for od in brand.official_domains if od in path_lower), None)
            if official_in_path:
                result.signals.append(
                    ThreatSignal(
                        severity="FAIL",
                        category="BRAND",
                        title=f"Path mimics {brand.name}",
                        detail=f"URL path references '{official_in_path}' on unrelated domain '{reg}'.",
                        penalty=55,
                        cap_score=30,
                        force_verdict="HIGH RISK",
                    )
                )
                break
            if has_path_lure and any(tok in path_tokens for tok in brand.tokens if len(tok) >= 4):
                result.signals.append(
                    ThreatSignal(
                        severity="WARN",
                        category="BRAND",
                        title=f"Suspicious {brand.name} path lure",
                        detail=f"Path combines '{brand.name}' with auth/payment lure on '{reg}'.",
                        penalty=30,
                        cap_score=60,
                        force_verdict="CAUTION",
                    )
                )
                break

    # 11. Excessive subdomain nesting (e.g. a.b.c.d.evil.com)
    if len(labels_ascii) >= 5 and sld:
        result.signals.append(
            ThreatSignal(
                severity="WARN",
                category="URL",
                title="Deeply nested subdomain",
                detail=f"Hostname has {len(labels_ascii)} labels, a common spoofing pattern.",
                penalty=10,
            )
        )

    return result


def analyze_page_threats(
    parsed: ParsedTarget,
    http: HttpResult,
    static_threat: ThreatResult,
) -> list[ThreatSignal]:
    """Evaluate HTTP response content and redirect signals for phishing/malware indicators."""
    signals: list[ThreatSignal] = []

    # 1. Dangerous file download detected from HTTP headers
    if http.dangerous_download:
        signals.append(
            ThreatSignal(
                severity="FAIL",
                category="PAGE",
                title="Dangerous file download",
                detail=f"Endpoint serves executable/risky content ({http.dangerous_download}).",
                penalty=75,
                cap_score=20,
                force_verdict="HIGH RISK",
            )
        )

    # 2. HTTPS -> HTTP downgrade redirect
    if http.https_downgraded_to_http:
        signals.append(
            ThreatSignal(
                severity="FAIL",
                category="REDIR",
                title="HTTPS downgraded to plaintext HTTP",
                detail=f"HTTPS link redirected to insecure '{http.final_url}'.",
                penalty=60,
                cap_score=30,
                force_verdict="HIGH RISK",
            )
        )

    # 3. Cross-domain redirect
    if http.cross_domain_redirect and http.final_domain:
        signals.append(
            ThreatSignal(
                severity="WARN",
                category="REDIR",
                title="Cross-domain redirect",
                detail=f"Link redirects from '{parsed.domain}' to '{http.final_domain}'.",
                penalty=10,
                cap_score=75,
                force_verdict="CAUTION",
            )
        )

    # 4. HTML meta-refresh or JS redirect to an external domain
    for kind, target_url in (
        ("Meta-refresh", http.meta_refresh_url),
        ("JavaScript", http.js_redirect_url),
    ):
        if target_url:
            signals.append(
                ThreatSignal(
                    severity="WARN",
                    category="PAGE",
                    title=f"{kind} external redirect",
                    detail=f"Page redirects via {kind} to '{target_url}'.",
                    penalty=20,
                    cap_score=65,
                    force_verdict="CAUTION",
                )
            )

    # 5. Credential / password form checks
    if http.insecure_form_action:
        signals.append(
            ThreatSignal(
                severity="FAIL",
                category="PAGE",
                title="Password form submits over HTTP",
                detail="Login form transmits credentials over unencrypted http://.",
                penalty=65,
                cap_score=25,
                force_verdict="HIGH RISK",
            )
        )
    elif http.external_form_action:
        signals.append(
            ThreatSignal(
                severity="FAIL",
                category="PAGE",
                title="Form posts to external domain",
                detail=f"Credential/input form submits to external host '{http.external_form_action}'.",
                penalty=60,
                cap_score=30,
                force_verdict="HIGH RISK",
            )
        )
    elif http.has_password_form:
        if parsed.scheme == "http" and http.http_redirects_to_https is False:
            signals.append(
                ThreatSignal(
                    severity="FAIL",
                    category="PAGE",
                    title="Login form on plaintext HTTP",
                    detail="Password field served without HTTPS encryption.",
                    penalty=65,
                    cap_score=25,
                    force_verdict="HIGH RISK",
                )
            )
        elif (
            static_threat.is_tunnel_host
            or static_threat.is_dynamic_dns
            or static_threat.is_shared_hosting
            or static_threat.is_high_risk_tld
            or parsed.is_ip
        ):
            signals.append(
                ThreatSignal(
                    severity="FAIL",
                    category="PAGE",
                    title="Password form on high-risk host",
                    detail="Login form hosted on tunnel, shared platform, IP, or high-abuse TLD.",
                    penalty=55,
                    cap_score=30,
                    force_verdict="HIGH RISK",
                )
            )

    # 6. HTML <title> brand mismatch check
    if http.page_title:
        title_lower = http.page_title.lower()
        effective_reg = http.final_registrable_domain or parsed.registrable_domain
        for brand in PROTECTED_BRANDS:
            if _is_official_for_brand(effective_reg, brand):
                continue
            if any(marker in title_lower for marker in brand.title_markers):
                # Require either password/lure context or strong brand-login title to avoid blog false positives
                has_auth_context = (
                    http.has_password_form
                    or bool(http.credential_lure_matches)
                    or any(w in title_lower for w in ("login", "log in", "sign in", "zaloguj", "verify", "weryfikacja", "account", "konto", "serwis", "bank", "paczka", "przesyłka"))
                    or title_lower.strip() == brand.name.lower()
                )
                if has_auth_context:
                    signals.append(
                        ThreatSignal(
                            severity="FAIL",
                            category="BRAND",
                            title=f"Page claims to be {brand.name}",
                            detail=f"Title '{http.page_title[:48]}' on unrelated domain '{effective_reg}'.",
                            penalty=75,
                            cap_score=20,
                            force_verdict="HIGH RISK",
                        )
                    )
                    break

    # 7. Sensitive credential lures (seed phrase, BLIK, card CVV) on non-official/risky hosts
    if http.credential_lure_matches and (
        http.has_password_form
        or static_threat.is_high_risk_tld
        or static_threat.is_tunnel_host
        or static_threat.is_shared_hosting
        or static_threat.is_dynamic_dns
    ):
        lures = ", ".join(http.credential_lure_matches[:3])
        signals.append(
            ThreatSignal(
                severity="FAIL",
                category="PAGE",
                title="Credential/payment harvesting cues",
                detail=f"Page requests sensitive inputs ({lures}) on untrusted infrastructure.",
                penalty=55,
                cap_score=30,
                force_verdict="HIGH RISK",
            )
        )

    # 8. Hidden iframe (informational unless paired with other risk signals)
    if http.has_hidden_iframe:
        signals.append(
            ThreatSignal(
                severity="INFO",
                category="PAGE",
                title="Hidden iframe detected",
                detail="Page embeds an invisible (0x0 / display:none) iframe.",
                penalty=5,
            )
        )

    return signals
