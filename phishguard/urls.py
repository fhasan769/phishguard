"""URL extraction and offline risk analysis."""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import urlsplit, unquote

from .models import Finding

# --------------------------------------------------------------------------- #
# Reference data
# --------------------------------------------------------------------------- #

# Brands most often impersonated, mapped to their legitimate registrable domains.
BRAND_DOMAINS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypal.me"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com"},
    "office365": {"office.com", "microsoft.com"},
    "outlook": {"outlook.com", "live.com", "microsoft.com"},
    "apple": {"apple.com", "icloud.com"},
    "icloud": {"icloud.com", "apple.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.de", "amazon.ae", "amazon.in", "amazon.sa"},
    "google": {"google.com", "gmail.com", "youtube.com", "goo.gl"},
    "gmail": {"gmail.com", "google.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com", "meta.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net", "wa.me"},
    "linkedin": {"linkedin.com", "lnkd.in"},
    "dhl": {"dhl.com", "dhl.de"},
    "fedex": {"fedex.com"},
    "ups": {"ups.com"},
    "usps": {"usps.com"},
    "aramex": {"aramex.com"},
    "dropbox": {"dropbox.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "adobe": {"adobe.com"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "metamask": {"metamask.io"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "hsbc": {"hsbc.com", "hsbc.co.uk", "hsbc.ae"},
    "emiratesnbd": {"emiratesnbd.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "irs": {"irs.gov"},
    "hmrc": {"gov.uk"},
}
LEGIT_DOMAINS = {d for ds in BRAND_DOMAINS.values() for d in ds}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rebrand.ly", "shorturl.at", "rb.gy", "tiny.cc", "t.ly", "s.id", "v.gd", "bl.ink",
    "short.io", "lnkd.in", "qrco.de", "shorturl.asia", "u.to", "clck.ru", "urlz.fr",
}

# TLDs with consistently high abuse rates in public phishing feeds.
RISKY_TLDS = {
    "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "country", "work",
    "support", "rest", "fit", "cam", "icu", "buzz", "monster", "cyou", "sbs", "lol", "quest",
    "live", "shop", "online", "site", "website", "space", "info", "loan", "win", "bid",
}

# Free hosting / site builders frequently used for throwaway phishing pages.
ABUSED_HOSTING = {
    "000webhostapp.com", "weebly.com", "wixsite.com", "firebaseapp.com", "web.app",
    "pages.dev", "workers.dev", "netlify.app", "vercel.app", "glitch.me", "repl.co",
    "github.io", "blogspot.com", "sites.google.com", "ngrok.io", "ngrok-free.app",
    "duckdns.org", "trycloudflare.com", "herokuapp.com", "azurewebsites.net",
    "r2.dev", "ipfs.io", "dweb.link", "forms.gle", "typeform.com", "jotform.com",
}

PHISHY_PATH_WORDS = {
    "login", "signin", "sign-in", "verify", "verification", "secure", "account", "update",
    "confirm", "wallet", "unlock", "suspend", "billing", "invoice", "password", "webscr",
    "auth", "recover", "kyc", "claim", "reward", "bonus", "gift", "airdrop", "validate",
}

DANGEROUS_DOWNLOAD_EXT = {
    "apk", "exe", "scr", "msi", "bat", "cmd", "ps1", "vbs", "js", "jar", "lnk", "iso",
    "img", "hta", "dmg", "pkg", "xapk", "appx",
}

TWO_LEVEL_SUFFIXES = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "co.nz", "co.in", "co.za",
    "com.br", "com.mx", "com.pk", "com.sa", "com.tr", "co.jp", "com.cn", "com.sg",
    "co.ae", "gov.ae", "ae.org", "com.eg", "com.ng", "co.ke",
}

HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
                             "8": "b", "@": "a", "$": "s", "|": "l"})

# --------------------------------------------------------------------------- #
# Extraction
# --------------------------------------------------------------------------- #

_TLD_PART = r"(?:[a-z]{2,24}|xn--[a-z0-9-]{2,30})"
URL_RE = re.compile(
    r"""(?ix)
    \b(
        (?:https?|hxxps?|ftp)://[^\s<>"'`)\]]+          # explicit scheme
      | www\.[^\s<>"'`)\]]+                            # www.
      | (?:[a-z0-9¡-￿-]+\.)+""" + _TLD_PART + r"""(?::\d{2,5})?/[^\s<>"'`)\]]*   # bare domain with path
      | (?:[a-z0-9¡-￿-]+\.)+(?:com|net|org|io|co|me|ly|gl|xyz|top|info|app|link|site|online|live|shop|click|ru|cn|tk|ml|ga|cf|gq|pk|ae|uk|in)\b  # bare domain
    )""")

_TRAILING = ".,;:!?'\")]}>"


def extract_urls(text: str) -> list[str]:
    """Return unique URLs found in free text (keeps order)."""
    if not text:
        return []
    # Undo common "defanging": hxxp, [.] , (dot)
    clean = (text.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".")
             .replace("(dot)", "."))
    seen: dict[str, None] = {}
    for m in URL_RE.finditer(clean):
        url = m.group(1).rstrip(_TRAILING)
        # skip e-mail addresses picked up as bare domains
        start = m.start(1)
        if start > 0 and clean[start - 1] == "@":
            continue
        if len(url) < 4:
            continue
        seen.setdefault(url, None)
    return list(seen)


def normalize(url: str) -> str:
    url = url.strip()
    url = re.sub(r"(?i)^hxxp", "http", url)
    if not re.match(r"(?i)^[a-z][a-z0-9+.-]*:", url):
        url = "http://" + url
    return url


def registrable_domain(host: str) -> str:
    host = host.lower().strip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if ".".join(parts[-2:]) in TWO_LEVEL_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _levenshtein(a: str, b: str, limit: int = 3) -> int:
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _decode_idna(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna")
    except Exception:
        return host


def _scripts(s: str) -> set[str]:
    out = set()
    for ch in s:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            out.add(name.split(" ")[0] if name else "UNKNOWN")
    return out


# --------------------------------------------------------------------------- #
# Analysis
# --------------------------------------------------------------------------- #

@dataclass
class UrlReport:
    url: str
    host: str
    domain: str
    score: int = 0
    findings: list[Finding] = field(default_factory=list)

    def add(self, code: str, weight: int, message: str) -> None:
        self.findings.append(Finding("link", code, weight, f"{self.host or self.url}: {message}"))
        self.score += weight

    def to_dict(self) -> dict:
        return {"url": self.url, "host": self.host, "domain": self.domain,
                "score": min(self.score, 100), "findings": [f.to_dict() for f in self.findings]}


def analyze_url(raw: str, display_text: str | None = None) -> UrlReport:
    url = normalize(raw)
    try:
        parts = urlsplit(url)
    except ValueError:
        rep = UrlReport(raw, "", "")
        rep.add("malformed", 15, "malformed URL")
        return rep

    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    rep = UrlReport(raw, host, registrable_domain(host) if host else "")

    if scheme in {"javascript", "data", "vbscript", "file"}:
        rep.add("dangerous_scheme", 60, f"uses dangerous '{scheme}:' scheme")
        return rep
    if not host:
        return rep

    path = unquote(parts.path or "")
    full_lower = unquote(url).lower()
    domain = rep.domain
    is_legit = domain in LEGIT_DOMAINS

    # --- host form ---------------------------------------------------------
    try:
        ipaddress.ip_address(host.strip("[]"))
        rep.add("ip_host", 35, "link points to a raw IP address instead of a domain")
    except ValueError:
        pass

    if parts.username or "@" in (parts.netloc or ""):
        rep.add("userinfo", 40, "contains '@' — the real destination is the part after the @")

    if parts.port and parts.port not in (80, 443):
        rep.add("odd_port", 15, f"uses non-standard port {parts.port}")

    if scheme == "http" and raw.lower().startswith("http://"):
        rep.add("no_tls", 8, "not encrypted (http, not https)")

    # --- IDN / homograph -----------------------------------------------------
    decoded = _decode_idna(host)
    if "xn--" in host or any(ord(c) > 127 for c in host):
        scripts = _scripts(decoded.replace(".", ""))
        if len(scripts) > 1 or any(ord(c) > 127 for c in decoded):
            rep.add("homograph", 45, f"internationalised domain '{decoded}' can imitate a familiar name")

    # --- shorteners / hosting -----------------------------------------------
    if host in URL_SHORTENERS or domain in URL_SHORTENERS:
        rep.add("shortener", 20, "URL shortener hides the real destination")
    for h in ABUSED_HOSTING:
        if host == h or host.endswith("." + h):
            rep.add("free_hosting", 18, f"hosted on free/throwaway platform ({h})")
            break

    # --- TLD ---------------------------------------------------------------
    tld = host.rsplit(".", 1)[-1]
    if tld in RISKY_TLDS:
        rep.add("risky_tld", 15, f"'.{tld}' domains are heavily abused for phishing")

    # --- brand impersonation -------------------------------------------------
    if not is_legit:
        sld = domain.split(".")[0]
        skeleton = sld.translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")
        host_tokens = re.split(r"[.\-_]", host.translate(HOMOGLYPHS))
        flagged = False
        for brand, legit in BRAND_DOMAINS.items():
            if len(brand) < 4 and brand not in host_tokens:
                continue
            if brand in host_tokens or (len(brand) >= 5 and brand in host.translate(HOMOGLYPHS)):
                rep.add("brand_in_host", 45,
                        f"mentions '{brand}' but is not an official {brand} domain ({', '.join(sorted(legit))})")
                flagged = True
                break
            if len(brand) >= 5 and 0 < _levenshtein(skeleton, brand, 2) <= (1 if len(brand) < 7 else 2):
                rep.add("typosquat", 50, f"'{domain}' looks like a misspelling of {brand}")
                flagged = True
                break
            if skeleton == brand and sld != brand:
                rep.add("typosquat", 50, f"'{domain}' swaps look-alike characters to imitate {brand}")
                flagged = True
                break
        if not flagged:
            for brand in BRAND_DOMAINS:
                if len(brand) >= 5 and re.search(rf"(?<![a-z]){brand}(?![a-z])", path.lower()):
                    rep.add("brand_in_path", 20, f"path references '{brand}' on an unrelated domain")
                    break

    # --- structure -------------------------------------------------------------
    labels = host.split(".")
    if len(labels) >= 5:
        rep.add("deep_subdomain", 15, f"unusually many subdomains ({len(labels)} levels)")
    if domain.count("-") >= 2:
        rep.add("hyphenated", 10, "registrable domain has multiple hyphens")
    if len(url) > 120:
        rep.add("long_url", 6, "very long URL (often used to hide the real domain)")

    words = {w for w in PHISHY_PATH_WORDS if w in full_lower}
    if words and not is_legit:
        rep.add("phishy_words", min(8 * len(words), 24),
                f"contains credential-bait words: {', '.join(sorted(words))}")

    ext = path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else ""
    if ext in DANGEROUS_DOWNLOAD_EXT:
        rep.add("dangerous_download", 45, f"downloads an executable/installer file (.{ext})")

    if re.search(r"(?i)(redirect|url|next|goto|target|dest)=https?", url):
        rep.add("open_redirect", 15, "embeds a second URL (redirect chain)")

    # --- displayed text vs real target (HTML e-mail) -----------------------------
    if display_text:
        shown = extract_urls(display_text)
        if shown:
            shown_host = (urlsplit(normalize(shown[0])).hostname or "").lower()
            if shown_host and registrable_domain(shown_host) != domain:
                rep.add("text_href_mismatch", 50,
                        f"link text shows '{shown_host}' but actually goes to '{host}'")

    return rep
