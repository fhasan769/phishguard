"""Optional online reputation checks. Each provider runs only if its API key is set.

- Google Safe Browsing v4   : env GOOGLE_SAFE_BROWSING_KEY
- VirusTotal v3 (URL lookup): env VIRUSTOTAL_API_KEY
- URLhaus (abuse.ch)        : env URLHAUS_AUTH_KEY

Only the URLs themselves are sent to these services — never message text.
"""
from __future__ import annotations

import base64
import logging
import os

import httpx

from .models import Finding

log = logging.getLogger(__name__)
TIMEOUT = 6.0


def _safe_browsing(urls: list[str], key: str) -> list[Finding]:
    body = {
        "client": {"clientId": "phishguard", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": u} for u in urls],
        },
    }
    r = httpx.post(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}", json=body, timeout=TIMEOUT)
    r.raise_for_status()
    out = []
    for m in r.json().get("matches", []):
        out.append(Finding("reputation", "safe_browsing", 80,
                           f"Google Safe Browsing lists {m['threat']['url']} as {m['threatType'].replace('_', ' ').lower()}"))
    return out


def _virustotal(urls: list[str], key: str) -> list[Finding]:
    out = []
    with httpx.Client(timeout=TIMEOUT, headers={"x-apikey": key}) as c:
        for u in urls[:4]:  # free tier: 4 req/min
            uid = base64.urlsafe_b64encode(u.encode()).decode().strip("=")
            r = c.get(f"https://www.virustotal.com/api/v3/urls/{uid}")
            if r.status_code == 404:
                continue
            r.raise_for_status()
            stats = r.json()["data"]["attributes"]["last_analysis_stats"]
            bad = stats.get("malicious", 0) + stats.get("suspicious", 0)
            if bad >= 2:
                out.append(Finding("reputation", "virustotal", min(40 + bad * 5, 90),
                                   f"VirusTotal: {bad} engines flag {u}"))
    return out


def _urlhaus(urls: list[str], key: str) -> list[Finding]:
    out = []
    with httpx.Client(timeout=TIMEOUT, headers={"Auth-Key": key}) as c:
        for u in urls[:10]:
            r = c.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": u})
            if r.status_code != 200:
                continue
            j = r.json()
            if j.get("query_status") == "ok" and j.get("url_status") in ("online", "offline"):
                out.append(Finding("reputation", "urlhaus", 85,
                                   f"URLhaus lists {u} as a malware distribution URL ({j.get('threat', 'malware')})"))
    return out


PROVIDERS = (
    ("GOOGLE_SAFE_BROWSING_KEY", _safe_browsing),
    ("VIRUSTOTAL_API_KEY", _virustotal),
    ("URLHAUS_AUTH_KEY", _urlhaus),
)


def enabled() -> list[str]:
    return [env for env, _ in PROVIDERS if os.getenv(env)]


def check_urls(urls: list[str]) -> list[Finding]:
    if not urls:
        return []
    findings: list[Finding] = []
    for env, fn in PROVIDERS:
        key = os.getenv(env)
        if not key:
            continue
        try:
            findings.extend(fn(urls, key))
        except Exception as e:  # never let a provider outage break scanning
            log.warning("reputation provider %s failed: %s", env, e)
    return findings
