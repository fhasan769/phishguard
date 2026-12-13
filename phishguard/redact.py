"""Local privacy masking for anything sent to Claude.

Runs entirely on your server. Personal and internal data is replaced with
placeholders such as [EMAIL_1] or [PHONE_1 +44]; the mapping back to real values
never leaves the process, and Claude's answer is translated back before display.

What is masked
* e-mail addresses: the user part always; the domain only if it is internal
  (an attacker's look-alike domain is evidence, so external domains are kept)
* phone numbers (country code kept), card numbers (Luhn-checked), IBANs,
  long account/reference numbers, one-time codes and PINs, password values
* private/internal IP addresses and internal host names (public attacker IPs kept)
* people's names in greetings and sign-offs, and the sender's display name
  (unless it claims a brand - that's an impersonation signal)
* URL query strings and token-like path segments (they often carry the
  victim's e-mail or a session token); the host and plain path are kept
* any terms you list in PRIVACY_TERMS (company name, project names, staff names)

Configuration
  PRIVACY_INTERNAL_DOMAINS  comma list, e.g.  acme.com,acme.local,corp.acme.net
  PRIVACY_TERMS             comma list of extra words/phrases to always mask
"""
from __future__ import annotations

import ipaddress
import os
import re
from collections import Counter
from urllib.parse import urlsplit, urlunsplit

from .urls import BRAND_DOMAINS, URL_RE, registrable_domain

_EMAIL = re.compile(r"\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b")
_CARD = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_PHONE = re.compile(r"(?<![\w+])(\+\d{1,3})?[\s.-]?\(?\d{2,4}\)?(?:[\s.-]?\d{2,4}){2,4}(?!\w)")
_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_LONG_NUM = re.compile(r"(?<![\w£$€¥₹.,])\d{6,}(?![\w%])")
_CODE_CTX = re.compile(r"(?i)\b(code|otp|pin|passcode|password|pwd|cvv|cvc)\b(\s*(?:is|:|=|-)?\s*)([A-Za-z0-9!@#$%^&*._-]{3,32})")
_GREETING = re.compile(r"(?im)^\s*(hi|hello|hey|dear|good (?:morning|afternoon|evening))[ ,]+((?:[A-Z][a-z'-]+)(?: [A-Z][a-z'-]+){0,2})\b")
_SIGNOFF = re.compile(r"(?i)\b(thanks|thank you|regards|best|cheers|sincerely|kind regards|best regards)\b([,!.]?\s*\n?\s*)([A-Z][a-z'-]+(?: [A-Z][a-z'-]+){0,2})\s*$")
_TOKENISH = re.compile(r"^(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9_-]{16,}$|^[A-Fa-f0-9]{20,}$")
_GENERIC_WORDS = {"customer", "user", "client", "member", "sir", "madam", "team", "all", "there", "friend",
                  "valued", "account", "holder", "beneficiary", "everyone"}


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for d in reversed(digits):
        n = int(d)
        if alt:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
        alt = not alt
    return total % 10 == 0


def _csv_env(name: str) -> list[str]:
    return [x.strip() for x in os.getenv(name, "").split(",") if x.strip()]


class Redactor:
    """One instance per scan, so placeholder numbers are consistent across the
    body, subject, sender, findings and links of the same message."""

    def __init__(self, internal_domains: list[str] | None = None, terms: list[str] | None = None) -> None:
        self.internal = {d.lower().lstrip("@.") for d in (internal_domains if internal_domains is not None
                                                          else _csv_env("PRIVACY_INTERNAL_DOMAINS"))}
        self.terms = sorted(terms if terms is not None else _csv_env("PRIVACY_TERMS"), key=len, reverse=True)
        self.mapping: dict[str, str] = {}      # placeholder -> original
        self._rev: dict[tuple[str, str], str] = {}
        self.counts: Counter = Counter()

    # ------------------------------------------------------------------ helpers
    def _ph(self, kind: str, original: str, suffix: str = "") -> str:
        key = (kind, original.lower())
        if key not in self._rev:
            self.counts[kind] += 1
            ph = f"[{kind}_{self.counts[kind]}{(' ' + suffix) if suffix else ''}]"
            self._rev[key] = ph
            self.mapping[ph] = original
        return self._rev[key]

    def is_internal(self, host: str) -> bool:
        host = host.lower().strip(".")
        return any(host == d or host.endswith("." + d) for d in self.internal)

    # ------------------------------------------------------------------ pieces
    def email(self, user: str, domain: str) -> str:
        if self.is_internal(domain):
            return self._ph("EMAIL", f"{user}@{domain}") + "@" + self._ph("INTERNAL_DOMAIN", registrable_domain(domain))
        return self._ph("EMAIL_USER", f"{user}@{domain}") + "@" + domain

    def url(self, raw: str) -> str:
        try:
            p = urlsplit(raw if "://" in raw else "http://" + raw)
        except ValueError:
            return self._ph("URL", raw)
        host = p.hostname or ""
        if self.is_internal(host):
            return self._ph("INTERNAL_URL", raw)
        try:
            if ipaddress.ip_address(host).is_private:
                return self._ph("INTERNAL_URL", raw)
        except ValueError:
            pass
        segs = [self._ph("TOKEN", s) if _TOKENISH.match(s) or "@" in s else s for s in p.path.split("/")]
        query = self._ph("QUERY", p.query) if p.query else ""
        fragment = self._ph("FRAGMENT", p.fragment) if p.fragment else ""
        netloc = p.netloc
        if "@" in netloc:                                 # embedded credentials / victim address
            userinfo, hostpart = netloc.rsplit("@", 1)
            netloc = self._ph("USERINFO", userinfo) + "@" + hostpart
        out = urlunsplit((p.scheme, netloc, "/".join(segs), query, fragment))
        return out if "://" in raw else out.split("://", 1)[1]

    def sender_name(self, name: str) -> str:
        low = re.sub(r"[^a-z0-9 ]", "", name.lower())
        if not name.strip() or any(b in low.replace(" ", "") for b in BRAND_DOMAINS if len(b) >= 4):
            return name                      # "PayPal Security" is evidence, not personal data
        return self._ph("SENDER_NAME", name)

    def sender(self, s: str) -> str:
        """'Jane Doe <jane@x.com>', 'Mum +447700900123', '+15550001' or 'BANK'."""
        if not s:
            return s
        m = re.match(r"^\s*(.*?)\s*<([^>]+)>\s*$", s)
        if m:
            name = self.sender_name(m.group(1)) if m.group(1) else ""
            return f"{name} <{self.text(m.group(2))}>".strip()
        m = re.match(r"^\s*(.*?)\s*(\+?\d[\d\s().-]{6,})\s*$", s)
        if m:
            name = self.sender_name(m.group(1)) if m.group(1) else ""
            return f"{name} {self.text(m.group(2))}".strip()
        return self.sender_name(s) if " " in s.strip() else s   # short SMS IDs like 'BANK' are evidence

    # ------------------------------------------------------------------ text
    def text(self, s: str) -> str:
        if not s:
            return s
        for t in self.terms:
            s = re.sub(re.escape(t), lambda m: self._ph("TERM", m.group(0)), s, flags=re.I)

        # URLs first, so their parts aren't half-masked by the rules below
        s = URL_RE.sub(lambda m: self.url(m.group(1)) if "@" not in s[max(0, m.start() - 1):m.start()] else m.group(0), s)
        s = _EMAIL.sub(lambda m: self.email(m.group(1), m.group(2)), s)
        def secret(m):
            val = m.group(3).rstrip(".")
            return m.group(1) + m.group(2) + self._ph("SECRET", val) + m.group(3)[len(val):]
        s = _CODE_CTX.sub(secret, s)
        s = _IBAN.sub(lambda m: self._ph("IBAN", m.group(0)), s)

        def card(m):
            digits = re.sub(r"\D", "", m.group(0))
            return self._ph("CARD", m.group(0)) if 13 <= len(digits) <= 19 and _luhn(digits) else m.group(0)
        s = _CARD.sub(card, s)

        def ip(m):
            try:
                a = ipaddress.ip_address(m.group(0))
            except ValueError:
                return m.group(0)
            return self._ph("INTERNAL_IP", m.group(0)) if (a.is_private or a.is_loopback) else m.group(0)
        s = _IP.sub(ip, s)

        def phone(m):
            raw = m.group(0).strip()
            digits = re.sub(r"\D", "", raw)
            if not 8 <= len(digits) <= 15 or re.fullmatch(r"[\d.]+", raw) and raw.count(".") >= 2:
                return m.group(0)                          # dotted quads are IPs, handled above
            if re.fullmatch(r"\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}", raw):
                return m.group(0)                          # a date, not a phone number
            if raw.isdigit() and not m.group(1):
                return m.group(0)                          # a bare digit run is a reference number
            if "." in raw and re.search(r"\d\.\d+\.\d", m.string[m.start():m.end() + 4]):
                return m.group(0)
            lead = m.group(0)[: len(m.group(0)) - len(m.group(0).lstrip())]
            return lead + self._ph("PHONE", raw, m.group(1) or "")
        s = _PHONE.sub(phone, s)
        s = _LONG_NUM.sub(lambda m: self._ph("NUMBER", m.group(0)), s)

        for host in sorted(self.internal, key=len, reverse=True):
            s = re.sub(rf"(?<![\w.-])(?:[\w-]+\.)*{re.escape(host)}(?![\w-])", lambda m: self._ph("INTERNAL_HOST", m.group(0)), s, flags=re.I)

        def greet(m):
            name = m.group(2)
            if name.split()[0].lower() in _GENERIC_WORDS:
                return m.group(0)
            return m.group(0).replace(name, self._ph("NAME", name), 1)
        s = _GREETING.sub(greet, s)
        s = _SIGNOFF.sub(lambda m: m.group(1) + m.group(2) + self._ph("NAME", m.group(3))
                         if m.group(3).split()[0].lower() not in _GENERIC_WORDS else m.group(0), s)

        # names already learned (greeting, sign-off, sender) wherever else they appear
        for ph, orig in list(self.mapping.items()):
            if ph.startswith(("[NAME_", "[SENDER_NAME_")) and len(orig) >= 3:
                s = re.sub(rf"(?<!\w){re.escape(orig)}(?!\w)", ph, s)
        return s

    def restore(self, s: str) -> str:
        """Put real values back into Claude's answer for display on your side."""
        for ph in sorted(self.mapping, key=len, reverse=True):
            s = s.replace(ph, self.mapping[ph])
        return s

    def summary(self) -> dict[str, int]:
        return dict(self.counts)
