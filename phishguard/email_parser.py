"""Parse raw RFC-822 e-mail and inspect headers, links and attachments."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser

from .models import Finding
from .urls import BRAND_DOMAINS, registrable_domain

FREE_MAIL = {
    "gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "aol.com", "icloud.com", "proton.me", "protonmail.com", "gmx.com", "mail.com",
    "yandex.com", "yandex.ru", "zoho.com",
}

RISKY_ATTACHMENTS = {
    "exe", "scr", "pif", "com", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "hta", "ps1",
    "jar", "lnk", "iso", "img", "vhd", "msi", "apk", "dll", "cpl", "reg", "chm", "one",
}
MACRO_ATTACHMENTS = {"docm", "xlsm", "pptm", "dotm", "xlam", "xls", "doc"}
ARCHIVE_ATTACHMENTS = {"zip", "rar", "7z", "gz", "tar", "ace", "cab"}
HTML_ATTACHMENTS = {"html", "htm", "shtml", "svg", "xhtml"}


class _LinkCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self.text: list[str] = []
        self._href: str | None = None
        self._buf: list[str] = []
        self.forms = 0
        self.password_inputs = 0
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "style"):
            self._skip += 1
        if tag == "a" and a.get("href"):
            self._href, self._buf = a["href"], []
        if tag == "form":
            self.forms += 1
        if tag == "input" and (a.get("type") or "").lower() == "password":
            self.password_inputs += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._buf).strip()))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._href is not None:
            self._buf.append(data)


@dataclass
class ParsedEmail:
    sender: str
    sender_name: str
    sender_domain: str
    subject: str
    text: str
    links: list[tuple[str, str]] = field(default_factory=list)   # (href, display text)
    attachments: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


def _f(code: str, weight: int, msg: str, cat: str = "sender") -> Finding:
    return Finding(cat, code, weight, msg)


def parse_email(raw: bytes | str) -> ParsedEmail:
    if isinstance(raw, str):
        raw = raw.encode("utf-8", "replace")
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)  # type: ignore[assignment]

    name, addr = parseaddr(str(msg.get("From", "")))
    addr = addr.lower()
    from_domain = addr.rsplit("@", 1)[-1] if "@" in addr else ""
    subject = str(msg.get("Subject", "") or "")

    texts: list[str] = []
    links: list[tuple[str, str]] = []
    attachments: list[str] = []
    findings: list[Finding] = []
    html_forms = html_pw = 0

    for part in msg.walk():
        if part.is_multipart():
            continue
        fname = part.get_filename()
        ctype = part.get_content_type()
        disp = part.get_content_disposition()
        if fname or disp == "attachment":
            attachments.append(fname or f"(unnamed {ctype})")
            continue
        try:
            payload = part.get_content()
        except Exception:
            payload = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        if not isinstance(payload, str):
            continue
        if ctype == "text/html":
            col = _LinkCollector()
            try:
                col.feed(payload)
            except Exception:
                pass
            links.extend(col.links)
            texts.append(" ".join(" ".join(col.text).split()))
            html_forms += col.forms
            html_pw += col.password_inputs
        elif ctype == "text/plain":
            texts.append(payload)

    # Prefer plain text if present, else HTML-derived text
    body = "\n".join(t for t in texts if t).strip()

    # ---------------- header checks ----------------
    auth = " ".join(str(v) for v in (msg.get_all("Authentication-Results") or []))
    auth += " " + " ".join(str(v) for v in (msg.get_all("ARC-Authentication-Results") or []))
    auth = auth.lower()
    for mech, weight in (("spf", 15), ("dkim", 15), ("dmarc", 30)):
        m = re.search(rf"\b{mech}=(fail|softfail|permerror|none)\b", auth)
        if m:
            w = weight if m.group(1) != "none" else weight // 3
            findings.append(_f(f"{mech}_{m.group(1)}", w, f"{mech.upper()} check: {m.group(1)} — sender may be forged"))
    rspf = str(msg.get("Received-SPF", "")).lower()
    if rspf.startswith(("fail", "softfail")) and "spf=" not in auth:
        findings.append(_f("spf_fail", 15, "Received-SPF reports failure — sender may be forged"))

    reply_to = parseaddr(str(msg.get("Reply-To", "")))[1].lower()
    if reply_to and "@" in reply_to and from_domain:
        rdom = reply_to.rsplit("@", 1)[-1]
        if registrable_domain(rdom) != registrable_domain(from_domain):
            findings.append(_f("reply_to_mismatch", 20,
                               f"replies go to '{reply_to}', not the sender's domain '{from_domain}'"))

    rpath = parseaddr(str(msg.get("Return-Path", "")))[1].lower()
    if rpath and "@" in rpath and from_domain:
        if registrable_domain(rpath.rsplit("@", 1)[-1]) != registrable_domain(from_domain):
            findings.append(_f("return_path_mismatch", 8,
                               f"bounce address domain differs ({rpath})"))

    # display name tricks
    lname = (name or "").lower()
    embedded = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", lname)
    if embedded and registrable_domain(embedded.group(1)) != registrable_domain(from_domain):
        findings.append(_f("display_name_spoof", 35,
                           f"display name shows address '{embedded.group(0)}' but real sender is '{addr}'"))
    for brand, legit in BRAND_DOMAINS.items():
        compact = re.sub(r"[^a-z0-9]", "", lname)
        if re.search(rf"\b{brand}\b", lname) or (len(brand) >= 6 and brand in compact):
            if registrable_domain(from_domain) not in legit:
                sev = 40 if from_domain in FREE_MAIL else 30
                findings.append(_f("brand_display_name", sev,
                                   f"name says '{name}' but e-mail comes from '{from_domain}', not {brand}"))
            break
    if from_domain in FREE_MAIL and re.search(
            r"\b(bank|support|security|billing|team|service|department|admin|helpdesk|hr|payroll|ceo)\b", lname):
        findings.append(_f("freemail_org", 20, f"claims to be an organisation but uses free webmail ({from_domain})"))

    # ---------------- attachments ----------------
    for a in attachments:
        lower = a.lower()
        exts = lower.split(".")[1:]
        ext = exts[-1] if exts else ""
        if len(exts) >= 2 and exts[-2] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"} and ext in RISKY_ATTACHMENTS | ARCHIVE_ATTACHMENTS | HTML_ATTACHMENTS:
            findings.append(_f("double_extension", 50, f"'{a}' hides its real type with a double extension", "attachment"))
        elif ext in RISKY_ATTACHMENTS:
            findings.append(_f("executable_attachment", 50, f"'{a}' is an executable/script file", "attachment"))
        elif ext in HTML_ATTACHMENTS:
            findings.append(_f("html_attachment", 35, f"'{a}' is an HTML/SVG file — often a fake login page", "attachment"))
        elif ext in MACRO_ATTACHMENTS:
            findings.append(_f("macro_attachment", 25, f"'{a}' may contain macros", "attachment"))
        elif ext in ARCHIVE_ATTACHMENTS:
            findings.append(_f("archive_attachment", 12, f"'{a}' is an archive — contents can't be inspected", "attachment"))
        if "‮" in a:
            findings.append(_f("rtlo_filename", 50, f"'{a}' uses a right-to-left override to disguise its extension", "attachment"))

    if html_pw or html_forms:
        findings.append(_f("embedded_form", 40, "e-mail contains an embedded form / password field", "attachment"))

    return ParsedEmail(addr, name or "", from_domain, subject, body, links, attachments, findings)
