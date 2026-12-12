"""Main entry point: scan a message from any channel and produce a verdict."""
from __future__ import annotations

from . import ai_review
from .email_parser import parse_email
from .language import analyze_text
from .models import Finding, ScanResult
from .reputation import check_urls
from .urls import analyze_url, extract_urls, normalize

SUSPICIOUS_AT = 25
DANGEROUS_AT = 55

ADVICE = {
    "credentials": "Never enter passwords or codes from a link in a message. Open the official app or type the website address yourself.",
    "code_share": "Never share a verification/OTP code with anyone — not even friends or 'support'. That code gives them your account.",
    "money": "Verify any payment request by calling the person on a number you already know, not one in the message.",
    "new_number": "Call the old number or ask a personal question only the real person would know before helping.",
    "remote_access": "Do not install remote-control apps or APKs at someone's request. Banks and support never ask for this.",
    "link": "Don't open the link. If you're unsure, go to the official site directly.",
    "attachment": "Don't open the attachment. Ask the sender through another channel whether they really sent it.",
    "sender": "The sender identity looks forged. Don't reply; report it as phishing.",
    "prize": "Unexpected prizes and refunds that require a fee or your details are scams.",
    "ai": "Claude's review found signs of deception: verify the sender through a channel you already trust before acting.",
    "job_scam": "Legitimate employers don't recruit via random WhatsApp messages or pay you for 'tasks' after a deposit.",
}


def _verdict(score: int) -> str:
    if score >= DANGEROUS_AT:
        return "dangerous"
    if score >= SUSPICIOUS_AT:
        return "suspicious"
    return "safe"


def _combine(findings: list[Finding], link_scores: list[int]) -> int:
    """Language/sender findings add up; links contribute their worst score
    (one very bad link matters more than five mildly odd ones)."""
    non_link = sum(f.weight for f in findings if f.category != "link")
    worst_link = max(link_scores, default=0)
    extra_links = sum(sorted(link_scores)[:-1]) // 4 if len(link_scores) > 1 else 0
    score = non_link + worst_link + extra_links

    codes = {f.code for f in findings}
    # Combination boosts: manipulation + a way to act on it
    if link_scores and codes & {"credentials", "threat", "urgency", "prize", "money"}:
        score += 10
    if {"urgency", "threat"} <= codes and "credentials" in codes:
        score += 10
    if "new_number" in codes and codes & {"money", "code_share"}:
        score += 20
    return min(score, 100)


def _finish(result: ScanResult, findings: list[Finding], link_reports: list, tactics: list[str],
            online: bool, body: str = "", attachments: list[str] | None = None,
            ai: bool | None = None) -> ScanResult:
    urls_for_rep = [normalize(r.url) for r in link_reports]
    if online and urls_for_rep:
        rep = check_urls(urls_for_rep)
        findings.extend(rep)
        if rep:
            tactics.append("Known malicious link")

    for r in link_reports:
        findings.extend(r.findings)
    link_scores = [min(r.score, 100) for r in link_reports]

    result.findings = sorted(findings, key=lambda f: -f.weight)
    result.links = [r.to_dict() for r in link_reports]
    result.tactics = list(dict.fromkeys(tactics))
    result.score = _combine(findings, link_scores)
    if any(f.category == "reputation" for f in findings):
        result.score = max(result.score, 90)

    if ai_review.should_review(result.score, body, ai):
        opinion = ai_review.review(result.channel, result.sender, result.subject, body,
                                   result.findings, result.links, attachments)
        result.ai_review = opinion
        result.score, extra = ai_review.merge(result.score, opinion)
        if extra:
            findings.append(extra)
            result.findings.insert(0, extra)
            result.tactics.extend(t for t in opinion.get("tactics", []) if t not in result.tactics)
    result.verdict = _verdict(result.score)

    advice: list[str] = []
    codes = {f.code for f in findings} | {f.category for f in findings}
    if result.verdict != "safe":
        for key, text in ADVICE.items():
            if key in codes and text not in advice:
                advice.append(text)
        if not advice:
            advice.append("Treat this message with caution and verify through an official channel.")
    result.advice = advice
    return result


def scan_text(text: str, channel: str = "manual", sender: str = "", subject: str = "",
              online: bool = True, ai: bool | None = None) -> ScanResult:
    """ai: None = follow AI_REVIEW setting, True = always ask Claude, False = never."""
    full = f"{subject}\n{text}" if subject else text
    findings, tactics = analyze_text(full)
    link_reports = [analyze_url(u) for u in extract_urls(full)[:25]]
    if any(r.score >= 30 for r in link_reports):
        tactics.append("Malicious / deceptive link")

    # Channel-specific sender checks
    if channel in ("whatsapp", "sms") and sender:
        if channel == "sms" and sender.isalpha() and len(sender) <= 11 and any(
                f.code in ("credentials", "money", "threat") for f in findings):
            findings.append(Finding("sender", "alpha_sender", 5,
                                    f"alphanumeric sender ID '{sender}' can be spoofed easily"))

    res = ScanResult(channel=channel, sender=sender, subject=subject, preview=text[:280])
    return _finish(res, findings, link_reports, tactics, online, body=text, ai=ai)


def scan_email(raw: bytes | str, online: bool = True, ai: bool | None = None) -> ScanResult:
    """Scan a full raw e-mail (RFC 822 / .eml)."""
    pe = parse_email(raw)
    full = f"{pe.subject}\n{pe.text}"
    findings, tactics = analyze_text(full)
    findings.extend(pe.findings)
    if any(f.category == "sender" and f.weight >= 20 for f in pe.findings):
        tactics.append("Sender spoofing")
    if any(f.category == "attachment" and f.weight >= 25 for f in pe.findings):
        tactics.append("Malicious attachment")

    link_reports = []
    seen = set()
    for href, shown in pe.links[:40]:
        if href.lower().startswith(("mailto:", "tel:", "#", "cid:")):
            continue
        if href in seen:
            continue
        seen.add(href)
        link_reports.append(analyze_url(href, display_text=shown))
    for u in extract_urls(pe.text):
        if u not in seen and normalize(u) not in {normalize(s) for s in seen}:
            seen.add(u)
            link_reports.append(analyze_url(u))
    if any(r.score >= 30 for r in link_reports):
        tactics.append("Malicious / deceptive link")

    sender = f"{pe.sender_name} <{pe.sender}>" if pe.sender_name else pe.sender
    res = ScanResult(channel="email", sender=sender, subject=pe.subject, preview=pe.text[:280])
    return _finish(res, findings, link_reports, tactics, online, body=pe.text,
                   attachments=pe.attachments, ai=ai)
