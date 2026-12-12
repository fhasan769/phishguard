"""Social-engineering language detection.

Each rule maps to a manipulation *tactic* (urgency, authority, greed, fear...).
Weights are tuned so that one weak signal alone stays "safe", while the
combinations typical of scams quickly reach "suspicious"/"dangerous".
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Finding


@dataclass(frozen=True)
class Rule:
    code: str
    tactic: str
    weight: int
    description: str
    patterns: tuple[str, ...]


RULES: tuple[Rule, ...] = (
    Rule("urgency", "Urgency / pressure", 12,
         "pressures you to act fast",
         (r"\burgent(ly)?\b", r"\bimmediate(ly)?\b", r"\bact now\b", r"\bright away\b", r"\basap\b",
          r"\bwithin (24|48|12|2|1) ?(hours?|hrs?|h)\b", r"\b(today|tonight) only\b", r"\bfinal (notice|warning|reminder)\b",
          r"\blast (chance|warning)\b", r"\bexpires? (today|soon|in)\b", r"\bdeadline\b", r"\btime[- ]sensitive\b",
          r"\bbefore it'?s too late\b")),
    Rule("threat", "Fear / threats", 18,
         "threatens a penalty, suspension or legal action",
         (r"\b(account|card|service|number|access).{0,30}\b(suspend|block|lock|disabl|terminat|clos|deactivat)\w*",
          r"\b(suspend|block|lock|disabl|terminat|deactivat)\w*.{0,30}\b(account|card|service|number|access)\b",
          r"\blegal action\b", r"\barrest warrant\b", r"\bpolice\b.{0,40}\b(case|complaint|arrest)", r"\blawsuit\b",
          r"\bunusual (sign[- ]?in|login|activity)\b", r"\bsuspicious (activity|login|transaction)\b",
          r"\bunauthori[sz]ed (access|transaction|login)\b", r"\bpenalt(y|ies)\b", r"\bfined?\b")),
    Rule("credentials", "Credential harvesting", 30,
         "asks for passwords, codes or login details",
         (r"\b(verify|confirm|update|validate|re-?enter|provide|submit|enter)\b.{0,25}\b(account|identity|password|details|information|login|credentials|pin|otp|card)\b",
          r"\b(send|share|give|reply with|provide|enter|type)\b.{0,20}\b(password|passcode|pin|otp|one[- ]time (code|password)|cvv|cvc|card number)\b",
          r"\blog ?in (details|credentials|info)\b", r"\bsign in to (avoid|prevent|restore|keep)\b",
          r"\b(social security|ssn|national id|emirates id|cnic|passport) (number|no|copy)\b",
          r"\b(card|bank|account) (number|details)\b")),
    Rule("sensitive_mention", "Mentions sensitive data", 8,
         "mentions passwords or security codes",
         (r"\b(password|passcode|otp|one[- ]time (code|password)|verification code|security code|cvv|cvc)\b",)),
    Rule("code_share", "Account takeover (code sharing)", 40,
         "asks you to forward a verification code — a classic WhatsApp/Telegram takeover",
         (r"\b(send|share|forward|give|tell) (me|us)?\s*(the|that|your)?\s*(\d[- ]digit )?(code|otp|pin)\b",
          r"\bcode (was|i) (sent|send) (to you|by mistake|wrongly)\b", r"\bsent (you )?a (\d[- ]digit )?code by mistake\b",
          r"\b(code|otp).{0,30}\b(sent|came) to (your|ur) (phone|number)\b.{0,40}\b(send|share|forward)\b")),
    Rule("money", "Payment request", 22,
         "requests money, gift cards or crypto",
         (r"\bgift ?cards?\b", r"\b(itunes|google play|steam|amazon) (card|voucher)s?\b", r"\bwire (transfer|the money)\b",
          r"\bwestern union\b", r"\bmoneygram\b", r"\b(bitcoin|btc|usdt|crypto|ethereum|wallet address)\b",
          r"\b(send|transfer|pay) (me|us)?\s*(the )?(money|funds|payment|amount|\$|aed|usd|pkr|£|€)",
          r"\b(bank|account) details (have )?changed\b", r"\bnew (bank|account) details\b", r"\bupdate(d)? (payment|banking) (details|information)\b",
          r"\bprocessing fee\b", r"\bcustoms (fee|duty|charge)\b", r"\bredelivery fee\b", r"\bunpaid (toll|invoice|bill|fee)\b")),
    Rule("prize", "Greed / too good to be true", 20,
         "promises prizes, refunds or easy money",
         (r"\byou('ve| have)? (won|been selected)\b", r"\bcongratulations\b.{0,60}\b(won|winner|selected|prize|reward|lucky)\b", r"\bclaim (your|the) (prize|reward|refund|gift|bonus)\b",
          r"\blottery\b", r"\bjackpot\b", r"\b(tax )?refund (of|is) (pending|available|due)\b", r"\bfree (iphone|gift|money)\b",
          r"\bguaranteed (profit|returns?|income)\b", r"\bdouble your (money|investment|crypto)\b", r"\b(earn|make) \$?\d[\d,]* (per|a) (day|week|hour)\b",
          r"\binheritance\b", r"\bunclaimed (funds|package|parcel)\b")),
    Rule("authority", "Authority impersonation", 12,
         "claims to be a bank, government, courier or executive",
         (r"\b(irs|hmrc|fbi|interpol|customs|tax (office|department|authority)|ministry|immigration|court)\b",
          r"\b(security|fraud|support|billing|it|helpdesk) (team|department|center|centre)\b",
          r"\b(ceo|cfo|director|managing partner)\b.{0,40}\b(request|need|urgent|favou?r)\b",
          r"\byour (bank|parcel|package|delivery|shipment)\b", r"\b(dhl|fedex|ups|usps|aramex|royal mail)\b")),
    Rule("secrecy", "Secrecy / isolation", 20,
         "asks you to keep it secret or not verify",
         (r"\bkeep (this|it) (confidential|secret|between us|private)\b", r"\bdon'?t (tell|inform|share with) (anyone|anybody|your)\b",
          r"\bdo not (call|contact|tell)\b", r"\b(can'?t|cannot|unable to) (talk|call|speak)( right)? now\b", r"\bin a meeting\b.{0,40}\b(text|whatsapp|email)\b")),
    Rule("new_number", "Family / friend impersonation", 30,
         "'new number' or 'lost my phone' story used in Hi-Mum scams",
         (r"\b(this is|it'?s) my new number\b", r"\bnew (phone|number)\b.{0,30}\b(mum|mom|dad|mama|papa|ammi|abbu|bro|sis)\b",
          r"\b(hi|hey|hello) (mum|mom|dad|mama|papa|ammi|abbu)\b", r"\b(lost|broke|dropped) my phone\b", r"\bsave (this|my new) number\b",
          r"\bold number (is|isn'?t|not) working\b")),
    Rule("remote_access", "Remote-access request", 40,
         "asks you to install remote-control or unknown apps",
         (r"\b(anydesk|teamviewer|quicksupport|rustdesk|ultraviewer|supremo|screen ?share)\b",
          r"\binstall (this|the) (app|apk|application|software)\b", r"\bdownload (the|this) apk\b", r"\b\.apk\b")),
    Rule("job_scam", "Job / task scam", 22,
         "unsolicited job or 'task' offer with easy pay",
         (r"\b(part[- ]time|work from home|remote) (job|work|opportunity)\b.{0,60}\b(earn|salary|per day|daily)\b",
          r"\b(like|rate|review) (youtube )?(videos|products|hotels)\b.{0,40}\b(earn|paid|commission)\b",
          r"\btask[- ]based\b", r"\brecruit(er|ment)\b.{0,40}\bwhatsapp\b", r"\bdaily (income|salary|commission)\b")),
    Rule("generic_greeting", "Generic greeting", 6,
         "impersonal greeting typical of mass phishing",
         (r"^\s*(dear (customer|user|client|member|account holder|sir/madam|valued customer|beneficiary))",
          r"\bdear (customer|user|client|member|account holder|valued customer)\b")),
    Rule("click_bait", "Call to action on a link", 10,
         "pushes you to click/tap a link",
         (r"\b(click|tap|press|follow|open|visit) (here|below|the link|this link|link below|on the link)\b",
          r"\b(log ?in|sign ?in) (here|now|below)\b", r"\bkindly (click|verify|confirm|update)\b")),
)

_COMPILED = [(r, [re.compile(p, re.I | re.M) for p in r.patterns]) for r in RULES]


NEGATABLE = {"credentials", "code_share"}
_NEGATION = re.compile(r"\b(never|not|don'?t|do not|won'?t|will not|no one|nobody)\b", re.I)
# Genuine one-time-code notifications: a code is *given*, together with a warning not to share it.
_OTP_NOTICE = re.compile(r"(\b\d{4,8}\b|\b\d{3}[- ]\d{3}\b).{0,120}\b(do not|don'?t|never)\b.{0,20}\bshare\b"
                         r"|\b(do not|don'?t|never)\b.{0,20}\bshare\b.{0,120}(\b\d{4,8}\b|\b\d{3}[- ]\d{3}\b)", re.I | re.S)


def analyze_text(text: str) -> tuple[list[Finding], list[str]]:
    """Return (findings, tactics) for a message body."""
    findings: list[Finding] = []
    tactics: list[str] = []
    if not text:
        return findings, tactics
    for rule, pats in _COMPILED:
        hits = []
        for p in pats:
            for m in p.finditer(text):
                # "never share your code", "do not enter your password" = safety advice, not a request
                if rule.code in NEGATABLE and _NEGATION.search(text[max(0, m.start() - 18):m.start() + 4]):
                    continue
                hits.append(m.group(0).strip())
                break
        if not hits:
            continue
        # one extra point per additional distinct hit, capped
        weight = rule.weight + min(len(hits) - 1, 3) * 3
        sample = ", ".join(f'"{h[:40]}"' for h in hits[:3])
        findings.append(Finding("language", rule.code, weight, f"{rule.description} ({sample})"))
        tactics.append(rule.tactic)

    if _OTP_NOTICE.search(text):
        findings = [f for f in findings if f.code not in ("sensitive_mention", "code_share")]
        tactics = [t for t in tactics if t not in ("Mentions sensitive data", "Account takeover (code sharing)")]

    # Shouting / excessive punctuation
    letters = [c for c in text if c.isalpha()]
    if len(letters) > 40 and sum(c.isupper() for c in letters) / len(letters) > 0.5:
        findings.append(Finding("language", "shouting", 5, "mostly UPPER-CASE text"))
    if re.search(r"[!]{3,}", text):
        findings.append(Finding("language", "exclaim", 3, "excessive exclamation marks"))
    return findings, tactics
