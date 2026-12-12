"""Incoming-message connectors.

* IMAP poller      — any mailbox (Gmail, Outlook/M365, Yahoo, corporate) via app password.
* WhatsApp webhook — Meta WhatsApp Business Cloud API (signature-verified).
* SMS webhook      — Twilio Programmable Messaging (signature-verified).
* Alerts           — POST to Slack/Discord/Teams/ntfy-style webhook, optional reply to sender.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import imaplib
import logging
import os
import threading
import time

import httpx

from . import storage
from .models import ScanResult
from .scanner import scan_email, scan_text

log = logging.getLogger(__name__)


# --------------------------------------------------------------------------- #
# Alerts
# --------------------------------------------------------------------------- #

def alert(r: ScanResult) -> None:
    url = os.getenv("ALERT_WEBHOOK_URL")
    min_level = os.getenv("ALERT_MIN_VERDICT", "suspicious")
    rank = {"safe": 0, "suspicious": 1, "dangerous": 2}
    if not url or rank[r.verdict] < rank.get(min_level, 1):
        return
    icon = "🚨" if r.verdict == "dangerous" else "⚠️"
    top = "\n".join(f"• {f.message}" for f in r.findings[:4])
    text = (f"{icon} PhishGuard: {r.verdict.upper()} {r.channel} message (score {r.score})\n"
            f"From: {r.sender or 'unknown'}\n{('Subject: ' + r.subject + chr(10)) if r.subject else ''}{top}")
    try:
        # "text" works for Slack/Mattermost/Teams-incoming; "content" for Discord
        httpx.post(url, json={"text": text, "content": text}, timeout=5)
    except Exception as e:
        log.warning("alert webhook failed: %s", e)


def process(r: ScanResult, source_id: str | None = None) -> ScanResult:
    storage.save(r, source_id)
    alert(r)
    return r


# --------------------------------------------------------------------------- #
# IMAP
# --------------------------------------------------------------------------- #

class ImapPoller(threading.Thread):
    """Polls a mailbox for new messages without marking them read (BODY.PEEK)."""

    def __init__(self) -> None:
        super().__init__(daemon=True, name="imap-poller")
        self.host = os.environ["IMAP_HOST"]
        self.user = os.environ["IMAP_USER"]
        self.password = os.environ["IMAP_PASSWORD"]
        self.folder = os.getenv("IMAP_FOLDER", "INBOX")
        self.interval = int(os.getenv("IMAP_POLL_SECONDS", "60"))
        self.lookback = int(os.getenv("IMAP_LOOKBACK", "50"))
        self.quarantine = os.getenv("IMAP_QUARANTINE_FOLDER")  # move "dangerous" mail here
        self.stop_event = threading.Event()
        self.status = "starting"

    def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                self.poll_once()
                self.status = f"ok — last check {time.strftime('%H:%M:%S')}"
            except Exception as e:
                self.status = f"error: {e}"
                log.warning("IMAP poll failed: %s", e)
            self.stop_event.wait(self.interval)

    def poll_once(self) -> int:
        n = 0
        with imaplib.IMAP4_SSL(self.host) as M:
            M.login(self.user, self.password)
            M.select(self.folder)
            typ, data = M.uid("search", None, "ALL")
            uids = data[0].split()[-self.lookback:] if data and data[0] else []
            for uid in uids:
                sid = f"imap:{self.user}:{self.folder}:{uid.decode()}"
                if storage.seen(sid):
                    continue
                typ, msg = M.uid("fetch", uid, "(BODY.PEEK[])")
                if typ != "OK" or not msg or not isinstance(msg[0], tuple):
                    continue
                r = process(scan_email(msg[0][1]), sid)
                n += 1
                if r.verdict != "safe":
                    M.uid("store", uid, "+FLAGS", "(PhishGuard-" + r.verdict + ")")
                if r.verdict == "dangerous" and self.quarantine:
                    if M.uid("copy", uid, self.quarantine)[0] == "OK":
                        M.uid("store", uid, "+FLAGS", r"(\Deleted)")
                        M.expunge()
        return n


# --------------------------------------------------------------------------- #
# WhatsApp Business Cloud API
# --------------------------------------------------------------------------- #

def whatsapp_verify(mode: str | None, token: str | None, challenge: str | None) -> str | None:
    if mode == "subscribe" and token and hmac.compare_digest(token, os.getenv("WHATSAPP_VERIFY_TOKEN", "\0")):
        return challenge
    return None


def whatsapp_signature_ok(body: bytes, header: str | None) -> bool:
    secret = os.getenv("WHATSAPP_APP_SECRET")
    if not secret:
        return True  # signature check disabled (development only)
    if not header or not header.startswith("sha256="):
        return False
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header[7:])


def whatsapp_handle(payload: dict) -> list[ScanResult]:
    results = []
    for entry in payload.get("entry", []):
        for change in entry.get("changes", []):
            value = change.get("value", {})
            names = {c.get("wa_id"): c.get("profile", {}).get("name", "") for c in value.get("contacts", [])}
            phone_id = value.get("metadata", {}).get("phone_number_id")
            for m in value.get("messages", []):
                text = ""
                t = m.get("type")
                if t == "text":
                    text = m["text"].get("body", "")
                elif t in ("image", "video", "document"):
                    text = m[t].get("caption", "") + " " + m[t].get("filename", "")
                elif t == "button":
                    text = m["button"].get("text", "")
                elif t == "interactive":
                    text = str(m["interactive"])
                if not text.strip():
                    continue
                frm = m.get("from", "")
                sender = f"{names.get(frm, '')} +{frm}".strip()
                r = process(scan_text(text, channel="whatsapp", sender=sender), f"wa:{m.get('id')}")
                results.append(r)
                if r.verdict != "safe" and os.getenv("WHATSAPP_REPLY_WARNINGS") == "1" and phone_id:
                    _whatsapp_reply(phone_id, frm, m.get("id"), r)
    return results


def _whatsapp_reply(phone_id: str, to: str, msg_id: str | None, r: ScanResult) -> None:
    token = os.getenv("WHATSAPP_ACCESS_TOKEN")
    if not token:
        return
    body = (f"⚠️ PhishGuard: the message you forwarded looks {r.verdict.upper()} (score {r.score}).\n"
            + "\n".join(f"• {a}" for a in r.advice[:3]))
    try:
        httpx.post(f"https://graph.facebook.com/v21.0/{phone_id}/messages",
                   headers={"Authorization": f"Bearer {token}"},
                   json={"messaging_product": "whatsapp", "to": to, "type": "text", "text": {"body": body},
                         **({"context": {"message_id": msg_id}} if msg_id else {})},
                   timeout=6)
    except Exception as e:
        log.warning("WhatsApp reply failed: %s", e)


# --------------------------------------------------------------------------- #
# Twilio SMS
# --------------------------------------------------------------------------- #

def twilio_signature_ok(url: str, params: dict, header: str | None) -> bool:
    token = os.getenv("TWILIO_AUTH_TOKEN")
    if not token:
        return True
    if not header:
        return False
    data = url + "".join(k + params[k] for k in sorted(params))
    digest = base64.b64encode(hmac.new(token.encode(), data.encode(), hashlib.sha1).digest()).decode()
    return hmac.compare_digest(digest, header)


def twilio_handle(params: dict) -> ScanResult:
    return process(scan_text(params.get("Body", ""), channel="sms", sender=params.get("From", "")),
                   f"sms:{params.get('MessageSid')}" if params.get("MessageSid") else None)
