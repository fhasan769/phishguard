"""FastAPI server: dashboard, scan API and channel webhooks.

Run:  uvicorn phishguard.app:app --host 0.0.0.0 --port 8000
"""
from __future__ import annotations

import hmac
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

from . import ai_review, connectors, reputation, storage
from .scanner import scan_email, scan_text

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
_poller: connectors.ImapPoller | None = None


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global _poller
    storage.init()
    if os.getenv("IMAP_HOST") and os.getenv("IMAP_USER") and os.getenv("IMAP_PASSWORD"):
        _poller = connectors.ImapPoller()
        _poller.start()
    yield
    if _poller:
        _poller.stop_event.set()


app = FastAPI(title="PhishGuard", version="1.0", lifespan=lifespan)
STATIC = Path(__file__).parent / "static"


def require_token(authorization: str | None = Header(default=None), x_api_token: str | None = Header(default=None)):
    """If APP_API_TOKEN is set, the API and dashboard data require it."""
    expected = os.getenv("APP_API_TOKEN")
    if not expected:
        return
    supplied = x_api_token or (authorization or "").removeprefix("Bearer ").strip()
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(401, "missing or invalid API token")


# --------------------------------------------------------------------------- #
# UI
# --------------------------------------------------------------------------- #

@app.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    return (STATIC / "index.html").read_text(encoding="utf-8")


# --------------------------------------------------------------------------- #
# Scan API
# --------------------------------------------------------------------------- #

class TextIn(BaseModel):
    text: str = Field(..., max_length=200_000)
    channel: str = Field("manual", pattern="^(manual|sms|whatsapp|email|chat)$")
    sender: str = ""
    subject: str = ""
    save: bool = True
    ai: bool | None = None   # None = follow AI_REVIEW, True/False = force Claude review on/off


@app.post("/api/scan", dependencies=[Depends(require_token)])
def api_scan(body: TextIn) -> dict:
    """Scan a message. Works for anything you can forward: iOS Shortcuts, Android
    SMS-forwarder apps, Tasker, Zapier, Power Automate, browser extensions…"""
    r = scan_text(body.text, channel=body.channel, sender=body.sender, subject=body.subject, ai=body.ai)
    if body.save:
        connectors.process(r)
    return r.to_dict()


@app.post("/api/scan/email", dependencies=[Depends(require_token)])
async def api_scan_email(file: UploadFile | None = File(default=None), raw: str | None = Form(default=None),
                         ai: bool | None = Form(default=None)) -> dict:
    """Scan a raw e-mail: upload a .eml file or post the full source as `raw`."""
    data = await file.read() if file else (raw or "").encode()
    if not data.strip():
        raise HTTPException(400, "provide an .eml file or raw e-mail source")
    if len(data) > 25_000_000:
        raise HTTPException(413, "e-mail too large")
    r = await run_in_threadpool(scan_email, data, True, ai)
    return (await run_in_threadpool(connectors.process, r)).to_dict()


@app.get("/api/scans", dependencies=[Depends(require_token)])
def api_scans(limit: int = 100, verdict: str | None = None, channel: str | None = None) -> list[dict]:
    return storage.recent(min(limit, 500), verdict, channel)


@app.get("/api/status", dependencies=[Depends(require_token)])
def api_status() -> dict:
    return {
        "stats": storage.stats(),
        "imap": _poller.status if _poller else "not configured",
        "whatsapp": "configured" if os.getenv("WHATSAPP_VERIFY_TOKEN") else "not configured",
        "sms": "signature-verified" if os.getenv("TWILIO_AUTH_TOKEN") else "open (no TWILIO_AUTH_TOKEN)",
        "reputation_providers": reputation.enabled(),
        "alerts": bool(os.getenv("ALERT_WEBHOOK_URL")),
        "ai_review": ai_review.mode(),
        "ai_privacy": ai_review.privacy_mode(),
    }


# --------------------------------------------------------------------------- #
# Webhooks
# --------------------------------------------------------------------------- #

@app.get("/webhooks/whatsapp")
def wa_verify(request: Request):
    q = request.query_params
    challenge = connectors.whatsapp_verify(q.get("hub.mode"), q.get("hub.verify_token"), q.get("hub.challenge"))
    if challenge is None:
        raise HTTPException(403, "verification failed")
    return PlainTextResponse(challenge)


@app.post("/webhooks/whatsapp")
async def wa_incoming(request: Request, x_hub_signature_256: str | None = Header(default=None)):
    body = await request.body()
    if not connectors.whatsapp_signature_ok(body, x_hub_signature_256):
        raise HTTPException(401, "bad signature")
    results = await run_in_threadpool(connectors.whatsapp_handle, await request.json())
    return {"scanned": len(results)}


@app.post("/webhooks/sms")
async def sms_incoming(request: Request, x_twilio_signature: str | None = Header(default=None)):
    form = dict((await request.form()).items())
    url = os.getenv("PUBLIC_BASE_URL", "").rstrip("/") + "/webhooks/sms" if os.getenv("PUBLIC_BASE_URL") else str(request.url)
    if not connectors.twilio_signature_ok(url, form, x_twilio_signature):
        raise HTTPException(401, "bad signature")
    r = await run_in_threadpool(connectors.twilio_handle, form)
    # Optionally answer the person who forwarded it
    if os.getenv("SMS_REPLY_WARNINGS") == "1" and r.verdict != "safe":
        msg = f"PhishGuard: {r.verdict.upper()} (score {r.score}). {r.advice[0] if r.advice else ''}"
        twiml = f'<?xml version="1.0" encoding="UTF-8"?><Response><Message>{_xml(msg)}</Message></Response>'
    else:
        twiml = '<?xml version="1.0" encoding="UTF-8"?><Response></Response>'
    return Response(twiml, media_type="application/xml")


def _xml(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
