import hashlib
import hmac
import json

import pytest

from phishguard.scanner import scan_email, scan_text
from phishguard.urls import analyze_url, extract_urls


def scan(text, **kw):
    return scan_text(text, online=False, **kw)


# ---------------------------------------------------------------- phishing
@pytest.mark.parametrize("msg,channel", [
    ("Hi Mum, this is my new number, I dropped my phone. Can you send me £450 for a bill today? I'll pay you back. Don't tell dad", "whatsapp"),
    ("Hey! I sent you a 6 digit code by mistake, can you send me the code please? It's urgent", "whatsapp"),
    ("Your account will be suspended within 24 hours. Verify your account now: http://paypa1-secure-login.xyz/verify", "sms"),
    ("USPS: Your package is on hold due to unpaid redelivery fee. Pay now at https://usps-redelivery.top/track", "sms"),
    ("Congratulations! You have won an iPhone 17. Claim your prize: bit.ly/3xYzAbC", "sms"),
    ("Part-time job: work from home, like YouTube videos and earn $300 per day. Daily commission! Contact recruiter on WhatsApp", "whatsapp"),
    ("Your bank account is locked. Our security team will help — install AnyDesk and share the code with us", "sms"),
    ("Dear customer, unusual sign-in detected on your Microsoft account. Click here: https://microsoft-login.account-verify.com.ru/auth", "sms"),
])
def test_scams_flagged(msg, channel):
    r = scan(msg, channel=channel)
    assert r.verdict in ("suspicious", "dangerous"), (r.score, [f.message for f in r.findings])


def test_combo_is_dangerous():
    r = scan("URGENT: your account has been suspended. Confirm your password within 24 hours at http://192.168.4.7/login", channel="sms")
    assert r.verdict == "dangerous"
    assert r.advice


# ---------------------------------------------------------------- legitimate
@pytest.mark.parametrize("msg", [
    "Hey, are we still on for dinner at 7? I booked the table.",
    "Your Amazon order has shipped. Track it at https://www.amazon.com/gp/your-account/order-history",
    "Meeting notes are in the shared drive, see https://docs.google.com/document/d/abc123/edit",
    "Happy birthday!! Hope you have an amazing day 🎉",
    "Can you pick up milk on the way home?",
])
def test_legit_safe(msg):
    r = scan(msg, channel="whatsapp")
    assert r.verdict == "safe", (r.score, [f.message for f in r.findings])


# ---------------------------------------------------------------- URLs
def test_url_extraction():
    urls = extract_urls("visit example[.]com/login or https://a.b.co/x?y=1, mail me at bob@corp.com. www.test.org!")
    assert "example.com/login" in urls
    assert "https://a.b.co/x?y=1" in urls
    assert "www.test.org" in urls
    assert not any("corp.com" in u for u in urls)


@pytest.mark.parametrize("url,code", [
    ("http://xn--pypal-4ve.com/login", "homograph"),
    ("https://paypal.com.secure-check.xyz/", "brand_in_host"),
    ("https://rnicrosoft.com/", "typosquat"),
    ("https://arnazon.com/", "typosquat"),
    ("http://10.0.0.5/admin", "ip_host"),
    ("https://google.com@evil.example/", "userinfo"),
    ("https://cdn.example.net/files/update.apk", "dangerous_download"),
    ("https://bit.ly/abc", "shortener"),
    ("javascript:alert(1)", "dangerous_scheme"),
])
def test_url_indicators(url, code):
    rep = analyze_url(url)
    assert code in {f.code for f in rep.findings}, rep.to_dict()


@pytest.mark.parametrize("url", ["https://www.paypal.com/signin", "https://accounts.google.com/", "https://www.bbc.co.uk/news"])
def test_legit_urls_low(url):
    assert analyze_url(url).score < 25


def test_link_text_mismatch():
    rep = analyze_url("http://evil-site.top/x", display_text="https://www.chase.com/login")
    assert "text_href_mismatch" in {f.code for f in rep.findings}


# ---------------------------------------------------------------- e-mail
PHISH_EMAIL = b"""From: "PayPal Security" <service@paypa1-alerts.com>
Reply-To: recover-team@gmail.com
To: victim@example.com
Subject: Action required: your account is limited
Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=paypa1-alerts.com; dkim=none; dmarc=fail
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b1"

--b1
Content-Type: text/html; charset=utf-8

<p>Dear customer,</p><p>We noticed unusual activity. Your account will be suspended within 24 hours unless you
<a href="http://paypal-verify.secure-login.xyz/webscr?cmd=login">https://www.paypal.com/verify</a> your identity.</p>
--b1
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="Invoice_2026.pdf.exe"

AAAA
--b1--
"""

LEGIT_EMAIL = b"""From: Jane Doe <jane@acme-corp.com>
To: bob@acme-corp.com
Subject: Q4 planning
Authentication-Results: mx.acme-corp.com; spf=pass; dkim=pass; dmarc=pass
Content-Type: text/plain; charset=utf-8

Hi Bob, attached are my notes for Thursday's planning session. See you then.
Jane
"""


def test_phish_email():
    r = scan_email(PHISH_EMAIL, online=False)
    codes = {f.code for f in r.findings}
    assert r.verdict == "dangerous"
    for c in ("dmarc_fail", "reply_to_mismatch", "brand_display_name", "double_extension", "text_href_mismatch"):
        assert c in codes, codes


def test_legit_email():
    r = scan_email(LEGIT_EMAIL, online=False)
    assert r.verdict == "safe", [f.message for f in r.findings]


# ---------------------------------------------------------------- API + webhooks
@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_DB", str(tmp_path / "t.db"))
    import importlib
    from phishguard import storage
    importlib.reload(storage)
    from phishguard import connectors, app as appmod
    importlib.reload(connectors)
    importlib.reload(appmod)
    monkeypatch.setattr("phishguard.reputation.check_urls", lambda urls: [])
    from fastapi.testclient import TestClient
    with TestClient(appmod.app) as c:
        yield c


def test_api_scan_and_history(client):
    r = client.post("/api/scan", json={"text": "Send me the code I sent you by mistake, urgent", "channel": "whatsapp"})
    assert r.status_code == 200 and r.json()["verdict"] != "safe"
    hist = client.get("/api/scans").json()
    assert len(hist) == 1
    assert client.get("/api/status").json()["stats"]["total"] == 1
    assert "PhishGuard" in client.get("/").text


def test_api_email_upload(client):
    r = client.post("/api/scan/email", files={"file": ("m.eml", PHISH_EMAIL, "message/rfc822")})
    assert r.json()["verdict"] == "dangerous"


def test_api_token(client, monkeypatch):
    monkeypatch.setenv("APP_API_TOKEN", "s3cret")
    assert client.get("/api/scans").status_code == 401
    assert client.get("/api/scans", headers={"X-API-Token": "s3cret"}).status_code == 200


def test_whatsapp_webhook(client, monkeypatch):
    monkeypatch.setenv("WHATSAPP_VERIFY_TOKEN", "vt")
    monkeypatch.setenv("WHATSAPP_APP_SECRET", "appsecret")
    assert client.get("/webhooks/whatsapp", params={"hub.mode": "subscribe", "hub.verify_token": "vt", "hub.challenge": "42"}).text == "42"
    assert client.get("/webhooks/whatsapp", params={"hub.mode": "subscribe", "hub.verify_token": "no", "hub.challenge": "42"}).status_code == 403
    payload = {"entry": [{"changes": [{"value": {
        "metadata": {"phone_number_id": "1"},
        "contacts": [{"wa_id": "447700900123", "profile": {"name": "Unknown"}}],
        "messages": [{"id": "wamid.1", "from": "447700900123", "type": "text",
                      "text": {"body": "Hi mum this is my new number, can you transfer me money urgently"}}]}}]}]}
    body = json.dumps(payload).encode()
    sig = "sha256=" + hmac.new(b"appsecret", body, hashlib.sha256).hexdigest()
    assert client.post("/webhooks/whatsapp", content=body, headers={"X-Hub-Signature-256": "sha256=bad"}).status_code == 401
    r = client.post("/webhooks/whatsapp", content=body, headers={"X-Hub-Signature-256": sig, "Content-Type": "application/json"})
    assert r.json() == {"scanned": 1}
    assert client.get("/api/scans").json()[0]["verdict"] == "dangerous"


def test_sms_webhook(client):
    r = client.post("/webhooks/sms", data={"From": "+15550001", "Body": "Your card is blocked. Verify at http://bank-secure.top/login", "MessageSid": "SM1"})
    assert r.status_code == 200 and "<Response>" in r.text
    assert client.get("/api/scans").json()[0]["channel"] == "sms"


@pytest.mark.parametrize("msg", [
    "Your OTP for login is 482913. Do not share this code with anyone. -HSBC",
    "WhatsApp code 123-456. Don't share this code with others",
    "Your verification code is 112233",
    "Congratulations on the new job!! So proud of you",
    "Never share your password or PIN with anyone, including bank staff.",
])
def test_benign_security_notices_safe(msg):
    r = scan(msg, channel="sms")
    assert r.verdict == "safe", (r.score, [f.message for f in r.findings])
