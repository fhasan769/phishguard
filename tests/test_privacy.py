"""Privacy mode: what leaves the server when Claude review is on."""
import pytest

from phishguard.redact import Redactor
from phishguard.scanner import scan_email, scan_text
from tests.test_ai_review import FakeMessages, fake, v  # noqa: F401  (fixture)

SENSITIVE = """Hi Sarah,
Please pay the new account IBAN GB82 WEST 1234 5698 7654 32 today, or use card 4111 1111 1111 1111.
Confirm at https://acme-payroll.xyz/verify/a8f9d7c6b5a4e3f2a1b0?email=sarah.lee@acme.com and call me on +44 7700 900123.
Your code is 482913. The VPN is vpn.acme.com (10.0.4.7). Project Falcon must stay quiet. Ref 99887766.
Thanks,
Mark"""
SECRETS = ["Sarah", "Mark", "GB82 WEST", "4111 1111", "sarah.lee", "acme.com", "7700 900123",
           "482913", "vpn.acme", "10.0.4.7", "Project Falcon", "99887766", "a8f9d7c6b5a4e3f2a1b0"]


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("PRIVACY_INTERNAL_DOMAINS", "acme.com")
    monkeypatch.setenv("PRIVACY_TERMS", "Project Falcon")


def sent(msgs):
    call = msgs.calls[-1]
    return call["messages"][0]["content"]


def test_mask_mode_sends_no_personal_data(fake, env, monkeypatch):
    monkeypatch.setenv("AI_PRIVACY", "mask")
    msgs = fake(verdict=v("dangerous"))
    r = scan_text(SENSITIVE, channel="email", sender="Mark Jones <mark.jones@acme.com>", online=False, ai=True)
    prompt = sent(msgs)
    for s in SECRETS + ["Mark Jones", "mark.jones"]:
        assert s not in prompt, f"{s!r} leaked"
    # evidence Claude needs is kept
    assert "acme-payroll.xyz" in prompt and "[IBAN_1]" in prompt and "[PHONE_1 +44]" in prompt
    assert r.ai_review["privacy"] == "mask" and r.ai_review["masked"]["NAME"] >= 2
    assert r.ai_review["sent"] == prompt[:4000]


def test_claude_answer_is_translated_back(fake, env, monkeypatch):
    monkeypatch.setenv("AI_PRIVACY", "mask")
    fake(verdict=v("dangerous", explanation="[NAME_2] asks [NAME_1] to pay [IBAN_1] urgently.",
                   red_flags=["New bank account [IBAN_1]"]))
    r = scan_text(SENSITIVE, channel="email", online=False, ai=True)
    assert r.ai_review["explanation"] == "Mark asks Sarah to pay GB82 WEST 1234 5698 7654 32 urgently."
    assert r.ai_review["red_flags"] == ["New bank account GB82 WEST 1234 5698 7654 32"]
    assert "Mark asks Sarah" in r.findings[0].message


def test_indicators_mode_sends_no_text(fake, env, monkeypatch):
    monkeypatch.setenv("AI_PRIVACY", "indicators")
    msgs = fake(verdict=v("suspicious"))
    scan_text(SENSITIVE + "\nkeep it between us", channel="email", sender="Mark <mark@acme.com>", online=False, ai=True)
    prompt = sent(msgs)
    for s in SECRETS + ["Please pay", "keep it between us", "<message>"]:
        assert s not in prompt, f"{s!r} leaked"
    assert "indicators only" in prompt and "acme-payroll.xyz" in prompt and "language/secrecy" in prompt


def test_indicators_mode_email(fake, env, monkeypatch):
    monkeypatch.setenv("AI_PRIVACY", "indicators")
    msgs = fake(verdict=v("dangerous"))
    from tests.test_scanner import PHISH_EMAIL
    scan_email(PHISH_EMAIL, online=False, ai=True)
    prompt = sent(msgs)
    assert "paypa1-alerts.com" in prompt and ".exe" in prompt
    assert "Invoice_2026" not in prompt and "account is limited" not in prompt


def test_off_mode_sends_original(fake, env, monkeypatch):
    monkeypatch.setenv("AI_PRIVACY", "off")
    msgs = fake(verdict=v("safe"))
    r = scan_text(SENSITIVE, online=False, ai=True)
    assert "Sarah" in sent(msgs) and r.ai_review["masked"] == {}


def test_default_mode_is_mask(fake, monkeypatch):
    monkeypatch.delenv("AI_PRIVACY", raising=False)
    msgs = fake(verdict=v("safe"))
    scan_text("Hi Sarah, call me on +44 7700 900123", online=False, ai=True)
    assert "Sarah" not in sent(msgs) and "900123" not in sent(msgs)


# ---------------------------------------------------------------- redactor unit tests
@pytest.mark.parametrize("text,leak", [
    ("card 4111-1111-1111-1111", "4111"),
    ("pin: 7788", "7788"),
    ("password = Hunter2!", "Hunter2"),
    ("server 192.168.1.20 down", "192.168.1.20"),
    ("Dear John Smith,\nhello", "John"),
    ("ring 07700 900123", "900123"),
    ("http://evil.top/login?user=bob@x.com&t=abc", "bob@x.com"),
    ("https://good.example/reset/9f8e7d6c5b4a39281706f5e4", "9f8e7d6c5b4a39281706f5e4"),
])
def test_redacts(text, leak):
    r = Redactor(internal_domains=[], terms=[])
    out = r.text(text)
    assert leak not in out, out
    assert r.restore(out) == text


@pytest.mark.parametrize("text", [
    "Visit http://paypa1-login.xyz/verify now",        # attacker domain is evidence
    "C2 server at 185.220.101.4",                       # public IP is evidence
    "Pay £450 by 2026-12-20",                           # amounts and dates stay
    "Dear customer, your account is locked",            # generic greeting isn't a name
    "4111 1111 1111 1112",                              # fails Luhn: not a card
])
def test_keeps_evidence(text):
    assert Redactor(internal_domains=[], terms=[]).text(text) == text


def test_brand_sender_kept_person_masked():
    r = Redactor(internal_domains=["acme.com"], terms=[])
    assert r.sender("PayPal Security <service@paypa1-alerts.com>").startswith("PayPal Security <[EMAIL_USER_1]@paypa1-alerts.com")
    assert "Jane" not in r.sender("Jane Doe <jane@acme.com>")
    assert r.sender("BANK") == "BANK"
