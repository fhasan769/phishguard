# PhishGuard

PhishGuard scans incoming **e-mail, SMS and WhatsApp messages** for phishing, social engineering and malicious links. It gives each message a verdict (`safe`, `suspicious` or `dangerous`), a score from 0 to 100, a plain-language list of reasons, and advice on what to do.

It ships with a web dashboard, a JSON API, a command-line tool, and connectors for each channel. Detection runs fully offline. Link-reputation services are optional.

## What it detects

| Area | Examples |
|---|---|
| **Manipulation tactics** | urgency, threats of suspension or arrest, requests for credentials or OTPs, *"send me the code I sent by mistake"* (WhatsApp account takeover), *"Hi Mum, new number"* scams, gift-card/crypto/wire requests, prizes and refunds, secrecy, remote-access apps (AnyDesk, APKs), task/job scams |
| **Links** | typosquats (`paypa1`, `rnicrosoft`), homograph/punycode domains, brand names on unrelated domains (`paypal.com.secure-check.xyz`), raw IPs, `user@host` tricks, shorteners, high-abuse TLDs, free-hosting sites, executable downloads (`.apk`, `.exe`), redirect chains, link text that differs from the real target |
| **E-mail sender** | SPF/DKIM/DMARC failures, Reply-To and Return-Path mismatches, display-name spoofing (*"PayPal" <x@gmail.com>*), organisations sending from free webmail |
| **Attachments** | double extensions (`invoice.pdf.exe`), executables/scripts, HTML/SVG login pages, macro documents, archives, right-to-left-override filenames, embedded forms |
| **Reputation (optional)** | Google Safe Browsing, VirusTotal and URLhaus, used when you supply API keys. Only the URLs are sent to these services, never the message text. |

Legitimate one-time-code notices (*"Your code is 482913, don't share it"*) and safety advice (*"never share your PIN"*) are recognised, so they aren't flagged.

## Quick start

```bash
pip install -r requirements.txt
cp .env.example .env            # fill in what you need, then:  set -a; . ./.env; set +a
uvicorn phishguard.app:app --host 0.0.0.0 --port 8000
```

Open http://localhost:8000, paste a message or a raw e-mail, and click **Scan**.

Or with Docker:

```bash
docker build -t phishguard . && docker run -p 8000:8000 --env-file .env -v pg:/data phishguard
```

CLI (exit code 0 = safe, 1 = suspicious, 2 = dangerous):

```bash
python -m phishguard --channel sms "Your parcel is held, pay the fee at http://dhl-redelivery.top"
python -m phishguard --eml suspicious.eml --json
```

## Connecting your channels

### E-mail (any IMAP mailbox: Gmail, Outlook/Microsoft 365, Yahoo, corporate)
Set `IMAP_HOST`, `IMAP_USER` and `IMAP_PASSWORD`. Use an **app password**: in Gmail it's under Google Account → Security → App passwords, and Microsoft accounts have the same option. PhishGuard checks the mailbox every `IMAP_POLL_SECONDS` without marking messages as read. It adds an IMAP keyword (`PhishGuard-suspicious` or `PhishGuard-dangerous`) to flagged mail. If you set `IMAP_QUARANTINE_FOLDER`, it also moves dangerous mail into that folder.

### WhatsApp
WhatsApp does not let any app read a **personal** account's chats. You have two supported options:

1. **WhatsApp Business Cloud API** (for a business number, or a "scanner" number people forward messages to):
   - In Meta for Developers, create an app and add the WhatsApp product.
   - Set the webhook URL to `https://YOUR-HOST/webhooks/whatsapp` and subscribe to `messages`.
   - Set `WHATSAPP_VERIFY_TOKEN` (any string you choose, entered in Meta as well) and `WHATSAPP_APP_SECRET` (used to verify request signatures).
   - Optionally set `WHATSAPP_ACCESS_TOKEN` and `WHATSAPP_REPLY_WARNINGS=1`. Anyone who forwards a suspicious message to the number then gets the verdict back in the chat.
2. **Forward or share**: paste the message into the dashboard, or send it to `POST /api/scan` from an iOS Shortcut or Android share action (see the API section).

### SMS
- **Twilio**: point the number's *A message comes in* webhook at `https://YOUR-HOST/webhooks/sms`, and set `TWILIO_AUTH_TOKEN` and `PUBLIC_BASE_URL` so request signatures are verified. With `SMS_REPLY_WARNINGS=1` the sender gets a reply with the verdict.
- **Android**: an SMS-forwarder app (or Tasker) can POST every incoming SMS to `/api/scan` as `{"text": "%SMSRB", "sender": "%SMSRF", "channel": "sms"}`.
- **iPhone**: iOS doesn't let apps read SMS. Use a Shortcuts automation or the *Share* sheet to send the message to `/api/scan`.

### Alerts
Set `ALERT_WEBHOOK_URL` to a Slack, Discord, Teams or Mattermost incoming webhook. You'll get an alert for every message at or above `ALERT_MIN_VERDICT`.

## API

All `/api/*` routes require `X-API-Token: $APP_API_TOKEN` when that variable is set. **Set it before you expose the server to the internet.**

| Method | Path | Body |
|---|---|---|
| POST | `/api/scan` | `{"text": "...", "channel": "sms\|whatsapp\|email\|manual", "sender": "", "subject": ""}` |
| POST | `/api/scan/email` | multipart: `file=@mail.eml`, or form field `raw=<full source>` |
| GET | `/api/scans?verdict=dangerous&channel=whatsapp&limit=100` | |
| GET | `/api/status` | |
| GET/POST | `/webhooks/whatsapp` | Meta Cloud API |
| POST | `/webhooks/sms` | Twilio |

```bash
curl -s localhost:8000/api/scan -H 'Content-Type: application/json' \
  -d '{"text":"Hi mum, new number. Can you send me money today?","channel":"whatsapp"}'
```

## Project layout

```
phishguard/
  language.py      social-engineering rules (tactics, weights, negation handling)
  urls.py          URL extraction + offline link analysis (typosquat, homograph, ...)
  email_parser.py  RFC-822 parsing: auth headers, sender spoofing, attachments, HTML links
  reputation.py    optional Safe Browsing / VirusTotal / URLhaus lookups
  scanner.py       combines signals into score, verdict, tactics, advice
  connectors.py    IMAP poller, WhatsApp + Twilio webhooks, alert webhook
  storage.py       SQLite history
  app.py           FastAPI server;  static/index.html = dashboard
tests/             40 tests: scams, legitimate messages, URLs, e-mails, API, webhooks
```

Run the tests with `pytest -q`.

## Tuning and limits

- The thresholds are in `scanner.py` (`SUSPICIOUS_AT = 25`, `DANGEROUS_AT = 55`). Rule weights are in `language.py`, and brand domains, risky TLDs and shorteners are in `urls.py`. Add your own bank, employer or local couriers to `BRAND_DOMAINS` for better impersonation detection.
- Detection is heuristic. It catches the common patterns, but a carefully written targeted attack can still get through. Treat **safe** as "no known red flags", not as a guarantee.
- Images, voice notes and the contents of attachments are not analysed. Only filenames and captions are checked.
- Message history is stored in local SQLite (`PHISHGUARD_DB`). Keep the database private: it contains message previews.
