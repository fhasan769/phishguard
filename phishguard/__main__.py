"""CLI:  python -m phishguard "message text"   |   python -m phishguard --eml mail.eml   |   echo text | python -m phishguard -"""
import argparse
import json
import sys

from .scanner import scan_email, scan_text

COLORS = {"safe": "\033[32m", "suspicious": "\033[33m", "dangerous": "\033[31m"}


def main() -> int:
    ap = argparse.ArgumentParser(prog="phishguard", description="Scan a message for phishing / social engineering")
    ap.add_argument("text", nargs="?", help="message text, or - to read stdin")
    ap.add_argument("--eml", help="path to a raw e-mail (.eml) file")
    ap.add_argument("--channel", default="manual", choices=["manual", "sms", "whatsapp", "email", "chat"])
    ap.add_argument("--sender", default="")
    ap.add_argument("--offline", action="store_true", help="skip online reputation lookups")
    ap.add_argument("--json", action="store_true", help="print JSON")
    a = ap.parse_args()

    if a.eml:
        with open(a.eml, "rb") as f:
            r = scan_email(f.read(), online=not a.offline)
    else:
        text = sys.stdin.read() if a.text in (None, "-") else a.text
        r = scan_text(text, channel=a.channel, sender=a.sender, online=not a.offline)

    if a.json:
        print(json.dumps(r.to_dict(), indent=2, ensure_ascii=False))
    else:
        c = COLORS[r.verdict] if sys.stdout.isatty() else ""
        end = "\033[0m" if c else ""
        print(f"{c}{r.verdict.upper()}{end}  score {r.score}/100")
        if r.tactics:
            print("Tactics: " + ", ".join(r.tactics))
        for f in r.findings:
            print(f"  +{f.weight:<3} [{f.category}] {f.message}")
        for adv in r.advice:
            print(f"  → {adv}")
    return {"safe": 0, "suspicious": 1, "dangerous": 2}[r.verdict]


if __name__ == "__main__":
    sys.exit(main())
