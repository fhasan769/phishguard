from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone


@dataclass
class Finding:
    category: str      # language | link | sender | attachment | reputation | ai
    code: str
    weight: int
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    channel: str                       # email | sms | whatsapp | manual
    sender: str = ""
    subject: str = ""
    preview: str = ""
    score: int = 0
    verdict: str = "safe"              # safe | suspicious | dangerous
    findings: list[Finding] = field(default_factory=list)
    links: list[dict] = field(default_factory=list)
    tactics: list[str] = field(default_factory=list)
    advice: list[str] = field(default_factory=list)
    ai_review: dict | None = None      # Claude's second opinion, when enabled
    scanned_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    id: int | None = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["findings"] = [f.to_dict() if isinstance(f, Finding) else f for f in self.findings]
        return d
