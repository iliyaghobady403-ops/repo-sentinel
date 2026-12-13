from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: str
    category: str
    summary: str
    remediation: str


@dataclass
class Finding:
    rule_id: str
    name: str
    severity: str
    category: str
    message: str
    file: str
    line: int = 1
    evidence: str | None = None
    commit: str | None = None
    remediation: str = ""
    match_key: str = ""

    @property
    def fingerprint(self) -> str:
        raw = f"{self.rule_id}|{self.file}|{self.match_key or self.message}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("match_key")
        d["fingerprint"] = self.fingerprint
        return d


def redact(value: str) -> str:
    value = value.strip()
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}…{'*' * 6} ({len(value)} chars)"
