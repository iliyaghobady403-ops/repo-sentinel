"""High-precision secret detection rules + Shannon-entropy generic detector."""
from __future__ import annotations

import math
import re

from .models import Finding, Rule, redact

# (id, name, severity, regex, group) — group = capture group holding the secret (0 = whole match)
_SPECS = [
    ("SEC001", "aws-access-key-id", "critical", r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b", 0),
    ("SEC002", "aws-secret-access-key", "critical", r"(?i)aws_?secret_?(?:access_?)?key['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])", 1),
    ("SEC003", "gcp-service-account-key", "critical", r"\"private_key_id\"\s*:\s*\"([a-f0-9]{40})\"", 1),
    ("SEC004", "google-api-key", "high", r"\bAIza[0-9A-Za-z_\-]{35}\b", 0),
    ("SEC005", "google-oauth-client-secret", "high", r"\bGOCSPX-[A-Za-z0-9_\-]{28}\b", 0),
    ("SEC006", "github-pat-classic", "critical", r"\bghp_[A-Za-z0-9]{36}\b", 0),
    ("SEC007", "github-pat-fine-grained", "critical", r"\bgithub_pat_[A-Za-z0-9_]{60,}\b", 0),
    ("SEC008", "github-oauth-token", "high", r"\bgho_[A-Za-z0-9]{36}\b", 0),
    ("SEC009", "github-app-token", "high", r"\b(?:ghu|ghs)_[A-Za-z0-9]{36}\b", 0),
    ("SEC010", "github-refresh-token", "high", r"\bghr_[A-Za-z0-9]{36,}\b", 0),
    ("SEC011", "gitlab-pat", "critical", r"\bglpat-[A-Za-z0-9_\-]{20,}\b", 0),
    ("SEC012", "openai-api-key", "critical", r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,}|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b", 0),
    ("SEC013", "anthropic-api-key", "critical", r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,}", 0),
    ("SEC014", "huggingface-token", "high", r"\bhf_[A-Za-z]{34}\b", 0),
    ("SEC015", "groq-api-key", "high", r"\bgsk_[A-Za-z0-9]{52}\b", 0),
    ("SEC016", "replicate-api-token", "high", r"\br8_[A-Za-z0-9]{37}\b", 0),
    ("SEC017", "xai-api-key", "high", r"\bxai-[A-Za-z0-9]{80}\b", 0),
    ("SEC018", "stripe-live-secret-key", "critical", r"\b(?:sk|rk)_live_[0-9A-Za-z]{24,}\b", 0),
    ("SEC019", "stripe-test-secret-key", "low", r"\bsk_test_[0-9A-Za-z]{24,}\b", 0),
    ("SEC020", "stripe-webhook-secret", "high", r"\bwhsec_[A-Za-z0-9]{32,}\b", 0),
    ("SEC021", "slack-token", "high", r"\bxox[baprs]-[0-9A-Za-z\-]{10,}", 0),
    ("SEC022", "slack-webhook-url", "high", r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}", 0),
    ("SEC023", "discord-webhook-url", "high", r"https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{60,}", 0),
    ("SEC024", "discord-bot-token", "high", r"\b[MN][A-Za-z\d]{23,25}\.[\w-]{6}\.[\w-]{27,38}\b", 0),
    ("SEC025", "telegram-bot-token", "high", r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b", 0),
    ("SEC026", "twilio-api-key", "medium", r"\bSK[0-9a-f]{32}\b", 0),
    ("SEC027", "sendgrid-api-key", "high", r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b", 0),
    ("SEC028", "mailgun-api-key", "medium", r"\bkey-[0-9a-f]{32}\b", 0),
    ("SEC029", "mailchimp-api-key", "medium", r"\b[0-9a-f]{32}-us\d{1,2}\b", 0),
    ("SEC030", "npm-access-token", "critical", r"\bnpm_[A-Za-z0-9]{36}\b", 0),
    ("SEC031", "pypi-upload-token", "critical", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}", 0),
    ("SEC032", "docker-hub-pat", "high", r"\bdckr_pat_[A-Za-z0-9_\-]{27,}", 0),
    ("SEC033", "cloudflare-api-token", "high", r"(?i)\b(?:cloudflare|cf)_?api_?(?:token|key)['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{37,40})\b", 1),
    ("SEC034", "cloudflare-origin-ca-key", "high", r"\bv1\.0-[a-f0-9]{24}-[a-f0-9]{146}\b", 0),
    ("SEC035", "supabase-access-token", "critical", r"\bsbp_[a-f0-9]{40}\b", 0),
    ("SEC036", "supabase-secret-key", "critical", r"\bsb_secret_[A-Za-z0-9_\-]{20,}", 0),
    ("SEC037", "digitalocean-token", "high", r"\bdo[por]_v1_[a-f0-9]{64}\b", 0),
    ("SEC038", "heroku-api-key", "high", r"(?i)heroku[\w\-]*['\"]?\s*[:=]\s*['\"]?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", 1),
    ("SEC039", "shopify-token", "high", r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b", 0),
    ("SEC040", "square-token", "high", r"\bsq0(?:atp|csp)-[0-9A-Za-z_\-]{22,43}\b", 0),
    ("SEC041", "braintree-access-token", "critical", r"\baccess_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}\b", 0),
    ("SEC042", "linear-api-key", "medium", r"\blin_api_[A-Za-z0-9]{40}\b", 0),
    ("SEC043", "notion-token", "medium", r"\b(?:secret_[A-Za-z0-9]{43}|ntn_[A-Za-z0-9]{46})\b", 0),
    ("SEC044", "atlassian-api-token", "high", r"\bATATT3[A-Za-z0-9_\-=]{180,}", 0),
    ("SEC045", "azure-storage-account-key", "critical", r"(?i)AccountKey=([A-Za-z0-9+/]{86}==)", 1),
    ("SEC046", "private-key", "critical", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----", 0),
    ("SEC047", "json-web-token", "medium", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", 0),
    ("SEC048", "database-url-with-password", "high", r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql)://[^\s:/@'\"]+:([^\s@'\"]{3,})@[^\s'\"]+", 1),
    ("SEC049", "url-with-basic-auth", "medium", r"\bhttps?://[^\s:/@'\"]+:([^\s@'\"]{6,})@[A-Za-z0-9.\-]+", 1),
    ("SEC050", "mapbox-secret-token", "high", r"\bsk\.eyJ[A-Za-z0-9_\-]{50,}\.[A-Za-z0-9_\-]{20,}", 0),
    ("SEC051", "new-relic-api-key", "medium", r"\bNRAK-[A-Z0-9]{27}\b", 0),
    ("SEC052", "age-secret-key", "critical", r"\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b", 0),
    ("SEC053", "sentry-auth-token", "medium", r"\bsntrys_[A-Za-z0-9+/=_\-]{60,}", 0),
    ("SEC054", "vault-token", "high", r"\bhvs\.[A-Za-z0-9_\-]{90,}", 0),
    ("SEC055", "doppler-token", "high", r"\bdp\.(?:st|ct|sa|scim|audit)\.[A-Za-z0-9_\-]{40,}", 0),
]

RULES: dict[str, Rule] = {
    rid: Rule(rid, name, sev, "secret", f"Hardcoded {name.replace('-', ' ')}",
              "Revoke and rotate the credential now, remove it from the code (and git history), and load it from a secret manager or environment variable.")
    for rid, name, sev, _, _ in _SPECS
}
RULES["SEC100"] = Rule("SEC100", "generic-high-entropy-secret", "medium", "secret",
                       "High-entropy value assigned to a secret-looking variable",
                       "Move the value to a secret manager / environment variable; if it is not a secret, add `reposentinel:ignore` on the line.")

COMPILED = [(rid, re.compile(rx), group) for rid, _, _, rx, group in _SPECS]

GENERIC_RX = re.compile(
    r"(?i)([A-Za-z0-9_.\-]*(?:secret|token|api[_-]?key|apikey|passw(?:or)?d|passwd|pwd|auth[_-]?key|private[_-]?key|access[_-]?key|client[_-]?secret)[A-Za-z0-9_.\-]*)"
    r"['\"]?\s*(?::=|=>|[:=])\s*['\"]([^'\"\s]{12,})['\"]")
PLACEHOLDER_RX = re.compile(
    r"(?i)(example|sample|dummy|placeholder|changeme|change_me|your[_-]|xxxx|\*\*\*|<[^>]*>|\$\{|\{\{|%\(|redacted|"
    r"process\.env|os\.environ|getenv|0123456789|abcdefgh|1234567890|test[_-]?key|not[_-]?a[_-]?real)")
INLINE_ALLOW_RX = re.compile(r"(?i)(reposentinel:ignore|pragma:\s*allowlist\s+secret|gitleaks:allow|nosec)")


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq = {c: value.count(c) for c in set(value)}
    n = len(value)
    return -sum(k / n * math.log2(k / n) for k in freq.values())


def scan_line(line: str, file: str, lineno: int, *, entropy: bool = True, commit: str | None = None) -> list[Finding]:
    if INLINE_ALLOW_RX.search(line):
        return []
    findings: list[Finding] = []
    spans: list[tuple[int, int]] = []
    for rid, rx, group in COMPILED:
        for m in rx.finditer(line):
            secret = m.group(group) or m.group(0)
            if PLACEHOLDER_RX.search(m.group(0)):
                continue
            if any(s <= m.start() < e for s, e in spans):
                continue
            spans.append((m.start(), m.end()))
            rule = RULES[rid]
            findings.append(Finding(rid, rule.name, rule.severity, "secret", f"{rule.summary} detected", file, lineno,
                                    redact(secret), commit, rule.remediation, secret))
    if entropy:
        for m in GENERIC_RX.finditer(line):
            value = m.group(2)
            if any(s <= m.start(2) < e for s, e in spans) or PLACEHOLDER_RX.search(value):
                continue
            ent = shannon_entropy(value)
            if ent < 3.5 or value.isalpha() or re.fullmatch(r"[a-z_.\-]+", value):
                continue
            rule = RULES["SEC100"]
            findings.append(Finding("SEC100", rule.name, rule.severity, "secret",
                                    f"'{m.group(1)}' holds a high-entropy value (entropy {ent:.2f} bits/char)", file, lineno,
                                    redact(value), commit, rule.remediation, value))
    return findings


def scan_text(text: str, file: str, *, entropy: bool = True) -> list[Finding]:
    out: list[Finding] = []
    for i, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000:
            line = line[:4000]
        out += scan_line(line, file, i, entropy=entropy)
    return out
