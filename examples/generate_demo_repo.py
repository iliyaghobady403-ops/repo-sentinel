#!/usr/bin/env python3
"""Create an intentionally insecure demo repository for repo-sentinel.

The fake credentials are assembled at runtime from fragments so that this file itself never
contains a token-shaped string (keeps push protection and other scanners quiet).
All values are random and NOT real credentials.

    python examples/generate_demo_repo.py /tmp/demo-repo
    repo-sentinel /tmp/demo-repo
"""
import sys
from pathlib import Path


def j(*parts: str) -> str:
    return "".join(parts)


FILES = {
    "app/config.py": "\n".join([
        "# Application settings (demo — every value below is fake)",
        f'AWS_ACCESS_KEY_ID = "{j("AK", "IA", "Z7Q4M2X9P1R6T3V8")}"',
        f'AWS_SECRET_ACCESS_KEY = "{j("q8Lr2Vn5Tz", "Hb7Wc1Ks9Ym", "4Pd6Fg3Jx0R", "aEoUi2Nb")}"',
        f'STRIPE_KEY = "{j("sk_", "live_", "4eC39HqLyjWDarjtT1zdp7dc")}"',
        f'GITHUB_TOKEN = "{j("gh", "p_", "R7xK2mQ9vL4tN8wP1sZ6yB3cF5hJ0dG2aE9u")}"',
        f'TELEGRAM_BOT = "{j("7012345678", ":AA", "Hk3Lm9Qx2Vb7Nc4Zp8Rt1Wy6Sd0Fg5Ju2")}"',
        f'DATABASE_URL = "{j("postgres", "ql://", "app:", "S3cr3tPassw0rd", "@db.internal:5432/prod")}"',
        f'session_secret = "{j("f9A2", "kQ7zL1", "pX8mR3vT")}"',
        'DEBUG_TOKEN = "changeme"  # placeholder, ignored',
        "",
    ]),
    ".env": f"OPENAI_API_KEY={j('sk-', 'proj-', 'Xr4Tq9Lm2Vz7Kp1Nw8Bs3Hd6Jf0Gy5Ca2Ue7Io4Pl9Mn')}\n",
    "deploy/id_deploy": j("-----BEGIN ", "OPENSSH PRIVATE KEY-----\n", "b3BlbnNzaC1rZXktdjEAAAAA (truncated demo key)\n", "-----END ", "OPENSSH PRIVATE KEY-----\n"),
    "Dockerfile": "\n".join([
        "FROM node:latest",
        "ENV API_TOKEN=demo-static-token-value",
        "ARG NPM_TOKEN",
        "ADD https://example.com/tools/installer.tar.gz /opt/",
        "RUN curl -fsSL https://example.com/setup.sh | bash",
        "RUN chmod -R 777 /app",
        "COPY . .",
        'CMD ["node", "server.js"]',
        "",
    ]),
    ".github/workflows/pr-triage.yml": "\n".join([
        "name: PR triage",
        "on:",
        "  pull_request_target:",
        "    types: [opened, synchronize]",
        "  issues:",
        "    types: [opened]",
        "jobs:",
        "  triage:",
        "    runs-on: ubuntu-latest",
        "    steps:",
        "      - uses: actions/checkout@v4",
        "        with:",
        "          ref: " + "$" + "{{ github.event.pull_request.head.sha }}",
        "      - uses: tj-actions/changed-files@v44",
        "      - uses: some-org/label-bot@main",
        "      - name: Greet",
        "        run: |",
        '          echo "Thanks for: ' + "$" + '{{ github.event.issue.title }}"',
        "          echo " + "$" + "{{ secrets.DEPLOY_TOKEN }}",
        "      - run: npm ci && npm test",
        "",
    ]),
}


def main() -> int:
    target = Path(sys.argv[1] if len(sys.argv) > 1 else "demo-repo")
    for rel, content in FILES.items():
        p = target / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    print(f"demo repository written to {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
