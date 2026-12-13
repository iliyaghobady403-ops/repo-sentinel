#!/usr/bin/env bash
# Regenerate assets/demo.svg from a real scan of the generated demo repository.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
DEMO="$(mktemp -d)/demo-repo"
python3 examples/generate_demo_repo.py "$DEMO" >/dev/null
(cd "$DEMO" && FORCE_COLOR=1 PYTHONPATH="$ROOT/src" python3 -m reposentinel . || true) \
  | python3 tools/ansi2svg.py --title "repo-sentinel — demo-repo" --prompt "repo-sentinel ." --max-lines 52 > assets/demo.svg
(cd "$DEMO" && PYTHONPATH="$ROOT/src" python3 -m reposentinel . -f html -o "$ROOT/assets/sample-report.html" --fail-on none)
echo "assets regenerated"
