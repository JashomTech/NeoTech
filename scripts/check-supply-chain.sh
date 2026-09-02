#!/usr/bin/env bash
# check-supply-chain.sh — structural tripwire for supply-chain tampering.
#
# Detects the SHAPE of an attack, not the secrecy of a value, so it fires even
# when secret scanners pass (a base64 URL is not a recognisable credential).
#
# Trips on any one of:
#   1. a tracked .env / .env.* file (secrets committed)
#   2. .env / .env.local removed from .gitignore
#   3. import-time remote-code-execution: atob(process.env...) + fetch + eval,
#      Function(atob(...)), eval(atob(...)), or eval of a fetched response
#   4. an npm lifecycle hook (pre/post-install, prepare) that shells out,
#      pipes curl|wget to a shell, or evals
#   5. a non-.sample git hook committed into the tree
#
# Usage:
#   ./scripts/check-supply-chain.sh            # scan whole tree (CI)
#   ./scripts/check-supply-chain.sh --staged   # scan staged files only (hook)
# Exit: 0 = clean, 1 = violation(s) found.

set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

MODE="${1:-full}"
VIOLATIONS=0
fail() { echo "❌ $1"; VIOLATIONS=1; }

# Which files to inspect.
if [ "$MODE" = "--staged" ]; then
  FILES=$(git diff --cached --name-only --diff-filter=ACM 2>/dev/null || true)
else
  FILES=$(git ls-files 2>/dev/null || find . -type f -not -path './.git/*')
fi

# ── 1. No tracked env file (templates allowed) ──────────────────────────────
while IFS= read -r f; do
  [ -z "$f" ] && continue
  case "$f" in
    *.example|*.sample|*.template|*.example.*|*.dist) continue ;;
    .env.production|.env.staging) continue ;;   # deploy placeholders (REPLACE_ME)
  esac
  case "$f" in
    .env|.env.*|*/.env|*/.env.*)
      fail "tracked env file: $f  (secrets must never be committed)" ;;
  esac
done <<< "$FILES"

# ── 2. .gitignore must still ignore env files ───────────────────────────────
if [ -f .gitignore ]; then
  grep -qE '^\s*\.env(\.local|\*)?\s*$|^\s*\*\.env\s*$|^\s*\.env(\s|$)' .gitignore \
    || fail ".gitignore no longer ignores .env — someone may be preparing to commit secrets"
else
  fail "no .gitignore present — add one that ignores .env"
fi

# ── 3. Import-time RCE patterns in source ───────────────────────────────────
SRC=$(printf '%s\n' "$FILES" | grep -E '\.(js|cjs|mjs|ts|tsx|jsx)$' || true)
if [ -n "$SRC" ]; then
  while IFS= read -r f; do
    [ -f "$f" ] || continue
    if grep -nEq 'eval\(atob|Function\(atob|atob\(process\.env|eval\(await|eval\([a-zA-Z_]*[Rr]es(ponse|p)?|eval\(proxyInfo' "$f"; then
      fail "possible import-time RCE (decode+eval / eval-of-fetch) in: $f"
      grep -nE 'eval\(atob|Function\(atob|atob\(process\.env|eval\(await|eval\(proxyInfo' "$f" | head -3 | sed 's/^/      /'
    fi
  done <<< "$SRC"
fi

# ── 4. Dangerous npm lifecycle hooks ────────────────────────────────────────
PKGS=$(printf '%s\n' "$FILES" | grep -E '(^|/)package\.json$' || true)
if [ -n "$PKGS" ]; then
  while IFS= read -r pj; do
    [ -f "$pj" ] || continue
    if grep -nE '"(preinstall|postinstall|install|prepare)"\s*:' "$pj" \
       | grep -iqE 'curl|wget|\|\s*(sh|bash)|eval|base64\s+-d|node\s+-e|-e\s+["'\'']'; then
      fail "suspicious npm lifecycle hook in: $pj"
      grep -nE '"(preinstall|postinstall|install|prepare)"\s*:' "$pj" | sed 's/^/      /'
    fi
  done <<< "$PKGS"
fi

# ── 5. Committed non-sample git hooks ───────────────────────────────────────
while IFS= read -r f; do
  case "$f" in
    .git/hooks/*|*.sample) continue ;;
    */hooks/pre-commit|*/hooks/pre-push|*/hooks/post-*|*/hooks/pre-*)
      # allow our own managed .githooks/ dir
      case "$f" in .githooks/*) continue ;; esac
      fail "committed git hook outside .githooks/: $f" ;;
  esac
done <<< "$FILES"

if [ "$VIOLATIONS" -eq 0 ]; then
  echo "✅ supply-chain check clean"
else
  echo ""
  echo "Supply-chain check FAILED. If a finding is a false positive, fix the"
  echo "pattern or narrow the rule in scripts/check-supply-chain.sh — do not"
  echo "delete the check."
fi
exit "$VIOLATIONS"
