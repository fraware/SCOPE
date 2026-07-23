#!/usr/bin/env bash
# Clone or update AKTA / PF-Core / PCS siblings into a predictable layout.
#
# Usage:
#   bash scripts/clone_sibling_contracts.sh
#   SIBLINGS_ROOT=$HOME/siblings bash scripts/clone_sibling_contracts.sh
#
# Clone URLs (first non-empty wins per sibling):
#   PF_CORE_REPO / PF_CORE_REPO_CLONE_URL
#   PCS_CORE_REPO / PCS_CORE_REPO_CLONE_URL
#   AKTA_REPO / AKTA_REPO_CLONE_URL
#
# Optional defaults when URLs are unset (override with env):
#   DEFAULT_PF_CORE_REPO_CLONE_URL, DEFAULT_PCS_CORE_REPO_CLONE_URL,
#   DEFAULT_AKTA_REPO_CLONE_URL
#
# Prints export lines for PF_CORE_REPO_PATH / PCS_CORE_REPO_PATH / AKTA_REPO_PATH.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SIBLINGS_ROOT="${SIBLINGS_ROOT:-$(cd "$ROOT/.." && pwd)/siblings}"

mkdir -p "$SIBLINGS_ROOT"

_resolve_url() {
  local primary="$1" alias_name="$2" default_name="$3"
  if [[ -n "${!primary:-}" ]]; then
    echo "${!primary}"
  elif [[ -n "${!alias_name:-}" ]]; then
    echo "${!alias_name}"
  elif [[ -n "${!default_name:-}" ]]; then
    echo "${!default_name}"
  else
    echo ""
  fi
}

_clone_or_update() {
  local url="$1" dest="$2" label="$3"
  if [[ -z "$url" ]]; then
    echo "Skipping $label (no clone URL set)" >&2
    return 1
  fi
  if [[ -d "$dest/.git" ]]; then
    echo "Updating $label at $dest" >&2
    git -C "$dest" fetch --depth 1 origin
    # Prefer default branch tip; fall back to current HEAD if fetch-only shallow.
    if git -C "$dest" rev-parse --verify --quiet origin/HEAD >/dev/null; then
      git -C "$dest" reset --hard origin/HEAD
    else
      git -C "$dest" pull --ff-only || true
    fi
  elif [[ -d "$dest" ]]; then
    echo "ERROR: $dest exists but is not a git checkout" >&2
    return 1
  else
    echo "Cloning $label from $url -> $dest" >&2
    git clone --depth 1 "$url" "$dest"
  fi
  return 0
}

PF_URL="$(_resolve_url PF_CORE_REPO PF_CORE_REPO_CLONE_URL DEFAULT_PF_CORE_REPO_CLONE_URL)"
PCS_URL="$(_resolve_url PCS_CORE_REPO PCS_CORE_REPO_CLONE_URL DEFAULT_PCS_CORE_REPO_CLONE_URL)"
AKTA_URL="$(_resolve_url AKTA_REPO AKTA_REPO_CLONE_URL DEFAULT_AKTA_REPO_CLONE_URL)"

PF_DEST="$SIBLINGS_ROOT/pf-core"
PCS_DEST="$SIBLINGS_ROOT/pcs-core"
AKTA_DEST="$SIBLINGS_ROOT/akta"

cloned_any=0
if _clone_or_update "$PF_URL" "$PF_DEST" "PF-Core"; then
  echo "export PF_CORE_REPO_PATH=$PF_DEST"
  cloned_any=1
fi
if _clone_or_update "$PCS_URL" "$PCS_DEST" "PCS"; then
  echo "export PCS_CORE_REPO_PATH=$PCS_DEST"
  cloned_any=1
fi
if _clone_or_update "$AKTA_URL" "$AKTA_DEST" "AKTA"; then
  echo "export AKTA_REPO_PATH=$AKTA_DEST"
  cloned_any=1
fi

if [[ "$cloned_any" -eq 0 ]]; then
  cat >&2 <<'EOF'
No sibling clone URLs configured.

Set one of:
  PF_CORE_REPO / PF_CORE_REPO_CLONE_URL
  PCS_CORE_REPO / PCS_CORE_REPO_CLONE_URL
  AKTA_REPO / AKTA_REPO_CLONE_URL

Or point existing checkouts:
  export PF_CORE_REPO_PATH=/path/to/pf-core
  export PCS_CORE_REPO_PATH=/path/to/pcs-core
  export AKTA_REPO_PATH=/path/to/akta

See docs/env.institutional.example and docs/production_deployment.md.
EOF
  exit 1
fi

echo "# Siblings root: $SIBLINGS_ROOT" >&2
echo "# Eval exports: eval \"\$(bash scripts/clone_sibling_contracts.sh)\"" >&2
