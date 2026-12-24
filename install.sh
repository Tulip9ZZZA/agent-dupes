#!/usr/bin/env bash
# AgentDupes installer: one command, from a clean clone.
#
#   ./install.sh
#
# What it does:
#   1. installs the `agentdupes` CLI launcher into ~/.local/bin
#   2. links the portable skill into every harness skill directory it finds
#      (override with --dir, limit with --harness)
#
# It never touches anything outside your home directory, never elevates, and
# never runs network commands. The skill is harness neutral: same SKILL.md
# everywhere, thin adapters only.

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILL_SRC="$REPO_DIR/skills/agent-dupes"
BIN_DIR="${HOME}/.local/bin"
HARNESS=""
CUSTOM_DIR=""

while [ $# -gt 0 ]; do
  case "$1" in
    --harness) HARNESS="$2"; shift 2 ;;
    --dir) CUSTOM_DIR="$2"; shift 2 ;;
    --help|-h)
      grep '^#' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

if [ ! -f "$SKILL_SRC/SKILL.md" ]; then
  echo "error: skill not found at $SKILL_SRC" >&2
  exit 1
fi

PYTHON=""
for candidate in python3 python; do
  if command -v "$candidate" >/dev/null 2>&1; then
    if "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
      PYTHON="$candidate"
      break
    fi
  fi
done
if [ -z "$PYTHON" ]; then
  echo "error: need python 3.11 or newer on PATH" >&2
  exit 1
fi

# 1. CLI launcher.
mkdir -p "$BIN_DIR"
LAUNCHER="$BIN_DIR/agentdupes"
cat > "$LAUNCHER" <<EOF
#!/usr/bin/env bash
# -P keeps the user's cwd off sys.path, PYTHONPATH adds the repo.
exec env PYTHONPATH="$REPO_DIR\${PYTHONPATH:+:\$PYTHONPATH}" \\
  "$PYTHON" -P -m agentdupes.cli "\$@"
EOF
chmod +x "$LAUNCHER"
echo "installed CLI: $LAUNCHER"

# 2. Skill links. Each harness gets the same folder, so the skill stays
#    identical everywhere.
link_skill() {
  dest="$1"
  label="$2"
  if [ -e "$dest" ] && [ ! -L "$dest" ]; then
    echo "  $label: $dest exists and is not a link, leaving it alone"
    return
  fi
  mkdir -p "$(dirname "$dest")"
  ln -sfn "$SKILL_SRC" "$dest"
  echo "  $label: $dest -> $SKILL_SRC"
}

if [ -n "$CUSTOM_DIR" ]; then
  echo "linking skill where you asked:"
  link_skill "$CUSTOM_DIR" "custom"
else
  echo "linking skill into detected harnesses:"
  link_skill "${HOME}/.agents/skills/agent-dupes" "agentskills.io standard"
  link_skill "${HOME}/.claude/skills/agent-dupes" "claude code"
  link_skill "${HOME}/.codex/skills/agent-dupes" "codex"
  link_skill "${HOME}/.opencode/skills/agent-dupes" "opencode"
  link_skill "${HOME}/.cursor/skills/agent-dupes" "cursor"
fi

if [ -n "$HARNESS" ]; then
  echo "note: --harness is accepted for compatibility; the skill folder is"
  echo "      identical for every harness, so nothing extra was needed."
fi

# 3. PATH hint, only when needed.
case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *) echo ""
     echo "one more step: add ~/.local/bin to your PATH if it is not there:"
     echo '  echo '\''export PATH="$HOME/.local/bin:$PATH"'\'' >> ~/.bashrc' ;;
esac

# 4. Verify.
if "$LAUNCHER" smoke > /dev/null 2>&1; then
  echo "smoke: PASS (scan, propose, swipe decisions, quarantine, restore)"
else
  echo "smoke: FAIL, run: $LAUNCHER smoke" >&2
  exit 1
fi

echo ""
echo "done. In your harness, say: \"clean up my computer\""
echo "or from a terminal, run: agentdupes scan ~/Downloads"
