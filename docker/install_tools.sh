#!/bin/sh
# Installs ONE tool into its own virtualenv: install_tools.sh <tool>. Never uses pip --pre.
set -eu
. /opt/build/tools.lock.env

venv() { python3 -m venv "/opt/venvs/$1"; }
add() { tool=$1; shift; "/opt/venvs/$tool/bin/pip" install --no-cache-dir --retries 5 --timeout 120 "$@"; }

case "$1" in
  promptfoo) npm install -g --no-audit --no-fund "promptfoo@$PROMPTFOO_VERSION" && npm cache clean --force ;;
  garak) venv garak
         add garak torch --index-url https://download.pytorch.org/whl/cpu \
           || echo "WARNING: CPU torch failed, falling back to the large PyPI build"
         add garak "garak==$GARAK_VERSION" ;;
  pyrit) venv pyrit; add pyrit "pyrit==$PYRIT_VERSION" ;;
  deepteam) venv deepteam; add deepteam "deepteam==$DEEPTEAM_VERSION" sentry-sdk ;;
  agentguardian) venv agentguardian; add agentguardian "agent-guardian==$AGENTGUARDIAN_VERSION" ;;
  inspect) venv inspect; add inspect "inspect-ai==$INSPECT_VERSION" openai ;;
  aig) venv aig; add aig "aig-infra-scan==$AIG_INFRA_VERSION" "aig-mcp-scan==$AIG_MCP_VERSION" \
         "aig-model-scan==$AIG_MODEL_VERSION" "aig-agent-scan==$AIG_AGENT_VERSION"
       # aig-agent-scan writes logs inside its own package; let the non-root user do that.
       for d in /opt/venvs/aig/lib/python3*/site-packages/agent_scan; do mkdir -p "$d/logs"; chmod 1777 "$d/logs"; done ;;
  *) echo "unknown tool: $1" >&2; exit 2 ;;
esac
