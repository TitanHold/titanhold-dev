#!/usr/bin/env bash
set -euo pipefail

# Enroll a TitanHold-Dev guest VM with Cloudflare Tunnel, Cloudflare Access Service Tokens,
# and live TitanHold-Intel (https://ops.titanhold.ca). Secrets are read from environment
# variables or silent stdin prompts — never passed via command-line arguments or jq --arg.

NODE_ID=""
INTEL_URL="https://ops.titanhold.ca"
HOST_OS="windows"
ENVIRONMENT="dev"
SSH_CA_FILE=""
GIT_NAME=""
GIT_EMAIL=""
AGY_USER="${TITANHOLD_USER:-titanhold}"
ENABLE_TASK_WORKER="false"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<'EOF'
Usage: sudo enroll-node.sh --node-id <id> [options]

Options:
  --node-id <id>          Lowercase agent/node ID (^[a-z0-9][a-z0-9._-]{0,61}[a-z0-9]$, no '..')
  --intel-url <url>       TitanHold-Intel HTTPS base URL (default: https://ops.titanhold.ca)
  --host-os <os>          Host OS family: windows | linux | mac_os (default: windows)
  --environment <env>     Deployment environment label (default: dev)
  --ssh-ca-file <path>    Optional path to Cloudflare SSH CA public key to trust
  --git-name <name>       Optional non-secret git global user.name for the guest operator
  --git-email <email>     Optional non-secret git global user.email for the guest operator
  --agy-user <user>       Guest Linux user running agy (default: titanhold)
  --enable-task-worker    Enable opt-in titanhold-task-worker.timer to poll ops.titanhold.ca
  -h, --help              Show this help message

Required secrets (via environment or silent prompt):
  TUNNEL_TOKEN
  CF_ACCESS_CLIENT_ID
  CF_ACCESS_CLIENT_SECRET

Optional secrets (via environment; never argv):
  TITANHOLD_INTEL_HMAC_KEY
  CLOUDFLARE_API_TOKEN    Optional scoped token for unattended cf CLI (saved to 0600 ~/.config/titanhold/cf.env)
  CLOUDFLARE_ACCOUNT_ID   Optional account ID paired with CLOUDFLARE_API_TOKEN
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --node-id) NODE_ID="${2:-}"; shift 2 ;;
    --intel-url) INTEL_URL="${2:-}"; shift 2 ;;
    --host-os) HOST_OS="${2:-}"; shift 2 ;;
    --environment) ENVIRONMENT="${2:-}"; shift 2 ;;
    --ssh-ca-file) SSH_CA_FILE="${2:-}"; shift 2 ;;
    --git-name) GIT_NAME="${2:-}"; shift 2 ;;
    --git-email) GIT_EMAIL="${2:-}"; shift 2 ;;
    --agy-user) AGY_USER="${2:-}"; shift 2 ;;
    --enable-task-worker) ENABLE_TASK_WORKER="true"; shift ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: enroll-node.sh must run as root" >&2
  exit 1
fi

if [[ ! "${NODE_ID}" =~ ^[a-z0-9][a-z0-9._-]{0,61}[a-z0-9]$ ]] || [[ "${NODE_ID}" == *".."* ]]; then
  echo "error: invalid --node-id '${NODE_ID}'; expected ^[a-z0-9][a-z0-9._-]{0,61}[a-z0-9]$ without '..'" >&2
  exit 1
fi

if [[ ! "${ENVIRONMENT}" =~ ^[a-z0-9_-]{1,32}$ ]]; then
  echo "error: invalid --environment '${ENVIRONMENT}'; expected ^[a-z0-9_-]{1,32}$" >&2
  exit 1
fi

if [[ ! "${AGY_USER}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
  echo "error: invalid --agy-user '${AGY_USER}'; expected ^[a-z_][a-z0-9_-]{0,31}$" >&2
  exit 1
fi

if ! id "${AGY_USER}" >/dev/null 2>&1; then
  echo "error: --agy-user '${AGY_USER}' does not exist" >&2
  exit 1
fi

if [[ ! "${INTEL_URL}" =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/.*)?$ ]] \
  || [[ "${INTEL_URL}" =~ [[:space:][:cntrl:]] ]] \
  || [[ "${INTEL_URL}" == *'"'* || "${INTEL_URL}" == *"'"* || "${INTEL_URL}" == *'\'* ]]; then
  echo "error: --intel-url must be a valid https:// URL without whitespace, quotes, backslashes, or embedded credentials" >&2
  exit 1
fi

if [[ "${GIT_NAME}" == *$'\n'* || "${GIT_NAME}" == *$'\r'* || "${GIT_EMAIL}" == *$'\n'* || "${GIT_EMAIL}" == *$'\r'* ]]; then
  echo "error: --git-name and --git-email must not contain newline characters" >&2
  exit 1
fi

case "${HOST_OS}" in
  windows|linux|mac_os) ;;
  *)
    echo "error: --host-os must be one of: windows, linux, mac_os" >&2
    exit 1
    ;;
esac

read_secret_if_unset() {
  local var_name="$1"
  local prompt_label="$2"
  local current="${!var_name:-}"
  if [[ -z "${current}" ]]; then
    read -rsp "${prompt_label}: " current
    echo >&2
    if [[ -z "${current}" ]]; then
      echo "error: ${var_name} cannot be empty" >&2
      exit 1
    fi
    printf -v "${var_name}" '%s' "${current}"
  fi
}

read_secret_if_unset TUNNEL_TOKEN "Enter Cloudflare TUNNEL_TOKEN"
read_secret_if_unset CF_ACCESS_CLIENT_ID "Enter CF_ACCESS_CLIENT_ID"
read_secret_if_unset CF_ACCESS_CLIENT_SECRET "Enter CF_ACCESS_CLIENT_SECRET"

AGY_HOME="/home/${AGY_USER}"
TITANHOLD_CFG_DIR="${AGY_HOME}/.config/titanhold"
ACCESS_JSON="${TITANHOLD_CFG_DIR}/access-token-mcp.json"
HARNESS_KEY_JSON="${TITANHOLD_CFG_DIR}/harness-key.json"
CF_ENV_FILE="${TITANHOLD_CFG_DIR}/cf.env"
AGY_CFG_DIR="${AGY_HOME}/.gemini/config"
AGY_CFG_FILE="${AGY_CFG_DIR}/config.json"
AGY_MCP_FILE="${AGY_CFG_DIR}/mcp_config.json"

install -d -m 0750 -o root -g "${AGY_USER}" /etc/titanhold-dev
install -d -m 0700 -o root -g root /var/lib/titanhold-dev /var/lib/titanhold-dev/spool
# Create parent ~/.config and ~/.gemini owned by AGY_USER first; otherwise
# `install -d` creates missing parents as root:root and blocks `agy` login.
install -d -m 0700 -o "${AGY_USER}" -g "${AGY_USER}" "${AGY_HOME}/.config" "${TITANHOLD_CFG_DIR}"
install -d -m 0700 -o "${AGY_USER}" -g "${AGY_USER}" "${AGY_HOME}/.gemini" "${AGY_CFG_DIR}"

echo "[1/6] Writing non-secret /etc/titanhold-dev/node.toml (0640)..."
TMP_CFG=""
TMP_SEC=""
TMP_ACC=""
TMP_CF=""
TMP_JSON=""
TMP_MCP=""
cleanup_tmp_files() {
  local f
  for f in "${TMP_CFG}" "${TMP_SEC}" "${TMP_ACC}" "${TMP_CF}" "${TMP_JSON}" "${TMP_MCP}"; do
    if [[ -n "${f}" && -f "${f}" ]]; then
      rm -f "${f}"
    fi
  done
}
trap cleanup_tmp_files EXIT

TMP_CFG="$(mktemp /etc/titanhold-dev/.node.toml.XXXXXX)"
ENROLL_NODE_ID="${NODE_ID}" \
ENROLL_ENVIRONMENT="${ENVIRONMENT}" \
ENROLL_HOST_OS="${HOST_OS}" \
ENROLL_INTEL_URL="${INTEL_URL%/}" \
ENROLL_WORKSPACE_PATH="${AGY_HOME}" \
ENROLL_AGY_USER="${AGY_USER}" \
ENROLL_ACCESS_JSON="${ACCESS_JSON}" \
ENROLL_HARNESS_KEY_JSON="${HARNESS_KEY_JSON}" \
ENROLL_OUT_PATH="${TMP_CFG}" \
python3 - <<'PY'
import json
import os
from pathlib import Path

def toml_str(val: str) -> str:
    # JSON basic string escaping is compatible with TOML basic strings for UTF-8 input.
    return json.dumps(val, ensure_ascii=False)

lines = [
    f"node_id = {toml_str(os.environ['ENROLL_NODE_ID'])}",
    f"environment = {toml_str(os.environ['ENROLL_ENVIRONMENT'])}",
    f"host_os = {toml_str(os.environ['ENROLL_HOST_OS'])}",
    f"intel_base_url = {toml_str(os.environ['ENROLL_INTEL_URL'])}",
    "allow_insecure_loopback = false",
    "heartbeat_interval_secs = 60",
    "request_timeout_secs = 15",
    'spool_dir = "/var/lib/titanhold-dev/spool"',
    "max_spool_entries = 256",
    f"workspace_path = {toml_str(os.environ['ENROLL_WORKSPACE_PATH'])}",
    'cloudflared_metrics_url = "http://127.0.0.1:20241/metrics"',
    'ssh_ca_path = "/etc/ssh/cloudflare_ssh_ca.pub"',
    f"agy_user = {toml_str(os.environ['ENROLL_AGY_USER'])}",
    'agy_sdk_python = "/opt/titanhold-dev/venv/bin/python"',
    "directives_enabled = true",
    'harness_type = "agy"',
    'model_family = "google"',
    'capabilities = ["cloudflare", "docs", "git", "linux", "node", "ops", "python", "research", "rust", "typescript"]',
    f"access_token_json_path = {toml_str(os.environ['ENROLL_ACCESS_JSON'])}",
    f"harness_key_path = {toml_str(os.environ['ENROLL_HARNESS_KEY_JSON'])}",
    "watchdog_enabled = false",
    "watchdog_ttl_secs = 3600",
]
Path(os.environ["ENROLL_OUT_PATH"]).write_text("\n".join(lines) + "\n", encoding="utf-8")
PY
chown root:"${AGY_USER}" "${TMP_CFG}"
chmod 0640 "${TMP_CFG}"
mv "${TMP_CFG}" /etc/titanhold-dev/node.toml
TMP_CFG=""

echo "[2/6] Writing secret /etc/titanhold-dev/secrets.env and 0600 access-token-mcp.json..."
OLD_UMASK="$(umask)"
umask 077
TMP_SEC="$(mktemp /etc/titanhold-dev/.secrets.env.XXXXXX)"
{
  printf 'TUNNEL_TOKEN=%s\n' "${TUNNEL_TOKEN}"
  printf 'CF_ACCESS_CLIENT_ID=%s\n' "${CF_ACCESS_CLIENT_ID}"
  printf 'CF_ACCESS_CLIENT_SECRET=%s\n' "${CF_ACCESS_CLIENT_SECRET}"
  if [[ -n "${TITANHOLD_INTEL_HMAC_KEY:-}" ]]; then
    printf 'TITANHOLD_INTEL_HMAC_KEY=%s\n' "${TITANHOLD_INTEL_HMAC_KEY}"
  fi
} > "${TMP_SEC}"
chown root:root "${TMP_SEC}"
chmod 0600 "${TMP_SEC}"
mv "${TMP_SEC}" /etc/titanhold-dev/secrets.env

# Pass secrets via environment into jq (env.JQ_CID / env.JQ_CSEC), never via CLI argv.
TMP_ACC="$(mktemp "${TITANHOLD_CFG_DIR}/.access-token-mcp.json.XXXXXX")"
JQ_CID="${CF_ACCESS_CLIENT_ID}" JQ_CSEC="${CF_ACCESS_CLIENT_SECRET}" \
  jq -n '{client_id: env.JQ_CID, client_secret: env.JQ_CSEC}' > "${TMP_ACC}"
chown "${AGY_USER}:${AGY_USER}" "${TMP_ACC}"
chmod 0600 "${TMP_ACC}"
mv "${TMP_ACC}" "${ACCESS_JSON}"

CF_ENV_WRITTEN="false"
if [[ -n "${CLOUDFLARE_API_TOKEN:-}" ]]; then
  TMP_CF="$(mktemp "${TITANHOLD_CFG_DIR}/.cf.env.XXXXXX")"
  {
    printf 'CLOUDFLARE_API_TOKEN=%s\n' "${CLOUDFLARE_API_TOKEN}"
    if [[ -n "${CLOUDFLARE_ACCOUNT_ID:-}" ]]; then
      printf 'CLOUDFLARE_ACCOUNT_ID=%s\n' "${CLOUDFLARE_ACCOUNT_ID}"
    fi
  } > "${TMP_CF}"
  chown "${AGY_USER}:${AGY_USER}" "${TMP_CF}"
  chmod 0600 "${TMP_CF}"
  mv "${TMP_CF}" "${CF_ENV_FILE}"
  CF_ENV_WRITTEN="true"
fi
umask "${OLD_UMASK}"

echo "[2b/6] Configuring non-secret git defaults for ${AGY_USER}..."
su - "${AGY_USER}" -c '
  set -euo pipefail
  git config --global init.defaultBranch main
  git config --global pull.rebase true
  git config --global core.autocrlf input
  git config --global fetch.prune true
'
if [[ -n "${GIT_NAME}" ]]; then
  sudo -u "${AGY_USER}" -H git config --global user.name "${GIT_NAME}"
fi
if [[ -n "${GIT_EMAIL}" ]]; then
  sudo -u "${AGY_USER}" -H git config --global user.email "${GIT_EMAIL}"
fi

echo "[3/6] Configuring optional Cloudflare SSH CA trust..."
if [[ -n "${SSH_CA_FILE}" ]]; then
  if [[ ! -f "${SSH_CA_FILE}" ]]; then
    echo "error: --ssh-ca-file not found: ${SSH_CA_FILE}" >&2
    exit 1
  fi
  install -m 0644 -o root -g root "${SSH_CA_FILE}" /etc/ssh/cloudflare_ssh_ca.pub
  cat > /etc/ssh/sshd_config.d/98-titanhold-cloudflare-ca.conf <<'EOF'
# Managed by TitanHold-Dev enroll-node.sh
TrustedUserCAKeys /etc/ssh/cloudflare_ssh_ca.pub
EOF
  sshd -t
  systemctl reload ssh || systemctl reload sshd || true
fi

echo "[4/6] Seeding cliRemoteControlHostname in ${AGY_CFG_FILE}..."
if [[ -f "${AGY_CFG_FILE}" ]]; then
  TMP_JSON="$(mktemp "${AGY_CFG_DIR}/.config.json.XXXXXX")"
  jq --arg name "${NODE_ID}" '.cliRemoteControlHostname = $name' "${AGY_CFG_FILE}" > "${TMP_JSON}"
  chown "${AGY_USER}:${AGY_USER}" "${TMP_JSON}"
  chmod 0600 "${TMP_JSON}"
  mv "${TMP_JSON}" "${AGY_CFG_FILE}"
else
  jq -n --arg name "${NODE_ID}" '{cliRemoteControlHostname: $name}' > "${AGY_CFG_FILE}"
  chown "${AGY_USER}:${AGY_USER}" "${AGY_CFG_FILE}"
  chmod 0600 "${AGY_CFG_FILE}"
fi

echo "[5/6] Registering zero-secret titanhold-intel stdio MCP bridge in ${AGY_MCP_FILE}..."
if [[ -f "${AGY_MCP_FILE}" ]]; then
  TMP_MCP="$(mktemp "${AGY_CFG_DIR}/.mcp_config.json.XXXXXX")"
  jq '.mcpServers["titanhold-intel"] = {command: "/usr/local/bin/titanhold-devd", args: ["mcp-stdio", "--config", "/etc/titanhold-dev/node.toml"]}' \
    "${AGY_MCP_FILE}" > "${TMP_MCP}"
  chown "${AGY_USER}:${AGY_USER}" "${TMP_MCP}"
  chmod 0600 "${TMP_MCP}"
  mv "${TMP_MCP}" "${AGY_MCP_FILE}"
else
  jq -n '{mcpServers: {"titanhold-intel": {command: "/usr/local/bin/titanhold-devd", args: ["mcp-stdio", "--config", "/etc/titanhold-dev/node.toml"]}}}' \
    > "${AGY_MCP_FILE}"
  chown "${AGY_USER}:${AGY_USER}" "${AGY_MCP_FILE}"
  chmod 0600 "${AGY_MCP_FILE}"
fi

echo "[6/6] Enabling TitanHold-Dev systemd services..."
if command -v titanhold-devd >/dev/null 2>&1; then
  titanhold-devd validate-config --config /etc/titanhold-dev/node.toml
fi
systemctl daemon-reload
systemctl enable --now titanhold-cloudflared.service
systemctl enable titanhold-devd.service
if [[ -f "${HARNESS_KEY_JSON}" ]]; then
  systemctl start titanhold-devd.service
fi
systemctl enable --now agy-remote-control-ensure.service || true
if [[ -x "${SCRIPT_DIR}/configure-tartarus-remote-control.sh" ]]; then
  "${SCRIPT_DIR}/configure-tartarus-remote-control.sh" --user "${AGY_USER}" --skip-if-missing || true
fi
if [[ "${ENABLE_TASK_WORKER}" == "true" ]]; then
  systemctl enable --now titanhold-task-worker.timer || true
fi

if [[ "${CF_ENV_WRITTEN}" == "true" ]]; then
  CF_NEXT_STEP="  5. Optional unattended cf CLI token saved to 0600 ${CF_ENV_FILE} (source on demand; do not shadow OAuth):
       set -a && source ${CF_ENV_FILE} && set +a && cf auth whoami"
else
  CF_NEXT_STEP="  5. Authenticate Cloudflare cf CLI (no token stored on disk unless CLOUDFLARE_API_TOKEN was supplied):
       cf auth login --no-browser
       cf auth whoami"
fi

cat <<EOF

Enrollment complete for node '${NODE_ID}' (${INTEL_URL%/}).

Next steps (run as ${AGY_USER}):
  1. Generate a 15-minute single-use pairing code (thp_*) in https://ops.titanhold.ca/
     (Harnesses & Tasks -> Pair an AI Harness) with agent_id='${NODE_ID}', harness_type='agy', model_family='google'.
  2. Pair this node (saves revocable thk_* key to 0600 ${HARNESS_KEY_JSON}):
       titanhold-devd pair --config /etc/titanhold-dev/node.toml
  3. Start the heartbeat daemon:
       sudo systemctl start titanhold-devd.service
  4. Configure git identity (if --git-name/--git-email were omitted) and authenticate GitHub (zero stored PATs):
       git config --global user.name "Your Name"
       git config --global user.email "you@example.com"
       gh auth login --git-protocol https
       gh auth setup-git
${CF_NEXT_STEP}
  6. Sign in to Antigravity and start persistent Remote Control (supervised by Tartarus when /usr/local/bin/tartarus is installed):
       agy
       agy remote-control start --name "${NODE_ID}"
       agy remote-control status
     (If you install /usr/local/bin/tartarus later, run:
       /opt/titanhold-dev/guest/scripts/configure-tartarus-remote-control.sh && systemctl --user restart antigravity-cli-daemon.service)
  7. Verify health:
       titanhold-devd doctor --config /etc/titanhold-dev/node.toml
  8. Optional: mirror accessible GitHub repos and Cloudflare configs/data locally:
       /opt/titanhold-dev/guest/scripts/sync-workspace.sh --dry-run
       /opt/titanhold-dev/guest/scripts/sync-workspace.sh
  9. Optional: preview and enable the autonomous ops.titanhold.ca task worker timer (disabled by default):
       /opt/titanhold-dev/guest/scripts/run-ops-task.sh --peek-only
       sudo systemctl enable --now titanhold-task-worker.timer
EOF
