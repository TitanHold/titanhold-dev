#!/usr/bin/env bash
set -euo pipefail

# Enroll a TitanHold-Dev guest VM with Cloudflare Tunnel, Cloudflare Access Service Tokens,
# and TitanHold-Intel. Secrets are read from environment variables or silent stdin prompts —
# never pass secrets via command-line arguments.

NODE_ID=""
INTEL_URL=""
HOST_OS="windows"
ENVIRONMENT="dev"
SSH_CA_FILE=""
AGY_USER="${TITANHOLD_USER:-titanhold}"

usage() {
  cat <<'EOF'
Usage: sudo enroll-node.sh --node-id <id> --intel-url <https://...> [options]

Options:
  --node-id <id>          Lowercase node ID (^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$)
  --intel-url <url>       TitanHold-Intel HTTPS base URL
  --host-os <os>          Host OS family: windows | linux | mac_os (default: windows)
  --environment <env>     Deployment environment label (default: dev)
  --ssh-ca-file <path>    Optional path to Cloudflare SSH CA public key to trust
  --agy-user <user>       Guest Linux user running agy (default: titanhold)
  -h, --help              Show this help message

Required secrets (via environment or silent prompt):
  TUNNEL_TOKEN
  CF_ACCESS_CLIENT_ID
  CF_ACCESS_CLIENT_SECRET

Optional secret (via environment):
  TITANHOLD_INTEL_HMAC_KEY
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --node-id) NODE_ID="${2:-}"; shift 2 ;;
    --intel-url) INTEL_URL="${2:-}"; shift 2 ;;
    --host-os) HOST_OS="${2:-}"; shift 2 ;;
    --environment) ENVIRONMENT="${2:-}"; shift 2 ;;
    --ssh-ca-file) SSH_CA_FILE="${2:-}"; shift 2 ;;
    --agy-user) AGY_USER="${2:-}"; shift 2 ;;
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

if [[ ! "${NODE_ID}" =~ ^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$ ]]; then
  echo "error: invalid --node-id '${NODE_ID}'; expected ^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$" >&2
  exit 1
fi

if [[ ! "${INTEL_URL}" =~ ^https:// ]]; then
  echo "error: --intel-url must begin with https://" >&2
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

install -d -m 0750 -o root -g "${AGY_USER}" /etc/titanhold-dev
install -d -m 0700 -o root -g root /var/lib/titanhold-dev /var/lib/titanhold-dev/spool

echo "[1/5] Writing non-secret /etc/titanhold-dev/node.toml (0640)..."
TMP_CFG="$(mktemp /etc/titanhold-dev/.node.toml.XXXXXX)"
cat > "${TMP_CFG}" <<EOF
node_id = "${NODE_ID}"
environment = "${ENVIRONMENT}"
host_os = "${HOST_OS}"
intel_base_url = "${INTEL_URL%/}"
allow_insecure_loopback = false
heartbeat_interval_secs = 60
request_timeout_secs = 15
spool_dir = "/var/lib/titanhold-dev/spool"
max_spool_entries = 256
workspace_path = "/home/${AGY_USER}"
cloudflared_metrics_url = "http://127.0.0.1:20241/metrics"
ssh_ca_path = "/etc/ssh/cloudflare_ssh_ca.pub"
agy_user = "${AGY_USER}"
agy_sdk_python = "/opt/titanhold-dev/venv/bin/python"
directives_enabled = true
EOF
chown root:"${AGY_USER}" "${TMP_CFG}"
chmod 0640 "${TMP_CFG}"
mv "${TMP_CFG}" /etc/titanhold-dev/node.toml

echo "[2/5] Writing secret /etc/titanhold-dev/secrets.env (0600)..."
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
umask "${OLD_UMASK}"

echo "[3/5] Configuring optional Cloudflare SSH CA trust..."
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

echo "[4/5] Seeding cliRemoteControlHostname in ~${AGY_USER}/.gemini/config/config.json..."
AGY_CFG_DIR="/home/${AGY_USER}/.gemini/config"
AGY_CFG_FILE="${AGY_CFG_DIR}/config.json"
install -d -m 0700 -o "${AGY_USER}" -g "${AGY_USER}" "${AGY_CFG_DIR}"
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

echo "[5/5] Enabling TitanHold-Dev systemd services..."
if command -v titanhold-devd >/dev/null 2>&1; then
  titanhold-devd validate-config --config /etc/titanhold-dev/node.toml
fi
systemctl daemon-reload
systemctl enable --now titanhold-cloudflared.service
systemctl enable --now titanhold-devd.service
systemctl enable --now agy-remote-control-ensure.service || true

cat <<EOF

Enrollment complete for node '${NODE_ID}'.

One-time Antigravity Remote Control activation (run as ${AGY_USER}):
  1. agy                                        # Sign in interactively
  2. agy remote-control start --name "${NODE_ID}"
  3. agy remote-control status                  # Confirm daemon is registered
  4. titanhold-devd doctor --config /etc/titanhold-dev/node.toml
EOF
