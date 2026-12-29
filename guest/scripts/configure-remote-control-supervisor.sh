#!/usr/bin/env bash
set -euo pipefail

# Configure systemd user drop-in supervision so `agy remote-control serve`
# starts under an external ACP containment supervisor (`acp-supervisor wrap-acp`)
# automatically on boot/reboot when installed.
# Idempotent; safe to run either as root (with --user) or as the target user.

TARGET_USER="${TITANHOLD_USER:-${SUDO_USER:-$(id -un)}}"
SUPERVISOR_BIN="${ACP_SUPERVISOR_BIN:-/usr/local/bin/acp-supervisor}"
SKIP_IF_MISSING="false"
FORCE_POLICY="false"
DRY_RUN="false"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DROPIN_SRC="${SCRIPT_DIR}/../systemd/antigravity-cli-daemon.service.d/10-supervisor.conf"
POLICY_SRC="${SCRIPT_DIR}/../supervisor/remote-control-policy.json"

usage() {
  cat <<'EOF'
Usage: configure-remote-control-supervisor.sh [options]

Options:
  --user <user>             Target Linux user running antigravity-cli-daemon.service (default: current user)
  --supervisor-bin <path>   Path to ACP supervisor binary (default: /usr/local/bin/acp-supervisor)
  --skip-if-missing         Exit 0 without changes if supervisor binary is not installed yet
  --force-policy            Overwrite existing ~/.config/acp-supervisor/remote-control-policy.json
  --dry-run                 Show planned changes without modifying files or systemd
  -h, --help                Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --user) TARGET_USER="${2:-}"; shift 2 ;;
    --supervisor-bin) SUPERVISOR_BIN="${2:-}"; shift 2 ;;
    --skip-if-missing) SKIP_IF_MISSING="true"; shift ;;
    --force-policy) FORCE_POLICY="true"; shift ;;
    --dry-run) DRY_RUN="true"; shift ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ ! -x "${SUPERVISOR_BIN}" ]]; then
  if [[ "${SKIP_IF_MISSING}" == "true" ]]; then
    echo "info: ACP supervisor binary not found at ${SUPERVISOR_BIN}; skipping remote-control supervisor drop-in."
    exit 0
  fi
  echo "error: ACP supervisor binary not found or not executable at ${SUPERVISOR_BIN}" >&2
  exit 1
fi

if ! id "${TARGET_USER}" >/dev/null 2>&1; then
  echo "error: target user does not exist: ${TARGET_USER}" >&2
  exit 1
fi

TARGET_HOME="$(getent passwd "${TARGET_USER}" | cut -d: -f6)"
if [[ -z "${TARGET_HOME}" || ! -d "${TARGET_HOME}" ]]; then
  echo "error: could not resolve home directory for user: ${TARGET_USER}" >&2
  exit 1
fi

if [[ ! -f "${DROPIN_SRC}" ]]; then
  echo "error: drop-in template not found: ${DROPIN_SRC}" >&2
  exit 1
fi

if [[ ! -f "${POLICY_SRC}" ]]; then
  echo "error: policy template not found: ${POLICY_SRC}" >&2
  exit 1
fi

CFG_DIR="${TARGET_HOME}/.config/acp-supervisor"
POLICY_DST="${CFG_DIR}/remote-control-policy.json"
STATE_DIR="${TARGET_HOME}/.local/state/acp-supervisor"
QUARANTINE_DIR="${STATE_DIR}/quarantine"
DROPIN_DIR="${TARGET_HOME}/.config/systemd/user/antigravity-cli-daemon.service.d"
DROPIN_DST="${DROPIN_DIR}/10-supervisor.conf"

if [[ "${DRY_RUN}" == "true" ]]; then
  echo "[dry-run] user: ${TARGET_USER} (home: ${TARGET_HOME})"
  echo "[dry-run] ensure 0700 dirs: ${CFG_DIR}, ${STATE_DIR}, ${QUARANTINE_DIR}"
  if [[ ! -f "${POLICY_DST}" || "${FORCE_POLICY}" == "true" ]]; then
    echo "[dry-run] install 0600 policy: ${POLICY_SRC} -> ${POLICY_DST}"
  else
    echo "[dry-run] keep existing policy: ${POLICY_DST}"
  fi
  echo "[dry-run] install 0644 drop-in: ${DROPIN_SRC} -> ${DROPIN_DST}"
  echo "[dry-run] reload user systemd daemon for ${TARGET_USER} (without restarting active remote-control session)"
  exit 0
fi

IS_ROOT="false"
if [[ "$(id -u)" -eq 0 ]]; then
  IS_ROOT="true"
elif [[ "${TARGET_USER}" != "$(id -un)" ]]; then
  echo "error: must run as root to configure user '${TARGET_USER}'" >&2
  exit 1
fi

install_dir() {
  local mode="$1"
  local dir="$2"
  if [[ "${IS_ROOT}" == "true" ]]; then
    install -d -m "${mode}" -o "${TARGET_USER}" -g "${TARGET_USER}" "${dir}"
  else
    install -d -m "${mode}" "${dir}"
  fi
}

install_file() {
  local mode="$1"
  local src="$2"
  local dst="$3"
  if [[ "${IS_ROOT}" == "true" ]]; then
    install -m "${mode}" -o "${TARGET_USER}" -g "${TARGET_USER}" "${src}" "${dst}"
  else
    install -m "${mode}" "${src}" "${dst}"
  fi
}

# Ensure parent directories exist with target user ownership.
install_dir 0755 "${TARGET_HOME}/.config"
install_dir 0755 "${TARGET_HOME}/.config/systemd"
install_dir 0755 "${TARGET_HOME}/.config/systemd/user"
install_dir 0755 "${DROPIN_DIR}"
install_dir 0700 "${CFG_DIR}"
install_dir 0755 "${TARGET_HOME}/.local"
install_dir 0755 "${TARGET_HOME}/.local/state"
install_dir 0700 "${STATE_DIR}"
install_dir 0700 "${QUARANTINE_DIR}"

if [[ ! -f "${POLICY_DST}" || "${FORCE_POLICY}" == "true" ]]; then
  install_file 0600 "${POLICY_SRC}" "${POLICY_DST}"
else
  chmod 0600 "${POLICY_DST}"
fi

install_file 0644 "${DROPIN_SRC}" "${DROPIN_DST}"

if [[ "${IS_ROOT}" == "true" ]]; then
  loginctl enable-linger "${TARGET_USER}" >/dev/null 2>&1 || true
  TARGET_UID="$(id -u "${TARGET_USER}")"
  if [[ -S "/run/user/${TARGET_UID}/bus" ]]; then
    sudo -u "${TARGET_USER}" XDG_RUNTIME_DIR="/run/user/${TARGET_UID}" \
      DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/${TARGET_UID}/bus" \
      systemctl --user daemon-reload >/dev/null 2>&1 || true
  fi
else
  systemctl --user daemon-reload >/dev/null 2>&1 || true
fi

echo "Configured ACP supervisor for antigravity-cli-daemon.service (${TARGET_USER})."
echo "Policy:  ${POLICY_DST}"
echo "Drop-in: ${DROPIN_DST}"
echo "Apply immediately with: systemctl --user restart antigravity-cli-daemon.service"
