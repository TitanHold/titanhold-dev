#!/usr/bin/env bash
set -euo pipefail

# Idempotent Ubuntu 24.04 LTS (noble) bootstrap script for TitanHold-Dev guest VMs.
# Supports both x86_64 (amd64) and aarch64 (arm64).

TITANHOLD_USER="${TITANHOLD_USER:-titanhold}"
# Controls optional inbound SSH in UFW during bootstrap:
#   false  (default) - zero inbound LAN ports (Cloudflare Tunnel / Remote Control only)
#   subnet           - allow TCP/22 only from the primary interface's IPv4 CIDR (e.g. Hyper-V Default Switch)
#   true             - allow TCP/22 from any source
TITANHOLD_ALLOW_LAN_SSH="${TITANHOLD_ALLOW_LAN_SSH:-false}"
TITANHOLD_ALLOW_SSH_SUBNET="${TITANHOLD_ALLOW_SSH_SUBNET:-}"
TITANHOLD_VENV_DIR="${TITANHOLD_VENV_DIR:-/opt/titanhold-dev/venv}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SYSTEMD_SRC_DIR="${SCRIPT_DIR}/../systemd"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: bootstrap-ubuntu2404.sh must run as root" >&2
  exit 1
fi

if [[ ! "${TITANHOLD_USER}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
  echo "error: invalid TITANHOLD_USER '${TITANHOLD_USER}'; expected ^[a-z_][a-z0-9_-]{0,31}$" >&2
  exit 1
fi

# Optional pinned versions / SHA-256 digests for remote installers & global packages.
CF_CLI_VERSION="${CF_CLI_VERSION:-}"
GOOGLE_ANTIGRAVITY_VERSION="${GOOGLE_ANTIGRAVITY_VERSION:-}"
GOOGLE_ANTIGRAVITY_REQUIREMENTS="${GOOGLE_ANTIGRAVITY_REQUIREMENTS:-}"
RUSTUP_INIT_SHA256="${RUSTUP_INIT_SHA256:-}"
AGY_INSTALL_SHA256="${AGY_INSTALL_SHA256:-}"

verify_sha256_if_set() {
  local file_path="$1"
  local expected="$2"
  local label="$3"
  if [[ -n "${expected}" ]]; then
    if [[ ! "${expected}" =~ ^[0-9a-fA-F]{64}$ ]]; then
      echo "error: invalid SHA-256 digest format for ${label}" >&2
      exit 1
    fi
    local actual
    actual="$(sha256sum "${file_path}" | awk '{print $1}')"
    if [[ "${actual,,}" != "${expected,,}" ]]; then
      echo "error: SHA-256 mismatch for ${label}: expected ${expected}, got ${actual}" >&2
      exit 1
    fi
  else
    echo "warn: ${label} SHA-256 pin not set; verified TLS only (set *_SHA256 to enforce strict digest pinning)" >&2
  fi
}

ARCH="$(uname -m)"
case "${ARCH}" in
  x86_64)  DEB_ARCH="amd64" ;;
  aarch64) DEB_ARCH="arm64" ;;
  *)
    echo "error: unsupported CPU architecture: ${ARCH}" >&2
    exit 1
    ;;
esac

export DEBIAN_FRONTEND=noninteractive

echo "[1/9] Installing base packages and hypervisor integration tools (${DEB_ARCH})..."
apt-get update -y
apt-get install -y --no-install-recommends \
  ca-certificates \
  curl \
  gnupg \
  ufw \
  openssh-server \
  git \
  jq \
  ripgrep \
  tmux \
  build-essential \
  pkg-config \
  libssl-dev \
  python3 \
  python3-venv \
  python3-pip \
  unzip \
  software-properties-common

# Best-effort Hyper-V guest daemons (hv_kvp_daemon, hv_vss_daemon, hv_fcopy_daemon) on Ubuntu.
if apt-cache show linux-cloud-tools-generic >/dev/null 2>&1; then
  apt-get install -y --no-install-recommends linux-cloud-tools-generic linux-tools-generic || true
fi
KERNEL_REL="$(uname -r)"
if apt-cache show "linux-cloud-tools-${KERNEL_REL}" >/dev/null 2>&1; then
  apt-get install -y --no-install-recommends "linux-cloud-tools-${KERNEL_REL}" || true
fi
if systemctl list-unit-files hv-kvp-daemon.service >/dev/null 2>&1; then
  systemctl enable hv-kvp-daemon.service >/dev/null 2>&1 || true
  # May report a BindsTo= device dependency failure until the next reboot if installed post-boot.
  systemctl start hv-kvp-daemon.service >/dev/null 2>&1 || true
fi

echo "[2/9] Ensuring ${TITANHOLD_USER} user and TitanHold-Dev directories exist..."
if ! id "${TITANHOLD_USER}" >/dev/null 2>&1; then
  useradd --create-home --shell /bin/bash "${TITANHOLD_USER}"
fi

install -d -m 0750 -o root -g "${TITANHOLD_USER}" /etc/titanhold-dev
install -d -m 0700 -o root -g root /var/lib/titanhold-dev /var/lib/titanhold-dev/spool
install -d -m 0755 -o root -g root /opt/titanhold-dev

echo "[3/9] Hardening OpenSSH and UFW firewall (outbound-only default)..."
install -d -m 0755 /etc/ssh/sshd_config.d

# Ensure an ECDSA P-521 host key exists (replacing default P-256 host keys < 384 bits).
ECDSA_HOST_BITS=0
if [[ -f /etc/ssh/ssh_host_ecdsa_key.pub ]]; then
  ECDSA_HOST_BITS="$(ssh-keygen -lf /etc/ssh/ssh_host_ecdsa_key.pub 2>/dev/null | awk 'NR==1 {print $1}' || echo 0)"
fi
if [[ ! -f /etc/ssh/ssh_host_ecdsa_key ]] || [[ ! "${ECDSA_HOST_BITS}" =~ ^[0-9]+$ ]] || [[ "${ECDSA_HOST_BITS}" -lt 384 ]]; then
  rm -f /etc/ssh/ssh_host_ecdsa_key /etc/ssh/ssh_host_ecdsa_key.pub
  ssh-keygen -q -t ecdsa -b 521 -N "" -f /etc/ssh/ssh_host_ecdsa_key
  chmod 0600 /etc/ssh/ssh_host_ecdsa_key
  chmod 0644 /etc/ssh/ssh_host_ecdsa_key.pub
fi

# Probe `sshd -Q kex` dynamically so OpenSSH 9.9+ enables mlkem768x25519-sha256
# while OpenSSH 9.6p1 (Ubuntu 24.04) falls back cleanly to sntrup761x25519-sha512@openssh.com
# + P-521/P-384 ECDH, dropping standalone curve25519-sha256 and ecdh-sha2-nistp256.
SUPPORTED_KEX="$(sshd -Q kex 2>/dev/null || true)"
KEX_ALGORITHMS=""
HAVE_SNTRUP=false
for kex_alg in \
  mlkem768x25519-sha256 \
  sntrup761x25519-sha512 \
  sntrup761x25519-sha512@openssh.com \
  ecdh-sha2-nistp521 \
  ecdh-sha2-nistp384; do
  if printf '%s\n' "${SUPPORTED_KEX}" | grep -qxF "${kex_alg}"; then
    if [[ "${kex_alg}" == "sntrup761x25519-sha512@openssh.com" && "${HAVE_SNTRUP}" == "true" ]]; then
      continue
    fi
    if [[ "${kex_alg}" == "sntrup761x25519-sha512" ]]; then
      HAVE_SNTRUP=true
    fi
    if [[ -n "${KEX_ALGORITHMS}" ]]; then
      KEX_ALGORITHMS="${KEX_ALGORITHMS},${kex_alg}"
    else
      KEX_ALGORITHMS="${kex_alg}"
    fi
  fi
done
if [[ -z "${KEX_ALGORITHMS}" ]]; then
  KEX_ALGORITHMS="sntrup761x25519-sha512@openssh.com,ecdh-sha2-nistp521,ecdh-sha2-nistp384"
fi

cat > /etc/ssh/sshd_config.d/99-titanhold-dev.conf <<EOF
# Managed by TitanHold-Dev bootstrap-ubuntu2404.sh
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowAgentForwarding no
X11Forwarding no
KexAlgorithms ${KEX_ALGORITHMS}
# Prefer ECDSA P-521 / P-384 host and operator keys while preserving *-cert-v01@openssh.com
# and CASignatureAlgorithms required by /etc/ssh/cloudflare_ssh_ca.pub (98-titanhold-cloudflare-ca.conf).
HostKeyAlgorithms ecdsa-sha2-nistp521-cert-v01@openssh.com,ecdsa-sha2-nistp384-cert-v01@openssh.com,ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,ecdsa-sha2-nistp521,ecdsa-sha2-nistp384,rsa-sha2-512,rsa-sha2-256,ssh-ed25519
PubkeyAcceptedAlgorithms ecdsa-sha2-nistp521-cert-v01@openssh.com,ecdsa-sha2-nistp384-cert-v01@openssh.com,ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,ecdsa-sha2-nistp521,ecdsa-sha2-nistp384,ssh-ed25519
CASignatureAlgorithms ecdsa-sha2-nistp521,ecdsa-sha2-nistp384,ssh-ed25519,rsa-sha2-512,rsa-sha2-256
# Note: TrustedUserCAKeys /etc/ssh/cloudflare_ssh_ca.pub is enabled by
# enroll-node.sh only after /etc/ssh/cloudflare_ssh_ca.pub is installed so
# \`sshd -t\` never fails on an unenrolled golden image.
EOF
sshd -t
systemctl enable ssh >/dev/null 2>&1 || systemctl enable openssh-server >/dev/null 2>&1 || true

ufw --force reset
ufw default deny incoming
ufw default allow outgoing
if [[ -n "${TITANHOLD_ALLOW_SSH_SUBNET}" ]]; then
  if [[ ! "${TITANHOLD_ALLOW_SSH_SUBNET}" =~ ^[0-9a-fA-F.:]+(/[0-9]{1,3})?$ ]]; then
    echo "error: invalid TITANHOLD_ALLOW_SSH_SUBNET '${TITANHOLD_ALLOW_SSH_SUBNET}'; expected IP or CIDR" >&2
    exit 1
  fi
  echo "warn: TITANHOLD_ALLOW_SSH_SUBNET=${TITANHOLD_ALLOW_SSH_SUBNET} — permitting TCP/22 from subnet" >&2
  ufw allow from "${TITANHOLD_ALLOW_SSH_SUBNET}" to any port 22 proto tcp comment "TitanHold-Dev scoped LAN SSH"
elif [[ "${TITANHOLD_ALLOW_LAN_SSH}" == "subnet" ]]; then
  DEFAULT_IFACE="$(ip -4 route show default 2>/dev/null | awk 'NR==1 {for (i=1;i<=NF;i++) if ($i=="dev") {print $(i+1); exit}}')"
  LOCAL_SUBNET=""
  if [[ -n "${DEFAULT_IFACE}" ]]; then
    LOCAL_SUBNET="$(ip -4 route show dev "${DEFAULT_IFACE}" proto kernel scope link 2>/dev/null | awk 'NR==1 {print $1}')"
  fi
  if [[ -n "${LOCAL_SUBNET}" ]]; then
    echo "warn: TITANHOLD_ALLOW_LAN_SSH=subnet — permitting TCP/22 from ${LOCAL_SUBNET}" >&2
    ufw allow from "${LOCAL_SUBNET}" to any port 22 proto tcp comment "TitanHold-Dev local subnet SSH"
  else
    echo "warn: TITANHOLD_ALLOW_LAN_SSH=subnet requested but no primary IPv4 subnet detected; keeping inbound denied" >&2
  fi
elif [[ "${TITANHOLD_ALLOW_LAN_SSH}" == "true" ]]; then
  echo "warn: TITANHOLD_ALLOW_LAN_SSH=true — permitting TCP/22 inbound" >&2
  ufw allow 22/tcp comment "TitanHold-Dev optional LAN SSH"
fi
ufw --force enable

echo "[4/9] Installing GitHub CLI (gh)..."
if ! command -v gh >/dev/null 2>&1; then
  install -d -m 0755 /etc/apt/keyrings
  curl --proto "=https" --tlsv1.2 -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg \
    | tee /etc/apt/keyrings/githubcli-archive-keyring.gpg >/dev/null
  chmod go+r /etc/apt/keyrings/githubcli-archive-keyring.gpg
  echo "deb [arch=${DEB_ARCH} signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" \
    > /etc/apt/sources.list.d/github-cli.list
  apt-get update -y
  apt-get install -y --no-install-recommends gh
fi

echo "[5/9] Installing Node.js 22 LTS and Cloudflare cf CLI..."
if ! command -v node >/dev/null 2>&1 || ! node --version | grep -qE '^v22\.'; then
  install -d -m 0755 /etc/apt/keyrings
  curl --proto "=https" --tlsv1.2 -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key \
    | gpg --dearmor --yes -o /etc/apt/keyrings/nodesource.gpg
  echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" \
    > /etc/apt/sources.list.d/nodesource.list
  apt-get update -y
  apt-get install -y --no-install-recommends nodejs
fi
if ! command -v cf >/dev/null 2>&1; then
  if [[ -n "${CF_CLI_VERSION}" ]]; then
    if [[ ! "${CF_CLI_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([+-][A-Za-z0-9.-]+)?$ ]]; then
      echo "error: invalid CF_CLI_VERSION '${CF_CLI_VERSION}'" >&2
      exit 1
    fi
    npm install --global --ignore-scripts "cf@${CF_CLI_VERSION}"
  else
    npm install --global --ignore-scripts cf
  fi
fi

echo "[6/9] Creating Python venv and installing google-antigravity SDK..."
if [[ ! -x "${TITANHOLD_VENV_DIR}/bin/python" ]]; then
  python3 -m venv "${TITANHOLD_VENV_DIR}"
fi
if [[ -n "${GOOGLE_ANTIGRAVITY_REQUIREMENTS}" ]]; then
  if [[ ! -f "${GOOGLE_ANTIGRAVITY_REQUIREMENTS}" ]]; then
    echo "error: GOOGLE_ANTIGRAVITY_REQUIREMENTS file not found: ${GOOGLE_ANTIGRAVITY_REQUIREMENTS}" >&2
    exit 1
  fi
  "${TITANHOLD_VENV_DIR}/bin/pip" install --no-cache-dir --require-hashes -r "${GOOGLE_ANTIGRAVITY_REQUIREMENTS}"
elif [[ -n "${GOOGLE_ANTIGRAVITY_VERSION}" ]]; then
  if [[ ! "${GOOGLE_ANTIGRAVITY_VERSION}" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?([a-zA-Z0-9.+_-]*)?$ ]]; then
    echo "error: invalid GOOGLE_ANTIGRAVITY_VERSION '${GOOGLE_ANTIGRAVITY_VERSION}'" >&2
    exit 1
  fi
  "${TITANHOLD_VENV_DIR}/bin/pip" install --no-cache-dir "google-antigravity==${GOOGLE_ANTIGRAVITY_VERSION}"
else
  "${TITANHOLD_VENV_DIR}/bin/pip" install --no-cache-dir google-antigravity
fi

echo "[7/9] Installing Rust stable toolchain, git defaults, and Antigravity CLI (agy) for ${TITANHOLD_USER}..."
BOOTSTRAP_TMP="$(mktemp -d)"
chmod 0755 "${BOOTSTRAP_TMP}"
trap 'rm -rf "${BOOTSTRAP_TMP}"' EXIT

if ! su - "${TITANHOLD_USER}" -c 'command -v rustup >/dev/null 2>&1'; then
  RUSTUP_SCRIPT="${BOOTSTRAP_TMP}/rustup-init.sh"
  curl --proto "=https" --tlsv1.2 -fsSL https://sh.rustup.rs -o "${RUSTUP_SCRIPT}"
  verify_sha256_if_set "${RUSTUP_SCRIPT}" "${RUSTUP_INIT_SHA256}" "rustup-init.sh"
  chmod 0644 "${RUSTUP_SCRIPT}"
  su - "${TITANHOLD_USER}" -c "sh '${RUSTUP_SCRIPT}' -y --default-toolchain stable --component clippy,rustfmt"
fi

su - "${TITANHOLD_USER}" -c '
  set -euo pipefail
  git config --global init.defaultBranch main
  git config --global pull.rebase true
  git config --global core.autocrlf input
  git config --global fetch.prune true
  if ! grep -q "\.local/bin" "${HOME}/.bashrc" 2>/dev/null; then
    printf "\nexport PATH=\"\$HOME/.local/bin:\$PATH\"\n" >> "${HOME}/.bashrc"
  fi
  if ! grep -q "\.local/bin" "${HOME}/.profile" 2>/dev/null; then
    printf "\nexport PATH=\"\$HOME/.local/bin:\$HOME/.cargo/bin:\$PATH\"\n" >> "${HOME}/.profile"
  fi
'

# Install agy into root-owned /usr/local/bin/agy (0755 root:root) so the AppArmor
# userns exception never attaches to a user-writable path under ~/.local/bin.
TITANHOLD_HOME="$(getent passwd "${TITANHOLD_USER}" | cut -d: -f6)"
if [[ ! -x /usr/local/bin/agy ]]; then
  AGY_SCRIPT="${BOOTSTRAP_TMP}/agy-install.sh"
  curl --proto "=https" --tlsv1.2 -fsSL https://antigravity.google/cli/install.sh -o "${AGY_SCRIPT}"
  verify_sha256_if_set "${AGY_SCRIPT}" "${AGY_INSTALL_SHA256}" "agy-install.sh"
  AGY_STAGE_HOME="${BOOTSTRAP_TMP}/agy-home"
  mkdir -p "${AGY_STAGE_HOME}"
  HOME="${AGY_STAGE_HOME}" bash "${AGY_SCRIPT}"
  if [[ -x "${AGY_STAGE_HOME}/.local/bin/agy" ]]; then
    install -m 0755 -o root -g root "${AGY_STAGE_HOME}/.local/bin/agy" /usr/local/bin/agy
  elif [[ -n "${TITANHOLD_HOME}" && -x "${TITANHOLD_HOME}/.local/bin/agy" ]]; then
    install -m 0755 -o root -g root "${TITANHOLD_HOME}/.local/bin/agy" /usr/local/bin/agy
  else
    echo "error: agy installer completed but binary was not found at expected location" >&2
    exit 1
  fi
fi

cat > /etc/profile.d/titanhold-dev-path.sh <<'EOF'
# Managed by TitanHold-Dev bootstrap-ubuntu2404.sh
if [ -d "$HOME/.local/bin" ]; then
  case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *) PATH="$HOME/.local/bin:$PATH" ;;
  esac
fi
if [ -d "$HOME/.cargo/bin" ]; then
  case ":$PATH:" in
    *":$HOME/.cargo/bin:"*) ;;
    *) PATH="$HOME/.cargo/bin:$PATH" ;;
  esac
fi
export PATH
EOF
chmod 0644 /etc/profile.d/titanhold-dev-path.sh

# Grant unprivileged user namespaces exclusively to root-owned /usr/local/bin/agy so
# 'auto' mode sandboxing works on Ubuntu 24.04 while keeping
# kernel.apparmor_restrict_unprivileged_userns=1.
if [[ -d /etc/apparmor.d && -x /usr/local/bin/agy ]]; then
  cat > /etc/apparmor.d/titanhold-agy <<'EOF'
# Managed by TitanHold-Dev bootstrap-ubuntu2404.sh
# Allows unprivileged user namespaces exclusively for root-owned /usr/local/bin/agy
# while keeping kernel.apparmor_restrict_unprivileged_userns = 1 globally.

abi <abi/4.0>,
include <tunables/global>

profile titanhold-agy /usr/local/bin/agy flags=(unconfined) {
  userns,

  # Site-specific additions and overrides. See local/README for details.
  include if exists <local/titanhold-agy>
}
EOF
  chown root:root /etc/apparmor.d/titanhold-agy
  chmod 0644 /etc/apparmor.d/titanhold-agy
  if command -v apparmor_parser >/dev/null 2>&1 && [[ -d /sys/kernel/security/apparmor ]]; then
    apparmor_parser -r /etc/apparmor.d/titanhold-agy
  fi
fi

echo "[8/9] Installing cloudflared (default unconfigured service disabled)..."
if ! command -v cloudflared >/dev/null 2>&1; then
  install -d -m 0755 /usr/share/keyrings
  curl --proto "=https" --tlsv1.2 -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg \
    | tee /usr/share/keyrings/cloudflare-main.gpg >/dev/null
  echo "deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main" \
    > /etc/apt/sources.list.d/cloudflared.list
  apt-get update -y
  apt-get install -y --no-install-recommends cloudflared
fi
systemctl disable --now cloudflared.service >/dev/null 2>&1 || true

echo "[9/9] Installing systemd units and enabling linger for ${TITANHOLD_USER}..."
if [[ -d "${SYSTEMD_SRC_DIR}" ]]; then
  for unit in \
    titanhold-cloudflared.service \
    titanhold-devd.service \
    agy-remote-control-ensure.service \
    titanhold-task-worker.service \
    titanhold-task-worker.timer; do
    if [[ -f "${SYSTEMD_SRC_DIR}/${unit}" ]]; then
      install -m 0644 "${SYSTEMD_SRC_DIR}/${unit}" "/etc/systemd/system/${unit}"
    fi
  done
  systemctl daemon-reload
fi

loginctl enable-linger "${TITANHOLD_USER}" || true

if [[ -x "${SCRIPT_DIR}/configure-remote-control-supervisor.sh" ]]; then
  "${SCRIPT_DIR}/configure-remote-control-supervisor.sh" --user "${TITANHOLD_USER}" --skip-if-missing || true
fi

echo "TitanHold-Dev bootstrap complete."
echo "Next: install /usr/local/bin/titanhold-devd (if not baked by Packer) and run enroll-node.sh."
