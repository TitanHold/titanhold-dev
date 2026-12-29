#!/usr/bin/env bash
set -euo pipefail

# Priority 2: Linux KVM / libvirt deployment script for TitanHold-Dev (Ubuntu 24.04 LTS).

NODE_ID=""
BASE_IMAGE=""
SSH_PUBKEY_FILE=""
INTEL_URL=""
ENVIRONMENT="dev"
NETWORK="default"
CPUS=4
MEMORY_MB=8192
DISK_GB=64
VM_DIR="/var/lib/libvirt/images/titanhold-dev"
DRY_RUN=false

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE_DIR="${SCRIPT_DIR}/../../guest/cloud-init"

usage() {
  cat <<'EOF'
Usage: deploy-kvm.sh --node-id <id> --base-image <qcow2> --ssh-pubkey <pub> --intel-url <https://...> [options]

Options:
  --node-id <id>        Lowercase node ID (^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$)
  --base-image <path>   Base Ubuntu 24.04 golden qcow2 image
  --ssh-pubkey <path>   Path to operator SSH public key
  --intel-url <url>     TitanHold-Intel HTTPS base URL
  --environment <env>   Environment label (default: dev)
  --network <net>       libvirt network name (default: default)
  --cpus <n>            vCPU count (default: 4)
  --memory-mb <mb>      Memory in MB (default: 8192)
  --disk-gb <gb>        Overlay virtual disk size in GB (default: 64)
  --vm-dir <dir>        Directory for overlay qcow2 and seed ISO (default: /var/lib/libvirt/images/titanhold-dev)
  --dry-run             Render templates and print commands without launching libvirt VM
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --node-id) NODE_ID="${2:-}"; shift 2 ;;
    --base-image) BASE_IMAGE="${2:-}"; shift 2 ;;
    --ssh-pubkey) SSH_PUBKEY_FILE="${2:-}"; shift 2 ;;
    --intel-url) INTEL_URL="${2:-}"; shift 2 ;;
    --environment) ENVIRONMENT="${2:-}"; shift 2 ;;
    --network) NETWORK="${2:-}"; shift 2 ;;
    --cpus) CPUS="${2:-}"; shift 2 ;;
    --memory-mb) MEMORY_MB="${2:-}"; shift 2 ;;
    --disk-gb) DISK_GB="${2:-}"; shift 2 ;;
    --vm-dir) VM_DIR="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ ! "${NODE_ID}" =~ ^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$ ]]; then
  echo "error: invalid --node-id '${NODE_ID}'" >&2
  exit 1
fi
if [[ ! "${INTEL_URL}" =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/.*)?$ ]] \
  || [[ "${INTEL_URL}" =~ [[:space:][:cntrl:]] ]] \
  || [[ "${INTEL_URL}" == *'"'* || "${INTEL_URL}" == *"'"* || "${INTEL_URL}" == *'\'* ]]; then
  echo "error: --intel-url must be a valid https:// URL without whitespace, quotes, backslashes, or embedded credentials" >&2
  exit 1
fi
if [[ ! "${ENVIRONMENT}" =~ ^[a-z0-9_-]{1,32}$ ]]; then
  echo "error: invalid --environment '${ENVIRONMENT}'; expected ^[a-z0-9_-]{1,32}$" >&2
  exit 1
fi
for num_pair in "cpus:${CPUS}" "memory-mb:${MEMORY_MB}" "disk-gb:${DISK_GB}"; do
  label="${num_pair%%:*}"
  val="${num_pair#*:}"
  if [[ ! "${val}" =~ ^[1-9][0-9]*$ ]]; then
    echo "error: --${label} must be a positive integer (got '${val}')" >&2
    exit 1
  fi
done
if [[ ! -f "${SSH_PUBKEY_FILE}" ]]; then
  echo "error: SSH public key not found: ${SSH_PUBKEY_FILE}" >&2
  exit 1
fi
if [[ "${DRY_RUN}" == "false" && ! -f "${BASE_IMAGE}" ]]; then
  echo "error: base image not found: ${BASE_IMAGE}" >&2
  exit 1
fi

SSH_KEY="$(python3 - "${SSH_PUBKEY_FILE}" <<'PY'
import sys
from pathlib import Path
lines = [ln.strip() for ln in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines() if ln.strip()]
if len(lines) != 1 or any(ord(ch) < 32 or ord(ch) == 127 for ch in lines[0]):
    print("error: SSH public key file must contain exactly one non-empty line without control characters", file=sys.stderr)
    sys.exit(1)
print(lines[0])
PY
)"
OUT_DIR="${VM_DIR}/${NODE_ID}"
OVERLAY_QCOW2="${OUT_DIR}/${NODE_ID}.qcow2"
SEED_ISO="${OUT_DIR}/${NODE_ID}-cidata.iso"

render_dir="$(mktemp -d)"
cleanup() {
  if [[ "${DRY_RUN}" == "false" ]]; then
    rm -rf "${render_dir}"
  fi
}
trap cleanup EXIT

render_template() {
  local src="$1"
  local dst="$2"
  python3 - "$src" "$dst" "$NODE_ID" "$SSH_KEY" "$INTEL_URL" "$ENVIRONMENT" <<'PY'
import sys
src, dst, node_id, ssh_key, intel_url, env_name = sys.argv[1:]
with open(src, "r", encoding="utf-8") as f:
    text = f.read()
for k, v in {
    "__NODE_ID__": node_id,
    "__SSH_AUTHORIZED_KEY__": ssh_key,
    "__HOST_OS__": "linux",
    "__INTEL_BASE_URL__": intel_url.rstrip("/"),
    "__ENVIRONMENT__": env_name,
}.items():
    text = text.replace(k, v)
with open(dst, "w", encoding="utf-8") as f:
    f.write(text)
PY
}

render_template "${TEMPLATE_DIR}/user-data.yaml.tmpl" "${render_dir}/user-data"
render_template "${TEMPLATE_DIR}/meta-data.yaml.tmpl" "${render_dir}/meta-data"
render_template "${TEMPLATE_DIR}/network-config.yaml.tmpl" "${render_dir}/network-config"

if [[ "${DRY_RUN}" == "true" ]]; then
  echo "[dry-run] Rendered cloud-init files into: ${render_dir}"
  echo "[dry-run] Would run:"
  echo "  mkdir -p '${OUT_DIR}'"
  echo "  qemu-img create -f qcow2 -F qcow2 -b '${BASE_IMAGE}' '${OVERLAY_QCOW2}' '${DISK_GB}G'"
  echo "  cloud-localds --network-config='${render_dir}/network-config' '${SEED_ISO}' '${render_dir}/user-data' '${render_dir}/meta-data'"
  echo "  virt-install --name '${NODE_ID}' --vcpus '${CPUS}' --memory '${MEMORY_MB}' --os-variant ubuntu24.04 --boot uefi --tpm backend.type=emulator,backend.version=2.0,model=tpm-crb --disk path='${OVERLAY_QCOW2}',format=qcow2,bus=virtio --disk path='${SEED_ISO}',device=cdrom --network network='${NETWORK}',model=virtio --graphics none --noautoconsole --import"
  exit 0
fi

mkdir -p "${OUT_DIR}"
qemu-img create -f qcow2 -F qcow2 -b "${BASE_IMAGE}" "${OVERLAY_QCOW2}" "${DISK_GB}G"

if command -v cloud-localds >/dev/null 2>&1; then
  cloud-localds --network-config="${render_dir}/network-config" "${SEED_ISO}" "${render_dir}/user-data" "${render_dir}/meta-data"
elif command -v xorriso >/dev/null 2>&1; then
  xorriso -as mkisofs -output "${SEED_ISO}" -volid cidata -joliet -rock "${render_dir}"
elif command -v genisoimage >/dev/null 2>&1; then
  genisoimage -output "${SEED_ISO}" -volid cidata -joliet -rock "${render_dir}"
else
  echo "error: install cloud-localds, xorriso, or genisoimage to generate cidata ISO" >&2
  exit 1
fi

virt-install \
  --name "${NODE_ID}" \
  --vcpus "${CPUS}" \
  --memory "${MEMORY_MB}" \
  --os-variant ubuntu24.04 \
  --boot uefi \
  --tpm backend.type=emulator,backend.version=2.0,model=tpm-crb \
  --disk "path=${OVERLAY_QCOW2},format=qcow2,bus=virtio" \
  --disk "path=${SEED_ISO},device=cdrom" \
  --network "network=${NETWORK},model=virtio" \
  --graphics none \
  --noautoconsole \
  --import

echo "Deployed KVM VM '${NODE_ID}'. Attach console with: virsh console ${NODE_ID}"
