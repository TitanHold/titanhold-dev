#!/usr/bin/env bash
set -euo pipefail

# Priority 3: macOS Apple Virtualization.framework deployment via Lima (`vmType: "vz"`).

NODE_ID=""
CPUS=4
MEMORY_GIB=8
DISK_GIB=64
DRY_RUN=false

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_YAML="${SCRIPT_DIR}/titanhold-dev.lima.yaml"

usage() {
  cat <<'EOF'
Usage: deploy-macos.sh --node-id <id> [options]

Options:
  --node-id <id>       Lowercase node ID (^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$)
  --cpus <n>           vCPU count (default: 4)
  --memory-gib <gb>    Memory in GiB (default: 8)
  --disk-gib <gb>      Disk size in GiB (default: 64)
  --dry-run            Render Lima YAML and print limactl command without launching
  -h, --help           Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --node-id) NODE_ID="${2:-}"; shift 2 ;;
    --cpus) CPUS="${2:-}"; shift 2 ;;
    --memory-gib) MEMORY_GIB="${2:-}"; shift 2 ;;
    --disk-gib) DISK_GIB="${2:-}"; shift 2 ;;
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
for num_pair in "cpus:${CPUS}" "memory-gib:${MEMORY_GIB}" "disk-gib:${DISK_GIB}"; do
  label="${num_pair%%:*}"
  val="${num_pair#*:}"
  if [[ ! "${val}" =~ ^[1-9][0-9]*$ ]]; then
    echo "error: --${label} must be a positive integer (got '${val}')" >&2
    exit 1
  fi
done

OUT_DIR="$(mktemp -d)"
cleanup() {
  if [[ "${DRY_RUN}" == "false" ]]; then
    rm -rf "${OUT_DIR}"
  fi
}
trap cleanup EXIT

RENDERED_YAML="${OUT_DIR}/${NODE_ID}.lima.yaml"
python3 - "${BASE_YAML}" "${RENDERED_YAML}" "${CPUS}" "${MEMORY_GIB}" "${DISK_GIB}" <<'PY'
import re, sys
src, dst, cpus, mem_gib, disk_gib = sys.argv[1:]
with open(src, "r", encoding="utf-8") as f:
    text = f.read()
text = re.sub(r"^cpus:.*$", f"cpus: {cpus}", text, flags=re.MULTILINE)
text = re.sub(r"^memory:.*$", f'memory: "{mem_gib}GiB"', text, flags=re.MULTILINE)
text = re.sub(r"^disk:.*$", f'disk: "{disk_gib}GiB"', text, flags=re.MULTILINE)
with open(dst, "w", encoding="utf-8") as f:
    f.write(text)
PY

if [[ "${DRY_RUN}" == "true" ]]; then
  echo "[dry-run] Rendered Lima config: ${RENDERED_YAML}"
  echo "[dry-run] Would run: limactl start --name='${NODE_ID}' '${RENDERED_YAML}'"
  exit 0
fi

if ! command -v limactl >/dev/null 2>&1; then
  echo "error: limactl not found. Install via: brew install lima" >&2
  exit 1
fi

limactl start --name="${NODE_ID}" "${RENDERED_YAML}"
echo "Deployed macOS vz VM '${NODE_ID}'. Shell in with: limactl shell ${NODE_ID}"
