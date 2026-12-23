#!/usr/bin/env bash
set -euo pipefail

# Single-task autonomous worker for TitanHold-Intel (https://ops.titanhold.ca).
# Intended to be invoked manually or via titanhold-task-worker.timer (opt-in).
#
# Safety & Guardrails:
# - Non-blocking flock prevents overlapping runs across timer ticks.
# - Peeks the queue before claiming so empty queues or quota blocks never hold leases.
# - Enforces >=20% Antigravity quota reserve (configurable via --min-quota-pct).
# - Passes task instructions to `agy --print` via stdin (never secrets in argv).
# - Releases/reports blocked if `agy` crashes or times out so tasks do not stall for 2h.

export PATH="${PATH:+${PATH}:}${HOME}/.local/bin:${HOME}/.cargo/bin:/usr/local/bin:/usr/bin:/bin"

# Load optional non-secret worker tuning if present.
if [[ -r /etc/titanhold-dev/task-worker.env ]]; then
  # shellcheck disable=SC1091
  source /etc/titanhold-dev/task-worker.env
fi

CONFIG_PATH="${TASK_WORKER_CONFIG:-/etc/titanhold-dev/node.toml}"
GITHUB_DIR="${TASK_WORKER_GITHUB_DIR:-${HOME}/github}"
AGY_MODE="${TASK_WORKER_MODE:-accept-edits}"
PRINT_TIMEOUT="${TASK_WORKER_TIMEOUT:-5400s}"
MIN_QUOTA_PCT="${TASK_WORKER_MIN_QUOTA_PCT:-20}"
ALLOW_IDLE_PATROL="${TASK_WORKER_ALLOW_IDLE_PATROL:-false}"
PEEK_ONLY="false"
STATE_DIR="${HOME}/.local/state/titanhold-dev/task-worker"

usage() {
  cat <<'EOF'
Usage: run-ops-task.sh [options]

Options:
  --config <path>          Path to node.toml (default: /etc/titanhold-dev/node.toml)
  --github-dir <dir>       Local GitHub mirror root (default: ~/github)
  --mode <mode>            agy execution mode: accept-edits | auto | plan (default: accept-edits)
  --timeout <duration>     Max duration for agy --print (default: 5400s)
  --min-quota-pct <n>      Minimum remaining quota % required to claim a task (default: 20)
  --allow-idle-patrol      Allow claiming Auto-Pilot idle patrol tasks when queue is empty
  --no-idle-patrol         Disable idle patrol tasks (default)
  --peek-only, --dry-run   Peek next eligible task without claiming or running agy
  -h, --help               Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --config) CONFIG_PATH="${2:-}"; shift 2 ;;
    --github-dir) GITHUB_DIR="${2:-}"; shift 2 ;;
    --mode) AGY_MODE="${2:-}"; shift 2 ;;
    --timeout) PRINT_TIMEOUT="${2:-}"; shift 2 ;;
    --min-quota-pct) MIN_QUOTA_PCT="${2:-20}"; shift 2 ;;
    --allow-idle-patrol) ALLOW_IDLE_PATROL="true"; shift ;;
    --no-idle-patrol) ALLOW_IDLE_PATROL="false"; shift ;;
    --peek-only|--dry-run) PEEK_ONLY="true"; shift ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

case "${AGY_MODE}" in
  accept-edits|auto|plan) ;;
  *)
    echo "error: --mode must be one of: accept-edits, auto, plan" >&2
    exit 1
    ;;
esac

for bin in titanhold-devd jq; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    echo "error: required binary not found on PATH: ${bin}" >&2
    exit 1
  fi
done

if [[ ! -r "${CONFIG_PATH}" ]]; then
  echo "error: config file not readable: ${CONFIG_PATH}" >&2
  exit 1
fi

HARNESS_KEY_PATH="${HOME}/.config/titanhold/harness-key.json"
if [[ ! -f "${HARNESS_KEY_PATH}" ]]; then
  echo "info: node is not paired yet (${HARNESS_KEY_PATH} absent); exiting." >&2
  exit 0
fi

# Acquire a single-instance non-blocking lock.
LOCK_BASE="${XDG_RUNTIME_DIR:-/tmp}"
LOCK_FILE="${LOCK_BASE}/titanhold-task-worker-${USER:-titanhold}.lock"
exec 9>"${LOCK_FILE}"
if ! flock -n 9; then
  echo "info: another titanhold task worker run is already active; skipping tick." >&2
  exit 0
fi

NEXT_ARGS=(task next --config "${CONFIG_PATH}")
if [[ "${ALLOW_IDLE_PATROL}" != "true" ]]; then
  if titanhold-devd task next --help 2>/dev/null | grep -q -- '--no-idle-patrol'; then
    NEXT_ARGS+=(--no-idle-patrol)
  fi
fi

# Step 1: Peek before claiming when in peek-only mode or when idle patrol is disabled
# (ops.titanhold.ca skips Idle Patrol in read-only peek mode, so explicit --allow-idle-patrol
# proceeds directly to the quota check and atomic claim).
if [[ "${PEEK_ONLY}" == "true" || "${ALLOW_IDLE_PATROL}" != "true" ]]; then
  PEEK_JSON="$(titanhold-devd "${NEXT_ARGS[@]}" --peek)"
  if [[ "${PEEK_ONLY}" == "true" ]]; then
    printf '%s\n' "${PEEK_JSON}"
    exit 0
  fi
  HAS_TASK="$(printf '%s' "${PEEK_JSON}" | jq -r 'if .task != null then "true" else "false" end')"
  if [[ "${HAS_TASK}" != "true" ]]; then
    echo "info: no eligible tasks queued on ops.titanhold.ca."
    exit 0
  fi
fi

if ! command -v agy >/dev/null 2>&1; then
  echo "error: agy CLI not found on PATH; cannot execute claimed task" >&2
  exit 1
fi

# Step 2: Best-effort >=20% quota reserve check via `agy usage --json`.
if USAGE_JSON="$(agy usage --json 2>/dev/null)"; then
  QUOTA_OK="$(printf '%s' "${USAGE_JSON}" | python3 -c '
import json, sys
min_pct = float(sys.argv[1])
try:
    data = json.load(sys.stdin)
except Exception:
    print("unknown")
    sys.exit(0)
# Look for common remaining-quota percentage fields if present
vals = []
def walk(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = k.lower()
            if isinstance(v, (int, float)) and ("remaining" in kl or "quota" in kl) and ("pct" in kl or "percent" in kl):
                vals.append(float(v))
            else:
                walk(v)
    elif isinstance(obj, list):
        for item in obj:
            walk(item)
walk(data)
if vals and min(vals) < min_pct:
    print(f"low:{min(vals):.1f}")
else:
    print("ok")
' "${MIN_QUOTA_PCT}")"
  if [[ "${QUOTA_OK}" == low:* ]]; then
    echo "warn: Antigravity remaining quota (${QUOTA_OK#low:}%) is below reserve threshold (${MIN_QUOTA_PCT}%); skipping claim." >&2
    exit 0
  fi
fi

# Step 3: Atomically claim the next eligible task.
CLAIM_JSON="$(titanhold-devd "${NEXT_ARGS[@]}")"
TASK_ID="$(printf '%s' "${CLAIM_JSON}" | jq -r '.task.id // .task.task_id // empty')"
if [[ -z "${TASK_ID}" ]]; then
  echo "info: queue became empty before claim completed."
  exit 0
fi

TASK_TITLE="$(printf '%s' "${CLAIM_JSON}" | jq -r '.task.title // "(untitled)"')"
TASK_KIND="$(printf '%s' "${CLAIM_JSON}" | jq -r '.task.task_kind // .task.kind // "ops"')"
TASK_REPO="$(printf '%s' "${CLAIM_JSON}" | jq -r '.task.repo_full_name // .task.repo // empty')"

echo "info: claimed task ${TASK_ID} (${TASK_KIND}): ${TASK_TITLE}"

# Mark task in_progress immediately.
titanhold-devd task report \
  --config "${CONFIG_PATH}" \
  --task-id "${TASK_ID}" \
  --status in-progress \
  --progress-pct 5 \
  --summary "Claimed by headless TitanHold-Dev worker (${HOSTNAME:-titanhold-dev}); launching agy session." >/dev/null || true

mkdir -p "${STATE_DIR}"
chmod 0700 "${STATE_DIR}"
RUN_TS="$(date -u +%Y%m%dT%H%M%SZ)"
SAFE_TASK_ID="$(printf '%s' "${TASK_ID}" | tr -cd 'A-Za-z0-9._-')"
LOG_FILE="${STATE_DIR}/${RUN_TS}-${SAFE_TASK_ID}.log"

AGY_ARGS=(--print --mode "${AGY_MODE}" --print-timeout "${PRINT_TIMEOUT}")
REPO_DIR=""
if [[ -n "${TASK_REPO}" && -d "${GITHUB_DIR}/${TASK_REPO}" ]]; then
  REPO_DIR="${GITHUB_DIR}/${TASK_REPO}"
  AGY_ARGS+=(--add-dir "${REPO_DIR}")
elif [[ -d "${GITHUB_DIR}" ]]; then
  AGY_ARGS+=(--add-dir "${GITHUB_DIR}")
fi

PROMPT_TEXT="$(cat <<EOF
You are executing a claimed task from the TitanHold-Intel operations hub (https://ops.titanhold.ca) on headless node '${HOSTNAME:-titanhold-dev}'.

Claimed task payload (JSON):
${CLAIM_JSON}

Local workspace notes:
- Local GitHub mirror root: ${GITHUB_DIR}
- Matched local repo directory: ${REPO_DIR:-"(not present locally; clone or inspect as permitted)"}

Mandatory guardrails:
1. Follow all TitanHold-Intel guardrails: never transmit raw secrets, OAuth tokens, or PII; maintain >=20% quota reserve; respect Phoebe cross-family verification rules; enforce TitanHold/guap-ai metadata-only/workstation-pinned boundaries.
2. When you finish, are blocked, or need review, call the \`titanhold_task_report\` MCP tool with \`task_id="${TASK_ID}"\`, accurate \`status\` (\`done\`, \`review_needed\`, \`blocked\`, or \`released\`), \`progress_pct\`, concise scrubbed \`summary\`, and \`commit_sha64\` / \`pr_url\` if applicable.
EOF
)"

set +e
printf '%s\n' "${PROMPT_TEXT}" | agy "${AGY_ARGS[@]}" >"${LOG_FILE}" 2>&1
AGY_RC=$?
set -e

if [[ "${AGY_RC}" -ne 0 ]]; then
  echo "warn: agy exited with code ${AGY_RC} for task ${TASK_ID}; reporting blocked status." >&2
  titanhold-devd task report \
    --config "${CONFIG_PATH}" \
    --task-id "${TASK_ID}" \
    --status blocked \
    --summary "Headless agy worker exited with status ${AGY_RC} (timeout=${PRINT_TIMEOUT}); inspect ${LOG_FILE} on ${HOSTNAME:-titanhold-dev}." >/dev/null || true
  exit "${AGY_RC}"
fi

echo "info: completed headless agy run for task ${TASK_ID} (log: ${LOG_FILE})"
