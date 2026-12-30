#!/usr/bin/env bash
set -euo pipefail

# Single-task autonomous worker for the Ops Hub control plane (e.g. https://ops.example.com).
# Intended to be invoked manually or via titanhold-task-worker.timer (opt-in).
#
# Safety & Guardrails:
# - Non-blocking flock prevents overlapping runs across timer ticks.
# - Peeks the queue before claiming so empty queues or quota blocks never hold leases.
# - Enforces >=20% Antigravity quota reserve (configurable via --min-quota-pct).
# - Passes task instructions to `agy` via stream-json stdin (never secrets in argv).
# - Releases/reports blocked if `agy` crashes or times out so tasks do not stall for 2h.

export PATH="${PATH:+${PATH}:}${HOME}/.local/bin:${HOME}/.cargo/bin:/usr/local/bin:/usr/bin:/bin"

# On headless Linux VMs without org.freedesktop.secrets (GNOME Keyring),
# Antigravity CLI uses file-based token storage when an SSH session is detected.
if [[ -z "${SSH_CONNECTION:-}" ]]; then
  export SSH_CONNECTION="127.0.0.1 0 127.0.0.1 22"
fi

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
USE_SUPERVISOR="${TASK_WORKER_USE_SUPERVISOR:-true}"
SUPERVISOR_BIN="${ACP_SUPERVISOR_BIN:-acp-supervisor}"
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
  --use-supervisor         Supervise agy via acp-supervisor wrap-acp --inherit-stdin when present (default)
  --no-supervisor          Run agy directly without an ACP supervisor wrapper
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
    --use-supervisor) USE_SUPERVISOR="true"; shift ;;
    --no-supervisor) USE_SUPERVISOR="false"; shift ;;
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

if [[ ! "${PRINT_TIMEOUT}" =~ ^[0-9]+[smh]?$ ]]; then
  echo "error: --timeout must match ^[0-9]+[smh]?$ (got '${PRINT_TIMEOUT}')" >&2
  exit 1
fi

if [[ ! "${MIN_QUOTA_PCT}" =~ ^[0-9]+([.][0-9]+)?$ ]] \
  || ! awk -v v="${MIN_QUOTA_PCT}" 'BEGIN { exit !(v >= 0 && v <= 100) }'; then
  echo "error: --min-quota-pct must be a number between 0 and 100 (got '${MIN_QUOTA_PCT}')" >&2
  exit 1
fi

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

# Acquire a single-instance non-blocking lock in a private 0700 directory
# (avoiding predictable /tmp lock paths when XDG_RUNTIME_DIR is unset under systemd).
mkdir -p "${STATE_DIR}"
chmod 0700 "${STATE_DIR}"
LOCK_BASE="${XDG_RUNTIME_DIR:-${STATE_DIR}}"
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
# (the Ops Hub skips Idle Patrol in read-only peek mode, so explicit --allow-idle-patrol
# proceeds directly to the quota check and atomic claim).
if [[ "${PEEK_ONLY}" == "true" || "${ALLOW_IDLE_PATROL}" != "true" ]]; then
  PEEK_JSON="$(titanhold-devd "${NEXT_ARGS[@]}" --peek)"
  if [[ "${PEEK_ONLY}" == "true" ]]; then
    printf '%s\n' "${PEEK_JSON}"
    exit 0
  fi
  HAS_TASK="$(printf '%s' "${PEEK_JSON}" | jq -r 'if .task != null then "true" else "false" end')"
  if [[ "${HAS_TASK}" != "true" ]]; then
    echo "info: no eligible tasks queued on Ops Hub."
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
# Look for Gemini remaining_fraction buckets (0.0..1.0) or percentage fields
vals = []
gemini_vals = []
def walk(obj):
    if isinstance(obj, dict):
        bid = str(obj.get("id", "")).lower()
        rf = obj.get("remaining_fraction")
        if isinstance(rf, (int, float)):
            pct = float(rf) * 100.0
            if bid.startswith("gemini-"):
                gemini_vals.append(pct)
            else:
                vals.append(pct)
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
effective = gemini_vals or vals
if effective and min(effective) < min_pct:
    print(f"low:{min(effective):.1f}")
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
TASK_REPO="$(printf '%s' "${CLAIM_JSON}" | jq -r '.task.target_repo // .task.repo_full_name // .task.repo // empty')"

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
umask 077
RUN_TS="$(date -u +%Y%m%dT%H%M%SZ)"
SAFE_TASK_ID="$(printf '%s' "${TASK_ID}" | tr -cd 'A-Za-z0-9._-')"
if [[ -z "${SAFE_TASK_ID}" || "${SAFE_TASK_ID}" == "." || "${SAFE_TASK_ID}" == ".." ]]; then
  SAFE_TASK_ID="task-$(date -u +%s)"
fi
LOG_FILE="${STATE_DIR}/${RUN_TS}-${SAFE_TASK_ID}.log"

AGY_ARGS=(--input-format stream-json --output-format stream-json --mode "${AGY_MODE}" --print-timeout "${PRINT_TIMEOUT}")
REPO_DIR=""
GITHUB_REAL="$(realpath -m "${GITHUB_DIR}")"
if [[ -n "${TASK_REPO}" ]]; then
  if [[ ! "${TASK_REPO}" =~ ^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)?$ ]] \
    || [[ "${TASK_REPO}" == "." || "${TASK_REPO}" == ".." || "${TASK_REPO}" == "./"* || "${TASK_REPO}" == "../"* || "${TASK_REPO}" == *"/." || "${TASK_REPO}" == *"/.." || "${TASK_REPO}" == *".."* ]]; then
    echo "warn: ignoring unsafe TASK_REPO value from task payload" >&2
  else
    CANDIDATE_REAL="$(realpath -m "${GITHUB_REAL}/${TASK_REPO}")"
    if [[ "${CANDIDATE_REAL}" == "${GITHUB_REAL}/"* && -d "${CANDIDATE_REAL}" ]]; then
      REPO_DIR="${CANDIDATE_REAL}"
      AGY_ARGS+=(--add-dir "${REPO_DIR}")
    fi
  fi
fi
if [[ -z "${REPO_DIR}" && -d "${GITHUB_REAL}" ]]; then
  AGY_ARGS+=(--add-dir "${GITHUB_REAL}")
fi

PROMPT_TEXT="$(cat <<EOF
You are executing a claimed task from the Ops Hub control plane on headless node '${HOSTNAME:-titanhold-dev}'.

Claimed task payload (JSON):
${CLAIM_JSON}

Local workspace notes:
- Local GitHub mirror root: ${GITHUB_DIR}
- Matched local repo directory: ${REPO_DIR:-"(not present locally; clone or inspect as permitted)"}

Mandatory guardrails:
1. Follow all Ops Hub guardrails: never transmit raw secrets, OAuth tokens, or PII; maintain >=20% quota reserve; prefer cross-family verification when another model family is active and honor server-assigned clean-room fallback when the Ops Hub assigns a verify task to this node (never bypassing exclude_agent); enforce metadata-only/workstation-pinned boundaries for restricted private repositories.
2. When you finish, are blocked, or need review, call the \`titanhold_task_report\` MCP tool with \`task_id="${TASK_ID}"\`, accurate \`status\` (\`done\`, \`review_needed\`, \`blocked\`, or \`released\`), \`progress_pct\`, concise scrubbed \`summary\`, and \`commit_sha64\` / \`pr_url\` if applicable.
EOF
)"

# Supervise headless agy inside an external ACP supervisor (`wrap-acp --inherit-stdin`) when available.
SUPERVISOR_CMD=(agy "${AGY_ARGS[@]}")
if [[ "${USE_SUPERVISOR}" == "true" ]] && command -v "${SUPERVISOR_BIN}" >/dev/null 2>&1; then
  SUPERVISOR_DIR="${STATE_DIR}/supervisor"
  mkdir -p "${SUPERVISOR_DIR}/quarantine"
  chmod 0700 "${SUPERVISOR_DIR}" "${SUPERVISOR_DIR}/quarantine"
  WRAP_TTL_SECS=5460
  if [[ "${PRINT_TIMEOUT}" =~ ^([0-9]+)s?$ ]]; then
    WRAP_TTL_SECS=$(( 10#${BASH_REMATCH[1]} + 60 ))
  elif [[ "${PRINT_TIMEOUT}" =~ ^([0-9]+)m$ ]]; then
    WRAP_TTL_SECS=$(( 10#${BASH_REMATCH[1]} * 60 + 60 ))
  elif [[ "${PRINT_TIMEOUT}" =~ ^([0-9]+)h$ ]]; then
    WRAP_TTL_SECS=$(( 10#${BASH_REMATCH[1]} * 3600 + 60 ))
  fi
  WRITE_ROOT="${REPO_DIR:-${GITHUB_REAL}}"
  TASK_POLICY_FILE="${SUPERVISOR_DIR}/${SAFE_TASK_ID}-policy.json"
  jq -n \
    --arg write_root "${WRITE_ROOT}" \
    --arg cfg_dir "${HOME}/.config/titanhold" \
    --arg state_dir "${HOME}/.local/state/titanhold-dev" \
    --arg ssh_dir "${HOME}/.ssh" \
    --argjson ttl "${WRAP_TTL_SECS}" \
    '{
      allowedNamespaces: ["agy.core", "mcp.local", "mcp.titanhold"],
      deniedTools: [],
      extraAllowedCoreTools: [],
      extraMutatingTools: [],
      allowedWriteRoots: [$write_root],
      deniedPaths: [$cfg_dir, $state_dir, $ssh_dir, "/etc/titanhold-dev"],
      protectSelfHooks: true,
      maxTokens: 2000000,
      maxMicroUsd: 25000000,
      maxMutations: 500,
      maxSpawnDepth: 2,
      ttlSecs: $ttl
    }' > "${TASK_POLICY_FILE}"
  chmod 0600 "${TASK_POLICY_FILE}"
  export ACP_SUPERVISOR_POLICY_FILE="${TASK_POLICY_FILE}"

  SUPERVISOR_CMD=(
    "${SUPERVISOR_BIN}" wrap-acp
    --ttl-secs "${WRAP_TTL_SECS}"
    --inherit-stdin
    --state-file "${SUPERVISOR_DIR}/${SAFE_TASK_ID}-state.json"
    --audit-log "${SUPERVISOR_DIR}/${SAFE_TASK_ID}-audit.jsonl"
    --quarantine-dir "${SUPERVISOR_DIR}/quarantine"
    --
    agy "${AGY_ARGS[@]}"
  )
fi

set +e
jq -nc --arg content "${PROMPT_TEXT}" '{event:"user",message:{content:$content}}' \
  | "${SUPERVISOR_CMD[@]}" >"${LOG_FILE}" 2>&1
AGY_RC=$?
set -e

RESULT_STATUS="$(jq -Rr 'fromjson? | select(type == "object" and .event == "result") | .result.status' "${LOG_FILE}" 2>/dev/null | tail -n 1 || true)"

if [[ "${AGY_RC}" -ne 0 || ( -n "${RESULT_STATUS}" && "${RESULT_STATUS}" != "SUCCESS" ) ]]; then
  echo "warn: agy exited with code ${AGY_RC} (result=${RESULT_STATUS:-unknown}) for task ${TASK_ID}; reporting blocked status." >&2
  titanhold-devd task report \
    --config "${CONFIG_PATH}" \
    --task-id "${TASK_ID}" \
    --status blocked \
    --summary "Headless agy worker exited with status ${AGY_RC} (result=${RESULT_STATUS:-unknown}, timeout=${PRINT_TIMEOUT}); inspect ${LOG_FILE} on ${HOSTNAME:-titanhold-dev}." >/dev/null || true
  exit $(( AGY_RC != 0 ? AGY_RC : 1 ))
fi

# Guard against infinite retry loops when a headless session exits 0 without reporting a
# terminal/handover status (e.g. a PreToolUse hook denied titanhold_task_report).
POST_PEEK_JSON="$(titanhold-devd task next --config "${CONFIG_PATH}" --peek 2>/dev/null || true)"
STILL_OWNED="$(printf '%s' "${POST_PEEK_JSON}" | jq -r --arg tid "${TASK_ID}" 'if (.resumedExisting == true or .task.status == "in_progress") and ((.task.task_id // .task.id // "") == $tid) then "true" else "false" end' 2>/dev/null || echo "false")"
if [[ "${STILL_OWNED}" == "true" ]]; then
  RESP_SNIPPET="$(jq -Rr 'fromjson? | select(type == "object" and .event == "result") | .result.response // ""' "${LOG_FILE}" 2>/dev/null | tail -n 1 | head -c 500 || true)"
  echo "warn: headless agy run exited 0 without closing/updating ${TASK_ID}; marking blocked to prevent retry loop." >&2
  titanhold-devd task report \
    --config "${CONFIG_PATH}" \
    --task-id "${TASK_ID}" \
    --status blocked \
    --summary "Headless agy worker exited cleanly without reporting a final status for ${TASK_ID} (preventing retry loop; inspect ${LOG_FILE} on ${HOSTNAME:-titanhold-dev}). Last response excerpt: ${RESP_SNIPPET}" >/dev/null || true
fi

echo "info: completed headless agy run for task ${TASK_ID} (log: ${LOG_FILE})"
