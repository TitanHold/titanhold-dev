#!/usr/bin/env bash
set -euo pipefail

# Idempotent local workspace mirror for TitanHold-Dev guest VMs.
# Mirrors accessible GitHub repositories (via authenticated `gh` + `git`) and
# Cloudflare account configs/code/data (via authenticated `cf` CLI) into local
# directories and writes a verification manifest.
#
# Guardrails:
# - Never exports Cloudflare Worker secret values or Tunnel secret tokens.
# - Supports `--exclude-repo <owner/repo>` (and `TITANHOLD_SYNC_EXCLUDE_REPOS`)
#   to omit restricted private repositories from VM mirrors.

GITHUB_DIR="${HOME}/github"
CLOUDFLARE_DIR="${HOME}/cloudflare"
MANIFEST_PATH="${HOME}/LOCAL_MIRROR_MANIFEST.md"
SYNC_GITHUB="true"
SYNC_CLOUDFLARE="true"
CF_INCLUDE_DATA="true"
EXCLUDE_REPOS="${TITANHOLD_SYNC_EXCLUDE_REPOS:-}"
DRY_RUN="false"
GIT_CONCURRENCY="6"
R2_CONCURRENCY="3"

usage() {
  cat <<'EOF'
Usage: sync-workspace.sh [options]

Options:
  --github-dir <dir>       Destination for cloned GitHub repos (default: ~/github)
  --cloudflare-dir <dir>   Destination for Cloudflare exports (default: ~/cloudflare)
  --manifest <path>        Output path for summary manifest (default: ~/LOCAL_MIRROR_MANIFEST.md)
  --github-only            Sync GitHub repositories only
  --cloudflare-only        Sync Cloudflare resources only
  --cf-configs-only        Export Cloudflare configs/DNS/Workers/Pages only (skip D1/KV/R2 data)
  --exclude-repo <owner/repo>  Exclude a GitHub repository (repeatable; or set TITANHOLD_SYNC_EXCLUDE_REPOS)
  --git-concurrency <n>    Parallel git clone/fetch workers (default: 6)
  --r2-concurrency <n>     Parallel R2 object download workers (default: 3)
  --dry-run                Discover and print planned sync targets without writing files
  -h, --help               Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --github-dir) GITHUB_DIR="${2:-}"; shift 2 ;;
    --cloudflare-dir) CLOUDFLARE_DIR="${2:-}"; shift 2 ;;
    --manifest) MANIFEST_PATH="${2:-}"; shift 2 ;;
    --github-only) SYNC_CLOUDFLARE="false"; shift ;;
    --cloudflare-only) SYNC_GITHUB="false"; shift ;;
    --cf-configs-only) CF_INCLUDE_DATA="false"; shift ;;
    --exclude-repo)
      EXCLUDE_REPOS="${EXCLUDE_REPOS:+${EXCLUDE_REPOS},}${2:-}"
      shift 2
      ;;
    --git-concurrency) GIT_CONCURRENCY="${2:-6}"; shift 2 ;;
    --r2-concurrency) R2_CONCURRENCY="${2:-3}"; shift 2 ;;
    --dry-run) DRY_RUN="true"; shift ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

export SYNC_GITHUB SYNC_CLOUDFLARE CF_INCLUDE_DATA EXCLUDE_REPOS DRY_RUN
export GITHUB_DIR CLOUDFLARE_DIR MANIFEST_PATH GIT_CONCURRENCY R2_CONCURRENCY

python3 - <<'PY'
import base64
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

sync_github = os.environ["SYNC_GITHUB"] == "true"
sync_cf = os.environ["SYNC_CLOUDFLARE"] == "true"
cf_include_data = os.environ["CF_INCLUDE_DATA"] == "true"
exclude_repos = {r.strip() for r in os.environ.get("EXCLUDE_REPOS", "").split(",") if r.strip()}
dry_run = os.environ["DRY_RUN"] == "true"
gh_root = Path(os.environ["GITHUB_DIR"]).expanduser()
cf_root = Path(os.environ["CLOUDFLARE_DIR"]).expanduser()
manifest_path = Path(os.environ["MANIFEST_PATH"]).expanduser()
git_concurrency = max(1, int(os.environ["GIT_CONCURRENCY"]))
r2_concurrency = max(1, int(os.environ["R2_CONCURRENCY"]))

cf_env = os.environ.copy()


def run_cmd(cmd, env=None, text=True):
    return subprocess.run(cmd, capture_output=True, text=text, env=env)


def run_cf_raw(args, text=True, max_retries=4):
    """Run `cf <args> -q` with automatic backoff on HTTP 429 rate limits."""
    delay = 5
    for attempt in range(max_retries + 1):
        res = run_cmd(["cf", *args, "-q"], env=cf_env, text=text)
        if res.returncode == 0:
            return res
        err_text = res.stderr if text else res.stderr.decode(errors="replace")
        out_text = res.stdout if text else res.stdout.decode(errors="replace")
        combined = f"{err_text}\n{out_text}"
        if ("429" in combined or "10500" in combined or "Too Many Requests" in combined) and attempt < max_retries:
            wait_s = delay
            m = re.search(r'"retryAfterMs"\s*:\s*(\d+)', combined)
            if m:
                wait_s = min(310, max(5, int(m.group(1)) // 1000 + 2))
            print(f"  [cf 429] rate-limited on `cf {' '.join(args[:3])}`; sleeping {wait_s}s...", file=sys.stderr)
            time.sleep(wait_s)
            delay = min(120, delay * 2)
            continue
        return res
    return res


def run_cf_json(args):
    res = run_cf_raw(args, text=True)
    if res.returncode != 0:
        return None, (res.stderr or res.stdout).strip()
    try:
        return json.loads(res.stdout), None
    except Exception as exc:
        return None, f"json parse error: {exc}"


def safe_write_json(path: Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


_SAFE_SEG_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_GH_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")


def safe_path_segment(raw: str, label: str = "resource") -> str | None:
    """Validate a single remote directory/file name segment against path traversal."""
    if not isinstance(raw, str):
        return None
    name = raw.strip()
    if (
        not name
        or name in (".", "..")
        or ".." in name
        or "/" in name
        or "\\" in name
        or "\x00" in name
        or not _SAFE_SEG_RE.match(name)
    ):
        print(f"  [skip] unsafe {label} name rejected: {raw!r}", file=sys.stderr)
        return None
    return name


def safe_resolve_under(base: Path, rel_parts: list[str]) -> Path | None:
    """Resolve rel_parts beneath base and reject any sibling-prefix or symlink escape."""
    cleaned = []
    for part in rel_parts:
        if part in ("", ".", "..") or "\\" in part or "\x00" in part:
            return None
        cleaned.append(part)
    if not cleaned:
        return None
    base_resolved = base.resolve()
    candidate = (base_resolved / Path(*cleaned)).resolve()
    if candidate == base_resolved or not candidate.is_relative_to(base_resolved):
        return None
    return candidate


# Restrict newly created export directories/files (especially D1/KV/R2 data dumps) to owner-only.
os.umask(0o077)


# =============================================================================
# 1. GitHub Mirror
# =============================================================================
gh_repos_summary = []
if sync_github:
    print("=== [1/2] GitHub Repository Sync ===")
    auth_check = run_cmd(["gh", "auth", "status"])
    if auth_check.returncode != 0:
        print("error: gh CLI is not authenticated. Run `gh auth login --git-protocol https && gh auth setup-git`.", file=sys.stderr)
        sys.exit(1)

    me_res = run_cmd(["gh", "api", "user", "--jq", ".login"])
    if me_res.returncode != 0 or not me_res.stdout.strip():
        print("error: failed to resolve authenticated GitHub login", file=sys.stderr)
        sys.exit(1)
    user_login = me_res.stdout.strip()

    orgs_res = run_cmd(["gh", "api", "user/orgs", "--jq", ".[].login"])
    orgs = [line.strip() for line in orgs_res.stdout.splitlines() if line.strip()] if orgs_res.returncode == 0 else []

    repo_names = set()
    for owner in [user_login, *orgs]:
        r = run_cmd(["gh", "repo", "list", owner, "--limit", "200", "--json", "nameWithOwner", "--jq", ".[].nameWithOwner"])
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                name = line.strip()
                if name:
                    repo_names.add(name)

    skipped_repos = sorted(r for r in exclude_repos if r in repo_names)
    for r in skipped_repos:
        repo_names.discard(r)

    sorted_repos = sorted(repo_names)
    print(f"Discovered {len(sorted_repos)} GitHub repositories across {user_login} and orgs {orgs}" + (f" (excluded {len(skipped_repos)} repo(s))" if skipped_repos else ""))

    if dry_run:
        for rn in sorted_repos:
            print(f"  [dry-run] git sync -> {gh_root / rn}")
    else:
        gh_root.mkdir(parents=True, exist_ok=True)

        def sync_one_repo(full_name: str):
            parts = full_name.split("/")
            if (
                not _GH_REPO_RE.match(full_name)
                or len(parts) != 2
                or any(p.startswith("-") or p in (".", "..") or ".." in p for p in parts)
            ):
                return full_name, False, "unsafe repository name rejected"
            dest = safe_resolve_under(gh_root, parts)
            if dest is None:
                return full_name, False, "repository path escapes github mirror root"
            dest.parent.mkdir(parents=True, exist_ok=True)
            if (dest / ".git").is_dir():
                r = run_cmd(["git", "-C", str(dest), "fetch", "--all", "--tags", "--prune", "--quiet"])
                if r.returncode != 0:
                    return full_name, False, r.stderr.strip()
                # Fast-forward current branch if clean and tracking upstream
                status = run_cmd(["git", "-C", str(dest), "status", "--porcelain"])
                if status.returncode == 0 and not status.stdout.strip():
                    run_cmd(["git", "-C", str(dest), "pull", "--ff-only", "--quiet"])
                action = "updated"
            else:
                r = run_cmd(["git", "clone", "--quiet", "--", f"https://github.com/{full_name}.git", str(dest)])
                if r.returncode != 0:
                    return full_name, False, r.stderr.strip()
                run_cmd(["git", "-C", str(dest), "fetch", "--all", "--tags", "--quiet"])
                action = "cloned"

            head = run_cmd(["git", "-C", str(dest), "rev-parse", "--short", "HEAD"])
            branch = run_cmd(["git", "-C", str(dest), "symbolic-ref", "--short", "HEAD"])
            return full_name, True, {
                "action": action,
                "branch": branch.stdout.strip() if branch.returncode == 0 else "(detached/empty)",
                "head": head.stdout.strip() if head.returncode == 0 else "(empty repo)",
            }

        gh_failures = []
        with ThreadPoolExecutor(max_workers=git_concurrency) as ex:
            futs = [ex.submit(sync_one_repo, rn) for rn in sorted_repos]
            for fut in as_completed(futs):
                name, ok, info = fut.result()
                if ok:
                    gh_repos_summary.append({"name": name, **info})
                else:
                    gh_failures.append((name, info))
                    print(f"  FAIL {name}: {info}", file=sys.stderr)
        gh_repos_summary.sort(key=lambda x: x["name"])
        print(f"GitHub sync complete: {len(gh_repos_summary)}/{len(sorted_repos)} succeeded ({len(gh_failures)} failed)")
        if gh_failures:
            sys.exit(1)


# =============================================================================
# 2. Cloudflare Mirror
# =============================================================================
cf_summary = {
    "zones": [],
    "workers": [],
    "pages": [],
    "kvs": [],
    "d1": [],
    "r2": [],
}

if sync_cf:
    print("=== [2/2] Cloudflare Account Export ===")
    whoami, err = run_cf_json(["auth", "whoami"])
    if err or not isinstance(whoami, dict) or not whoami.get("authenticated"):
        print(f"error: cf CLI is not authenticated ({err}). Run `cf auth login --no-browser` or source ~/.config/titanhold/cf.env.", file=sys.stderr)
        sys.exit(1)

    # Export CLOUDFLARE_ACCOUNT_ID once so subsequent `cf` calls skip redundant GET /memberships.
    accounts = whoami.get("accounts") or []
    if not cf_env.get("CLOUDFLARE_ACCOUNT_ID") and len(accounts) == 1 and accounts[0].get("id"):
        cf_env["CLOUDFLARE_ACCOUNT_ID"] = accounts[0]["id"]
        print(f"Pinned CLOUDFLARE_ACCOUNT_ID={cf_env['CLOUDFLARE_ACCOUNT_ID']} to avoid /memberships rate-limit overhead")

    zones, _ = run_cf_json(["zones", "list"])
    zones = zones if isinstance(zones, list) else []
    workers_idx, _ = run_cf_json(["workers", "scripts", "search"])
    workers_idx = workers_idx if isinstance(workers_idx, list) else []
    pages_idx, _ = run_cf_json(["pages", "list"])
    pages_idx = pages_idx if isinstance(pages_idx, list) else []

    if dry_run:
        print(f"  [dry-run] Would export {len(zones)} zone(s), {len(workers_idx)} worker(s), {len(pages_idx)} pages project(s) -> {cf_root}")
        if cf_include_data:
            d1_list, _ = run_cf_json(["d1", "list"])
            kv_list, _ = run_cf_json(["kv", "namespaces", "list"])
            r2_data, _ = run_cf_json(["r2", "buckets", "list"])
            r2_buckets = r2_data.get("buckets", []) if isinstance(r2_data, dict) else (r2_data or [])
            print(f"  [dry-run] Would dump {len(d1_list or [])} D1 DB(s), {len(kv_list or [])} KV namespace(s), {len(r2_buckets)} R2 bucket(s)")
    else:
        for sub in ("account", "zones", "workers", "pages", "queues", "tunnels", "zero-trust", "d1", "kv", "r2"):
            (cf_root / sub).mkdir(parents=True, exist_ok=True)
        cf_root.chmod(0o700)

        # Account & account rulesets
        safe_write_json(cf_root / "account/whoami.json", whoami)
        acct_list, _ = run_cf_json(["accounts", "list"])
        if acct_list is not None:
            safe_write_json(cf_root / "account/accounts.json", acct_list)
        acct_rulesets, _ = run_cf_json(["rulesets", "list"])
        if acct_rulesets is not None:
            safe_write_json(cf_root / "account/rulesets.json", acct_rulesets)
            for rs in (acct_rulesets if isinstance(acct_rulesets, list) else []):
                rsid = safe_path_segment(rs.get("id", ""), "ruleset id")
                if rsid:
                    rs_detail, _ = run_cf_json(["rulesets", "get", rsid])
                    if rs_detail is not None:
                        safe_write_json(cf_root / "account/rulesets" / f"{rsid}.json", rs_detail)

        # Zones: DNS (JSON + BIND), rulesets, page rules, Universal SSL, Email Routing
        safe_write_json(cf_root / "zones/zones.json", zones)
        for z in zones:
            zid = z.get("id")
            zname = safe_path_segment(z.get("name", ""), "zone")
            if not zid or not zname:
                continue
            zdir = cf_root / "zones" / zname
            zdir.mkdir(parents=True, exist_ok=True)
            print(f"  Exporting zone: {zname}")
            cf_summary["zones"].append(zname)

            dns_json, _ = run_cf_json(["dns", "records", "list", "-z", zid])
            if dns_json is not None:
                safe_write_json(zdir / "dns-records.json", dns_json)
            bind_res = run_cf_raw(["dns", "records", "export", "-z", zid], text=True)
            if bind_res.returncode == 0 and bind_res.stdout:
                (zdir / "dns-records.bind").write_text(bind_res.stdout, encoding="utf-8")

            z_rulesets, _ = run_cf_json(["rulesets", "list", "-z", zid])
            if z_rulesets is not None:
                safe_write_json(zdir / "rulesets.json", z_rulesets)
                for rs in (z_rulesets if isinstance(z_rulesets, list) else []):
                    rsid = safe_path_segment(rs.get("id", ""), "zone ruleset id")
                    if rsid:
                        rs_detail, _ = run_cf_json(["rulesets", "get", rsid, "-z", zid])
                        if rs_detail is not None:
                            safe_write_json(zdir / "rulesets" / f"{rsid}.json", rs_detail)

            for fname, cmd in [
                ("page-rules.json", ["page-rules", "list", "-z", zid]),
                ("ssl-universal.json", ["ssl", "universal", "settings", "get", "-z", zid]),
                ("email-routing.json", ["email-routing", "settings", "get", "-z", zid]),
            ]:
                val, _ = run_cf_json(cmd)
                if val is not None:
                    safe_write_json(zdir / fname, val)

        # Workers (metadata, secret names only, version history, extracted modules)
        safe_write_json(cf_root / "workers/scripts-index.json", workers_idx)
        for w in workers_idx:
            wname_raw = w.get("script_name") or w.get("id")
            wname = safe_path_segment(wname_raw or "", "worker")
            if not wname:
                continue
            wdir = cf_root / "workers" / wname
            wdir.mkdir(parents=True, exist_ok=True)
            print(f"  Exporting worker: {wname}")
            cf_summary["workers"].append(wname)

            wmeta, _ = run_cf_json(["workers", "get", wname_raw])
            if wmeta is not None:
                safe_write_json(wdir / "worker.json", wmeta)
            secrets, _ = run_cf_json(["workers", "secrets", "list", "--worker", wname_raw])
            if secrets is not None:
                safe_write_json(wdir / "secrets-names.json", secrets)
            versions, _ = run_cf_json(["workers", "versions", "list", "--worker", wname_raw, "--per-page", "20"])
            if versions is not None:
                safe_write_json(wdir / "versions.json", versions)
                vlist = versions if isinstance(versions, list) else versions.get("items", [])
                if vlist and vlist[0].get("id"):
                    vid = vlist[0]["id"]
                    vdetail, _ = run_cf_json(["workers", "versions", "get", vid, "--worker", wname_raw, "--include", "modules,sourcemaps"])
                    if vdetail is None:
                        vdetail, _ = run_cf_json(["workers", "versions", "get", vid, "--worker", wname_raw, "--include", "modules"])
                    if vdetail is not None:
                        safe_write_json(wdir / "latest-version.json", vdetail)
                        mdir = wdir / "modules"
                        mdir.mkdir(exist_ok=True)
                        for mod in (vdetail.get("modules") or []):
                            mname = mod.get("name")
                            b64 = mod.get("content_base64")
                            if mname and b64 is not None:
                                rel_parts = [p for p in mname.lstrip("/").split("/") if p]
                                outp = safe_resolve_under(mdir, rel_parts)
                                if outp is not None:
                                    outp.parent.mkdir(parents=True, exist_ok=True)
                                    outp.write_bytes(base64.b64decode(b64))
                                else:
                                    print(f"    [skip] unsafe worker module path rejected: {mname!r}", file=sys.stderr)

        # Pages (projects, domains, deployments)
        safe_write_json(cf_root / "pages/projects.json", pages_idx)
        for p in pages_idx:
            pname_raw = p.get("name")
            pname = safe_path_segment(pname_raw or "", "pages project")
            if not pname:
                continue
            pdir = cf_root / "pages" / pname
            pdir.mkdir(parents=True, exist_ok=True)
            cf_summary["pages"].append(pname)
            domains, _ = run_cf_json(["pages", "domains", "list", "--project-name", pname_raw])
            if domains is not None:
                safe_write_json(pdir / "domains.json", domains)
            deployments, _ = run_cf_json(["pages", "deployments", "list", "--project-name", pname_raw])
            if deployments is not None:
                safe_write_json(pdir / "deployments.json", deployments)

        # Queues, Tunnels (non-secret metadata + ingress config only), Zero Trust
        queues, _ = run_cf_json(["queues", "list"])
        if queues is not None:
            safe_write_json(cf_root / "queues/queues.json", queues)

        tunnels, _ = run_cf_json(["tunnels", "list"])
        if tunnels is not None:
            safe_write_json(cf_root / "tunnels/tunnels.json", tunnels)
            for t in (tunnels if isinstance(tunnels, list) else []):
                if t.get("deleted_at") is None and t.get("id") and t.get("name"):
                    tname = safe_path_segment(t["name"], "tunnel")
                    if not tname:
                        continue
                    tmeta, _ = run_cf_json(["tunnels", "get", t["id"]])
                    if tmeta is not None:
                        safe_write_json(cf_root / "tunnels" / f"{tname}.json", tmeta)
                    tcfg, _ = run_cf_json(["tunnels", "config", "get", t["id"]])
                    if tcfg is not None:
                        safe_write_json(cf_root / "tunnels" / f"{tname}-config.json", tcfg)

        for fname, cmd in [
            ("access-applications.json", ["zero-trust", "access", "applications", "list"]),
            ("access-reusable-policies.json", ["zero-trust", "access", "policies", "list"]),
            ("access-groups.json", ["zero-trust", "access", "rule-groups", "list"]),
            ("access-service-tokens.json", ["zero-trust", "access", "service-tokens", "list"]),
            ("access-identity-providers.json", ["zero-trust", "identity-providers", "list"]),
            ("gateway-rules.json", ["zero-trust", "gateway", "rules", "list"]),
        ]:
            val, _ = run_cf_json(cmd)
            if val is not None:
                safe_write_json(cf_root / "zero-trust" / fname, val)

        if cf_include_data:
            # D1 databases
            dbs, _ = run_cf_json(["d1", "list"])
            dbs = dbs if isinstance(dbs, list) else []
            safe_write_json(cf_root / "d1/databases.json", dbs)
            for db in dbs:
                uuid = db["uuid"]
                dname = safe_path_segment(db.get("name", ""), "D1 database")
                if not dname:
                    continue
                ddir = cf_root / "d1" / dname
                tdir = ddir / "tables"
                tdir.mkdir(parents=True, exist_ok=True)
                print(f"  Dumping D1: {dname}")

                meta, _ = run_cf_json(["d1", "get", uuid])
                if meta is not None:
                    safe_write_json(ddir / "database.json", meta)

                schema_res, _ = run_cf_json([
                    "d1", "query", uuid, "--sql",
                    "SELECT type, name, tbl_name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' ORDER BY CASE type WHEN 'table' THEN 1 WHEN 'index' THEN 2 WHEN 'trigger' THEN 3 WHEN 'view' THEN 4 ELSE 5 END, name;",
                ])
                objects = schema_res[0].get("results", []) if isinstance(schema_res, list) and schema_res else []
                safe_write_json(ddir / "sqlite_master.json", objects)
                (ddir / "schema.sql").write_text(";\n\n".join(o["sql"] for o in objects if o.get("sql")) + (";\n" if objects else ""), encoding="utf-8")

                all_tables = [o for o in objects if o.get("type") == "table"]
                virtual_names = {o["name"] for o in all_tables if (o.get("sql") or "").upper().startswith("CREATE VIRTUAL TABLE")}
                shadow_suffixes = ("_data", "_idx", "_content", "_docsize", "_config")

                sqlite_path = ddir / f"{dname}.sqlite"
                if sqlite_path.exists():
                    sqlite_path.unlink()
                conn = sqlite3.connect(str(sqlite_path))
                conn.execute("PRAGMA foreign_keys = OFF;")

                real_tables = [
                    o for o in all_tables
                    if not any(o["name"].startswith(v + s) for v in virtual_names for s in shadow_suffixes)
                ]
                for o in real_tables:
                    try:
                        conn.execute(o["sql"])
                    except Exception as exc:
                        print(f"    sqlite create warning ({o['name']}): {exc}", file=sys.stderr)

                total_rows = 0
                for o in real_tables:
                    tname = o["name"]
                    qname = '"' + tname.replace('"', '""') + '"'
                    rows = []
                    offset = 0
                    page_size = 200
                    while True:
                        res, qerr = run_cf_json(["d1", "query", uuid, "--sql", f"SELECT * FROM {qname} LIMIT {page_size} OFFSET {offset};"])
                        if qerr or not isinstance(res, list) or not res:
                            break
                        chunk = res[0].get("results", [])
                        rows.extend(chunk)
                        if len(chunk) < page_size:
                            break
                        offset += page_size
                    safe_tname = safe_path_segment(tname, "D1 table")
                    if safe_tname:
                        safe_write_json(tdir / f"{safe_tname}.json", rows)
                    total_rows += len(rows)
                    if rows:
                        cols = list(rows[0].keys())
                        qcols = ", ".join('"' + c.replace('"', '""') + '"' for c in cols)
                        placeholders = ", ".join("?" for _ in cols)
                        ins_sql = f"INSERT INTO {qname} ({qcols}) VALUES ({placeholders})"
                        for row in rows:
                            vals = [json.dumps(row.get(c)) if isinstance(row.get(c), (dict, list)) else row.get(c) for c in cols]
                            try:
                                conn.execute(ins_sql, vals)
                            except Exception:
                                break

                for o in objects:
                    if o.get("type") in ("index", "trigger", "view") and o.get("sql"):
                        try:
                            conn.execute(o["sql"])
                        except Exception:
                            pass

                conn.commit()
                with open(ddir / f"{dname}.sql", "w", encoding="utf-8") as sf:
                    for line in conn.iterdump():
                        sf.write(f"{line}\n")
                integrity = conn.execute("PRAGMA integrity_check;").fetchone()
                conn.close()
                cf_summary["d1"].append((dname, len(real_tables), total_rows, bool(integrity and integrity[0] == "ok")))

            # KV namespaces (note: pass literal key name — cf CLI encodes positional keys)
            namespaces, _ = run_cf_json(["kv", "namespaces", "list"])
            namespaces = namespaces if isinstance(namespaces, list) else []
            safe_write_json(cf_root / "kv/namespaces.json", namespaces)
            for ns in namespaces:
                nsid = ns["id"]
                title_raw = ns.get("title", "")
                title = safe_path_segment(title_raw, "KV namespace")
                if not title:
                    continue
                ndir = cf_root / "kv" / title
                vdir = ndir / "values"
                vdir.mkdir(parents=True, exist_ok=True)
                cf_summary["kvs"].append(title)
                all_keys = []
                cursor = None
                seen_cursors = set()
                while True:
                    kcmd = ["kv", "keys", "list", "--namespace-id", nsid, "--limit", "1000"]
                    if cursor:
                        kcmd.extend(["--cursor", cursor])
                    page, _ = run_cf_json(kcmd)
                    if not isinstance(page, list) or not page:
                        break
                    all_keys.extend(page)
                    if len(page) < 1000:
                        break
                    next_cursor = page[-1].get("name")
                    if not next_cursor or next_cursor in seen_cursors:
                        break
                    seen_cursors.add(next_cursor)
                    cursor = next_cursor
                safe_write_json(ndir / "keys.json", all_keys)
                for k in all_keys:
                    kname = k["name"]
                    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", kname)
                    if not safe_name or safe_name in (".", ".."):
                        safe_name = "key_invalid"
                    res = run_cf_raw(["kv", "keys", "get", kname, "--namespace-id", nsid], text=False)
                    if res.returncode == 0:
                        ext = ".json" if res.stdout.lstrip().startswith((b"{", b"[")) else ".bin"
                        (vdir / f"{safe_name}{ext}").write_bytes(res.stdout)

            # R2 buckets (paginated --per-page 1000 + --start-after, literal keys, throttled)
            bdata, _ = run_cf_json(["r2", "buckets", "list"])
            if bdata is not None:
                safe_write_json(cf_root / "r2/buckets.json", bdata)
            buckets = bdata.get("buckets", []) if isinstance(bdata, dict) else (bdata or [])
            for b in buckets:
                bname_raw = b.get("name", "")
                bname = safe_path_segment(bname_raw, "R2 bucket")
                if not bname:
                    continue
                bdir = cf_root / "r2" / bname
                odir = bdir / "objects"
                odir.mkdir(parents=True, exist_ok=True)
                all_objs = []
                start_after = None
                while True:
                    lcmd = ["r2", "objects", "list", "--bucket-name", bname_raw, "--per-page", "1000"]
                    if start_after is not None:
                        lcmd.extend(["--start-after", start_after])
                    page, _ = run_cf_json(lcmd)
                    items = page if isinstance(page, list) else (page.get("objects", []) if isinstance(page, dict) else [])
                    if not items:
                        break
                    all_objs.extend(items)
                    if len(items) < 1000:
                        break
                    start_after = items[-1]["key"]
                safe_write_json(bdir / "objects-index.json", all_objs)
                print(f"  Downloading R2 bucket {bname}: {len(all_objs)} object(s)")

                def dl_one(obj):
                    key = obj["key"]
                    expected = obj.get("size")
                    if "\\" in key or "\x00" in key:
                        return key, False, 0
                    rel_parts = [p for p in key.split("/") if p]
                    dest = safe_resolve_under(odir, rel_parts)
                    if dest is None:
                        return key, False, 0
                    if dest.exists() and expected is not None and dest.stat().st_size == expected:
                        return key, True, expected
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    res = run_cf_raw(["r2", "objects", "get", key, "--bucket-name", bname_raw], text=False)
                    if res.returncode != 0:
                        return key, False, 0
                    dest.write_bytes(res.stdout)
                    return key, True, len(res.stdout)

                ok_cnt = 0
                total_bytes = 0
                with ThreadPoolExecutor(max_workers=r2_concurrency) as ex:
                    for fut in as_completed([ex.submit(dl_one, o) for o in all_objs]):
                        _, ok, sz = fut.result()
                        if ok:
                            ok_cnt += 1
                            total_bytes += sz
                cf_summary["r2"].append((bname, ok_cnt, len(all_objs), total_bytes))

# =============================================================================
# 3. Write Manifest
# =============================================================================
if not dry_run:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        "# Local Mirror Manifest",
        "",
        f"- **Generated:** `{now}`",
    ]
    if sync_github:
        lines.append(f"- **GitHub Mirror:** `{gh_root}` ({len(gh_repos_summary)} repos)")
    if sync_cf:
        lines.append(f"- **Cloudflare Mirror:** `{cf_root}`")

    if sync_github:
        lines += [
            "",
            f"## GitHub Repositories ({len(gh_repos_summary)})",
            "",
            "| Repository | Branch | HEAD |",
            "|---|---|---|",
        ]
        for r in gh_repos_summary:
            lines.append(f"| `{r['name']}` | `{r['branch']}` | `{r['head']}` |")

    if sync_cf:
        lines += [
            "",
            "## Cloudflare Exports",
            "",
            f"- **Zones ({len(cf_summary['zones'])}):** " + ", ".join(f"`{z}`" for z in sorted(cf_summary["zones"])),
            f"- **Workers ({len(cf_summary['workers'])}):** " + ", ".join(f"`{w}`" for w in sorted(cf_summary["workers"])),
            f"- **Pages ({len(cf_summary['pages'])}):** " + ", ".join(f"`{p}`" for p in sorted(cf_summary["pages"])),
            f"- **KV Namespaces ({len(cf_summary['kvs'])}):** " + ", ".join(f"`{k}`" for k in sorted(cf_summary["kvs"])),
        ]
        if cf_summary["d1"]:
            lines += ["", "### D1 Databases", "", "| Database | Tables | Rows | SQLite Integrity |", "|---|---:|---:|---|"]
            for dname, tbls, rows, ok in cf_summary["d1"]:
                lines.append(f"| `{dname}` | {tbls} | {rows} | {'OK' if ok else 'FAIL'} |")
        if cf_summary["r2"]:
            lines += ["", "### R2 Buckets", "", "| Bucket | Objects | Bytes |", "|---|---:|---:|"]
            for bname, okc, tot, bsz in cf_summary["r2"]:
                lines.append(f"| `{bname}` | {okc}/{tot} | {bsz:,} |")

    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote manifest: {manifest_path}")
PY
