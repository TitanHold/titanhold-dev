# TitanHold-Dev Workspace Rules

These rules apply to all work inside the `titanhold-dev` repository.

## Safety & Rust Standards

- Every Rust crate in this workspace MUST declare `#![forbid(unsafe_code)]` in its crate root (`lib.rs` and `main.rs`). Use safe Rust and POSIX utilities (such as `df -Pk`) instead of `unsafe` FFI calls.
- Keep `Cargo.lock` committed so builds stay reproducible and pinned.
- This workspace intentionally pins Rust Edition `2021` and MSRV `1.80` (`Cargo.toml`) for broad Ubuntu 24.04 LTS / appliance toolchain compatibility.
- All changes must pass `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.

## Secrets & Credentials

- Never store credentials (`CF_ACCESS_CLIENT_ID`, `CF_ACCESS_CLIENT_SECRET`, `TUNNEL_TOKEN`, `TITANHOLD_INTEL_HMAC_KEY`, `thp_*` pairing codes, or `thk_*` agent keys) in `node.toml`, `mcp_config.json`, cloud-init templates, Packer variable files, source code, disk spool files, or command-line arguments (including `jq --arg`).
- Runtime secrets live exclusively in `0600` files:
  - `/etc/titanhold-dev/secrets.env` (`root:root`, loaded via systemd `EnvironmentFile`)
  - `~/.config/titanhold/access-token-mcp.json` (`titanhold:titanhold`)
  - `~/.config/titanhold/harness-key.json` (`titanhold:titanhold`, revocable `thk_*` key saved atomically by `titanhold-devd pair` or `mcp-stdio`)
- Credential wrappers must redact fields in `Debug` implementations and fail closed if a credentials file is group- or world-readable (`mode & 0o077 != 0`).
- Never print, log, spool, or transmit raw secret tokens; `titanhold_intel_proto::sanitize_attributes` scrubs keys and prefixes (`eyJ`, `cf_`, `sk-`, `thp_`, `thk_`).

## Network, Cloudflare & `TitanHold-Intel` Guardrails

- Production `TitanHold-Intel` runs at **`https://ops.titanhold.ca`** (behind Cloudflare Access app `titanhold-intel-protected` with `Service Auth` policy, D1 `DOCS_DB`, `BuilderWatchdogDO`, and `POST /mcp`). Do **not** modify live Cloudflare Workers or Access policies from this repo without explicit owner approval.
- All guest VMs operate outbound-only with **zero inbound LAN firewall ports** by default. Management ingress and SSH use `cloudflared` Tunnel (`TUNNEL_TOKEN` via environment variable, never argv) paired with Cloudflare Access.
- Every HTTP client attaching Cloudflare Access Service Token headers (`CF-Access-Client-Id`, `CF-Access-Client-Secret`) MUST disable redirects (`reqwest::redirect::Policy::none()`) and omit any `Origin` header (`ops.titanhold.ca/mcp` rejects browser `Origin` headers with `403`). Treat `3xx` responses as authentication/policy errors.
- Enforce `https://` for `intel_base_url` unless `allow_insecure_loopback = true` and the host is explicitly loopback (`127.0.0.1`, `localhost`, or `[::1]`).
- **`TitanHold-Intel` Restricted Repo Boundary:** Monitoring-only CI metadata, one-way workstation heartbeats, and workstation-pinned local tasks ONLY (`target_agent != "any"`, never cloud API runners) for restricted private repositories. Zero PAT code reads, diffs, docs indexing, R2 code archives, or loopback daemon bridging.
- **Cross-Family Verification:** Never claim or verify work authored by the same model family (`google`, `anthropic`, `openai`, `open-weights`) or the same host agent (`exclude_agent`).
- When interacting with Cloudflare resources or Workers, use the `cf` CLI (`cloudflare.config.ts`) rather than Wrangler, unless a project already has a Wrangler configuration file. Never commit `wrangler.jsonc` or `wrangler.toml` into this repository.

## Hypervisor Priorities & Parity

- **Priority 1 (Tier-0):** Windows **Hyper-V Generation 2** (`UEFI`, `MicrosoftUEFICertificateAuthority` Secure Boot, `vTPM 2.0`, differencing VHDX, Integration Services KVP).
- **Priority 2:** Linux **KVM/libvirt** (`OVMF` UEFI, emulated TPM 2.0 `tpm-crb`, `qcow2` overlay).
- **Priority 3:** macOS **Apple Virtualization.framework** via Lima (`vmType: "vz"`, `mounts: []`, `ssh.forwardAgent: false`).
- Preserve cross-hypervisor parity in `guest/cloud-init/`, `guest/scripts/bootstrap-ubuntu2404.sh`, and `titanhold-devd` across both `amd64` and `arm64`.
- All host deployment scripts must support safe dry-run previews (`-WhatIf` / `--dry-run`) and must never mount the host user's home directory or forward SSH agents into the guest by default.
