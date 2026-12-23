# TitanHold-Dev Workspace Rules

These rules apply to all work inside the `titanhold-dev` repository.

## Safety & Rust Standards

- Every Rust crate in this workspace MUST declare `#![forbid(unsafe_code)]` in its crate root (`lib.rs` and `main.rs`). Use safe Rust and POSIX utilities (such as `df -Pk`) instead of `unsafe` FFI calls.
- Keep `Cargo.lock` committed so builds stay reproducible and pinned.
- All changes must pass `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.

## Secrets & Credentials

- Never store credentials (`CF_ACCESS_CLIENT_ID`, `CF_ACCESS_CLIENT_SECRET`, `TUNNEL_TOKEN`, `TITANHOLD_INTEL_HMAC_KEY`) in `node.toml`, cloud-init templates, Packer variable files, source code, or command-line arguments.
- Runtime secrets live exclusively in `/etc/titanhold-dev/secrets.env` with permissions `0600` (`root:root`), loaded via systemd `EnvironmentFile`.
- `RuntimeSecrets` and any credential wrapper must redact fields in `Debug` implementations and fail closed if a secrets file is group- or world-readable (`mode & 0o077 != 0`).
- Never print, log, or transmit raw secret tokens; `titanhold-intel-proto::sanitize_attributes` must scrub telemetry attributes before emission or spooling.

## Network & Cloudflare Security

- All guest VMs operate outbound-only with **zero inbound LAN firewall ports** by default. Management ingress and SSH use `cloudflared` Tunnel (`TUNNEL_TOKEN` via environment variable, never argv) paired with Cloudflare Access.
- Every HTTP client attaching Cloudflare Access Service Token headers (`CF-Access-Client-Id`, `CF-Access-Client-Secret`) MUST disable redirects (`reqwest::redirect::Policy::none()`) so credentials are never leaked across origins. Treat `3xx` responses as authentication/policy errors.
- Enforce `https://` for `intel_base_url` unless `allow_insecure_loopback = true` and the host is explicitly loopback (`127.0.0.1`, `localhost`, or `[::1]`).
- When interacting with Cloudflare resources or Workers, use the `cf` CLI (`cloudflare.config.ts`) rather than Wrangler, unless a project already has a Wrangler configuration file. Never commit `wrangler.jsonc` or `wrangler.toml` into this repository.

## Hypervisor Priorities & Parity

- **Priority 1 (Tier-0):** Windows **Hyper-V Generation 2** (`UEFI`, `MicrosoftUEFICertificateAuthority` Secure Boot, `vTPM 2.0`, differencing VHDX, Integration Services KVP).
- **Priority 2:** Linux **KVM/libvirt** (`OVMF` UEFI, emulated TPM 2.0 `tpm-crb`, `qcow2` overlay).
- **Priority 3:** macOS **Apple Virtualization.framework** via Lima (`vmType: "vz"`, `mounts: []`, `ssh.forwardAgent: false`).
- Preserve cross-hypervisor parity in `guest/cloud-init/`, `guest/scripts/bootstrap-ubuntu2404.sh`, and `titanhold-devd`. Any new guest feature must work on both `amd64` and `arm64`.
- All host deployment scripts must support safe dry-run previews (`-WhatIf` / `--dry-run`) and must never mount the host user's home directory or forward SSH agents into the guest by default.
