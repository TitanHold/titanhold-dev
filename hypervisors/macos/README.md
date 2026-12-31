# macOS Apple Virtualization.framework Deployment Guide (Priority 3)

macOS hosts use **Apple Virtualization.framework** (`vmType: "vz"`) via **Lima** (`limactl`), supporting both Apple Silicon (`arm64`) and Intel (`amd64`) Ubuntu 24.04 LTS guests.

## Security Defaults

- `mounts: []` — The host home directory and `~/.ssh` are **never** mounted into the guest VM.
- `ssh.forwardAgent: false` — Host SSH agent forwarding is disabled.
- Guest OpenSSH enforces PQC-first `KexAlgorithms` (`mlkem768x25519-sha256` on OpenSSH 9.9+, `sntrup761x25519-sha512` / `sntrup761x25519-sha512@openssh.com`, `ecdh-sha2-nistp521`, `ecdh-sha2-nistp384`) and `ECDSA P-521`/`P-384` host and operator keys (`ssh-keygen -t ecdsa -b 521`).
- Guest `ufw` enforces `default deny incoming`; enrollment connects outbound via `cloudflared` and `agy remote-control`.

## Quickstart

```bash
brew install lima
./hypervisors/macos/deploy-macos.sh --node-id titanhold-mac-01 --dry-run
./hypervisors/macos/deploy-macos.sh --node-id titanhold-mac-01 --cpus 4 --memory-gib 8 --disk-gib 64
```

Then copy or clone this repository inside the guest, run `guest/scripts/bootstrap-ubuntu2404.sh`, install `titanhold-devd`, run `enroll-node.sh --host-os mac_os --intel-url https://ops.example.com`, pair with `titanhold-devd pair --config /etc/titanhold-dev/node.toml`, and start `titanhold-devd.service`.

## Tart / UTM Alternatives

If your macOS workflow uses **Tart** or **UTM** (both backed by `Virtualization.framework`), reuse the same `guest/cloud-init/*.tmpl` NoCloud templates and `guest/scripts/bootstrap-ubuntu2404.sh` inside an Ubuntu 24.04 Server VM without host shared directories.
