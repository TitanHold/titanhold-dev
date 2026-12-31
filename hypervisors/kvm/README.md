# Linux KVM / libvirt Deployment Guide (Priority 2)

Linux hosts use **KVM/libvirt** with OVMF UEFI firmware, emulated TPM 2.0 (`swtpm` / `tpm-crb`), `virtio` disk/network, and copy-on-write `qcow2` overlays.

## Prerequisites

- Operator SSH public key (`ECDSA P-521` recommended: `ssh-keygen -t ecdsa -b 521`, producing `~/.ssh/id_ecdsa.pub`).
- `qemu-kvm`, `qemu-utils`, `libvirt-daemon-system`, `virtinst`, `ovmf`, `swtpm`, and one of `cloud-image-utils` (`cloud-localds`), `xorriso`, or `genisoimage`.
- Golden Ubuntu 24.04 `qcow2` image built via `guest/packer/titanhold-dev.pkr.hcl` (`-only=titanhold-dev.qemu.kvm`) or downloaded from Ubuntu Cloud Images.

## Dry-Run Preview

```bash
./hypervisors/kvm/deploy-kvm.sh \
  --node-id titanhold-kvm-01 \
  --base-image /var/lib/libvirt/images/titanhold-dev-golden.qcow2 \
  --ssh-pubkey ~/.ssh/id_ecdsa.pub \
  --intel-url https://ops.example.com \
  --dry-run
```

## Deploy & Pair

Run without `--dry-run`, enroll inside the guest with `/opt/titanhold-dev/guest/scripts/enroll-node.sh --host-os linux --intel-url https://ops.example.com`, then run `titanhold-devd pair --config /etc/titanhold-dev/node.toml` (using a 15-minute `thp_*` pairing code from `https://ops.example.com/`) and start `titanhold-devd.service`.
