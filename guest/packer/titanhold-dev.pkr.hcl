packer {
  required_version = ">= 1.10.0"

  required_plugins {
    hyperv = {
      version = ">= 1.1.3"
      source  = "github.com/hashicorp/hyperv"
    }
    qemu = {
      version = ">= 1.1.0"
      source  = "github.com/hashicorp/qemu"
    }
  }
}

variable "ubuntu_iso_url" {
  type        = string
  description = "Ubuntu 24.04 LTS Server ISO URL or local file path."
}

variable "ubuntu_iso_checksum" {
  type        = string
  description = "SHA-256 checksum for ubuntu_iso_url (format: sha256:<hex>)."
}

variable "vm_name" {
  type        = string
  default     = "titanhold-dev-golden"
  description = "Base golden image VM name."
}

variable "ssh_username" {
  type        = string
  default     = "packer"
  description = "Temporary build-time SSH username created by autoinstall."
}

variable "ssh_password" {
  type        = string
  sensitive   = true
  description = "Temporary build-time SSH password (passed via env or untracked pkrvars; never commit)."
}

variable "disk_size_mb" {
  type        = number
  default     = 65536
  description = "Golden image virtual disk size in MB."
}

variable "cpus" {
  type        = number
  default     = 4
  description = "vCPU count during image build."
}

variable "memory_mb" {
  type        = number
  default     = 8192
  description = "Memory in MB during image build."
}

variable "hyperv_switch_name" {
  type        = string
  default     = "Default Switch"
  description = "Hyper-V virtual switch used during golden image build."
}

variable "titanhold_devd_binary" {
  type        = string
  default     = "../../target/release/titanhold-devd"
  description = "Path to pre-built titanhold-devd Linux release binary to bake into the image."
}

variable "autoinstall_http_dir" {
  type        = string
  default     = "../autoinstall"
  description = "Directory serving Ubuntu Subiquity autoinstall user-data/meta-data over Packer HTTP server."
}

# Priority 1: Windows Hyper-V Generation 2 golden VHDX
source "hyperv-iso" "gen2" {
  vm_name              = "${var.vm_name}-hyperv"
  iso_url              = var.ubuntu_iso_url
  iso_checksum         = var.ubuntu_iso_checksum
  generation           = 2
  enable_secure_boot   = true
  secure_boot_template = "MicrosoftUEFICertificateAuthority"
  enable_tpm           = true
  guest_additions_mode = "none"
  cpus                 = var.cpus
  memory               = var.memory_mb
  disk_size            = var.disk_size_mb
  switch_name          = var.hyperv_switch_name
  communicator         = "ssh"
  ssh_username         = var.ssh_username
  ssh_password         = var.ssh_password
  ssh_timeout          = "30m"
  http_directory       = var.autoinstall_http_dir
  output_directory     = "output-hyperv-gen2"
  shutdown_command     = "echo '${var.ssh_password}' | sudo -S shutdown -P now"
  boot_wait            = "5s"
  boot_command = [
    "c<wait>",
    "linux /casper/vmlinuz quiet autoinstall ds=nocloud-net\\;s=http://{{ .HTTPIP }}:{{ .HTTPPort }}/ ---<enter>",
    "initrd /casper/initrd<enter>",
    "boot<enter>"
  ]
}

# Priority 2: Linux KVM / QEMU golden qcow2
source "qemu" "kvm" {
  vm_name          = "${var.vm_name}-kvm"
  iso_url          = var.ubuntu_iso_url
  iso_checksum     = var.ubuntu_iso_checksum
  accelerator      = "kvm"
  format           = "qcow2"
  headless         = true
  cpus             = var.cpus
  memory           = var.memory_mb
  disk_size        = "${var.disk_size_mb}M"
  communicator     = "ssh"
  ssh_username     = var.ssh_username
  ssh_password     = var.ssh_password
  ssh_timeout      = "30m"
  http_directory   = var.autoinstall_http_dir
  output_directory = "output-kvm-qcow2"
  shutdown_command = "echo '${var.ssh_password}' | sudo -S shutdown -P now"
  boot_wait        = "5s"
  boot_command = [
    "c<wait>",
    "linux /casper/vmlinuz quiet autoinstall ds=nocloud-net\\;s=http://{{ .HTTPIP }}:{{ .HTTPPort }}/ ---<enter>",
    "initrd /casper/initrd<enter>",
    "boot<enter>"
  ]
}

build {
  name = "titanhold-dev"
  sources = [
    "source.hyperv-iso.gen2",
    "source.qemu.kvm",
  ]

  provisioner "file" {
    source      = var.titanhold_devd_binary
    destination = "/tmp/titanhold-devd"
  }

  provisioner "file" {
    source      = "../scripts"
    destination = "/tmp/titanhold-scripts"
  }

  provisioner "file" {
    source      = "../systemd"
    destination = "/tmp/titanhold-systemd"
  }

  provisioner "file" {
    source      = "../supervisor"
    destination = "/tmp/titanhold-supervisor"
  }

  provisioner "shell" {
    inline = [
      "sudo install -m 0755 /tmp/titanhold-devd /usr/local/bin/titanhold-devd",
      "sudo install -d -m 0755 /opt/titanhold-dev/guest/scripts /opt/titanhold-dev/guest/systemd /opt/titanhold-dev/guest/supervisor",
      "sudo cp -r /tmp/titanhold-scripts/* /opt/titanhold-dev/guest/scripts/",
      "sudo cp -r /tmp/titanhold-systemd/* /opt/titanhold-dev/guest/systemd/",
      "sudo cp -r /tmp/titanhold-supervisor/* /opt/titanhold-dev/guest/supervisor/",
      "sudo chmod +x /opt/titanhold-dev/guest/scripts/*.sh",
      "sudo bash /opt/titanhold-dev/guest/scripts/bootstrap-ubuntu2404.sh",
      "rm -rf /tmp/titanhold-devd /tmp/titanhold-scripts /tmp/titanhold-systemd /tmp/titanhold-supervisor",
      "sudo cloud-init clean --logs",
      "sudo truncate -s 0 /etc/machine-id"
    ]
  }
}
