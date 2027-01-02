#!/bin/bash

# CentOS Stream 10 Complete Setup Script
# Run as root

set -e  # Exit on error

echo "=========================================="
echo "Starting CentOS Stream 10 System Setup"
echo "=========================================="

if [ "$(id -u)" -ne 0 ]; then
    echo "Error: This script must be run as root (uid 0)."
    exit 1
fi

# Update system
echo "[1/9] Updating system packages..."
dnf update -y

# Install EPEL repository and base utilities
echo "[2/9] Installing EPEL repository and base utilities..."
dnf install -y epel-release
dnf install -y sudo iptables iptables-services grep

# Configure users
echo "[3/9] Configuring users..."
# Set root password
echo "root:Password1" | chpasswd

# Create admin user if doesn't exist
if ! id -u admin >/dev/null 2>&1; then
    # Check if group 'admin' already exists
    if getent group admin >/dev/null 2>&1; then
        echo "Group 'admin' exists. Creating user 'admin' assigned to existing group."
        useradd -m -s /bin/bash -g admin admin
    else
        echo "Creating user 'admin' and group 'admin'."
        useradd -m -s /bin/bash admin
    fi
else
    echo "User 'admin' already exists."
fi

# Set admin password
echo "admin:Password1" | chpasswd

# Add admin to wheel group (sudo equivalent in RHEL/CentOS)
usermod -aG wheel admin

# Ensure wheel group has sudo access
if ! grep -q "^%wheel" /etc/sudoers 2>/dev/null; then
    echo "%wheel  ALL=(ALL)       ALL" >> /etc/sudoers
fi

# Configure SSH
echo "[4/9] Configuring SSH..."
# Backup original sshd_config
if [ -f /etc/ssh/sshd_config ]; then
    cp /etc/ssh/sshd_config /etc/ssh/sshd_config.backup.$(date +%Y%m%d) 2>/dev/null || true
fi

# Enable root login with password
sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config

rm -fRd /etc/ssh/sshd_config.d/*

# Create drop-in that persists in image. When new instances boot, cloud-init creates 50-cloud-init.conf
# with restrictive defaults. sshd uses "first value wins" - files are read lexicographically.
# 00- loads before 50-, so our values take precedence. See:
# https://cloudinit.readthedocs.io/en/latest/reference/modules.html#mod-cc-ssh
#
# UsePAM yes is required here: this build's compiled-in default is "UsePAM no" once the
# vanilla image's own sshd_config.d drop-in (wiped by the rm below) is gone. With UsePAM no,
# sshd itself rejects ANY login (including pubkey) for an account with a locked/unset password
# -- which is exactly how the stock cloud-user account ships. Without this, pubkey auth for
# cloud-user breaks with "account is locked" even though the key is correct.
cat > /etc/ssh/sshd_config.d/00-owlsm-ssh.conf << 'EOF'
PermitRootLogin yes
PasswordAuthentication yes
KbdInteractiveAuthentication yes
UsePAM yes
EOF

# Restart SSH service
systemctl restart sshd 2>/dev/null || true

# Configure firewall (disable firewalld, clear iptables)
echo "[5/9] Configuring firewall services..."
# Disable and stop firewalld
systemctl stop firewalld 2>/dev/null || true
systemctl disable firewalld 2>/dev/null || true

# Flush all iptables rules (handles cloud provider pre-configured rules)
iptables -F
iptables -X
iptables -t nat -F
iptables -t nat -X
iptables -t mangle -F
iptables -t mangle -X
iptables -t raw -F
iptables -t raw -X

# Set default policies to ACCEPT
iptables -P INPUT ACCEPT
iptables -P FORWARD ACCEPT
iptables -P OUTPUT ACCEPT

# Flush ip6tables as well
ip6tables -F
ip6tables -X
ip6tables -P INPUT ACCEPT
ip6tables -P FORWARD ACCEPT
ip6tables -P OUTPUT ACCEPT

# Save the clean rules
service iptables save 2>/dev/null || iptables-save > /etc/sysconfig/iptables 2>/dev/null || true

# Disable SELinux
echo "Disabling SELinux..."
setenforce 0 2>/dev/null || true
sed -i 's/^SELINUX=enforcing/SELINUX=permissive/' /etc/selinux/config 2>/dev/null || true
sed -i 's/^SELINUX=disabled/SELINUX=permissive/' /etc/selinux/config 2>/dev/null || true

# Install required packages
echo "[6/9] Installing required packages..."
dnf install -y \
    ncdu \
    nmap-ncat \
    git \
    wget \
    jq \
    bind-utils \
    htop \
    tcpdump \
    tree \
    zip \
    unzip \
    strace \
    nmap \
    lsof \
    curl \
    gnupg2 \
    ca-certificates \
    bash \
    zsh \
    fish \
    dash

# nmap-ncat only provides 'ncat'/'nc', but tests expect 'netcat' on PATH
if ! command -v netcat &>/dev/null; then
    ln -sf "$(readlink -f "$(command -v ncat)")" /bin/netcat
fi

curl -LsSf https://astral.sh/uv/install.sh | sh

# Install Python 3.12
echo "[7/9] Installing Python 3.12..."
# CentOS Stream 10 system Python is 3.12, so it should be available in base repos.
dnf install -y python3.12 python3.12-pip python3.12-devel

# Set Python 3.12 as default
alternatives --install /usr/bin/python3 python3 /usr/bin/python3.12 1
alternatives --set python3 /usr/bin/python3.12
alternatives --install /usr/bin/python python /usr/bin/python3.12 1

# Install pip 24.0
echo "Installing pip 24.0..."
python3 -m pip install --upgrade pip==24.0 --break-system-packages 2>/dev/null || \
python3 -m pip install --upgrade pip==24.0

# Install Docker
echo "[8/9] Installing Docker..."
# Remove old versions / podman if present
dnf remove -y docker docker-client docker-client-latest docker-common docker-latest \
    docker-latest-logrotate docker-logrotate docker-engine podman runc 2>/dev/null || true

# Add Docker repository
dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo

# Install Docker packages
dnf install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

# The buggy kernel we build+pin below (see step [9/9]) only ships kernel-core/kernel-modules/
# kernel-modules-core (no kernel-modules-extra), so it doesn't have xt_addrtype.ko. That breaks
# Docker's default iptables-nft bridge network setup ("iptables ... Extension addrtype revision 0
# not supported, missing kernel module"). Switch Docker to its native nftables firewall backend to
# avoid that dependency entirely, and make sure IPv4 forwarding is enabled (required for the
# default bridge network, otherwise dockerd refuses to start with "IPv4 forwarding is disabled").
mkdir -p /etc/docker
cat > /etc/docker/daemon.json << 'EOF'
{"firewall-backend": "nftables"}
EOF
cat > /etc/sysctl.d/99-owlsm-ip-forward.conf << 'EOF'
net.ipv4.ip_forward = 1
EOF
sysctl --system >/dev/null 2>&1 || sysctl -w net.ipv4.ip_forward=1

# Start and enable Docker
systemctl enable --now docker

# Add admin user to docker group
usermod -aG docker admin

# Test Docker
echo "Testing Docker installation..."
if docker run --rm hello-world; then
    echo "Docker test successful"
else
    echo "Docker test failed"
fi

# Cloud-init config keys (ssh_pwauth, disable_root) - belt-and-suspenders with the drop-in above.
# Cloud-init must stay enabled (e.g. for DevOps runner registration).
# Ref: https://cloudinit.readthedocs.io/en/latest/reference/modules.html#mod-cc-ssh
echo "Configuring cloud-init SSH defaults..."
mkdir -p /etc/cloud/cloud.cfg.d
cat > /etc/cloud/cloud.cfg.d/99-owlsm-ssh.cfg << 'EOF'
ssh_pwauth: true
disable_root: false
EOF

# ------------------------------------------------------------------------------------------------
# Pin the KBUG-seccomp-uretprobe buggy kernel (el10 range: 6.12.0-30.el10 (inclusive) to
# 6.12.0-263.el10 (exclusive), per src/Userspace/resources/buggy_kernels.json).
#
# CentOS Stream's own Koji (kojihub.stream.centos.org) now requires an interactive FAS login for
# both its web UI and its package file-serving paths, and the public mirrors / dated composes only
# retain the last ~5 kernel builds / ~2 weeks of history, so no historical build in this range is
# downloadable from any current CentOS Stream mirror. We instead rebuilt kernel-6.12.0-150.el10
# (squarely inside the vulnerable range) from the authoritative, still-public CentOS Stream dist-git
# source (gitlab.com/redhat/centos-stream/rpms/kernel, commit 2b09f670fc28d95b2087e1f492f0b3b8945c8183)
# and lookaside-cache sources (sources.stream.centos.org).
#
# We deliberately do NOT re-host these self-compiled, unsigned RPMs anywhere publicly (no GitHub
# release, no public OCI link): this script expects them to already be staged locally, either:
#   - copied in ahead of time (e.g. `scp` over the private VCN IP) to BUGGY_KERNEL_RPM_DIR, or
#   - downloaded from a caller-supplied BUGGY_KERNEL_RPM_URL (e.g. a short-lived, scoped OCI
#     pre-authenticated request against the private `uploaded-os-images` bucket) for unattended runs.
# ------------------------------------------------------------------------------------------------
echo "[9/9] Installing and pinning the KBUG-seccomp-uretprobe buggy kernel..."

BUGGY_KERNEL_VERSION="6.12.0-150.el10"
BUGGY_KERNEL_RPM_DIR="${BUGGY_KERNEL_RPM_DIR:-/opt/owlsm-buggy-kernel}"
BUGGY_KERNEL_RPM_URL="${BUGGY_KERNEL_RPM_URL:-}"
BUGGY_KERNEL_PACKAGES=(
    "kernel-core-${BUGGY_KERNEL_VERSION}.x86_64.rpm"
    "kernel-modules-core-${BUGGY_KERNEL_VERSION}.x86_64.rpm"
    "kernel-modules-${BUGGY_KERNEL_VERSION}.x86_64.rpm"
    "kernel-${BUGGY_KERNEL_VERSION}.x86_64.rpm"
)

if rpm -q "kernel-${BUGGY_KERNEL_VERSION}.x86_64" >/dev/null 2>&1; then
    echo "Buggy kernel ${BUGGY_KERNEL_VERSION} is already installed."
else
    WORKDIR=$(mktemp -d)
    pushd "$WORKDIR" >/dev/null
    for pkg in "${BUGGY_KERNEL_PACKAGES[@]}"; do
        if [ -f "${BUGGY_KERNEL_RPM_DIR}/${pkg}" ]; then
            echo "Using locally staged $pkg from ${BUGGY_KERNEL_RPM_DIR}..."
            cp "${BUGGY_KERNEL_RPM_DIR}/${pkg}" .
        elif [ -n "$BUGGY_KERNEL_RPM_URL" ]; then
            echo "Downloading $pkg from BUGGY_KERNEL_RPM_URL..."
            curl -fsSL -O "${BUGGY_KERNEL_RPM_URL%/}/${pkg}"
        else
            echo "Error: $pkg not found in ${BUGGY_KERNEL_RPM_DIR} and no BUGGY_KERNEL_RPM_URL set." >&2
            echo "Stage the buggy kernel RPMs locally (e.g. scp to ${BUGGY_KERNEL_RPM_DIR}) or export BUGGY_KERNEL_RPM_URL before running this script." >&2
            exit 1
        fi
    done
    # --allowerasing: some flavor subpackages (e.g. kernel-modules-core) can otherwise conflict
    # with whatever modules package shipped on the vanilla image's current kernel.
    dnf install -y --allowerasing ./*.rpm
    popd >/dev/null
    rm -rf "$WORKDIR"
fi

echo "Pinning ${BUGGY_KERNEL_VERSION} as the default boot kernel..."
grubby --set-default "/boot/vmlinuz-${BUGGY_KERNEL_VERSION}.x86_64"
grubby --default-kernel

echo "Locking the buggy kernel packages with dnf versionlock so they never upgrade..."
dnf install -y 'dnf-command(versionlock)'
dnf versionlock add "kernel-${BUGGY_KERNEL_VERSION}.x86_64" \
    "kernel-core-${BUGGY_KERNEL_VERSION}.x86_64" \
    "kernel-modules-${BUGGY_KERNEL_VERSION}.x86_64" \
    "kernel-modules-core-${BUGGY_KERNEL_VERSION}.x86_64"
dnf versionlock list

echo "=========================================="
echo "Setup Complete!"
echo "A reboot is required for the pinned ${BUGGY_KERNEL_VERSION} kernel to become active."
echo "=========================================="
