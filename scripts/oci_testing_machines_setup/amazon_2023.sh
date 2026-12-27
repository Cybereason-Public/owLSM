#!/bin/bash

# Amazon Linux 2023 Complete Setup Script
# Run as root

set -e  # Exit on error

if [ "$(id -u)" -ne 0 ]; then
    echo "Error: This script must be run as root (uid 0)."
    exit 1
fi

# One-time repair for a fresh upstream AL2023 qcow2 (not needed against
# amazon2023_kernel_61_vanilla, which already has this applied): enables
# cloud-init's Oracle datasource and installs amazon_2023_dhclient_shim.py
# as /usr/sbin/dhclient (see that file for why). Run via `--repair-vanilla-image`
# before this script's normal setup, then recapture the vanilla image.
if [ "$1" == "--repair-vanilla-image" ]; then
    CLOUD_CFG=/etc/cloud/cloud.cfg.d/02_amazon-onprem.cfg
    if ! grep -q 'datasource_list:.*Oracle' "$CLOUD_CFG"; then
        sed -i "s/datasource_list: \[ NoCloud,/datasource_list: [ Oracle, NoCloud,/" "$CLOUD_CFG"
    fi
    install -m 755 "$(dirname "${BASH_SOURCE[0]}")/amazon_2023_dhclient_shim.py" /usr/sbin/dhclient
    echo "Vanilla image repair complete."
    exit 0
fi

echo "=========================================="
echo "Starting Amazon Linux 2023 System Setup"
echo "=========================================="

# Python version installed via uv as a prebuilt build (AL2023 system Python is 3.9).
PYTHON_VERSION="3.12"

# Update system
echo "[1/8] Updating system packages (kernel pinned)..."
# Pin the kernel permanently so neither this upgrade nor any future manual
# `dnf upgrade` ever replaces the running 6.1 kernel.
if ! grep -q '^exclude=' /etc/dnf/dnf.conf; then
    echo 'exclude=kernel kernel-core kernel-modules kernel-modules-extra' >> /etc/dnf/dnf.conf
fi
dnf upgrade -y --exclude=kernel*

# Disable auto updates / upgrades. AL2023 ships dnf-automatic disabled by
# default, but guard anyway since ephemeral CI jobs must not have packages
# refreshed/staged mid-run.
echo "Disabling automatic updates..."
systemctl disable --now dnf-makecache.timer 2>/dev/null || true
for t in dnf-automatic.timer dnf-automatic-install.timer \
         dnf-automatic-notifyonly.timer dnf-automatic-download.timer packagekit; do
    systemctl disable --now "$t" 2>/dev/null || true
done

# Install base utilities
echo "[2/8] Installing base utilities..."
# dnf-plugins-core provides `dnf config-manager` (not needed for Docker here,
# since AL2023 ships its own `docker` package, but useful for troubleshooting).
dnf install -y dnf-plugins-core sudo iptables iptables-services grep

# Configure users
echo "[3/8] Configuring users..."
# Set root password
echo "root:Password1" | chpasswd

# Create admin user if doesn't exist
if ! id -u admin >/dev/null 2>&1; then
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

# Add admin to wheel group (sudo equivalent in the Fedora/RHEL family)
usermod -aG wheel admin

# Ensure wheel group has sudo access
if ! grep -q "^%wheel" /etc/sudoers 2>/dev/null; then
    echo "%wheel  ALL=(ALL)       ALL" >> /etc/sudoers
fi

# Configure SSH
echo "[4/8] Configuring SSH..."
if [ -f /etc/ssh/sshd_config ]; then
    cp /etc/ssh/sshd_config /etc/ssh/sshd_config.backup.$(date +%Y%m%d) 2>/dev/null || true
fi

# Enable root login with password
sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config

# Install our drop-in. sshd reads /etc/ssh/sshd_config.d/*.conf in lexical order
# with "first value wins", and the Include sits at the TOP of sshd_config, so
# 00- wins over any 50-cloud-init.conf the image regenerates on first boot.
cat > /etc/ssh/sshd_config.d/00-owlsm-ssh.conf << 'EOF'
PermitRootLogin yes
PasswordAuthentication yes
KbdInteractiveAuthentication yes
EOF

systemctl restart sshd 2>/dev/null || true

# Configure firewall (disable firewalld, clear iptables) and SELinux
echo "[5/8] Configuring firewall services..."
systemctl stop firewalld 2>/dev/null || true
systemctl disable firewalld 2>/dev/null || true

# Flush all iptables rules (handles any cloud provider pre-configured rules)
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

# Save the clean rules and make sure nftables/iptables services won't reload
# blocking rules on boot. (Docker later re-adds its own container-networking
# chains; those do not block host ingress/egress.)
service iptables save 2>/dev/null || iptables-save > /etc/sysconfig/iptables 2>/dev/null || true
systemctl disable --now nftables 2>/dev/null || true
systemctl disable --now iptables 2>/dev/null || true

# Set SELinux to permissive (matches the rest of the suite; keeps the bpf LSM
# in the active list while preventing SELinux denials for ssh/docker).
echo "Setting SELinux to permissive..."
setenforce 0 2>/dev/null || true
sed -i 's/^SELINUX=enforcing/SELINUX=permissive/' /etc/selinux/config 2>/dev/null || true
sed -i 's/^SELINUX=disabled/SELINUX=permissive/' /etc/selinux/config 2>/dev/null || true

# Install required packages
# NOTE: ncdu, fish and dash are NOT available for AL2023: they ship only in
# EPEL/Fedora, and AL2023 cannot consume EPEL (epel-release requires
# `redhat-release >= 9`, which AL2023 does not provide -- it is a RHEL-"like"
# distro, not a RHEL rebuild). Confirmed via `dnf search` returning no match
# in the base `amazonlinux` repo. Dropped rather than adding a third-party
# repo just for a disk-usage tool and two extra shells; bash/zsh still cover
# the shells the suite actually exercises.
# --allowerasing: AL2023 ships curl-minimal/gnupg2-minimal by default; pulling
# in the full curl/gnupg2 packages conflicts with those unless dnf is allowed
# to swap them out.
echo "[6/8] Installing required packages..."
dnf install -y --allowerasing \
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
    zsh

# nmap-ncat only provides 'ncat'/'nc', but tests expect 'netcat' on PATH
if ! command -v netcat &>/dev/null; then
    ln -sf "$(readlink -f "$(command -v ncat)")" /bin/netcat
fi

curl -LsSf https://astral.sh/uv/install.sh | sh

# Install Python 3.12 (prebuilt standalone CPython via uv -- no toolchain)
echo "[7/8] Installing Python ${PYTHON_VERSION} via uv..."
# uv was installed just above to ~/.local/bin; make sure it is on PATH.
export PATH="$HOME/.local/bin:$PATH"
# Install into a shared, world-readable dir so the 'admin' user can use it too.
export UV_PYTHON_INSTALL_DIR=/opt/python
uv python install "${PYTHON_VERSION}"
PYBIN="$(uv python find "${PYTHON_VERSION}")"   # /opt/python/.../bin/python3.12
PYDIR="$(dirname "$PYBIN")"
chmod -R a+rX /opt/python

# Make 3.12 the default for shells WITHOUT touching /usr/bin/python3.
# /usr/local/bin precedes /usr/bin in PATH, so `python`/`python3` resolve to
# 3.12 for users, while dnf/cloud-init keep using /usr/bin/python3 (3.9).
ln -sf "$PYBIN" /usr/local/bin/python3.12
ln -sf "$PYBIN" /usr/local/bin/python3
ln -sf "$PYBIN" /usr/local/bin/python
ln -sf "$PYDIR/pip3.12" /usr/local/bin/pip3
ln -sf "$PYDIR/pip3.12" /usr/local/bin/pip

# Install pip 24.0 (optional per requirements; best-effort). The standalone
# build is PEP-668 marked, hence --break-system-packages (same as the other
# suite scripts).
echo "Installing pip 24.0..."
"$PYBIN" -m pip install --upgrade pip==24.0 --break-system-packages || true
chmod -R a+rX /opt/python

# Install Docker
echo "[8/8] Installing Docker..."
# Amazon Linux 2023 is not in Docker's official per-distro repo list (no
# download.docker.com/linux/amazon repo), but AL2023 ships its own `docker`
# package (Moby-based) directly in the base repos, including the buildx CLI
# plugin. There is no `docker-compose-plugin` RPM for AL2023 though, so the
# Compose v2 CLI plugin is fetched as a standalone binary straight from
# Docker's GitHub releases (the officially documented way to install the
# Compose CLI plugin on any distro) and dropped into the same system-wide
# cli-plugins directory the `docker` package already uses for buildx.
dnf remove -y podman 2>/dev/null || true
dnf install -y docker

mkdir -p /usr/libexec/docker/cli-plugins
curl -fsSL "https://github.com/docker/compose/releases/latest/download/docker-compose-linux-x86_64" \
    -o /usr/libexec/docker/cli-plugins/docker-compose
chmod +x /usr/libexec/docker/cli-plugins/docker-compose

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

# Cloud-init SSH defaults - belt-and-suspenders with the sshd drop-in above so
# instances created from this template keep root + password SSH after
# cloud-init runs on first boot. Cloud-init must stay enabled (OCI uses it).
# Ref: https://cloudinit.readthedocs.io/en/latest/reference/modules.html#mod-cc-ssh
echo "Configuring cloud-init SSH defaults..."
mkdir -p /etc/cloud/cloud.cfg.d
cat > /etc/cloud/cloud.cfg.d/99-owlsm-ssh.cfg << 'EOF'
ssh_pwauth: true
disable_root: false
EOF

echo "=========================================="
echo "Setup Complete!"
echo "=========================================="
