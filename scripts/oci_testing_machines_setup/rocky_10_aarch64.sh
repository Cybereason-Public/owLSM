#!/bin/bash

# Rocky Linux 10.3 (aarch64) Complete Setup Script
# Run as root

set -e  # Exit on error

echo "=========================================="
echo "Starting Rocky Linux 10 (aarch64) System Setup"
echo "=========================================="

if [ "$(id -u)" -ne 0 ]; then
    echo "Error: This script must be run as root (uid 0)."
    exit 1
fi

# Python version installed via uv as a prebuilt build (keeps system python3.12
# -- used by dnf -- untouched, same approach as fedora_39_aarch64.sh).
PYTHON_VERSION="3.12"

# Update system
echo "[1/8] Updating system packages (kernel pinned)..."
# Pin the kernel before the first upgrade so it (and its modules) never
# drift from what shipped in the vanilla image -- owLSM requires aarch64
# kernel 6.4+, already satisfied by this image's 6.12.
if ! grep -q '^exclude=' /etc/dnf/dnf.conf; then
    echo 'exclude=kernel kernel-core kernel-modules kernel-modules-extra kernel-modules-core' >> /etc/dnf/dnf.conf
fi
dnf upgrade -y --exclude='kernel*'

# Disable auto updates / upgrades. Rocky GenericCloud has no dnf-automatic
# installed by default; dnf-makecache.timer only refreshes metadata but we
# disable it too. These timers, if present, would refresh/stage updates
# during ephemeral CI jobs.
echo "Disabling automatic updates..."
systemctl disable --now dnf-makecache.timer 2>/dev/null || true
for t in dnf-automatic.timer dnf-automatic-install.timer \
         dnf-automatic-notifyonly.timer dnf-automatic-download.timer packagekit; do
    systemctl disable --now "$t" 2>/dev/null || true
done

# Install base utilities
echo "[2/8] Installing base utilities..."
# dnf-plugins-core provides `dnf config-manager` (needed for the Docker repo).
# iptables-services + iptables-legacy give us the classic `iptables` tooling
# (Rocky 10, like Fedora, defaults to nftables). el10 only ships
# iptables-nft-services (iptables-services resolves to it via an RPM Provides
# alias); iptables-legacy is not packaged on el10 at all, so that one is
# allowed to fail.
dnf install -y dnf-plugins-core sudo grep
dnf install -y iptables-services 2>/dev/null || true
dnf install -y iptables-legacy 2>/dev/null || true

# EPEL. A handful of baseline utilities below (ncdu, netcat, htop, fish, dash)
# are not in Rocky's BaseOS/AppStream repos and only come from EPEL.
dnf install -y epel-release

# Configure users
echo "[3/8] Configuring users..."
# Set root password.
# Rocky 10 (like Fedora) defaults to yescrypt ($y$), which makes sshd log
# "Could not get shadow information for root" and reject password auth
# even when PermitRootLogin/PasswordAuthentication are yes (su still works).
# Force SHA512 so sshd's shadow path can verify the hash.
echo "root:Password1" | chpasswd -c SHA512
passwd -u root 2>/dev/null || true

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

# Set admin password (same SHA512 reason as root)
echo "admin:Password1" | chpasswd -c SHA512

# Add admin to wheel group (sudo equivalent in Rocky/RHEL family)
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
# 00- wins over vendor drop-ins (e.g. 50-cloud-init.conf) that may reappear on
# first boot.
# UsePAM yes is required: without it sshd cannot read /etc/shadow for password
# auth and fails with "Could not get shadow information for root".
cat > /etc/ssh/sshd_config.d/00-owlsm-ssh.conf << 'EOF'
UsePAM yes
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
iptables-save > /etc/sysconfig/iptables 2>/dev/null || true
systemctl disable --now nftables 2>/dev/null || true
systemctl disable --now iptables 2>/dev/null || true

# Set SELinux to permissive (matches the rest of the suite; keeps the bpf LSM
# in the active list while preventing SELinux denials for ssh/docker).
echo "Setting SELinux to permissive..."
setenforce 0 2>/dev/null || true
sed -i 's/^SELINUX=enforcing/SELINUX=permissive/' /etc/selinux/config 2>/dev/null || true
sed -i 's/^SELINUX=disabled/SELINUX=permissive/' /etc/selinux/config 2>/dev/null || true

# Install required packages
echo "[6/8] Installing required packages..."
dnf install -y \
    ncdu \
    netcat \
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

# nmap-ncat only provides 'ncat'/'nc' on some el10 package sets, but tests
# expect 'netcat' on PATH.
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
# 3.12 for users, while dnf/yum/cloud-init keep using /usr/bin/python3.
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
# Remove old versions / podman if present
dnf remove -y docker docker-client docker-client-latest docker-common docker-latest \
    docker-latest-logrotate docker-logrotate docker-engine podman runc 2>/dev/null || true

# Add Docker's official RHEL repository. Rocky's $releasever resolves to the
# major version (10), matching Docker's el10 aarch64 builds (verified to
# exist at download.docker.com/linux/rhel/10/aarch64/stable/Packages/).
dnf config-manager --add-repo https://download.docker.com/linux/rhel/docker-ce.repo

# Install Docker packages.
dnf install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

# Rocky 10.3 aarch64's production kernel does not ship xt_addrtype.ko in any
# regular kernel-modules-extra package (only kernel-debug-modules-extra has
# it, confirmed via `dnf provides '*/xt_addrtype.ko*'`), which breaks
# Docker's default iptables-nft bridge network setup
# ("iptables ... Extension addrtype revision 0 not supported, missing
# kernel module"). Switch Docker to its native nftables firewall backend to
# avoid that dependency entirely, and make sure IPv4 forwarding is enabled
# (required for the default bridge network, otherwise dockerd refuses to
# start with "IPv4 forwarding is disabled").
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
