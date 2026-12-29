#!/bin/bash

# openSUSE Leap 16.1 Complete Setup Script
# Run as root

set -e  # Exit on error

echo "=========================================="
echo "Starting openSUSE Leap 16.1 System Setup"
echo "=========================================="

if [ "$(id -u)" -ne 0 ]; then
    echo "Error: This script must be run as root (uid 0)."
    exit 1
fi

# Python version installed via uv as a prebuilt build.
PYTHON_VERSION="3.12"

# Update system (kernel pinned)
echo "[1/9] Updating system packages (kernel pinned)..."
# Lock the running kernel packages so neither this refresh nor any future
# manual `zypper up`/`zypper dup` ever replaces the running 6.12 kernel.
zypper --non-interactive addlock 'kernel-default' 'kernel-default-base' 'kernel-firmware*' || true
zypper --non-interactive refresh
zypper --non-interactive update -y

# Disable auto updates / upgrades and automatic reboots. The Minimal-VM
# cloud image ships rebootmgr (reboots the box to apply patches) and a
# periodic metadata refresh timer; both would interfere with ephemeral CI
# jobs, so they are disabled.
echo "Disabling automatic updates and reboots..."
systemctl disable --now rebootmgr.service 2>/dev/null || true
for t in zypper-refresh.timer cron.service; do
    systemctl disable --now "$t" 2>/dev/null || true
done

echo "[2/9] Enabling 32-bit (ia32) compat syscall emulation..."
# This kernel ships 32-bit (ia32) compat syscall support compiled in but
# disabled by default (CONFIG_IA32_EMULATION_DEFAULT_DISABLED=y), so a
# process that enters via the compat syscall table (as owLSM's own
# ia32_compat_exec/arm64_compat_exec automation test helpers do) gets a
# general protection fault instead of exec'ing. Re-enable it at boot via the
# documented 'ia32_emulation=on' kernel parameter so compat-exec monitoring
# can be exercised/tested like on other distros.
if ! grep -q 'ia32_emulation=on' /etc/default/grub 2>/dev/null; then
    sed -i 's/^GRUB_CMDLINE_LINUX_DEFAULT="/GRUB_CMDLINE_LINUX_DEFAULT="ia32_emulation=on /' /etc/default/grub
fi
grub2-mkconfig -o /boot/grub2/grub.cfg

# Install base utilities
echo "[3/9] Installing base utilities..."
zypper --non-interactive install -y sudo iptables grep system-group-wheel

# Configure users
echo "[4/9] Configuring users..."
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

# Add admin to wheel group (sudo equivalent on openSUSE/SUSE)
usermod -aG wheel admin

# Ensure wheel group has sudo access. openSUSE Leap 16.1 ships its real
# sudoers policy at /usr/etc/sudoers (the vendor copy; /etc/sudoers does not
# exist out of the box) and already includes both /usr/etc/sudoers.d and
# /etc/sudoers.d via '@includedir'. DO NOT append to /etc/sudoers directly:
# doing so creates a brand new, mostly-empty /etc/sudoers file that shadows
# the vendor one (local /etc wins over /usr/etc), which drops the
# 'Defaults targetpw', the 'root ALL=(ALL:ALL) ALL' rule and, critically,
# the '@includedir .../sudoers.d' lines that pull in cloud-init's own
# NOPASSWD grant for the login user -- silently locking out all sudo access
# (verified: this is exactly what broke sudo while writing this script).
# A drop-in file is always safe since both vendor and local sudoers.d
# directories are already included.
if [ ! -f /etc/sudoers.d/99-owlsm-wheel ]; then
    echo "%wheel  ALL=(ALL)       ALL" > /etc/sudoers.d/99-owlsm-wheel
    chmod 0440 /etc/sudoers.d/99-owlsm-wheel
fi

# Configure SSH
echo "[5/9] Configuring SSH..."
# openSUSE Leap 16.1 ships its real sshd config at /usr/etc/ssh/sshd_config
# (the vendor copy, which already has 'Include /etc/ssh/sshd_config.d/*.conf'
# near the top) and /etc/ssh/sshd_config does not exist at all out of the
# box. Do NOT create/sed /etc/ssh/sshd_config: a local copy there would
# shadow the vendor one (local /etc wins over /usr/etc) and we would have to
# reproduce every vendor default (crypto policy include, etc.) ourselves.
# Only /etc/ssh/sshd_config.d/40-suse-crypto-policies.conf under /usr/etc
# exists by default and does not set PermitRootLogin/PasswordAuthentication,
# so a drop-in here is sufficient and safe.
if [ -f /etc/ssh/sshd_config ]; then
    cp /etc/ssh/sshd_config /etc/ssh/sshd_config.backup.$(date +%Y%m%d) 2>/dev/null || true
    sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
    sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
fi

mkdir -p /etc/ssh/sshd_config.d

# Create drop-in that persists in image. sshd uses "first value wins" -
# files are read lexicographically. 00- loads before any 50-cloud-init.conf
# cloud-init may add on first boot, so our values take precedence. See:
# https://cloudinit.readthedocs.io/en/latest/reference/modules.html#mod-cc-ssh
cat > /etc/ssh/sshd_config.d/00-owlsm-ssh.conf << 'EOF'
PermitRootLogin yes
PasswordAuthentication yes
KbdInteractiveAuthentication yes
EOF

# Restart SSH service
systemctl restart sshd 2>/dev/null || systemctl restart ssh 2>/dev/null || true

# Configure firewall and AppArmor
echo "[6/9] Configuring firewall services..."
# Disable firewalld (openSUSE's default firewall manager since Leap 15.3)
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

# Older openSUSE Leap releases (15.x) defaulted to AppArmor, but Leap 16.1 is
# rebased onto the SUSE Linux Enterprise 16 codebase, which ships SELinux
# enabled (enforcing) by default instead. Set it to permissive (matches the
# RPM-family scripts in this suite; keeps the bpf LSM active while avoiding
# SELinux denials for ssh/docker). Fall back to disabling AppArmor too, in
# case a future point release reverts to it.
echo "Setting SELinux to permissive (AppArmor disabled as a fallback)..."
setenforce 0 2>/dev/null || true
sed -i 's/^SELINUX=enforcing/SELINUX=permissive/' /etc/selinux/config 2>/dev/null || true
sed -i 's/^SELINUX=disabled/SELINUX=permissive/' /etc/selinux/config 2>/dev/null || true
if command -v aa-complain >/dev/null 2>&1; then
    aa-complain /etc/apparmor.d/* 2>/dev/null || true
fi
systemctl disable --now apparmor 2>/dev/null || true

# Install required packages
echo "[7/9] Installing required packages..."
# nmap (and a few other tools) live in openSUSE's non-oss repo, which ships
# disabled by default on the Minimal-VM cloud image.
zypper --non-interactive modifyrepo --enable openSUSE:repo-non-oss 2>/dev/null || \
    zypper --non-interactive modifyrepo --enable repo-non-oss 2>/dev/null || true
zypper --non-interactive refresh

zypper --non-interactive install -y \
    ncdu \
    netcat-openbsd \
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
    gpg2 \
    ca-certificates \
    bash \
    zsh \
    fish \
    dash

curl -LsSf https://astral.sh/uv/install.sh | sh

# Install Python 3.12 (prebuilt standalone CPython via uv -- no toolchain)
echo "[8/9] Installing Python ${PYTHON_VERSION} via uv..."
export PATH="$HOME/.local/bin:$PATH"
export UV_PYTHON_INSTALL_DIR=/opt/python
uv python install "${PYTHON_VERSION}"
PYBIN="$(uv python find "${PYTHON_VERSION}")"
PYDIR="$(dirname "$PYBIN")"
chmod -R a+rX /opt/python

# Make 3.12 the default for shells WITHOUT touching /usr/bin/python3.
ln -sf "$PYBIN" /usr/local/bin/python3.12
ln -sf "$PYBIN" /usr/local/bin/python3
ln -sf "$PYBIN" /usr/local/bin/python
ln -sf "$PYDIR/pip3.12" /usr/local/bin/pip3
ln -sf "$PYDIR/pip3.12" /usr/local/bin/pip

echo "Installing pip 24.0..."
"$PYBIN" -m pip install --upgrade pip==24.0 --break-system-packages || true
chmod -R a+rX /opt/python

# Install Docker
echo "[9/9] Installing Docker..."
# Docker does not publish an official apt/yum repo for openSUSE (download.docker.com
# only covers Ubuntu/Debian/Fedora/CentOS/RHEL). openSUSE's own repos package
# the same upstream Docker CE/Moby engine under native zypper package names,
# so we install from there instead of hand-rolling a foreign repo.
zypper --non-interactive install -y docker docker-compose docker-buildx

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
echo "Configuring cloud-init SSH defaults..."
mkdir -p /etc/cloud/cloud.cfg.d
cat > /etc/cloud/cloud.cfg.d/99-owlsm-ssh.cfg << 'EOF'
ssh_pwauth: true
disable_root: false
EOF

echo "=========================================="
echo "Setup Complete!"
echo "=========================================="
