# ============================================================
# Main Makefile for OWLSM Project
# ============================================================

# ---- Configuration Variables ---------------------------------
# Set DEBUG=1 for debug builds: make DEBUG=1
# Leave unset for release builds: make

VERSION        ?= 1.0.0
ARCH           ?=

# Validate VERSION format (X.Y.Z)
ifneq ($(words $(subst ., ,$(VERSION))),3)
$(error VERSION must be Major.Minor.Patch, got '$(VERSION)')
endif

ifneq ($(ARCH),)
ifneq ($(ARCH),x86_64)
ifneq ($(ARCH),aarch64)
$(error ARCH must be x86_64 or aarch64, got '$(ARCH)')
endif
endif
endif

# ---- Export variables to sub-makefiles -----------------------
export DEBUG
export VERSION
export K8S

ifneq ($(K8S),)
ifneq ($(K8S),1)
$(error K8S must be 1 if set, got '$(K8S)')
endif
endif

# ---- Directories ---------------------------------------------
SRC_DIR        := src
BUILD_DIR      := build
KERNEL_DIR     := $(SRC_DIR)/Kernel
USERSPACE_DIR  := $(SRC_DIR)/Userspace
TEST_DIR       := $(SRC_DIR)/Tests
UNIT_TEST_DIR  := $(TEST_DIR)/unit_test
AUTOMATION_DIR := $(TEST_DIR)/Automation
AUTOMATION_RESOURCES_DIR := $(AUTOMATION_DIR)/resources
SCRIPTS_DIR    := scripts

# ---- Binary Paths --------------------------------------------
USER_BIN       := $(USERSPACE_DIR)/owlsm
TEST_BIN       := $(UNIT_TEST_DIR)/unit_tests

# ---- Install Paths -------------------------------------------
INSTALL_DIR    := $(BUILD_DIR)/owlsm
TEST_INSTALL_DIR := $(BUILD_DIR)/unit_tests

ifeq ($(K8S),1)
PACKAGE_MODE   := owlsm-k8s
else
PACKAGE_MODE   := owlsm
endif

# ---- Phony Targets -------------------------------------------
.PHONY: all clean test tarball automation help kernel userspace rules_generator k8s profiler compile_commands
.DEFAULT_GOAL := all

# ---- Build Targets -------------------------------------------
all: kernel userspace rules_generator
	@python3 $(SCRIPTS_DIR)/package.py $(PACKAGE_MODE)

k8s:
	@$(MAKE) K8S=1 all

kernel:
	@echo "==> Building Kernel (eBPF)..."
	@$(MAKE) -C $(KERNEL_DIR)

userspace: kernel
	@echo "==> Building Userspace..."
	@$(MAKE) -C $(USERSPACE_DIR)

rules_generator:
	@echo "==> Building RulesGenerator binary..."
	@bash Rules/RulesGenerator/build_py_to_bin.sh

test: kernel
	@echo "==> Building unit tests..."
	@$(MAKE) -C $(UNIT_TEST_DIR)
	@python3 $(SCRIPTS_DIR)/package.py unit_tests

profiler:
	@echo "==> Building Kernel (eBPF) profiler..."
	@$(MAKE) -C $(KERNEL_DIR) PROFILER_BUILD=1
	@echo "==> Building Userspace profiler..."
	@$(MAKE) -C $(USERSPACE_DIR) PROFILER_BUILD=1
	@python3 $(SCRIPTS_DIR)/package.py profiler

compile_commands:
	@echo "==> Generating compile_commands.json with Bear..."
	@bear -- sh -c '\
		$(MAKE) -C $(KERNEL_DIR) -B -j$$(nproc) && \
		$(MAKE) -C $(USERSPACE_DIR) -B K8S= -j$$(nproc) && \
		$(MAKE) -C $(USERSPACE_DIR) -B K8S=1 .obj-k8s/kubernetes/kubernetes_client.o && \
		$(MAKE) -C $(UNIT_TEST_DIR) -B -j$$(nproc) && \
		$(MAKE) -C $(AUTOMATION_RESOURCES_DIR) -B -j$$(nproc)'

# Top-level directory inside the archive stays "owlsm".
ifdef ARCH
TARBALL_NAME := owlsm-$(ARCH)-v$(VERSION).tar.gz
else
TARBALL_NAME := owlsm-$(VERSION).tar.gz
endif

tarball:
	@$(MAKE) K8S= all
	@echo "==> Creating tarball..."
	@tar -czf $(BUILD_DIR)/$(TARBALL_NAME) -C $(BUILD_DIR) owlsm
	@echo "==> Tarball created: $(BUILD_DIR)/$(TARBALL_NAME)"

automation:
	@echo "==> Building automation resources..."
	@$(MAKE) -C $(AUTOMATION_RESOURCES_DIR)
	@rm -rf $(AUTOMATION_DIR)/owlsm
	@cp -a $(INSTALL_DIR) $(AUTOMATION_DIR)/owlsm

clean:
	@echo "==> Cleaning Kernel..."
	@$(MAKE) -C $(KERNEL_DIR) clean
	@echo "==> Cleaning Userspace..."
	@$(MAKE) -C $(USERSPACE_DIR) clean
	@echo "==> Cleaning Tests..."
	@$(MAKE) -C $(UNIT_TEST_DIR) clean
	@$(MAKE) -C $(AUTOMATION_RESOURCES_DIR) clean
	@echo "==> Cleaning RulesGenerator binary..."
	@rm -f Rules/RulesGenerator/rules_generator
	@echo "==> Cleaning build directory..."
	@rm -rf $(BUILD_DIR)

help:
	@echo "OWLSM Build System"
	@echo ""
	@echo "Targets:"
	@echo "  all        - Build and package Linux owlsm (default) → build/owlsm/"
	@echo "  k8s        - Alias for make K8S=1 all → build/owlsm-k8s/"
	@echo "  kernel     - Build eBPF kernel code"
	@echo "  userspace  - Build userspace binary"
	@echo "  test       - Build and package unit tests → build/unit_tests/"
	@echo "  tarball    - Create Linux release tarball (always Linux, ignores K8S=1)"
	@echo "  automation - Build and setup automation tests"
	@echo "  rules_generator - Build RulesGenerator binary → Rules/RulesGenerator/rules_generator"
	@echo "  profiler   - Release userspace build plus -g -DPROFILER_BUILD → build/owlsm/"
	@echo "  compile_commands - Generate compile_commands.json for all C/C++ TUs using Bear"
	@echo "  clean      - Clean all build artifacts (Linux and K8s)"
	@echo "  help       - Show this help message"
	@echo ""
	@echo "Variables:"
	@echo "  DEBUG      - Set to 1 for debug build (default: unset = release)"
	@echo "  K8S        - Set to 1 for Kubernetes build (Go client-go, build/owlsm-k8s)"
	@echo "  VERSION    - Version string X.Y.Z (default: $(VERSION))"
	@echo "  ARCH       - Optional tarball name arch: x86_64 or aarch64"
	@echo "               (build itself always uses the host arch)"
	@echo ""
	@echo "Examples:"
	@echo "  make -j\$$(nproc)              # Linux release build (host arch)"
	@echo "  make K8S=1 -j\$$(nproc)        # Kubernetes build → build/owlsm-k8s/"
	@echo "  make k8s -j\$$(nproc)          # Same as make K8S=1"
	@echo "  make DEBUG=1 -j\$$(nproc)      # Debug build"
	@echo "  make profiler -j\$$(nproc)     # Profiler build"
	@echo "  make tarball VERSION=2.0.0    # → build/owlsm-2.0.0.tar.gz"
	@echo "  make tarball ARCH=aarch64 VERSION=2.0.0  # → build/owlsm-aarch64-v2.0.0.tar.gz"
	@echo "  make test -j\$$(nproc)         # Build + package unit tests"
	@echo "  make automation -j\$$(nproc)   # Build + setup automation"
