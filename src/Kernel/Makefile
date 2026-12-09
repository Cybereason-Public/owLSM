# ============================================================
# Kernel (eBPF) Makefile
# ============================================================

# ---- Compiler ------------------------------------------------
BPF_CC         := clang

# ---- Architecture (libbpf expects x86 / arm64, not uname -m) -
UNAME_M        := $(shell uname -m)
ifeq ($(UNAME_M),x86_64)
BPF_TARGET_ARCH := x86
else ifeq ($(UNAME_M),aarch64)
BPF_TARGET_ARCH := arm64
else
$(error Unsupported architecture for eBPF build: $(UNAME_M))
endif

# ---- Path Variables ------------------------------------------
SHARED_DIR     := $(CURDIR)/../Shared
CONSTANTS_H    := $(SHARED_DIR)/constants.h
CONSTANTS_JSON := $(SHARED_DIR)/constants.json

# ---- BPF Compilation Flags -------------------------------------
BPF_CPPFLAGS   := -D__TARGET_ARCH_$(BPF_TARGET_ARCH) \
                  -D__BPF_KERNEL__ \
                  -I$(CURDIR) \
                  -I$(CURDIR)/Programs/syscall_monitoring \
                  -I$(SHARED_DIR)

ifdef PROFILER_BUILD
    BPF_CPPFLAGS += -DPROFILER_BUILD
endif

BPF_CFLAGS     := -O2 -g -Wall -Wno-unused-function -Wno-c23-extensions -target bpf \
                -Wno-address-of-packed-member \
                -fno-stack-protector \
                -fno-jump-tables \
                -fno-unroll-loops \
                -mcpu=v2

# ---- BPF Source Files ----------------------------------------
BPF_SRC        := common_maps.bpf.c \
                  error_reports.bpf.c \
                  k8s_ignored_events.bpf.c \
                  event_and_rule_matcher.bpf.c \
                  dfa.bpf.c \
                  Programs/syscall_monitoring/on_chown.bpf.c \
                  Programs/syscall_monitoring/on_chmod.bpf.c \
                  Programs/syscall_monitoring/on_fork.bpf.c \
                  Programs/syscall_monitoring/on_exec.bpf.c \
                  Programs/syscall_monitoring/legacy_on_exec.bpf.c \
                  Programs/syscall_monitoring/on_exit.bpf.c \
                  Programs/syscall_monitoring/on_file_create.bpf.c \
                  Programs/syscall_monitoring/on_mkdir.bpf.c \
                  Programs/syscall_monitoring/on_rmdir.bpf.c \
                  Programs/syscall_monitoring/on_write.bpf.c \
                  Programs/syscall_monitoring/on_read.bpf.c \
                  Programs/syscall_monitoring/on_unlink.bpf.c \
                  Programs/syscall_monitoring/on_rename.bpf.c \
                  Programs/anti_tampering/on_signal.bpf.c \
                  Programs/anti_tampering/on_ptrace.bpf.c \
                  Programs/network/on_tcp_incomming.bpf.c \
                  Programs/network/on_tcp_outgoing.bpf.c \
                  Programs/shell_command_monitoring/bash_shell_command.bpf.c \
                  Programs/shell_command_monitoring/zsh_shell_command.bpf.c \
                  Programs/shell_command_monitoring/dash/dash_shell_command.bpf.c

BPF_OBJ        := $(BPF_SRC:.bpf.c=.bpf.o)
BPF_OBJ_NO_LEGACY_EXEC := $(filter-out Programs/syscall_monitoring/legacy_on_exec.bpf.o,$(BPF_OBJ))
BPF_MERGED     := Programs/syscall_monitoring/all_bpf.o
BPF_MERGED_NO_LEGACY_EXEC := Programs/syscall_monitoring/all_bpf_no_legacy_exec.o
BPF_SKEL       := Programs/syscall_monitoring/all_bpf.skel.h
FEATURES_TEST_BPF_OBJ := features_test.bpf.o
FEATURES_TEST_SKEL := features_test.skel.h

# ---- Build Rules ---------------------------------------------
.PHONY: all clean verifier_start verifier_end generate_constants

all: $(BPF_SKEL) $(FEATURES_TEST_SKEL)

verifier_end:
	@rm -rf /sys/fs/bpf/dummy

OPTIONAL_COMPAT_EXEC_HOOKS := __ia32_compat_sys_execve __ia32_compat_sys_execveat \
                              __arm64_compat_sys_execve __arm64_compat_sys_execveat

verifier_start: verifier_end $(BPF_MERGED_NO_LEGACY_EXEC)
	@echo "==> Loading BPF programs for verification (without legacy exec)..."
	@OBJCOPY=$$(command -v llvm-objcopy || command -v objcopy); \
	STRIP_ARGS=""; \
	for sym in $(OPTIONAL_COMPAT_EXEC_HOOKS); do \
		if ! grep -qw "$$sym" /proc/kallsyms; then \
			STRIP_ARGS="$$STRIP_ARGS --remove-section=fentry/$$sym --remove-section=.relfentry/$$sym"; \
		fi; \
	done; \
	if [ -n "$$STRIP_ARGS" ]; then \
		TMP_OBJ=$$(mktemp /tmp/all_bpf_verifier.XXXXXX.o); \
		trap 'rm -f "$$TMP_OBJ"' EXIT; \
		$$OBJCOPY $$STRIP_ARGS $(BPF_MERGED_NO_LEGACY_EXEC) "$$TMP_OBJ"; \
		bpftool prog loadall "$$TMP_OBJ" /sys/fs/bpf/dummy; \
	else \
		bpftool prog loadall $(BPF_MERGED_NO_LEGACY_EXEC) /sys/fs/bpf/dummy; \
	fi

generate_constants: $(CONSTANTS_H)

$(CONSTANTS_H): $(CONSTANTS_JSON)
	@echo "==> Generating constants.h from constants.json..."
	python3 $(CURDIR)/../Shared/generate_constants.py

# Compile each .bpf.c to .bpf.o
%.bpf.o: %.bpf.c $(CONSTANTS_H)
	$(BPF_CC) $(BPF_CPPFLAGS) $(BPF_CFLAGS) -c $< -o $@

# Merge all .bpf.o into one object
$(BPF_MERGED): $(BPF_OBJ)
	bpftool gen object $@ $^

# Same merge without legacy exec — bpftool loadall cannot skip programs, and
# exec_hook cannot share exec_prog_array with bprm_creds_from_file.
$(BPF_MERGED_NO_LEGACY_EXEC): $(BPF_OBJ_NO_LEGACY_EXEC)
	bpftool gen object $@ $^

# Generate skeleton from merged object
$(BPF_SKEL): $(BPF_MERGED)
	bpftool gen skeleton $< > $@

$(FEATURES_TEST_SKEL): $(FEATURES_TEST_BPF_OBJ)
	bpftool gen skeleton $< > $@

clean:
	$(RM) $(BPF_OBJ) $(BPF_MERGED) $(BPF_MERGED_NO_LEGACY_EXEC) $(BPF_SKEL) $(FEATURES_TEST_BPF_OBJ) $(FEATURES_TEST_SKEL)
