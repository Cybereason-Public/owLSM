# AGENTS.md

## Project Overview

owLSM is a project for protecting linux machines.
Using EBPF hooks it monitors the system and prevents malicious behavior.

### Components

| Component | Description | Find more info about component at |
|-----------|-------------|-------------------|
| **Kernel** | eBPF programs for syscall/network/other monitoring and rule enforcement | `src/Kernel/AGENTS.md` |
| **Userspace** | C++ program that attaches eBPF programs, manages config and rules, and handles events | `src/Userspace/AGENTS.md` |
| **Shared** | Common headers, files and scripts (constants, structs) used by more then one component. | `src/Shared/AGENTS.md` |
| **RulesGenerator** | Converts Sigma YAML rules to JSON config — available as Python source and as a compiled binary | `Rules/RulesGenerator/AGENTS.md` |
| **Automation Tests** | pytest-bdd integration tests for Linux enviorments | `src/Tests/Automation/AGENTS.md` |
| **K8S Automation Tests** | pytest-bdd integration tests for K8S enviorments | `src/Tests/K8S_Automation/AGENTS.md` |
| **Unit Tests** | C++ and eBPF unit tests using Google's GTest | `src/Tests/unit_test/AGENTS.md` |

### README.md files 
Always read README.md files in relevant directories before making changes

### Event JSON / FlatBuffers shape
When you add or change an event type or its `data` payload, keep these aligned: `src/Userspace/events/event_schema.json` (Valijson validation), `src/Userspace/events/flatbuffers/schema/owlsm_events.fbs` (run `scripts/flatbuffers_compile.sh` after edits), `src/Userspace/events/event_to_json.cpp` / `event_to_flatbuffer`, and `docs/GithubPages/events.md` examples.

---

## Project Structure

```
owLSM/
├── AGENTS.md                    # This file
├── CONVENTIONS.md               # Single source of truth for all coding conventions
├── Makefile                     # Main build orchestrator
├── bear.yml                     # Bear 4.x config for compile_commands.json
├── Dockerfile                   # Build environment container
├── README.md                    # Human-readable project documentation
├── Rules/
│   ├── RuleExamples/            # Example security rules in YAML
│   └── RulesGenerator/          # Python rule compiler (YAML → JSON)
├── scripts/                     # Setup, Build and packaging scripts
├── src/
│   ├── Kernel/                  # eBPF programs (*.bpf.c, *.bpf.h)
│   ├── Userspace/               # C++ userspace loader and manager
│   ├── Shared/                  # Common headers for Kernel and Userspace. And other files/scripts needed by different components. 
│   └── Tests/
│       ├── Automation/          # pytest-bdd Linux integration tests
│       ├── K8S_Automation/      # pytest-bdd Kubernetes integration tests
│       └── unit_test/           # Google Test unit tests
├── build/                       # Build output directory
└── docs/                        # Documentation
```

---

## Building the Project

### Environment Setup

Build inside Docker (required for consistent toolchain):

```bash
# Pull CI image from GHCR (first time or after image updates)
docker pull ghcr.io/cybereason-public/owlsm-ci:latest

# Start container
docker run -it --rm -v "$PWD":/workspace -w /workspace ghcr.io/cybereason-public/owlsm-ci:latest bash
```

### Build Commands

| Command | Description |
|---------|-------------|
| `make -j$(nproc)` | Build and package Linux owlsm → `build/owlsm/` (binaries, libraries, resources, flatbuffers) |
| `make K8S=1 -j$(nproc)` / `make k8s -j$(nproc)` | Kubernetes build (with client-go) → `build/owlsm-k8s/` |
| `make kernel -j$(nproc)` | Build only eBPF programs |
| `make userspace -j$(nproc)` | Build only userspace (requires kernel) |
| `make test -j$(nproc)` | Build and package unit tests → `build/unit_tests/` (bin, lib) |
| `make tarball -j$(nproc)` | Create release tarball (depends on all). Optional `ARCH=x86_64\|aarch64` → `owlsm-$(ARCH)-v$(VERSION).tar.gz` |
| `make automation -j$(nproc)` | Build + setup automation tests (depends on all) |
| `make compile_commands` | Generate `compile_commands.json` across all C/C++ build scopes using Bear (`bear.yml`) |
| `make clean` | Clean all build artifacts |
| `make DEBUG=1 -j$(nproc)` | Debug build |
| `make profiler -j$(nproc)` | Linux profiler build → `build/owlsm/` |

### Compilation Database (`compile_commands.json`)

Bear (`bear.yml` at repo root) generates `compile_commands.json` (gitignored, machine-specific paths).
Whenever you add a new `.c`, `.cpp`, or `.bpf.c` source file or change build flags, refresh `compile_commands.json` (either `make compile_commands` or `bear --append -- <build command>`).

### Running

```bash
# Exit container first, then run on host (requires root/CAP_BPF)
sudo ./build/owlsm/bin/owlsm

# With config file
sudo ./build/owlsm/bin/owlsm -c /path/to/config.json

# With config via stdin
sudo ./build/owlsm/bin/owlsm --stdin
```

---

## Environment Requirements

- **Architecture**: `x86_64` or `aarch64`
- **Kernel**: `x86_64` 5.14+; `aarch64` 6.4+
- **libc** 2.31+
- ebpf enabled
- ebpf lsm enabled
- BTF support 
---

## Subdirectory AGENTS.md Files

When instructions in a subdirectory AGENTS.md conflict with this higher level AGENTS.md file, **follow the subdirectory file** (more specific overrides general).

---

## Coding Conventions

All coding conventions (C/C++, Python, etc) live in [`CONVENTIONS.md`](CONVENTIONS.md), which is the single source of truth. Always read `CONVENTIONS.md` before writing or reviewing code.