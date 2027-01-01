# Coding Conventions

Single source of truth for all coding conventions across **owLSM**. Both human contributors and AI agents must follow these rules.

> **Exclusions**: Do not modify vendored third-party code (`src/Userspace/3rd_party/`) or auto-generated files (`vmlinux*.h`, `*_generated.h`, `*.skel.h`, `constants.h`, `schema.inc`).

---

## General

- **Avoid code duplication** — extract shared helpers instead of copy-pasting logic.
- **Use design patterns when they add real value** — adopt patterns that meaningfully reduce coupling, duplication, or complexity.
- **Use 3rd-party libraries instead of reinventing the wheel**:
  - In Python, prefer existing well-maintained packages over writing from scratch.
  - In C++, check if an open-source library already solves the problem before implementing from scratch. If you find one, ask before adding it to `src/Userspace/3rd_party/`.

### Comments
- **Default to zero comments.** Avoid comments in most situations.
- Add a comment **only** when it provides non-obvious *why* context that the code, types, or tests cannot express on their own (i.e., when a future developer or coding agent could not easily understand *why* something is done).
- **Scope**: Attach each comment to a single line, command, or tight block of code. Do not write comments summarizing functions or classes — naming conventions should describe them instead.
- **Length**: Describe the intent in **1–2 lines** (up to **3–4 lines** allowed in `src/Kernel/` only when documenting non-obvious eBPF verifier or kernel ABI constraints).
- **Never use comments to cover for bad code** — if a block needs a comment to explain *what* it does, refactor or rename it instead.

---

## C/C++ and eBPF

Applies to Userspace C++ (`src/Userspace`), Kernel eBPF (`src/Kernel`), Shared headers (`src/Shared`), and Unit Tests (`src/Tests/unit_test`).

### File and Directory Names
- All lowercase with underscore separation (`snake_case`): `example_file.hpp`.
- Extensions: `.cpp`, `.hpp` for C++; `.bpf.c`, `.bpf.h` for eBPF.

### Namespaces
- All lowercase (`namespace owlsm::user_management`).
- Code should not live outside a namespace unless required (e.g., C ABI / eBPF).
- Do not use anonymous (unnamed) namespaces.
- Do not add trailing namespace comments (`} // namespace foo`) — just close with `}`.

### Classes and Structs
- `PascalCase`: `class ClassName`.
- Private members prefixed with `m_`: `m_member_name`.
- If a class has no member variables, make its methods `static` (static class).
- Everything lives under a class — no global free functions or variables unless the design strictly requires it.
- Template functions and classes are implemented in `.hpp` headers.
- **Splitting `.hpp` and `.cpp`**: If a class has very little code, keep it header-only (`.hpp`); once it has non-trivial implementation, split declarations into `.hpp` and implementations into `.cpp`.
- **Header declaration spacing**: No blank lines between consecutive declarations inside a class block in `.hpp` files:

```cpp
class Example
{
public:
    Example() = default;
    void foo();

private:
    void bar();
    void baz();

public:
    std::string data;

private:
    int m_length;
    int m_size;
};
```

- **Stepdown method order** (class methods only; ignore free functions): Order methods top-down so every caller sits above its callees (entry points -> helpers -> sub-helpers). If multiple callers share a helper, place it beneath the first caller. Mirror this exact top-down order in the .hpp declarations (public entry points above private helpers).

### Functions
- `camelCase`: `calculateTotal()`.
- Use `const` wherever possible (parameters, member functions, return values where appropriate).

### Local Variables
- Lowercase `snake_case`: `day_month_year`.
- Use `const` and `auto` when possible (do **not** use `auto` for `bool`).

### Formatting & Control Flow
- Add a space after `if` (and control keywords):
```cpp
if (condition)
```
- **Allman curly braces** — always on their own line:
```cpp
if (condition)
{
    doSomething();
}
```

### Global Variables
- Constants and macros: `ALL_CAPS_WITH_UNDERSCORES` (`SYS_FS_BPF_OWLSM_PATH`).
- Mutable globals: `g_` prefix (`g_current_state`).

### Modern C++
- Prefer modern C++20 idioms and RAII handles (for OS fds, BPF objects/links, SQLite handles, etc.).
- Avoid raw C-style pointers and C-style arrays unless interfacing with C/kernel APIs. And even then minimize the code that uses the C-style pointers to just the moment you are passing them to the API.

### Header Includes & Self-Containment
- Project headers use quotes: `#include "header_name.hpp"`.
- Standard library, system, and 3rd-party headers use angle brackets: `#include <vector>`.
- **Self-contained headers**: Every `.hpp`/`.h` file must compile standalone as the first `#include` in an empty `.cpp` file (never rely on a caller having included another header earlier).

### C++ `friend` Keyword & Unit Tests
- Do **not** add production functions that exist only for unit tests.
- Do **not** make a production method or member `public` solely so unit tests can access it.
- To let unit tests reach private methods/members of production classes, declare `friend class ::<ClassName>Test;` (global namespace).
- Unit test access is the **only** scenario where `friend` may be used.

### Complete C++ Header Example

```cpp
// example_user_manager.hpp
#pragma once

#include "car.hpp"

#include <string>
#include <vector>

constexpr int MAX_USER_NAME_LENGTH = 64;
inline int g_active_user_count = 0;

class UserManagerTest;

namespace owlsm::user_management
{

class UserManager
{
public:
    explicit UserManager(const std::string& config_path);

private:
    bool validateUser(const User& user) const;

    std::vector<User> m_users;

    friend class ::UserManagerTest;
};

}
```

---

## Error Handling & Exceptions (C++)

- **Setup phase**: Throw an exception (e.g., `std::runtime_error`) rather than returning an error code or `std::nullopt`. A single top-level `try`/`catch` wraps the setup phase. Never silently ignore setup-phase failures.
- **Runtime phase**: Log the error and return an indicator (`bool`, `std::optional`, etc.) if the caller depends on the callee succeeding.

---

## Python

Applies to all the python code in the repo (all none-3rd party code)

- **Classes**: `PascalCase` (`class ClassName`).
  - Private members: leading underscore (`_private_member`).
  - Public members: `snake_case` (`public_member`).
- **Functions & Methods**: `snake_case` (`is_bigger_than()`).
- **Local Variables**: `snake_case` (`day_month_year`).
- **Global Constants**: `ALL_CAPS_WITH_UNDERSCORES` (`MAX_NEEDLE_LENGTH`).

---

## Gherkin (`.feature` Files)

- All `|` column separators in a table must be vertically aligned.
- Prefer using existing steps then creating new ones.

---

## Go, Shell, Kubernetes & Terraform

- **Go** (`src/Userspace/kubernetes/client_go`): Format with `gofmt` and keep `go vet` clean.
- **Shell** (`scripts/`): Start scripts with `set -euo pipefail` and keep `shellcheck` clean.
- **Kubernetes** (`kubernetes/`): Keep Helm charts passing `helm lint`.
- **Terraform** (`terraform/`): Format with `terraform fmt`.
