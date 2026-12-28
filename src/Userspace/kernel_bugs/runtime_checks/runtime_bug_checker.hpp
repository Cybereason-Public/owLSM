#pragma once

#include "kernel_bugs/kernel_bugs_types.hpp"
#include "kernel_bugs/runtime_checks/runtime_bug_check.hpp"

namespace owlsm::kernel_bugs
{

class RuntimeBugChecker
{
public:
    RuntimeBugChecker() = delete;

    static void run(KernelBug& bug, RuntimeBugCheck& check);
};

}
