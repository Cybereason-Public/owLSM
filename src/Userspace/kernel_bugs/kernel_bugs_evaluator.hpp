#pragma once

#include "kernel_bugs/kernel_bugs_types.hpp"

#include <string_view>
#include <vector>

namespace owlsm::kernel_bugs
{

class KernelBugsEvaluator
{
public:
    KernelBugsEvaluator() = delete;

    static KernelBugs evaluate(const BuggyKernels& db, const MachineInfo& machine);

private:
    static void populateMetadata(const BuggyKernels& db, KernelBugs& result);
    static void evaluateBug(const BuggyKernels& db, const MachineInfo& machine, std::string_view id, KernelBug& bug);
    static bool isRangeAffected(const std::vector<BugRange>& ranges, std::string_view bug_id, Distro distro, std::string_view kernel_version);
};

}
