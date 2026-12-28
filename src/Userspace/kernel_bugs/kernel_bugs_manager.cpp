#include "kernel_bugs/kernel_bugs_manager.hpp"
#include "globals/global_objects.hpp"
#include "globals/global_strings.hpp"
#include "kernel_bugs/buggy_kernels_parser.hpp"
#include "kernel_bugs/kernel_bugs_evaluator.hpp"
#include "kernel_bugs/machine_info_collector.hpp"
#include "kernel_bugs/runtime_checks/kbug_seccomp_uretprobe_check.hpp"
#include "kernel_bugs/runtime_checks/runtime_bug_checker.hpp"
#include "logger.hpp"

#include <magic_enum/magic_enum.hpp>

namespace owlsm::kernel_bugs
{

void KernelBugsManager::initialize(const ebpf_features& features)
{
    BuggyKernels db;
    try
    {
        db = BuggyKernelsParser::parse(globals::BUGGY_KERNELS_PATH);
    }
    catch (const std::exception& e)
    {
        LOG_WARN("Failed to load buggy kernels database from '" << globals::BUGGY_KERNELS_PATH << "': " << e.what()
            << "; kernel bug statuses will rely on runtime checks only");
    }

    const MachineInfo machine_info = MachineInfoCollector::collect();
    globals::g_kernel_bugs = KernelBugsEvaluator::evaluate(db, machine_info);

    KbugSeccompUretprobeCheck kbug_seccomp_uretprobe_check(features);
    RuntimeBugChecker::run(globals::g_kernel_bugs.kbug_seccomp_uretprobe, kbug_seccomp_uretprobe_check);

    logSummary(db.generated_at);
}

void KernelBugsManager::logSummary(const std::string& generated_at)
{
    const auto& machine_info = globals::g_kernel_bugs.machine_info;
    LOG_INFO("Kernel bugs detection: arch=" << magic_enum::enum_name(machine_info.arch)
        << ", distro=" << magic_enum::enum_name(machine_info.distro)
        << ", stream='" << machine_info.stream << "', kernel_version='" << machine_info.kernel_version
        << "', buggy_kernels.json generated_at='" << generated_at << "'");

    globals::g_kernel_bugs.forEachBug([](std::string_view id, KernelBug& bug)
    {
        if (bug.status == BUG_STATUS_NOT_AFFECTED)
        {
            LOG_INFO("Kernel bug '" << id << "' (" << bug.title << ", " << bug.ref_url << "): "
                << magic_enum::enum_name(bug.status));
        }
        else
        {
            LOG_WARN("Kernel bug '" << id << "' (" << bug.title << ", " << bug.ref_url << "): "
                << magic_enum::enum_name(bug.status));
        }
    });
}

}
