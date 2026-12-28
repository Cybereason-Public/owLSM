#include "kernel_bugs/runtime_checks/runtime_bug_checker.hpp"
#include "logger.hpp"

#include <magic_enum/magic_enum.hpp>

namespace owlsm::kernel_bugs
{

void RuntimeBugChecker::run(KernelBug& bug, RuntimeBugCheck& check)
{
    const std::string_view bug_id = check.bugId();
    const BugStatus runtime_status = check.isAffected();

    LOG_INFO("Runtime check for '" << bug_id << "': " << magic_enum::enum_name(runtime_status));

    if (runtime_status == BUG_STATUS_UNKNOWN)
    {
        LOG_WARN("Runtime check for '" << bug_id << "' returned UNKNOWN; keeping static status: "
            << magic_enum::enum_name(bug.status));
        return;
    }

    if (runtime_status != bug.status)
    {
        LOG_WARN("Runtime check for '" << bug_id << "' disagrees with static evaluation (static="
            << magic_enum::enum_name(bug.status) << ", runtime=" << magic_enum::enum_name(runtime_status)
            << "); overriding with runtime verdict");
        bug.status = runtime_status;
    }
}

}
