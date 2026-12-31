#include "kernel_bugs/kernel_bugs_evaluator.hpp"
#include "kernel_bugs/version_comparator.hpp"
#include "logger.hpp"

#include <algorithm>

namespace owlsm::kernel_bugs
{
    KernelBugs KernelBugsEvaluator::evaluate(const BuggyKernels& db, const MachineInfo& machine)
    {
        KernelBugs result;
        result.machine_info = machine;

        populateMetadata(db, result);

        result.forEachBug([&db, &machine](std::string_view id, KernelBug& bug)
        {
            evaluateBug(db, machine, id, bug);
        });

        return result;
    }

    void KernelBugsEvaluator::populateMetadata(const BuggyKernels& db, KernelBugs& result)
    {
        result.forEachBug([&db](std::string_view id, KernelBug& bug)
        {
            const auto it = db.bugs.find(std::string(id));
            if (it != db.bugs.end())
            {
                bug.title = it->second.title;
                bug.ref_url = it->second.ref_url;
            }
        });

        for (const auto& [id, metadata] : db.bugs)
        {
            if (result.findById(id) == nullptr)
            {
                LOG_INFO("buggy_kernels.json contains bug id '" << id
                    << "' with no matching KernelBugs field; owlsm needs to be updated to track it");
            }
        }
    }

    void KernelBugsEvaluator::evaluateBug(const BuggyKernels& db, const MachineInfo& machine, std::string_view id, KernelBug& bug)
    {
        const auto bug_it = db.bugs.find(std::string(id));
        if (bug_it == db.bugs.end())
        {
            return;
        }

        const auto& arches = bug_it->second.arches;
        if (std::find(arches.begin(), arches.end(), machine.arch) == arches.end())
        {
            bug.status = BUG_STATUS_NOT_AFFECTED;
            return;
        }

        if (machine.distro == Distro::UNKNOWN)
        {
            return;
        }

        const auto distro_it = db.distros.find(machine.distro);
        if (distro_it == db.distros.end())
        {
            return;
        }

        const auto stream_it = distro_it->second.find(machine.stream);
        if (stream_it == distro_it->second.end())
        {
            return;
        }

        bug.status = isRangeAffected(stream_it->second, id, machine.distro, machine.kernel_version)
            ? BUG_STATUS_AFFECTED
            : BUG_STATUS_NOT_AFFECTED;
    }

    bool KernelBugsEvaluator::isRangeAffected(const std::vector<BugRange>& ranges, std::string_view bug_id, Distro distro, std::string_view kernel_version)
    {
        for (const auto& range : ranges)
        {
            if (std::string_view(range.bug) != bug_id)
            {
                continue;
            }

            const bool reached_introduced = VersionComparator::compare(distro, kernel_version, range.introduced) >= 0;
            const bool before_fixed = !range.fixed || VersionComparator::compare(distro, kernel_version, *range.fixed) < 0;
            if (reached_introduced && before_fixed)
            {
                return true;
            }
        }
        return false;
    }
}
