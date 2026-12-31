#pragma once

#include "globals/global_objects.hpp"

namespace owlsm
{

class ShellCommandsMonitoringGate
{
public:
    ShellCommandsMonitoringGate() = delete;

    static bool isActive()
    {
        return globals::g_config.features.shell_commands_monitoring.enabled
            && (!globals::g_config.features.kernel_bugs_detection.enabled
                || globals::g_kernel_bugs.kbug_seccomp_uretprobe.isNotAffected());
    }
};

}
