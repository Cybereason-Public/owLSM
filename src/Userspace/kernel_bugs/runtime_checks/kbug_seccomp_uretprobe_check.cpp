#include "kernel_bugs/runtime_checks/kbug_seccomp_uretprobe_check.hpp"

namespace owlsm::kernel_bugs
{

KbugSeccompUretprobeCheck::KbugSeccompUretprobeCheck(const ebpf_features& features)
    : RuntimeBugCheck(globals::KBUG_SECCOMP_URETPROBE_ID), m_status(features.uretprobe_seccomp_bug)
{
}

BugStatus KbugSeccompUretprobeCheck::isAffected()
{
    return m_status;
}

}
