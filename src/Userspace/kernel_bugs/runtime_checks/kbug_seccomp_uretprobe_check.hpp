#pragma once

#include "globals/global_strings.hpp"
#include "kernel_bugs/runtime_checks/runtime_bug_check.hpp"
#include "rodata_maps_related_structs.h"

namespace owlsm::kernel_bugs
{

class KbugSeccompUretprobeCheck : public RuntimeBugCheck
{
public:
    explicit KbugSeccompUretprobeCheck(const ebpf_features& features);

    BugStatus isAffected() override;

private:
    BugStatus m_status;
};

}
