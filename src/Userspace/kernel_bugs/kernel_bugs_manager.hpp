#pragma once

#include "globals/global_strings.hpp"
#include "rodata_maps_related_structs.h"

#include <string>

namespace owlsm::kernel_bugs
{

class KernelBugsManager
{
public:
    KernelBugsManager() = delete;

    static void initialize(const ebpf_features& features,
        const std::string& buggy_kernels_path = globals::BUGGY_KERNELS_JSON_PATH);

private:
    static void logSummary(const std::string& generated_at);
};

}
