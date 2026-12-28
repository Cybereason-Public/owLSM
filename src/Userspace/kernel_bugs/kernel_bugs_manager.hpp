#pragma once

#include "rodata_maps_related_structs.h"

#include <string>

namespace owlsm::kernel_bugs
{

class KernelBugsManager
{
public:
    KernelBugsManager() = delete;

    static void initialize(const ebpf_features& features);

private:
    static void logSummary(const std::string& generated_at);
};

}
