#pragma once

#include "rodata_maps_related_structs.h"
#include "features_test.skel.h"
#include "process_runner.hpp"

namespace owlsm
{

class CheckBpfFeatureAvailability
{
public:
    CheckBpfFeatureAvailability();
    const ebpf_features& getFeatures() const { return m_features; }

private:
    bool probeFeatureProgram(bpf_program* (*select_prog)(features_test_bpf*), const char* probe_name);
    static void setOnlyAutoload(features_test_bpf* skel, bpf_program* target);
    void probeCompatExecHooks();
    bool isKernelFunctionInBtf(const btf* vmlinux_btf, const char* func_name) const;
    BugStatus probeUretprobeSeccompBug();
    static bpf_link* attachUretprobe(bpf_program* prog);
    static BugStatus evaluateUretprobeSeccompBugResult(const ProcessResult& result, int uretprobe_triggered);

    ebpf_features m_features{};

    static constexpr int URETPROBE_TEST_TIMEOUT_MS = 5000;
};

}
