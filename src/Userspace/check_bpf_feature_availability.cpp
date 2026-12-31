#include "check_bpf_feature_availability.hpp"
#include "bpf_header_includes.h"
#include "features_test.skel.h"
#include "globals/global_objects.hpp"
#include "globals/global_strings.hpp"
#include "logger.hpp"

#include <cerrno>
#include <csignal>
#include <cstring>
#include <memory>

namespace owlsm
{

CheckBpfFeatureAvailability::CheckBpfFeatureAvailability()
{
    m_features.chown_hook_available = probeFeatureProgram(
        [](features_test_bpf* skel) { return skel->progs.probe_path_chown; }, "chown hook");
    if (!m_features.chown_hook_available)
    {
        LOG_WARN("lsm/path_chown is not supported on this kernel; chown monitoring disabled");
    }

    m_features.ringbuffer_map_value_available = probeFeatureProgram(
        [](features_test_bpf* skel) { return skel->progs.probe_path_chmod; }, "ringbuffer map value");

#if defined(__x86_64__)
    if (!probeFeatureProgram(
            [](features_test_bpf* skel) { return skel->progs.probe_x64_sys_execveat; }, "fentry/__x64_sys_execveat"))
    {
        m_features.use_sys_enter_execveat_tracepoint = true;
        LOG_WARN("fentry/__x64_sys_execveat is not supported on this kernel; falling back to tracepoint/syscalls/sys_enter_execveat");
    }
#endif

    probeCompatExecHooks();
    m_features.uretprobe_seccomp_bug = probeUretprobeSeccompBug();
}

bool CheckBpfFeatureAvailability::probeFeatureProgram(bpf_program* (*select_prog)(features_test_bpf*), const char* probe_name)
{
    features_test_bpf* skel = features_test_bpf__open();
    if (!skel)
    {
        return false;
    }

    setOnlyAutoload(skel, select_prog(skel));
    const int err = features_test_bpf__load(skel);
    features_test_bpf__destroy(skel);
    if (err != 0)
    {
        LOG_DEBUG(probe_name << " feature probe failed to load: " << std::strerror(-err));
        return false;
    }

    return true;
}

void CheckBpfFeatureAvailability::setOnlyAutoload(features_test_bpf* skel, bpf_program* target)
{
    bpf_program* prog = nullptr;
    bpf_object__for_each_program(prog, skel->obj)
    {
        bpf_program__set_autoload(prog, prog == target);
    }
}

void CheckBpfFeatureAvailability::probeCompatExecHooks()
{
    std::unique_ptr<btf, decltype(&btf__free)> vmlinux_btf(btf__load_vmlinux_btf(), &btf__free);
    if (!vmlinux_btf)
    {
        LOG_WARN("Failed to load vmlinux BTF (" << std::strerror(errno) << "); compat exec hooks disabled");
        return;
    }

#if defined(__x86_64__)
    m_features.ia32_compat_exec_available =
        isKernelFunctionInBtf(vmlinux_btf.get(), "__ia32_compat_sys_execve") &&
        isKernelFunctionInBtf(vmlinux_btf.get(), "__ia32_compat_sys_execveat");
    LOG_INFO("ia32 compat exec hooks available: " << (m_features.ia32_compat_exec_available ? "true" : "false"));
#elif defined(__aarch64__)
    m_features.arm64_compat_exec_available =
        isKernelFunctionInBtf(vmlinux_btf.get(), "__arm64_compat_sys_execve") &&
        isKernelFunctionInBtf(vmlinux_btf.get(), "__arm64_compat_sys_execveat");
    LOG_INFO("arm64 compat exec hooks available: " << (m_features.arm64_compat_exec_available ? "true" : "false"));
#else
#error "Unsupported architecture for probeCompatExecHooks"
#endif
}

bool CheckBpfFeatureAvailability::isKernelFunctionInBtf(const btf* vmlinux_btf, const char* func_name) const
{
    return btf__find_by_name_kind(vmlinux_btf, func_name, BTF_KIND_FUNC) > 0;
}

BugStatus CheckBpfFeatureAvailability::probeUretprobeSeccompBug()
{
#if !defined(__x86_64__)
    return BUG_STATUS_NOT_AFFECTED;
#else
    if (!globals::g_config.features.kernel_bugs_detection.enabled)
    {
        return BUG_STATUS_UNKNOWN;
    }

    features_test_bpf* skel = features_test_bpf__open();
    if (!skel)
    {
        LOG_WARN("Failed to open features_test BPF skeleton for uretprobe test");
        return BUG_STATUS_UNKNOWN;
    }

    setOnlyAutoload(skel, skel->progs.probe_uretprobe);
    const int err = features_test_bpf__load(skel);
    if (err != 0)
    {
        LOG_WARN("Failed to load probe_uretprobe: " << strerror(-err));
        features_test_bpf__destroy(skel);
        return BUG_STATUS_UNKNOWN;
    }

    bpf_link* link = attachUretprobe(skel->progs.probe_uretprobe);
    if (!link)
    {
        features_test_bpf__destroy(skel);
        return BUG_STATUS_UNKNOWN;
    }

    skel->bss->uretprobe_triggered = 0;
    ProcessRunner runner(globals::RUNTIME_CHECKS_BIN_PATH);
    const ProcessResult result = runner.wait(URETPROBE_TEST_TIMEOUT_MS);
    const int uretprobe_triggered = skel->bss->uretprobe_triggered;

    bpf_link__destroy(link);
    features_test_bpf__destroy(skel);

    return evaluateUretprobeSeccompBugResult(result, uretprobe_triggered);
#endif
}

bpf_link* CheckBpfFeatureAvailability::attachUretprobe(bpf_program* prog)
{
    LIBBPF_OPTS(bpf_uprobe_opts, opts);
    opts.retprobe = true;
    opts.func_name = "target_func";

    bpf_link* link = bpf_program__attach_uprobe_opts(prog, -1, globals::RUNTIME_CHECKS_BIN_PATH.c_str(), 0, &opts);
    if (!link)
    {
        LOG_WARN("Failed to attach uretprobe to '" << globals::RUNTIME_CHECKS_BIN_PATH << "': " << strerror(errno));
    }
    return link;
}

BugStatus CheckBpfFeatureAvailability::evaluateUretprobeSeccompBugResult(const ProcessResult& result, int uretprobe_triggered)
{
    if (result.term_signal == SIGSYS)
    {
        return BUG_STATUS_AFFECTED;
    }

    if (result.exited && result.exit_code == 0 && uretprobe_triggered != 0)
    {
        return BUG_STATUS_NOT_AFFECTED;
    }

    LOG_WARN("uretprobe/seccomp bug runtime check inconclusive: spawned=" << result.spawned
        << " exited=" << result.exited << " exit_code=" << result.exit_code
        << " term_signal=" << result.term_signal << " timed_out=" << result.timed_out
        << " uretprobe_triggered=" << uretprobe_triggered);
    return BUG_STATUS_UNKNOWN;
}

}
