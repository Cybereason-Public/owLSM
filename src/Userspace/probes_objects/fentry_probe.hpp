#pragma once

#include "events_structs.h"
#include "rodata_maps_related_structs.h"
#include "abstract_probe.hpp"
#include "globals/global_objects.hpp"

namespace owlsm
{
class FentryProbe : public AbstractProbe
{
public:
    FentryProbe(enum event_type event_type, const ebpf_features& features = {})
        : AbstractProbe(probe_type::FENTRY), m_event_type(event_type), m_ebpf_features(features) {}
    virtual ~FentryProbe() override = default;

private:
    virtual void bpfAttach() override
    {
        switch (m_event_type)
        {
            case FORK: attachProbe(m_skel->progs.fork_hook, &m_skel->links.fork_hook); break;
            case EXIT: attachProbe(m_skel->progs.exit_hook, &m_skel->links.exit_hook); break;
            case EXEC: attachExecEntryProbes(); break;
            default: break;
        }
    }

    void attachExecEntryProbes()
    {
        if (globals::g_config.features.legacy_exec)
        {
            return;
        }

#if defined(__x86_64__)
        attachProbe(m_skel->progs.handle_x64_sys_execve, &m_skel->links.handle_x64_sys_execve);
        if (!m_ebpf_features.use_sys_enter_execveat_tracepoint)
        {
            attachProbe(m_skel->progs.handle_x64_sys_execveat, &m_skel->links.handle_x64_sys_execveat);
        }
        if (m_ebpf_features.ia32_compat_exec_available)
        {
            attachProbe(m_skel->progs.handle_ia32_compat_sys_execve, &m_skel->links.handle_ia32_compat_sys_execve);
            attachProbe(m_skel->progs.handle_ia32_compat_sys_execveat, &m_skel->links.handle_ia32_compat_sys_execveat);
        }
#elif defined(__aarch64__)
        attachProbe(m_skel->progs.handle_arm64_sys_execve, &m_skel->links.handle_arm64_sys_execve);
        attachProbe(m_skel->progs.handle_arm64_sys_execveat, &m_skel->links.handle_arm64_sys_execveat);
        if (m_ebpf_features.arm64_compat_exec_available)
        {
            attachProbe(m_skel->progs.handle_arm64_compat_sys_execve, &m_skel->links.handle_arm64_compat_sys_execve);
            attachProbe(m_skel->progs.handle_arm64_compat_sys_execveat, &m_skel->links.handle_arm64_compat_sys_execveat);
        }
#else
#error "Unsupported architecture for FentryProbe"
#endif
    }

    enum event_type m_event_type;
    ebpf_features m_ebpf_features{};
};
}