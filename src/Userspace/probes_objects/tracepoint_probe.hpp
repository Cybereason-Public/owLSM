#pragma once

#include "abstract_probe.hpp"
#include "globals/global_objects.hpp"

namespace owlsm
{
class TracepointProbe : public AbstractProbe
{
public:
    TracepointProbe()
        : AbstractProbe(probe_type::TRACEPOINT) {}
    virtual ~TracepointProbe() override = default;

private:
    virtual void bpfAttach() override
    {
        if (globals::g_config.features.legacy_exec)
        {
            return;
        }

#if defined(__x86_64__)
        attachProbe(m_skel->progs.handle_sys_enter_execveat, &m_skel->links.handle_sys_enter_execveat);
#endif
    }
};
}
