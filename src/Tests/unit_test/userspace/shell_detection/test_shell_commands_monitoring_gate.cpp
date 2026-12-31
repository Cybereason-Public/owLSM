#include "globals/global_objects.hpp"
#include "shell_detection/shell_commands_monitoring_gate.hpp"

#include <gtest/gtest.h>

namespace owlsm
{

class ShellCommandsMonitoringGateTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        m_saved_shell_monitoring_enabled = globals::g_config.features.shell_commands_monitoring.enabled;
        m_saved_kernel_bugs_detection_enabled = globals::g_config.features.kernel_bugs_detection.enabled;
        m_saved_status = globals::g_kernel_bugs.kbug_seccomp_uretprobe.status;
    }

    void TearDown() override
    {
        globals::g_config.features.shell_commands_monitoring.enabled = m_saved_shell_monitoring_enabled;
        globals::g_config.features.kernel_bugs_detection.enabled = m_saved_kernel_bugs_detection_enabled;
        globals::g_kernel_bugs.kbug_seccomp_uretprobe.status = m_saved_status;
    }

private:
    bool m_saved_shell_monitoring_enabled = true;
    bool m_saved_kernel_bugs_detection_enabled = true;
    BugStatus m_saved_status = BUG_STATUS_UNKNOWN;
};

struct IsActiveCase
{
    bool shell_monitoring_enabled;
    bool kernel_bugs_detection_enabled;
    BugStatus kbug_status;
    bool expected_active;
};

class ShellCommandsMonitoringGateIsActiveTest : public ShellCommandsMonitoringGateTest,
    public ::testing::WithParamInterface<IsActiveCase>
{
};

TEST_P(ShellCommandsMonitoringGateIsActiveTest, MatchesExpectation)
{
    const auto& test_case = GetParam();
    globals::g_config.features.shell_commands_monitoring.enabled = test_case.shell_monitoring_enabled;
    globals::g_config.features.kernel_bugs_detection.enabled = test_case.kernel_bugs_detection_enabled;
    globals::g_kernel_bugs.kbug_seccomp_uretprobe.status = test_case.kbug_status;

    EXPECT_EQ(ShellCommandsMonitoringGate::isActive(), test_case.expected_active);
}

INSTANTIATE_TEST_SUITE_P(
    AllCombinations,
    ShellCommandsMonitoringGateIsActiveTest,
    ::testing::Values(
        // shell monitoring disabled: always inactive, regardless of kernel_bugs_detection/status.
        IsActiveCase{false, false, BUG_STATUS_NOT_AFFECTED, false},
        IsActiveCase{false, false, BUG_STATUS_AFFECTED, false},
        IsActiveCase{false, false, BUG_STATUS_UNKNOWN, false},
        IsActiveCase{false, true, BUG_STATUS_NOT_AFFECTED, false},
        IsActiveCase{false, true, BUG_STATUS_AFFECTED, false},
        IsActiveCase{false, true, BUG_STATUS_UNKNOWN, false},

        // shell monitoring enabled, kernel_bugs_detection disabled: always active, regardless of status.
        IsActiveCase{true, false, BUG_STATUS_NOT_AFFECTED, true},
        IsActiveCase{true, false, BUG_STATUS_AFFECTED, true},
        IsActiveCase{true, false, BUG_STATUS_UNKNOWN, true},

        // shell monitoring enabled, kernel_bugs_detection enabled: fails closed on AFFECTED/UNKNOWN.
        IsActiveCase{true, true, BUG_STATUS_NOT_AFFECTED, true},
        IsActiveCase{true, true, BUG_STATUS_AFFECTED, false},
        IsActiveCase{true, true, BUG_STATUS_UNKNOWN, false}
    ));

}
