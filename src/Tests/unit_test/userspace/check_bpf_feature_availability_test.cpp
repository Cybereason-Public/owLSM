#include "check_bpf_feature_availability.hpp"
#include "globals/global_objects.hpp"

#include <gtest/gtest.h>

namespace owlsm
{

class CheckBpfFeatureAvailabilityTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        m_saved_kernel_bugs_detection_enabled = globals::g_config.features.kernel_bugs_detection.enabled;
    }

    void TearDown() override
    {
        globals::g_config.features.kernel_bugs_detection.enabled = m_saved_kernel_bugs_detection_enabled;
    }

private:
    bool m_saved_kernel_bugs_detection_enabled = true;
};

TEST_F(CheckBpfFeatureAvailabilityTest, UretprobeSeccompBugIsConclusiveWhenDetectionEnabled)
{
    globals::g_config.features.kernel_bugs_detection.enabled = true;

    const ebpf_features features = CheckBpfFeatureAvailability().getFeatures();

#if defined(__x86_64__)
    EXPECT_NE(features.uretprobe_seccomp_bug, BUG_STATUS_UNKNOWN);
#else
    EXPECT_EQ(features.uretprobe_seccomp_bug, BUG_STATUS_NOT_AFFECTED);
#endif
}

TEST_F(CheckBpfFeatureAvailabilityTest, UretprobeSeccompBugIsUnknownWhenDetectionDisabled)
{
    globals::g_config.features.kernel_bugs_detection.enabled = false;

    const ebpf_features features = CheckBpfFeatureAvailability().getFeatures();

#if defined(__x86_64__)
    EXPECT_EQ(features.uretprobe_seccomp_bug, BUG_STATUS_UNKNOWN);
#else
    EXPECT_EQ(features.uretprobe_seccomp_bug, BUG_STATUS_NOT_AFFECTED);
#endif
}

}
