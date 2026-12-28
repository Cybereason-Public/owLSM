#include "globals/global_strings.hpp"
#include "kernel_bugs/runtime_checks/kbug_seccomp_uretprobe_check.hpp"
#include "kernel_bugs/runtime_checks/runtime_bug_checker.hpp"

#include <gtest/gtest.h>

namespace owlsm::kernel_bugs
{

class MockRuntimeBugCheck : public RuntimeBugCheck
{
public:
    MockRuntimeBugCheck(std::string_view bug_id, BugStatus status) : RuntimeBugCheck(bug_id), m_status(status) {}

    BugStatus isAffected() override { return m_status; }

private:
    BugStatus m_status;
};

class RuntimeBugCheckerTest : public ::testing::Test {};

TEST_F(RuntimeBugCheckerTest, MatchingVerdictDoesNotOverride)
{
    KernelBug bug;
    bug.status = BUG_STATUS_NOT_AFFECTED;
    MockRuntimeBugCheck check("TEST-BUG", BUG_STATUS_NOT_AFFECTED);

    RuntimeBugChecker::run(bug, check);

    EXPECT_EQ(bug.status, BUG_STATUS_NOT_AFFECTED);
}

TEST_F(RuntimeBugCheckerTest, MismatchingVerdictOverridesUnknownToAffected)
{
    KernelBug bug;
    bug.status = BUG_STATUS_UNKNOWN;
    MockRuntimeBugCheck check("TEST-BUG", BUG_STATUS_AFFECTED);

    RuntimeBugChecker::run(bug, check);

    EXPECT_EQ(bug.status, BUG_STATUS_AFFECTED);
}

TEST_F(RuntimeBugCheckerTest, MismatchingVerdictOverridesNotAffectedToAffected)
{
    KernelBug bug;
    bug.status = BUG_STATUS_NOT_AFFECTED;
    MockRuntimeBugCheck check("TEST-BUG", BUG_STATUS_AFFECTED);

    RuntimeBugChecker::run(bug, check);

    EXPECT_EQ(bug.status, BUG_STATUS_AFFECTED);
}

TEST_F(RuntimeBugCheckerTest, RuntimeUnknownPreservesStaticAffected)
{
    KernelBug bug;
    bug.status = BUG_STATUS_AFFECTED;
    MockRuntimeBugCheck check("TEST-BUG", BUG_STATUS_UNKNOWN);

    RuntimeBugChecker::run(bug, check);

    EXPECT_EQ(bug.status, BUG_STATUS_AFFECTED);
}

TEST_F(RuntimeBugCheckerTest, RuntimeUnknownPreservesStaticUnknown)
{
    KernelBug bug;
    bug.status = BUG_STATUS_UNKNOWN;
    MockRuntimeBugCheck check("TEST-BUG", BUG_STATUS_UNKNOWN);

    RuntimeBugChecker::run(bug, check);

    EXPECT_EQ(bug.status, BUG_STATUS_UNKNOWN);
}

TEST(KbugSeccompUretprobeCheckTest, ReturnsStatusFromEbpfFeatures)
{
    ebpf_features features{};
    features.uretprobe_seccomp_bug = BUG_STATUS_AFFECTED;

    KbugSeccompUretprobeCheck check(features);

    EXPECT_EQ(check.isAffected(), BUG_STATUS_AFFECTED);
    EXPECT_EQ(check.bugId(), globals::KBUG_SECCOMP_URETPROBE_ID);
}

}
