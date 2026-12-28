#include <gtest/gtest.h>

#include "kernel_bugs/kernel_bugs_evaluator.hpp"

#include <optional>
#include <string>
#include <vector>

namespace owlsm::kernel_bugs
{

class KernelBugsEvaluatorTest : public ::testing::Test
{
protected:
    static constexpr const char* BUG_ID = "CVE-2025-21728";

    static BuggyKernels makeDb(std::vector<Arch> arches, std::vector<BugRange> ranges = {})
    {
        BuggyKernels db;
        BugMetadata meta;
        meta.title = "Test Bug Title";
        meta.ref_url = "https://example.com/test-bug";
        meta.arches = std::move(arches);
        db.bugs[BUG_ID] = meta;
        if (!ranges.empty())
        {
            db.distros[Distro::FEDORA]["6.12"] = std::move(ranges);
        }
        return db;
    }

    static MachineInfo makeMachine(Arch arch, Distro distro, std::string stream, std::string kernel_version)
    {
        MachineInfo machine;
        machine.arch = arch;
        machine.distro = distro;
        machine.stream = std::move(stream);
        machine.kernel_version = std::move(kernel_version);
        return machine;
    }

    static BugStatus evaluateStatus(const BuggyKernels& db, const MachineInfo& machine)
    {
        return KernelBugsEvaluator::evaluate(db, machine).findById(BUG_ID)->status;
    }
};

TEST_F(KernelBugsEvaluatorTest, PopulatesTitleAndRefUrl)
{
    const auto db = makeDb({ Arch::X86_64 });
    const auto machine = makeMachine(Arch::X86_64, Distro::UNKNOWN, "", "");
    const auto result = KernelBugsEvaluator::evaluate(db, machine);
    const auto* bug = result.findById(BUG_ID);
    ASSERT_NE(bug, nullptr);
    EXPECT_EQ(bug->title, "Test Bug Title");
    EXPECT_EQ(bug->ref_url, "https://example.com/test-bug");
}

TEST_F(KernelBugsEvaluatorTest, ArchExclusionAppliesEvenOnUnknownDistro)
{
    const auto db = makeDb({ Arch::AARCH64 });
    const auto machine = makeMachine(Arch::X86_64, Distro::UNKNOWN, "", "");
    EXPECT_EQ(evaluateStatus(db, machine), BUG_STATUS_NOT_AFFECTED);
}

TEST_F(KernelBugsEvaluatorTest, UnknownDistroLeavesStatusUnknownWhenArchMatches)
{
    const auto db = makeDb({ Arch::X86_64 });
    const auto machine = makeMachine(Arch::X86_64, Distro::UNKNOWN, "", "");
    EXPECT_EQ(evaluateStatus(db, machine), BUG_STATUS_UNKNOWN);
}

TEST_F(KernelBugsEvaluatorTest, DistroAbsentFromDbLeavesStatusUnknown)
{
    const auto db = makeDb({ Arch::X86_64 }, { BugRange{ BUG_ID, "6.12.0", std::nullopt } });
    const auto machine = makeMachine(Arch::X86_64, Distro::UBUNTU, "6.12", "6.12.0");
    EXPECT_EQ(evaluateStatus(db, machine), BUG_STATUS_UNKNOWN);
}

TEST_F(KernelBugsEvaluatorTest, UnknownStreamLeavesStatusUnknown)
{
    const auto db = makeDb({ Arch::X86_64 }, { BugRange{ BUG_ID, "6.12.0", std::nullopt } });
    const auto machine = makeMachine(Arch::X86_64, Distro::FEDORA, "7.0-unlisted", "6.12.5");
    EXPECT_EQ(evaluateStatus(db, machine), BUG_STATUS_UNKNOWN);
}

TEST_F(KernelBugsEvaluatorTest, RangeBoundaries)
{
    const auto db = makeDb({ Arch::X86_64 }, { BugRange{ BUG_ID, "6.12.0", std::string("6.14.0") } });

    EXPECT_EQ(evaluateStatus(db, makeMachine(Arch::X86_64, Distro::FEDORA, "6.12", "6.11.0")), BUG_STATUS_NOT_AFFECTED);
    EXPECT_EQ(evaluateStatus(db, makeMachine(Arch::X86_64, Distro::FEDORA, "6.12", "6.12.0")), BUG_STATUS_AFFECTED);
    EXPECT_EQ(evaluateStatus(db, makeMachine(Arch::X86_64, Distro::FEDORA, "6.12", "6.13.0")), BUG_STATUS_AFFECTED);
    EXPECT_EQ(evaluateStatus(db, makeMachine(Arch::X86_64, Distro::FEDORA, "6.12", "6.14.0")), BUG_STATUS_NOT_AFFECTED);
    EXPECT_EQ(evaluateStatus(db, makeMachine(Arch::X86_64, Distro::FEDORA, "6.12", "6.15.0")), BUG_STATUS_NOT_AFFECTED);
}

TEST_F(KernelBugsEvaluatorTest, NoFixedVersionMeansAffectedIndefinitely)
{
    const auto db = makeDb({ Arch::X86_64 }, { BugRange{ BUG_ID, "6.12.0", std::nullopt } });
    const auto machine = makeMachine(Arch::X86_64, Distro::FEDORA, "6.12", "9.99.0");
    EXPECT_EQ(evaluateStatus(db, machine), BUG_STATUS_AFFECTED);
}

TEST_F(KernelBugsEvaluatorTest, MultipleRangesHandleARevertedFix)
{
    const auto db = makeDb({ Arch::X86_64 }, {
        BugRange{ BUG_ID, "6.1.0", std::string("6.2.0") },
        BugRange{ BUG_ID, "6.5.0", std::nullopt },
    });

    EXPECT_EQ(evaluateStatus(db, makeMachine(Arch::X86_64, Distro::FEDORA, "6.12", "6.1.5")), BUG_STATUS_AFFECTED);
    EXPECT_EQ(evaluateStatus(db, makeMachine(Arch::X86_64, Distro::FEDORA, "6.12", "6.3.0")), BUG_STATUS_NOT_AFFECTED);
    EXPECT_EQ(evaluateStatus(db, makeMachine(Arch::X86_64, Distro::FEDORA, "6.12", "6.9.0")), BUG_STATUS_AFFECTED);
}

TEST_F(KernelBugsEvaluatorTest, ForwardCompatibleUnknownBugIdDoesNotCrash)
{
    auto db = makeDb({ Arch::X86_64 });
    db.bugs["CVE-9999-00000"] = db.bugs[BUG_ID];
    const auto machine = makeMachine(Arch::X86_64, Distro::UNKNOWN, "", "");
    EXPECT_NO_THROW(KernelBugsEvaluator::evaluate(db, machine));
}

}
