#include <gtest/gtest.h>

#include "kernel_bugs/buggy_kernels_parser.hpp"
#include "kernel_bugs/buggy_kernels_schema.inc"
#include "globals/global_strings.hpp"
#include "raii_temp_files.hpp"

#include <filesystem>

namespace owlsm::kernel_bugs
{

class BuggyKernelsParserTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        m_schema_str = std::string(reinterpret_cast<const char*>(g_buggy_kernels_schema_json), g_buggy_kernels_schema_json_len);
    }

    std::string m_schema_str;
};

TEST_F(BuggyKernelsParserTest, ParsesRealBuggyKernelsDatabase)
{
    const auto db = BuggyKernelsParser::parse(owlsm::globals::BUGGY_KERNELS_PATH, m_schema_str);

    EXPECT_EQ(db.schema_version, 1);
    EXPECT_FALSE(db.generated_at.empty());

    ASSERT_TRUE(db.bugs.contains("CVE-2025-21728"));
    EXPECT_FALSE(db.bugs.at("CVE-2025-21728").title.empty());
    EXPECT_FALSE(db.bugs.at("CVE-2025-21728").arches.empty());

    ASSERT_TRUE(db.bugs.contains("CVE-2026-139332"));

    ASSERT_TRUE(db.bugs.contains("KBUG-seccomp-uretprobe"));
    EXPECT_EQ(db.bugs.at("KBUG-seccomp-uretprobe").arches, std::vector<Arch>{Arch::X86_64});

    for (const auto distro : { Distro::ALMA, Distro::ALPINE, Distro::AMAZON, Distro::CENTOS, Distro::DEBIAN,
                                Distro::FEDORA, Distro::OPENSUSE, Distro::ORACLE, Distro::ROCKY, Distro::SLES,
                                Distro::UBUNTU })
    {
        EXPECT_TRUE(db.distros.contains(distro));
    }

    ASSERT_TRUE(db.distros.contains(Distro::ALMA));
    const auto& alma = db.distros.at(Distro::ALMA);
    ASSERT_TRUE(alma.contains("el9"));
    ASSERT_EQ(alma.at("el9").size(), 2u);
    EXPECT_EQ(alma.at("el9")[0].bug, "CVE-2025-21728");
    EXPECT_EQ(alma.at("el9")[0].introduced, "5.14.0-70.13.1.el9_0");
    ASSERT_TRUE(alma.at("el9")[0].fixed.has_value());
    EXPECT_EQ(*alma.at("el9")[0].fixed, "5.14.0-611.5.1.el9_7");
    EXPECT_FALSE(alma.at("el9")[1].fixed.has_value());
}

TEST_F(BuggyKernelsParserTest, MissingFileThrows)
{
    owlsm::RaiiTempFile temp_file;
    std::filesystem::remove(temp_file.getPath());

    EXPECT_THROW(BuggyKernelsParser::parse(temp_file.getPath(), m_schema_str), std::runtime_error);
}

TEST_F(BuggyKernelsParserTest, MalformedJsonThrows)
{
    owlsm::RaiiTempFile temp_file;
    temp_file << R"({"schema_version": 1,)";

    EXPECT_THROW(BuggyKernelsParser::parse(temp_file.getPath(), m_schema_str), nlohmann::json::parse_error);
}

TEST_F(BuggyKernelsParserTest, SchemaViolationMissingRequiredFieldThrows)
{
    owlsm::RaiiTempFile temp_file;
    temp_file << R"({
        "schema_version": 1,
        "generated_at": "2026-01-01T00:00:00Z",
        "bugs": {}
    })";

    EXPECT_THROW(BuggyKernelsParser::parse(temp_file.getPath(), m_schema_str), std::runtime_error);
}

TEST_F(BuggyKernelsParserTest, SchemaViolationWrongTypeThrows)
{
    owlsm::RaiiTempFile temp_file;
    temp_file << R"({
        "schema_version": "1",
        "generated_at": "2026-01-01T00:00:00Z",
        "bugs": {},
        "distros": {}
    })";

    EXPECT_THROW(BuggyKernelsParser::parse(temp_file.getPath(), m_schema_str), std::runtime_error);
}

}
