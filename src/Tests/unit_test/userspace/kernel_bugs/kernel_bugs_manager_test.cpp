#include <gtest/gtest.h>

#include "globals/global_strings.hpp"
#include "kernel_bugs/kernel_bugs_manager.hpp"
#include "raii_temp_files.hpp"

#include <filesystem>

namespace owlsm::kernel_bugs
{

class KernelBugsManagerTest : public ::testing::Test {};

TEST_F(KernelBugsManagerTest, InitializeThrowsWhenBuggyKernelsDatabaseFailsToParse)
{
    RaiiTempFile temp_file;
    std::filesystem::remove(temp_file.getPath());

    const ebpf_features features{};

    EXPECT_THROW(KernelBugsManager::initialize(features, temp_file.getPath()), std::runtime_error);
}

TEST_F(KernelBugsManagerTest, InitializeThrowsWhenBuggyKernelsDatabaseFailsSchemaValidation)
{
    RaiiTempFile temp_file;
    temp_file << R"({
        "schema_version": 1,
        "generated_at": "2026-01-01T00:00:00Z",
        "bugs": {}
    })";

    const ebpf_features features{};

    EXPECT_THROW(KernelBugsManager::initialize(features, temp_file.getPath()), std::runtime_error);
}

TEST_F(KernelBugsManagerTest, InitializeSucceedsWithRealBuggyKernelsDatabase)
{
    const ebpf_features features{};

    EXPECT_NO_THROW(KernelBugsManager::initialize(features, globals::BUGGY_KERNELS_JSON_PATH));
}

}
