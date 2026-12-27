#include "system_setup.hpp"
#include "globals/global_strings.hpp"

#include <gtest/gtest.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <filesystem>
#include <chrono>
#include <thread>
#include <unistd.h>


class SystemSetupTest : public ::testing::Test
{
public:
    static bool start() { return owlsm::SystemSetup::start(); }
    static bool isBpfFsAvailable() { return owlsm::SystemSetup::isBpfFsAvailable(); }
    static bool tryCreateBpfFsDirectory() { return owlsm::SystemSetup::tryCreateBpfFsDirectory(); }
    static bool cleanupOwlsmDirectory() { return owlsm::SystemSetup::cleanupOwlsmDirectory(); }
};

static bool waitUntilGone(const std::filesystem::path& path, std::chrono::seconds timeout)
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline)
    {
        if (!std::filesystem::exists(path))
        {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return !std::filesystem::exists(path);
}

// A plain creat()/ofstream can't put a file on bpffs -- only bpf_obj_pin()
// can, and bpffs' rename() behaves differently for a pinned object than for
// an ordinary file (see relocateDirectoryEntries), so tests that exercise
// "a populated pin directory" need a real pinned map, not a stand-in file.
static void pinFakeMap(const std::filesystem::path& dir, const std::string& name)
{
    std::filesystem::create_directories(dir);
    int fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, name.c_str(), 4, 4, 1, nullptr);
    ASSERT_GE(fd, 0) << "bpf_map_create failed, errno=" << errno;
    ASSERT_EQ(bpf_obj_pin(fd, (dir / name).c_str()), 0) << "bpf_obj_pin failed, errno=" << errno;
    close(fd);
}



TEST_F(SystemSetupTest, start_owlsm_dir_exists)
{
    std::filesystem::create_directories(owlsm::globals::SYS_FS_BPF_OWLSM_PATH);
    ASSERT_TRUE(SystemSetupTest::start());
}

TEST_F(SystemSetupTest, start_owlsm_dir_does_not_exist)
{
    std::error_code ec;
    std::filesystem::remove(owlsm::globals::SYS_FS_BPF_OWLSM_PATH, ec);
    ASSERT_FALSE(std::filesystem::exists(owlsm::globals::SYS_FS_BPF_OWLSM_PATH));
    ASSERT_TRUE(SystemSetupTest::start());
}

TEST_F(SystemSetupTest, isBpfFsAvailable_true)
{
    ASSERT_TRUE(SystemSetupTest::isBpfFsAvailable());
}

TEST_F(SystemSetupTest, cleanupOwlsmDirectory_owlsm_dir_exists)
{
    std::filesystem::create_directories(owlsm::globals::SYS_FS_BPF_OWLSM_PATH);
    ASSERT_TRUE(std::filesystem::exists(owlsm::globals::SYS_FS_BPF_OWLSM_PATH));
    ASSERT_TRUE(SystemSetupTest::cleanupOwlsmDirectory());
    ASSERT_FALSE(std::filesystem::exists(owlsm::globals::SYS_FS_BPF_OWLSM_PATH));
}

TEST_F(SystemSetupTest, cleanupOwlsmDirectory_owlsm_dir_does_not_exist)
{
    std::error_code ec;
    std::filesystem::remove_all(owlsm::globals::SYS_FS_BPF_OWLSM_PATH, ec);
    ASSERT_FALSE(std::filesystem::exists(owlsm::globals::SYS_FS_BPF_OWLSM_PATH));
    ASSERT_TRUE(SystemSetupTest::cleanupOwlsmDirectory());
}

TEST_F(SystemSetupTest, cleanupOwlsmDirectory_populated_dir_does_not_block_and_is_removed_eventually)
{
    const std::filesystem::path owlsm_path(owlsm::globals::SYS_FS_BPF_OWLSM_PATH);
    for (int i = 0; i < 20; ++i)
    {
        pinFakeMap(owlsm_path / "nested", "pinned_map_" + std::to_string(i));
    }

    const auto start_time = std::chrono::steady_clock::now();
    ASSERT_TRUE(SystemSetupTest::cleanupOwlsmDirectory());
    const auto elapsed = std::chrono::steady_clock::now() - start_time;

    // The call itself must not wait on the (potentially slow) removal of
    // what was pinned inside -- only on the fast rename that relocates it.
    ASSERT_LT(elapsed, std::chrono::seconds(1));
    ASSERT_FALSE(std::filesystem::exists(owlsm_path));

    const std::filesystem::path relocated_path = owlsm_path.string() + "_stale_" + std::to_string(getpid());
    ASSERT_TRUE(waitUntilGone(relocated_path, std::chrono::seconds(10)));
}

TEST_F(SystemSetupTest, cleanupOwlsmDirectory_removes_relocated_and_abandoned_stale_dirs_in_background)
{
    const std::filesystem::path owlsm_path(owlsm::globals::SYS_FS_BPF_OWLSM_PATH);
    pinFakeMap(owlsm_path, "pinned_map");

    // Simulate a leftover from an earlier run whose own background removal
    // never finished (e.g. that process was itself killed mid-cleanup).
    const std::filesystem::path abandoned_path = owlsm_path.string() + "_stale_999999";
    pinFakeMap(abandoned_path, "pinned_map");

    ASSERT_TRUE(SystemSetupTest::cleanupOwlsmDirectory());
    ASSERT_FALSE(std::filesystem::exists(owlsm_path));

    const bool all_removed = waitUntilGone(abandoned_path, std::chrono::seconds(10))
        && [&owlsm_path]()
    {
        for (int i = 0; i < 500; ++i)
        {
            bool any_stale_left = false;
            std::error_code ec;
            for (const auto& entry : std::filesystem::directory_iterator(owlsm::globals::SYS_FS_BPF_PATH, ec))
            {
                if (entry.path().filename().string().starts_with(owlsm_path.filename().string() + "_stale_"))
                {
                    any_stale_left = true;
                }
            }
            if (!any_stale_left)
            {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        return false;
    }();

    ASSERT_TRUE(all_removed);
}
