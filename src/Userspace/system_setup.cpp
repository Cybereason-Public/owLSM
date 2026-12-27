
#include <filesystem>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <sys/statfs.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/resource.h>

#include "system_setup.hpp"
#include "globals/global_strings.hpp"
#include "globals/global_objects.hpp"
#include "logger.hpp"
#include "thread_name.hpp"

#ifndef BPF_FS_MAGIC
#define BPF_FS_MAGIC 0xcafe4a11
#endif

namespace owlsm
{

// Suffix marking a directory as a relocated-but-not-yet-removed owLSM pin
// directory (see SystemSetup::relocateStaleOwlsmDirectory). bpffs refuses
// to create any entry whose name contains a literal '.' (confirmed
// empirically: EPERM, regardless of position in the name), so this must
// stay dot-free.
constexpr const char* OWLSM_STALE_DIR_SUFFIX = "_stale_";

bool SystemSetup::start()
{
    if (globals::g_config.userspace.set_limits)
    {
        liftResourceLimits();
    }
    if(!isBpfFsAvailable() && !tryCreateBpfFsDirectory())
    {
        return false;
    }
    return cleanupOwlsmDirectory();
}

bool SystemSetup::isBpfFsAvailable()
{
    struct statfs s = {0};
    if (statfs(globals::SYS_FS_BPF_PATH, &s) < 0)
    {
        LOG_ERROR("Failed to statfs " << globals::SYS_FS_BPF_PATH << ": " << " errno: " << errno);
        return false;
    }
    if (s.f_type != BPF_FS_MAGIC)
    {
        LOG_INFO(globals::SYS_FS_BPF_PATH << " is not a BPF filesystem.");
        return false;
    }
    
    if (!std::filesystem::is_directory(globals::SYS_FS_BPF_PATH)) 
    {
        LOG_INFO(globals::SYS_FS_BPF_PATH << " exists but is not a directory.");
        return false;
    }

    return true;
}

bool SystemSetup::tryCreateBpfFsDirectory()
{
    std::error_code ec;
    if(std::filesystem::exists(globals::SYS_FS_BPF_PATH, ec))
    {
        std::filesystem::remove_all(globals::SYS_FS_BPF_PATH, ec);
        if(ec)
        {
            LOG_ERROR("Failed to remove " << globals::SYS_FS_BPF_PATH << ": " << ec.message());
            return false;
        }
    }
    std::filesystem::create_directories(globals::SYS_FS_BPF_PATH, ec);
    if(ec)
    {
        LOG_ERROR("Failed to create " << globals::SYS_FS_BPF_PATH << ": " << ec.message());
        return false;
    }
    if (mount(globals::SYS_FS_BPF_PATH, globals::SYS_FS_BPF_PATH, "bpf", 0, NULL) < 0)
    {
        LOG_ERROR("Failed to mount " << globals::SYS_FS_BPF_PATH << ". errno: " << errno);
        return false;
    }
    return true;
}

bool SystemSetup::cleanupOwlsmDirectory(bool on_exit)
{
    std::error_code ec;
    if (!std::filesystem::exists(globals::SYS_FS_BPF_OWLSM_PATH, ec))
    {
        return true;
    }
    if (!on_exit)
    {
        LOG_WARN("Already exists: '" << globals::SYS_FS_BPF_OWLSM_PATH << "'. Likely we didn't exit gracefully last time.");
    }
    return relocateStaleOwlsmDirectory();
}

bool SystemSetup::relocateStaleOwlsmDirectory()
{
    // A stale directory can hold many pinned BPF maps left behind by a
    // process that never got to detach/unpin them (e.g. SIGKILL, OOM-kill:
    // our probes' links are never pinned, only maps are -- see
    // ProbeManager's pin_root_path -- so nothing is still attached at this
    // point, but removing many pinned maps still means the kernel tears
    // each one down, which can cost real time). remove_all() on that
    // directory is synchronous and would block our own startup on that
    // teardown.
    //
    // bpffs will not rename() a directory that itself holds pinned content
    // (fails with EPERM, confirmed empirically -- it's not merely slow),
    // but it will rename an individual pinned file, or an empty directory,
    // with no such restriction and no teardown cost (pinning survives the
    // move; nothing is unlinked). So relocate every entry one at a time
    // into a fresh sibling directory instead of renaming the directory as a
    // whole, then remove the original, now-empty, directory -- all of that
    // is fast -- and leave the real (potentially slow) destruction of what
    // was moved to a background thread, so it never delays startup.
    const std::string stale_path = std::string(globals::SYS_FS_BPF_OWLSM_PATH)
        + OWLSM_STALE_DIR_SUFFIX + std::to_string(getpid());

    if (!relocateDirectoryEntries(globals::SYS_FS_BPF_OWLSM_PATH, stale_path))
    {
        return false;
    }

    std::thread(removeStaleDirectoriesInBackground, stale_path).detach();
    return true;
}

bool SystemSetup::relocateDirectoryEntries(const std::string& source_dir, const std::string& dest_dir)
{
    std::error_code ec;
    std::filesystem::create_directories(dest_dir, ec);
    if (ec)
    {
        LOG_ERROR("Failed to create '" << dest_dir << "': " << ec.message());
        return false;
    }

    std::filesystem::directory_iterator dir_iter(source_dir, ec);
    if (ec)
    {
        LOG_ERROR("Failed to iterate '" << source_dir << "': " << ec.message());
        return false;
    }
    for (const auto& entry : dir_iter)
    {
        const std::string dest_entry = dest_dir + "/" + entry.path().filename().string();

        std::error_code rename_ec;
        std::filesystem::rename(entry.path(), dest_entry, rename_ec);
        if (!rename_ec)
        {
            continue;
        }
        if (!entry.is_directory() || !relocateDirectoryEntries(entry.path().string(), dest_entry))
        {
            LOG_ERROR("Failed to relocate '" << entry.path() << "': " << rename_ec.message());
            return false;
        }
    }

    std::filesystem::remove(source_dir, ec);
    if (ec)
    {
        LOG_ERROR("Failed to remove emptied '" << source_dir << "': " << ec.message());
        return false;
    }
    return true;
}

void SystemSetup::removeStaleDirectoriesInBackground(std::string just_relocated_path)
{
    ThreadName::setCurrent("owlsm-bpf-gc");

    std::error_code ec;
    std::filesystem::remove_all(just_relocated_path, ec);
    if (ec)
    {
        LOG_ERROR("Failed to remove stale directory '" << just_relocated_path << "': " << ec.message());
    }

    // Also sweep for any other relocated directory whose own background
    // removal never finished (e.g. that run was itself killed mid-cleanup),
    // so garbage can't accumulate across repeated crash/restart cycles.
    std::error_code iter_ec;
    std::filesystem::directory_iterator dir_iter(globals::SYS_FS_BPF_PATH, iter_ec);
    if (iter_ec)
    {
        return;
    }
    const std::string owlsm_dir_name = std::filesystem::path(globals::SYS_FS_BPF_OWLSM_PATH).filename().string();
    const std::string stale_prefix = owlsm_dir_name + OWLSM_STALE_DIR_SUFFIX;
    for (const auto& entry : dir_iter)
    {
        if (entry.path() == just_relocated_path || !entry.path().filename().string().starts_with(stale_prefix))
        {
            continue;
        }
        std::error_code remove_ec;
        std::filesystem::remove_all(entry.path(), remove_ec);
        if (remove_ec)
        {
            LOG_ERROR("Failed to remove abandoned stale directory '" << entry.path() << "': " << remove_ec.message());
        }
    }
}

void SystemSetup::liftResourceLimits()
{
    struct rlimit rl;
    rl.rlim_cur = RLIM_INFINITY;
    rl.rlim_max = RLIM_INFINITY;

    if (setrlimit(RLIMIT_MEMLOCK, &rl) != 0)
    {
        LOG_ERROR("Failed to set RLIMIT_MEMLOCK to unlimited. errno: " << errno);
    }
    if (setrlimit(RLIMIT_CORE, &rl) != 0)
    {
        LOG_ERROR("Failed to set RLIMIT_CORE to unlimited. errno: " << errno);
    }
}

}