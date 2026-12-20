#pragma once

#include <array>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace owlsm::kernel_bugs
{

enum class BugStatus
{
    NOT_AFFECTED,
    AFFECTED,
    UNKNOWN
};

enum class Arch
{
    X86_64,
    AARCH64,
    UNKNOWN
};

enum class Distro
{
    ALMA,
    ALPINE,
    AMAZON,
    CENTOS,
    DEBIAN,
    FEDORA,
    OPENSUSE,
    ORACLE,
    ROCKY,
    SLES,
    UBUNTU,
    UNKNOWN
};

struct MachineInfo
{
    Arch arch = Arch::UNKNOWN;
    Distro distro = Distro::UNKNOWN;
    std::string stream;
    std::string kernel_version;
};

struct BugMetadata
{
    std::string title;
    std::string ref_url;
    std::vector<Arch> arches;
};

struct BugRange
{
    std::string bug;
    std::string introduced;
    std::optional<std::string> fixed;
};

// In-memory form of the bundled buggy_kernels.json database.
// bugs: bug id (e.g. "CVE-2025-21728") -> its metadata (title, ref url, affected arches).
// distros: distro -> stream name (e.g. "el9") -> the ordered list of buggy kernel version ranges
// known for that stream, each tied to the bug id it affects via BugRange::bug.
struct BuggyKernels
{
    int schema_version = 0;
    std::string generated_at;
    std::map<std::string, BugMetadata> bugs;
    std::map<Distro, std::map<std::string, std::vector<BugRange>>> distros;
};

struct KernelBug
{
    std::string title;
    std::string ref_url;
    BugStatus status = BugStatus::UNKNOWN;

    bool isNotAffected() const { return status == BugStatus::NOT_AFFECTED; }
    bool isAffected() const { return status == BugStatus::AFFECTED; }
};

struct KernelBugs
{
    MachineInfo machine_info;
    KernelBug cve_2025_21728;
    KernelBug cve_2026_139332;
    KernelBug kbug_seccomp_uretprobe;

    KernelBug* findById(std::string_view id);
    const KernelBug* findById(std::string_view id) const;
    void forEachBug(const std::function<void(std::string_view id, KernelBug& bug)>& callback);

private:
    struct BugDescriptor
    {
        std::string_view id;
        KernelBug KernelBugs::* member;
    };

    static constexpr std::array<BugDescriptor, 3> DESCRIPTORS = {{
        { "CVE-2025-21728", &KernelBugs::cve_2025_21728 },
        { "CVE-2026-139332", &KernelBugs::cve_2026_139332 },
        { "KBUG-seccomp-uretprobe", &KernelBugs::kbug_seccomp_uretprobe },
    }};
};

inline KernelBug* KernelBugs::findById(std::string_view id)
{
    for (const auto& descriptor : DESCRIPTORS)
    {
        if (descriptor.id == id)
        {
            return &(this->*descriptor.member);
        }
    }
    return nullptr;
}

inline const KernelBug* KernelBugs::findById(std::string_view id) const
{
    return const_cast<KernelBugs*>(this)->findById(id);
}

inline void KernelBugs::forEachBug(const std::function<void(std::string_view id, KernelBug& bug)>& callback)
{
    for (const auto& descriptor : DESCRIPTORS)
    {
        callback(descriptor.id, this->*descriptor.member);
    }
}

}
