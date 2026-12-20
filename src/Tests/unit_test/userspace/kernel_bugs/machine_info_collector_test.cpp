#include <gtest/gtest.h>

#include "kernel_bugs/machine_info_collector.hpp"

namespace owlsm::kernel_bugs
{

class MachineInfoCollectorTest : public ::testing::Test
{
public:
    static MachineInfo parse(const std::string& proc_version, const std::string& proc_version_signature, Arch arch)
    {
        return MachineInfoCollector::parse(proc_version, proc_version_signature, arch);
    }
};

TEST_F(MachineInfoCollectorTest, collect_returns_a_known_compile_time_arch)
{
    const auto info = MachineInfoCollector::collect();
    EXPECT_NE(info.arch, Arch::UNKNOWN);
}

TEST_F(MachineInfoCollectorTest, ubuntu_generic_kernel)
{
    const auto info = parse("", "Ubuntu 6.8.0-40.40-generic 6.8.12", Arch::X86_64);
    EXPECT_EQ(info.arch, Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::UBUNTU);
    EXPECT_EQ(info.kernel_version, "6.8.0-40.40");
    EXPECT_EQ(info.stream, "6.8-generic");
}

TEST_F(MachineInfoCollectorTest, ubuntu_hwe_kernel)
{
    const auto info = parse("", "Ubuntu 6.8.0-40.40~22.04.1-generic 6.8.12", Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::UBUNTU);
    EXPECT_EQ(info.kernel_version, "6.8.0-40.40~22.04.1");
    EXPECT_EQ(info.stream, "6.8-generic~22.04");
}

TEST_F(MachineInfoCollectorTest, ubuntu_aws_flavor_kernel)
{
    const auto info = parse("", "Ubuntu 6.11.0-1012.12-aws 6.11.0", Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::UBUNTU);
    EXPECT_EQ(info.kernel_version, "6.11.0-1012.12");
    EXPECT_EQ(info.stream, "6.11-aws");
}

TEST_F(MachineInfoCollectorTest, linux_mint_reports_as_ubuntu)
{
    // Linux Mint ships unmodified Ubuntu kernel packages, so /proc/version_signature is Ubuntu-branded too.
    const auto info = parse("", "Ubuntu 6.8.0-40.40-generic 6.8.12", Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::UBUNTU);
    EXPECT_EQ(info.stream, "6.8-generic");
}

TEST_F(MachineInfoCollectorTest, debian_plain_kernel)
{
    const auto proc_version =
        "Linux version 6.1.0-18-amd64 (debian-kernel@lists.debian.org) "
        "(gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40) "
        "#1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1 (2024-02-01)";
    const auto info = parse(proc_version, "", Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::DEBIAN);
    EXPECT_EQ(info.kernel_version, "6.1.76-1");
    EXPECT_EQ(info.stream, "6.1");
}

TEST_F(MachineInfoCollectorTest, debian_backport_kernel)
{
    const auto proc_version =
        "Linux version 6.1.0-18-amd64 (debian-kernel@lists.debian.org) "
        "(gcc-12 (Debian 12.2.0-14) 12.2.0) #1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1~bpo11+1 (2024-02-01)";
    const auto info = parse(proc_version, "", Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::DEBIAN);
    EXPECT_EQ(info.kernel_version, "6.1.76-1~bpo11+1");
    EXPECT_EQ(info.stream, "6.1~bpo11");
}

TEST_F(MachineInfoCollectorTest, debian_security_kernel)
{
    const auto proc_version =
        "Linux version 6.1.0-18-amd64 (debian-kernel@lists.debian.org) "
        "(gcc-12 (Debian 12.2.0-14) 12.2.0) #1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1~deb11u1 (2024-02-01)";
    const auto info = parse(proc_version, "", Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::DEBIAN);
    EXPECT_EQ(info.kernel_version, "6.1.76-1~deb11u1");
    EXPECT_EQ(info.stream, "6.1~deb11");
}

TEST_F(MachineInfoCollectorTest, lmde_reports_as_debian)
{
    // LMDE (Linux Mint Debian Edition) runs unmodified Debian kernel packages.
    const auto proc_version =
        "Linux version 6.1.0-18-amd64 (debian-kernel@lists.debian.org) "
        "(gcc-12 (Debian 12.2.0-14) 12.2.0) #1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1 (2024-02-01)";
    const auto info = parse(proc_version, "", Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::DEBIAN);
    EXPECT_EQ(info.stream, "6.1");
}

TEST_F(MachineInfoCollectorTest, rocky_kernel)
{
    const auto proc_version =
        "Linux version 5.14.0-427.13.1.el9_4.x86_64 (mockbuild@iad1-prod-build001.bld.resf.org) "
        "(gcc (GCC) 11.4.1 20231218, GNU ld version 2.35.2-43.el9) #1 SMP PREEMPT_DYNAMIC Thu Mar 7 15:05:28 UTC 2024";
    const auto info = parse(proc_version, "", Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::ROCKY);
    EXPECT_EQ(info.kernel_version, "5.14.0-427.13.1.el9_4");
    EXPECT_EQ(info.stream, "el9");
}

TEST_F(MachineInfoCollectorTest, alma_kernel)
{
    const auto proc_version =
        "Linux version 5.14.0-427.13.1.el9_4.x86_64 (mockbuild@koji-build-vm.almalinux.org) "
        "(gcc (GCC) 11.4.1 20231218) #1 SMP PREEMPT_DYNAMIC Thu Mar 7 15:05:28 UTC 2024";
    const auto info = parse(proc_version, "", Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::ALMA);
    EXPECT_EQ(info.stream, "el9");
}

TEST_F(MachineInfoCollectorTest, centos_stream_kernel)
{
    const auto proc_version =
        "Linux version 5.14.0-503.14.1.el9.x86_64 (mockbuild@x64-02.stream.centos.org) "
        "(gcc (GCC) 11.4.1 20231218) #1 SMP PREEMPT_DYNAMIC Thu Dec 5 00:00:00 UTC 2024";
    const auto info = parse(proc_version, "", Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::CENTOS);
    EXPECT_EQ(info.stream, "el9");
}

TEST_F(MachineInfoCollectorTest, oracle_rhck_kernel)
{
    const auto proc_version =
        "Linux version 5.14.0-427.13.1.el9_4.x86_64 (mockbuild@ca-build56.us.oracle.com) "
        "(gcc (GCC) 11.4.1 20231218) #1 SMP PREEMPT_DYNAMIC Thu Mar 7 15:05:28 UTC 2024";
    const auto info = parse(proc_version, "", Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::ORACLE);
    EXPECT_EQ(info.stream, "el9");
}

TEST_F(MachineInfoCollectorTest, rhel_itself_is_unknown)
{
    const auto proc_version =
        "Linux version 5.14.0-427.13.1.el9_4.x86_64 (mockbuild@x86-vm-09.build.eng.bos.redhat.com) "
        "(gcc (GCC) 11.4.1 20231218) #1 SMP PREEMPT_DYNAMIC Thu Mar 7 15:05:28 UTC 2024";
    const auto info = parse(proc_version, "", Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::UNKNOWN);
}

TEST_F(MachineInfoCollectorTest, oracle_uek_el9_on_uek7_series)
{
    const auto proc_version =
        "Linux version 5.15.0-209.154.6.el9uek.x86_64 (mockbuild@ca-build54.us.oracle.com) "
        "(gcc (GCC) 11.4.1 20231218) #2 SMP Tue Oct 15 00:00:00 PDT 2024";
    const auto info = parse(proc_version, "", Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::ORACLE);
    EXPECT_EQ(info.kernel_version, "5.15.0-209.154.6.el9uek");
    EXPECT_EQ(info.stream, "el9-uek7");
}

TEST_F(MachineInfoCollectorTest, oracle_uek_el9_on_uek8_series)
{
    const auto proc_version =
        "Linux version 6.12.0-0.20.20.el9uek.x86_64 (mockbuild@ca-build54.us.oracle.com) "
        "(gcc (GCC) 11.4.1 20231218) #2 SMP Tue Oct 15 00:00:00 PDT 2024";
    const auto info = parse(proc_version, "", Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::ORACLE);
    EXPECT_EQ(info.stream, "el9-uek8");
}

TEST_F(MachineInfoCollectorTest, oracle_uek_el8_only_has_uek7)
{
    const auto proc_version =
        "Linux version 5.15.0-209.154.6.el8uek.x86_64 (mockbuild@ca-build54.us.oracle.com) "
        "(gcc (GCC) 11.4.1 20231218) #2 SMP Tue Oct 15 00:00:00 PDT 2024";
    const auto info = parse(proc_version, "", Arch::X86_64);
    EXPECT_EQ(info.stream, "el8-uek7");
}

TEST_F(MachineInfoCollectorTest, oracle_uek_el10_only_has_uek8)
{
    const auto proc_version =
        "Linux version 6.12.0-0.20.20.el10uek.x86_64 (mockbuild@ca-build54.us.oracle.com) "
        "(gcc (GCC) 11.4.1 20231218) #2 SMP Tue Oct 15 00:00:00 PDT 2024";
    const auto info = parse(proc_version, "", Arch::X86_64);
    EXPECT_EQ(info.stream, "el10-uek8");
}

TEST_F(MachineInfoCollectorTest, amazon_linux_2023_kernel)
{
    const auto proc_version =
        "Linux version 6.12.8-1.23.amzn2023.x86_64 (mockbuild@ip-10-0-0-1) "
        "(gcc (GCC) 11.4.1 20231218) #1 SMP Tue Oct 15 00:00:00 UTC 2024";
    const auto info = parse(proc_version, "", Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::AMAZON);
    EXPECT_EQ(info.kernel_version, "6.12.8-1.23.amzn2023");
    EXPECT_EQ(info.stream, "amzn2023-6.12");
}

TEST_F(MachineInfoCollectorTest, fedora_kernel)
{
    const auto proc_version =
        "Linux version 6.12.9-100.fc41.x86_64 (mockbuild@buildvm-x86-01.iad2.fedoraproject.org) "
        "(gcc (GCC) 14.2.1) #1 SMP PREEMPT_DYNAMIC Tue Dec 3 00:00:00 UTC 2024";
    const auto info = parse(proc_version, "", Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::FEDORA);
    EXPECT_EQ(info.kernel_version, "6.12.9");
    EXPECT_EQ(info.stream, "6.12");
}

TEST_F(MachineInfoCollectorTest, alpine_lts_kernel)
{
    const auto info = parse("Linux version 6.12.13-0-lts (buildozer@build-3-22-x86_64) (gcc (Alpine 13.2.1) 13.2.1) #1-Alpine SMP PREEMPT_DYNAMIC", "", Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::ALPINE);
    EXPECT_EQ(info.kernel_version, "6.12.13-r0");
    EXPECT_EQ(info.stream, "6.12-lts");
}

TEST_F(MachineInfoCollectorTest, alpine_virt_kernel)
{
    const auto info = parse("Linux version 6.12.51-0-virt (buildozer@build-3-22-x86_64) (gcc (Alpine 13.2.1) 13.2.1) #1-Alpine SMP PREEMPT_DYNAMIC", "", Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::ALPINE);
    EXPECT_EQ(info.kernel_version, "6.12.51-r0");
    EXPECT_EQ(info.stream, "6.12-virt");
}

TEST_F(MachineInfoCollectorTest, suse_family_kernel_is_ambiguous_and_reported_unknown)
{
    // SLES and openSUSE Leap share identical kernel binaries, so this shape is deliberately classified
    // as UNKNOWN rather than guessed (see machine_info_collector.cpp, tryParseSuseFamily).
    const auto proc_version =
        "Linux version 6.4.0-150600.23.14-default (geeko@buildhost) "
        "(gcc (SUSE Linux) 7.5.0) #1 SMP PREEMPT_DYNAMIC Thu Jun 6 00:00:00 UTC 2024";
    const auto info = parse(proc_version, "", Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::UNKNOWN);
    EXPECT_EQ(info.kernel_version, "6.4.0-150600.23.14");
    EXPECT_EQ(info.stream, "150600-default");
}

TEST_F(MachineInfoCollectorTest, suse_micro_kernel_is_ambiguous_and_reported_unknown)
{
    const auto proc_version =
        "Linux version 6.4.0-micro6.0.5-default (geeko@buildhost) "
        "(gcc (SUSE Linux) 7.5.0) #1 SMP PREEMPT_DYNAMIC Thu Jun 6 00:00:00 UTC 2024";
    const auto info = parse(proc_version, "", Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::UNKNOWN);
    EXPECT_EQ(info.stream, "micro6.0-default");
}

TEST_F(MachineInfoCollectorTest, custom_kernel_is_unknown)
{
    const auto proc_version =
        "Linux version 6.9.0-mycustomkernel (me@myhost) (gcc (GCC) 13.2.0) #1 SMP PREEMPT Mon Jan 1 00:00:00 UTC 2024";
    const auto info = parse(proc_version, "", Arch::X86_64);
    EXPECT_EQ(info.distro, Distro::UNKNOWN);
    EXPECT_EQ(info.kernel_version, "6.9.0-mycustomkernel");
}

TEST_F(MachineInfoCollectorTest, empty_proc_version_is_unknown)
{
    const auto info = parse("", "", Arch::AARCH64);
    EXPECT_EQ(info.distro, Distro::UNKNOWN);
    EXPECT_EQ(info.arch, Arch::AARCH64);
}

}
