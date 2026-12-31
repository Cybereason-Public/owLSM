#include <gtest/gtest.h>

#include "kernel_bugs/version_comparator.hpp"

namespace owlsm::kernel_bugs
{

TEST(VersionComparatorTest, dpkg_tilde_and_ubuntu_hwe_ordering)
{
    EXPECT_LT(VersionComparator::compare(Distro::DEBIAN, "6.12.115-2~deb12u1", "6.12.115-2"), 0);
    EXPECT_LT(VersionComparator::compare(Distro::DEBIAN, "6.12.12-1~bpo12+1", "6.12.12-1~deb12u1"), 0);
    EXPECT_LT(VersionComparator::compare(Distro::UBUNTU, "6.8.0-64.67~22.04.1", "6.8.0-64.67"), 0);
    EXPECT_LT(VersionComparator::compare(Distro::UBUNTU, "6.17.0-41.41~24.04.1", "6.17.0-42.42"), 0);
    EXPECT_LT(VersionComparator::compare(Distro::UBUNTU, "6.8.0-9.9", "6.8.0-10.10"), 0);
    EXPECT_EQ(VersionComparator::compare(Distro::UBUNTU, "6.8.0-138.138", "6.8.0-138.138"), 0);
}

TEST(VersionComparatorTest, dpkg_debian_backport_vs_security_ordering)
{
    EXPECT_LT(VersionComparator::compare(Distro::DEBIAN, "6.1.112-1~bpo12+1", "6.1.112-1~deb12u1"), 0);
    EXPECT_GT(VersionComparator::compare(Distro::DEBIAN, "6.1.112-1~deb12u1", "6.1.90-1"), 0);
}

TEST(VersionComparatorTest, rpm_evr_rocky_and_amazon_ordering)
{
    EXPECT_LT(VersionComparator::compare(Distro::ALMA, "5.14.0-70.13.1.el9_0", "5.14.0-611.5.1.el9_7"), 0);
    EXPECT_LT(VersionComparator::compare(Distro::ALMA, "5.14.0-611.5.1.el9_7", "5.14.0-611.16.1.el9_7"), 0);
    EXPECT_LT(VersionComparator::compare(Distro::ROCKY, "6.12.0-55.11.1.el10_0", "6.12.0-211.50.1.el10_2"), 0);
    EXPECT_LT(VersionComparator::compare(Distro::AMAZON, "6.1.10-15.42.amzn2023", "6.1.129-138.220.amzn2023"), 0);
    EXPECT_LT(VersionComparator::compare(Distro::AMAZON, "6.12.8-1.23.amzn2023", "6.12.20-23.97.amzn2023"), 0);
    EXPECT_GT(VersionComparator::compare(Distro::ORACLE, "1:5.14.0-1.el9", "0:6.12.0-1.el10"), 0);
    EXPECT_LT(VersionComparator::compare(Distro::ORACLE, "6.12.0-1~rc1.el10", "6.12.0-1.el10"), 0);
}

TEST(VersionComparatorTest, rpm_evr_oracle_uek_five_segment_release)
{
    EXPECT_LT(VersionComparator::compare(Distro::ORACLE, "5.15.0-105.125.6.2.1.el8uek", "5.15.0-105.125.6.2.2.el8uek"), 0);
    EXPECT_EQ(VersionComparator::compare(Distro::ORACLE, "5.15.0-105.125.6.2.1.el8uek", "5.15.0-105.125.6.2.1.el8uek"), 0);
}

TEST(VersionComparatorTest, rpm_evr_fedora_plain_semver)
{
    EXPECT_LT(VersionComparator::compare(Distro::FEDORA, "6.12.9-200.fc41", "6.12.10-200.fc41"), 0);
    EXPECT_GT(VersionComparator::compare(Distro::FEDORA, "6.12.10-200.fc41", "6.12.9-200.fc41"), 0);
}

TEST(VersionComparatorTest, rpm_evr_alpine_release_numbers)
{
    EXPECT_LT(VersionComparator::compare(Distro::ALPINE, "6.12.10-r0", "6.12.10-r1"), 0);
    EXPECT_LT(VersionComparator::compare(Distro::ALPINE, "6.12.10-r9", "6.12.10-r10"), 0);
    EXPECT_EQ(VersionComparator::compare(Distro::ALPINE, "6.12.15-r0", "6.12.15-r0"), 0);
}

TEST(VersionComparatorTest, compare_throws_for_unsupported_distro)
{
    EXPECT_THROW(VersionComparator::compare(Distro::UNKNOWN, "1.0", "1.0"), std::invalid_argument);
}

}
