#pragma once

#include "kernel_bugs/kernel_bugs_types.hpp"

#include <optional>
#include <string_view>

namespace owlsm::kernel_bugs
{

class VersionComparator
{
public:
    VersionComparator() = delete;

    static int compare(Distro distro, std::string_view a, std::string_view b);

private:
    struct EvrParts
    {
        int epoch = 0;
        std::string_view upstream;
        std::string_view release;
    };

    static int compareDpkgVer(std::string_view a, std::string_view b);
    static int compareRpmEvr(std::string_view a, std::string_view b);
    static EvrParts splitEvr(std::string_view version);
    static int dpkgVercmpPart(std::string_view a, std::string_view b);
    static int dpkgCharOrder(std::optional<char> ch);
    static int rpmVercmpPart(std::string_view a, std::string_view b);
    static unsigned long long parseDigits(std::string_view digits);
};

}
