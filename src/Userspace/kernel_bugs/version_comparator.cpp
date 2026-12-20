#include "kernel_bugs/version_comparator.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <stdexcept>

namespace owlsm::kernel_bugs
{
    int VersionComparator::compare(Distro distro, std::string_view a, std::string_view b)
    {
        switch (distro)
        {
            case Distro::UBUNTU:
            case Distro::DEBIAN:
                return compareDpkgVer(a, b);
            case Distro::ALMA:
            case Distro::ALPINE:
            case Distro::AMAZON:
            case Distro::CENTOS:
            case Distro::FEDORA:
            case Distro::OPENSUSE:
            case Distro::ORACLE:
            case Distro::ROCKY:
            case Distro::SLES:
                return compareRpmEvr(a, b);
            case Distro::UNKNOWN:
                break;
        }
        throw std::invalid_argument("VersionComparator::compare: unsupported distro");
    }

    int VersionComparator::compareDpkgVer(std::string_view a, std::string_view b)
    {
        const auto evr_a = splitEvr(a);
        const auto evr_b = splitEvr(b);
        if (evr_a.epoch != evr_b.epoch)
        {
            return evr_a.epoch < evr_b.epoch ? -1 : 1;
        }

        const auto upstream_cmp = dpkgVercmpPart(evr_a.upstream, evr_b.upstream);
        if (upstream_cmp != 0)
        {
            return upstream_cmp;
        }
        return dpkgVercmpPart(evr_a.release, evr_b.release);
    }

    int VersionComparator::compareRpmEvr(std::string_view a, std::string_view b)
    {
        const auto evr_a = splitEvr(a);
        const auto evr_b = splitEvr(b);
        if (evr_a.epoch != evr_b.epoch)
        {
            return evr_a.epoch < evr_b.epoch ? -1 : 1;
        }

        const auto upstream_cmp = rpmVercmpPart(evr_a.upstream, evr_b.upstream);
        if (upstream_cmp != 0)
        {
            return upstream_cmp;
        }
        return rpmVercmpPart(evr_a.release, evr_b.release);
    }

    VersionComparator::EvrParts VersionComparator::splitEvr(std::string_view version)
    {
        const auto start = version.find_first_not_of(" \t\r\n");
        auto ver = (start == std::string_view::npos) ? std::string_view{} : version.substr(start);
        const auto end = ver.find_last_not_of(" \t\r\n");
        if (end != std::string_view::npos)
        {
            ver = ver.substr(0, end + 1);
        }

        EvrParts result;
        if (const auto colon_pos = ver.find(':'); colon_pos != std::string_view::npos)
        {
            const auto epoch_str = ver.substr(0, colon_pos);
            const bool all_digits = !epoch_str.empty() &&
                std::all_of(epoch_str.begin(), epoch_str.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)); });
            if (all_digits)
            {
                result.epoch = static_cast<int>(parseDigits(epoch_str));
                ver = ver.substr(colon_pos + 1);
            }
        }

        if (const auto dash_pos = ver.rfind('-'); dash_pos != std::string_view::npos)
        {
            result.upstream = ver.substr(0, dash_pos);
            result.release = ver.substr(dash_pos + 1);
        }
        else
        {
            result.upstream = ver;
            result.release = std::string_view{};
        }
        return result;
    }

    int VersionComparator::dpkgVercmpPart(std::string_view a, std::string_view b)
    {
        std::size_t i = 0;
        std::size_t j = 0;
        const std::size_t len_a = a.size();
        const std::size_t len_b = b.size();

        while (i < len_a || j < len_b)
        {
            while ((i < len_a && !std::isdigit(static_cast<unsigned char>(a[i]))) ||
                   (j < len_b && !std::isdigit(static_cast<unsigned char>(b[j]))))
            {
                const bool a_is_char = i < len_a && !std::isdigit(static_cast<unsigned char>(a[i]));
                const bool b_is_char = j < len_b && !std::isdigit(static_cast<unsigned char>(b[j]));
                const std::optional<char> ca = a_is_char ? std::optional<char>(a[i]) : std::nullopt;
                const std::optional<char> cb = b_is_char ? std::optional<char>(b[j]) : std::nullopt;

                const auto order_a = dpkgCharOrder(ca);
                const auto order_b = dpkgCharOrder(cb);
                if (order_a != order_b)
                {
                    return order_a < order_b ? -1 : 1;
                }
                if (ca) { ++i; }
                if (cb) { ++j; }
            }

            while (i < len_a && a[i] == '0') { ++i; }
            while (j < len_b && b[j] == '0') { ++j; }

            const std::size_t start_i = i;
            const std::size_t start_j = j;
            while (i < len_a && std::isdigit(static_cast<unsigned char>(a[i]))) { ++i; }
            while (j < len_b && std::isdigit(static_cast<unsigned char>(b[j]))) { ++j; }

            const auto num_a = a.substr(start_i, i - start_i);
            const auto num_b = b.substr(start_j, j - start_j);
            if (num_a.size() != num_b.size())
            {
                return num_a.size() < num_b.size() ? -1 : 1;
            }
            if (num_a != num_b)
            {
                return num_a < num_b ? -1 : 1;
            }
        }
        return 0;
    }

    int VersionComparator::dpkgCharOrder(std::optional<char> ch)
    {
        if (!ch)
        {
            return 0;
        }
        if (*ch == '~')
        {
            return -1;
        }
        if (std::isalpha(static_cast<unsigned char>(*ch)))
        {
            return static_cast<unsigned char>(*ch);
        }
        return static_cast<unsigned char>(*ch) + 256;
    }

    int VersionComparator::rpmVercmpPart(std::string_view a, std::string_view b)
    {
        if (a == b)
        {
            return 0;
        }

        std::size_t i = 0;
        std::size_t j = 0;
        const std::size_t len_a = a.size();
        const std::size_t len_b = b.size();
        const auto is_alnum_or_sep = [](char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '~' || c == '^'; };

        while (i < len_a || j < len_b)
        {
            while (i < len_a && !is_alnum_or_sep(a[i])) { ++i; }
            while (j < len_b && !is_alnum_or_sep(b[j])) { ++j; }

            if ((i < len_a && a[i] == '~') || (j < len_b && b[j] == '~'))
            {
                if (!(i < len_a && a[i] == '~')) { return 1; }
                if (!(j < len_b && b[j] == '~')) { return -1; }
                ++i;
                ++j;
                continue;
            }

            if ((i < len_a && a[i] == '^') || (j < len_b && b[j] == '^'))
            {
                if (i >= len_a) { return -1; }
                if (j >= len_b) { return 1; }
                if (a[i] != '^') { return 1; }
                if (b[j] != '^') { return -1; }
                ++i;
                ++j;
                continue;
            }

            if (i >= len_a || j >= len_b)
            {
                break;
            }

            const bool is_num = std::isdigit(static_cast<unsigned char>(a[i]));
            const std::size_t start_i = i;
            const std::size_t start_j = j;
            if (is_num)
            {
                while (i < len_a && std::isdigit(static_cast<unsigned char>(a[i]))) { ++i; }
                while (j < len_b && std::isdigit(static_cast<unsigned char>(b[j]))) { ++j; }
            }
            else
            {
                while (i < len_a && std::isalpha(static_cast<unsigned char>(a[i]))) { ++i; }
                while (j < len_b && std::isalpha(static_cast<unsigned char>(b[j]))) { ++j; }
            }

            const auto seg_a = a.substr(start_i, i - start_i);
            const auto seg_b = b.substr(start_j, j - start_j);
            if (seg_b.empty())
            {
                return is_num ? 1 : -1;
            }

            if (is_num)
            {
                const auto int_a = parseDigits(seg_a);
                const auto int_b = parseDigits(seg_b);
                if (int_a != int_b)
                {
                    return int_a < int_b ? -1 : 1;
                }
            }
            else if (seg_a != seg_b)
            {
                return seg_a < seg_b ? -1 : 1;
            }
        }

        if (i >= len_a && j >= len_b)
        {
            return 0;
        }
        return i >= len_a ? -1 : 1;
    }

    unsigned long long VersionComparator::parseDigits(std::string_view digits)
    {
        unsigned long long value = 0;
        std::from_chars(digits.data(), digits.data() + digits.size(), value);
        return value;
    }
}
