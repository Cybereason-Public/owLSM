#pragma once

#include "kernel_bugs/kernel_bugs_types.hpp"

#include <optional>
#include <string>
#include <string_view>

namespace owlsm::kernel_bugs
{

class MachineInfoCollector
{
public:
    MachineInfoCollector() = delete;

    static MachineInfo collect();

private:
    static MachineInfo parse(const std::string& proc_version, const std::string& proc_version_signature, Arch arch);

    static std::optional<MachineInfo> tryParseUbuntu(const std::string& proc_version_signature, Arch arch);
    static std::string extractRelease(const std::string& proc_version);
    static std::string extractBuildHost(const std::string& proc_version);
    static std::string extractTrailingVersion(const std::string& proc_version);
    static std::optional<MachineInfo> tryParseDebian(const std::string& trailing_version, Arch arch);
    static std::optional<MachineInfo> tryParseOracleUek(const std::string& release, Arch arch);
    static std::optional<MachineInfo> tryParseAmazon(const std::string& release, Arch arch);
    static std::optional<MachineInfo> tryParseFedora(const std::string& release, Arch arch);
    static std::optional<MachineInfo> tryParseAlpine(const std::string& release, Arch arch);
    static std::optional<MachineInfo> tryParseRhelFamily(const std::string& release, const std::string& build_host, Arch arch);
    static std::optional<MachineInfo> tryParseSuseFamily(const std::string& release, Arch arch);
    static std::string stripArchSuffix(std::string_view release);

    static std::string readProcFile(const std::string& path);

    friend class MachineInfoCollectorTest;
};

}
