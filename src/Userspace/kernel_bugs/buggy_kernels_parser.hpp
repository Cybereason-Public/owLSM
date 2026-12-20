#pragma once

#include "kernel_bugs/kernel_bugs_types.hpp"

#include <nlohmann/json.hpp>

#include <string>
#include <vector>

namespace owlsm::kernel_bugs
{

class BuggyKernelsParser
{
public:
    BuggyKernelsParser() = delete;

    static BuggyKernels parse(const std::string& path, const std::string& schema_str);

private:
    static std::string readFile(const std::string& path);
    static void validateJsonAgainstSchema(const nlohmann::json& instance, const nlohmann::json& schema_json);
    static BuggyKernels parseJsonToBuggyKernels(const nlohmann::json& j);
    static BugMetadata parseBugMetadata(const nlohmann::json& j);
    static std::vector<BugRange> parseBugRanges(const nlohmann::json& j);
    static Arch parseArch(const std::string& arch_str);
    static Distro parseDistroName(const std::string& distro_str);
};

}
