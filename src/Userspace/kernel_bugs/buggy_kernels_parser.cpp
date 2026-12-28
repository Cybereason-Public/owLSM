#include "kernel_bugs/buggy_kernels_parser.hpp"
#include "kernel_bugs/buggy_kernels_schema.inc"

#include <valijson/schema.hpp>
#include <valijson/schema_parser.hpp>
#include <valijson/validator.hpp>
#include <valijson/adapters/nlohmann_json_adapter.hpp>

#include <fstream>
#include <map>
#include <sstream>
#include <stdexcept>

namespace owlsm::kernel_bugs
{
    BuggyKernels BuggyKernelsParser::parse(const std::string& path)
    {
        const auto instance = nlohmann::json::parse(readFile(path));
        const auto schema_json = nlohmann::json::parse(std::string(
            reinterpret_cast<const char*>(g_buggy_kernels_schema_json), g_buggy_kernels_schema_json_len));
        validateJsonAgainstSchema(instance, schema_json);
        return parseJsonToBuggyKernels(instance);
    }

    std::string BuggyKernelsParser::readFile(const std::string& path)
    {
        std::ifstream in(path);
        if (!in)
        {
            throw std::runtime_error("Failed to open buggy kernels database: " + path);
        }
        std::ostringstream ss;
        ss << in.rdbuf();
        return ss.str();
    }

    void BuggyKernelsParser::validateJsonAgainstSchema(const nlohmann::json& instance, const nlohmann::json& schema_json)
    {
        valijson::Schema schema;
        valijson::SchemaParser parser;
        valijson::adapters::NlohmannJsonAdapter schema_adapter(schema_json);
        parser.populateSchema(schema_adapter, schema);
        valijson::Validator validator;
        valijson::adapters::NlohmannJsonAdapter instance_adapter(instance);
        valijson::ValidationResults results;
        if (validator.validate(schema, instance_adapter, &results))
        {
            return;
        }

        std::string msg = "Buggy kernels database schema validation failed:";
        valijson::ValidationResults::Error e;
        while (results.popError(e))
        {
            msg += "\n - " + e.description + " @ " + e.jsonPointer;
        }
        throw std::runtime_error(msg);
    }

    BuggyKernels BuggyKernelsParser::parseJsonToBuggyKernels(const nlohmann::json& j)
    {
        BuggyKernels result;
        result.schema_version = j.at("schema_version").get<int>();
        result.generated_at = j.at("generated_at").get<std::string>();

        for (const auto& [bug_id, bug_json] : j.at("bugs").items())
        {
            result.bugs.emplace(bug_id, parseBugMetadata(bug_json));
        }

        for (const auto& [distro_name, streams_json] : j.at("distros").items())
        {
            auto& streams = result.distros[parseDistroName(distro_name)];
            for (const auto& [stream_name, ranges_json] : streams_json.items())
            {
                streams.emplace(stream_name, parseBugRanges(ranges_json));
            }
        }

        return result;
    }

    BugMetadata BuggyKernelsParser::parseBugMetadata(const nlohmann::json& j)
    {
        BugMetadata metadata;
        metadata.title = j.at("title").get<std::string>();
        metadata.ref_url = j.at("ref_url").get<std::string>();
        for (const auto& arch_json : j.at("arches"))
        {
            metadata.arches.push_back(parseArch(arch_json.get<std::string>()));
        }
        return metadata;
    }

    std::vector<BugRange> BuggyKernelsParser::parseBugRanges(const nlohmann::json& j)
    {
        std::vector<BugRange> ranges;
        ranges.reserve(j.size());
        for (const auto& range_json : j)
        {
            BugRange range;
            range.bug = range_json.at("bug").get<std::string>();
            range.introduced = range_json.at("introduced").get<std::string>();
            if (!range_json.at("fixed").is_null())
            {
                range.fixed = range_json.at("fixed").get<std::string>();
            }
            ranges.push_back(std::move(range));
        }
        return ranges;
    }

    Arch BuggyKernelsParser::parseArch(const std::string& arch_str)
    {
        if (arch_str == "x86_64") { return Arch::X86_64; }
        if (arch_str == "aarch64") { return Arch::AARCH64; }
        return Arch::UNKNOWN;
    }

    Distro BuggyKernelsParser::parseDistroName(const std::string& distro_str)
    {
        static const std::map<std::string, Distro> DISTRO_NAMES = {
            { "alma", Distro::ALMA },
            { "alpine", Distro::ALPINE },
            { "amazon", Distro::AMAZON },
            { "centos", Distro::CENTOS },
            { "debian", Distro::DEBIAN },
            { "fedora", Distro::FEDORA },
            { "opensuse", Distro::OPENSUSE },
            { "oracle", Distro::ORACLE },
            { "rocky", Distro::ROCKY },
            { "sles", Distro::SLES },
            { "ubuntu", Distro::UBUNTU },
        };

        if (auto it = DISTRO_NAMES.find(distro_str); it != DISTRO_NAMES.end())
        {
            return it->second;
        }
        return Distro::UNKNOWN;
    }
}
