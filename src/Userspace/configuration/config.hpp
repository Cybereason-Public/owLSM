#pragma once

#include "log_levels_enum.h"
#include "rule.hpp"

namespace owlsm::config {

enum class OutputType 
{
    JSON,
    PROTOBUF,
    FLATBUFFERS
};

struct FileMonitoringEventsConfig 
{
    bool chmod = true;
    bool chown = true;
    bool file_create = true;
    bool unlink = true;
    bool rename = true;
    bool write = true;
    bool read = true;
    bool mkdir = true;
    bool rmdir = true;
};

struct FileMonitoringConfig 
{
    bool enabled = true;
    FileMonitoringEventsConfig events;
};

struct NetworkMonitoringConfig
{
    bool enabled = true;
};

struct ShellCommandsMonitoringConfig
{
    bool enabled = true;
};

struct AntiTamperingEventsConfig
{
    rule_action signals = EXCLUDE_EVENT;
    rule_action ptrace = EXCLUDE_EVENT;
};

struct AntiTamperingConfig
{
    bool enabled = false;
    AntiTamperingEventsConfig events;
};

struct KernelBugsDetectionConfig
{
    bool enabled = true;
};

struct FeaturesConfig 
{
    FileMonitoringConfig file_monitoring;
    NetworkMonitoringConfig network_monitoring;
    ShellCommandsMonitoringConfig shell_commands_monitoring;
    AntiTamperingConfig anti_tampering;
    KernelBugsDetectionConfig kernel_bugs_detection;
    bool legacy_exec = false;
};

struct UserspaceConfig 
{
    unsigned int max_events_queue_size = 10000;
    OutputType output_type = OutputType::JSON;
    log_level log_level = LOG_LEVEL_INFO;
    bool set_limits = true;
    std::string log_location;
};

struct KernelConfig 
{
    log_level log_level = LOG_LEVEL_ERROR;
};

struct KubernetesConfig
{
    bool enabled = false;
    std::string root_proc_path;
    bool ignore_host_events = false;
    bool ignore_kube_system_events = true;
};

struct Config 
{
    FeaturesConfig features;
    UserspaceConfig userspace;
    KernelConfig kernel;
    KubernetesConfig kubernetes;
    RulesConfig rules_config;
};

}
