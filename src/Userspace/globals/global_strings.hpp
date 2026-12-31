#pragma once

#include <string>

namespace owlsm::globals 
{
    constexpr const char* SYS_FS_BPF_PATH = "/sys/fs/bpf";
    constexpr const char* SYS_FS_BPF_OWLSM_PATH = "/sys/fs/bpf/owLSM";
    constexpr const char* UNIT_TEST_LOG_PATH = "/tmp/unit_test.log";
    constexpr const char* LOG_FILE_NAME = "owlsm.log";
    constexpr const char* DB_FILE_NAME = "owlsm.db";
    constexpr const char* RESOURCES_DIR_NAME = "resources";
    constexpr const char* DEFAULT_HOST_PROC_DIR = "/proc";
    constexpr const char* KUBE_SYSTEM_NAMESPACE = "kube-system";
    constexpr const char* BUGGY_KERNELS_FILE_NAME = "buggy_kernels.json";
    constexpr const char* RUNTIME_CHECKS_BIN_NAME = "runtime_checks";
    constexpr const char* KBUG_SECCOMP_URETPROBE_ID = "KBUG-seccomp-uretprobe";
    constexpr const char* PROC_VERSION_PATH = "/proc/version";
    constexpr const char* PROC_VERSION_SIGNATURE_PATH = "/proc/version_signature";

    extern const std::string CURRENT_PROCESS_DIR;
    extern const std::string DB_PATH;
    extern const std::string BUGGY_KERNELS_JSON_PATH;
    extern const std::string RUNTIME_CHECKS_BIN_PATH;
}