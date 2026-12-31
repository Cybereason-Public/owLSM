#include "global_strings.hpp"

#include <filesystem>

namespace owlsm::globals 
{
    const std::string CURRENT_PROCESS_DIR = std::filesystem::canonical("/proc/self/exe").parent_path().string();
    const std::string DB_PATH = CURRENT_PROCESS_DIR + "/../" + RESOURCES_DIR_NAME + "/" + DB_FILE_NAME;
    const std::string BUGGY_KERNELS_JSON_PATH = CURRENT_PROCESS_DIR + "/../" + RESOURCES_DIR_NAME + "/" + BUGGY_KERNELS_FILE_NAME;
    const std::string RUNTIME_CHECKS_BIN_PATH = CURRENT_PROCESS_DIR + "/../" + RESOURCES_DIR_NAME + "/" + RUNTIME_CHECKS_BIN_NAME;
}
