#pragma once

#include <string>

class SystemSetupTest;

namespace owlsm
{

class SystemSetup
{
public:
    static bool start();
    static bool cleanupOwlsmDirectory(bool on_exit = false);
private:
    static bool isBpfFsAvailable();
    static bool tryCreateBpfFsDirectory();
    static bool relocateStaleOwlsmDirectory();
    static bool relocateDirectoryEntries(const std::string& source_dir, const std::string& dest_dir);
    static void removeStaleDirectoriesInBackground(std::string just_relocated_path);
    static void liftResourceLimits();

    friend class ::SystemSetupTest;
};

}

