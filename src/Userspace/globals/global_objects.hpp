#pragma once

#include "configuration/config.hpp"
#include "kernel_bugs/kernel_bugs_types.hpp"
#include "kubernetes/kubernetes_client.hpp"
#include "probes_objects/probe_manager.hpp"
#include "shell_detection/shells_db.hpp"

namespace owlsm::globals
{
    extern config::Config g_config;
    extern ProbeManager g_probe_manager;
    extern ShellsDB g_shells_db;
    extern kubernetes::KubernetesClient g_kubernetes_client;
    extern kernel_bugs::KernelBugs g_kernel_bugs;
}