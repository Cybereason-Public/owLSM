#include "process_runner.hpp"
#include "logger.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

namespace owlsm
{

ProcessRunner::ProcessRunner(const std::string& path, const std::vector<std::string>& args)
{
    spawn(path, args);
}

ProcessRunner::~ProcessRunner()
{
    if (m_spawned && !m_reaped)
    {
        kill(m_pid, SIGKILL);
        int status = 0;
        waitpid(m_pid, &status, 0);
    }

    if (m_pidfd >= 0)
    {
        close(m_pidfd);
    }
}

ProcessResult ProcessRunner::wait(int timeout_ms)
{
    ProcessResult result;
    result.spawned = m_spawned;
    result.spawn_errno = m_spawn_errno;

    if (!m_spawned || m_reaped)
    {
        return result;
    }

    struct pollfd pfd = { m_pidfd, POLLIN, 0 };
    const bool exited_in_time = (m_pidfd < 0) || (poll(&pfd, 1, timeout_ms) > 0);

    if (!exited_in_time)
    {
        result.timed_out = true;
        kill(m_pid, SIGKILL);
    }

    reap(result);
    return result;
}

void ProcessRunner::spawn(const std::string& path, const std::vector<std::string>& args)
{
    posix_spawn_file_actions_t file_actions;
    posix_spawn_file_actions_init(&file_actions);
    posix_spawn_file_actions_addopen(&file_actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_addopen(&file_actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addopen(&file_actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);

    std::vector<char*> argv;
    argv.push_back(const_cast<char*>(path.c_str()));
    for (const auto& arg : args)
    {
        argv.push_back(const_cast<char*>(arg.c_str()));
    }
    argv.push_back(nullptr);

    const int rc = posix_spawn(&m_pid, path.c_str(), &file_actions, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&file_actions);

    if (rc != 0)
    {
        m_spawned = false;
        m_spawn_errno = rc;
        m_pid = -1;
        LOG_WARN("Failed to spawn process '" << path << "': " << strerror(rc));
        return;
    }

    m_spawned = true;

    const long pidfd = syscall(SYS_pidfd_open, m_pid, 0);
    if (pidfd < 0)
    {
        LOG_ERROR("pidfd_open failed for pid " << m_pid << ": " << strerror(errno));
        m_pidfd = -1;
        return;
    }
    m_pidfd = static_cast<int>(pidfd);
}

void ProcessRunner::reap(ProcessResult& result)
{
    int status = 0;
    if (waitpid(m_pid, &status, 0) == m_pid)
    {
        if (WIFEXITED(status))
        {
            result.exited = true;
            result.exit_code = WEXITSTATUS(status);
        }
        else if (WIFSIGNALED(status))
        {
            result.term_signal = WTERMSIG(status);
        }
    }
    m_reaped = true;
}

}
