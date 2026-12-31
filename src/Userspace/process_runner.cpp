#include "process_runner.hpp"
#include "logger.hpp"

#include <cerrno>
#include <chrono>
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

    const bool exited_in_time = waitForExit(timeout_ms);

    if (!exited_in_time)
    {
        result.timed_out = true;
        kill(m_pid, SIGKILL);
    }

    reap(result);
    return result;
}

bool ProcessRunner::waitForExit(int timeout_ms) const
{
    if (m_pidfd >= 0)
    {
        struct pollfd pfd = { m_pidfd, POLLIN, 0 };
        return poll(&pfd, 1, timeout_ms) > 0;
    }

    return waitForExitByPolling(timeout_ms);
}

// Fallback used when pidfd_open failed at spawn time: there is no fd to
// poll() on, so the timeout is enforced by periodically peeking at the
// child with waitid()'s WNOHANG (non-blocking) combined with WNOWAIT (does
// not reap it), leaving the final collect/reap to reap(). Unlike waitid(),
// waitpid()/wait4() rejects WNOWAIT with EINVAL, so waitid() is required here.
bool ProcessRunner::waitForExitByPolling(int timeout_ms) const
{
    constexpr int POLL_INTERVAL_MS = 10;
    const bool has_deadline = (timeout_ms >= 0);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);

    while (true)
    {
        siginfo_t info;
        info.si_pid = 0;
        if (waitid(P_PID, m_pid, &info, WEXITED | WNOHANG | WNOWAIT) == 0 && info.si_pid == m_pid)
        {
            return true;
        }

        if (has_deadline && std::chrono::steady_clock::now() >= deadline)
        {
            return false;
        }

        usleep(POLL_INTERVAL_MS * 1000);
    }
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
