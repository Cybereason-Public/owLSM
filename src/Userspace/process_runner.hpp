#pragma once

#include <string>
#include <sys/types.h>
#include <vector>

namespace owlsm
{

struct ProcessResult
{
    bool spawned = false;
    bool exited = false;
    int exit_code = -1;
    int term_signal = 0;
    bool timed_out = false;
    int spawn_errno = 0;
};

// RAII wrapper around a single child process. Spawns in the constructor
// (stdin/stdout/stderr redirected to /dev/null), waits for it via a pidfd +
// poll() in wait() (falling back to WNOHANG/WNOWAIT polling if pidfd_open
// failed at spawn time, so the timeout is still honored), and guarantees
// the child is killed and reaped on destruction if it is still alive (e.g.
// wait() was never called, or returned before the child exited). Linux-only.
class ProcessRunner
{
public:
    ProcessRunner(const std::string& path, const std::vector<std::string>& args = {});
    ~ProcessRunner();

    ProcessRunner(const ProcessRunner&) = delete;
    ProcessRunner& operator=(const ProcessRunner&) = delete;
    ProcessRunner(ProcessRunner&&) = delete;
    ProcessRunner& operator=(ProcessRunner&&) = delete;

    // Waits up to timeout_ms for the child to exit, then reaps it.
    // timeout_ms == 0 polls once without blocking: if the child has not
    // already exited, it is treated as timed out (and killed) immediately.
    // timeout_ms < 0 blocks with no deadline, matching poll()'s semantics.
    // Safe to call at most once; a second call returns a default-constructed
    // ProcessResult with only spawned/spawn_errno set.
    ProcessResult wait(int timeout_ms);

private:
    void spawn(const std::string& path, const std::vector<std::string>& args);
    bool waitForExit(int timeout_ms) const;
    bool waitForExitByPolling(int timeout_ms) const;
    void reap(ProcessResult& result);

    pid_t m_pid = -1;
    int m_pidfd = -1;
    bool m_spawned = false;
    int m_spawn_errno = 0;
    bool m_reaped = false;

    friend class ProcessRunnerTest;
};

}
