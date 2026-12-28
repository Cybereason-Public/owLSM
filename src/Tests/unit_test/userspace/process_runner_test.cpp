#include "process_runner.hpp"
#include "raii_temp_files.hpp"

#include <gtest/gtest.h>

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace owlsm
{

class ProcessRunnerTest : public ::testing::Test
{
protected:
    static pid_t pidOf(const ProcessRunner& runner) { return runner.m_pid; }

    static bool processAlive(pid_t pid)
    {
        return ::kill(pid, 0) == 0;
    }
};

TEST_F(ProcessRunnerTest, NormalExitZero)
{
    ProcessRunner runner("/bin/sh", { "-c", "exit 0" });
    const ProcessResult result = runner.wait(2000);

    EXPECT_TRUE(result.spawned);
    EXPECT_TRUE(result.exited);
    EXPECT_EQ(result.exit_code, 0);
    EXPECT_EQ(result.term_signal, 0);
    EXPECT_FALSE(result.timed_out);
}

TEST_F(ProcessRunnerTest, NormalExitNonZero)
{
    ProcessRunner runner("/bin/sh", { "-c", "exit 42" });
    const ProcessResult result = runner.wait(2000);

    EXPECT_TRUE(result.exited);
    EXPECT_EQ(result.exit_code, 42);
    EXPECT_EQ(result.term_signal, 0);
}

TEST_F(ProcessRunnerTest, SignalTerminationSigkill)
{
    ProcessRunner runner("/bin/sh", { "-c", "kill -KILL $$" });
    const ProcessResult result = runner.wait(2000);

    EXPECT_FALSE(result.exited);
    EXPECT_EQ(result.exit_code, -1);
    EXPECT_EQ(result.term_signal, SIGKILL);
    EXPECT_FALSE(result.timed_out);
}

TEST_F(ProcessRunnerTest, SignalTerminationSigterm)
{
    ProcessRunner runner("/bin/sh", { "-c", "kill -TERM $$" });
    const ProcessResult result = runner.wait(2000);

    EXPECT_FALSE(result.exited);
    EXPECT_EQ(result.exit_code, -1);
    EXPECT_EQ(result.term_signal, SIGTERM);
}

TEST_F(ProcessRunnerTest, TimeoutKillsSleepingChildCleanly)
{
    ProcessRunner runner("/bin/sleep", { "5" });
    const ProcessResult result = runner.wait(100);

    EXPECT_TRUE(result.timed_out);
    EXPECT_FALSE(result.exited);
    EXPECT_EQ(result.term_signal, SIGKILL);
}

TEST_F(ProcessRunnerTest, NonExistentBinaryFailsToSpawn)
{
    ProcessRunner runner("/no/such/binary_owlsm_test", {});
    const ProcessResult result = runner.wait(1000);

    EXPECT_FALSE(result.spawned);
    EXPECT_EQ(result.spawn_errno, ENOENT);
    EXPECT_FALSE(result.exited);
    EXPECT_EQ(result.exit_code, -1);
    EXPECT_EQ(result.term_signal, 0);
    EXPECT_FALSE(result.timed_out);
}

TEST_F(ProcessRunnerTest, NonExecutableBinaryFailsToSpawnWithEacces)
{
    RaiiTempFile temp_file;
    ASSERT_EQ(chmod(temp_file.getPath().c_str(), S_IRUSR | S_IWUSR), 0);

    ProcessRunner runner(temp_file.getPath(), {});
    const ProcessResult result = runner.wait(1000);

    EXPECT_FALSE(result.spawned);
    EXPECT_EQ(result.spawn_errno, EACCES);
}

TEST_F(ProcessRunnerTest, DestructorKillsAndReapsLiveChildOnScopeExit)
{
    pid_t child_pid = -1;
    {
        ProcessRunner runner("/bin/sleep", { "5" });
        child_pid = pidOf(runner);
        ASSERT_TRUE(processAlive(child_pid));
    }

    for (int attempt = 0; attempt < 50 && processAlive(child_pid); ++attempt)
    {
        usleep(10000);
    }
    EXPECT_FALSE(processAlive(child_pid));
}

TEST_F(ProcessRunnerTest, TimeoutZeroOnStillRunningChildTimesOutImmediately)
{
    ProcessRunner runner("/bin/sleep", { "5" });

    const auto start = std::chrono::steady_clock::now();
    const ProcessResult result = runner.wait(0);
    const auto elapsed = std::chrono::steady_clock::now() - start;

    EXPECT_TRUE(result.timed_out);
    EXPECT_EQ(result.term_signal, SIGKILL);
    EXPECT_LT(elapsed, std::chrono::seconds(1));
}

TEST_F(ProcessRunnerTest, TimeoutZeroOnAlreadyExitedChildReapsImmediately)
{
    ProcessRunner runner("/bin/sh", { "-c", "exit 0" });
    usleep(100000);

    const ProcessResult result = runner.wait(0);

    EXPECT_FALSE(result.timed_out);
    EXPECT_TRUE(result.exited);
    EXPECT_EQ(result.exit_code, 0);
}

TEST_F(ProcessRunnerTest, StdinIsRedirectedToDevNullNotInherited)
{
    ProcessRunner runner("/bin/sh", { "-c", "read line; exit $?" });
    const ProcessResult result = runner.wait(2000);

    EXPECT_FALSE(result.timed_out);
    EXPECT_TRUE(result.exited);
    EXPECT_NE(result.exit_code, 0);
}

TEST_F(ProcessRunnerTest, SecondWaitCallAfterReapReturnsDefaults)
{
    ProcessRunner runner("/bin/sh", { "-c", "exit 0" });
    runner.wait(2000);

    const ProcessResult second_result = runner.wait(2000);

    EXPECT_TRUE(second_result.spawned);
    EXPECT_FALSE(second_result.exited);
    EXPECT_EQ(second_result.exit_code, -1);
    EXPECT_EQ(second_result.term_signal, 0);
    EXPECT_FALSE(second_result.timed_out);
}

}
