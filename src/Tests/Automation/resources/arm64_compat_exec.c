#include <stdint.h>

#define ARM_NR_EXIT     1L
#define ARM_NR_WRITE    4L
#define ARM_NR_EXECVE   11L
#define ARM_NR_EXECVEAT 387L
#define ARM_AT_FDCWD    (-100L)
#define STDERR_FD       2L

static const char ECHO_PATH[] = "/usr/bin/echo";

static const char *const EXECVE_ARGV[] = {
    ECHO_PATH,
    "arm64_compat_exec_arg1",
    "arm64_compat_exec_arg2",
    (const char *)0
};

static const char *const EXECVEAT_ARGV[] = {
    ECHO_PATH,
    "arm64_compat_execveat_arg1",
    "arm64_compat_execveat_arg2",
    (const char *)0
};

static const char *const EMPTY_ENVP[] = {
    (const char *)0
};

static long armSyscall3(long nr, long a0, long a1, long a2)
{
    register long r7 __asm__("r7") = nr;
    register long r0 __asm__("r0") = a0;
    register long r1 __asm__("r1") = a1;
    register long r2 __asm__("r2") = a2;
    __asm__ volatile(
        "svc #0"
        : "+r"(r0)
        : "r"(r7), "r"(r1), "r"(r2)
        : "memory"
    );
    return r0;
}

static long armSyscall5(long nr, long a0, long a1, long a2, long a3, long a4)
{
    register long r7 __asm__("r7") = nr;
    register long r0 __asm__("r0") = a0;
    register long r1 __asm__("r1") = a1;
    register long r2 __asm__("r2") = a2;
    register long r3 __asm__("r3") = a3;
    register long r4 __asm__("r4") = a4;
    __asm__ volatile(
        "svc #0"
        : "+r"(r0)
        : "r"(r7), "r"(r1), "r"(r2), "r"(r3), "r"(r4)
        : "memory"
    );
    return r0;
}

__attribute__((noreturn)) static void armExit(long code)
{
    register long r7 __asm__("r7") = ARM_NR_EXIT;
    register long r0 __asm__("r0") = code;
    __asm__ volatile(
        "svc #0"
        :
        : "r"(r7), "r"(r0)
        : "memory"
    );
    __builtin_unreachable();
}

static void writeStderr(const char *msg, uint32_t len)
{
    armSyscall3(ARM_NR_WRITE, STDERR_FD, (long)(uintptr_t)msg, (long)len);
}

static int strEquals(const char *a, const char *b)
{
    while (*a != '\0' && *a == *b)
    {
        a++;
        b++;
    }
    return *a == *b;
}

__attribute__((used, noreturn)) void arm64CompatMain(const uint32_t *stack)
{
    const uint32_t argc = stack[0];
    const char *const *argv = (const char *const *)(stack + 1);

    if (argc < 2)
    {
        static const char usage_msg[] = "usage: arm64_compat_exec <execve|execveat>\n";
        writeStderr(usage_msg, (uint32_t)(sizeof(usage_msg) - 1));
        armExit(125);
    }

    const int is_execve = strEquals(argv[1], "execve");
    const int is_execveat = strEquals(argv[1], "execveat");
    if (!is_execve && !is_execveat)
    {
        static const char invalid_msg[] = "invalid mode (expected execve or execveat)\n";
        writeStderr(invalid_msg, (uint32_t)(sizeof(invalid_msg) - 1));
        armExit(125);
    }

    if (is_execve)
    {
        armSyscall3(
            ARM_NR_EXECVE,
            (long)(uintptr_t)ECHO_PATH,
            (long)(uintptr_t)EXECVE_ARGV,
            (long)(uintptr_t)EMPTY_ENVP
        );
        static const char err_msg[] = "arm64 compat execve failed\n";
        writeStderr(err_msg, (uint32_t)(sizeof(err_msg) - 1));
    }
    else
    {
        armSyscall5(
            ARM_NR_EXECVEAT,
            ARM_AT_FDCWD,
            (long)(uintptr_t)ECHO_PATH,
            (long)(uintptr_t)EXECVEAT_ARGV,
            (long)(uintptr_t)EMPTY_ENVP,
            0L
        );
        static const char err_msg[] = "arm64 compat execveat failed\n";
        writeStderr(err_msg, (uint32_t)(sizeof(err_msg) - 1));
    }

    armExit(127);
}

// Freestanding entry point: capture initial Linux ELF stack pointer (argc, argv[]) before aligning SP.
__attribute__((naked, noreturn)) void _start(void)
{
    __asm__ volatile(
        "mov r0, sp\n\t"
        "bic sp, sp, #7\n\t"
        "b arm64CompatMain\n\t"
    );
}
