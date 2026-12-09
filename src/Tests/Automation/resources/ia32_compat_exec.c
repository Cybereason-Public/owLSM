#if defined(__x86_64__)
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#define IA32_NR_EXECVE   11u
#define IA32_NR_EXECVEAT 358u

int main(int argc, char **argv)
{
    if (argc < 2)
    {
        fprintf(stderr, "usage: %s <execve|execveat>\n", argv[0]);
        return 125;
    }

    const int is_execve = (strcmp(argv[1], "execve") == 0);
    const int is_execveat = (strcmp(argv[1], "execveat") == 0);
    if (!is_execve && !is_execveat)
    {
        fprintf(stderr, "invalid mode: %s (expected execve or execveat)\n", argv[1]);
        return 125;
    }

    unsigned char *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    if (page == MAP_FAILED)
    {
        perror("mmap");
        return 126;
    }

    char *str0 = (char *)(page + 0x000);
    char *str1 = (char *)(page + 0x080);
    char *str2 = (char *)(page + 0x100);
    strcpy(str0, "/usr/bin/echo");
    if (is_execve)
    {
        strcpy(str1, "ia32_compat_exec_arg1");
        strcpy(str2, "ia32_compat_exec_arg2");
    }
    else
    {
        strcpy(str1, "ia32_compat_execveat_arg1");
        strcpy(str2, "ia32_compat_execveat_arg2");
    }

    uint32_t *argv32 = (uint32_t *)(page + 0x200);
    argv32[0] = (uint32_t)(uintptr_t)str0;
    argv32[1] = (uint32_t)(uintptr_t)str1;
    argv32[2] = (uint32_t)(uintptr_t)str2;
    argv32[3] = 0;

    uint32_t *envp32 = (uint32_t *)(page + 0x240);
    envp32[0] = 0;

    const uint32_t filename_u32 = (uint32_t)(uintptr_t)str0;
    const uint32_t argv_u32 = (uint32_t)(uintptr_t)argv32;
    const uint32_t envp_u32 = (uint32_t)(uintptr_t)envp32;

    long ret = 0;
    if (is_execve)
    {
        __asm__ volatile(
            "pushq %%rbx\n\t"
            "movl %%esi, %%ebx\n\t"
            "int $0x80\n\t"
            "popq %%rbx\n\t"
            : "=a"(ret)
            : "0"(IA32_NR_EXECVE), "S"(filename_u32), "c"(argv_u32), "d"(envp_u32)
            : "memory"
        );
        fprintf(stderr, "ia32 execve failed: %ld\n", ret);
    }
    else
    {
        const uint32_t dirfd_u32 = (uint32_t)AT_FDCWD;
        const uint32_t flags_u32 = 0u;
        __asm__ volatile(
            "pushq %%rbx\n\t"
            "movl %[dirfd], %%ebx\n\t"
            "int $0x80\n\t"
            "popq %%rbx\n\t"
            : "=a"(ret)
            : "0"(IA32_NR_EXECVEAT),
              [dirfd] "r"(dirfd_u32),
              "c"(filename_u32),
              "d"(argv_u32),
              "S"(envp_u32),
              "D"(flags_u32)
            : "memory"
        );
        fprintf(stderr, "ia32 execveat failed: %ld\n", ret);
    }

    return 127;
}
#else
int main(void)
{
    return 0;
}
#endif
