#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(void)
{
    // Avoid touching .rodata before execveat so all string literals remain on an unmapped page.
    // Combined space-joined cmdline length is 360 bytes (> CMD_MAX - 1 = 255).
    const char *const args[] = {
        "/usr/bin/echo",
        "trunc_rodata_arg_one_alpha_bravo_charlie_delta_0123456789",
        "b",
        "trunc_rodata_arg_three_long_payload_section_echo_foxtrot_golf_hotel_india",
        "mid4",
        "trunc_rodata_arg_five_crossing_boundary_juliet_kilo_lima_mike_november_oscar_papa_quebec_romeo_sierra_tango_uniform",
        "trunc_rodata_arg_six_past_cmd_max_limit_should_be_truncated_victor_whiskey_xray_yankee_zulu",
        NULL
    };
    char *const envp[] = { NULL };

    syscall(SYS_execveat, AT_FDCWD, args[0], (char *const *)args, envp, 0);
    return 127;
}
