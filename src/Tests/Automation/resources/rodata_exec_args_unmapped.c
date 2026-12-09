#include <unistd.h>

int main(int argc, char **argv)
{
    if (argc < 2)
    {
        return 1;
    }

    // When exec'd by rodata_exec_all_unmapped with non-path args, exit cleanly without touching .rodata.
    if (argv[1][0] != '/')
    {
        return 0;
    }

    const char *const args[] = {
        argv[1],
        "unfaulted_arg_one",
        "x",
        "second_long_rodata_argument_verifying_full_cmdline_capture_0123456789",
        "tiny4",
        "fifth_rodata_argument_medium_segment_abcdef",
        "sixth_rodata_argument_final_tail_marker_9876543210",
        NULL
    };

    execv(args[0], (char *const *)args);
    return 127;
}
