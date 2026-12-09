#include <unistd.h>

static void chdir_to_binary_dir(const char *argv0)
{
    int last_slash = -1;
    for (int i = 0; argv0[i] != '\0'; i++)
    {
        if (argv0[i] == '/')
        {
            last_slash = i;
        }
    }

    if (last_slash <= 0 || last_slash >= 511)
    {
        return;
    }

    char dir[512];
    for (int i = 0; i < last_slash; i++)
    {
        dir[i] = argv0[i];
    }
    dir[last_slash] = '\0';
    if (chdir(dir) != 0)
    {
        return;
    }
}

int main(int argc, char **argv)
{
    // Avoid touching .rodata before execv so all string literals remain on an unmapped page.
    if (argc > 0 && argv[0] != NULL)
    {
        chdir_to_binary_dir(argv[0]);
    }

    const char *const args[] = {
        "./rodata_exec_args_unmapped",
        "rodata_arg_one",
        "a",
        "rodata_unmapped_page_argument_three_longer_payload_value",
        "short4",
        "fifth_argument_with_medium_length_payload_1234567890",
        "sixth_final_rodata_argument_end_marker_xyz_9876543210",
        NULL
    };

    execv(args[0], (char *const *)args);
    return 127;
}
