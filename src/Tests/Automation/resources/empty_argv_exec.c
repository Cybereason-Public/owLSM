#include <unistd.h>

int main(void)
{
    char *const argv[] = { NULL };
    execve("/usr/bin/echo", argv, NULL);
    return 127;
}
