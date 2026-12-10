/*
 * Regression test: writing to a reset/closed TCP-like socket must return an
 * error instead of raising SIGPIPE. The readiness send path used to pass
 * flags=0 on Linux, which killed the node when a peer disappeared but the
 * routing loop still tried to send to it.
 */

#include <jnet/jnet.h>

#include <stdio.h>

#if defined(__linux__)
#include <sys/socket.h>
#include <unistd.h>
#endif

int main(void)
{
#if defined(__linux__)
    int sv[2];
    const char data[] = "ping";
    size_t written = 0;
    jnet_status status;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        perror("socketpair");
        return 1;
    }
    if (close(sv[1]) != 0) {
        perror("close");
        return 1;
    }
    status = jnet_socket_write((jnet_socket)sv[0], data, sizeof(data) - 1,
                               &written);
    if (status != JNET_ERR_AGAIN) {
        fprintf(stderr, "FAIL: write to closed socket returned %d\n",
                (int)status);
        return 1;
    }
    (void)close(sv[0]);
    printf("sigpipe test passed\n");
    return 0;
#else
    printf("sigpipe test skipped on this platform\n");
    return 0;
#endif
}
