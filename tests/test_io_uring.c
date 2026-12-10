/*
 * Linux io_uring backend smoke test.
 *
 * This target is built only when JNET_IO_URING=ON. The backend itself
 * skips gracefully when a ring cannot be created (seccomp, old kernel):
 * jnet_io_create() then falls back to poll and the test reports a skip.
 * Set JNET_IO_URING_REQUIRE=1 to turn that skip into a hard failure.
 */

#include <jnet/jnet.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

static int collect(jnet_io *io, jnet_completion *out, size_t want)
{
    size_t have = 0;
    int attempts = 0;

    while (have < want && attempts < 100) {
        size_t n = 0;
        jnet_status status = jnet_io_poll(io, out + have, want - have, &n, 100);

        if (status == JNET_OK) {
            have += n;
        } else if (status != JNET_ERR_AGAIN) {
            fprintf(stderr, "poll failed: %s\n", jnet_status_str(status));
            return 0;
        }
        ++attempts;
    }
    return have == want;
}

static jnet_completion *find_op(jnet_completion *items, size_t count,
                                jnet_completion_op op)
{
    size_t i;

    for (i = 0; i < count; ++i) {
        if (items[i].op == op) {
            return &items[i];
        }
    }
    return NULL;
}

int main(void)
{
    const char *require = getenv("JNET_IO_URING_REQUIRE");
    int strict = require != NULL && strcmp(require, "1") == 0;
    jnet_io *io = NULL;
    const jnet_io_ops *ops;
    jnet_status status;

    if (jnet_net_init() != JNET_OK) {
        fprintf(stderr, "net init failed\n");
        return 1;
    }
    status = jnet_io_create("io_uring", &io);
    if (status != JNET_OK) {
        if (status == JNET_ERR_UNSUPPORTED && !strict) {
            printf("io_uring not compiled in: skipping\n");
            jnet_net_cleanup();
            return 0;
        }
        fprintf(stderr, "io_uring create failed: %s\n", jnet_status_str(status));
        jnet_net_cleanup();
        return 1;
    }
    ops = jnet_io_get_ops(io);
    if (ops == NULL || strcmp(ops->name, "io_uring") != 0) {
        if (strict) {
            fprintf(stderr, "io_uring fell back to %s\n",
                    ops != NULL ? ops->name : "unknown");
            jnet_io_destroy(io);
            jnet_net_cleanup();
            return 1;
        }
        printf("io_uring unavailable (fallback to %s): skipping\n",
               ops != NULL ? ops->name : "unknown");
        jnet_io_destroy(io);
        jnet_net_cleanup();
        return 0;
    }

    {
        jnet_socket listener = jnet_socket_create_tcp();
        jnet_socket client = jnet_socket_create_tcp();
        jnet_socket accepted = JNET_SOCKET_INVALID;
        uint16_t port = 0;
        uint8_t buf[32];
        jnet_completion completions[4];
        jnet_completion *c;

        CHECK(listener != JNET_SOCKET_INVALID);
        CHECK(client != JNET_SOCKET_INVALID);
        CHECK(jnet_socket_bind_loopback(listener, 0, &port) == JNET_OK);
        CHECK(jnet_socket_listen(listener, 4) == JNET_OK);
        CHECK(jnet_io_submit_accept(io, listener, &accepted, 1, NULL)
              == JNET_OK);
        CHECK(jnet_io_submit_connect(io, client, "127.0.0.1", port, 2, NULL)
              == JNET_OK);
        CHECK(collect(io, completions, 2));

        c = find_op(completions, 2, JNET_COMPLETION_CONNECT);
        CHECK(c != NULL && c->id == 2 && c->status == JNET_OK);
        c = find_op(completions, 2, JNET_COMPLETION_ACCEPT);
        CHECK(c != NULL && c->id == 1 && c->status == JNET_OK);
        CHECK(accepted != JNET_SOCKET_INVALID);

        /* Wait for the write to complete before submitting the read so the
         * peer buffer is guaranteed to be non-empty when the read is
         * issued. This keeps the test independent of how aggressively the
         * kernel retries a nonblocking receive internally. */
        CHECK(jnet_io_submit_write(io, client, (const uint8_t *)"uring", 5, 3,
                                   NULL) == JNET_OK);
        CHECK(collect(io, completions, 1));
        c = &completions[0];
        CHECK(c->op == JNET_COMPLETION_WRITE && c->id == 3 &&
              c->status == JNET_OK && c->bytes == 5);

        CHECK(jnet_io_submit_read(io, accepted, buf, sizeof(buf), 4, NULL)
              == JNET_OK);
        CHECK(collect(io, completions, 1));
        c = &completions[0];
        CHECK(c->op == JNET_COMPLETION_READ && c->id == 4 &&
              c->status == JNET_OK && c->bytes == 5);
        CHECK(memcmp(buf, "uring", 5) == 0);

        jnet_socket_close(accepted);
        jnet_socket_close(client);
        jnet_socket_close(listener);
    }

    jnet_io_destroy(io);
    jnet_net_cleanup();
    printf("io_uring loopback tests passed\n");
    return 0;
}
