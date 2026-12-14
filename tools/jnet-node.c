#include <jnet/jnet.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "cli_parse.h"

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#endif

typedef struct demo {
    jnet_reactor *reactor;
    jnet_io *io;
    jnet_node *node;

    int established;
    int got_message;
    int peer_up;
    int hello_attempts;
    jnet_node_id peer;
    jnet_time_ms peer_up_at;
    jnet_time_ms last_hello_at;
} demo;

static jnet_time_ms demo_now_ms(void)
{
#ifdef _WIN32
    return (jnet_time_ms)GetTickCount64();
#else
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (jnet_time_ms)ts.tv_sec * 1000u +
           (jnet_time_ms)(ts.tv_nsec / 1000000);
#endif
}

static void print_id(const jnet_node_id *id)
{
    size_t i;

    for (i = 0; i < 8; ++i) {
        printf("%02x", id->bytes[i]);
    }
}

static void on_message(void *ctx, const jnet_node_id *src,
                       const jnet_node_id *dst, const uint8_t *data,
                       size_t len)
{
    demo *d = (demo *)ctx;

    (void)src;
    (void)dst;
    d->got_message = 1;
    printf("message(%zu): %.*s\n", len, (int)len, (const char *)data);
}

static void on_session_message(void *ctx, const jnet_node_id *peer,
                               const uint8_t *data, size_t len)
{
    demo *d = (demo *)ctx;

    (void)peer;
    d->got_message = 1;
    printf("message(%zu): %.*s\n", len, (int)len, (const char *)data);
}

static void on_peer(void *ctx, const jnet_node_id *peer, int up)
{
    demo *d = (demo *)ctx;

    if (up) {
        d->established = 1;
        d->peer_up = 1;
        d->peer = *peer;
        d->peer_up_at = demo_now_ms();
        printf("link established, peer=");
        print_id(peer);
        printf("\n");
    } else if (d->peer_up && jnet_node_id_equal(&d->peer, peer)) {
        d->peer_up = 0;
    }
}

static void maybe_send_hello(demo *d, jnet_time_ms now)
{
    static const char message[] = "hello from jnet-node";

    if (!d->peer_up || d->hello_attempts >= 50) {
        return;
    }
    /* Stop repeating after a reply, but always send at least one hello from
     * this side even if the peer greeted us first. */
    if (d->got_message && d->hello_attempts > 0) {
        return;
    }
    if (d->hello_attempts != 0 &&
        now >= d->last_hello_at && now - d->last_hello_at < 300) {
        return;
    }
    if (d->hello_attempts == 0 &&
        now >= d->peer_up_at && now - d->peer_up_at < 100) {
        return;
    }
    if (jnet_node_send(d->node, &d->peer, (const uint8_t *)message,
                       sizeof(message) - 1) == JNET_OK) {
        d->last_hello_at = now;
        ++d->hello_attempts;
    }
}

static void run_for(demo *d, int seconds)
{
    jnet_time_ms start = demo_now_ms();

    while (demo_now_ms() - start < (jnet_time_ms)seconds * 1000u) {
        jnet_time_ms now = demo_now_ms();

        (void)jnet_node_tick(d->node, now);
        if (jnet_reactor_run_once(d->reactor, 50) != JNET_OK) {
            break;
        }
        maybe_send_hello(d, demo_now_ms());
    }
}

int main(int argc, char **argv)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity identity;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_reactor *reactor = NULL;
    jnet_node_config ncfg;
    demo d;
    jnet_status id_status;
    const char *id_path = NULL;
    const char *passphrase;
    const char *crypto_mode;
    int classic = 0;
    int composed = 0;
    int bind_any = 0;

    if (argc < 3) {
        fprintf(stderr, "usage:\n");
        fprintf(stderr, "  %s listen <port> [seconds] [identity-file]\n", argv[0]);
        fprintf(stderr, "  %s connect <host> <port> [seconds] [identity-file]\n", argv[0]);
        fprintf(stderr, "  env: JNET_CRYPTO=classic|composed, JNET_BIND_ANY=1\n");
        return 2;
    }
    if (jnet_net_init() != JNET_OK || jnet_crypto_init() != JNET_OK) {
        fprintf(stderr, "init failed\n");
        return 1;
    }
    if (getenv("JNET_BIND_ANY") != NULL &&
        strcmp(getenv("JNET_BIND_ANY"), "0") != 0) {
        bind_any = 1;
    }
    crypto_mode = getenv("JNET_CRYPTO");
    if (crypto_mode != NULL && strcmp(crypto_mode, "classic") == 0) {
        classic = 1;
        idcfg = jnet_identity_config_classic();
    } else if (crypto_mode != NULL && strcmp(crypto_mode, "composed") == 0) {
        composed = 1;
    }
    passphrase = getenv("JNET_PASSPHRASE");
    if (passphrase == NULL) {
        passphrase = "jnet-demo";
    }
    if (strcmp(argv[1], "listen") == 0 && argc > 4) {
        id_path = argv[4];
    } else if (strcmp(argv[1], "connect") == 0 && argc > 5) {
        id_path = argv[5];
    }
    id_status = id_path != NULL
                    ? jnet_identity_load(id_path, passphrase, &identity)
                    : JNET_ERR_NOT_FOUND;
    if (id_status == JNET_ERR_NOT_FOUND) {
        if (jnet_identity_generate(&identity, &idcfg) != JNET_OK) {
            fprintf(stderr, "identity generation failed\n");
            return 1;
        }
        if (id_path != NULL) {
            jnet_identity_file_config fcfg = jnet_identity_file_config_default();
            if (jnet_identity_save(id_path, &identity, passphrase, &fcfg) != JNET_OK) {
                fprintf(stderr, "identity save failed\n");
                return 1;
            }
        }
    } else if (id_status != JNET_OK) {
        fprintf(stderr, "identity load failed: %s\n", jnet_status_str(id_status));
        return 1;
    }
    printf("node=");
    print_id(&identity.id);
    printf("\n");

    memset(&d, 0, sizeof(d));
    if (jnet_reactor_create(&rcfg, &reactor) != JNET_OK) {
        fprintf(stderr, "reactor create failed\n");
        return 1;
    }
    d.reactor = reactor;
    if (jnet_io_create("iocp", &d.io) != JNET_OK) {
        (void)jnet_io_create("poll", &d.io);
    }
    if (d.io != NULL) {
        const jnet_io_ops *ops = jnet_io_get_ops(d.io);
        if (ops != NULL) {
            printf("io=%s\n", ops->name);
        }
    }

    ncfg = jnet_node_config_default(&identity);
    ncfg.reactor = reactor;
    ncfg.io = d.io;
    ncfg.bind_any = (uint8_t)bind_any;
    if (classic) {
        ncfg.kem_alg = JNET_ALG_KEM_X25519;
    } else if (composed) {
        ncfg.kem_alg = JNET_ALG_KEM_X25519_MLKEM768_COMPOSED;
    }
    /* Two-process demo: converge in well under a second. */
    ncfg.announce_interval_ms = 200;
    ncfg.on_message = on_message;
    ncfg.on_session_message = on_session_message;
    ncfg.on_peer = on_peer;
    ncfg.ctx = &d;
    if (jnet_node_create(&ncfg, &d.node) != JNET_OK) {
        fprintf(stderr, "node create failed\n");
        jnet_io_destroy(d.io);
        jnet_reactor_destroy(reactor);
        jnet_identity_clear(&identity);
        jnet_net_cleanup();
        return 1;
    }

    if (strcmp(argv[1], "listen") == 0) {
        uint16_t port = cli_u16("listen port", argv[2], 0, 65535);
        uint16_t bound = 0;
        int seconds = argc > 3
                           ? cli_int("seconds", argv[3], 0, 31536000)
                           : 5;

        if (jnet_node_listen(d.node, port, &bound) != JNET_OK) {
            fprintf(stderr, "listen failed\n");
            jnet_node_destroy(d.node);
            jnet_io_destroy(d.io);
            jnet_reactor_destroy(reactor);
            jnet_identity_clear(&identity);
            jnet_net_cleanup();
            return 1;
        }
        printf("listening on %s:%u\n",
               bind_any ? "0.0.0.0" : "127.0.0.1", (unsigned)bound);
        run_for(&d, seconds);
    } else if (strcmp(argv[1], "connect") == 0) {
        int seconds;

        if (argc < 4) {
            fprintf(stderr, "connect needs host and port\n");
            jnet_node_destroy(d.node);
            jnet_io_destroy(d.io);
            jnet_reactor_destroy(reactor);
            jnet_identity_clear(&identity);
            jnet_net_cleanup();
            return 2;
        }
        seconds = argc > 4
                      ? cli_int("seconds", argv[4], 0, 31536000)
                      : 5;
        if (jnet_node_connect(d.node, argv[2], cli_u16("connect port", argv[3], 1, 65535)) !=
            JNET_OK) {
            fprintf(stderr, "client create failed\n");
            jnet_node_destroy(d.node);
            jnet_io_destroy(d.io);
            jnet_reactor_destroy(reactor);
            jnet_identity_clear(&identity);
            jnet_net_cleanup();
            return 1;
        }
        run_for(&d, seconds);
    } else {
        fprintf(stderr, "unknown mode\n");
        jnet_node_destroy(d.node);
        jnet_io_destroy(d.io);
        jnet_reactor_destroy(reactor);
        jnet_identity_clear(&identity);
        jnet_net_cleanup();
        return 2;
    }

    printf("established=%d message=%d\n", d.established, d.got_message);
    jnet_node_destroy(d.node);
    jnet_reactor_destroy(reactor);
    jnet_io_destroy(d.io);
    jnet_identity_clear(&identity);
    jnet_net_cleanup();
    return (d.established && d.got_message) ? 0 : 1;
}
