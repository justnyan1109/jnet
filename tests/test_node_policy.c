#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            return 1;                                                        \
        }                                                                    \
    } while (0)

static const char *policy_path = "jnet_policy_test.txt";

static jnet_node *make_node(jnet_identity *id, jnet_reactor *reactor,
                            jnet_io *io)
{
    jnet_node_config config = jnet_node_config_default(id);
    jnet_node *node = NULL;

    config.reactor = reactor;
    config.io = io;
    snprintf(config.blocklist_file, sizeof(config.blocklist_file), "%s",
             policy_path);
    if (jnet_node_create(&config, &node) != JNET_OK) {
        return NULL;
    }
    return node;
}

int main(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_identity id;
    jnet_reactor *reactor = NULL;
    jnet_io *io = NULL;
    jnet_node *node = NULL;
    jnet_node_id blocked;
    jnet_node_id revoked;

    memset(&blocked, 0xAA, sizeof(blocked));
    memset(&revoked, 0xBB, sizeof(revoked));
    remove(policy_path);

    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&id, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor) == JNET_OK);
    CHECK(jnet_io_create("poll", &io) == JNET_OK);

    node = make_node(&id, reactor, io);
    CHECK(node != NULL);
    CHECK(jnet_node_block_peer(node, &blocked) == JNET_OK);
    CHECK(jnet_node_peer_blocked(node, &blocked) == 1);
    jnet_node_destroy(node);

    node = make_node(&id, reactor, io);
    CHECK(node != NULL);
    CHECK(jnet_node_peer_blocked(node, &blocked) == 1);
    {
        jnet_node_id listed[4];

        CHECK(jnet_node_blocked_list(node, NULL, 0) == 1);
        CHECK(jnet_node_blocked_list(node, listed, 4) == 1);
        CHECK(jnet_node_id_equal(&listed[0], &blocked));
    }
    CHECK(jnet_node_unblock_peer(node, &blocked) == JNET_OK);
    jnet_node_destroy(node);

    node = make_node(&id, reactor, io);
    CHECK(node != NULL);
    CHECK(jnet_node_peer_blocked(node, &blocked) == 0);
    jnet_node_destroy(node);

    {
        FILE *file = fopen(policy_path, "wb");
        char id_hex[65];
        char sig_hex[JNET_SIG_MAX_SIGNATURE * 2u + 1u];
        size_t i;
        static const char hex[] = "0123456789abcdef";

        for (i = 0; i < sizeof(revoked.bytes); ++i) {
            id_hex[i * 2u] = hex[revoked.bytes[i] >> 4];
            id_hex[i * 2u + 1u] = hex[revoked.bytes[i] & 0x0Fu];
        }
        id_hex[64] = '\0';
        for (i = 0; i < 64; ++i) {
            sig_hex[i * 2u] = '0';
            sig_hex[i * 2u + 1u] = '1';
        }
        sig_hex[128] = '\0';
        CHECK(file != NULL);
        fprintf(file, "# jnet policy v1\nrevoke %s %s -\n", id_hex, sig_hex);
        fclose(file);
    }

    node = make_node(&id, reactor, io);
    CHECK(node != NULL);
    CHECK(jnet_node_peer_revoked(node, &revoked) == 1);
    {
        jnet_node_id listed[4];

        CHECK(jnet_node_revoked_list(node, NULL, 0) == 1);
        CHECK(jnet_node_revoked_list(node, listed, 4) == 1);
        CHECK(jnet_node_id_equal(&listed[0], &revoked));
    }
    jnet_node_destroy(node);

    remove(policy_path);
    jnet_io_destroy(io);
    jnet_reactor_destroy(reactor);
    jnet_identity_clear(&id);
    jnet_net_cleanup();
    printf("node policy tests passed\n");
    return 0;
}
