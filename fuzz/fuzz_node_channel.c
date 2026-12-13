#include <jnet/jnet.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static jnet_identity g_id;
static jnet_identity g_src;
static jnet_reactor *g_reactor;
static jnet_io *g_io;
static jnet_node *g_node;

static void on_channel(void *ctx, const jnet_node_id *src,
                       jnet_channel channel, const uint8_t *data, size_t len)
{
    (void)ctx;
    (void)src;
    (void)channel;
    (void)data;
    (void)len;
}

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_node_config ncfg;

    (void)argc;
    (void)argv;
    if (jnet_net_init() != JNET_OK || jnet_crypto_init() != JNET_OK) {
        return 0;
    }
    if (jnet_identity_generate(&g_id, &idcfg) != JNET_OK ||
        jnet_identity_generate(&g_src, &idcfg) != JNET_OK) {
        return 0;
    }
    if (jnet_reactor_create(&rcfg, &g_reactor) != JNET_OK ||
        jnet_io_create("poll", &g_io) != JNET_OK) {
        return 0;
    }
    ncfg = jnet_node_config_default(&g_id);
    ncfg.reactor = g_reactor;
    ncfg.io = g_io;
    ncfg.on_channel_message = on_channel;
    if (jnet_node_create(&ncfg, &g_node) != JNET_OK) {
        return 0;
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    jnet_channel channel;

    if (g_node == NULL || size < 2) {
        return 0;
    }
    if ((data[0] & 1u) != 0) {
        channel = JNET_NODE_CHANNEL_CANDIDATE;
    } else {
        channel = (jnet_channel)(((uint16_t)data[0] << 8) | data[1]);
    }
    (void)jnet_node_channel_input(g_node, &g_src.id, channel,
                                  data + 2, size - 2);
    return 0;
}
