#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

static int test_defaults(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity identity;
    jnet_app_config config;

    CHECK(jnet_identity_generate(&identity, &idcfg) == JNET_OK);
    config = jnet_app_config_default(&identity);
    CHECK(config.identity == &identity);
    CHECK(config.struct_size == sizeof(config));
    CHECK(config.disable_route_ack == 0);
    CHECK(config.delivery_timeout_ms == 0);
    CHECK(config.transport == JNET_TRANSPORT_TCP);
    CHECK(config.routing == JNET_NODE_ROUTING_IRONWOOD);
    jnet_identity_clear(&identity);
    return 0;
}

static int test_config_passthrough(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity identity;
    jnet_app_config config;
    jnet_node_settings settings;
    jnet_app *app = NULL;
    jnet_node *node;
    jnet_node_id unknown;
    jnet_channel_msg msgs[2];

    CHECK(jnet_identity_generate(&identity, &idcfg) == JNET_OK);

    config = jnet_app_config_default(&identity);
    config.listen = 0;
    config.disable_route_ack = 1;
    config.delivery_timeout_ms = 1234;
    CHECK(jnet_app_create(&config, &app) == JNET_OK);
    CHECK(app != NULL);
    node = jnet_app_node(app);
    CHECK(node != NULL);
    CHECK(jnet_app_local_id(app) != NULL);
    CHECK(jnet_node_id_equal(jnet_app_local_id(app), &identity.id));

    settings = jnet_node_get_settings(node);
    CHECK(settings.disable_route_ack == 1);
    CHECK(settings.delivery_timeout_ms == 1234);
    CHECK(settings.transport == JNET_TRANSPORT_TCP);

    /* Invalid batch arguments are rejected before routing. */
    memset(&unknown, 0x42, sizeof(unknown));
    memset(msgs, 0, sizeof(msgs));
    msgs[0].channel = 1;
    msgs[0].data = (const uint8_t *)"hi";
    msgs[0].len = 2;
    CHECK(jnet_app_send_batch(app, &unknown, msgs, 0) == JNET_ERR_INVALID);
    CHECK(jnet_app_send_batch(app, &unknown, msgs, 65) == JNET_ERR_INVALID);
    msgs[0].channel = JNET_CHANNEL_RAW;
    CHECK(jnet_app_send_batch(app, &unknown, msgs, 1) == JNET_ERR_LIMIT);
    msgs[0].channel = 1;
    CHECK(jnet_app_send_batch(app, &unknown, msgs, 1) == JNET_ERR_NO_ROUTE);
    CHECK(jnet_app_send_batch(NULL, &unknown, msgs, 1) == JNET_ERR_INVALID);

    jnet_app_destroy(app);

    /* A zero timeout selects the node default. */
    config = jnet_app_config_default(&identity);
    config.listen = 0;
    CHECK(jnet_app_create(&config, &app) == JNET_OK);
    settings = jnet_node_get_settings(jnet_app_node(app));
    CHECK(settings.disable_route_ack == 0);
    CHECK(settings.delivery_timeout_ms == 5000);
    jnet_app_destroy(app);

    jnet_identity_clear(&identity);
    return 0;
}

int main(void)
{
    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    if (test_defaults() != 0 || test_config_passthrough() != 0) {
        return 1;
    }
    jnet_net_cleanup();
    printf("app config ok\n");
    return 0;
}
