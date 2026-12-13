#include "jnet/app.h"

#include <stdlib.h>
#include <string.h>

struct jnet_app {
    jnet_reactor *reactor;
    int owns_reactor;
    jnet_node *node;
};

jnet_app_config jnet_app_config_default(const jnet_identity *identity)
{
    jnet_app_config config;

    memset(&config, 0, sizeof(config));
    config.struct_size = (uint32_t)sizeof(config);
    config.identity = identity;
    config.listen = 1;
    config.transport = JNET_TRANSPORT_TCP;
    config.routing = JNET_NODE_ROUTING_IRONWOOD;
    return config;
}

static void jnet_app_free(jnet_app *app)
{
    if (app == NULL) {
        return;
    }
    if (app->node != NULL) {
        jnet_node_destroy(app->node);
        app->node = NULL;
    }
    if (app->owns_reactor && app->reactor != NULL) {
        jnet_reactor_destroy(app->reactor);
    }
    free(app);
}

jnet_status jnet_app_create(const jnet_app_config *config, jnet_app **out)
{
    jnet_app *app;
    jnet_node_config node_config;
    jnet_status status;
    size_t i;

    if (config == NULL || out == NULL || config->identity == NULL ||
        (config->struct_size != 0 &&
         config->struct_size != (uint32_t)sizeof(*config)) ||
        (config->peer_count != 0 && config->peers == NULL)) {
        return JNET_ERR_INVALID;
    }
    *out = NULL;
    app = (jnet_app *)calloc(1u, sizeof(*app));
    if (app == NULL) {
        return JNET_ERR_NOMEM;
    }

    if (config->reactor != NULL) {
        app->reactor = config->reactor;
        app->owns_reactor = 0;
    } else {
        jnet_reactor_config reactor_config = jnet_reactor_config_default();

        status = jnet_reactor_create(&reactor_config, &app->reactor);
        if (status != JNET_OK) {
            free(app);
            return status;
        }
        app->owns_reactor = 1;
    }

    node_config = jnet_node_config_default(config->identity);
    node_config.reactor = app->reactor;
    node_config.io = config->io;
    node_config.transport = config->transport;
    node_config.routing = config->routing;
    node_config.disable_route_ack = config->disable_route_ack != 0 ? 1u : 0u;
    node_config.bind_any = config->bind_any != 0 ? 1u : 0u;
    if (config->delivery_timeout_ms != 0) {
        node_config.delivery_timeout_ms = config->delivery_timeout_ms;
    }
    node_config.on_message = config->on_message;
    node_config.on_channel_message = config->on_channel_message;
    node_config.on_peer = config->on_peer;
    node_config.on_session = config->on_session;
    node_config.on_session_message = config->on_session_message;
    node_config.on_map_event = config->on_map_event;
    node_config.on_stream_open = config->on_stream_open;
    node_config.on_stream_state = config->on_stream_state;
    node_config.ctx = config->ctx;

    status = jnet_node_create(&node_config, &app->node);
    if (status != JNET_OK) {
        jnet_app_free(app);
        return status;
    }

    if (config->map_flags != 0) {
        status = jnet_node_set_map_flags(
            app->node, jnet_node_local_id(app->node), config->map_flags);
        if (status != JNET_OK) {
            jnet_app_free(app);
            return status;
        }
    }

    if (config->listen != 0) {
        status = jnet_node_listen(app->node, config->listen_port, NULL);
        if (status != JNET_OK) {
            jnet_app_free(app);
            return status;
        }
    }

    for (i = 0; i < config->peer_count; ++i) {
        const jnet_app_peer *peer = &config->peers[i];

        if (peer->host == NULL || peer->port == 0) {
            jnet_app_free(app);
            return JNET_ERR_INVALID;
        }
        status = jnet_node_connect(app->node, peer->host, peer->port);
        if (status != JNET_OK) {
            jnet_app_free(app);
            return status;
        }
    }

    *out = app;
    return JNET_OK;
}

void jnet_app_destroy(jnet_app *app)
{
    jnet_app_free(app);
}

jnet_status jnet_app_poll(jnet_app *app, jnet_time_ms now_ms, unsigned budget)
{
    if (app == NULL || app->node == NULL) {
        return JNET_ERR_INVALID;
    }
    return jnet_node_poll(app->node, now_ms, budget);
}

jnet_node *jnet_app_node(jnet_app *app)
{
    return app != NULL ? app->node : NULL;
}

jnet_reactor *jnet_app_reactor(jnet_app *app)
{
    return app != NULL ? app->reactor : NULL;
}

const jnet_node_id *jnet_app_local_id(const jnet_app *app)
{
    return app != NULL ? jnet_node_local_id(app->node) : NULL;
}

uint16_t jnet_app_bound_port(const jnet_app *app)
{
    return app != NULL ? jnet_node_bound_port(app->node) : 0u;
}

jnet_status jnet_app_send(jnet_app *app, const jnet_node_id *dst,
                          jnet_channel channel, const uint8_t *data, size_t len)
{
    if (app == NULL || app->node == NULL) {
        return JNET_ERR_INVALID;
    }
    return jnet_node_send_channel(app->node, dst, channel, data, len);
}

jnet_status jnet_app_send_batch(jnet_app *app, const jnet_node_id *dst,
                                const jnet_channel_msg *msgs, size_t count)
{
    if (app == NULL || app->node == NULL) {
        return JNET_ERR_INVALID;
    }
    return jnet_node_send_channel_batch(app->node, dst, msgs, count);
}

jnet_status jnet_app_send_tracked(jnet_app *app, const jnet_node_id *dst,
                                  jnet_channel channel, const uint8_t *data,
                                  size_t len, uint64_t *message_id,
                                  jnet_node_delivery_cb cb, void *cb_ctx)
{
    if (app == NULL || app->node == NULL) {
        return JNET_ERR_INVALID;
    }
    return jnet_node_send_channel_tracked(app->node, dst, channel, data, len,
                                          message_id, cb, cb_ctx);
}

jnet_status jnet_app_send_path(jnet_app *app, const jnet_node_id *path,
                               size_t path_len, jnet_channel channel,
                               const uint8_t *data, size_t len)
{
    if (app == NULL || app->node == NULL) {
        return JNET_ERR_INVALID;
    }
    return jnet_node_send_path(app->node, path, path_len, channel, data, len);
}

jnet_status jnet_app_send_path_tracked(
    jnet_app *app, const jnet_node_id *path, size_t path_len,
    jnet_channel channel, const uint8_t *data, size_t len,
    uint64_t *message_id, jnet_node_delivery_cb cb, void *cb_ctx)
{
    if (app == NULL || app->node == NULL) {
        return JNET_ERR_INVALID;
    }
    return jnet_node_send_path_tracked(app->node, path, path_len, channel, data,
                                       len, message_id, cb, cb_ctx);
}

jnet_status jnet_app_stream_open(jnet_app *app, const jnet_node_id *dst,
                                 jnet_node_stream **out)
{
    if (app == NULL || app->node == NULL) {
        return JNET_ERR_INVALID;
    }
    return jnet_node_stream_open(app->node, dst, out);
}

size_t jnet_app_map_snapshot(const jnet_app *app, jnet_map_entry *out,
                             size_t max)
{
    if (app == NULL || app->node == NULL) {
        return 0;
    }
    return jnet_node_map_snapshot(app->node, out, max);
}

int jnet_app_has_route(const jnet_app *app, const jnet_node_id *dst)
{
    if (app == NULL || app->node == NULL) {
        return 0;
    }
    return jnet_node_has_route(app->node, dst);
}
