#include "api_internal.h"

#include <jnet/json.h>

#include <stdio.h>
#include <string.h>

void api_handle_post(jnet_api *api, api_conn *conn, const char *path,
                     const char *request_body)
{
    char body[1024];
    char host[256];
    char payload[1024];
    size_t payload_len = 0;
    uint64_t port = 0;
    jnet_node_id peer;
    jnet_status status;
    int ok = 0;

    if (strcmp(path, "/v1/peers") == 0 &&
        jnet_json_get_string(request_body, "host", host, sizeof(host)) &&
        jnet_json_get_uint64(request_body, "port", &port) &&
        port <= 65535u) {
        status = jnet_node_add_peer(api->node, host, (uint16_t)port);
        if (status == JNET_OK) {
            snprintf(body, sizeof(body), "{\"ok\":true}\n");
            ok = 1;
        } else {
            api_reply(conn, 400, "Bad Request",
                      "{\"ok\":false,\"error\":\"add peer failed\"}");
        }
    } else if (strcmp(path, "/v1/peers/remove") == 0) {
        int block = 0;
        jnet_node_id id;
        int have_id = 0;

        if (jnet_json_get_string(request_body, "peer", host,
                                 sizeof(host)) &&
            api_parse_id(host, &id)) {
            have_id = 1;
        }
        (void)jnet_json_get_bool(request_body, "block", &block);
        if (have_id) {
            if (block) {
                status = jnet_node_block_peer(api->node, &id);
                if (status == JNET_OK) {
                    (void)jnet_node_remove_peer_id(api->node, &id);
                }
            } else {
                status = jnet_node_remove_peer_id(api->node, &id);
            }
        } else if (!block &&
                   jnet_json_get_string(request_body, "host", host,
                                        sizeof(host)) &&
                   jnet_json_get_uint64(request_body, "port", &port) &&
                   port <= 65535u) {
            status = jnet_node_remove_peer(api->node, host,
                                           (uint16_t)port);
        } else {
            status = JNET_ERR_INVALID;
        }
        if (status == JNET_OK) {
            snprintf(body, sizeof(body), "{\"ok\":true}\n");
            ok = 1;
        } else if (status == JNET_ERR_NOT_FOUND) {
            api_reply(conn, 404, "Not Found",
                      "{\"ok\":false,\"error\":\"no peer\"}");
        } else {
            api_reply(conn, 400, "Bad Request",
                      "{\"ok\":false,\"error\":\"remove peer failed\"}");
        }
    } else if (strcmp(path, "/v1/sessions/close") == 0 &&
               jnet_json_get_string(request_body, "peer", host,
                                    sizeof(host)) &&
               api_parse_id(host, &peer)) {
        status = jnet_node_session_close(api->node, &peer);
        if (status == JNET_OK) {
            snprintf(body, sizeof(body), "{\"ok\":true}\n");
            ok = 1;
        } else {
            api_reply(conn, 404, "Not Found",
                      "{\"ok\":false,\"error\":\"no session\"}");
        }
    } else if ((strcmp(path, "/v1/ping") == 0 ||
                strcmp(path, "/v1/send") == 0) &&
               jnet_json_get_string(request_body, "peer", host,
                                    sizeof(host)) &&
               api_parse_id(host, &peer)) {
        if (jnet_json_get_string(request_body, "payload", payload,
                                 sizeof(payload))) {
            payload_len = strlen(payload);
        } else {
            snprintf(payload, sizeof(payload), "ping");
            payload_len = 4u;
        }
        status = strcmp(path, "/v1/ping") == 0
                     ? jnet_node_send_channel(
                           api->node, &peer, JNET_NODE_CHANNEL_PING,
                           (const uint8_t *)payload, payload_len)
                     : jnet_node_send(api->node, &peer,
                                      (const uint8_t *)payload, payload_len);
        if (status == JNET_OK) {
            snprintf(body, sizeof(body), "{\"ok\":true}\n");
            ok = 1;
        } else {
            api_reply(conn, 400, "Bad Request",
                      "{\"ok\":false,\"error\":\"send failed\"}");
        }
    } else if ((strcmp(path, "/v1/block") == 0 ||
                strcmp(path, "/v1/unblock") == 0) &&
               jnet_json_get_string(request_body, "peer", host,
                                    sizeof(host)) &&
               api_parse_id(host, &peer)) {
        status = strcmp(path, "/v1/block") == 0
                     ? jnet_node_block_peer(api->node, &peer)
                     : jnet_node_unblock_peer(api->node, &peer);
        if (status == JNET_OK) {
            snprintf(body, sizeof(body), "{\"ok\":true}\n");
            ok = 1;
        } else {
            api_reply(conn, 404, "Not Found",
                      "{\"ok\":false,\"error\":\"policy update failed\"}");
        }
    } else {
        api_reply(conn, 400, "Bad Request",
                  "{\"ok\":false,\"error\":\"bad control request\"}");
        return;
    }
    if (ok) {
        api_reply_type(conn, 200, "OK", "application/json", body);
    }
}
