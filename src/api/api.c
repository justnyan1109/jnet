#include "api_internal.h"

#include <jnet/crypto.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef _WIN32
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#endif

static void api_conn_read(jnet_api *api, api_conn *conn)
{
    char *end;
    size_t header_len = 0;
    size_t content_len = 0;

    for (;;) {
        size_t got = 0;
        jnet_status status;

        if (conn->req_len >= sizeof(conn->req) - 1u) {
            api_reply(conn, 413, "Payload Too Large",
                      "{\"ok\":false,\"error\":\"request too large\"}");
            (void)jnet_reactor_update(api->reactor, conn->handle,
                                      JNET_REACTOR_WRITE);
            return;
        }
        status = jnet_socket_read(conn->fd, conn->req + conn->req_len,
                                  sizeof(conn->req) - 1u - conn->req_len, &got);
        if (status == JNET_ERR_AGAIN) {
            return;
        }
        if (status != JNET_OK || got == 0) {
            api_conn_forget(api, conn);
            return;
        }
        conn->req_len += got;
        conn->req[conn->req_len] = '\0';
        end = strstr(conn->req, "\r\n\r\n");
        if (end == NULL) {
            continue;
        }
        header_len = (size_t)(end - conn->req) + 4u;
        if (!api_content_length(conn->req, &content_len)) {
            api_reply(conn, 400, "Bad Request",
                      "{\"ok\":false,\"error\":\"bad content-length\"}");
            (void)jnet_reactor_update(api->reactor, conn->handle,
                                      JNET_REACTOR_WRITE);
            return;
        }
        if (content_len > sizeof(conn->req) - 1u - header_len) {
            api_reply(conn, 413, "Payload Too Large",
                      "{\"ok\":false,\"error\":\"body too large\"}");
            (void)jnet_reactor_update(api->reactor, conn->handle,
                                      JNET_REACTOR_WRITE);
            return;
        }
        if (conn->req_len < header_len + content_len) {
            continue;
        }
        break;
    }

    {
        char method[8];
        char target[API_PATH_MAX];
        const char *request_body = conn->req + header_len;

        if (sscanf(conn->req, "%7s %511s", method, target) != 2) {
            api_reply(conn, 400, "Bad Request",
                      "{\"ok\":false,\"error\":\"bad request line\"}");
        } else if (!api_host_allowed(conn->req)) {
            api_reply(conn, 403, "Forbidden",
                      "{\"ok\":false,\"error\":\"forbidden host\"}");
        } else if (strcmp(method, "OPTIONS") == 0) {
            api_reply_type(conn, 204, "No Content", "text/plain", "");
        } else if (!api_token_ok(api, conn->req)) {
            api_reply(conn, 401, "Unauthorized",
                      "{\"ok\":false,\"error\":\"unauthorized\"}");
        } else {
            char *query = strchr(target, '?');

            if (query != NULL) {
                *query = '\0';
            }
            if (strcmp(method, "GET") == 0) {
                api_handle_get(api, conn, target,
                               query != NULL ? query + 1 : "");
            } else if (strcmp(method, "POST") == 0) {
                if (!api_origin_allowed(conn->req)) {
                    api_reply(conn, 403, "Forbidden",
                              "{\"ok\":false,\"error\":\"forbidden origin\"}");
                } else if (!api_content_type_json(conn->req)) {
                    api_reply(conn, 415, "Unsupported Media Type",
                              "{\"ok\":false,\"error\":\"want application/json\"}");
                } else {
                    api_handle_post(api, conn, target, request_body);
                }
            } else {
                api_reply(conn, 405, "Method Not Allowed",
                          "{\"ok\":false,\"error\":\"GET/POST only\"}");
            }
        }
    }
    (void)jnet_reactor_update(api->reactor, conn->handle, JNET_REACTOR_WRITE);
}

static void api_conn_event(void *ctx, jnet_reactor_handle handle, int events)
{
    jnet_api *api = (jnet_api *)ctx;
    api_conn *conn = NULL;
    size_t i;

    (void)handle;
    for (i = 0; i < API_MAX_CONNS; ++i) {
        if (api->conns[i].fd != JNET_SOCKET_INVALID &&
            api->conns[i].handle == handle) {
            conn = &api->conns[i];
            break;
        }
    }
    if (conn == NULL) {
        return;
    }
    if (events & JNET_REACTOR_ERROR) {
        api_conn_forget(api, conn);
        return;
    }
    if (events & JNET_REACTOR_READ && !conn->replied) {
        api_conn_read(api, conn);
        if (conn->fd == JNET_SOCKET_INVALID) {
            return;
        }
    }
    if ((events & JNET_REACTOR_WRITE) || conn->replied) {
        while (conn->resp_off < conn->resp_len) {
            size_t written = 0;
            jnet_status status = jnet_socket_write(
                conn->fd, conn->resp + conn->resp_off,
                conn->resp_len - conn->resp_off, &written);

            if (status == JNET_ERR_AGAIN) {
                return;
            }
            if (status != JNET_OK || written == 0) {
                api_conn_forget(api, conn);
                return;
            }
            conn->resp_off += written;
        }
        api_conn_forget(api, conn);
    }
}

static void api_accept(jnet_api *api, jnet_socket listener)
{
    for (;;) {
        jnet_socket client = JNET_SOCKET_INVALID;
        size_t i;
        api_conn *slot = NULL;

        if (jnet_socket_accept(listener, &client) != JNET_OK) {
            return;
        }
        if (jnet_socket_set_nonblock(client, 1) != JNET_OK) {
            jnet_socket_close(client);
            continue;
        }
        for (i = 0; i < API_MAX_CONNS; ++i) {
            if (api->conns[i].fd == JNET_SOCKET_INVALID) {
                slot = &api->conns[i];
                break;
            }
        }
        if (slot == NULL) {
            jnet_socket_close(client);
            continue;
        }
        memset(slot, 0, sizeof(*slot));
        slot->fd = client;
        if (jnet_reactor_add(api->reactor, client, JNET_REACTOR_READ,
                             api_conn_event, api, &slot->handle) != JNET_OK) {
            jnet_socket_close(client);
            slot->fd = JNET_SOCKET_INVALID;
        }
    }
}

static void api_listener_event(void *ctx, jnet_reactor_handle handle, int events)
{
    jnet_api *api = (jnet_api *)ctx;

    (void)handle;
    if (events & JNET_REACTOR_ERROR) {
        return;
    }
    if (events & JNET_REACTOR_READ) {
        if (handle == api->http_handle) {
            api_accept(api, api->http_fd);
        }
#ifndef _WIN32
        else if (handle == api->unix_handle) {
            api_accept(api, api->unix_fd);
        }
#endif
    }
}

static int api_loopback_host(const char *host)
{
    return host == NULL || host[0] == '\0' || strcmp(host, "127.0.0.1") == 0 ||
           strcmp(host, "localhost") == 0 || strcmp(host, "::1") == 0;
}

jnet_status jnet_api_create(const jnet_api_config *config, jnet_api **out,
                            uint16_t *bound_http_port)
{
    jnet_api *api;
    size_t i;

    if (config == NULL || config->reactor == NULL || config->node == NULL ||
        out == NULL) {
        return JNET_ERR_INVALID;
    }
    if (!api_loopback_host(config->http_host)) {
        return JNET_ERR_INVALID;
    }
    if (config->http_port == 0 && config->unix_path == NULL) {
        return JNET_ERR_INVALID;
    }
    if (config->token == NULL || config->token[0] == '\0') {
        return JNET_ERR_INVALID;
    }
#ifdef _WIN32
    if (config->http_port == 0 && config->unix_path != NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
#endif
    api = (jnet_api *)calloc(1, sizeof(*api));
    if (api == NULL) {
        return JNET_ERR_NOMEM;
    }
    api->reactor = config->reactor;
    api->node = config->node;
    api->self = config->self;
    api->http_fd = JNET_SOCKET_INVALID;
#ifndef _WIN32
    api->unix_fd = JNET_SOCKET_INVALID;
#endif
    api->created = time(NULL);
    snprintf(api->role, sizeof(api->role), "%s",
             config->role != NULL ? config->role : "jnet");
    if (config->token != NULL) {
        snprintf(api->token, sizeof(api->token), "%s", config->token);
    }
    for (i = 0; i < API_MAX_CONNS; ++i) {
        api->conns[i].fd = JNET_SOCKET_INVALID;
    }

    if (config->http_port != 0) {
        uint16_t bound = 0;

        api->http_fd = jnet_socket_create_tcp();
        if (api->http_fd == JNET_SOCKET_INVALID ||
            jnet_socket_bind_loopback(api->http_fd, config->http_port,
                                      &bound) != JNET_OK ||
            jnet_socket_listen(api->http_fd, 16) != JNET_OK ||
            jnet_socket_set_nonblock(api->http_fd, 1) != JNET_OK ||
            jnet_reactor_add(api->reactor, api->http_fd, JNET_REACTOR_READ,
                             api_listener_event, api, &api->http_handle) !=
                JNET_OK) {
            jnet_api_destroy(api);
            return JNET_ERR_IO;
        }
        api->http_port = bound;
        if (bound_http_port != NULL) {
            *bound_http_port = bound;
        }
    }

#ifndef _WIN32
    if (config->unix_path != NULL) {
        int fd;
        struct sockaddr_un addr;

        if (strlen(config->unix_path) >= sizeof(addr.sun_path)) {
            jnet_api_destroy(api);
            return JNET_ERR_LIMIT;
        }
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) {
            jnet_api_destroy(api);
            return JNET_ERR_IO;
        }
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", config->unix_path);
        {
            struct stat st;

            if (lstat(config->unix_path, &st) == 0 && !S_ISSOCK(st.st_mode)) {
                close(fd);
                jnet_api_destroy(api);
                return JNET_ERR_INVALID;
            }
        }
        (void)unlink(config->unix_path);
        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
            listen(fd, 16) != 0 ||
            chmod(config->unix_path, 0600) != 0 ||
            jnet_socket_set_nonblock((jnet_socket)fd, 1) != JNET_OK ||
            jnet_reactor_add(api->reactor, (jnet_socket)fd, JNET_REACTOR_READ,
                             api_listener_event, api, &api->unix_handle) !=
                JNET_OK) {
            close(fd);
            (void)unlink(config->unix_path);
            jnet_api_destroy(api);
            return JNET_ERR_IO;
        }
        api->unix_fd = (jnet_socket)fd;
        snprintf(api->unix_path, sizeof(api->unix_path), "%s",
                 config->unix_path);
    }
#endif

    *out = api;
    return JNET_OK;
}

void jnet_api_destroy(jnet_api *api)
{
    size_t i;

    if (api == NULL) {
        return;
    }
    for (i = 0; i < API_MAX_CONNS; ++i) {
        api_conn_forget(api, &api->conns[i]);
    }
    if (api->http_handle != 0) {
        (void)jnet_reactor_remove(api->reactor, api->http_handle);
    }
    if (api->http_fd != JNET_SOCKET_INVALID) {
        jnet_socket_close(api->http_fd);
    }
#ifndef _WIN32
    if (api->unix_handle != 0) {
        (void)jnet_reactor_remove(api->reactor, api->unix_handle);
    }
    if (api->unix_fd != JNET_SOCKET_INVALID) {
        jnet_socket_close(api->unix_fd);
    }
    if (api->unix_path[0] != '\0') {
        (void)unlink(api->unix_path);
    }
#endif
    jnet_secure_zero(api->token, sizeof(api->token));
    free(api);
}
