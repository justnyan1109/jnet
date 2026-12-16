#ifndef JNET_API_INTERNAL_H
#define JNET_API_INTERNAL_H

#include <jnet/api.h>
#include <jnet/net.h>

#include <stddef.h>
#include <time.h>

#define API_MAX_CONNS 8
#define API_REQ_MAX 4096
#define API_RESP_MAX 65536
#define API_BODY_MAX 49152
#define API_PATH_MAX 512

typedef struct api_conn {
    jnet_socket fd;
    jnet_reactor_handle handle;
    char req[API_REQ_MAX];
    size_t req_len;
    char resp[API_RESP_MAX];
    size_t resp_len;
    size_t resp_off;
    int replied;
} api_conn;

struct jnet_api {
    jnet_reactor *reactor;
    jnet_node *node;
    const jnet_node_id *self;
    char role[32];
    char token[512];
    time_t created;
    jnet_socket http_fd;
    jnet_reactor_handle http_handle;
    uint16_t http_port;
#ifndef _WIN32
    char unix_path[API_PATH_MAX];
    jnet_socket unix_fd;
    jnet_reactor_handle unix_handle;
#endif
    api_conn conns[API_MAX_CONNS];
};

/* Shared HTTP helpers (api_http.c). */
void api_id_hex(const jnet_node_id *id, char out[65]);
void api_id_ipv6(const jnet_node_id *id, char out[64]);
int api_append(char *buf, size_t cap, size_t *used, const char *fmt, ...);
void api_conn_forget(jnet_api *api, api_conn *conn);
void api_reply_type(api_conn *conn, int code, const char *reason,
                    const char *type, const char *body);
void api_reply(api_conn *conn, int code, const char *reason,
               const char *body);
int api_token_ok(const jnet_api *api, const char *req);
int api_origin_allowed(const char *req);
int api_host_allowed(const char *req);
int api_content_type_json(const char *req);
int api_content_length(const char *req, size_t *out);
const char *api_header(const char *req, const char *name, size_t *len_out);
int api_parse_id(const char *text, jnet_node_id *id);

/* Endpoint dispatch (api_state.c / api_control.c). */
const char *api_transport_name(jnet_transport_kind kind);
const char *api_route_stat_name(jnet_route_stat stat);
int api_metrics(const jnet_api *api, char *body, size_t cap);
void api_handle_get(jnet_api *api, api_conn *conn, const char *path,
                    const char *query);
void api_handle_post(jnet_api *api, api_conn *conn, const char *path,
                     const char *request_body);

#endif /* JNET_API_INTERNAL_H */
