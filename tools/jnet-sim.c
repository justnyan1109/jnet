/*
 * jnet-sim: interactive routing simulator with a tiny embedded HTTP server.
 *
 * The process owns one jnet_sim, advances it from the reactor loop and serves
 * a static web UI plus a small JSON API. It is intentionally single-threaded:
 * HTTP callbacks mutate the simulation between ticks.
 */

#include <jnet/jnet.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cli_parse.h"
#include "jnet_http_util.h"

#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

#define SIM_MAX_EVENTS 4096
#define SIM_MAX_NODES 512
#define SIM_SNAPSHOT_LINKS 4096
#define HTTP_MAX_CONNS 16
#define HTTP_REQ_MAX 16384
#define HTTP_RESP_MAX (256u * 1024u)

typedef struct sim_state sim_state;

typedef struct http_conn {
    jnet_socket fd;
    jnet_reactor_handle handle;
    char req[HTTP_REQ_MAX];
    size_t req_len;
    char *resp;
    size_t resp_len;
    size_t resp_off;
    int replied;
} http_conn;

struct sim_state {
    jnet_reactor *reactor;
    jnet_sim *sim;
    const jnet_route_algo_ops *algo;
    char algo_name[32];
    char crypto_name[32];
    jnet_time_ms tick_ms;
    jnet_time_ms latency_ms;
    uint32_t loss_ppm;
    uint32_t duplicate_ppm;
    jnet_time_ms jitter_ms;
    unsigned speed_pct;
    jnet_time_ms crypto_delay_ms;
    size_t crypto_overhead;
    char web_root[512];
    char instances_file[512];
    jnet_socket http_fd;
    jnet_reactor_handle http_handle;
    uint16_t http_port;
    http_conn conns[HTTP_MAX_CONNS];
    uint64_t next_request_id;
    int running;
};

static sim_state g_state;
static jnet_sim_event g_events[SIM_MAX_EVENTS];
static uint64_t g_event_last;

static jnet_time_ms wall_ms(void)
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

static void id_hex(const jnet_node_id *id, char out[65])
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        out[i * 2u] = hex[id->bytes[i] >> 4];
        out[i * 2u + 1u] = hex[id->bytes[i] & 0x0fu];
    }
    out[64] = '\0';
}

static const char *event_name(jnet_sim_event_type type)
{
    switch (type) {
    case JNET_SIM_EVENT_NODE_ADDED:        return "node_added";
    case JNET_SIM_EVENT_NODE_REMOVED:      return "node_removed";
    case JNET_SIM_EVENT_LINK_ADDED:        return "link_added";
    case JNET_SIM_EVENT_LINK_REMOVED:      return "link_removed";
    case JNET_SIM_EVENT_LINK_DOWN:         return "link_down";
    case JNET_SIM_EVENT_PACKET_SENT:       return "packet_sent";
    case JNET_SIM_EVENT_PACKET_DELIVERED:  return "packet_delivered";
    case JNET_SIM_EVENT_PACKET_DROPPED:    return "packet_dropped";
    case JNET_SIM_EVENT_PACKET_DUPLICATED: return "packet_duplicated";
    case JNET_SIM_EVENT_LOOKUP:            return "lookup";
    case JNET_SIM_EVENT_PARENT_CHANGED:    return "parent_changed";
    default:                               return "unknown";
    }
}

static void on_sim_event(void *ctx, const jnet_sim_event *ev)
{
    (void)ctx;
    if (ev == NULL || ev->seq == 0) {
        return;
    }
    g_events[ev->seq % SIM_MAX_EVENTS] = *ev;
    if (ev->seq > g_event_last) {
        g_event_last = ev->seq;
    }
}

static int appendf(char *buf, size_t cap, size_t *used, const char *fmt, ...)
{
    va_list ap;
    int n;

    if (*used >= cap) {
        return 0;
    }
    va_start(ap, fmt);
    n = vsnprintf(buf + *used, cap - *used, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap - *used) {
        return 0;
    }
    *used += (size_t)n;
    return 1;
}

static const jnet_route_algo_ops *algo_by_name(const char *name)
{
    if (name != NULL && strcmp(name, "tree") == 0) {
        return jnet_route_algo_tree();
    }
    if (name != NULL && (strcmp(name, "full") == 0 ||
                         strcmp(name, "ironwood_full") == 0)) {
        return jnet_route_algo_ironwood_full();
    }
    return jnet_route_algo_ironwood();
}

static void crypto_by_name(const char *name, jnet_time_ms *delay,
                           size_t *overhead)
{
    if (name != NULL && strcmp(name, "classic") == 0) {
        *delay = 0;
        *overhead = 0;
    } else if (name != NULL && strcmp(name, "paranoid") == 0) {
        *delay = 6;
        *overhead = 160;
    } else {
        *delay = 2;
        *overhead = 48;
    }
}

static int add_node(sim_state *st)
{
    jnet_node_id id;
    jnet_route_config cfg;
    int index;

    if (jnet_sim_node_slots(st->sim) >= SIM_MAX_NODES) {
        return -1;
    }
    if (jnet_crypto_random(id.bytes, sizeof(id.bytes)) != JNET_OK) {
        return -1;
    }
    cfg = jnet_route_config_default(id);
    cfg.announce_interval_ms = 100;
    cfg.parent_timeout_ms = 500;
    cfg.parent_hold_ms = 300;
    cfg.lookup_timeout_ms = 1500;
    cfg.max_links = 64;
    cfg.max_payload = 2048;
    index = jnet_sim_add_node_config(st->sim, id, st->algo, &cfg);
    return index;
}

static int add_link(sim_state *st, int a, int b, jnet_time_ms latency,
                    uint32_t loss_ppm)
{
    if (a == b) {
        return -1;
    }
    return jnet_sim_add_link_ex(st->sim, a, b, latency, loss_ppm);
}

static void seed_topology(sim_state *st, int nodes)
{
    int i;

    if (nodes < 0) {
        nodes = 0;
    }
    if (nodes > SIM_MAX_NODES) {
        nodes = SIM_MAX_NODES;
    }
    for (i = 0; i < nodes; ++i) {
        (void)add_node(st);
    }
    for (i = 0; i < nodes; ++i) {
        (void)add_link(st, i, (i + 1) % nodes, st->latency_ms, 0);
    }
    if (nodes >= 5) {
        for (i = 0; i < nodes; i += 3) {
            (void)add_link(st, i, (i + 2) % nodes, st->latency_ms + 2u, 0);
        }
    }
    if (nodes > 0) {
        (void)jnet_sim_converge(st->sim, 250, 5000, NULL);
    }
}

static void sim_reset(sim_state *st, int nodes)
{
    if (st->sim != NULL) {
        jnet_sim_destroy(st->sim);
    }
    g_event_last = 0;
    memset(g_events, 0, sizeof(g_events));
    st->sim = jnet_sim_create(st->tick_ms, st->latency_ms, NULL);
    if (st->sim == NULL) {
        return;
    }
    jnet_sim_set_event_cb(st->sim, on_sim_event, st);
    jnet_sim_set_loss(st->sim, st->loss_ppm);
    jnet_sim_set_duplicate(st->sim, st->duplicate_ppm);
    jnet_sim_set_jitter(st->sim, st->jitter_ms);
    jnet_sim_set_crypto(st->sim, st->crypto_delay_ms, st->crypto_overhead);
    seed_topology(st, nodes);
    /* The startup convergence is setup noise, not user traffic. */
    memset(g_events, 0, sizeof(g_events));
    g_event_last = 0;
}

/* ------------------------------------------------------------------ HTTP */

static void http_conn_forget(sim_state *st, http_conn *conn)
{
    if (conn->handle != 0) {
        (void)jnet_reactor_remove(st->reactor, conn->handle);
    }
    if (conn->fd != JNET_SOCKET_INVALID) {
        jnet_socket_close(conn->fd);
    }
    free(conn->resp);
    memset(conn, 0, sizeof(*conn));
    conn->fd = JNET_SOCKET_INVALID;
}

static void http_reply_raw(http_conn *conn, int code, const char *reason,
                           const char *type, const char *body, size_t len)
{
    int n;

    conn->resp = (char *)malloc(HTTP_RESP_MAX);
    if (conn->resp == NULL) {
        return;
    }
    n = snprintf(conn->resp, HTTP_RESP_MAX,
                 "HTTP/1.1 %d %s\r\n"
                 "Content-Type: %s\r\n"
                 "Content-Length: %zu\r\n"
                 "Cache-Control: no-store\r\n"
                 "Connection: close\r\n"
                 "\r\n",
                 code, reason, type, len);
    if (n < 0 || (size_t)n + len >= HTTP_RESP_MAX) {
        free(conn->resp);
        conn->resp = NULL;
        return;
    }
    if (len != 0) {
        memcpy(conn->resp + n, body, len);
    }
    conn->resp_len = (size_t)n + len;
    conn->resp_off = 0;
    conn->replied = 1;
}

static void http_reply(http_conn *conn, int code, const char *reason,
                       const char *type, const char *body)
{
    http_reply_raw(conn, code, reason, type, body, strlen(body));
}

static void http_json_error(http_conn *conn, int code, const char *message)
{
    char body[512];
    int n = snprintf(body, sizeof(body),
                     "{\"ok\":false,\"error\":\"%s\"}", message);

    if (n < 0) {
        return;
    }
    http_reply(conn, code, code == 400 ? "Bad Request" : "Error",
               "application/json; charset=utf-8", body);
}

static int http_request_line(const char *req, char *method, size_t mcap,
                             char *path, size_t pcap)
{
    const char *a = strchr(req, ' ');
    const char *b;
    size_t len;

    if (a == NULL) {
        return 0;
    }
    len = (size_t)(a - req);
    if (len == 0 || len >= mcap) {
        return 0;
    }
    memcpy(method, req, len);
    method[len] = '\0';
    b = strchr(a + 1, ' ');
    if (b == NULL) {
        return 0;
    }
    len = (size_t)(b - (a + 1));
    if (len == 0 || len >= pcap) {
        return 0;
    }
    memcpy(path, a + 1, len);
    path[len] = '\0';
    return 1;
}

static const char *query_value(const char *path, const char *key,
                               char *out, size_t cap)
{
    const char *p = strchr(path, '?');
    size_t klen = strlen(key);

    if (p == NULL) {
        return NULL;
    }
    ++p;
    while (*p != '\0') {
        const char *eq = strchr(p, '=');
        const char *amp = strchr(p, '&');
        size_t n;

        if (eq == NULL || (amp != NULL && eq > amp)) {
            break;
        }
        if ((size_t)(eq - p) == klen && strncmp(p, key, klen) == 0) {
            n = amp != NULL ? (size_t)(amp - eq - 1) : strlen(eq + 1);
            if (n >= cap) {
                n = cap - 1u;
            }
            memcpy(out, eq + 1, n);
            out[n] = '\0';
            return out;
        }
        if (amp == NULL) {
            break;
        }
        p = amp + 1;
    }
    return NULL;
}

static int read_file(const char *path, char **out, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    long len;
    char *buf;

    if (f == NULL) {
        return 0;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return 0;
    }
    len = ftell(f);
    if (len < 0 || len > (long)HTTP_RESP_MAX) {
        fclose(f);
        return 0;
    }
    rewind(f);
    buf = (char *)malloc((size_t)len + 1u);
    if (buf == NULL) {
        fclose(f);
        return 0;
    }
    if (len != 0 && fread(buf, 1, (size_t)len, f) != (size_t)len) {
        free(buf);
        fclose(f);
        return 0;
    }
    buf[len] = '\0';
    fclose(f);
    *out = buf;
    *out_len = (size_t)len;
    return 1;
}

static const char *mime_type(const char *path)
{
    const char *dot = strrchr(path, '.');

    if (dot == NULL) {
        return "application/octet-stream";
    }
    if (strcmp(dot, ".html") == 0 || strcmp(dot, ".htm") == 0) {
        return "text/html; charset=utf-8";
    }
    if (strcmp(dot, ".js") == 0) {
        return "text/javascript; charset=utf-8";
    }
    if (strcmp(dot, ".css") == 0) {
        return "text/css; charset=utf-8";
    }
    if (strcmp(dot, ".svg") == 0) {
        return "image/svg+xml";
    }
    if (strcmp(dot, ".json") == 0) {
        return "application/json; charset=utf-8";
    }
    if (strcmp(dot, ".png") == 0) {
        return "image/png";
    }
    return "application/octet-stream";
}

static void serve_static(sim_state *st, http_conn *conn, const char *path)
{
    char clean[1024];
    char file[1600];
    const char *rel = path;
    const char *query;
    size_t rel_len;
    char *body = NULL;
    size_t len = 0;

    query = strchr(path, '?');
    rel_len = query != NULL ? (size_t)(query - path) : strlen(path);
    if (rel_len == 1u && path[0] == '/') {
        rel = "/index.html";
        rel_len = strlen(rel);
    }
    if (strstr(path, "..") != NULL || strchr(path, '\\') != NULL ||
        strchr(path, ':') != NULL || rel_len >= sizeof(clean)) {
        http_json_error(conn, 400, "bad path");
        return;
    }
    memcpy(clean, rel[0] == '/' ? rel + 1 : rel,
           rel[0] == '/' ? rel_len - 1u : rel_len);
    clean[rel[0] == '/' ? rel_len - 1u : rel_len] = '\0';
    snprintf(file, sizeof(file), "%s/%s", st->web_root, clean);
    if (!read_file(file, &body, &len)) {
        http_json_error(conn, 404, "not found");
        return;
    }
    http_reply_raw(conn, 200, "OK", mime_type(file), body, len);
    free(body);
}

static void serve_live_instances(sim_state *st, http_conn *conn)
{
    char *body = NULL;
    size_t len = 0;

    if (!read_file(st->instances_file, &body, &len)) {
        http_reply(conn, 200, "OK", "application/json; charset=utf-8",
                   "{\"ok\":true,\"version\":1,\"instances\":[]}\n");
        return;
    }
    http_reply_raw(conn, 200, "OK", "application/json; charset=utf-8", body,
                   len);
    free(body);
}

static void handle_state(sim_state *st, http_conn *conn)
{
    char *buf = (char *)malloc(HTTP_RESP_MAX);
    size_t used = 0;
    int i;
    int node_emitted = 0;
    int link_emitted = 0;
    jnet_sim_stats stats;
    int ok = 1;

#define APPEND_STATE(...)                                                     \
    do {                                                                      \
        if (!appendf(buf, HTTP_RESP_MAX, &used, __VA_ARGS__)) {               \
            ok = 0;                                                           \
        }                                                                     \
    } while (0)

    if (buf == NULL) {
        http_json_error(conn, 500, "out of memory");
        return;
    }
    stats = jnet_sim_get_stats(st->sim);
    APPEND_STATE(
            "{\"now\":%llu,\"speed_pct\":%u,\"algo\":\"%s\","
            "\"crypto\":\"%s\",\"params\":{\"tick_ms\":%llu,"
            "\"latency_ms\":%llu,\"loss_ppm\":%u,\"jitter_ms\":%llu,"
            "\"duplicate_ppm\":%u},\"nodes\":[",
            (unsigned long long)jnet_sim_now(st->sim), st->speed_pct,
            st->algo_name, st->crypto_name,
            (unsigned long long)st->tick_ms,
            (unsigned long long)st->latency_ms, st->loss_ppm,
            (unsigned long long)st->jitter_ms, st->duplicate_ppm);
    for (i = 0; i < jnet_sim_node_slots(st->sim); ++i) {
        jnet_sim_node_info node;
        char hex[65];

        if (!jnet_sim_get_node(st->sim, i, &node)) {
            continue;
        }
        id_hex(&node.id, hex);
        if (node_emitted++ != 0) {
            APPEND_STATE(",");
        }
        APPEND_STATE("{\"i\":%d,\"id\":\"%s\",\"parent\":%d}", i, hex,
                     node.parent);
    }
    APPEND_STATE("],\"links\":[");
    for (i = 0; i < jnet_sim_link_count(st->sim); ++i) {
        jnet_sim_link_info link;

        if (!jnet_sim_get_link(st->sim, i, &link)) {
            continue;
        }
        if (link_emitted++ != 0) {
            APPEND_STATE(",");
        }
        APPEND_STATE("{\"id\":%u,\"a\":%d,\"b\":%d,\"up\":%s,"
                     "\"latency_ms\":%llu,\"loss_ppm\":%u}",
                     (unsigned)link.id, link.a, link.b,
                     link.up ? "true" : "false",
                     (unsigned long long)link.latency_ms, link.loss_ppm);
    }
    APPEND_STATE(
            "],\"stats\":{\"enqueued\":%llu,\"delivered\":%llu,"
            "\"dropped\":%llu,\"duplicated\":%llu,\"queue_dropped\":%llu,"
            "\"parent_changes\":%llu,\"lookup_started\":%llu,"
            "\"lookup_ok\":%llu,\"lookup_timeout\":%llu,"
            "\"lookup_no_route\":%llu,\"nodes_without_parent\":%llu}}",
            (unsigned long long)stats.packets_enqueued,
            (unsigned long long)stats.packets_delivered,
            (unsigned long long)stats.packets_dropped,
            (unsigned long long)stats.packets_duplicated,
            (unsigned long long)stats.packets_queue_dropped,
            (unsigned long long)stats.parent_changes,
            (unsigned long long)stats.lookup_started,
            (unsigned long long)stats.lookup_ok,
            (unsigned long long)stats.lookup_timeout,
            (unsigned long long)stats.lookup_no_route,
            (unsigned long long)stats.nodes_without_parent);
#undef APPEND_STATE
    if (!ok) {
        free(buf);
        http_json_error(conn, 500, "response too large");
        return;
    }
    http_reply_raw(conn, 200, "OK", "application/json; charset=utf-8", buf,
                   used);
    free(buf);
}

static void handle_events(sim_state *st, http_conn *conn, const char *path)
{
    char value[32];
    uint64_t since = 0;
    uint64_t seq;
    uint64_t first;
    uint64_t begin;
    char *buf = (char *)malloc(HTTP_RESP_MAX);
    size_t used = 0;
    int count = 0;
    int ok = 1;

#define APPEND_EVENT(...)                                                     \
    do {                                                                      \
        if (!appendf(buf, HTTP_RESP_MAX, &used, __VA_ARGS__)) {               \
            ok = 0;                                                           \
        }                                                                     \
    } while (0)

    (void)st;
    if (buf == NULL) {
        http_json_error(conn, 500, "out of memory");
        return;
    }
    if (query_value(path, "since", value, sizeof(value)) != NULL) {
        since = strtoull(value, NULL, 10);
    }
    first = g_event_last >= SIM_MAX_EVENTS ? g_event_last - SIM_MAX_EVENTS + 1u : 1u;
    if (since < first - 1u) {
        since = first - 1u;
    }
    begin = since + 1u;
    if (g_event_last >= 1000u && begin < g_event_last - 999u) {
        begin = g_event_last - 999u;
    }
    APPEND_EVENT("{\"last\":%llu,\"events\":[",
                 (unsigned long long)g_event_last);
    for (seq = begin; seq <= g_event_last; ++seq) {
        const jnet_sim_event *ev = &g_events[seq % SIM_MAX_EVENTS];

        if (ev->seq != seq) {
            continue;
        }
        if (count++ != 0) {
            APPEND_EVENT(",");
        }
        APPEND_EVENT("{\"seq\":%llu,\"at\":%llu,\"type\":\"%s\",\"from\":%d,"
                     "\"to\":%d,\"link\":%u,\"len\":%zu,\"request_id\":%llu,"
                     "\"status\":%d,\"pkt\":%u}",
                     (unsigned long long)ev->seq,
                     (unsigned long long)ev->at,
                     event_name(ev->type), ev->from, ev->to,
                     (unsigned)ev->link, ev->len,
                     (unsigned long long)ev->request_id,
                     (int)ev->status, (unsigned)ev->packet_class);
        if (count >= 1000 || !ok) {
            break;
        }
    }
    APPEND_EVENT("]}");
#undef APPEND_EVENT
    if (!ok) {
        free(buf);
        http_json_error(conn, 500, "response too large");
        return;
    }
    http_reply_raw(conn, 200, "OK", "application/json; charset=utf-8", buf,
                   used);
    free(buf);
}

static void handle_node(sim_state *st, http_conn *conn, const char *body)
{
    char algo[32];
    char hex[65];
    jnet_node_id id;
    int index;

    if (jnet_json_get_string(body, "algo", algo, sizeof(algo))) {
        st->algo = algo_by_name(algo);
        snprintf(st->algo_name, sizeof(st->algo_name), "%s", algo);
    }
    index = add_node(st);
    if (index < 0) {
        http_json_error(conn, 500, "cannot add node");
        return;
    }
    {
        jnet_sim_node_info node;

        if (!jnet_sim_get_node(st->sim, index, &node)) {
            http_json_error(conn, 500, "node lookup failed");
            return;
        }
        id = node.id;
    }
    id_hex(&id, hex);
    {
        char out[256];
        snprintf(out, sizeof(out), "{\"ok\":true,\"index\":%d,\"id\":\"%s\"}",
                 index, hex);
        http_reply(conn, 200, "OK", "application/json; charset=utf-8", out);
    }
}

static void handle_link(sim_state *st, http_conn *conn, const char *body)
{
    int a = -1;
    int b = -1;
    uint64_t latency = st->latency_ms;
    uint64_t loss = 0;
    int id;

    if (!jnet_json_get_int(body, "a", &a) ||
        !jnet_json_get_int(body, "b", &b) ||
        jnet_sim_node_count(st->sim) == 0) {
        http_json_error(conn, 400, "a and b are required");
        return;
    }
    (void)jnet_json_get_uint64(body, "latency_ms", &latency);
    (void)jnet_json_get_uint64(body, "loss_ppm", &loss);
    if (loss > 1000000u || latency > 60000u) {
        http_json_error(conn, 400, "link parameter out of range");
        return;
    }
    id = add_link(st, a, b, (jnet_time_ms)latency, (uint32_t)loss);
    if (id < 0) {
        http_json_error(conn, 400, "cannot add link");
        return;
    }
    {
        char out[128];
        snprintf(out, sizeof(out), "{\"ok\":true,\"link\":%d}", id);
        http_reply(conn, 200, "OK", "application/json; charset=utf-8", out);
    }
}

static void handle_node_delete(sim_state *st, http_conn *conn,
                               const char *body)
{
    int index = -1;

    if (!jnet_json_get_int(body, "index", &index) ||
        jnet_sim_remove_node(st->sim, index) != JNET_OK) {
        http_json_error(conn, 400, "cannot remove node");
        return;
    }
    http_reply(conn, 200, "OK", "application/json; charset=utf-8",
               "{\"ok\":true}");
}

static void handle_link_delete(sim_state *st, http_conn *conn,
                               const char *body)
{
    int id = 0;

    if (!jnet_json_get_int(body, "id", &id) ||
        jnet_sim_remove_link(st->sim, id) != JNET_OK) {
        http_json_error(conn, 400, "cannot remove link");
        return;
    }
    http_reply(conn, 200, "OK", "application/json; charset=utf-8",
               "{\"ok\":true}");
}

static void handle_link_down(sim_state *st, http_conn *conn, const char *body)
{
    int id = 0;

    if (!jnet_json_get_int(body, "id", &id) || id <= 0) {
        http_json_error(conn, 400, "id is required");
        return;
    }
    jnet_sim_link_down(st->sim, id);
    http_reply(conn, 200, "OK", "application/json; charset=utf-8",
               "{\"ok\":true}");
}

static void handle_send(sim_state *st, http_conn *conn, const char *body)
{
    int from = -1;
    int to = -1;
    char payload[2048];
    jnet_sim_node_info node;
    jnet_status status;

    if (!jnet_json_get_int(body, "from", &from) ||
        !jnet_json_get_int(body, "to", &to) ||
        !jnet_sim_get_node(st->sim, to, &node)) {
        http_json_error(conn, 400, "from and to are required");
        return;
    }
    if (!jnet_json_get_string(body, "payload", payload, sizeof(payload))) {
        snprintf(payload, sizeof(payload), "hello %llu",
                 (unsigned long long)++st->next_request_id);
    }
    status = jnet_sim_send(st->sim, from, &node.id,
                           (const uint8_t *)payload, strlen(payload));
    if (status != JNET_OK) {
        char out[160];
        snprintf(out, sizeof(out),
                 "{\"ok\":false,\"error\":\"send failed\",\"status\":%d}",
                 (int)status);
        http_reply(conn, 400, "Bad Request", "application/json; charset=utf-8",
                   out);
        return;
    }
    http_reply(conn, 200, "OK", "application/json; charset=utf-8",
               "{\"ok\":true}");
}

static void handle_ping(sim_state *st, http_conn *conn, const char *body)
{
    int from = -1;
    int to = -1;
    char payload[64];
    jnet_sim_node_info node;
    uint64_t request_id;

    if (!jnet_json_get_int(body, "from", &from) ||
        !jnet_json_get_int(body, "to", &to) ||
        !jnet_sim_get_node(st->sim, to, &node)) {
        http_json_error(conn, 400, "from and to are required");
        return;
    }
    request_id = ++st->next_request_id;
    (void)jnet_sim_lookup(st->sim, from, &node.id, request_id);
    snprintf(payload, sizeof(payload), "ping:%llu",
             (unsigned long long)request_id);
    (void)jnet_sim_send(st->sim, from, &node.id,
                        (const uint8_t *)payload, strlen(payload));
    {
        char out[160];
        snprintf(out, sizeof(out),
                 "{\"ok\":true,\"request_id\":%llu}",
                 (unsigned long long)request_id);
        http_reply(conn, 200, "OK", "application/json; charset=utf-8", out);
    }
}

static void handle_params(sim_state *st, http_conn *conn, const char *body)
{
    uint64_t value;
    char text[32];

    if (jnet_json_get_uint64(body, "loss_ppm", &value)) {
        st->loss_ppm = value > 1000000u ? 1000000u : (uint32_t)value;
        jnet_sim_set_loss(st->sim, st->loss_ppm);
    }
    if (jnet_json_get_uint64(body, "jitter_ms", &value)) {
        st->jitter_ms = (jnet_time_ms)value;
        jnet_sim_set_jitter(st->sim, st->jitter_ms);
    }
    if (jnet_json_get_uint64(body, "duplicate_ppm", &value)) {
        st->duplicate_ppm = value > 1000000u ? 1000000u : (uint32_t)value;
        jnet_sim_set_duplicate(st->sim, st->duplicate_ppm);
    }
    if (jnet_json_get_uint64(body, "speed_pct", &value)) {
        st->speed_pct = value < 10u ? 10u : (value > 800u ? 800u : (unsigned)value);
    }
    if (jnet_json_get_uint64(body, "latency_ms", &value)) {
        st->latency_ms = (jnet_time_ms)value;
        jnet_sim_set_latency(st->sim, st->latency_ms);
    }
    if (jnet_json_get_string(body, "algo", text, sizeof(text))) {
        st->algo = algo_by_name(text);
        snprintf(st->algo_name, sizeof(st->algo_name), "%s", text);
    }
    if (jnet_json_get_string(body, "crypto", text, sizeof(text))) {
        snprintf(st->crypto_name, sizeof(st->crypto_name), "%s", text);
        crypto_by_name(text, &st->crypto_delay_ms, &st->crypto_overhead);
        jnet_sim_set_crypto(st->sim, st->crypto_delay_ms,
                            st->crypto_overhead);
    }
    http_reply(conn, 200, "OK", "application/json; charset=utf-8",
               "{\"ok\":true}");
}

static void handle_reset(sim_state *st, http_conn *conn, const char *body)
{
    uint64_t value;
    char text[32];
    int nodes = 6;

    if (jnet_json_get_uint64(body, "nodes", &value)) {
        nodes = value > SIM_MAX_NODES ? SIM_MAX_NODES : (int)value;
    }
    if (jnet_json_get_uint64(body, "tick_ms", &value) && value >= 1u) {
        st->tick_ms = (jnet_time_ms)value;
    }
    if (jnet_json_get_uint64(body, "latency_ms", &value)) {
        st->latency_ms = (jnet_time_ms)value;
    }
    if (jnet_json_get_string(body, "algo", text, sizeof(text))) {
        st->algo = algo_by_name(text);
        snprintf(st->algo_name, sizeof(st->algo_name), "%s", text);
    }
    if (jnet_json_get_string(body, "crypto", text, sizeof(text))) {
        snprintf(st->crypto_name, sizeof(st->crypto_name), "%s", text);
        crypto_by_name(text, &st->crypto_delay_ms, &st->crypto_overhead);
    }
    sim_reset(st, nodes);
    http_reply(conn, 200, "OK", "application/json; charset=utf-8",
               "{\"ok\":true}");
}

static void handle_recompute(sim_state *st, http_conn *conn)
{
    jnet_node_id ids[SIM_MAX_NODES];
    jnet_sim_link_info links[SIM_SNAPSHOT_LINKS];
    int node_map[SIM_MAX_NODES];
    int node_count = 0;
    int link_count = 0;
    int i;

    for (i = 0; i < SIM_MAX_NODES; ++i) {
        node_map[i] = -1;
    }
    for (i = 0; i < jnet_sim_node_slots(st->sim); ++i) {
        jnet_sim_node_info node;

        if (jnet_sim_get_node(st->sim, i, &node) &&
            node_count < SIM_MAX_NODES) {
            node_map[i] = node_count;
            ids[node_count++] = node.id;
        }
    }
    for (i = 0; i < jnet_sim_link_count(st->sim) &&
                link_count < SIM_SNAPSHOT_LINKS; ++i) {
        jnet_sim_link_info link;

        if (jnet_sim_get_link(st->sim, i, &link) &&
            link.a >= 0 && link.a < SIM_MAX_NODES &&
            link.b >= 0 && link.b < SIM_MAX_NODES &&
            node_map[link.a] >= 0 && node_map[link.b] >= 0) {
            link.a = node_map[link.a];
            link.b = node_map[link.b];
            links[link_count++] = link;
        }
    }
    jnet_sim_destroy(st->sim);
    st->sim = jnet_sim_create(st->tick_ms, st->latency_ms, NULL);
    if (st->sim == NULL) {
        http_json_error(conn, 500, "cannot rebuild sim");
        return;
    }
    jnet_sim_set_event_cb(st->sim, on_sim_event, st);
    jnet_sim_set_loss(st->sim, st->loss_ppm);
    jnet_sim_set_duplicate(st->sim, st->duplicate_ppm);
    jnet_sim_set_jitter(st->sim, st->jitter_ms);
    jnet_sim_set_crypto(st->sim, st->crypto_delay_ms, st->crypto_overhead);
    for (i = 0; i < node_count; ++i) {
        (void)jnet_sim_add_node(st->sim, ids[i], st->algo);
    }
    for (i = 0; i < link_count; ++i) {
        (void)jnet_sim_add_link_ex(st->sim, links[i].a, links[i].b,
                                   links[i].latency_ms, links[i].loss_ppm);
    }
    memset(g_events, 0, sizeof(g_events));
    g_event_last = 0;
    (void)jnet_sim_converge(st->sim, 250, 5000, NULL);
    http_reply(conn, 200, "OK", "application/json; charset=utf-8",
               "{\"ok\":true}");
}

static void handle_converge(sim_state *st, http_conn *conn)
{
    jnet_time_ms elapsed = 0;
    jnet_status status = jnet_sim_converge(st->sim, 250, 5000, &elapsed);
    char out[160];

    snprintf(out, sizeof(out),
             "{\"ok\":%s,\"elapsed_ms\":%llu,\"status\":%d}",
             status == JNET_OK ? "true" : "false",
             (unsigned long long)elapsed, (int)status);
    http_reply(conn, 200, "OK", "application/json; charset=utf-8", out);
}

static void http_dispatch(sim_state *st, http_conn *conn, const char *method,
                          const char *path, const char *body)
{
    if (strcmp(method, "OPTIONS") == 0) {
        http_reply(conn, 204, "No Content", "text/plain", "");
        return;
    }
    if (strcmp(path, "/api/live") == 0 && strcmp(method, "GET") == 0) {
        serve_live_instances(st, conn);
    } else if (strcmp(path, "/api/state") == 0) {
        handle_state(st, conn);
    } else if (strcmp(path, "/api/events") == 0 ||
               strncmp(path, "/api/events?", 12) == 0) {
        handle_events(st, conn, path);
    } else if (strcmp(path, "/api/node") == 0 && strcmp(method, "POST") == 0) {
        handle_node(st, conn, body);
    } else if (strcmp(path, "/api/link") == 0 && strcmp(method, "POST") == 0) {
        handle_link(st, conn, body);
    } else if (strcmp(path, "/api/node_delete") == 0 &&
               strcmp(method, "POST") == 0) {
        handle_node_delete(st, conn, body);
    } else if (strcmp(path, "/api/link_delete") == 0 &&
               strcmp(method, "POST") == 0) {
        handle_link_delete(st, conn, body);
    } else if (strcmp(path, "/api/link_down") == 0 &&
               strcmp(method, "POST") == 0) {
        handle_link_down(st, conn, body);
    } else if (strcmp(path, "/api/send") == 0 && strcmp(method, "POST") == 0) {
        handle_send(st, conn, body);
    } else if (strcmp(path, "/api/ping") == 0 && strcmp(method, "POST") == 0) {
        handle_ping(st, conn, body);
    } else if (strcmp(path, "/api/params") == 0 &&
               strcmp(method, "POST") == 0) {
        handle_params(st, conn, body);
    } else if (strcmp(path, "/api/reset") == 0 && strcmp(method, "POST") == 0) {
        handle_reset(st, conn, body);
    } else if (strcmp(path, "/api/recompute") == 0 &&
               strcmp(method, "POST") == 0) {
        handle_recompute(st, conn);
    } else if (strcmp(path, "/api/converge") == 0 &&
               strcmp(method, "POST") == 0) {
        handle_converge(st, conn);
    } else if (strncmp(path, "/api/", 5) == 0) {
        http_json_error(conn, 404, "unknown endpoint");
    } else {
        serve_static(st, conn, path);
    }
}

static void http_conn_read(sim_state *st, http_conn *conn)
{
    for (;;) {
        size_t got = 0;
        jnet_status status;
        char *end;
        size_t header_len;
        size_t content_len;

        if (conn->req_len >= sizeof(conn->req) - 1u) {
            http_json_error(conn, 413, "request too large");
            (void)jnet_reactor_update(st->reactor, conn->handle,
                                      JNET_REACTOR_WRITE);
            return;
        }
        status = jnet_socket_read(conn->fd, conn->req + conn->req_len,
                                  sizeof(conn->req) - 1u - conn->req_len, &got);
        if (status == JNET_ERR_AGAIN) {
            return;
        }
        if (status != JNET_OK || got == 0) {
            http_conn_forget(st, conn);
            return;
        }
        conn->req_len += got;
        conn->req[conn->req_len] = '\0';
        end = strstr(conn->req, "\r\n\r\n");
        if (end == NULL) {
            continue;
        }
        header_len = (size_t)(end - conn->req) + 4u;
        if (!jhu_content_length(conn->req, &content_len)) {
            http_json_error(conn, 400, "bad content-length");
            (void)jnet_reactor_update(st->reactor, conn->handle,
                                      JNET_REACTOR_WRITE);
            return;
        }
        if (content_len > sizeof(conn->req) - 1u - header_len) {
            http_json_error(conn, 413, "body too large");
            (void)jnet_reactor_update(st->reactor, conn->handle,
                                      JNET_REACTOR_WRITE);
            return;
        }
        if (conn->req_len < header_len + content_len) {
            continue;
        }
        {
            char method[16];
            char path[512];
            char body[HTTP_REQ_MAX];

            conn->req[header_len + content_len] = '\0';
            if (!http_request_line(conn->req, method, sizeof(method), path,
                                   sizeof(path))) {
                http_json_error(conn, 400, "bad request");
            } else if (!jhu_host_allowed(conn->req)) {
                http_json_error(conn, 403, "forbidden host");
            } else if (strcmp(method, "POST") == 0 &&
                       !jhu_origin_allowed(conn->req)) {
                http_json_error(conn, 403, "forbidden origin");
            } else if (strcmp(method, "POST") == 0 &&
                       !jhu_content_type_json(conn->req)) {
                http_json_error(conn, 415, "want application/json");
            } else {
                size_t body_len = content_len;

                if (body_len >= sizeof(body)) {
                    body_len = sizeof(body) - 1u;
                }
                memcpy(body, conn->req + header_len, body_len);
                body[body_len] = '\0';
                http_dispatch(st, conn, method, path, body);
            }
        }
        (void)jnet_reactor_update(st->reactor, conn->handle,
                                  JNET_REACTOR_WRITE);
        return;
    }
}

static void http_conn_event(void *ctx, jnet_reactor_handle handle, int events)
{
    sim_state *st = (sim_state *)ctx;
    http_conn *conn = NULL;
    size_t i;

    (void)handle;
    for (i = 0; i < HTTP_MAX_CONNS; ++i) {
        if (st->conns[i].handle == handle) {
            conn = &st->conns[i];
            break;
        }
    }
    if (conn == NULL || conn->fd == JNET_SOCKET_INVALID) {
        return;
    }
    if (events & JNET_REACTOR_ERROR) {
        http_conn_forget(st, conn);
        return;
    }
    if ((events & JNET_REACTOR_READ) && !conn->replied) {
        http_conn_read(st, conn);
        if (conn->fd == JNET_SOCKET_INVALID) {
            return;
        }
    }
    if (conn->replied &&
        ((events & JNET_REACTOR_WRITE) || conn->resp_off < conn->resp_len)) {
        while (conn->resp_off < conn->resp_len) {
            size_t written = 0;
            jnet_status status = jnet_socket_write(
                conn->fd, conn->resp + conn->resp_off,
                conn->resp_len - conn->resp_off, &written);

            if (status == JNET_ERR_AGAIN) {
                return;
            }
            if (status != JNET_OK || written == 0) {
                http_conn_forget(st, conn);
                return;
            }
            conn->resp_off += written;
        }
        http_conn_forget(st, conn);
    }
}

static void http_accept(sim_state *st)
{
    for (;;) {
        jnet_socket client = JNET_SOCKET_INVALID;
        size_t i;
        http_conn *slot = NULL;

        if (jnet_socket_accept(st->http_fd, &client) != JNET_OK) {
            return;
        }
        if (jnet_socket_set_nonblock(client, 1) != JNET_OK) {
            jnet_socket_close(client);
            continue;
        }
        for (i = 0; i < HTTP_MAX_CONNS; ++i) {
            if (st->conns[i].fd == JNET_SOCKET_INVALID) {
                slot = &st->conns[i];
                break;
            }
        }
        if (slot == NULL) {
            jnet_socket_close(client);
            continue;
        }
        memset(slot, 0, sizeof(*slot));
        slot->fd = client;
        if (jnet_reactor_add(st->reactor, client, JNET_REACTOR_READ,
                             http_conn_event, st, &slot->handle) != JNET_OK) {
            jnet_socket_close(client);
            slot->fd = JNET_SOCKET_INVALID;
        }
    }
}

static void http_listener_event(void *ctx, jnet_reactor_handle handle,
                                int events)
{
    sim_state *st = (sim_state *)ctx;

    (void)handle;
    if (events & JNET_REACTOR_ERROR) {
        return;
    }
    if (events & JNET_REACTOR_READ) {
        http_accept(st);
    }
}

static jnet_status http_start(sim_state *st, uint16_t port, uint16_t *bound)
{
    jnet_status status;

    st->http_fd = jnet_socket_create_tcp();
    if (st->http_fd == JNET_SOCKET_INVALID) {
        return JNET_ERR_IO;
    }
    (void)jnet_socket_set_nonblock(st->http_fd, 1);
    status = jnet_socket_bind_loopback(st->http_fd, port, bound);
    if (status != JNET_OK) {
        jnet_socket_close(st->http_fd);
        st->http_fd = JNET_SOCKET_INVALID;
        return status;
    }
    status = jnet_socket_listen(st->http_fd, 16);
    if (status != JNET_OK) {
        jnet_socket_close(st->http_fd);
        st->http_fd = JNET_SOCKET_INVALID;
        return status;
    }
    status = jnet_reactor_add(st->reactor, st->http_fd, JNET_REACTOR_READ,
                              http_listener_event, st, &st->http_handle);
    if (status != JNET_OK) {
        jnet_socket_close(st->http_fd);
        st->http_fd = JNET_SOCKET_INVALID;
        return status;
    }
    st->http_port = *bound;
    return JNET_OK;
}

static void usage(const char *argv0)
{
    printf("usage: %s [options]\n"
           "  --listen HOST:PORT   HTTP listen address (default 127.0.0.1:7600)\n"
           "  --web-root DIR       static web root (default docs/sim)\n"
           "  --instances-file PATH  live instances registry\n"
           "                       (default $JNET_INSTANCES_FILE or jnet-instances.json)\n"
           "  --nodes N            initial node count (default 6)\n"
           "  --algo NAME          ironwood|tree|full (default ironwood)\n"
           "  --tick MS            simulation tick (default 10)\n"
           "  --latency MS         default link latency (default 5)\n"
           "  --loss PPM           initial loss in parts per million\n"
           "  --speed PCT          simulation speed percent (default 100)\n"
           "  --help\n",
           argv0);
}

static int parse_listen(const char *text, char *host, size_t host_cap,
                        uint16_t *port)
{
    const char *colon = strrchr(text, ':');
    size_t len;

    if (colon == NULL) {
        return 0;
    }
    len = (size_t)(colon - text);
    if (len == 0 || len >= host_cap) {
        return 0;
    }
    memcpy(host, text, len);
    host[len] = '\0';
    *port = cli_u16("host:port", colon + 1, 1, 65535);
    return *port != 0;
}

int main(int argc, char **argv)
{
    sim_state *st = &g_state;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    char host[64] = "127.0.0.1";
    uint16_t port = 7600;
    uint16_t bound = 0;
    int nodes = 6;
    int i;
    jnet_time_ms last_wall;
    jnet_status status;

    memset(st, 0, sizeof(*st));
    st->algo = jnet_route_algo_ironwood();
    snprintf(st->algo_name, sizeof(st->algo_name), "ironwood");
    snprintf(st->crypto_name, sizeof(st->crypto_name), "hybrid");
    snprintf(st->web_root, sizeof(st->web_root), "docs/sim");
    {
        const char *env_file = getenv("JNET_INSTANCES_FILE");

        snprintf(st->instances_file, sizeof(st->instances_file), "%s",
                 env_file != NULL && env_file[0] != '\0'
                     ? env_file
                     : "jnet-instances.json");
    }
    st->tick_ms = 10;
    st->latency_ms = 5;
    st->speed_pct = 100;
    st->crypto_delay_ms = 2;
    st->crypto_overhead = 48;
    st->running = 1;
    for (i = 0; i < HTTP_MAX_CONNS; ++i) {
        st->conns[i].fd = JNET_SOCKET_INVALID;
    }

    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--listen") == 0 && i + 1 < argc) {
            if (!parse_listen(argv[++i], host, sizeof(host), &port)) {
                fprintf(stderr, "bad --listen\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--web-root") == 0 && i + 1 < argc) {
            snprintf(st->web_root, sizeof(st->web_root), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--instances-file") == 0 &&
                   i + 1 < argc) {
            snprintf(st->instances_file, sizeof(st->instances_file), "%s",
                     argv[++i]);
        } else if (strcmp(argv[i], "--nodes") == 0 && i + 1 < argc) {
            nodes = cli_int("--nodes", argv[++i], 1, SIM_MAX_NODES);
        } else if (strcmp(argv[i], "--algo") == 0 && i + 1 < argc) {
            st->algo = algo_by_name(argv[++i]);
            snprintf(st->algo_name, sizeof(st->algo_name), "%s", argv[i]);
        } else if (strcmp(argv[i], "--tick") == 0 && i + 1 < argc) {
            st->tick_ms =
                (jnet_time_ms)cli_u32("--tick", argv[++i], 1, 60000);
            if (st->tick_ms == 0) {
                st->tick_ms = 1;
            }
        } else if (strcmp(argv[i], "--latency") == 0 && i + 1 < argc) {
            st->latency_ms =
                (jnet_time_ms)cli_u32("--latency", argv[++i], 0, 60000);
        } else if (strcmp(argv[i], "--loss") == 0 && i + 1 < argc) {
            st->loss_ppm = cli_u32("--loss", argv[++i], 0, 1000000);
        } else if (strcmp(argv[i], "--speed") == 0 && i + 1 < argc) {
            st->speed_pct = cli_u32("--speed", argv[++i], 1, 1000000);
        } else if (strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (strcmp(host, "127.0.0.1") != 0 && strcmp(host, "localhost") != 0) {
        fprintf(stderr, "jnet-sim only listens on loopback\n");
        return 2;
    }

    if (jnet_net_init() != JNET_OK || jnet_crypto_init() != JNET_OK) {
        fprintf(stderr, "jnet init failed\n");
        return 1;
    }
    status = jnet_reactor_create(&rcfg, &st->reactor);
    if (status != JNET_OK) {
        fprintf(stderr, "reactor create failed: %s\n", jnet_status_str(status));
        return 1;
    }
    sim_reset(st, nodes);
    if (st->sim == NULL) {
        fprintf(stderr, "sim create failed\n");
        return 1;
    }
    status = http_start(st, port, &bound);
    if (status != JNET_OK) {
        fprintf(stderr, "http listen failed: %s\n", jnet_status_str(status));
        return 1;
    }
    printf("jnet-sim listening on http://%s:%u\n", host, (unsigned)bound);
    printf("web root: %s\n", st->web_root);
    fflush(stdout);

    last_wall = wall_ms();
    while (st->running) {
        jnet_time_ms now;
        jnet_time_ms delta;

        (void)jnet_reactor_run_once(st->reactor, 20);
        now = wall_ms();
        delta = now - last_wall;
        last_wall = now;
        if (delta > 250u) {
            delta = 250u;
        }
        if (delta != 0) {
            jnet_time_ms step = (jnet_time_ms)((uint64_t)delta *
                                               st->speed_pct / 100u);

            if (step != 0) {
                jnet_sim_run_until(st->sim, jnet_sim_now(st->sim) + step);
            }
        }
    }

    for (i = 0; i < HTTP_MAX_CONNS; ++i) {
        if (st->conns[i].fd != JNET_SOCKET_INVALID) {
            http_conn_forget(st, &st->conns[i]);
        }
    }
    if (st->http_handle != 0) {
        (void)jnet_reactor_remove(st->reactor, st->http_handle);
    }
    if (st->http_fd != JNET_SOCKET_INVALID) {
        jnet_socket_close(st->http_fd);
    }
    jnet_sim_destroy(st->sim);
    jnet_reactor_destroy(st->reactor);
    jnet_net_cleanup();
    return 0;
}
