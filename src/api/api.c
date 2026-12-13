#include "jnet/api.h"

#include <jnet/address.h>
#include <jnet/crypto.h>
#include <jnet/json.h>
#include <jnet/net.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef _WIN32
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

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

static void api_id_hex(const jnet_node_id *id, char out[65])
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        out[i * 2u] = hex[id->bytes[i] >> 4];
        out[i * 2u + 1u] = hex[id->bytes[i] & 0x0fu];
    }
    out[JNET_NODE_ID_SIZE * 2u] = '\0';
}

static void api_id_ipv6(const jnet_node_id *id, char out[64])
{
    uint8_t addr[16];

    out[0] = '\0';
    if (jnet_address_ipv6(id, addr) == JNET_OK) {
        (void)jnet_address_ipv6_format(addr, out, 64);
    }
}

static int api_append(char *buf, size_t cap, size_t *used, const char *fmt, ...)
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

static void api_conn_forget(jnet_api *api, api_conn *conn)
{
    if (conn->handle != 0) {
        (void)jnet_reactor_remove(api->reactor, conn->handle);
    }
    if (conn->fd != JNET_SOCKET_INVALID) {
        jnet_socket_close(conn->fd);
    }
    jnet_secure_zero(conn->req, sizeof(conn->req));
    jnet_secure_zero(conn->resp, sizeof(conn->resp));
    memset(conn, 0, sizeof(*conn));
    conn->fd = JNET_SOCKET_INVALID;
}

static int api_origin_allowed(const char *req)
{
    const char *p;
    const char *host;
    char origin[160];
    size_t len;
    unsigned a = 0;
    unsigned b = 0;
    unsigned c = 0;
    unsigned d = 0;

    p = strstr(req != NULL ? req : "", "\r\nOrigin: ");
    if (p == NULL) {
        p = strstr(req != NULL ? req : "", "\r\norigin: ");
    }
    if (p == NULL) {
        return 1; /* non-browser client: curl, jnetctl, tests */
    }
    p += 10;
    len = strcspn(p, "\r\n");
    if (len == 0 || len >= sizeof(origin)) {
        return 0;
    }
    memcpy(origin, p, len);
    origin[len] = '\0';
    if (strncmp(origin, "http://", 7) == 0) {
        host = origin + 7;
    } else if (strncmp(origin, "https://", 8) == 0) {
        host = origin + 8;
    } else {
        return 0;
    }
    if ((strncmp(host, "127.0.0.1", 9) == 0 ||
         strncmp(host, "localhost", 9) == 0) &&
        (host[9] == ':' || host[9] == '\0')) {
        return 1;
    }
    if (strncmp(host, "[::1]", 5) == 0 &&
        (host[5] == ':' || host[5] == '\0')) {
        return 1;
    }
    if (sscanf(host, "%u.%u.%u.%u", &a, &b, &c, &d) == 4) {
        if (a == 127 || a == 10 ||
            (a == 192 && b == 168) ||
            (a == 172 && b >= 16 && b <= 31)) {
            return 1;
        }
    }
    return 0;
}

static void api_reply_type(api_conn *conn, int code, const char *reason,
                           const char *content_type, const char *body)
{
    const char *cors = api_origin_allowed(conn->req)
                           ? "Access-Control-Allow-Origin: *\r\n"
                           : "";
    int n = snprintf(conn->resp, sizeof(conn->resp),
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: %s\r\n"
                     "Content-Length: %zu\r\n"
                     "%s"
                     "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
                     "Access-Control-Allow-Headers: Content-Type, Authorization\r\n"
                     "Connection: close\r\n"
                     "\r\n"
                     "%s",
                     code, reason, content_type, strlen(body), cors, body);

    if (n < 0 || (size_t)n >= sizeof(conn->resp)) {
        static const char fallback[] =
            "{\"ok\":false,\"error\":\"response too large\"}";
        n = snprintf(conn->resp, sizeof(conn->resp),
                     "HTTP/1.1 500 Internal Server Error\r\n"
                     "Content-Type: application/json\r\n"
                     "Content-Length: %zu\r\n"
                     "%s"
                     "Connection: close\r\n\r\n"
                     "%s",
                     strlen(fallback), cors, fallback);
    }
    conn->resp_len = n > 0 ? (size_t)n : 0;
    conn->resp_off = 0;
    conn->replied = 1;
}

static void api_reply(api_conn *conn, int code, const char *reason,
                      const char *body)
{
    api_reply_type(conn, code, reason, "application/json", body);
}

static int api_token_ok(const jnet_api *api, const char *req)
{
    const char *p;
    const char *end;
    size_t len;
    size_t token_len;
    size_t i;
    unsigned char diff = 0;

    if (api->token[0] == '\0') {
        return 1;
    }
    p = strstr(req, "\r\nAuthorization:");
    if (p == NULL) {
        p = strstr(req, "\r\nauthorization:");
    }
    if (p == NULL) {
        return 0;
    }
    p += strlen("\r\nAuthorization:");
    while (*p == ' ' || *p == '\t') {
        ++p;
    }
    if (strncmp(p, "Bearer ", 7) != 0) {
        return 0;
    }
    p += 7;
    end = strstr(p, "\r\n");
    len = end != NULL ? (size_t)(end - p) : strlen(p);
    token_len = strlen(api->token);
    if (len != token_len) {
        return 0;
    }
    for (i = 0; i < len; ++i) {
        diff |= (unsigned char)(p[i] ^ api->token[i]);
    }
    return diff == 0;
}

static size_t api_content_length(const char *req)
{
    const char *p = strstr(req, "Content-Length:");

    if (p == NULL) {
        p = strstr(req, "content-length:");
    }
    if (p == NULL) {
        return 0;
    }
    p += strlen("Content-Length:");
    while (*p == ' ' || *p == '\t') {
        ++p;
    }
    return (size_t)strtoul(p, NULL, 10);
}

static int api_parse_id(const char *text, jnet_node_id *id)
{
    size_t i;

    if (text == NULL || strlen(text) != 64u) {
        return 0;
    }
    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        int hi;
        int lo;
        int a = text[i * 2u];
        int b = text[i * 2u + 1u];

        hi = a >= '0' && a <= '9' ? a - '0'
             : a >= 'a' && a <= 'f' ? a - 'a' + 10
             : a >= 'A' && a <= 'F' ? a - 'A' + 10
                                    : -1;
        lo = b >= '0' && b <= '9' ? b - '0'
             : b >= 'a' && b <= 'f' ? b - 'a' + 10
             : b >= 'A' && b <= 'F' ? b - 'A' + 10
                                    : -1;
        if (hi < 0 || lo < 0) {
            return 0;
        }
        id->bytes[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static int api_status(const jnet_api *api, char *body, size_t cap)
{
    char id[65];
    char ipv6[64] = "";
    size_t used = 0;
    time_t now = time(NULL);

    if (api->self != NULL) {
        api_id_hex(api->self, id);
        api_id_ipv6(api->self, ipv6);
    } else {
        id[0] = '\0';
    }
    if (!api_append(body, cap, &used,
                    "{\"ok\":true,\"role\":\"%s\",\"node_id\":\"%s\","
                    "\"ipv6\":\"%s\",\"peers\":%zu,\"sessions\":%zu,"
                    "\"uptime_s\":%lld}\n",
                    api->role, id, ipv6,
                    jnet_node_list_peers(api->node, NULL, 0),
                    jnet_node_session_count(api->node),
                    (long long)(now >= api->created ? now - api->created : 0))) {
        return 0;
    }
    return 1;
}

static int api_identity(const jnet_api *api, char *body, size_t cap)
{
    char id[65];
    char ipv6[64] = "";
    uint8_t addr[16];
    size_t used = 0;

    if (api->self != NULL) {
        api_id_hex(api->self, id);
    } else {
        id[0] = '\0';
    }
    if (api->self != NULL && jnet_address_ipv6(api->self, addr) == JNET_OK) {
        (void)jnet_address_ipv6_format(addr, ipv6, sizeof(ipv6));
    }
    if (!api_append(body, cap, &used,
                    "{\"node_id\":\"%s\",\"ipv6\":\"%s\"}\n", id, ipv6)) {
        return 0;
    }
    return 1;
}

static const char *api_transport_name(jnet_transport_kind kind)
{
    switch (kind) {
    case JNET_TRANSPORT_UDP:  return "udp";
    case JNET_TRANSPORT_QUIC: return "quic";
    case JNET_TRANSPORT_TCP:
    default:                  return "tcp";
    }
}

static int api_peers(const jnet_api *api, char *body, size_t cap)
{
    size_t count = jnet_node_peer_stats_count(api->node);
    size_t used = 0;
    size_t i;

    if (!api_append(body, cap, &used, "{\"peers\":[")) {
        return 0;
    }
    for (i = 0; i < count; ++i) {
        jnet_node_peer_stats st;
        char id[65];
        char ipv6[64] = "";
        int session;

        if (jnet_node_peer_stats_get(api->node, i, &st) != JNET_OK) {
            continue;
        }
        api_id_hex(&st.id, id);
        api_id_ipv6(&st.id, ipv6);
        session = jnet_node_session_is_established(api->node, &st.id);
        if (!api_append(body, cap, &used,
                        "%s{\"id\":\"%s\",\"ipv6\":\"%s\",\"link\":%u,\"up\":%s,"
                        "\"epoch\":%u,\"transport\":\"%s\","
                        "\"bytes_sent\":%llu,\"bytes_received\":%llu,"
                        "\"rtt_ms\":%u,\"last_rx_ms\":%u,"
                        "\"datagrams_sent\":%llu,"
                        "\"datagrams_received\":%llu,"
                        "\"transport_retransmits\":%llu,"
                        "\"transport_duplicates\":%llu,"
                        "\"transport_dropped\":%llu,\"session\":%s}",
                        i == 0 ? "" : ",", id, ipv6, (unsigned)st.link,
                        st.up ? "true" : "false", (unsigned)st.epoch,
                        api_transport_name(st.transport),
                        (unsigned long long)st.bytes_sent,
                        (unsigned long long)st.bytes_received,
                        (unsigned)st.rtt_ms, (unsigned)st.last_rx_ms,
                        (unsigned long long)st.transport_stats.datagrams_sent,
                        (unsigned long long)
                            st.transport_stats.datagrams_received,
                        (unsigned long long)st.transport_stats.retransmits,
                        (unsigned long long)st.transport_stats.duplicates,
                        (unsigned long long)st.transport_stats.dropped,
                        session ? "true" : "false")) {
            return 0;
        }
    }
    return api_append(body, cap, &used, "]}\n");
}

static int api_sessions(const jnet_api *api, char *body, size_t cap)
{
    jnet_node_peer_info peers[JNET_NODE_MAX_LINKS];
    size_t count = jnet_node_list_peers(api->node, peers,
                                        sizeof(peers) / sizeof(peers[0]));
    size_t used = 0;
    size_t i;
    int first = 1;

    if (!api_append(body, cap, &used, "{\"sessions\":[")) {
        return 0;
    }
    for (i = 0; i < count; ++i) {
        char id[65];
        char ipv6[64] = "";

        if (!peers[i].session_established) {
            continue;
        }
        api_id_hex(&peers[i].id, id);
        api_id_ipv6(&peers[i].id, ipv6);
        if (!api_append(body, cap, &used,
                        "%s{\"peer\":\"%s\",\"ipv6\":\"%s\","
                        "\"established\":true}",
                        first ? "" : ",", id, ipv6)) {
            return 0;
        }
        first = 0;
    }
    return api_append(body, cap, &used, "]}\n");
}

#define API_MAP_MAX 96u

static size_t api_query_size(const char *query, const char *name, size_t def)
{
    size_t name_len = strlen(name);
    const char *p = query;

    while (p != NULL && *p != '\0') {
        const char *end = strchr(p, '&');
        size_t part_len = end != NULL ? (size_t)(end - p) : strlen(p);

        if (part_len > name_len && p[name_len] == '=' &&
            strncmp(p, name, name_len) == 0) {
            unsigned long v = strtoul(p + name_len + 1, NULL, 10);

            return (size_t)v;
        }
        p = end != NULL ? end + 1 : NULL;
    }
    return def;
}

static int api_map(const jnet_api *api, char *body, size_t cap,
                   size_t offset, size_t limit)
{
    jnet_map_entry *entries = NULL;
    size_t total = jnet_node_map_snapshot(api->node, NULL, 0);
    size_t max = total < API_MAP_MAX ? total : API_MAP_MAX;
    size_t used = 0;
    size_t emitted = 0;
    size_t i;

    if (limit == 0 || limit > API_MAP_MAX) {
        limit = API_MAP_MAX;
    }
    if (max != 0) {
        entries = (jnet_map_entry *)calloc(max, sizeof(*entries));
        if (entries == NULL) {
            return 0;
        }
        (void)jnet_node_map_snapshot(api->node, entries, max);
    }
    if (!api_append(body, cap, &used,
                    "{\"map\":[")) {
        free(entries);
        return 0;
    }
    for (i = offset; i < max && emitted < limit; ++i) {
        char id[65];
        char parent[65] = "";
        char root[65] = "";
        char ipv6[64] = "";
        size_t j;

        if (jnet_node_id_is_zero(&entries[i].id)) {
            continue;
        }
        api_id_hex(&entries[i].id, id);
        if (!jnet_node_id_is_zero(&entries[i].parent)) {
            api_id_hex(&entries[i].parent, parent);
        }
        if (!jnet_node_id_is_zero(&entries[i].root)) {
            api_id_hex(&entries[i].root, root);
        }
        if (jnet_address_ipv6_format(entries[i].ipv6, ipv6,
                                     sizeof(ipv6)) != JNET_OK) {
            ipv6[0] = '\0';
        }
        if (!api_append(body, cap, &used,
                        "%s{\"id\":\"%s\",\"parent\":\"%s\",\"root\":\"%s\","
                        "\"coords\":[",
                        emitted == 0 ? "" : ",", id, parent, root)) {
            free(entries);
            return 0;
        }
        for (j = 0; j < entries[i].coords_len &&
                    j < JNET_MAP_MAX_COORDS; ++j) {
            if (!api_append(body, cap, &used, "%s%llu", j == 0 ? "" : ",",
                            (unsigned long long)entries[i].coords[j])) {
                free(entries);
                return 0;
            }
        }
        if (!api_append(body, cap, &used,
                        "],\"depth\":%u,\"latency_ms\":%u,"
                        "\"last_seen_ms\":%llu,\"flags\":%u,"
                        "\"ipv6\":\"%s\"}",
                        (unsigned)entries[i].depth,
                        (unsigned)entries[i].latency_ms,
                        (unsigned long long)entries[i].last_seen_ms,
                        (unsigned)entries[i].flags, ipv6)) {
            free(entries);
            return 0;
        }
        ++emitted;
    }
    free(entries);
    return api_append(body, cap, &used,
                      "],\"total\":%zu,\"offset\":%zu,\"truncated\":%s}\n",
                      total, offset,
                      total > offset + emitted ? "true" : "false");
}

static const char *api_route_stat_name(jnet_route_stat stat)
{
    switch (stat) {
    case JNET_ROUTE_STAT_LOOKUP_START: return "lookup_start";
    case JNET_ROUTE_STAT_LOOKUP_OK: return "lookup_ok";
    case JNET_ROUTE_STAT_LOOKUP_TIMEOUT: return "lookup_timeout";
    case JNET_ROUTE_STAT_LOOKUP_NO_ROUTE: return "lookup_no_route";
    case JNET_ROUTE_STAT_LOOKUP_BROKEN: return "lookup_broken";
    case JNET_ROUTE_STAT_LOOKUP_DEAD_END: return "lookup_dead_end";
    case JNET_ROUTE_STAT_LOOKUP_TTL: return "lookup_ttl";
    case JNET_ROUTE_STAT_LOOKUP_PATH_FULL: return "lookup_path_full";
    case JNET_ROUTE_STAT_NOTIFY_REVERSE_MISS: return "notify_reverse_miss";
    case JNET_ROUTE_STAT_DATA_BROKEN: return "data_broken";
    case JNET_ROUTE_STAT_LOOKUP_HIT: return "lookup_hit";
    case JNET_ROUTE_STAT_LOOKUP_DEAD_ROOT: return "lookup_dead_root";
    case JNET_ROUTE_STAT_LOOKUP_DEAD_INCOMING: return "lookup_dead_incoming";
    case JNET_ROUTE_STAT_PATH_STALE: return "path_stale";
    case JNET_ROUTE_STAT_COORD_DATA: return "coord_data";
    case JNET_ROUTE_STAT_COORD_ROUTE: return "coord_route";
    case JNET_ROUTE_STAT_COORD_FALLBACK: return "coord_fallback";
    case JNET_ROUTE_STAT_COORD_NO_ROOT: return "coord_no_root";
    case JNET_ROUTE_STAT_COORD_NO_CHILD: return "coord_no_child";
    case JNET_ROUTE_STAT_COORD_NO_PARENT: return "coord_no_parent";
    case JNET_ROUTE_STAT_DATA_RUMOR: return "data_rumor";
    case JNET_ROUTE_STAT_ANNOUNCE_STALE: return "announce_stale";
    case JNET_ROUTE_STAT_LOOKUP_THROTTLED: return "lookup_throttled";
    case JNET_ROUTE_STAT_SIGNED_INFO_OK: return "signed_info_ok";
    case JNET_ROUTE_STAT_SIGNED_INFO_BAD: return "signed_info_bad";
    default: return "unknown";
    }
}

static int api_routes(const jnet_api *api, char *body, size_t cap)
{
    jnet_route_entry *entries = NULL;
    size_t total = jnet_node_route_snapshot(api->node, NULL, 0);
    size_t max = total < API_MAP_MAX ? total : API_MAP_MAX;
    size_t used = 0;
    size_t i;

    if (max != 0) {
        entries = (jnet_route_entry *)calloc(max, sizeof(*entries));
        if (entries == NULL) {
            return 0;
        }
        (void)jnet_node_route_snapshot(api->node, entries, max);
    }
    if (!api_append(body, cap, &used, "{\"routes\":[")) {
        free(entries);
        return 0;
    }
    for (i = 0; i < max; ++i) {
        char dst[65];
        char next[65];
        char dst_v6[64] = "";

        api_id_hex(&entries[i].dst, dst);
        api_id_hex(&entries[i].next, next);
        api_id_ipv6(&entries[i].dst, dst_v6);
        if (!api_append(body, cap, &used,
                        "%s{\"dst\":\"%s\",\"dst_ipv6\":\"%s\","
                        "\"next\":\"%s\",\"expires_ms\":%llu}",
                        i == 0 ? "" : ",", dst, dst_v6, next,
                        (unsigned long long)entries[i].expires_ms)) {
            free(entries);
            return 0;
        }
    }
    free(entries);
    return api_append(body, cap, &used, "],\"total\":%zu}\n", total);
}

static const char *api_stream_state(jnet_node_stream_state state)
{
    switch (state) {
    case JNET_NODE_STREAM_SYN_SENT: return "syn_sent";
    case JNET_NODE_STREAM_OPENING:  return "opening";
    case JNET_NODE_STREAM_OPEN:     return "open";
    case JNET_NODE_STREAM_CLOSING:  return "closing";
    case JNET_NODE_STREAM_RESET:    return "reset";
    case JNET_NODE_STREAM_CLOSED:
    default:                        return "closed";
    }
}

static int api_streams(const jnet_api *api, char *body, size_t cap)
{
    jnet_node_stream_info *streams = NULL;
    size_t total = jnet_node_stream_list(api->node, NULL, 0);
    size_t max = total < API_MAP_MAX ? total : API_MAP_MAX;
    size_t used = 0;
    size_t i;

    if (max != 0) {
        streams = (jnet_node_stream_info *)calloc(max, sizeof(*streams));
        if (streams == NULL) {
            return 0;
        }
        (void)jnet_node_stream_list(api->node, streams, max);
    }
    if (!api_append(body, cap, &used, "{\"streams\":[")) {
        free(streams);
        return 0;
    }
    for (i = 0; i < max; ++i) {
        const jnet_node_stream_stats *st = &streams[i].stats;
        char peer[65];
        char peer_v6[64] = "";

        api_id_hex(&streams[i].peer, peer);
        api_id_ipv6(&streams[i].peer, peer_v6);
        if (!api_append(body, cap, &used,
                        "%s{\"id\":%u,\"peer\":\"%s\","
                        "\"peer_ipv6\":\"%s\",\"state\":\"%s\","
                        "\"cwnd\":%zu,\"ssthresh\":%zu,\"rwnd\":%zu,"
                        "\"srtt_ms\":%u,\"rttvar_ms\":%u,\"rto_ms\":%u,"
                        "\"bytes_sent\":%llu,\"bytes_acked\":%llu,"
                        "\"retransmits\":%llu,\"sacked_segments\":%llu,"
                        "\"duplicate_acks\":%u,\"out_of_order\":%zu}",
                        i == 0 ? "" : ",", (unsigned)streams[i].id,
                        peer, peer_v6, api_stream_state(streams[i].state),
                        st->cwnd, st->ssthresh, st->rwnd, st->srtt_ms,
                        st->rttvar_ms, st->rto_ms,
                        (unsigned long long)st->bytes_sent,
                        (unsigned long long)st->bytes_acked,
                        (unsigned long long)st->retransmits,
                        (unsigned long long)st->sacked_segments,
                        st->duplicate_acks, st->out_of_order_segments)) {
            free(streams);
            return 0;
        }
    }
    free(streams);
    return api_append(body, cap, &used, "],\"total\":%zu}\n", total);
}

static int api_policy(const jnet_api *api, char *body, size_t cap)
{
    jnet_node_id blocked[API_MAP_MAX];
    jnet_node_id revoked[API_MAP_MAX];
    size_t blocked_total = jnet_node_blocked_list(api->node, NULL, 0);
    size_t revoked_total = jnet_node_revoked_list(api->node, NULL, 0);
    size_t blocked_max = blocked_total < API_MAP_MAX ? blocked_total
                                                     : API_MAP_MAX;
    size_t revoked_max = revoked_total < API_MAP_MAX ? revoked_total
                                                     : API_MAP_MAX;
    size_t used = 0;
    size_t i;

    (void)jnet_node_blocked_list(api->node, blocked, blocked_max);
    (void)jnet_node_revoked_list(api->node, revoked, revoked_max);
    if (!api_append(body, cap, &used, "{\"blocked\":[")) {
        return 0;
    }
    for (i = 0; i < blocked_max; ++i) {
        char id[65];

        api_id_hex(&blocked[i], id);
        if (!api_append(body, cap, &used, "%s\"%s\"", i == 0 ? "" : ",", id)) {
            return 0;
        }
    }
    if (!api_append(body, cap, &used, "],\"revoked\":[")) {
        return 0;
    }
    for (i = 0; i < revoked_max; ++i) {
        char id[65];

        api_id_hex(&revoked[i], id);
        if (!api_append(body, cap, &used, "%s\"%s\"", i == 0 ? "" : ",", id)) {
            return 0;
        }
    }
    return api_append(body, cap, &used,
                      "],\"blocked_total\":%zu,\"revoked_total\":%zu}\n",
                      blocked_total, revoked_total);
}

static const char *api_alg_name(jnet_alg alg)
{
    switch (alg) {
    case JNET_ALG_KEM_X25519:                   return "x25519";
    case JNET_ALG_KEM_MLKEM768:                 return "ml-kem-768";
    case JNET_ALG_KEM_MLKEM1024:                return "ml-kem-1024";
    case JNET_ALG_KEM_HYBRID_X25519_MLKEM768:   return "hybrid-x25519-mlkem768";
    case JNET_ALG_KEM_X25519_MLKEM768_COMPOSED: return "composed";
    case JNET_ALG_AEAD_CHACHA20_POLY1305:       return "chacha20-poly1305";
    case JNET_ALG_AEAD_AES256_GCM:              return "aes256-gcm";
    case JNET_ALG_HASH_SHA256:                  return "sha256";
    case JNET_ALG_HASH_SHA512:                  return "sha512";
    case JNET_ALG_HASH_SHA3_256:                return "sha3-256";
    case JNET_ALG_KDF_HKDF_SHA256:              return "hkdf-sha256";
    case JNET_ALG_KDF_HKDF_SHA512:              return "hkdf-sha512";
    case JNET_ALG_KDF_ARGON2ID:                 return "argon2id";
    case JNET_ALG_NONE:
    default:                                    return "hybrid-default";
    }
}

static int api_config(const jnet_api *api, char *body, size_t cap)
{
    jnet_node_settings s = jnet_node_get_settings(api->node);

    return snprintf(body, cap,
                    "{\"transport\":\"%s\",\"routing\":%d,"
                    "\"kem\":\"%s\",\"aead\":\"%s\",\"hash\":\"%s\","
                    "\"kdf\":\"%s\","
                    "\"announce_interval_ms\":%u,"
                    "\"heartbeat_interval_ms\":%u,"
                    "\"parent_timeout_ms\":%u,\"stream_idle_ms\":%u,"
                    "\"delivery_timeout_ms\":%u,"
                    "\"rate_limit_candidate_pps\":%u,"
                    "\"rate_limit_key_pps\":%u,"
                    "\"rate_limit_lookup_pps\":%u,"
                    "\"rate_limit_announce_pps\":%u,"
                    "\"key_ttl_ms\":%u,\"max_links\":%u,"
                    "\"max_streams\":%u,\"max_keys\":%u,"
                    "\"disable_e2e\":%s,\"disable_sessions\":%s,"
                    "\"disable_route_ack\":%s,"
                    "\"disable_bloom_data\":%s,\"auto_punch\":%s}\n",
                    api_transport_name(s.transport), (int)s.routing,
                    api_alg_name(s.kem_alg), api_alg_name(s.aead_alg),
                    api_alg_name(s.hash_alg), api_alg_name(s.kdf_alg),
                    (unsigned)s.announce_interval_ms,
                    (unsigned)s.heartbeat_interval_ms,
                    (unsigned)s.parent_timeout_ms,
                    (unsigned)s.stream_idle_ms,
                    (unsigned)s.delivery_timeout_ms,
                    (unsigned)s.rate_limit_candidate_pps,
                    (unsigned)s.rate_limit_key_pps,
                    (unsigned)s.rate_limit_lookup_pps,
                    (unsigned)s.rate_limit_announce_pps,
                    (unsigned)s.key_ttl_ms,
                    (unsigned)s.max_links, (unsigned)s.max_streams,
                    (unsigned)s.max_keys, s.disable_e2e ? "true" : "false",
                    s.disable_sessions ? "true" : "false",
                    s.disable_route_ack ? "true" : "false",
                    s.disable_bloom_data ? "true" : "false",
                    s.auto_punch ? "true" : "false") > 0;
}

static const char *api_event_name(uint8_t type)
{
    switch (type) {
    case JNET_NODE_EVENT_SEND:      return "send";
    case JNET_NODE_EVENT_DELIVER:   return "deliver";
    case JNET_NODE_EVENT_LOOKUP:    return "lookup";
    case JNET_NODE_EVENT_LINK_UP:   return "link_up";
    case JNET_NODE_EVENT_LINK_DOWN: return "link_down";
    case JNET_NODE_EVENT_LINK_SEND: return "link_send";
    case JNET_NODE_EVENT_LINK_RECV: return "link_recv";
    default:                        return "unknown";
    }
}

static int api_events(const jnet_api *api, char *body, size_t cap,
                      uint64_t since)
{
    jnet_node_event events[128];
    uint64_t last = 0;
    size_t total = jnet_node_event_list(api->node, since, events,
                                        sizeof(events) / sizeof(events[0]),
                                        &last);
    size_t used = 0;
    size_t i;

    if (total > sizeof(events) / sizeof(events[0])) {
        total = sizeof(events) / sizeof(events[0]);
    }
    if (!api_append(body, cap, &used, "{\"last\":%llu,\"events\":[",
                    (unsigned long long)last)) {
        return 0;
    }
    for (i = 0; i < total; ++i) {
        char src[65];
        char dst[65];

        api_id_hex(&events[i].src, src);
        api_id_hex(&events[i].dst, dst);
        if (!api_append(body, cap, &used,
                        "%s{\"seq\":%llu,\"at\":%llu,\"type\":\"%s\","
                        "\"src\":\"%s\",\"dst\":\"%s\",\"link\":%u,"
                        "\"status\":%d,\"len\":%zu,\"pkt\":%u}",
                        i == 0 ? "" : ",", (unsigned long long)events[i].seq,
                        (unsigned long long)events[i].at,
                        api_event_name(events[i].type), src, dst,
                        (unsigned)events[i].link, (int)events[i].status,
                        events[i].len, (unsigned)events[i].packet_class)) {
            return 0;
        }
    }
    return api_append(body, cap, &used, "]}");
}

static int api_transport(const jnet_api *api, char *body, size_t cap)
{
    jnet_node_transport_summary s = jnet_node_get_transport_summary(api->node);

    return snprintf(body, cap,
                    "{\"transport\":\"%s\",\"links\":%zu,"
                    "\"datagrams_sent\":%llu,\"datagrams_received\":%llu,"
                    "\"bytes_sent\":%llu,\"bytes_received\":%llu,"
                    "\"retransmits\":%llu,\"duplicates\":%llu,"
                    "\"dropped\":%llu}\n",
                    api_transport_name(s.transport), s.links,
                    (unsigned long long)s.stats.datagrams_sent,
                    (unsigned long long)s.stats.datagrams_received,
                    (unsigned long long)s.stats.bytes_sent,
                    (unsigned long long)s.stats.bytes_received,
                    (unsigned long long)s.stats.retransmits,
                    (unsigned long long)s.stats.duplicates,
                    (unsigned long long)s.stats.dropped) > 0;
}

static const char *api_candidate_kind(uint8_t kind)
{
    switch (kind) {
    case JNET_NODE_CANDIDATE_SRFLX: return "srflx";
    case JNET_NODE_CANDIDATE_RELAY: return "relay";
    case JNET_NODE_CANDIDATE_HOST:
    default:                        return "host";
    }
}

static int api_candidates(const jnet_api *api, char *body, size_t cap)
{
    jnet_node_candidate_info *items = NULL;
    size_t total = jnet_node_candidate_list(api->node, NULL, 0);
    size_t max = total < API_MAP_MAX ? total : API_MAP_MAX;
    size_t used = 0;
    size_t i;

    if (max != 0) {
        items = (jnet_node_candidate_info *)calloc(max, sizeof(*items));
        if (items == NULL) {
            return 0;
        }
        (void)jnet_node_candidate_list(api->node, items, max);
    }
    if (!api_append(body, cap, &used, "{\"candidates\":[")) {
        free(items);
        return 0;
    }
    for (i = 0; i < max; ++i) {
        char peer[65];

        api_id_hex(&items[i].peer, peer);
        if (!api_append(body, cap, &used,
                        "%s{\"peer\":\"%s\",\"ip\":\"%s\",\"port\":%u,"
                        "\"kind\":\"%s\",\"priority\":%u,\"attempts\":%u,"
                        "\"expires_ms\":%llu}",
                        i == 0 ? "" : ",", peer, items[i].ip,
                        (unsigned)items[i].port,
                        api_candidate_kind(items[i].kind),
                        (unsigned)items[i].priority,
                        (unsigned)items[i].attempts,
                        (unsigned long long)items[i].expires_ms)) {
            free(items);
            return 0;
        }
    }
    free(items);
    return api_append(body, cap, &used, "],\"total\":%zu}\n", total);
}

static int api_metrics(const jnet_api *api, char *body, size_t cap)
{
    size_t used = 0;
    size_t peer_count = jnet_node_peer_stats_count(api->node);
    time_t now = time(NULL);
    long long uptime = now >= api->created ? (long long)(now - api->created) : 0;
    size_t i;

    if (!api_append(body, cap, &used,
                    "# HELP jnet_up 1 when the jnet tool is running.\n"
                    "# TYPE jnet_up gauge\n"
                    "jnet_up{role=\"%s\"} 1\n"
                    "# HELP jnet_uptime_seconds Process uptime in seconds.\n"
                    "# TYPE jnet_uptime_seconds gauge\n"
                    "jnet_uptime_seconds{role=\"%s\"} %lld\n"
                    "# HELP jnet_peers Current transport peers.\n"
                    "# TYPE jnet_peers gauge\n"
                    "jnet_peers{role=\"%s\"} %zu\n"
                    "# HELP jnet_sessions Current E2E sessions.\n"
                    "# TYPE jnet_sessions gauge\n"
                    "jnet_sessions{role=\"%s\"} %zu\n"
                    "# HELP jnet_blocked_peers Local policy blocks.\n"
                    "# TYPE jnet_blocked_peers gauge\n"
                    "jnet_blocked_peers{role=\"%s\"} %zu\n"
                    "# HELP jnet_revoked_peers Received revocation advisories.\n"
                    "# TYPE jnet_revoked_peers gauge\n"
                    "jnet_revoked_peers{role=\"%s\"} %zu\n",
                    api->role, api->role, uptime, api->role,
                    jnet_node_list_peers(api->node, NULL, 0), api->role,
                    jnet_node_session_count(api->node), api->role,
                    jnet_node_blocked_list(api->node, NULL, 0), api->role,
                    jnet_node_revoked_list(api->node, NULL, 0))) {
        return 0;
    }
    {
        jnet_node_nat_stats nat = jnet_node_get_nat_stats(api->node);
        jnet_node_rate_stats rate = jnet_node_get_rate_stats(api->node);

        if (!api_append(body, cap, &used,
                        "# HELP jnet_nat_candidates_received_total Candidate "
                        "records accepted.\n"
                        "# TYPE jnet_nat_candidates_received_total counter\n"
                        "jnet_nat_candidates_received_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_nat_punch_attempts_total Punch probes "
                        "sent.\n"
                        "# TYPE jnet_nat_punch_attempts_total counter\n"
                        "jnet_nat_punch_attempts_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_nat_relay_fallbacks_total RELAY candidate "
                        "fallbacks.\n"
                        "# TYPE jnet_nat_relay_fallbacks_total counter\n"
                        "jnet_nat_relay_fallbacks_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_nat_candidates_seen_total Candidate "
                        "payloads received before rate limiting.\n"
                        "# TYPE jnet_nat_candidates_seen_total counter\n"
                        "jnet_nat_candidates_seen_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_nat_candidates_sent_total Candidate "
                        "payloads sent.\n"
                        "# TYPE jnet_nat_candidates_sent_total counter\n"
                        "jnet_nat_candidates_sent_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_nat_candidates_dropped_total Candidate "
                        "payloads dropped by the soft rate limit.\n"
                        "# TYPE jnet_nat_candidates_dropped_total counter\n"
                        "jnet_nat_candidates_dropped_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_key_records_seen_total Key records "
                        "received before rate limiting.\n"
                        "# TYPE jnet_key_records_seen_total counter\n"
                        "jnet_key_records_seen_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_key_records_dropped_total Key records "
                        "dropped by the soft rate limit.\n"
                        "# TYPE jnet_key_records_dropped_total counter\n"
                        "jnet_key_records_dropped_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_route_lookups_seen_total Lookup frames "
                        "received.\n"
                        "# TYPE jnet_route_lookups_seen_total counter\n"
                        "jnet_route_lookups_seen_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_route_lookups_dropped_total Lookup frames "
                        "dropped by the soft rate limit.\n"
                        "# TYPE jnet_route_lookups_dropped_total counter\n"
                        "jnet_route_lookups_dropped_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_route_announces_seen_total Announce frames "
                        "received.\n"
                        "# TYPE jnet_route_announces_seen_total counter\n"
                        "jnet_route_announces_seen_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_route_announces_dropped_total Announce "
                        "frames dropped by the soft rate limit.\n"
                        "# TYPE jnet_route_announces_dropped_total counter\n"
                        "jnet_route_announces_dropped_total{role=\"%s\"} %llu\n",
                        api->role,
                        (unsigned long long)nat.candidates_received, api->role,
                        (unsigned long long)nat.punch_attempts, api->role,
                        (unsigned long long)nat.relay_fallbacks, api->role,
                        (unsigned long long)nat.candidates_seen, api->role,
                        (unsigned long long)nat.candidates_sent, api->role,
                        (unsigned long long)nat.candidates_dropped,
                        api->role, (unsigned long long)rate.keys_seen,
                        api->role, (unsigned long long)rate.keys_dropped,
                        api->role, (unsigned long long)rate.lookups_seen,
                        api->role, (unsigned long long)rate.lookups_dropped,
                        api->role, (unsigned long long)rate.announces_seen,
                        api->role, (unsigned long long)rate.announces_dropped)) {
            return 0;
        }
    }
    if (!api_append(body, cap, &used,
                    "# HELP jnet_peer_up Peer link state.\n"
                    "# TYPE jnet_peer_up gauge\n"
                    "# HELP jnet_peer_session_established E2E session state.\n"
                    "# TYPE jnet_peer_session_established gauge\n"
                    "# HELP jnet_peer_bytes_sent_total Payload bytes accepted "
                    "by the link.\n"
                    "# TYPE jnet_peer_bytes_sent_total counter\n"
                    "# HELP jnet_peer_bytes_received_total Payload bytes "
                    "delivered by the link.\n"
                    "# TYPE jnet_peer_bytes_received_total counter\n"
                    "# HELP jnet_peer_rtt_milliseconds Peer RTT EWMA.\n"
                    "# TYPE jnet_peer_rtt_milliseconds gauge\n"
                    "# HELP jnet_transport_datagrams_sent_total Datagrams or "
                    "link messages sent.\n"
                    "# TYPE jnet_transport_datagrams_sent_total counter\n"
                    "# HELP jnet_transport_datagrams_received_total Datagrams "
                    "or link messages received.\n"
                    "# TYPE jnet_transport_datagrams_received_total counter\n"
                    "# HELP jnet_transport_retransmits_total Transport "
                    "retransmits.\n"
                    "# TYPE jnet_transport_retransmits_total counter\n"
                    "# HELP jnet_transport_duplicates_total Duplicate transport "
                    "messages.\n"
                    "# TYPE jnet_transport_duplicates_total counter\n"
                    "# HELP jnet_transport_dropped_total Dropped transport "
                    "messages.\n"
                    "# TYPE jnet_transport_dropped_total counter\n")) {
        return 0;
    }
    for (i = 0; i < peer_count; ++i) {
        jnet_node_peer_stats st;
        char id[65];
        char ipv6[64] = "";
        int session;

        if (jnet_node_peer_stats_get(api->node, i, &st) != JNET_OK) {
            continue;
        }
        api_id_hex(&st.id, id);
        api_id_ipv6(&st.id, ipv6);
        session = jnet_node_session_is_established(api->node, &st.id);
        if (!api_append(body, cap, &used,
                        "jnet_peer_up{peer=\"%s\",ipv6=\"%s\",link=\"%u\"} %d\n"
                        "jnet_peer_session_established{peer=\"%s\",ipv6=\"%s\"} %d\n"
                        "jnet_peer_bytes_sent_total{peer=\"%s\",ipv6=\"%s\"} %llu\n"
                        "jnet_peer_bytes_received_total{peer=\"%s\",ipv6=\"%s\"} %llu\n"
                        "jnet_peer_rtt_milliseconds{peer=\"%s\",ipv6=\"%s\"} %u\n",
                        id, ipv6, (unsigned)st.link, st.up ? 1 : 0,
                        id, ipv6, session ? 1 : 0,
                        id, ipv6, (unsigned long long)st.bytes_sent,
                        id, ipv6, (unsigned long long)st.bytes_received,
                        id, ipv6, (unsigned)st.rtt_ms)) {
            return 0;
        }
        if (!api_append(body, cap, &used,
                        "jnet_transport_datagrams_sent_total{peer=\"%s\","
                        "transport=\"%s\"} %llu\n"
                        "jnet_transport_datagrams_received_total{peer=\"%s\","
                        "transport=\"%s\"} %llu\n"
                        "jnet_transport_retransmits_total{peer=\"%s\","
                        "transport=\"%s\"} %llu\n"
                        "jnet_transport_duplicates_total{peer=\"%s\","
                        "transport=\"%s\"} %llu\n"
                        "jnet_transport_dropped_total{peer=\"%s\","
                        "transport=\"%s\"} %llu\n",
                        id, api_transport_name(st.transport),
                        (unsigned long long)st.transport_stats.datagrams_sent,
                        id, api_transport_name(st.transport),
                        (unsigned long long)
                            st.transport_stats.datagrams_received,
                        id, api_transport_name(st.transport),
                        (unsigned long long)st.transport_stats.retransmits,
                        id, api_transport_name(st.transport),
                        (unsigned long long)st.transport_stats.duplicates,
                        id, api_transport_name(st.transport),
                        (unsigned long long)st.transport_stats.dropped)) {
            return 0;
        }
    }
    if (!api_append(body, cap, &used,
                    "# HELP jnet_route_events_total Route diagnostics.\n"
                    "# TYPE jnet_route_events_total counter\n")) {
        return 0;
    }
    {
        int stat;

        for (stat = 1; stat <= (int)JNET_ROUTE_STAT_SIGNED_INFO_BAD;
             ++stat) {
            uint64_t value =
                jnet_node_route_stat(api->node, (jnet_route_stat)stat);

            if (value == 0) {
                continue;
            }
            if (!api_append(body, cap, &used,
                            "jnet_route_events_total{role=\"%s\",event=\"%s\"} %llu\n",
                            api->role,
                            api_route_stat_name((jnet_route_stat)stat),
                            (unsigned long long)value)) {
                return 0;
            }
        }
    }
    {
        size_t count = jnet_node_stream_list(api->node, NULL, 0);
        jnet_node_stream_info *streams = NULL;
        uint64_t retransmits = 0;
        uint64_t sacked = 0;

        if (count != 0) {
            streams = (jnet_node_stream_info *)calloc(
                count, sizeof(*streams));
            if (streams != NULL) {
                size_t written = jnet_node_stream_list(api->node, streams,
                                                       count);
                size_t j;

                for (j = 0; j < written; ++j) {
                    retransmits += streams[j].stats.retransmits;
                    sacked += streams[j].stats.sacked_segments;
                }
                free(streams);
            }
        }
        if (!api_append(body, cap, &used,
                        "# HELP jnet_streams Current stream count.\n"
                        "# TYPE jnet_streams gauge\n"
                        "jnet_streams{role=\"%s\"} %zu\n"
                        "# HELP jnet_stream_retransmits_total Stream retransmits.\n"
                        "# TYPE jnet_stream_retransmits_total counter\n"
                        "jnet_stream_retransmits_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_stream_sacked_segments_total SACKed stream segments.\n"
                        "# TYPE jnet_stream_sacked_segments_total counter\n"
                        "jnet_stream_sacked_segments_total{role=\"%s\"} %llu\n",
                        api->role, count, api->role,
                        (unsigned long long)retransmits, api->role,
                        (unsigned long long)sacked)) {
            return 0;
        }
    }
    return 1;
}

static int api_dashboard(char *body, size_t cap)
{
    static const char html[] =
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<title>jnet Access</title><style>"
        "body{font-family:system-ui,sans-serif;max-width:980px;margin:2rem auto;"
        "padding:0 1rem;color:#222}table{border-collapse:collapse;width:100%}"
        "td,th{border-bottom:1px solid #ddd;padding:.35rem;text-align:left}"
        "code{font-size:.85em}input{padding:.35rem;margin:.2rem}"
        "button{padding:.35rem .7rem;margin:.2rem}</style></head><body>"
        "<h1>jnet Access</h1><div id='status'>loading...</div>"
        "<p>API token <input id='token' type='password' size='24'>"
        "<button onclick='saveToken()'>Save</button></p>"
        "<table><thead><tr><th>peer</th><th>link</th><th>up</th><th>rtt</th>"
        "<th>sent</th><th>received</th><th>session</th></tr></thead>"
        "<tbody id='peers'></tbody></table>"
        "<h2>Add peer</h2><input id='host' placeholder='host'>"
        "<input id='port' placeholder='port' size='6'>"
        "<button onclick='addPeer()'>Add</button>"
        "<h2>Close session</h2><input id='peer' placeholder='peer id'>"
        "<button onclick='closeSession()'>Close</button>"
        "<pre id='error' style='color:#b00'></pre><script>"
        "const q=id=>document.getElementById(id);"
        "function tok(){return localStorage.getItem('jnet-token')||''}"
        "function saveToken(){localStorage.setItem('jnet-token',q('token').value);"
        "refresh()}"
        "async function api(path,opt){opt=opt||{};const h=opt.headers||{};"
        "h['Authorization']='Bearer '+tok();if(opt.body)h['Content-Type']="
        "'application/json';opt.headers=h;const r=await fetch(path,opt);"
        "const t=await r.text();if(!r.ok)throw new Error(t);return JSON.parse(t)}"
        "function fmt(n){return n>=1e6?(n/1e6).toFixed(1)+'M':n>=1e3?"
        "(n/1e3).toFixed(1)+'k':String(n)}"
        "async function refresh(){try{const s=await api('/v1/status');"
        "q('status').innerHTML='node <code>'+s.node_id+'</code> | peers '+"
        "s.peers+' | sessions '+s.sessions+' | up '+s.uptime_s+'s';"
        "const p=await api('/v1/peers');q('peers').innerHTML=p.peers.map(x=>"
        "'<tr><td><code>'+x.id.slice(0,12)+'...</code></td><td>'+x.link+'</td>"
        "<td>'+(x.up?'yes':'no')+'</td><td>'+x.rtt_ms+' ms</td><td>'+"
        "fmt(x.bytes_sent)+'</td><td>'+fmt(x.bytes_received)+'</td><td>'+"
        "(x.session?'yes':'no')+'</td></tr>').join('');q('error').textContent=''}"
        "catch(e){q('error').textContent=String(e)}}"
        "async function addPeer(){try{const r=await api('/v1/peers',{method:'POST',"
        "body:JSON.stringify({host:q('host').value,port:Number(q('port').value)})});"
        "q('error').textContent=JSON.stringify(r);refresh()}catch(e){"
        "q('error').textContent=String(e)}}"
        "async function closeSession(){try{await api('/v1/sessions/close',"
        "{method:'POST',body:JSON.stringify({peer:q('peer').value})});refresh()}"
        "catch(e){q('error').textContent=String(e)}}"
        "q('token').value=tok();setInterval(refresh,2000);refresh();"
        "</script></body></html>";
    int n = snprintf(body, cap, "%s", html);

    return n > 0 && (size_t)n < cap;
}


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
        content_len = api_content_length(conn->req);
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
        char body[API_BODY_MAX];
        const char *path;
        const char *request_body = conn->req + header_len;
        const char *content_type = "application/json";
        int ok = 0;

        if (sscanf(conn->req, "%7s %511s", method, target) != 2) {
            api_reply(conn, 400, "Bad Request",
                      "{\"ok\":false,\"error\":\"bad request line\"}");
        } else if (strcmp(method, "OPTIONS") == 0) {
            api_reply_type(conn, 204, "No Content", "text/plain", "");
        } else if (!api_token_ok(api, conn->req) &&
                   !(strcmp(method, "GET") == 0 &&
                     (strcmp(target, "/") == 0 ||
                      strncmp(target, "/ui", 3u) == 0))) {
            api_reply(conn, 401, "Unauthorized",
                      "{\"ok\":false,\"error\":\"unauthorized\"}");
        } else {
            char *query = strchr(target, '?');

            if (query != NULL) {
                *query = '\0';
            }
            path = target;
            if (strcmp(method, "GET") == 0) {
                if (strcmp(path, "/") == 0 || strcmp(path, "/ui") == 0) {
                    ok = api_dashboard(body, sizeof(body));
                    content_type = "text/html; charset=utf-8";
                } else if (strcmp(path, "/v1/health") == 0) {
                    snprintf(body, sizeof(body),
                             "{\"ok\":true,\"role\":\"%s\"}\n", api->role);
                    ok = 1;
                } else if (strcmp(path, "/v1/status") == 0) {
                    ok = api_status(api, body, sizeof(body));
                } else if (strcmp(path, "/v1/identity") == 0) {
                    ok = api_identity(api, body, sizeof(body));
                } else if (strcmp(path, "/v1/peers") == 0) {
                    ok = api_peers(api, body, sizeof(body));
                } else if (strcmp(path, "/v1/sessions") == 0) {
                    ok = api_sessions(api, body, sizeof(body));
                } else if (strcmp(path, "/v1/map") == 0) {
                    size_t offset = api_query_size(query != NULL ? query + 1
                                                                : "",
                                                   "offset", 0);
                    size_t limit = api_query_size(query != NULL ? query + 1
                                                               : "",
                                                  "limit", API_MAP_MAX);

                    ok = api_map(api, body, sizeof(body), offset, limit);
                } else if (strcmp(path, "/v1/routes") == 0) {
                    ok = api_routes(api, body, sizeof(body));
                } else if (strcmp(path, "/v1/streams") == 0) {
                    ok = api_streams(api, body, sizeof(body));
                } else if (strcmp(path, "/v1/policy") == 0) {
                    ok = api_policy(api, body, sizeof(body));
                } else if (strcmp(path, "/v1/config") == 0) {
                    ok = api_config(api, body, sizeof(body));
                } else if (strcmp(path, "/v1/candidates") == 0) {
                    ok = api_candidates(api, body, sizeof(body));
                } else if (strcmp(path, "/v1/events") == 0) {
                    size_t since = api_query_size(query != NULL ? query + 1
                                                               : "",
                                                  "since", 0);

                    ok = api_events(api, body, sizeof(body), (uint64_t)since);
                } else if (strcmp(path, "/v1/transport") == 0) {
                    ok = api_transport(api, body, sizeof(body));
                } else if (strcmp(path, "/metrics") == 0) {
                    ok = api_metrics(api, body, sizeof(body));
                    content_type = "text/plain; version=0.0.4";
                } else {
                    api_reply(conn, 404, "Not Found",
                              "{\"ok\":false,\"error\":\"unknown endpoint\"}");
                }
            } else if (strcmp(method, "POST") == 0) {
                char host[256];
                char payload[1024];
                size_t payload_len = 0;
                uint64_t port = 0;
                jnet_node_id peer;
                jnet_status status;

                if (strcmp(path, "/v1/peers") == 0 &&
                    jnet_json_get_string(request_body, "host", host,
                                         sizeof(host)) &&
                    jnet_json_get_uint64(request_body, "port", &port) &&
                    port <= 65535u) {
                    status = jnet_node_add_peer(api->node, host,
                                                (uint16_t)port);
                    if (status == JNET_OK) {
                        snprintf(body, sizeof(body), "{\"ok\":true}\n");
                        ok = 1;
                    } else {
                        api_reply(conn, 400, "Bad Request",
                                  "{\"ok\":false,\"error\":\"add peer failed\"}");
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
                                       api->node, &peer,
                                       JNET_NODE_CHANNEL_PING,
                                       (const uint8_t *)payload, payload_len)
                                 : jnet_node_send(api->node, &peer,
                                                  (const uint8_t *)payload,
                                                  payload_len);
                    if (status == JNET_OK) {
                        snprintf(body, sizeof(body), "{\"ok\":true}\n");
                        ok = 1;
                    } else {
                        snprintf(body, sizeof(body),
                                 "{\"ok\":false,\"status\":%d}\n", (int)status);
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
                }
            } else {
                api_reply(conn, 405, "Method Not Allowed",
                          "{\"ok\":false,\"error\":\"GET/POST only\"}");
            }
            if (ok) {
                api_reply_type(conn, 200, "OK", content_type, body);
            } else if (!conn->replied) {
                api_reply(conn, 500, "Internal Server Error",
                          "{\"ok\":false,\"error\":\"response too large\"}");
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
        (void)unlink(config->unix_path);
        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
            listen(fd, 16) != 0 ||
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
