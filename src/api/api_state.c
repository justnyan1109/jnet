#include "api_internal.h"

#include <jnet/address.h>
#include <jnet/json.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

const char *api_transport_name(jnet_transport_kind kind)
{
    switch (kind) {
    case JNET_TRANSPORT_UDP:  return "udp";
    case JNET_TRANSPORT_QUIC: return "quic";
    case JNET_TRANSPORT_TLS:  return "tls";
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
                        "\"remote_ip\":\"%s\",\"remote_port\":%u,"
                        "\"inbound\":%s,"
                        "\"bytes_sent\":%llu,\"bytes_received\":%llu,"
                        "\"rtt_ms\":%u,\"last_rx_ms\":%u,"
                        "\"datagrams_sent\":%llu,"
                        "\"datagrams_received\":%llu,"
                        "\"transport_retransmits\":%llu,"
                        "\"transport_duplicates\":%llu,"
                        "\"transport_dropped\":%llu,\"session\":%s}",
                        i == 0 ? "" : ",", id, ipv6, (unsigned)st.link,
                        st.up ? "true" : "false", (unsigned)st.epoch,
                        api_transport_name(st.transport), st.remote_ip,
                        (unsigned)st.remote_port,
                        st.inbound ? "true" : "false",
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

const char *api_route_stat_name(jnet_route_stat stat)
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

void api_handle_get(jnet_api *api, api_conn *conn, const char *path,
                    const char *query)
{
    char body[API_BODY_MAX];
    const char *content_type = "application/json";
    int ok = 0;

    if (strcmp(path, "/v1/health") == 0) {
        snprintf(body, sizeof(body), "{\"ok\":true,\"role\":\"%s\"}\n",
                 api->role);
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
        size_t offset = api_query_size(query, "offset", 0);
        size_t limit = api_query_size(query, "limit", API_MAP_MAX);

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
        size_t since = api_query_size(query, "since", 0);

        ok = api_events(api, body, sizeof(body), (uint64_t)since);
    } else if (strcmp(path, "/v1/transport") == 0) {
        ok = api_transport(api, body, sizeof(body));
    } else if (strcmp(path, "/metrics") == 0) {
        ok = api_metrics(api, body, sizeof(body));
        content_type = "text/plain; version=0.0.4";
    } else {
        api_reply(conn, 404, "Not Found",
                  "{\"ok\":false,\"error\":\"unknown endpoint\"}");
        return;
    }
    if (ok) {
        api_reply_type(conn, 200, "OK", content_type, body);
    } else if (!conn->replied) {
        api_reply(conn, 500, "Internal Server Error",
                  "{\"ok\":false,\"error\":\"response too large\"}");
    }
}
