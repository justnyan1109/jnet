#if !defined(_WIN32) && !defined(JNET_ESP32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include <jnet/discovery.h>

#include <jnet/crypto.h>
#include <jnet/net.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#elif !defined(JNET_ESP32)
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#endif

#define DISC_MAX_PEERS            16u
#define DISC_MAX_DEST             12u
#define DISC_DEFAULT_INTERVAL_MS  3000u
#define DISC_DEFAULT_TTL_MS       15000u
#define DISC_REPLY_MIN_MS         500u

typedef struct disc_entry {
    jnet_discovery_peer peer;
    jnet_time_ms last_seen;
} disc_entry;

struct jnet_discovery {
    jnet_discovery_config cfg;
    jnet_socket sock;
    jnet_node_id self;
    char dest[DISC_MAX_DEST][46];
    size_t dest_count;
    uint16_t dest_port;
    jnet_time_ms interval_ms;
    jnet_time_ms ttl_ms;
    jnet_time_ms last_beacon;
    int ever_beaconed;
    uint32_t nonce;
    disc_entry peers[DISC_MAX_PEERS];
    size_t count;
};

/* Subnet-directed broadcast addresses of the up IPv4 interfaces. Sending
 * only to 255.255.255.255 is unreliable on hosts with several adapters
 * (for example a WSL vEthernet next to the real LAN NIC). */
static size_t collect_broadcasts(char out[][46], size_t max)
{
    size_t n = 0;

#if defined(_WIN32)
    ULONG size = 0;
    IP_ADAPTER_ADDRESSES *addrs;
    IP_ADAPTER_ADDRESSES *a;
    ULONG rc;

    rc = GetAdaptersAddresses(AF_INET,
                              GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                                  GAA_FLAG_SKIP_DNS_SERVER,
                              NULL, NULL, &size);
    if (rc != ERROR_BUFFER_OVERFLOW || size == 0) {
        return 0;
    }
    addrs = (IP_ADAPTER_ADDRESSES *)malloc(size);
    if (addrs == NULL) {
        return 0;
    }
    rc = GetAdaptersAddresses(AF_INET,
                              GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                                  GAA_FLAG_SKIP_DNS_SERVER,
                              NULL, addrs, &size);
    if (rc == NO_ERROR) {
        for (a = addrs; a != NULL && n < max; a = a->Next) {
            IP_ADAPTER_UNICAST_ADDRESS *u;

            if (a->OperStatus != IfOperStatusUp) {
                continue;
            }
            for (u = a->FirstUnicastAddress; u != NULL && n < max;
                 u = u->Next) {
                struct sockaddr_in *sa;
                uint32_t ip;
                uint32_t mask;
                uint32_t bcast;
                struct in_addr ba;

                if (u->Address.lpSockaddr == NULL ||
                    u->Address.lpSockaddr->sa_family != AF_INET) {
                    continue;
                }
                sa = (struct sockaddr_in *)u->Address.lpSockaddr;
                ip = ntohl(sa->sin_addr.s_addr);
                if (u->OnLinkPrefixLength == 0 || u->OnLinkPrefixLength >= 31) {
                    continue;
                }
                mask = ~0u << (32u - u->OnLinkPrefixLength);
                bcast = ip | ~mask;
                ba.s_addr = htonl(bcast);
                if (inet_ntop(AF_INET, &ba, out[n], 46) != NULL) {
                    ++n;
                }
            }
        }
    }
    free(addrs);
#elif !defined(JNET_ESP32)
    struct ifaddrs *ifa = NULL;
    struct ifaddrs *p;

    if (getifaddrs(&ifa) != 0) {
        return 0;
    }
    for (p = ifa; p != NULL && n < max; p = p->ifa_next) {
        struct sockaddr_in *b;

        if (p->ifa_addr == NULL || p->ifa_addr->sa_family != AF_INET ||
            p->ifa_broadaddr == NULL ||
            (p->ifa_flags & (IFF_UP | IFF_BROADCAST)) !=
                (IFF_UP | IFF_BROADCAST)) {
            continue;
        }
        b = (struct sockaddr_in *)p->ifa_broadaddr;
        if (inet_ntop(AF_INET, &b->sin_addr, out[n], 46) != NULL) {
            ++n;
        }
    }
    freeifaddrs(ifa);
#endif
    return n;
}

static void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static uint16_t get_u16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

jnet_discovery_config jnet_discovery_config_default(const jnet_node_id *node_id,
                                                    uint16_t port)
{
    jnet_discovery_config cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.struct_size = (uint32_t)sizeof(cfg);
    cfg.node_id = node_id;
    cfg.port = port;
    cfg.type = JNET_DISCOVERY_TYPE_FULL;
    cfg.beacon_port = JNET_DISCOVERY_PORT;
    return cfg;
}

jnet_status jnet_discovery_encode(const jnet_discovery_peer *peer,
                                  uint32_t nonce, uint8_t *out, size_t cap,
                                  size_t *out_len)
{
    if (peer == NULL || out == NULL || out_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (cap < JNET_DISCOVERY_PACKET_LEN) {
        return JNET_ERR_LIMIT;
    }
    if (peer->type != JNET_DISCOVERY_TYPE_FULL &&
        peer->type != JNET_DISCOVERY_TYPE_COMPANION) {
        return JNET_ERR_INVALID;
    }
    memset(out, 0, JNET_DISCOVERY_PACKET_LEN);
    memcpy(out, JNET_DISCOVERY_MAGIC, JNET_DISCOVERY_MAGIC_LEN);
    out[8] = JNET_DISCOVERY_VERSION;
    out[9] = peer->type;
    put_u16(out + 10, peer->flags);
    put_u16(out + 12, peer->port);
    put_u16(out + 14, peer->attach_port);
    memcpy(out + 16, peer->id.bytes, JNET_NODE_ID_SIZE);
    put_u32(out + 48, nonce);
    *out_len = JNET_DISCOVERY_PACKET_LEN;
    return JNET_OK;
}

jnet_status jnet_discovery_decode(const uint8_t *data, size_t len,
                                  jnet_discovery_peer *out, uint32_t *nonce)
{
    if (data == NULL || out == NULL) {
        return JNET_ERR_INVALID;
    }
    if (len != JNET_DISCOVERY_PACKET_LEN ||
        memcmp(data, JNET_DISCOVERY_MAGIC, JNET_DISCOVERY_MAGIC_LEN) != 0) {
        return JNET_ERR_PROTOCOL;
    }
    if (data[8] != JNET_DISCOVERY_VERSION) {
        return JNET_ERR_PROTOCOL;
    }
    if (data[9] != JNET_DISCOVERY_TYPE_FULL &&
        data[9] != JNET_DISCOVERY_TYPE_COMPANION) {
        return JNET_ERR_PROTOCOL;
    }
    memset(out, 0, sizeof(*out));
    out->type = data[9];
    out->flags = get_u16(data + 10);
    out->port = get_u16(data + 12);
    out->attach_port = get_u16(data + 14);
    memcpy(out->id.bytes, data + 16, JNET_NODE_ID_SIZE);
    if (nonce != NULL) {
        *nonce = get_u32(data + 48);
    }
    return JNET_OK;
}

static jnet_status send_beacon(jnet_discovery *d, jnet_time_ms now_ms)
{
    jnet_discovery_peer self;
    uint8_t pkt[64];
    size_t len = 0;
    size_t i;
    jnet_status status;
    jnet_status result = JNET_ERR_IO;

    if (d->cfg.port == 0) {
        return JNET_OK;
    }
    memset(&self, 0, sizeof(self));
    self.id = d->self;
    self.type = d->cfg.type;
    self.port = d->cfg.port;
    self.attach_port = d->cfg.attach_port;
    self.flags = self.attach_port != 0 ? JNET_DISCOVERY_FLAG_ATTACH : 0;
    status = jnet_discovery_encode(&self, d->nonce, pkt, sizeof(pkt), &len);
    if (status != JNET_OK) {
        return status;
    }
    for (i = 0; i < d->dest_count; ++i) {
        status = jnet_socket_sendto(d->sock, pkt, len, d->dest[i],
                                    d->dest_port);
        if (status == JNET_OK) {
            result = JNET_OK;
        }
    }
    if (result == JNET_OK) {
        d->last_beacon = now_ms;
        d->ever_beaconed = 1;
    }
    return result;
}

jnet_status jnet_discovery_announce(jnet_discovery *d, jnet_time_ms now_ms)
{
    if (d == NULL) {
        return JNET_ERR_INVALID;
    }
    return send_beacon(d, now_ms);
}

static int peer_equal(const jnet_discovery_peer *a,
                      const jnet_discovery_peer *b)
{
    return memcmp(a->id.bytes, b->id.bytes, JNET_NODE_ID_SIZE) == 0 &&
           strcmp(a->ip, b->ip) == 0 && a->port == b->port &&
           a->attach_port == b->attach_port && a->type == b->type &&
           a->flags == b->flags;
}

static void handle_packet(jnet_discovery *d, const uint8_t *buf, size_t len,
                          const char *ip, jnet_time_ms now_ms)
{
    jnet_discovery_peer peer;
    disc_entry *slot = NULL;
    size_t i;
    int changed = 0;

    if (jnet_discovery_decode(buf, len, &peer, NULL) != JNET_OK) {
        return;
    }
    if (memcmp(peer.id.bytes, d->self.bytes, JNET_NODE_ID_SIZE) == 0) {
        return;
    }
    snprintf(peer.ip, sizeof(peer.ip), "%s", ip);
    for (i = 0; i < d->count; ++i) {
        if (memcmp(d->peers[i].peer.id.bytes, peer.id.bytes,
                   JNET_NODE_ID_SIZE) == 0) {
            slot = &d->peers[i];
            break;
        }
    }
    if (slot == NULL) {
        if (d->count < DISC_MAX_PEERS) {
            slot = &d->peers[d->count++];
        } else {
            size_t oldest = 0;

            for (i = 1; i < d->count; ++i) {
                if (d->peers[i].last_seen < d->peers[oldest].last_seen) {
                    oldest = i;
                }
            }
            slot = &d->peers[oldest];
        }
        slot->peer = peer;
        slot->last_seen = now_ms;
        changed = 1;
    } else {
        slot->last_seen = now_ms;
        if (!peer_equal(&slot->peer, &peer)) {
            slot->peer = peer;
            changed = 1;
        }
    }
    if (!changed) {
        return;
    }
    if (d->cfg.on_peer != NULL) {
        d->cfg.on_peer(d->cfg.ctx, &slot->peer);
    }
    /* Answer a newcomer quickly so both sides learn about each other without
     * waiting for the next scheduled beacon. */
    if (d->cfg.port != 0 &&
        (!d->ever_beaconed || now_ms < d->last_beacon ||
         now_ms - d->last_beacon >= DISC_REPLY_MIN_MS)) {
        (void)send_beacon(d, now_ms);
    }
}

jnet_status jnet_discovery_create(const jnet_discovery_config *config,
                                  jnet_discovery **out)
{
    jnet_discovery *d;
    jnet_discovery_config cfg;
    uint16_t bound = 0;
    jnet_status status;

    if (config == NULL || out == NULL || config->node_id == NULL) {
        return JNET_ERR_INVALID;
    }
    *out = NULL;
    cfg = *config;
    if (cfg.beacon_port == 0) {
        cfg.beacon_port = JNET_DISCOVERY_PORT;
    }
    if (cfg.dest_port == 0) {
        cfg.dest_port = cfg.beacon_port;
    }
    if (cfg.type != JNET_DISCOVERY_TYPE_FULL &&
        cfg.type != JNET_DISCOVERY_TYPE_COMPANION) {
        cfg.type = JNET_DISCOVERY_TYPE_FULL;
    }
    d = (jnet_discovery *)calloc(1, sizeof(*d));
    if (d == NULL) {
        return JNET_ERR_NOMEM;
    }
    d->cfg = cfg;
    d->self = *config->node_id;
    if (cfg.dest_ip != NULL) {
        snprintf(d->dest[0], sizeof(d->dest[0]), "%s", cfg.dest_ip);
        d->dest_count = 1;
    } else {
        d->dest_count = collect_broadcasts(d->dest, DISC_MAX_DEST - 1u);
        snprintf(d->dest[d->dest_count], sizeof(d->dest[0]), "%s",
                 "255.255.255.255");
        ++d->dest_count;
    }
    d->dest_port = cfg.dest_port;
    d->interval_ms = cfg.interval_ms != 0 ? cfg.interval_ms
                                          : DISC_DEFAULT_INTERVAL_MS;
    d->ttl_ms = cfg.ttl_ms != 0 ? cfg.ttl_ms : DISC_DEFAULT_TTL_MS;
    if (jnet_crypto_random((uint8_t *)&d->nonce, sizeof(d->nonce)) != JNET_OK) {
        d->nonce = (uint32_t)(uintptr_t)d;
    }

    d->sock = jnet_socket_create_udp();
    if (d->sock == JNET_SOCKET_INVALID) {
        free(d);
        return JNET_ERR_IO;
    }
    if (jnet_socket_set_reuseaddr(d->sock, 1) != JNET_OK ||
        jnet_socket_set_broadcast(d->sock, 1) != JNET_OK ||
        jnet_socket_bind_any(d->sock, cfg.beacon_port, &bound) != JNET_OK ||
        jnet_socket_set_nonblock(d->sock, 1) != JNET_OK) {
        jnet_socket_close(d->sock);
        free(d);
        return JNET_ERR_IO;
    }
    status = JNET_OK;
    *out = d;
    return status;
}

void jnet_discovery_destroy(jnet_discovery *discovery)
{
    if (discovery == NULL) {
        return;
    }
    if (discovery->sock != JNET_SOCKET_INVALID) {
        jnet_socket_close(discovery->sock);
    }
    free(discovery);
}

static void expire_peers(jnet_discovery *d, jnet_time_ms now_ms)
{
    size_t i = 0;

    while (i < d->count) {
        if (now_ms > d->peers[i].last_seen &&
            now_ms - d->peers[i].last_seen > d->ttl_ms) {
            if (i + 1u < d->count) {
                memmove(&d->peers[i], &d->peers[i + 1u],
                        (d->count - i - 1u) * sizeof(d->peers[0]));
            }
            --d->count;
        } else {
            ++i;
        }
    }
}

void jnet_discovery_tick(jnet_discovery *discovery, jnet_time_ms now_ms)
{
    uint8_t buf[64];
    size_t i;

    if (discovery == NULL) {
        return;
    }
    for (i = 0; i < 32u; ++i) {
        size_t len = 0;
        char ip[46];
        uint16_t port = 0;
        jnet_status status;

        status = jnet_socket_recvfrom_addr(discovery->sock, buf, sizeof(buf),
                                           &len, ip, sizeof(ip), &port);
        if (status == JNET_ERR_AGAIN) {
            break;
        }
        if (status != JNET_OK) {
            break;
        }
        handle_packet(discovery, buf, len, ip, now_ms);
    }
    expire_peers(discovery, now_ms);
    if (discovery->cfg.port != 0 &&
        (!discovery->ever_beaconed || now_ms < discovery->last_beacon ||
         now_ms - discovery->last_beacon >= discovery->interval_ms)) {
        (void)send_beacon(discovery, now_ms);
    }
}

size_t jnet_discovery_peer_count(const jnet_discovery *discovery)
{
    return discovery != NULL ? discovery->count : 0u;
}

const jnet_discovery_peer *jnet_discovery_peer_at(
    const jnet_discovery *discovery, size_t index)
{
    if (discovery == NULL || index >= discovery->count) {
        return NULL;
    }
    return &discovery->peers[index].peer;
}
