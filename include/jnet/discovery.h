#ifndef JNET_DISCOVERY_H
#define JNET_DISCOVERY_H

#include <stddef.h>
#include <stdint.h>

#include <jnet/export.h>
#include <jnet/status.h>
#include <jnet/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * LAN bootstrap discovery: a node broadcasts a small UDP beacon on
 * JNET_DISCOVERY_PORT and listens for beacons from other nodes on the same
 * link. Nothing here is authenticated; the beacon only supplies candidate
 * addresses. The normal link handshake authenticates the peer before any
 * traffic is accepted.
 */

#define JNET_DISCOVERY_PORT          7602u
#define JNET_DISCOVERY_MAGIC         "JNETDISC"
#define JNET_DISCOVERY_MAGIC_LEN     8u
#define JNET_DISCOVERY_VERSION       1u
#define JNET_DISCOVERY_PACKET_LEN    52u

#define JNET_DISCOVERY_TYPE_FULL      1u
#define JNET_DISCOVERY_TYPE_COMPANION 2u

#define JNET_DISCOVERY_FLAG_ATTACH   0x0001u

typedef struct jnet_discovery jnet_discovery;

typedef struct jnet_discovery_peer {
    jnet_node_id id;
    char ip[46];
    uint16_t port;         /* TCP port for jnet links (0 = none) */
    uint16_t attach_port;  /* companion attachment port (0 = none) */
    uint8_t type;
    uint16_t flags;
} jnet_discovery_peer;

/* Called once when a peer is first heard, and again if its address or
 * advertised ports change. Expired peers are forgotten and re-announced
 * peers trigger the callback again. */
typedef void (*jnet_discovery_peer_cb)(void *ctx,
                                       const jnet_discovery_peer *peer);

typedef struct jnet_discovery_config {
    uint32_t struct_size;
    const jnet_node_id *node_id; /* own id, used to ignore own beacons */
    /* Advertised in beacons. port == 0 disables sending beacons (passive
     * listener). attach_port is optional for companion gateways. */
    uint16_t port;
    uint16_t attach_port;
    uint8_t type; /* JNET_DISCOVERY_TYPE_* */
    /* UDP port to bind and send to; 0 selects JNET_DISCOVERY_PORT. */
    uint16_t beacon_port;
    /* Optional overrides, mainly for tests: destination port defaults to
     * beacon_port, destination address defaults to 255.255.255.255. */
    uint16_t dest_port;
    const char *dest_ip;
    jnet_time_ms interval_ms; /* beacon period, 0 selects 3000 ms */
    jnet_time_ms ttl_ms;      /* peer expiry, 0 selects 15000 ms */
    jnet_discovery_peer_cb on_peer;
    void *ctx;
} jnet_discovery_config;

JNET_API jnet_discovery_config jnet_discovery_config_default(
    const jnet_node_id *node_id, uint16_t port);
JNET_API jnet_status jnet_discovery_create(
    const jnet_discovery_config *config, jnet_discovery **out);
JNET_API void jnet_discovery_destroy(jnet_discovery *discovery);
/* Receive pending beacons, expire peers and send the periodic beacon. */
JNET_API void jnet_discovery_tick(jnet_discovery *discovery,
                                  jnet_time_ms now_ms);
/* Send a beacon immediately (no-op for a passive listener). */
JNET_API jnet_status jnet_discovery_announce(jnet_discovery *discovery,
                                             jnet_time_ms now_ms);
JNET_API size_t jnet_discovery_peer_count(const jnet_discovery *discovery);
JNET_API const jnet_discovery_peer *jnet_discovery_peer_at(
    const jnet_discovery *discovery, size_t index);

/* Wire helpers, exposed for tests. */
JNET_API jnet_status jnet_discovery_encode(const jnet_discovery_peer *peer,
                                           uint32_t nonce, uint8_t *out,
                                           size_t cap, size_t *out_len);
JNET_API jnet_status jnet_discovery_decode(const uint8_t *data, size_t len,
                                           jnet_discovery_peer *out,
                                           uint32_t *nonce);

#ifdef __cplusplus
}
#endif

#endif /* JNET_DISCOVERY_H */
