#include "netstack.h"

#include <stdlib.h>
#include <string.h>

#include "jnet/address.h"
#include "jnet/profile.h"

#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

#include "lwip/init.h"
#include "lwip/ip6.h"
#include "lwip/ip6_addr.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/timeouts.h"

#define NETSTACK_MAX_MAPS 64u
/*
 * Match the TUN path so lwIP can use large segments. The value must stay
 * below JNET_SESSION_MAX_PAYLOAD (8192) and the peer TUN MTU.
 */
#define NETSTACK_MTU 65000u

u32_t sys_now(void);
u32_t sys_jiffies(void);

u32_t sys_now(void)
{
#ifdef _WIN32
    return (u32_t)GetTickCount64();
#else
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (u32_t)((uint64_t)ts.tv_sec * 1000u +
                   (uint64_t)(ts.tv_nsec / 1000000));
#endif
}

u32_t sys_jiffies(void)
{
    return sys_now();
}

typedef struct netstack_map {
    uint8_t ipv6[16];
    jnet_node_id id;
} netstack_map;

struct jnet_netstack {
    struct netif netif;
    jnet_node *node;
    netstack_map maps[NETSTACK_MAX_MAPS];
    size_t map_count;
    uint8_t tx_buf[NETSTACK_MTU];
};

static int g_netstack_lwip_ready;

struct netif *jnet_netstack_route_hook(const void *src, const void *dest)
{
    const ip6_addr_t *s = (const ip6_addr_t *)src;
    struct netif *n;
    s8_t i;

    (void)dest;
    if (s == NULL) {
        return NULL;
    }
    NETIF_FOREACH(n) {
        if (!netif_is_up(n) || !netif_is_link_up(n)) {
            continue;
        }
        for (i = 0; i < LWIP_IPV6_NUM_ADDRESSES; ++i) {
            if (ip6_addr_isvalid(netif_ip6_addr_state(n, i)) &&
                ip6_addr_eq(s, netif_ip6_addr(n, i))) {
                return n;
            }
        }
    }
    return NULL;
}

static jnet_status ns_map_add(jnet_netstack *ns, const uint8_t ipv6[16],
                              const jnet_node_id *id)
{
    size_t i;

    for (i = 0; i < ns->map_count; ++i) {
        if (memcmp(ns->maps[i].ipv6, ipv6, 16) == 0) {
            if (memcmp(ns->maps[i].id.bytes, id->bytes,
                       JNET_NODE_ID_SIZE) != 0) {
                return JNET_ERR_INVALID;
            }
            return JNET_OK;
        }
    }
    if (ns->map_count >= NETSTACK_MAX_MAPS) {
        return JNET_ERR_FULL;
    }
    memcpy(ns->maps[ns->map_count].ipv6, ipv6, 16);
    ns->maps[ns->map_count].id = *id;
    ++ns->map_count;
    return JNET_OK;
}

static const jnet_node_id *ns_map_find(jnet_netstack *ns,
                                       const uint8_t ipv6[16])
{
    size_t i;

    for (i = 0; i < ns->map_count; ++i) {
        if (memcmp(ns->maps[i].ipv6, ipv6, 16) == 0) {
            return &ns->maps[i].id;
        }
    }
    return NULL;
}

static err_t ns_netif_output6(struct netif *netif, struct pbuf *p,
                              const ip6_addr_t *ipaddr)
{
    jnet_netstack *ns = (jnet_netstack *)netif->state;
    uint8_t *buf = ns->tx_buf;
    const jnet_node_id *id;
    size_t len = p->tot_len;

    (void)ipaddr;
    if (len > sizeof(ns->tx_buf) || len < 40u) {
        return ERR_BUF;
    }
    if (pbuf_copy_partial(p, buf, (u16_t)len, 0) != len) {
        return ERR_BUF;
    }
    id = ns_map_find(ns, buf + 24);
    if (id == NULL) {
        JNET_PROF_ADD(JNET_PROF_NETSTACK_DROP, 1, len);
        return ERR_RTE;
    }
    {
        uint64_t t0 = JNET_PROF_T0();
        jnet_status st = jnet_node_send(ns->node, id, buf, len);

        JNET_PROF_TIME(JNET_PROF_NETSTACK_OUT, t0);
        JNET_PROF_ADD(JNET_PROF_NETSTACK_OUT, 1, len);
        if (st != JNET_OK) {
            JNET_PROF_ADD(JNET_PROF_NETSTACK_DROP, 1, len);
            return ERR_IF;
        }
    }
    return ERR_OK;
}

static err_t ns_netif_init(struct netif *netif)
{
    netif->name[0] = 'j';
    netif->name[1] = 'n';
    netif->mtu = NETSTACK_MTU;
    netif->flags = NETIF_FLAG_UP | NETIF_FLAG_LINK_UP;
    netif->output_ip6 = ns_netif_output6;
    return ERR_OK;
}

jnet_netstack *jnet_netstack_create(jnet_node *node,
                                    const uint8_t local_ipv6[16])
{
    jnet_netstack *ns;
    ip6_addr_t addr;
    s8_t idx = -1;

    if (node == NULL || local_ipv6 == NULL) {
        return NULL;
    }
    ns = (jnet_netstack *)calloc(1, sizeof(*ns));
    if (ns == NULL) {
        return NULL;
    }
    ns->node = node;
    if (!g_netstack_lwip_ready) {
        lwip_init();
        g_netstack_lwip_ready = 1;
    }
    if (netif_add(&ns->netif, ns, ns_netif_init, ip6_input) == NULL) {
        free(ns);
        return NULL;
    }
    memset(&addr, 0, sizeof(addr));
    memcpy(addr.addr, local_ipv6, 16);
    if (netif_add_ip6_address(&ns->netif, &addr, &idx) != ERR_OK) {
        free(ns);
        return NULL;
    }
    if (idx >= 0) {
        netif_ip6_addr_set_state(&ns->netif, idx, IP6_ADDR_PREFERRED);
    }
    netif_set_default(&ns->netif);
    netif_set_up(&ns->netif);
    netif_set_link_up(&ns->netif);
    return ns;
}

void jnet_netstack_destroy(jnet_netstack *ns)
{
    if (ns == NULL) {
        return;
    }
    netif_remove(&ns->netif);
    free(ns);
}

void jnet_netstack_input(jnet_netstack *ns, const uint8_t *data, size_t len,
                         const jnet_node_id *from)
{
    struct pbuf *p;

    if (ns == NULL || data == NULL || len < 40u || len > 0xffffu) {
        JNET_PROF_ADD(JNET_PROF_NETSTACK_DROP, 1, len);
        return;
    }
    if (from != NULL) {
        uint8_t expected[16];

        /*
         * The packet source must belong to the authenticated overlay sender.
         * Without this check a peer could claim another node's IPv6 address
         * and poison the netstack output map.
         */
        if (jnet_address_ipv6(from, expected) != JNET_OK ||
            memcmp(expected, data + 8, 16) != 0 ||
            ns_map_add(ns, expected, from) != JNET_OK) {
            JNET_PROF_ADD(JNET_PROF_NETSTACK_DROP, 1, len);
            return;
        }
    }
    p = pbuf_alloc(PBUF_RAW, (u16_t)len, PBUF_RAM);
    if (p == NULL) {
        JNET_PROF_ADD(JNET_PROF_NETSTACK_DROP, 1, len);
        return;
    }
    if (pbuf_take(p, data, (u16_t)len) != ERR_OK) {
        JNET_PROF_ADD(JNET_PROF_NETSTACK_DROP, 1, len);
        pbuf_free(p);
        return;
    }
    {
        uint64_t t0 = JNET_PROF_T0();
        err_t rc = ip6_input(p, &ns->netif);

        JNET_PROF_TIME(JNET_PROF_NETSTACK_IN, t0);
        JNET_PROF_ADD(JNET_PROF_NETSTACK_IN, 1, len);
        if (rc != ERR_OK) {
            JNET_PROF_ADD(JNET_PROF_NETSTACK_DROP, 1, len);
            pbuf_free(p);
        }
    }
}

void jnet_netstack_poll(jnet_netstack *ns)
{
    (void)ns;
    sys_check_timeouts();
}

jnet_status jnet_netstack_map(jnet_netstack *ns, const uint8_t ipv6[16],
                             const jnet_node_id *id)
{
    if (ns == NULL || ipv6 == NULL || id == NULL) {
        return JNET_ERR_INVALID;
    }
    return ns_map_add(ns, ipv6, id);
}

const jnet_node_id *jnet_netstack_node_for(jnet_netstack *ns,
                                           const uint8_t ipv6[16])
{
    if (ns == NULL || ipv6 == NULL) {
        return NULL;
    }
    return ns_map_find(ns, ipv6);
}
