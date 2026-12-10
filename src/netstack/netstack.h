#ifndef JNET_NETSTACK_H
#define JNET_NETSTACK_H

/*
 * Userspace IPv6 TCP/IP stack (lwIP) over the jnet packet overlay.
 * This is the yggstack-style path: no TUN, no root; applications reach the
 * stack through a local SOCKS5/port-forward listener.
 */

#include <stddef.h>
#include <stdint.h>

#include "jnet/jnet.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct jnet_netstack jnet_netstack;

/* Create the stack and attach the local overlay IPv6 address. */
JNET_API jnet_netstack *jnet_netstack_create(jnet_node *node,
                                             const uint8_t local_ipv6[16]);
JNET_API void jnet_netstack_destroy(jnet_netstack *ns);

/* Feed one received overlay IP packet from `from` into the stack. */
JNET_API void jnet_netstack_input(jnet_netstack *ns, const uint8_t *data,
                                  size_t len, const jnet_node_id *from);

/* Run lwIP timers. Call every main-loop iteration. */
JNET_API void jnet_netstack_poll(jnet_netstack *ns);

/* Register an overlay IPv6 -> node id mapping (used by netif output). */
JNET_API jnet_status jnet_netstack_map(jnet_netstack *ns,
                                       const uint8_t ipv6[16],
                                       const jnet_node_id *id);
/* Resolve an overlay IPv6 to a node id, or NULL. */
JNET_API const jnet_node_id *jnet_netstack_node_for(jnet_netstack *ns,
                                                    const uint8_t ipv6[16]);

#ifdef __cplusplus
}
#endif

#endif /* JNET_NETSTACK_H */
