#ifndef JNET_SOCKS_H
#define JNET_SOCKS_H

#include <stdint.h>

#include "jnet/jnet.h"
#include "netstack.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct jnet_socks jnet_socks;

/* Start a local SOCKS5 CONNECT proxy that dials targets through the userspace
 * netstack. Supports <hex-node-id>.pk.jnet and literal overlay IPv6 targets. */
JNET_API jnet_socks *jnet_socks_create(jnet_netstack *ns, const char *host,
                                       uint16_t port);
JNET_API void jnet_socks_poll(jnet_socks *socks);
JNET_API void jnet_socks_destroy(jnet_socks *socks);

#ifdef __cplusplus
}
#endif

#endif /* JNET_SOCKS_H */
