#ifndef JNET_API_H
#define JNET_API_H

#include <stddef.h>
#include <stdint.h>

#include <jnet/export.h>
#include <jnet/node.h>
#include <jnet/reactor.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Small local control/status API for jnet tools.
 *
 * Serves read-only JSON over HTTP on loopback and, on POSIX, over a Unix
 * domain socket. The server is driven by the same reactor as the node; there
 * are no threads. Requests are deliberately small and are closed after one
 * response.
 */

typedef struct jnet_api jnet_api;

typedef struct jnet_api_config {
    jnet_reactor *reactor;     /* required */
    jnet_node *node;           /* borrowed */
    const jnet_node_id *self;  /* borrowed; used by /v1/identity */
    const char *role;          /* "tun" / "stack"; copied */
    const char *http_host;     /* NULL/empty or loopback host */
    uint16_t http_port;        /* 0 disables HTTP */
    const char *unix_path;     /* POSIX only; NULL disables */
    const char *token;         /* optional Bearer token */
} jnet_api_config;

JNET_API jnet_status jnet_api_create(const jnet_api_config *config,
                                     jnet_api **out,
                                     uint16_t *bound_http_port);
JNET_API void jnet_api_destroy(jnet_api *api);

#ifdef __cplusplus
}
#endif

#endif /* JNET_API_H */
