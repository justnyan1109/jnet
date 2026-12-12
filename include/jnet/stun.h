#ifndef JNET_STUN_H
#define JNET_STUN_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/export.h"
#include "jnet/status.h"
#include "jnet/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JNET_STUN_TRANSACTION_SIZE 12u

/*
 * Minimal blocking STUN binding client (RFC 5389). The server must be a
 * numeric IPv4 address. The result is the XOR-MAPPED-ADDRESS, or the legacy
 * MAPPED-ADDRESS when the server omits XOR support.
 */
JNET_API jnet_status jnet_stun_query(const char *server, uint16_t port,
                                     jnet_time_ms timeout_ms,
                                     char *ip, size_t ip_cap,
                                     uint16_t *mapped_port);

/* Resolve a host name or IPv4 literal to a numeric IPv4 address. */
JNET_API jnet_status jnet_stun_resolve(const char *server, char *ip,
                                       size_t ip_cap);

/* Parse a binding response. transaction is the 12-byte request id. */
JNET_API jnet_status jnet_stun_parse(const uint8_t *data, size_t len,
                                     const uint8_t transaction[12],
                                     char *ip, size_t ip_cap,
                                     uint16_t *mapped_port);

#ifdef __cplusplus
}
#endif

#endif /* JNET_STUN_H */
