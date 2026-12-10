#ifndef JNET_ADDRESS_H
#define JNET_ADDRESS_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/export.h"
#include "jnet/status.h"
#include "jnet/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* "jnet:" + 64 hex digits + NUL. */
#define JNET_ADDRESS_TEXT_MAX 70u
/* Maximum textual IPv6 address including NUL. */
#define JNET_ADDRESS_IPV6_TEXT_MAX 46u

/* Default overlay prefix: 0600::/7. Yggdrasil uses 0200::/7, Mycelium uses
 * 0400::/7; 0600::/7 is the next adjacent deprecated range, so jnet does not
 * collide with either on a shared host. The prefix is configurable. */
#define JNET_ADDRESS_DEFAULT_PREFIX_BITS 7u

/*
 * Canonical overlay address: "jnet:<64 lowercase hex>".
 *
 * The node_id stays the only identity. The text form is for configuration,
 * logs and APIs; the optional IPv6 form is a deterministic policy mapping for
 * a future TUN adapter, not a replacement for node_id and not reversible.
 */
JNET_API jnet_status jnet_address_format(const jnet_node_id *id, char *out,
                                         size_t cap);
/* Accepts canonical "jnet:<hex>" and bare 64-digit hex. */
JNET_API jnet_status jnet_address_parse(const char *text, jnet_node_id *out);

/* Deterministic prefix mapping: prefix_bits from prefix, the rest from
 * SHA-256("jnet-addr-v1" || node_id). Requires jnet_crypto_init(). */
JNET_API void jnet_address_default_prefix(uint8_t out[16]);
JNET_API jnet_status jnet_address_ipv6(const jnet_node_id *id,
                                       uint8_t out[16]);
JNET_API jnet_status jnet_address_ipv6_ex(const jnet_node_id *id,
                                          const uint8_t prefix[16],
                                          uint8_t prefix_bits,
                                          uint8_t out[16]);
JNET_API jnet_status jnet_address_ipv6_format(const uint8_t addr[16],
                                              char *out, size_t cap);
JNET_API jnet_status jnet_address_ipv6_parse(const char *text,
                                             uint8_t out[16]);

#ifdef __cplusplus
}
#endif

#endif /* JNET_ADDRESS_H */
