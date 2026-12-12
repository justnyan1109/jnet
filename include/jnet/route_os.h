#ifndef JNET_ROUTE_OS_H
#define JNET_ROUTE_OS_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/export.h"
#include "jnet/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Configure the host routing table for a jnet TUN interface.
 *
 * install brings the interface up, assigns self_ipv6/128 when provided and
 * installs prefix (for example "600::/7") through the interface. remove
 * reverses the route and address. Platforms without TUN support return
 * JNET_ERR_UNSUPPORTED. */
JNET_API jnet_status jnet_route_os_install(const char *ifname,
                                           const uint8_t self_ipv6[16],
                                           const char *prefix);
JNET_API jnet_status jnet_route_os_remove(const char *ifname,
                                          const uint8_t self_ipv6[16],
                                          const char *prefix);

/* Format prefix/bits as text, for example 600::/7. */
JNET_API jnet_status jnet_route_os_format_prefix(const uint8_t prefix[16],
                                                 uint8_t bits, char *out,
                                                 size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* JNET_ROUTE_OS_H */
