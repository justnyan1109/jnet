#include <jnet/route_os.h>

#include <stdio.h>

#include "jnet/address.h"

jnet_status jnet_route_os_format_prefix(const uint8_t prefix[16], uint8_t bits,
                                        char *out, size_t cap)
{
    char addr[64];

    if (prefix == NULL || out == NULL || cap == 0 || bits == 0 ||
        bits > 128) {
        return JNET_ERR_INVALID;
    }
    if (jnet_address_ipv6_format(prefix, addr, sizeof(addr)) != JNET_OK) {
        return JNET_ERR_INVALID;
    }
    if (snprintf(out, cap, "%s/%u", addr, (unsigned)bits) >= (int)cap) {
        return JNET_ERR_LIMIT;
    }
    return JNET_OK;
}
