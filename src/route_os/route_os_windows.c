#include <jnet/route_os.h>

#include <process.h>
#include <stdio.h>
#include <string.h>

#include "jnet/address.h"

static void self_text(const uint8_t self_ipv6[16], char *out, size_t cap)
{
    char addr[64];

    out[0] = '\0';
    if (self_ipv6 != NULL &&
        jnet_address_ipv6_format(self_ipv6, addr, sizeof(addr)) == JNET_OK) {
        snprintf(out, cap, "%s/128", addr);
    }
}

static int run_netsh(const char *a, const char *b, const char *c,
                     const char *d, const char *e, const char *f,
                     const char *g, const char *h)
{
    intptr_t rc = _spawnlp(_P_WAIT, "netsh", "netsh", a, b, c, d, e, f, g,
                           h, (char *)NULL);

    return rc == 0 ? 0 : -1;
}

jnet_status jnet_route_os_install(const char *ifname,
                                  const uint8_t self_ipv6[16],
                                  const char *prefix)
{
    char self[80];
    char if_arg[300];
    char route_arg[300];
    char addr_arg[300];

    if (ifname == NULL || prefix == NULL) {
        return JNET_ERR_INVALID;
    }
    snprintf(if_arg, sizeof(if_arg), "interface=%s", ifname);
    snprintf(route_arg, sizeof(route_arg), "prefix=%s", prefix);
    self_text(self_ipv6, self, sizeof(self));
    if (self[0] != '\0') {
        snprintf(addr_arg, sizeof(addr_arg), "address=%s", self);
        if (run_netsh("interface", "ipv6", "add", "address", if_arg,
                      addr_arg, NULL, NULL) != 0) {
            return JNET_ERR_IO;
        }
    }
    if (run_netsh("interface", "ipv6", "add", "route", route_arg, if_arg,
                  NULL, NULL) != 0) {
        return JNET_ERR_IO;
    }
    return JNET_OK;
}

jnet_status jnet_route_os_remove(const char *ifname,
                                 const uint8_t self_ipv6[16],
                                 const char *prefix)
{
    char self[80];
    char if_arg[300];
    char route_arg[300];
    char addr_arg[300];

    if (ifname == NULL || prefix == NULL) {
        return JNET_ERR_INVALID;
    }
    snprintf(if_arg, sizeof(if_arg), "interface=%s", ifname);
    snprintf(route_arg, sizeof(route_arg), "prefix=%s", prefix);
    if (run_netsh("interface", "ipv6", "delete", "route", route_arg, if_arg,
                  NULL, NULL) != 0) {
        return JNET_ERR_IO;
    }
    self_text(self_ipv6, self, sizeof(self));
    if (self[0] != '\0') {
        snprintf(addr_arg, sizeof(addr_arg), "address=%s", self);
        (void)run_netsh("interface", "ipv6", "delete", "address", if_arg,
                        addr_arg, NULL, NULL);
    }
    return JNET_OK;
}
