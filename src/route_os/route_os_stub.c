#include <jnet/route_os.h>

jnet_status jnet_route_os_install(const char *ifname,
                                  const uint8_t self_ipv6[16],
                                  const char *prefix)
{
    (void)ifname;
    (void)self_ipv6;
    (void)prefix;
    return JNET_ERR_UNSUPPORTED;
}

jnet_status jnet_route_os_remove(const char *ifname,
                                 const uint8_t self_ipv6[16],
                                 const char *prefix)
{
    (void)ifname;
    (void)self_ipv6;
    (void)prefix;
    return JNET_ERR_UNSUPPORTED;
}
