#ifndef JNET_LWIPOPTS_H
#define JNET_LWIPOPTS_H

/*
 * lwIP configuration for jnet-stack: userspace IPv6 TCP over the jnet
 * packet overlay. NO_SYS (raw/callback) API, no OS port required.
 */

#include <stdlib.h>

#define NO_SYS                          1

#define LWIP_SOCKET                     0
#define LWIP_NETCONN                    0
#define LWIP_NETIF_API                  0
#define LWIP_TIMERS                     1
#define SYS_LIGHTWEIGHT_PROT            0

#define LWIP_IPV4                       0
#define LWIP_IPV6                       1
#define LWIP_IPV6_MLD                   0
#define LWIP_IPV6_DHCP6                 0
#define LWIP_IPV6_AUTOCONFIG            0
#define LWIP_ND6_QUEUEING               0

#define LWIP_ARP                        0
#define LWIP_ETHERNET                   0
#define LWIP_DHCP                       0
#define LWIP_AUTOIP                     0
#define LWIP_DNS                        0

#define LWIP_ICMP                       1
#define LWIP_ICMPV6                     1
#define LWIP_TCP                        1
#define LWIP_UDP                        1
#define LWIP_RAW                        0

#define LWIP_STATS                      0
#define LWIP_DEBUG                      0
#define LWIP_NOASSERT                   1

#define MEM_LIBC_MALLOC                 1
#define MEMP_MEM_MALLOC                 1
#define MEMP_NUM_TCP_PCB                64
#define MEMP_NUM_TCP_PCB_LISTEN         8
#define MEMP_NUM_TCP_SEG                512

#define TCP_MSS                         64000
/* Window scaling 4 (max ~1 MB). The relay buffer must cover TCP_WND because
 * the window is credited only after data has been written to the socket. */
#define TCP_WND                         (512 * 1024)
/* lwIP's send buffer is a u16, so it cannot exceed 65535. We only upload small
 * requests/ACKs over this path; one MSS of send buffer is enough. */
#define TCP_SND_BUF                     65000
#define TCP_SNDLOWAT                    1460u
#define TCP_SND_QUEUELEN                (4 * ((TCP_SND_BUF + (TCP_MSS - 1)) / TCP_MSS))
#define LWIP_WND_SCALE                  1
#define TCP_RCV_SCALE                   4
/* TCP_MSS above 16K trips lwIP's conservative u16-underflow checks; the
 * receive path is u32/window-scaled and the send buffer stays <= 65535. */
#define LWIP_DISABLE_TCP_SANITY_CHECKS  1

#define LWIP_ALTCP                      0
#define LWIP_MPU_COMPATIBLE             0
#define LWIP_NETIF_HOSTNAME             0
#define LWIP_NETIF_STATUS_CALLBACK      0
#define LWIP_NETIF_LINK_CALLBACK        0

#define LWIP_RAND()                     ((u32_t)rand())

/* Multi-instance netstack support: select the netif by the local source
 * overlay address instead of relying on a single global default netif. */
struct netif;
struct netif *jnet_netstack_route_hook(const void *src, const void *dest);
#define LWIP_HOOK_IP6_ROUTE(src, dest) \
    jnet_netstack_route_hook((const void *)(src), (const void *)(dest))

#endif /* JNET_LWIPOPTS_H */
