#ifndef JNET_TUN_H
#define JNET_TUN_H

/*
 * Portable layer-3 tunnel device.
 *
 * This is deliberately a thin OS abstraction: jnet itself only moves opaque
 * IP packets. Reliability, ordering and congestion control are left to the
 * transport above the tunnel (normally the host TCP/IP stack), the same way
 * Yggdrasil/Ironwood expose a packet overlay.
 *
 * Backends live in src/tun (Linux TUN, Windows Wintun, macOS utun, stub).
 */

#include <stddef.h>
#include <stdint.h>

#include "jnet/export.h"
#include "jnet/status.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct jnet_tun jnet_tun;

typedef struct jnet_tun_config {
    /* Interface name. NULL or "" lets the kernel pick one. The Linux backend
     * understands the usual "%d" placeholder, e.g. "jnet%d". */
    const char *name;
    /* Link MTU. 0 selects 1280 (the IPv6 minimum). Keep it <= the largest
     * payload jnet_node_send accepts (JNET_SESSION_MAX_PAYLOAD). */
    uint16_t mtu;
    /* 1 = do not configure the interface address/MTU; the caller will use
     * the OS tools. The device is still opened and attached. */
    uint8_t no_configure;
} jnet_tun_config;

/* Open and attach a TUN device. Requires CAP_NET_ADMIN / root on the host. */
JNET_API jnet_status jnet_tun_open(const jnet_tun_config *config,
                                   jnet_tun **out);
JNET_API void jnet_tun_destroy(jnet_tun *tun);

/* Non-blocking packet read. Returns JNET_ERR_AGAIN when no packet is ready.
 * The buffer must hold at least the MTU. */
JNET_API jnet_status jnet_tun_read(jnet_tun *tun, void *buf, size_t cap,
                                   size_t *len);
/* Write one IP packet. Returns JNET_ERR_AGAIN if the device is busy. */
JNET_API jnet_status jnet_tun_write(jnet_tun *tun, const void *buf, size_t len);

/* Copy the actual interface name (e.g. "jnet0"). */
JNET_API jnet_status jnet_tun_name(const jnet_tun *tun, char *out, size_t cap);
JNET_API uint16_t jnet_tun_mtu(const jnet_tun *tun);
/* Platform file descriptor for select/poll, or -1 when not applicable. */
JNET_API int jnet_tun_fd(const jnet_tun *tun);

#ifdef __cplusplus
}
#endif

#endif /* JNET_TUN_H */
