#ifndef JNET_NET_H
#define JNET_NET_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/export.h"
#include "jnet/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Minimal socket abstraction for the reactor tests and TCP adapter.
 * On Windows it wraps SOCKET; on POSIX it wraps int. The value is opaque to
 * callers. JNET_SOCKET_INVALID is invalid on both.
 */
typedef intptr_t jnet_socket;

#define JNET_SOCKET_INVALID ((jnet_socket)-1)

JNET_API jnet_status jnet_net_init(void);
JNET_API void jnet_net_cleanup(void);

JNET_API jnet_socket jnet_socket_create_udp(void);
JNET_API jnet_socket jnet_socket_create_tcp(void);
JNET_API jnet_status jnet_socket_bind_loopback(jnet_socket socket, uint16_t port,
                                               uint16_t *bound_port);
/* Bind 0.0.0.0 for internet-facing listeners. Prefer an explicit firewall
 * policy; this API deliberately has no address-family magic. */
JNET_API jnet_status jnet_socket_bind_any(jnet_socket socket, uint16_t port,
                                          uint16_t *bound_port);
JNET_API jnet_status jnet_socket_connect(jnet_socket socket,
                                         const char *ip, uint16_t port);
JNET_API jnet_status jnet_socket_connect_start(jnet_socket socket,
                                               const char *ip, uint16_t port);
JNET_API jnet_status jnet_socket_connect_finish(jnet_socket socket);
JNET_API jnet_status jnet_socket_listen(jnet_socket socket, int backlog);
JNET_API jnet_status jnet_socket_set_nonblock(jnet_socket socket, int enabled);
JNET_API jnet_status jnet_socket_set_nodelay(jnet_socket socket, int enabled);
JNET_API jnet_status jnet_socket_set_broadcast(jnet_socket socket, int enabled);
JNET_API jnet_status jnet_socket_set_reuseaddr(jnet_socket socket, int enabled);
JNET_API jnet_status jnet_socket_sendto(jnet_socket socket,
                                        const void *data, size_t len,
                                        const char *ip, uint16_t port);
JNET_API jnet_status jnet_socket_recvfrom(jnet_socket socket,
                                          void *data, size_t cap, size_t *len);
/* Datagram receive with the source address. ip must hold at least 46 bytes. */
JNET_API jnet_status jnet_socket_recvfrom_addr(jnet_socket socket,
                                               void *data, size_t cap,
                                               size_t *len,
                                               char *ip, size_t ip_cap,
                                               uint16_t *port);
JNET_API jnet_status jnet_socket_accept(jnet_socket listener,
                                        jnet_socket *accepted);
/* Numeric remote address of a connected socket (IPv4 or IPv6). ip must hold
 * at least 46 bytes for IPv6. */
JNET_API jnet_status jnet_socket_remote_addr(jnet_socket socket,
                                             char *ip, size_t ip_cap,
                                             uint16_t *port);
JNET_API jnet_status jnet_socket_read(jnet_socket socket, void *data, size_t cap,
                                      size_t *len);
JNET_API jnet_status jnet_socket_write(jnet_socket socket, const void *data,
                                       size_t len, size_t *written);
JNET_API void jnet_socket_close(jnet_socket socket);

#ifdef __cplusplus
}
#endif

#endif /* JNET_NET_H */
