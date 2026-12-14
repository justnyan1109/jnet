#ifndef JNET_ATTACH_SOCKET_H
#define JNET_ATTACH_SOCKET_H

#include <stdint.h>

#include <jnet/attach.h>
#include <jnet/export.h>
#include <jnet/net.h>
#include <jnet/status.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Relay an JATTACH stream to a TCP socket. Used by the ESP side for
 * jnet->LAN (incoming attach stream, dial target) and by the SOCKS side for
 * LAN->jnet (accepted socket, attach stream opened to the peer).
 *
 * The relay owns both the socket and the attach stream and frees them on
 * destroy.
 */
typedef struct jnet_attach_socket jnet_attach_socket;

typedef struct jnet_attach_socket_config {
    uint32_t struct_size;
    jnet_attach_stream *attach; /* required, ownership transfers */
    jnet_socket socket;         /* required, connected, ownership transfers */
} jnet_attach_socket_config;

JNET_API jnet_attach_socket_config jnet_attach_socket_config_default(void);
JNET_API jnet_status jnet_attach_socket_adopt(
    const jnet_attach_socket_config *config, jnet_attach_socket **out);
JNET_API jnet_status jnet_attach_socket_dial(jnet_attach_stream *attach,
                                             const char *host, uint16_t port,
                                             jnet_attach_socket **out);
JNET_API void jnet_attach_socket_tick(jnet_attach_socket *relay,
                                      jnet_time_ms now_ms);
JNET_API int jnet_attach_socket_done(const jnet_attach_socket *relay);
JNET_API void jnet_attach_socket_destroy(jnet_attach_socket *relay);

#ifdef __cplusplus
}
#endif

#endif /* JNET_ATTACH_SOCKET_H */
