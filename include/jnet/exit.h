#ifndef JNET_EXIT_H
#define JNET_EXIT_H

#include <stddef.h>
#include <stdint.h>

#include <jnet/attach.h>
#include <jnet/export.h>
#include <jnet/status.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * JEXIT request: the small target header sent on a jnet stream to ask an exit
 * peer to connect to target:port. For jnet->LAN the grant is forwarded to the
 * ESP, which verifies it; the peer cannot forge a target.
 */

#define JNET_EXIT_VERSION    1u
#define JNET_EXIT_TARGET_MAX 127u
#define JNET_EXIT_HEADER     8u

typedef struct jnet_exit_request {
    char target[JNET_EXIT_TARGET_MAX + 1u];
    uint16_t port;
    int has_grant;
    jnet_attach_grant grant;
} jnet_exit_request;

JNET_API jnet_status jnet_exit_encode(const jnet_exit_request *request,
                                      uint8_t *out, size_t cap,
                                      size_t *out_len);
JNET_API jnet_status jnet_exit_decode(const uint8_t *in, size_t len,
                                      jnet_exit_request *request,
                                      size_t *used);

#ifdef __cplusplus
}
#endif

#endif /* JNET_EXIT_H */
