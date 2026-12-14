#ifndef JNET_ATTACH_BRIDGE_H
#define JNET_ATTACH_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#include <jnet/attach.h>
#include <jnet/export.h>
#include <jnet/node.h>
#include <jnet/status.h>

#ifdef __cplusplus
extern "C" {
#endif

#define JNET_ATTACH_BRIDGE_HEADER_MAX 128u
#define JNET_ATTACH_BRIDGE_BUF 1200u

typedef struct jnet_attach_bridge jnet_attach_bridge;

typedef struct jnet_attach_bridge_config {
    uint32_t struct_size;
    jnet_attach_stream *attach; /* borrowed */
    jnet_node_stream *stream;   /* borrowed */
    /* Optional exit target header, sent on the jnet stream before data. */
    uint8_t header[JNET_ATTACH_BRIDGE_HEADER_MAX];
    size_t header_len;
} jnet_attach_bridge_config;

JNET_API jnet_attach_bridge_config jnet_attach_bridge_config_default(void);
JNET_API jnet_status jnet_attach_bridge_create(
    const jnet_attach_bridge_config *config, jnet_attach_bridge **out);
JNET_API void jnet_attach_bridge_tick(jnet_attach_bridge *bridge,
                                     jnet_time_ms now_ms);
JNET_API int jnet_attach_bridge_done(const jnet_attach_bridge *bridge);
JNET_API void jnet_attach_bridge_destroy(jnet_attach_bridge *bridge);

#ifdef __cplusplus
}
#endif

#endif /* JNET_ATTACH_BRIDGE_H */
