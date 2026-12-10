#ifndef JNET_STREAM_H
#define JNET_STREAM_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/export.h"
#include "jnet/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Byte-stream framing buffer for TCP.
 *
 * Append bytes as they arrive; next() returns a complete wire frame or
 * JNET_ERR_AGAIN. consume() removes the returned frame.
 */
typedef struct jnet_stream {
    uint8_t *buf;
    size_t cap;
    size_t len;
} jnet_stream;

JNET_API jnet_status jnet_stream_init(jnet_stream *stream, size_t capacity);
JNET_API void jnet_stream_free(jnet_stream *stream);
JNET_API jnet_status jnet_stream_append(jnet_stream *stream,
                                        const void *data, size_t len);
JNET_API jnet_status jnet_stream_next(jnet_stream *stream,
                                      const uint8_t **frame, size_t *frame_len);
JNET_API jnet_status jnet_stream_consume(jnet_stream *stream, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* JNET_STREAM_H */
