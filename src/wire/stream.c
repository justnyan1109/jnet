#include "jnet/stream.h"

#include "jnet/wire.h"

#include <stdlib.h>
#include <string.h>

jnet_status jnet_stream_init(jnet_stream *stream, size_t capacity)
{
    if (stream == NULL || capacity == 0) {
        return JNET_ERR_INVALID;
    }
    stream->buf = (uint8_t *)malloc(capacity);
    if (stream->buf == NULL) {
        return JNET_ERR_NOMEM;
    }
    stream->cap = capacity;
    stream->len = 0;
    return JNET_OK;
}

void jnet_stream_free(jnet_stream *stream)
{
    if (stream == NULL) {
        return;
    }
    free(stream->buf);
    stream->buf = NULL;
    stream->cap = 0;
    stream->len = 0;
}

jnet_status jnet_stream_append(jnet_stream *stream, const void *data, size_t len)
{
    if (stream == NULL || (data == NULL && len != 0)) {
        return JNET_ERR_INVALID;
    }
    if (stream->len > stream->cap || len > stream->cap - stream->len) {
        return JNET_ERR_LIMIT;
    }
    if (len != 0) {
        memcpy(stream->buf + stream->len, data, len);
    }
    stream->len += len;
    return JNET_OK;
}

jnet_status jnet_stream_next(jnet_stream *stream, const uint8_t **frame,
                             size_t *frame_len)
{
    size_t needed = 0;
    jnet_status status;

    if (stream == NULL || frame == NULL || frame_len == NULL) {
        return JNET_ERR_INVALID;
    }
    status = jnet_wire_frame_need(stream->buf, stream->len, &needed);
    if (status != JNET_OK) {
        return status;
    }
    if (needed > stream->len) {
        return JNET_ERR_AGAIN;
    }
    *frame = stream->buf;
    *frame_len = needed;
    return JNET_OK;
}

jnet_status jnet_stream_consume(jnet_stream *stream, size_t len)
{
    if (stream == NULL || len > stream->len) {
        return JNET_ERR_INVALID;
    }
    if (len < stream->len) {
        memmove(stream->buf, stream->buf + len, stream->len - len);
    }
    stream->len -= len;
    return JNET_OK;
}
