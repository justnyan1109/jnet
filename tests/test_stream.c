#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

int main(void)
{
    uint8_t body1[] = "alpha";
    uint8_t body2[] = "beta";
    uint8_t frame1[128];
    uint8_t frame2[128];
    size_t frame1_len = sizeof(frame1);
    size_t frame2_len = sizeof(frame2);
    jnet_stream stream;
    const uint8_t *frame;
    size_t len;
    size_t i;

    CHECK(jnet_wire_frame_encode(1, 0, body1, 5, frame1, &frame1_len) == JNET_OK);
    CHECK(jnet_wire_frame_encode(2, 0, body2, 4, frame2, &frame2_len) == JNET_OK);

    CHECK(jnet_stream_init(&stream, 256) == JNET_OK);

    /* Feed byte by byte: no complete frame until the end. */
    for (i = 0; i + 1 < frame1_len; ++i) {
        CHECK(jnet_stream_append(&stream, frame1 + i, 1) == JNET_OK);
        CHECK(jnet_stream_next(&stream, &frame, &len) == JNET_ERR_AGAIN);
    }
    CHECK(jnet_stream_append(&stream, frame1 + frame1_len - 1, 1) == JNET_OK);
    CHECK(jnet_stream_next(&stream, &frame, &len) == JNET_OK);
    CHECK(len == frame1_len);
    CHECK(memcmp(frame, frame1, frame1_len) == 0);
    CHECK(jnet_stream_consume(&stream, len) == JNET_OK);
    CHECK(jnet_stream_next(&stream, &frame, &len) == JNET_ERR_AGAIN);

    /* Two frames back-to-back. */
    CHECK(jnet_stream_append(&stream, frame1, frame1_len) == JNET_OK);
    CHECK(jnet_stream_append(&stream, frame2, frame2_len) == JNET_OK);
    CHECK(jnet_stream_next(&stream, &frame, &len) == JNET_OK);
    CHECK(len == frame1_len);
    CHECK(jnet_stream_consume(&stream, len) == JNET_OK);
    CHECK(jnet_stream_next(&stream, &frame, &len) == JNET_OK);
    CHECK(len == frame2_len);
    CHECK(memcmp(frame, frame2, frame2_len) == 0);
    CHECK(jnet_stream_consume(&stream, len) == JNET_OK);

    /* Malformed magic is rejected. */
    frame1[0] = 'X';
    CHECK(jnet_stream_append(&stream, frame1, frame1_len) == JNET_OK);
    CHECK(jnet_stream_next(&stream, &frame, &len) == JNET_ERR_PROTOCOL);

    jnet_stream_free(&stream);
    printf("stream tests passed\n");
    return 0;
}
