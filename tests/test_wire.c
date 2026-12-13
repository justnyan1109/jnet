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

static int test_varint(void)
{
    static const uint64_t values[] = {
        0, 1, 127, 128, 300, 16384, 0xFFFFFFFFu, UINT64_MAX
    };
    uint8_t buf[64];
    size_t i;

    for (i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
        jnet_wire_writer w;
        jnet_wire_reader r;
        uint64_t out = 0;

        jnet_wire_writer_init(&w, buf, sizeof(buf));
        CHECK(jnet_wire_put_varint(&w, values[i]) == JNET_OK);
        CHECK(w.len > 0 && w.len <= JNET_WIRE_MAX_VARINT);
        jnet_wire_reader_init(&r, buf, w.len);
        CHECK(jnet_wire_get_varint(&r, &out) == JNET_OK);
        CHECK(out == values[i]);
        CHECK(r.pos == w.len);
    }

    {
        uint8_t bad1[] = { 0x80 };
        uint8_t bad2[] = { 0x80, 0x00 };
        uint8_t bad3[10];
        jnet_wire_reader r;
        uint64_t out;

        memset(bad3, 0xFF, sizeof(bad3));
        jnet_wire_reader_init(&r, bad1, sizeof(bad1));
        CHECK(jnet_wire_get_varint(&r, &out) == JNET_ERR_PROTOCOL);
        jnet_wire_reader_init(&r, bad2, sizeof(bad2));
        CHECK(jnet_wire_get_varint(&r, &out) == JNET_ERR_PROTOCOL);
        jnet_wire_reader_init(&r, bad3, sizeof(bad3));
        CHECK(jnet_wire_get_varint(&r, &out) == JNET_ERR_PROTOCOL);
    }
    return 0;
}

static int test_fixed(void)
{
    uint8_t buf[16];
    jnet_wire_writer w;
    jnet_wire_reader r;
    uint16_t v16;
    uint32_t v32;
    uint64_t v64;

    jnet_wire_writer_init(&w, buf, sizeof(buf));
    CHECK(jnet_wire_put_u16(&w, 0x1234) == JNET_OK);
    CHECK(jnet_wire_put_u32(&w, 0x89ABCDEF) == JNET_OK);
    CHECK(jnet_wire_put_u64(&w, 0x0123456789ABCDEFULL) == JNET_OK);
    CHECK(w.len == 14);
    jnet_wire_reader_init(&r, buf, w.len);
    CHECK(jnet_wire_get_u16(&r, &v16) == JNET_OK);
    CHECK(v16 == 0x1234);
    CHECK(jnet_wire_get_u32(&r, &v32) == JNET_OK);
    CHECK(v32 == 0x89ABCDEF);
    CHECK(jnet_wire_get_u64(&r, &v64) == JNET_OK);
    CHECK(v64 == 0x0123456789ABCDEFULL);
    return 0;
}

static int test_tlv(void)
{
    uint8_t buf[64];
    jnet_wire_writer w;
    jnet_wire_reader r;
    uint64_t type;
    const uint8_t *value;
    size_t len;

    jnet_wire_writer_init(&w, buf, sizeof(buf));
    CHECK(jnet_wire_put_tlv(&w, 300, "hello", 5) == JNET_OK);
    CHECK(jnet_wire_put_tlv(&w, 1, NULL, 0) == JNET_OK);
    jnet_wire_reader_init(&r, buf, w.len);
    CHECK(jnet_wire_get_tlv(&r, &type, &value, &len) == JNET_OK);
    CHECK(type == 300);
    CHECK(len == 5);
    CHECK(memcmp(value, "hello", 5) == 0);
    CHECK(jnet_wire_get_tlv(&r, &type, &value, &len) == JNET_OK);
    CHECK(type == 1);
    CHECK(len == 0);
    CHECK(r.pos == r.len);
    return 0;
}

static int test_frame(void)
{
    uint8_t body[64];
    uint8_t frame[256];
    uint8_t frame2[256];
    jnet_wire_writer w;
    size_t frame_len = sizeof(frame);
    size_t frame2_len = sizeof(frame2);
    uint8_t type;
    uint16_t flags;
    const uint8_t *decoded;
    size_t decoded_len;
    size_t consumed;
    size_t offset;

    jnet_wire_writer_init(&w, body, sizeof(body));
    CHECK(jnet_wire_put_tlv(&w, 1, "abc", 3) == JNET_OK);
    CHECK(jnet_wire_frame_encode(42, 0x1234, body, w.len,
                                 frame, &frame_len) == JNET_OK);
    CHECK(jnet_wire_frame_decode(frame, frame_len, &type, &flags,
                                 &decoded, &decoded_len, &consumed) == JNET_OK);
    CHECK(type == 42);
    CHECK(flags == 0x1234);
    CHECK(decoded_len == w.len);
    CHECK(memcmp(decoded, body, w.len) == 0);
    CHECK(consumed == frame_len);

    /* Concatenated frames. */
    frame2_len = sizeof(frame2);
    CHECK(jnet_wire_frame_encode(43, 0, body, w.len,
                                 frame2, &frame2_len) == JNET_OK);
    memcpy(frame + frame_len, frame2, frame2_len);
    offset = 0;
    CHECK(jnet_wire_frame_decode(frame + offset, frame_len + frame2_len,
                                 &type, &flags, &decoded, &decoded_len,
                                 &consumed) == JNET_OK);
    CHECK(type == 42);
    offset += consumed;
    CHECK(jnet_wire_frame_decode(frame + offset, frame_len + frame2_len - offset,
                                 &type, &flags, &decoded, &decoded_len,
                                 &consumed) == JNET_OK);
    CHECK(type == 43);
    offset += consumed;
    CHECK(offset == frame_len + frame2_len);

    /* Malformed inputs. */
    CHECK(jnet_wire_frame_decode(frame, 3, &type, &flags,
                                 &decoded, &decoded_len, &consumed) == JNET_ERR_PROTOCOL);
    frame[0] = 'X';
    CHECK(jnet_wire_frame_decode(frame, frame_len, &type, &flags,
                                 &decoded, &decoded_len, &consumed) == JNET_ERR_PROTOCOL);
    frame[0] = JNET_WIRE_MAGIC0;
    frame[1] = JNET_WIRE_MAGIC1;
    frame[2] = (uint8_t)(JNET_WIRE_VERSION + 1u);
    CHECK(jnet_wire_frame_decode(frame, frame_len, &type, &flags,
                                 &decoded, &decoded_len, &consumed) == JNET_ERR_PROTOCOL);
    return 0;
}

static int test_huge_tlv_length(void)
{
    uint8_t buf[32];
    jnet_wire_writer w;
    jnet_wire_reader r;
    uint64_t type;
    const uint8_t *value;
    size_t len;

    jnet_wire_writer_init(&w, buf, sizeof(buf));
    CHECK(jnet_wire_put_varint(&w, 1) == JNET_OK);
    CHECK(jnet_wire_put_varint(&w, UINT64_MAX) == JNET_OK);
    CHECK(jnet_wire_put_u8(&w, 0xAA) == JNET_OK);
    jnet_wire_reader_init(&r, buf, w.len);
    CHECK(jnet_wire_get_tlv(&r, &type, &value, &len) == JNET_ERR_PROTOCOL);
    return 0;
}

static int test_limits(void)
{
    uint8_t buf[2];
    jnet_wire_writer w;

    jnet_wire_writer_init(&w, buf, sizeof(buf));
    CHECK(jnet_wire_put_bytes(&w, "abc", 3) == JNET_ERR_LIMIT);
    CHECK(jnet_wire_put_u8(&w, 1) == JNET_ERR_LIMIT);

    jnet_wire_writer_init(&w, buf, sizeof(buf));
    CHECK(jnet_wire_put_varint(&w, 16384) == JNET_ERR_LIMIT);
    return 0;
}

int main(void)
{
    int failures = 0;

    failures += test_varint();
    failures += test_fixed();
    failures += test_tlv();
    failures += test_huge_tlv_length();
    failures += test_frame();
    failures += test_limits();

    if (failures == 0) {
        printf("wire tests passed\n");
        return 0;
    }
    fprintf(stderr, "%d wire test(s) failed\n", failures);
    return 1;
}
