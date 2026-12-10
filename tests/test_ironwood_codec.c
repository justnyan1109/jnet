#include "../src/route/ironwood/iw_wire.h"
#include "../src/route/ironwood/iw_bloom.h"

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
        0, 1, 127, 128, 255, 16384, 0xffffffffu, 0xffffffffffffffffull
    };
    size_t i;

    for (i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
        uint8_t buf[16];
        size_t pos = 0;
        size_t out = 0;
        uint64_t got = 0;

        CHECK(iw_varint_size(values[i]) <= sizeof(buf));
        CHECK(iw_put_varint(buf, sizeof(buf), &pos, values[i]));
        CHECK(pos == iw_varint_size(values[i]));
        CHECK(iw_get_varint(buf, pos, &out, &got));
        CHECK(out == pos);
        CHECK(got == values[i]);
    }
    {
        uint8_t truncated[2] = {0x80u, 0x80u};
        size_t pos = 0;
        uint64_t got = 0;

        CHECK(!iw_get_varint(truncated, sizeof(truncated), &pos, &got));
    }
    return 0;
}

static int test_path(void)
{
    static const uint64_t path[] = {1, 127, 128, 16384, 0xffffffffu};
    uint8_t buf[64];
    size_t pos = 0;
    size_t count = 0;
    uint64_t decoded[IW_PATH_MAX];

    CHECK(iw_path_size(path, 5) <= sizeof(buf));
    CHECK(iw_put_path(buf, sizeof(buf), &pos, path, 5));
    CHECK(pos == iw_path_size(path, 5));
    {
        size_t out = 0;

        CHECK(iw_get_path(buf, pos, &out, decoded, IW_PATH_MAX, &count));
        CHECK(out == pos);
    }
    CHECK(count == 5);
    CHECK(memcmp(decoded, path, sizeof(path)) == 0);

    pos = 0;
    CHECK(iw_put_path(buf, sizeof(buf), &pos, NULL, 0));
    CHECK(pos == 1);
    {
        size_t out = 0;
        size_t n = 99;

        CHECK(iw_get_path(buf, pos, &out, decoded, IW_PATH_MAX, &n));
        CHECK(n == 0);
    }
    {
        uint8_t bad[2] = {0x01u, 0x80u};
        size_t out = 0;
        size_t n = 0;

        CHECK(!iw_get_path(bad, sizeof(bad), &out, decoded, IW_PATH_MAX, &n));
    }
    return 0;
}

static int test_bloom(void)
{
    iw_bloom bloom;
    iw_bloom other;
    iw_bloom copy;
    uint8_t encoded[IW_BLOOM_ENCODED_MAX];
    size_t encoded_len = 0;

    iw_bloom_init(&bloom);
    CHECK(!iw_bloom_test(&bloom, (const uint8_t *)"alpha", 5));
    iw_bloom_add(&bloom, (const uint8_t *)"alpha", 5);
    iw_bloom_add(&bloom, (const uint8_t *)"beta", 4);
    CHECK(iw_bloom_test(&bloom, (const uint8_t *)"alpha", 5));
    CHECK(iw_bloom_test(&bloom, (const uint8_t *)"beta", 4));
    CHECK(!iw_bloom_test(&bloom, (const uint8_t *)"gamma", 5));

    CHECK(iw_bloom_encoded_size(&bloom) <= sizeof(encoded));
    CHECK(iw_bloom_encode(&bloom, encoded, sizeof(encoded), &encoded_len));
    CHECK(encoded_len == iw_bloom_encoded_size(&bloom));
    CHECK(iw_bloom_decode(&copy, encoded, encoded_len));
    CHECK(memcmp(&bloom, &copy, sizeof(bloom)) == 0);
    CHECK(iw_bloom_test(&copy, (const uint8_t *)"alpha", 5));

    iw_bloom_init(&other);
    iw_bloom_add(&other, (const uint8_t *)"delta", 5);
    iw_bloom_merge(&copy, &other);
    CHECK(iw_bloom_test(&copy, (const uint8_t *)"delta", 5));

    /* All-zero and all-one words are compressed into flags only. */
    memset(&bloom, 0, sizeof(bloom));
    CHECK(iw_bloom_encode(&bloom, encoded, sizeof(encoded), &encoded_len));
    CHECK(encoded_len == IW_BLOOM_FLAG_BYTES * 2u);
    memset(&bloom, 0xff, sizeof(bloom));
    CHECK(iw_bloom_encode(&bloom, encoded, sizeof(encoded), &encoded_len));
    CHECK(encoded_len == IW_BLOOM_FLAG_BYTES * 2u);

    /* Both flags set for the same word is invalid. */
    memset(encoded, 0, sizeof(encoded));
    encoded[0] = 0x80u;
    encoded[IW_BLOOM_FLAG_BYTES] = 0x80u;
    CHECK(!iw_bloom_decode(&copy, encoded, IW_BLOOM_FLAG_BYTES * 2u));
    return 0;
}

int main(void)
{
    CHECK(test_varint() == 0);
    CHECK(test_path() == 0);
    CHECK(test_bloom() == 0);
    printf("ironwood codec tests passed\n");
    return 0;
}
