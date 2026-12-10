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

static void make_id(jnet_node_id *id)
{
    size_t i;

    memset(id, 0, sizeof(*id));
    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        id->bytes[i] = (uint8_t)(i + 1);
    }
}

int main(void)
{
    static const char expected[] =
        "jnet:0102030405060708090a0b0c0d0e0f10"
        "1112131415161718191a1b1c1d1e1f20";
    jnet_node_id id;
    jnet_node_id parsed;
    jnet_node_id zero;
    jnet_node_id other;
    uint8_t addr[16];
    uint8_t addr2[16];
    uint8_t parsed_addr[16];
    char text[JNET_ADDRESS_TEXT_MAX];
    char ipv6[JNET_ADDRESS_IPV6_TEXT_MAX];
    char ipv6_again[JNET_ADDRESS_IPV6_TEXT_MAX];

    CHECK(jnet_crypto_init() == JNET_OK);
    make_id(&id);

    CHECK(jnet_address_format(&id, text, sizeof(text)) == JNET_OK);
    CHECK(strcmp(text, expected) == 0);
    CHECK(jnet_address_format(&id, text, 10) == JNET_ERR_LIMIT);

    CHECK(jnet_address_parse(expected, &parsed) == JNET_OK);
    CHECK(jnet_node_id_equal(&parsed, &id));
    CHECK(jnet_address_parse(expected + 5, &parsed) == JNET_OK);
    CHECK(jnet_node_id_equal(&parsed, &id));
    CHECK(jnet_address_parse(
              "jnet:0102030405060708090A0B0C0D0E0F10"
              "1112131415161718191A1B1C1D1E1F20",
              &parsed) == JNET_OK);
    CHECK(jnet_node_id_equal(&parsed, &id));
    CHECK(jnet_address_parse("jnet:0102", &parsed) == JNET_ERR_INVALID);
    CHECK(jnet_address_parse(
              "jnet:0102030405060708090a0b0c0d0e0f10"
              "1112131415161718191a1b1c1d1e1f2g",
              &parsed) == JNET_ERR_INVALID);
    memset(&zero, 0, sizeof(zero));
    CHECK(jnet_address_format(&zero, text, sizeof(text)) == JNET_OK);
    CHECK(jnet_address_parse(text, &parsed) == JNET_ERR_INVALID);

    CHECK(jnet_address_ipv6(&id, addr) == JNET_OK);
    CHECK(jnet_address_ipv6(&id, addr2) == JNET_OK);
    CHECK(memcmp(addr, addr2, sizeof(addr)) == 0);
    CHECK((addr[0] & 0xfe) == 0x06);
    memset(&other, 0, sizeof(other));
    other.bytes[0] = 0x42;
    CHECK(jnet_address_ipv6(&other, addr2) == JNET_OK);
    CHECK(memcmp(addr, addr2, sizeof(addr)) != 0);

    CHECK(jnet_address_ipv6_format(addr, ipv6, sizeof(ipv6)) == JNET_OK);
    CHECK(jnet_address_ipv6_format(addr, ipv6_again, sizeof(ipv6_again)) ==
          JNET_OK);
    CHECK(strcmp(ipv6, ipv6_again) == 0);
    CHECK(strcmp(ipv6, "7ca:8233:d410:37a:5d30:e565:4e89:7e73") == 0);
    {
        uint8_t prefix[16];
        uint8_t custom[16];

        jnet_address_default_prefix(prefix);
        CHECK(prefix[0] == 0x06);
        CHECK(prefix[1] == 0x00);

        memset(prefix, 0, sizeof(prefix));
        prefix[0] = 0x02; /* Yggdrasil-style 0200::/7 */
        CHECK(jnet_address_ipv6_ex(&id, prefix, 7, custom) == JNET_OK);
        CHECK((custom[0] & 0xfe) == 0x02);

        memset(prefix, 0, sizeof(prefix));
        prefix[0] = 0x04; /* Mycelium-style 0400::/7 */
        CHECK(jnet_address_ipv6_ex(&id, prefix, 7, custom) == JNET_OK);
        CHECK((custom[0] & 0xfe) == 0x04);

        memset(prefix, 0, sizeof(prefix));
        prefix[0] = 0xfd; /* fd00::/8 */
        CHECK(jnet_address_ipv6_ex(&id, prefix, 8, custom) == JNET_OK);
        CHECK(custom[0] == 0xfd);

        CHECK(jnet_address_ipv6_ex(&id, prefix, 0, custom) ==
              JNET_ERR_INVALID);
        CHECK(jnet_address_ipv6_ex(&id, prefix, 129, custom) ==
              JNET_ERR_INVALID);
    }
    CHECK(jnet_address_ipv6_parse(ipv6, parsed_addr) == JNET_OK);
    CHECK(memcmp(addr, parsed_addr, sizeof(addr)) == 0);

    CHECK(jnet_address_ipv6_parse("::", parsed_addr) == JNET_OK);
    memset(parsed_addr, 0xff, sizeof(parsed_addr));
    CHECK(jnet_address_ipv6_parse("::1", parsed_addr) == JNET_OK);
    CHECK(parsed_addr[15] == 1);
    CHECK(jnet_address_ipv6_parse("1:2:3:4:5:6:7:8", parsed_addr) == JNET_OK);
    CHECK(parsed_addr[0] == 0 && parsed_addr[1] == 1 &&
          parsed_addr[14] == 0 && parsed_addr[15] == 8);
    CHECK(jnet_address_ipv6_parse("1:2:3:4:5:6:7", parsed_addr) ==
          JNET_ERR_INVALID);
    CHECK(jnet_address_ipv6_parse("1::2::3", parsed_addr) ==
          JNET_ERR_INVALID);

    printf("address tests passed (ipv6=%s)\n", ipv6);
    return 0;
}
