#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            return 1;                                                        \
        }                                                                    \
    } while (0)

static void wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

int main(void)
{
    uint8_t transaction[JNET_STUN_TRANSACTION_SIZE];
    uint8_t packet[64];
    char ip[32];
    uint16_t port = 0;

    memset(transaction, 0x11, sizeof(transaction));
    memset(packet, 0, sizeof(packet));
    wr16(packet, 0x0101);
    wr16(packet + 2, 12);
    wr32(packet + 4, 0x2112A442u);
    memcpy(packet + 8, transaction, sizeof(transaction));
    wr16(packet + 20, 0x0020);
    wr16(packet + 22, 8);
    packet[25] = 1; /* IPv4 */
    wr16(packet + 26, 54321u ^ 0x2112u);
    wr32(packet + 28, 0xCB007107u ^ 0x2112A442u);

    CHECK(jnet_stun_parse(packet, 32, transaction, ip, sizeof(ip), &port) ==
          JNET_OK);
    CHECK(port == 54321);
    CHECK(strcmp(ip, "203.0.113.7") == 0);

    packet[8] ^= 0x01;
    CHECK(jnet_stun_parse(packet, 32, transaction, ip, sizeof(ip), &port) ==
          JNET_ERR_PROTOCOL);
    packet[8] ^= 0x01;

    CHECK(jnet_stun_parse(packet, 31, transaction, ip, sizeof(ip), &port) ==
          JNET_ERR_PROTOCOL);

    printf("stun tests passed\n");
    return 0;
}
