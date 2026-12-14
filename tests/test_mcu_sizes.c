#include "node_internal.h"

#include <stdio.h>

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

int main(void)
{
    /* Keep the reduced profile from silently growing back. */
    CHECK(sizeof(jnet_node) < 160000u);
    CHECK(JNET_NODE_MAX_LINKS <= 8u);
    CHECK(NODE_MAX_SESSIONS <= 4u);
    CHECK(NODE_MAX_ASSEMBLIES <= 4u);
    CHECK(NODE_STREAM_TX_BYTES <= 16384u);
    CHECK(NODE_STREAM_RX_BYTES <= 16384u);
    CHECK(NODE_FRAG_MAX_TOTAL <= 4096u);
    CHECK(NODE_FRAG_CHUNK >= JNET_SESSION_MAX_PAYLOAD + 32u);
    CHECK(JNET_SESSION_MAX_HANDSHAKE <= 4096u);
    CHECK(JNET_SESSION_MAX_PAYLOAD <= 2048u);
    printf("mcu sizes ok: node=%zu session=%zu link=%zu\n",
           sizeof(jnet_node), sizeof(node_session), sizeof(node_link));
    return 0;
}
