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
    jnet_identity_config idcfg = jnet_identity_config_classic();
    jnet_identity id;
    jnet_exit_request request;
    jnet_exit_request decoded;
    uint8_t wire[512];
    size_t wire_len = 0;
    size_t used = 0;

    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&id, &idcfg) == JNET_OK);

    memset(&request, 0, sizeof(request));
    memcpy(request.target, "192.168.1.10", 13u);
    request.port = 22u;
    CHECK(jnet_exit_encode(&request, wire, sizeof(wire), &wire_len) == JNET_OK);
    CHECK(jnet_exit_decode(wire, wire_len, &decoded, &used) == JNET_OK);
    CHECK(used == wire_len);
    CHECK(strcmp(decoded.target, "192.168.1.10") == 0);
    CHECK(decoded.port == 22u);
    CHECK(decoded.has_grant == 0);

    CHECK(jnet_attach_grant_sign(&request.grant, &id, 9u, "192.168.1.10",
                                 22u, 1234u, 100000u) == JNET_OK);
    request.has_grant = 1;
    memset(wire, 0, sizeof(wire));
    CHECK(jnet_exit_encode(&request, wire, sizeof(wire), &wire_len) == JNET_OK);
    CHECK(jnet_exit_decode(wire, wire_len, &decoded, &used) == JNET_OK);
    CHECK(used == wire_len);
    CHECK(decoded.has_grant == 1);
    CHECK(decoded.grant.exit_id == 9u);
    CHECK(strcmp(decoded.grant.target, "192.168.1.10") == 0);
    CHECK(jnet_attach_grant_verify(&decoded.grant, 100000u, 60000u) == JNET_OK);

    /* Truncated and bad magic are rejected. */
    CHECK(jnet_exit_decode(wire, 4u, &decoded, &used) == JNET_ERR_INVALID);
    wire[0] = 'X';
    CHECK(jnet_exit_decode(wire, wire_len, &decoded, &used) ==
          JNET_ERR_PROTOCOL);

    jnet_identity_clear(&id);
    printf("exit header ok\n");
    return 0;
}
