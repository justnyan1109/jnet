#include <jnet/jnet.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static jnet_identity g_identity;
static int g_ready;

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    if (jnet_crypto_init() != JNET_OK) {
        return 0;
    }
    if (jnet_identity_generate(&g_identity, &(jnet_identity_config){
            JNET_ALG_SIG_ED25519, JNET_ALG_SIG_MLDSA65 }) != JNET_OK) {
        return 0;
    }
    g_ready = 1;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    jnet_link *link = NULL;
    jnet_link_config cfg;
    uint8_t out[JNET_LINK_MAX_HANDSHAKE];
    size_t out_len = sizeof(out);

    if (!g_ready) {
        return 0;
    }
    cfg = jnet_link_config_default(&g_identity, 0);
    if (jnet_link_create(&cfg, &link) != JNET_OK) {
        return 0;
    }
    (void)jnet_link_receive(link, data, size, out, &out_len);
    jnet_link_destroy(link);
    return 0;
}
