#include <jnet/jnet.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static jnet_identity g_init_id;
static jnet_identity g_resp_id;
static jnet_session *g_data_resp;
static int g_ready;

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_session_config ic;
    jnet_session_config rc;
    jnet_session *init = NULL;
    jnet_session *resp = NULL;
    uint8_t hello[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t accept[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t finished[JNET_SESSION_MAX_HANDSHAKE];
    size_t hello_len = sizeof(hello);
    size_t accept_len = sizeof(accept);
    size_t finished_len = sizeof(finished);
    size_t none_len = 0;

    (void)argc;
    (void)argv;
    if (jnet_crypto_init() != JNET_OK) {
        return 0;
    }
    if (jnet_identity_generate(&g_init_id, &idcfg) != JNET_OK ||
        jnet_identity_generate(&g_resp_id, &idcfg) != JNET_OK) {
        return 0;
    }
    ic = jnet_session_config_default(&g_init_id, 1);
    rc = jnet_session_config_default(&g_resp_id, 0);
    if (jnet_session_create(&ic, &init) != JNET_OK ||
        jnet_session_create(&rc, &resp) != JNET_OK) {
        jnet_session_destroy(init);
        jnet_session_destroy(resp);
        return 0;
    }
    if (jnet_session_start(init, hello, &hello_len) != JNET_OK ||
        jnet_session_receive(resp, hello, hello_len,
                             accept, &accept_len) != JNET_OK ||
        jnet_session_receive(init, accept, accept_len,
                             finished, &finished_len) != JNET_OK ||
        jnet_session_receive(resp, finished, finished_len,
                             NULL, &none_len) != JNET_OK) {
        jnet_session_destroy(init);
        jnet_session_destroy(resp);
        return 0;
    }
    jnet_session_destroy(init);
    g_data_resp = resp;
    g_ready = 1;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint8_t out[4096];
    size_t out_len;

    if (!g_ready) {
        return 0;
    }
    {
        /* Handshake parser: a fresh responder receives arbitrary input. */
        jnet_session_config rc = jnet_session_config_default(&g_resp_id, 0);
        jnet_session *resp = NULL;

        if (jnet_session_create(&rc, &resp) == JNET_OK) {
            out_len = sizeof(out);
            (void)jnet_session_receive(resp, data, size, out, &out_len);
            jnet_session_destroy(resp);
        }
    }
    {
        /* Data plane: arbitrary frames against an established responder. */
        out_len = sizeof(out);
        (void)jnet_session_open(g_data_resp, data, size, out, &out_len);
    }
    return 0;
}
