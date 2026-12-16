#include "jnet_config.h"

#include <stdio.h>
#include <string.h>

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

static int write_text(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");

    if (fp == NULL) {
        return 0;
    }
    if (fputs(text, fp) < 0) {
        fclose(fp);
        return 0;
    }
    return fclose(fp) == 0;
}

int main(void)
{
    const char *path = "test_config_gen.tmp.lua";
    jnet_tool_config cfg;
    char err[160];
    FILE *fp;

    fp = fopen(path, "wb");
    if (fp == NULL) {
        fprintf(stderr, "cannot create %s\n", path);
        return 1;
    }
    jnet_tool_config_write_default(fp);
    if (fclose(fp) != 0) {
        remove(path);
        return 1;
    }
    jnet_tool_config_init(&cfg);
    if (!jnet_tool_config_load(path, &cfg, err, sizeof(err))) {
        fprintf(stderr, "load failed: %s\n", err);
        remove(path);
        return 1;
    }
    remove(path);

    CHECK(cfg.have_identity && strcmp(cfg.identity, "node1.id") == 0);
    CHECK(cfg.have_listen && cfg.listen_port == 7500);
    CHECK(cfg.have_seconds && cfg.seconds == 0);
    CHECK(cfg.have_discovery && cfg.discovery == 1);
    CHECK(cfg.have_crypto_mode && strcmp(cfg.crypto_mode, "default") == 0);
    CHECK(cfg.have_crypto_provider && strcmp(cfg.crypto_provider, "auto") == 0);
    CHECK(cfg.have_crypto_kem && strcmp(cfg.crypto_kem, "auto") == 0);
    CHECK(cfg.have_crypto_aead &&
          strcmp(cfg.crypto_aead, "chacha20-poly1305") == 0);
    CHECK(cfg.have_crypto_hash && strcmp(cfg.crypto_hash, "sha256") == 0);
    CHECK(cfg.have_crypto_kdf && strcmp(cfg.crypto_kdf, "hkdf-sha256") == 0);
    CHECK(cfg.peer_count == 0);
    CHECK(cfg.have_tun_name && strcmp(cfg.tun_name, "jnet0") == 0);
    CHECK(cfg.have_mtu && cfg.mtu == 1280);
    CHECK(!cfg.have_exit);
    CHECK(cfg.have_socks && strcmp(cfg.socks_host, "127.0.0.1") == 0);
    CHECK(cfg.socks_port == 1080);
    CHECK(!cfg.have_api_http && !cfg.have_api_unix);
    CHECK(cfg.have_cover && cfg.cover_interval_ms == 0);
    CHECK(cfg.cover_size == 512);
    CHECK(cfg.have_routing && cfg.routing == JNET_NODE_ROUTING_IRONWOOD);
    CHECK(cfg.have_transport && cfg.transport == JNET_TRANSPORT_TCP);
    CHECK(cfg.have_max_links && cfg.max_links > 0);
    CHECK(cfg.have_max_streams && cfg.max_streams == 16);
    CHECK(cfg.have_max_keys && cfg.max_keys > 0);
    CHECK(cfg.have_lookup_ttl && cfg.lookup_ttl == 16);
    CHECK(cfg.have_max_hops && cfg.max_hops == 32);
    CHECK(cfg.have_keepalive && cfg.keepalive_ms == 5000);
    CHECK(cfg.have_handshake_timeout && cfg.handshake_timeout_ms > 0);
    CHECK(cfg.have_rekey_interval && cfg.rekey_interval_ms > 0);
    CHECK(cfg.have_auto_punch && cfg.auto_punch == 0);
    CHECK(cfg.have_disable_e2e && cfg.disable_e2e == 0);

    {
        const char *off_path = "test_config_gen_off.tmp.lua";

        CHECK(write_text(off_path, "return { discovery = false }\n"));
        jnet_tool_config_init(&cfg);
        CHECK(jnet_tool_config_load(off_path, &cfg, err, sizeof(err)));
        remove(off_path);
        CHECK(cfg.have_discovery && cfg.discovery == 0);
    }

    {
        const char *expr_path = "test_config_gen_expr.tmp.lua";

        CHECK(write_text(expr_path,
                         "local base = 7000\n"
                         "return {\n"
                         "  listen = base + 1,\n"
                         "  peers = { \"127.0.0.1:7500\","
                         " { host = \"localhost\", port = 7501 } },\n"
                         "  identity = string.rep(\"a\", 4),\n"
                         "}\n"));
        jnet_tool_config_init(&cfg);
        CHECK(jnet_tool_config_load(expr_path, &cfg, err, sizeof(err)));
        remove(expr_path);
        CHECK(cfg.have_listen && cfg.listen_port == 7001);
        CHECK(cfg.have_identity && strcmp(cfg.identity, "aaaa") == 0);
        CHECK(cfg.peer_count == 2);
        CHECK(strcmp(cfg.peers[0].host, "127.0.0.1") == 0);
        CHECK(cfg.peers[0].port == 7500);
        CHECK(strcmp(cfg.peers[1].host, "localhost") == 0);
        CHECK(cfg.peers[1].port == 7501);
    }

    {
        const char *crypto_path = "test_config_gen_crypto.tmp.lua";
        jnet_identity identity;
        jnet_node_config node_cfg;

        CHECK(write_text(crypto_path,
                         "return { crypto = {\n"
                         "  mode = \"classic\", provider = \"liboqs\",\n"
                         "  kem = \"x25519\", aead = \"aes256-gcm\",\n"
                         "  hash = \"sha3-256\", kdf = \"hkdf-sha512\",\n"
                         "} }\n"));
        jnet_tool_config_init(&cfg);
        CHECK(jnet_tool_config_load(crypto_path, &cfg, err, sizeof(err)));
        remove(crypto_path);
        CHECK(cfg.have_crypto_mode && strcmp(cfg.crypto_mode, "classic") == 0);
        memset(&identity, 0, sizeof(identity));
        node_cfg = jnet_node_config_default(&identity);
        jnet_tool_config_apply_node(&cfg, &node_cfg);
        CHECK(node_cfg.kem_alg == JNET_ALG_KEM_X25519);
        CHECK(node_cfg.aead_alg == JNET_ALG_AEAD_AES256_GCM);
        CHECK(node_cfg.hash_alg == JNET_ALG_HASH_SHA3_256);
        CHECK(node_cfg.kdf_alg == JNET_ALG_KDF_HKDF_SHA512);

        CHECK(write_text(crypto_path,
                         "return { crypto = { kem = \"bogus\" } }\n"));
        jnet_tool_config_init(&cfg);
        CHECK(!jnet_tool_config_load(crypto_path, &cfg, err, sizeof(err)));
        remove(crypto_path);
    }

    {
        const char *sandbox_path = "test_config_gen_sandbox.tmp.lua";

        CHECK(write_text(sandbox_path,
                         "return { identity = os.getenv(\"HOME\") }\n"));
        jnet_tool_config_init(&cfg);
        CHECK(!jnet_tool_config_load(sandbox_path, &cfg, err, sizeof(err)));
        remove(sandbox_path);

        CHECK(write_text(sandbox_path,
                         "while true do end\nreturn {}\n"));
        jnet_tool_config_init(&cfg);
        CHECK(!jnet_tool_config_load(sandbox_path, &cfg, err, sizeof(err)));
        remove(sandbox_path);

        CHECK(write_text(sandbox_path, "return { listen = \"7500\" }\n"));
        jnet_tool_config_init(&cfg);
        CHECK(!jnet_tool_config_load(sandbox_path, &cfg, err, sizeof(err)));
        remove(sandbox_path);
    }
    printf("config gen tests passed\n");
    return 0;
}
