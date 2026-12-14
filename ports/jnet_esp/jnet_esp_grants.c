#include "jnet_esp_grants.h"

#include <string.h>

#include "esp_log.h"
#include "nvs.h"

#define GRANT_NAMESPACE "jnet_grants"
#define GRANT_KEY       "keys"
#define REPLAY_SLOTS    32

typedef struct replay_entry {
    uint8_t fingerprint[8];
    uint64_t nonce;
    uint64_t timestamp_ms;
} replay_entry;

static const char *TAG = "jnet-grants";
static uint8_t g_keys[JNET_ESP_GRANT_KEYS][32];
static size_t g_count;
static int g_loaded;
static replay_entry g_replay[REPLAY_SLOTS];
static size_t g_replay_pos;

static void grants_load(void)
{
    nvs_handle_t nvs;
    size_t len = sizeof(g_keys);

    if (g_loaded) {
        return;
    }
    g_loaded = 1;
    if (nvs_open(GRANT_NAMESPACE, NVS_READONLY, &nvs) != ESP_OK) {
        return;
    }
    if (nvs_get_blob(nvs, GRANT_KEY, g_keys, &len) == ESP_OK &&
        len % 32u == 0 && len / 32u <= JNET_ESP_GRANT_KEYS) {
        g_count = len / 32u;
    } else {
        g_count = 0;
    }
    nvs_close(nvs);
}

static int grants_save(void)
{
    nvs_handle_t nvs;
    esp_err_t err;

    err = nvs_open(GRANT_NAMESPACE, NVS_READWRITE, &nvs);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nvs open failed: %s", esp_err_to_name(err));
        return -1;
    }
    if (g_count == 0) {
        err = nvs_erase_key(nvs, GRANT_KEY);
        if (err == ESP_ERR_NVS_NOT_FOUND) {
            err = ESP_OK;
        }
    } else {
        err = nvs_set_blob(nvs, GRANT_KEY, g_keys, g_count * 32u);
    }
    if (err == ESP_OK) {
        err = nvs_commit(nvs);
    }
    nvs_close(nvs);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nvs save failed: %s", esp_err_to_name(err));
        return -1;
    }
    return 0;
}

int jnet_esp_grants_allowed(const uint8_t pk[32])
{
    size_t i;

    if (pk == NULL) {
        return 0;
    }
    grants_load();
    for (i = 0; i < g_count; ++i) {
        if (memcmp(g_keys[i], pk, 32) == 0) {
            return 1;
        }
    }
    return 0;
}

int jnet_esp_grants_add(const uint8_t pk[32])
{
    if (pk == NULL) {
        return -1;
    }
    grants_load();
    if (jnet_esp_grants_allowed(pk)) {
        return 0;
    }
    if (g_count >= JNET_ESP_GRANT_KEYS) {
        return -1;
    }
    memcpy(g_keys[g_count], pk, 32);
    ++g_count;
    return grants_save();
}

int jnet_esp_grants_remove(const uint8_t pk[32])
{
    size_t i;

    if (pk == NULL) {
        return -1;
    }
    grants_load();
    for (i = 0; i < g_count; ++i) {
        if (memcmp(g_keys[i], pk, 32) == 0) {
            if (i + 1u < g_count) {
                memmove(g_keys[i], g_keys[i + 1u],
                        (g_count - i - 1u) * 32u);
            }
            --g_count;
            return grants_save();
        }
    }
    return 0;
}

int jnet_esp_grants_clear(void)
{
    grants_load();
    g_count = 0;
    return grants_save();
}

size_t jnet_esp_grants_count(void)
{
    grants_load();
    return g_count;
}

const uint8_t *jnet_esp_grants_at(size_t index)
{
    grants_load();
    if (index >= g_count) {
        return NULL;
    }
    return g_keys[index];
}

int jnet_esp_grants_replay(const uint8_t pk[32], uint64_t nonce,
                           uint64_t timestamp_ms)
{
    size_t i;

    if (pk == NULL) {
        return 1;
    }
    for (i = 0; i < REPLAY_SLOTS; ++i) {
        if (g_replay[i].nonce == nonce &&
            g_replay[i].timestamp_ms == timestamp_ms &&
            memcmp(g_replay[i].fingerprint, pk, sizeof(g_replay[i].fingerprint)) ==
                0) {
            return 1;
        }
    }
    memcpy(g_replay[g_replay_pos].fingerprint, pk,
           sizeof(g_replay[g_replay_pos].fingerprint));
    g_replay[g_replay_pos].nonce = nonce;
    g_replay[g_replay_pos].timestamp_ms = timestamp_ms;
    g_replay_pos = (g_replay_pos + 1u) % REPLAY_SLOTS;
    return 0;
}
