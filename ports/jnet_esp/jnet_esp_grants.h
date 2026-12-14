#ifndef JNET_ESP_GRANTS_H
#define JNET_ESP_GRANTS_H

#include <stddef.h>
#include <stdint.h>

/* Ed25519 issuer keys allowed to authorise jnet -> LAN streams. Stored in
 * NVS so a provisioned board keeps its allowlist across reflashes. */
#define JNET_ESP_GRANT_KEYS 8

int jnet_esp_grants_allowed(const uint8_t pk[32]);
int jnet_esp_grants_add(const uint8_t pk[32]);
int jnet_esp_grants_remove(const uint8_t pk[32]);
int jnet_esp_grants_clear(void);
size_t jnet_esp_grants_count(void);
const uint8_t *jnet_esp_grants_at(size_t index);

/* Returns 1 when this (issuer, nonce, timestamp) was already accepted. */
int jnet_esp_grants_replay(const uint8_t pk[32], uint64_t nonce,
                           uint64_t timestamp_ms);

#endif /* JNET_ESP_GRANTS_H */
