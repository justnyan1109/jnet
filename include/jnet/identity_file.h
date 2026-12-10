#ifndef JNET_IDENTITY_FILE_H
#define JNET_IDENTITY_FILE_H

#include "jnet/export.h"
#include "jnet/session.h"
#include "jnet/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Versioned binary identity file:
 *   magic/version, Argon2id params, salt, nonce, AEAD algorithm,
 *   AEAD-encrypted payload with public/private signing keys and node_id.
 *
 * The passphrase is a C string. The file does not store it.
 */
typedef struct jnet_identity_file_config {
    uint32_t iterations;
    uint32_t memory_kib;
    uint32_t lanes;
} jnet_identity_file_config;

JNET_API jnet_identity_file_config jnet_identity_file_config_default(void);

JNET_API jnet_status jnet_identity_save(const char *path,
                                        const jnet_identity *identity,
                                        const char *passphrase,
                                        const jnet_identity_file_config *config);

JNET_API jnet_status jnet_identity_load(const char *path,
                                        const char *passphrase,
                                        jnet_identity *identity);

#ifdef __cplusplus
}
#endif

#endif /* JNET_IDENTITY_FILE_H */
