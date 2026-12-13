#include "jnet/identity_file.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define ID_MAGIC_SIZE        8u
#define ID_HEADER_SIZE       60u
#define ID_SALT_SIZE         16u
#define ID_NONCE_SIZE        12u
#define ID_MAX_CIPHERTEXT    32768u
#define ID_MAX_PAYLOAD       32768u
#define ID_VERSION           1u
/* Identity files are local, but they can still be malicious input. Keep the
 * Argon2 ceiling high enough for the default profile (64 MiB / 3 / 4) while
 * rejecting files that would make load consume gigabytes or huge CPU. */
#define ID_MAX_ITERATIONS    32u
#define ID_MAX_MEMORY_KIB    (256u * 1024u)
#define ID_MAX_LANES         16u

static const uint8_t id_magic[ID_MAGIC_SIZE] = {
    'J', 'N', 'E', 'T', 'I', 'D', 'F', '1'
};

typedef struct id_header {
    uint32_t version;
    uint16_t kdf_alg;
    uint32_t iterations;
    uint32_t memory_kib;
    uint32_t lanes;
    uint8_t salt[ID_SALT_SIZE];
    uint16_t aead_alg;
    uint8_t nonce[ID_NONCE_SIZE];
    uint32_t ciphertext_len;
} id_header;

typedef struct id_writer {
    uint8_t *buf;
    size_t cap;
    size_t len;
    int ok;
} id_writer;

typedef struct id_reader {
    const uint8_t *buf;
    size_t len;
    size_t pos;
    int ok;
} id_reader;

static void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint16_t get_u16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void iw_u16(id_writer *w, uint16_t v)
{
    if (!w->ok || w->len > w->cap || w->cap - w->len < 2u) {
        w->ok = 0;
        return;
    }
    put_u16(w->buf + w->len, v);
    w->len += 2;
}

static void iw_bytes(id_writer *w, const void *data, size_t len)
{
    if (!w->ok || w->len > w->cap || len > w->cap - w->len) {
        w->ok = 0;
        return;
    }
    if (len != 0) {
        memcpy(w->buf + w->len, data, len);
    }
    w->len += len;
}

static void iw_blob(id_writer *w, const uint8_t *data, size_t len)
{
    if (len > UINT16_MAX) {
        w->ok = 0;
        return;
    }
    iw_u16(w, (uint16_t)len);
    iw_bytes(w, data, len);
}

static uint16_t ir_u16(id_reader *r)
{
    uint16_t v;
    if (!r->ok || r->pos + 2 > r->len) {
        r->ok = 0;
        return 0;
    }
    v = get_u16(r->buf + r->pos);
    r->pos += 2;
    return v;
}

static const uint8_t *ir_blob(id_reader *r, size_t *len)
{
    const uint8_t *p;
    *len = ir_u16(r);
    if (!r->ok || r->pos + *len > r->len) {
        r->ok = 0;
        return NULL;
    }
    p = r->buf + r->pos;
    r->pos += *len;
    return p;
}

static void id_header_encode(const id_header *h, uint8_t out[ID_HEADER_SIZE])
{
    memcpy(out, id_magic, sizeof(id_magic));
    put_u32(out + 8, h->version);
    put_u16(out + 12, h->kdf_alg);
    put_u32(out + 14, h->iterations);
    put_u32(out + 18, h->memory_kib);
    put_u32(out + 22, h->lanes);
    memcpy(out + 26, h->salt, ID_SALT_SIZE);
    put_u16(out + 42, h->aead_alg);
    memcpy(out + 44, h->nonce, ID_NONCE_SIZE);
    put_u32(out + 56, h->ciphertext_len);
}

static int id_header_decode(const uint8_t in[ID_HEADER_SIZE], id_header *h)
{
    if (memcmp(in, id_magic, sizeof(id_magic)) != 0) {
        return 0;
    }
    h->version = get_u32(in + 8);
    h->kdf_alg = get_u16(in + 12);
    h->iterations = get_u32(in + 14);
    h->memory_kib = get_u32(in + 18);
    h->lanes = get_u32(in + 22);
    memcpy(h->salt, in + 26, ID_SALT_SIZE);
    h->aead_alg = get_u16(in + 42);
    memcpy(h->nonce, in + 44, ID_NONCE_SIZE);
    h->ciphertext_len = get_u32(in + 56);
    return 1;
}

static size_t id_payload_encode(const jnet_identity *identity,
                                uint8_t *out, size_t cap)
{
    id_writer w;

    w.buf = out;
    w.cap = cap;
    w.len = 0;
    w.ok = 1;
    iw_u16(&w, (uint16_t)identity->sig_alg);
    iw_u16(&w, (uint16_t)identity->pq_sig_alg);
    iw_blob(&w, identity->sig_pk, identity->sig_pk_len);
    iw_blob(&w, identity->sig_sk, identity->sig_sk_len);
    iw_blob(&w, identity->pq_pk, identity->pq_pk_len);
    iw_blob(&w, identity->pq_sk, identity->pq_sk_len);
    iw_bytes(&w, identity->id.bytes, JNET_NODE_ID_SIZE);
    return w.ok ? w.len : 0;
}

static jnet_status id_payload_decode(const uint8_t *payload, size_t payload_len,
                                     jnet_identity *identity)
{
    id_reader r;
    jnet_identity tmp;
    jnet_node_id stored_id;
    const uint8_t *blob;
    size_t len;
    jnet_status status;

    memset(&tmp, 0, sizeof(tmp));
    r.buf = payload;
    r.len = payload_len;
    r.pos = 0;
    r.ok = 1;
    tmp.sig_alg = (jnet_alg)ir_u16(&r);
    tmp.pq_sig_alg = (jnet_alg)ir_u16(&r);

    blob = ir_blob(&r, &len);
    if (!r.ok || len > sizeof(tmp.sig_pk)) {
        return JNET_ERR_PROTOCOL;
    }
    memcpy(tmp.sig_pk, blob, len);
    tmp.sig_pk_len = len;

    blob = ir_blob(&r, &len);
    if (!r.ok || len > sizeof(tmp.sig_sk)) {
        jnet_identity_clear(&tmp);
        return JNET_ERR_PROTOCOL;
    }
    memcpy(tmp.sig_sk, blob, len);
    tmp.sig_sk_len = len;

    blob = ir_blob(&r, &len);
    if (!r.ok || len > sizeof(tmp.pq_pk)) {
        jnet_identity_clear(&tmp);
        return JNET_ERR_PROTOCOL;
    }
    memcpy(tmp.pq_pk, blob, len);
    tmp.pq_pk_len = len;

    blob = ir_blob(&r, &len);
    if (!r.ok || len > sizeof(tmp.pq_sk)) {
        jnet_identity_clear(&tmp);
        return JNET_ERR_PROTOCOL;
    }
    memcpy(tmp.pq_sk, blob, len);
    tmp.pq_sk_len = len;

    if (!r.ok || r.pos + JNET_NODE_ID_SIZE != r.len) {
        jnet_identity_clear(&tmp);
        return JNET_ERR_PROTOCOL;
    }
    memcpy(stored_id.bytes, r.buf + r.pos, JNET_NODE_ID_SIZE);

    if (tmp.sig_pk_len == 0 || tmp.sig_sk_len == 0 ||
        (tmp.pq_sig_alg != JNET_ALG_NONE &&
         (tmp.pq_pk_len == 0 || tmp.pq_sk_len == 0))) {
        jnet_identity_clear(&tmp);
        return JNET_ERR_PROTOCOL;
    }
    status = jnet_identity_recompute_id(&tmp);
    if (status != JNET_OK) {
        jnet_identity_clear(&tmp);
        return status;
    }
    if (!jnet_node_id_equal(&stored_id, &tmp.id)) {
        jnet_identity_clear(&tmp);
        return JNET_ERR_PROTOCOL;
    }
    *identity = tmp;
    return JNET_OK;
}

jnet_identity_file_config jnet_identity_file_config_default(void)
{
    jnet_identity_file_config c;
    c.iterations = 3;
    c.memory_kib = 64 * 1024;
    c.lanes = 4;
    return c;
}

#if defined(_WIN32)
static wchar_t *id_wide_path(const char *path)
{
    int n;
    wchar_t *w;

    if (path == NULL) {
        return NULL;
    }
    n = MultiByteToWideChar(CP_UTF8, 0, path, -1, NULL, 0);
    if (n <= 0) {
        return NULL;
    }
    w = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (w == NULL) {
        return NULL;
    }
    if (MultiByteToWideChar(CP_UTF8, 0, path, -1, w, n) <= 0) {
        free(w);
        return NULL;
    }
    return w;
}

static FILE *id_open_mode(const char *path, const wchar_t *mode)
{
    wchar_t *w = id_wide_path(path);
    FILE *file;

    if (w == NULL) {
        return NULL;
    }
    file = _wfopen(w, mode);
    free(w);
    return file;
}

static FILE *id_open_read(const char *path)
{
    return id_open_mode(path, L"rb");
}

static FILE *id_open_write(const char *path)
{
    wchar_t *w = id_wide_path(path);
    int fd;
    FILE *file;

    if (w == NULL) {
        return NULL;
    }
    fd = _wopen(w, _O_WRONLY | _O_CREAT | _O_TRUNC | _O_BINARY,
                _S_IREAD | _S_IWRITE);
    free(w);
    if (fd < 0) {
        return NULL;
    }
    file = _fdopen(fd, "wb");
    if (file == NULL) {
        _close(fd);
    }
    return file;
}

static void id_remove_file(const char *path)
{
    wchar_t *w = id_wide_path(path);

    if (w != NULL) {
        (void)DeleteFileW(w);
        free(w);
    }
}

static int id_restrict_acl(const char *path)
{
    wchar_t *w = id_wide_path(path);
    HANDLE token = NULL;
    TOKEN_USER *user = NULL;
    EXPLICIT_ACCESSW access;
    PACL acl = NULL;
    DWORD len = 0;
    int ok = 0;

    if (w == NULL) {
        return 0;
    }
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        goto done;
    }
    (void)GetTokenInformation(token, TokenUser, NULL, 0, &len);
    if (len == 0) {
        goto done;
    }
    user = (TOKEN_USER *)malloc(len);
    if (user == NULL) {
        goto done;
    }
    if (!GetTokenInformation(token, TokenUser, user, len, &len)) {
        goto done;
    }
    memset(&access, 0, sizeof(access));
    access.grfAccessPermissions = GENERIC_ALL;
    access.grfAccessMode = SET_ACCESS;
    access.grfInheritance = NO_INHERITANCE;
    access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    access.Trustee.TrusteeType = TRUSTEE_IS_USER;
    access.Trustee.ptstrName = (LPWSTR)user->User.Sid;
    if (SetEntriesInAclW(1, &access, NULL, &acl) != ERROR_SUCCESS) {
        goto done;
    }
    if (SetNamedSecurityInfoW(w, SE_FILE_OBJECT,
                              DACL_SECURITY_INFORMATION |
                                  PROTECTED_DACL_SECURITY_INFORMATION,
                              NULL, NULL, acl, NULL) == ERROR_SUCCESS) {
        ok = 1;
    }

done:
    if (acl != NULL) {
        LocalFree(acl);
    }
    free(user);
    if (token != NULL) {
        CloseHandle(token);
    }
    free(w);
    return ok;
}

static int id_replace_file(const char *tmp, const char *path)
{
    wchar_t *wt = id_wide_path(tmp);
    wchar_t *wp = id_wide_path(path);
    int ok = 0;

    if (wt != NULL && wp != NULL) {
        ok = MoveFileExW(wt, wp, MOVEFILE_REPLACE_EXISTING) != 0;
    }
    free(wt);
    free(wp);
    return ok;
}
#else
static FILE *id_open_read(const char *path)
{
    return fopen(path, "rb");
}

static FILE *id_open_write(const char *path)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR);
    FILE *file;

    if (fd < 0) {
        return NULL;
    }
    file = fdopen(fd, "wb");
    if (file == NULL) {
        close(fd);
    }
    return file;
}

static void id_remove_file(const char *path)
{
    (void)remove(path);
}

static int id_restrict_acl(const char *path)
{
    (void)path;
    return 1; /* the temp file is created with 0600 on POSIX */
}

static int id_replace_file(const char *tmp, const char *path)
{
    if (rename(tmp, path) != 0) {
        return 0;
    }
    /* The identity file holds secret keys; never leave it world-readable. */
    (void)chmod(path, S_IRUSR | S_IWUSR);
    return 1;
}
#endif

jnet_status jnet_identity_save(const char *path,
                               const jnet_identity *identity,
                               const char *passphrase,
                               const jnet_identity_file_config *config)
{
    jnet_identity_file_config cfg;
    id_header header;
    uint8_t header_bytes[ID_HEADER_SIZE];
    uint8_t payload[ID_MAX_PAYLOAD];
    uint8_t ciphertext[ID_MAX_CIPHERTEXT];
    uint8_t key[32];
    size_t payload_len;
    size_t ciphertext_len = sizeof(ciphertext);
    size_t passphrase_len;
    char *tmp_path = NULL;
    FILE *file = NULL;
    int replaced = 0;
    jnet_status status;

    if (path == NULL || identity == NULL || passphrase == NULL) {
        return JNET_ERR_INVALID;
    }
    cfg = config != NULL ? *config : jnet_identity_file_config_default();
    if (cfg.iterations == 0 || cfg.memory_kib == 0 || cfg.lanes == 0) {
        return JNET_ERR_INVALID;
    }
    tmp_path = (char *)malloc(strlen(path) + 5u);
    if (tmp_path == NULL) {
        return JNET_ERR_NOMEM;
    }
    sprintf(tmp_path, "%s.tmp", path);
    payload_len = id_payload_encode(identity, payload, sizeof(payload));
    if (payload_len == 0) {
        status = JNET_ERR_LIMIT;
        goto done;
    }
    memset(&header, 0, sizeof(header));
    header.version = ID_VERSION;
    header.kdf_alg = (uint16_t)JNET_ALG_KDF_ARGON2ID;
    header.iterations = cfg.iterations;
    header.memory_kib = cfg.memory_kib;
    header.lanes = cfg.lanes;
    header.aead_alg = (uint16_t)JNET_ALG_AEAD_CHACHA20_POLY1305;
    header.ciphertext_len = (uint32_t)(payload_len + JNET_AEAD_MAX_TAG);
    status = jnet_crypto_random(header.salt, sizeof(header.salt));
    if (status != JNET_OK) {
        goto done;
    }
    status = jnet_crypto_random(header.nonce, sizeof(header.nonce));
    if (status != JNET_OK) {
        goto done;
    }
    id_header_encode(&header, header_bytes);
    passphrase_len = strlen(passphrase);
    status = jnet_crypto_argon2id((const uint8_t *)passphrase, passphrase_len,
                                  header.salt, sizeof(header.salt),
                                  cfg.iterations, cfg.memory_kib, cfg.lanes,
                                  key, sizeof(key));
    if (status != JNET_OK) {
        goto done;
    }
    status = jnet_crypto_aead_seal(JNET_ALG_AEAD_CHACHA20_POLY1305,
                                   key, sizeof(key),
                                   header.nonce, sizeof(header.nonce),
                                   header_bytes, sizeof(header_bytes),
                                   payload, payload_len,
                                   ciphertext, &ciphertext_len);
    if (status == JNET_OK && ciphertext_len != header.ciphertext_len) {
        status = JNET_ERR_PROTOCOL;
    }
    if (status != JNET_OK) {
        goto done;
    }
    file = id_open_write(tmp_path);
    if (file == NULL) {
        status = JNET_ERR_IO;
        goto done;
    }
    if (fwrite(header_bytes, 1, sizeof(header_bytes), file) != sizeof(header_bytes) ||
        fwrite(ciphertext, 1, ciphertext_len, file) != ciphertext_len) {
        fclose(file);
        file = NULL;
        status = JNET_ERR_IO;
        goto done;
    }
    if (fclose(file) != 0) {
        file = NULL;
        status = JNET_ERR_IO;
        goto done;
    }
    file = NULL;
    if (!id_restrict_acl(tmp_path)) {
        status = JNET_ERR_IO;
        goto done;
    }
    if (!id_replace_file(tmp_path, path)) {
        status = JNET_ERR_IO;
        goto done;
    }
    replaced = 1;
    status = JNET_OK;

done:
    if (file != NULL) {
        fclose(file);
    }
    if (tmp_path != NULL) {
        if (!replaced) {
            id_remove_file(tmp_path);
        }
        free(tmp_path);
    }
    jnet_secure_zero(payload, sizeof(payload));
    jnet_secure_zero(key, sizeof(key));
    jnet_secure_zero(ciphertext, sizeof(ciphertext));
    return status;
}

jnet_status jnet_identity_load(const char *path,
                               const char *passphrase,
                               jnet_identity *identity)
{
    id_header header;
    uint8_t header_bytes[ID_HEADER_SIZE];
    uint8_t ciphertext[ID_MAX_CIPHERTEXT];
    uint8_t plaintext[ID_MAX_PAYLOAD];
    uint8_t key[32];
    size_t plaintext_len;
    size_t passphrase_len;
    FILE *file;
    jnet_status status;

    if (path == NULL || passphrase == NULL || identity == NULL) {
        return JNET_ERR_INVALID;
    }
    file = id_open_read(path);
    if (file == NULL) {
        return JNET_ERR_NOT_FOUND;
    }
    if (fread(header_bytes, 1, sizeof(header_bytes), file) != sizeof(header_bytes) ||
        !id_header_decode(header_bytes, &header)) {
        fclose(file);
        return JNET_ERR_PROTOCOL;
    }
    if (header.version != ID_VERSION ||
        header.kdf_alg != (uint16_t)JNET_ALG_KDF_ARGON2ID ||
        header.aead_alg != (uint16_t)JNET_ALG_AEAD_CHACHA20_POLY1305 ||
        header.iterations == 0 || header.iterations > ID_MAX_ITERATIONS ||
        header.memory_kib == 0 || header.memory_kib > ID_MAX_MEMORY_KIB ||
        header.lanes == 0 || header.lanes > ID_MAX_LANES ||
        header.ciphertext_len < JNET_AEAD_MAX_TAG ||
        header.ciphertext_len > sizeof(ciphertext)) {
        fclose(file);
        return JNET_ERR_PROTOCOL;
    }
    if (fread(ciphertext, 1, header.ciphertext_len, file) != header.ciphertext_len) {
        fclose(file);
        return JNET_ERR_PROTOCOL;
    }
    fclose(file);

    passphrase_len = strlen(passphrase);
    status = jnet_crypto_argon2id((const uint8_t *)passphrase, passphrase_len,
                                  header.salt, sizeof(header.salt),
                                  header.iterations, header.memory_kib,
                                  header.lanes, key, sizeof(key));
    if (status != JNET_OK) {
        goto done;
    }
    plaintext_len = header.ciphertext_len - JNET_AEAD_MAX_TAG;
    status = jnet_crypto_aead_open(JNET_ALG_AEAD_CHACHA20_POLY1305,
                                   key, sizeof(key),
                                   header.nonce, sizeof(header.nonce),
                                   header_bytes, sizeof(header_bytes),
                                   ciphertext, header.ciphertext_len,
                                   plaintext, &plaintext_len);
    if (status != JNET_OK) {
        goto done;
    }
    status = id_payload_decode(plaintext, plaintext_len, identity);

done:
    jnet_secure_zero(key, sizeof(key));
    jnet_secure_zero(plaintext, sizeof(plaintext));
    jnet_secure_zero(ciphertext, sizeof(ciphertext));
    if (status != JNET_OK) {
        jnet_identity_clear(identity);
    }
    return status;
}

jnet_status jnet_identity_rotate(const char *path, const char *passphrase,
                                 const jnet_identity_file_config *config,
                                 jnet_identity *out)
{
    jnet_identity_config idcfg;
    jnet_identity current;
    jnet_identity next;
    char *backup = NULL;
    jnet_status status;

    if (path == NULL || passphrase == NULL || out == NULL) {
        return JNET_ERR_INVALID;
    }
    memset(&current, 0, sizeof(current));
    memset(&next, 0, sizeof(next));
    status = jnet_identity_load(path, passphrase, &current);
    if (status != JNET_OK) {
        return status;
    }
    idcfg = jnet_identity_config_default();
    status = jnet_identity_generate(&next, &idcfg);
    if (status != JNET_OK) {
        jnet_identity_clear(&current);
        return status;
    }
    backup = (char *)malloc(strlen(path) + 5u);
    if (backup == NULL) {
        jnet_identity_clear(&current);
        jnet_identity_clear(&next);
        return JNET_ERR_NOMEM;
    }
    sprintf(backup, "%s.bak", path);
    (void)id_restrict_acl(path);
    if (!id_replace_file(path, backup)) {
        status = JNET_ERR_IO;
        goto done;
    }
    (void)id_restrict_acl(backup);
    status = jnet_identity_save(path, &next, passphrase, config);
    if (status != JNET_OK) {
        (void)id_replace_file(backup, path);
        goto done;
    }
    *out = next;
    memset(&next, 0, sizeof(next));
    status = JNET_OK;

done:
    if (status != JNET_OK) {
        jnet_identity_clear(&next);
    }
    jnet_identity_clear(&current);
    free(backup);
    return status;
}
