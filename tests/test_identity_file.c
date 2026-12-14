#include <jnet/jnet.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#endif

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

static const char *test_path = "jnet_identity_test.bin";
/* UTF-8 encoded "тест". */
static const char *unicode_path =
    "jnet_identity_\xD1\x82\xD0\xB5\xD1\x81\xD1\x82.bin";

static void remove_unicode_path(void)
{
#ifdef _WIN32
    wchar_t wide[64];

    if (MultiByteToWideChar(CP_UTF8, 0, unicode_path, -1,
                            wide, (int)(sizeof(wide) / sizeof(wide[0]))) > 0) {
        (void)DeleteFileW(wide);
    }
#else
    (void)remove(unicode_path);
#endif
}

#ifdef _WIN32
/* The saved identity must be readable only by the current user. */
static int acl_is_private(const char *path)
{
    wchar_t wide[512];
    HANDLE token = NULL;
    TOKEN_USER *user = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    PACL dacl = NULL;
    ACL_SIZE_INFORMATION size;
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    DWORD len = 0;
    DWORD i;
    int ok = 0;

    if (MultiByteToWideChar(CP_UTF8, 0, path, -1, wide,
                            (int)(sizeof(wide) / sizeof(wide[0]))) <= 0) {
        return 0;
    }
    if (GetNamedSecurityInfoW(wide, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                              NULL, NULL, &dacl, NULL, &sd) != ERROR_SUCCESS) {
        return 0;
    }
    if (dacl == NULL || !GetSecurityDescriptorControl(sd, &control, &revision) ||
        (control & SE_DACL_PROTECTED) == 0 ||
        !GetAclInformation(dacl, &size, sizeof(size), AclSizeInformation) ||
        size.AceCount != 1) {
        goto done;
    }
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        goto done;
    }
    (void)GetTokenInformation(token, TokenUser, NULL, 0, &len);
    if (len == 0) {
        goto done;
    }
    user = (TOKEN_USER *)malloc(len);
    if (user == NULL ||
        !GetTokenInformation(token, TokenUser, user, len, &len)) {
        goto done;
    }
    for (i = 0; i < size.AceCount; ++i) {
        LPVOID entry = NULL;
        ACE_HEADER *header;

        if (!GetAce(dacl, i, &entry) || entry == NULL) {
            goto done;
        }
        header = (ACE_HEADER *)entry;
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) {
            goto done;
        }
        if (!EqualSid(&((ACCESS_ALLOWED_ACE *)entry)->SidStart,
                      user->User.Sid)) {
            goto done;
        }
    }
    ok = 1;

done:
    free(user);
    if (token != NULL) {
        CloseHandle(token);
    }
    if (sd != NULL) {
        LocalFree(sd);
    }
    return ok;
}
#endif

static int tamper_file(void)
{
    uint8_t data[65536];
    size_t len;
    FILE *f;
    size_t i;

    f = fopen(test_path, "rb");
    if (f == NULL) {
        return 1;
    }
    len = fread(data, 1, sizeof(data), f);
    fclose(f);
    if (len == 0) {
        return 1;
    }
    data[len - 1] ^= 0xFF;
    f = fopen(test_path, "wb");
    if (f == NULL) {
        return 1;
    }
    i = fwrite(data, 1, len, f);
    fclose(f);
    return i == len ? 0 : 1;
}

int main(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity id;
    jnet_identity loaded;
    jnet_identity_file_config fcfg;
    uint8_t salt[16];
    uint8_t k1[32];
    uint8_t k2[32];
    uint8_t k3[32];
    size_t i;
    int nonzero = 0;

    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&id, &idcfg) == JNET_OK);
    CHECK(!jnet_node_id_is_zero(&id.id));

    fcfg = jnet_identity_file_config_default();
    CHECK(fcfg.iterations == 3);
    CHECK(fcfg.memory_kib == 64 * 1024);
    CHECK(fcfg.lanes == 4);

    fcfg.iterations = 1;
    fcfg.memory_kib = 1024;
    fcfg.lanes = 1;

    remove(test_path);
    CHECK(jnet_identity_save(test_path, &id, "correct horse battery", &fcfg) == JNET_OK);
    {
        char tmp_path[128];
        FILE *tmp_file;

        snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", test_path);
        tmp_file = fopen(tmp_path, "rb");
        if (tmp_file != NULL) {
            fclose(tmp_file);
        }
        CHECK(tmp_file == NULL); /* atomic save renames the temp over the target */
    }
#ifdef _WIN32
    CHECK(acl_is_private(test_path));
#endif

    memset(&loaded, 0, sizeof(loaded));
    CHECK(jnet_identity_load(test_path, "correct horse battery", &loaded) == JNET_OK);
    CHECK(jnet_node_id_equal(&id.id, &loaded.id));
    CHECK(loaded.sig_alg == id.sig_alg);
    CHECK(loaded.pq_sig_alg == id.pq_sig_alg);
    CHECK(loaded.sig_pk_len == id.sig_pk_len);
    CHECK(loaded.sig_sk_len == id.sig_sk_len);
    CHECK(loaded.pq_pk_len == id.pq_pk_len);
    CHECK(loaded.pq_sk_len == id.pq_sk_len);
    CHECK(memcmp(loaded.sig_pk, id.sig_pk, id.sig_pk_len) == 0);
    CHECK(memcmp(loaded.sig_sk, id.sig_sk, id.sig_sk_len) == 0);
    CHECK(memcmp(loaded.pq_pk, id.pq_pk, id.pq_pk_len) == 0);
    CHECK(memcmp(loaded.pq_sk, id.pq_sk, id.pq_sk_len) == 0);

    /* Non-ASCII path: UTF-8 is converted to wide chars on Windows. */
    remove_unicode_path();
    CHECK(jnet_identity_save(unicode_path, &id, "correct horse battery",
                             &fcfg) == JNET_OK);
    memset(&loaded, 0, sizeof(loaded));
    CHECK(jnet_identity_load(unicode_path, "correct horse battery",
                             &loaded) == JNET_OK);
    CHECK(jnet_node_id_equal(&id.id, &loaded.id));
    remove_unicode_path();

    {
        jnet_identity rotated;
        jnet_identity previous;
        char backup[128];

        memset(&rotated, 0, sizeof(rotated));
        memset(&previous, 0, sizeof(previous));
        CHECK(jnet_identity_rotate(test_path, "correct horse battery", &fcfg,
                                   &rotated) == JNET_OK);
        CHECK(!jnet_node_id_equal(&rotated.id, &id.id));
        memset(&loaded, 0, sizeof(loaded));
        CHECK(jnet_identity_load(test_path, "correct horse battery", &loaded) ==
              JNET_OK);
        CHECK(jnet_node_id_equal(&loaded.id, &rotated.id));
        snprintf(backup, sizeof(backup), "%s.bak", test_path);
        CHECK(jnet_identity_load(backup, "correct horse battery", &previous) ==
              JNET_OK);
        CHECK(jnet_node_id_equal(&previous.id, &id.id));
        memset(&previous, 0, sizeof(previous));
        CHECK(jnet_identity_rotate(test_path, "wrong passphrase", &fcfg,
                                   &previous) == JNET_ERR_AUTH);
        CHECK(jnet_node_id_is_zero(&previous.id));
        jnet_identity_clear(&rotated);
        jnet_identity_clear(&previous);
    }

    memset(&loaded, 0, sizeof(loaded));
    CHECK(jnet_identity_load(test_path, "wrong passphrase", &loaded) == JNET_ERR_AUTH);
    CHECK(jnet_node_id_is_zero(&loaded.id));

    CHECK(tamper_file() == 0);
    memset(&loaded, 0, sizeof(loaded));
    CHECK(jnet_identity_load(test_path, "correct horse battery", &loaded) == JNET_ERR_AUTH);

    CHECK(jnet_identity_load("jnet_identity_missing.bin", "x", &loaded) == JNET_ERR_NOT_FOUND);

    CHECK(jnet_crypto_random(salt, sizeof(salt)) == JNET_OK);
    CHECK(jnet_crypto_argon2id((const uint8_t *)"password", 8,
                               salt, sizeof(salt), 1, 1024, 1,
                               k1, sizeof(k1)) == JNET_OK);
    CHECK(jnet_crypto_argon2id((const uint8_t *)"password", 8,
                               salt, sizeof(salt), 1, 1024, 1,
                               k2, sizeof(k2)) == JNET_OK);
    CHECK(memcmp(k1, k2, sizeof(k1)) == 0);
    CHECK(jnet_crypto_argon2id((const uint8_t *)"password2", 9,
                               salt, sizeof(salt), 1, 1024, 1,
                               k3, sizeof(k3)) == JNET_OK);
    CHECK(memcmp(k1, k3, sizeof(k1)) != 0);
    for (i = 0; i < sizeof(k1); ++i) {
        if (k1[i] != 0) {
            nonzero = 1;
        }
    }
    CHECK(nonzero);

    remove(test_path);
    {
        char backup[128];

        snprintf(backup, sizeof(backup), "%s.bak", test_path);
        remove(backup);
    }
    jnet_identity_clear(&id);
    jnet_identity_clear(&loaded);
    printf("identity file tests passed\n");
    return 0;
}
