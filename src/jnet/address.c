#include "jnet/address.h"

#include <stdio.h>
#include <string.h>

#include "jnet/crypto.h"

static const char hex_digits[] = "0123456789abcdef";

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int has_jnet_prefix(const char *text)
{
    return text[0] == 'j' && text[1] == 'n' && text[2] == 'e' &&
           text[3] == 't' && text[4] == ':';
}

jnet_status jnet_address_format(const jnet_node_id *id, char *out, size_t cap)
{
    size_t i;

    if (id == NULL || out == NULL) {
        return JNET_ERR_INVALID;
    }
    if (cap < JNET_ADDRESS_TEXT_MAX) {
        return JNET_ERR_LIMIT;
    }
    memcpy(out, "jnet:", 5);
    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        out[5 + i * 2] = hex_digits[id->bytes[i] >> 4];
        out[5 + i * 2 + 1] = hex_digits[id->bytes[i] & 0x0f];
    }
    out[5 + JNET_NODE_ID_SIZE * 2] = '\0';
    return JNET_OK;
}

jnet_status jnet_address_parse(const char *text, jnet_node_id *out)
{
    const char *hex;
    size_t i;
    int any = 0;

    if (text == NULL || out == NULL) {
        return JNET_ERR_INVALID;
    }
    hex = has_jnet_prefix(text) ? text + 5 : text;
    if (strlen(hex) != JNET_NODE_ID_SIZE * 2) {
        return JNET_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));
    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        int hi = hex_value(hex[i * 2]);
        int lo = hex_value(hex[i * 2 + 1]);

        if (hi < 0 || lo < 0) {
            return JNET_ERR_INVALID;
        }
        out->bytes[i] = (uint8_t)((hi << 4) | lo);
        any |= out->bytes[i];
    }
    return any ? JNET_OK : JNET_ERR_INVALID;
}

void jnet_address_default_prefix(uint8_t out[16])
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, 16);
    out[0] = 0x06;
}

jnet_status jnet_address_ipv6_ex(const jnet_node_id *id,
                                 const uint8_t prefix[16],
                                 uint8_t prefix_bits, uint8_t out[16])
{
    static const char domain[] = "jnet-addr-v1";
    uint8_t input[sizeof(domain) - 1 + JNET_NODE_ID_SIZE];
    uint8_t digest[JNET_HASH_MAX_DIGEST];
    size_t digest_len = sizeof(digest);
    size_t full_bytes;
    size_t i;
    jnet_status status;

    if (id == NULL || prefix == NULL || out == NULL) {
        return JNET_ERR_INVALID;
    }
    if (prefix_bits == 0 || prefix_bits > 128) {
        return JNET_ERR_INVALID;
    }
    memcpy(input, domain, sizeof(domain) - 1);
    memcpy(input + sizeof(domain) - 1, id->bytes, JNET_NODE_ID_SIZE);
    status = jnet_crypto_hash(JNET_ALG_HASH_SHA256, input, sizeof(input),
                              digest, &digest_len);
    if (status != JNET_OK) {
        return status;
    }
    if (digest_len < 16) {
        return JNET_ERR_PROTOCOL;
    }
    full_bytes = prefix_bits / 8;
    for (i = 0; i < full_bytes; ++i) {
        out[i] = prefix[i];
    }
    if (prefix_bits % 8 != 0) {
        uint8_t mask = (uint8_t)(0xffu << (8 - (prefix_bits % 8)));
        out[full_bytes] = (uint8_t)((prefix[full_bytes] & mask) |
                                    (digest[full_bytes] & (uint8_t)~mask));
        ++full_bytes;
    }
    for (i = full_bytes; i < 16; ++i) {
        out[i] = digest[i];
    }
    return JNET_OK;
}

jnet_status jnet_address_ipv6(const jnet_node_id *id, uint8_t out[16])
{
    uint8_t prefix[16];

    jnet_address_default_prefix(prefix);
    return jnet_address_ipv6_ex(id, prefix, JNET_ADDRESS_DEFAULT_PREFIX_BITS,
                                out);
}

static int ipv6_find_zero_run(const uint16_t groups[8], size_t *start,
                              size_t *len)
{
    size_t i = 0;
    size_t best_start = 0;
    size_t best_len = 0;

    while (i < 8) {
        size_t j = i;

        if (groups[i] != 0) {
            ++i;
            continue;
        }
        while (j < 8 && groups[j] == 0) {
            ++j;
        }
        if (j - i >= 2 && j - i > best_len) {
            best_start = i;
            best_len = j - i;
        }
        i = j;
    }
    *start = best_start;
    *len = best_len;
    return best_len != 0;
}

jnet_status jnet_address_ipv6_format(const uint8_t addr[16], char *out,
                                     size_t cap)
{
    uint16_t groups[8];
    size_t start = 0;
    size_t run = 0;
    size_t i;
    size_t pos = 0;
    int compress;

    if (addr == NULL || out == NULL) {
        return JNET_ERR_INVALID;
    }
    if (cap < JNET_ADDRESS_IPV6_TEXT_MAX) {
        return JNET_ERR_LIMIT;
    }
    for (i = 0; i < 8; ++i) {
        groups[i] = (uint16_t)(((uint16_t)addr[i * 2] << 8) | addr[i * 2 + 1]);
    }
    compress = ipv6_find_zero_run(groups, &start, &run);
    i = 0;
    while (i < 8) {
        if (compress && i == start) {
            out[pos++] = ':';
            out[pos++] = ':';
            i += run;
            continue;
        }
        if (pos != 0 && out[pos - 1] != ':') {
            out[pos++] = ':';
        }
        {
            int n = snprintf(out + pos, cap - pos, "%x", (unsigned)groups[i]);
            if (n < 0 || pos + (size_t)n >= cap) {
                return JNET_ERR_LIMIT;
            }
            pos += (size_t)n;
        }
        ++i;
    }
    out[pos] = '\0';
    return JNET_OK;
}

jnet_status jnet_address_ipv6_parse(const char *text, uint8_t out[16])
{
    uint16_t groups[8];
    uint16_t result[8];
    size_t count = 0;
    size_t pos = 0;
    size_t i;
    int double_colon = -1;
    char tmp[64];

    if (text == NULL || out == NULL || text[0] == '\0' ||
        strlen(text) >= sizeof(tmp)) {
        return JNET_ERR_INVALID;
    }
    memcpy(tmp, text, strlen(text) + 1);
    if (tmp[0] == ':' && tmp[1] == ':') {
        double_colon = 0;
        pos = 2;
        if (tmp[pos] == '\0') {
            memset(out, 0, 16);
            return JNET_OK;
        }
    }
    while (tmp[pos] != '\0') {
        unsigned value = 0;
        size_t digits = 0;

        while (tmp[pos] != ':' && tmp[pos] != '\0') {
            int v = hex_value(tmp[pos]);

            if (v < 0 || digits == 4) {
                return JNET_ERR_INVALID;
            }
            value = (value << 4) | (unsigned)v;
            ++digits;
            ++pos;
        }
        if (digits == 0 || count == 8) {
            return JNET_ERR_INVALID;
        }
        groups[count++] = (uint16_t)value;
        if (tmp[pos] == '\0') {
            break;
        }
        if (tmp[pos] == ':') {
            if (tmp[pos + 1] == ':') {
                if (double_colon >= 0) {
                    return JNET_ERR_INVALID;
                }
                double_colon = (int)count;
                pos += 2;
                if (tmp[pos] == '\0') {
                    break;
                }
            } else {
                ++pos;
                if (tmp[pos] == '\0') {
                    return JNET_ERR_INVALID;
                }
            }
        }
    }
    if (double_colon < 0) {
        if (count != 8) {
            return JNET_ERR_INVALID;
        }
        for (i = 0; i < 8; ++i) {
            result[i] = groups[i];
        }
    } else {
        size_t zeros = 8 - count;

        if (zeros < 1) {
            return JNET_ERR_INVALID;
        }
        for (i = 0; i < (size_t)double_colon; ++i) {
            result[i] = groups[i];
        }
        for (i = 0; i < zeros; ++i) {
            result[double_colon + i] = 0;
        }
        for (i = (size_t)double_colon; i < count; ++i) {
            result[i + zeros] = groups[i];
        }
    }
    for (i = 0; i < 8; ++i) {
        out[i * 2] = (uint8_t)(result[i] >> 8);
        out[i * 2 + 1] = (uint8_t)result[i];
    }
    return JNET_OK;
}
