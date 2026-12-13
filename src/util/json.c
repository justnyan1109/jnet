#include "jnet/json.h"

#include <stdlib.h>
#include <string.h>

static const char *json_skip_ws(const char *p)
{
    while (p != NULL && (*p == ' ' || *p == '\t' || *p == '\r' ||
                         *p == '\n')) {
        ++p;
    }
    return p;
}

static const char *json_skip_string(const char *p)
{
    if (p == NULL || *p != '"') {
        return NULL;
    }
    ++p;
    while (*p != '\0') {
        if (*p == '\\') {
            if (p[1] == '\0') {
                return NULL;
            }
            p += 2;
        } else if (*p == '"') {
            return p + 1;
        } else {
            ++p;
        }
    }
    return NULL;
}

static const char *json_skip_value(const char *p)
{
    p = json_skip_ws(p);
    if (p == NULL || *p == '\0') {
        return NULL;
    }
    if (*p == '"') {
        return json_skip_string(p);
    }
    if (*p == '{' || *p == '[') {
        char open = *p;
        char close = open == '{' ? '}' : ']';
        int depth = 0;

        while (*p != '\0') {
            if (*p == '"') {
                p = json_skip_string(p);
                if (p == NULL) {
                    return NULL;
                }
                continue;
            }
            if (*p == open) {
                ++depth;
            } else if (*p == close) {
                --depth;
                if (depth == 0) {
                    return p + 1;
                }
            }
            ++p;
        }
        return NULL;
    }
    while (*p != '\0' && *p != ',' && *p != '}' && *p != ']' &&
           *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        ++p;
    }
    return p;
}

static int json_key_equal(const char *start, const char *end, const char *key)
{
    size_t len = (size_t)(end - start);

    return strlen(key) == len && memcmp(start, key, len) == 0;
}

static const char *json_object_get(const char *obj, const char *key)
{
    const char *p;

    if (obj == NULL || *obj != '{') {
        return NULL;
    }
    p = json_skip_ws(obj + 1);
    if (*p == '}') {
        return NULL;
    }
    while (*p != '\0') {
        const char *key_start;
        const char *key_end;

        if (*p != '"') {
            return NULL;
        }
        key_start = p + 1;
        key_end = json_skip_string(p);
        if (key_end == NULL) {
            return NULL;
        }
        --key_end;
        p = json_skip_ws(key_end + 1);
        if (*p != ':') {
            return NULL;
        }
        p = json_skip_ws(p + 1);
        if (json_key_equal(key_start, key_end, key)) {
            return p;
        }
        p = json_skip_value(p);
        if (p == NULL) {
            return NULL;
        }
        p = json_skip_ws(p);
        if (*p == ',') {
            p = json_skip_ws(p + 1);
            continue;
        }
        return NULL;
    }
    return NULL;
}

static const char *json_find(const char *json, const char *path)
{
    const char *p = json;
    const char *seg = path;

    if (json == NULL || path == NULL) {
        return NULL;
    }
    for (;;) {
        const char *dot = strchr(seg, '.');
        size_t len = dot != NULL ? (size_t)(dot - seg) : strlen(seg);
        char key[128];

        if (len == 0 || len >= sizeof(key)) {
            return NULL;
        }
        memcpy(key, seg, len);
        key[len] = '\0';
        p = json_object_get(p, key);
        if (p == NULL || dot == NULL) {
            return p;
        }
        seg = dot + 1;
    }
}

static int json_hex(char c)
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

static int json_decode_string(const char *src, char *out, size_t cap)
{
    size_t used = 0;

    if (src == NULL || *src != '"') {
        return 0;
    }
    ++src;
    while (*src != '\0' && *src != '"') {
        unsigned codepoint = 0;

        if (*src == '\\') {
            ++src;
            switch (*src) {
            case '"': codepoint = '"'; ++src; break;
            case '\\': codepoint = '\\'; ++src; break;
            case '/': codepoint = '/'; ++src; break;
            case 'b': codepoint = '\b'; ++src; break;
            case 'f': codepoint = '\f'; ++src; break;
            case 'n': codepoint = '\n'; ++src; break;
            case 'r': codepoint = '\r'; ++src; break;
            case 't': codepoint = '\t'; ++src; break;
            case 'u': {
                int i;

                if (src[1] == '\0' || src[2] == '\0' || src[3] == '\0' ||
                    src[4] == '\0') {
                    return 0;
                }
                for (i = 1; i <= 4; ++i) {
                    int h = json_hex(src[i]);

                    if (h < 0) {
                        return 0;
                    }
                    codepoint = (codepoint << 4) | (unsigned)h;
                }
                src += 5;
                break;
            }
            default:
                return 0;
            }
        } else {
            codepoint = (unsigned char)*src++;
        }
        if (codepoint < 0x80u) {
            if (used + 1u >= cap) {
                return 0;
            }
            out[used++] = (char)codepoint;
        } else if (codepoint < 0x800u) {
            if (used + 2u >= cap) {
                return 0;
            }
            out[used++] = (char)(0xc0u | (codepoint >> 6));
            out[used++] = (char)(0x80u | (codepoint & 0x3fu));
        } else {
            if (used + 3u >= cap) {
                return 0;
            }
            out[used++] = (char)(0xe0u | (codepoint >> 12));
            out[used++] = (char)(0x80u | ((codepoint >> 6) & 0x3fu));
            out[used++] = (char)(0x80u | (codepoint & 0x3fu));
        }
    }
    if (*src != '"') {
        return 0;
    }
    if (cap == 0) {
        return 0;
    }
    out[used] = '\0';
    return 1;
}

int jnet_json_get_string(const char *json, const char *path, char *out,
                         size_t cap)
{
    const char *p = json_find(json, path);

    return p != NULL && json_decode_string(p, out, cap);
}

int jnet_json_get_uint64(const char *json, const char *path, uint64_t *out)
{
    const char *p = json_find(json, path);
    char *end = NULL;
    unsigned long long value;

    if (p == NULL || out == NULL || *p < '0' || *p > '9') {
        return 0;
    }
    value = strtoull(p, &end, 10);
    if (end == p) {
        return 0;
    }
    {
        const char *tail = json_skip_ws(end);

        if (*tail != '\0' && *tail != ',' && *tail != '}' && *tail != ']') {
            return 0;
        }
    }
    *out = (uint64_t)value;
    return 1;
}

int jnet_json_get_int(const char *json, const char *path, int *out)
{
    uint64_t value;

    if (out == NULL || !jnet_json_get_uint64(json, path, &value) ||
        value > 0x7fffffffu) {
        return 0;
    }
    *out = (int)value;
    return 1;
}

int jnet_json_get_bool(const char *json, const char *path, int *out)
{
    const char *p = json_find(json, path);
    const char *end;

    if (p == NULL || out == NULL) {
        return 0;
    }
    if (strncmp(p, "true", 4) == 0) {
        end = json_skip_ws(p + 4);
        if (*end == '\0' || *end == ',' || *end == '}' || *end == ']') {
            *out = 1;
            return 1;
        }
    } else if (strncmp(p, "false", 5) == 0) {
        end = json_skip_ws(p + 5);
        if (*end == '\0' || *end == ',' || *end == '}' || *end == ']') {
            *out = 0;
            return 1;
        }
    }
    return 0;
}

size_t jnet_json_array_count(const char *json, const char *path)
{
    const char *p = json_find(json, path);
    size_t count = 0;

    if (p == NULL || *p != '[') {
        return 0;
    }
    p = json_skip_ws(p + 1);
    if (*p == ']') {
        return 0;
    }
    while (*p != '\0') {
        ++count;
        p = json_skip_value(p);
        if (p == NULL) {
            return 0;
        }
        p = json_skip_ws(p);
        if (*p == ',') {
            p = json_skip_ws(p + 1);
            continue;
        }
        return *p == ']' ? count : 0;
    }
    return 0;
}

int jnet_json_array_string(const char *json, const char *path, size_t index,
                           char *out, size_t cap)
{
    const char *p = json_find(json, path);
    size_t i = 0;

    if (p == NULL || *p != '[') {
        return 0;
    }
    p = json_skip_ws(p + 1);
    while (*p != '\0' && *p != ']') {
        if (i == index) {
            return json_decode_string(p, out, cap);
        }
        p = json_skip_value(p);
        if (p == NULL) {
            return 0;
        }
        p = json_skip_ws(p);
        if (*p == ',') {
            p = json_skip_ws(p + 1);
        } else {
            return 0;
        }
        ++i;
    }
    return 0;
}

int jnet_json_parse_endpoint(const char *text, char *host, size_t host_cap,
                             uint16_t *port)
{
    const char *colon;
    size_t host_len;

    if (text == NULL || host == NULL || port == NULL) {
        return 0;
    }
    colon = strrchr(text, ':');
    if (colon == NULL) {
        return 0;
    }
    host_len = (size_t)(colon - text);
    if (host_len >= host_cap) {
        return 0;
    }
    if (host_len == 0) {
        if (host_cap < 10u) {
            return 0;
        }
        memcpy(host, "127.0.0.1", 10u);
    } else {
        memcpy(host, text, host_len);
        host[host_len] = '\0';
    }
    {
        char *end = NULL;
        unsigned long value = strtoul(colon + 1, &end, 10);

        if (end == colon + 1 || end == NULL || *end != '\0' ||
            value > 65535u) {
            return 0;
        }
        *port = (uint16_t)value;
    }
    return 1;
}
