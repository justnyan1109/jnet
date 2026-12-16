#ifndef JNET_TOOLS_HTTP_UTIL_H
#define JNET_TOOLS_HTTP_UTIL_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static inline int jhu_ascii_ieq(const char *a, const char *b, size_t n)
{
    size_t i;

    for (i = 0; i < n; ++i) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];

        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb) {
            return 0;
        }
    }
    return 1;
}

/* Find the trimmed value of the first matching HTTP header. */
static inline const char *jhu_header(const char *req, const char *name,
                                     size_t *len_out)
{
    const char *line;
    const char *end;
    size_t name_len;

    if (len_out != NULL) {
        *len_out = 0;
    }
    if (req == NULL || name == NULL || name[0] == '\0') {
        return NULL;
    }
    name_len = strlen(name);
    line = strstr(req, "\r\n");
    if (line == NULL) {
        return NULL;
    }
    line += 2;
    while (*line != '\0') {
        end = strstr(line, "\r\n");
        if (end == NULL || end == line) {
            return NULL;
        }
        if ((size_t)(end - line) > name_len && line[name_len] == ':' &&
            jhu_ascii_ieq(line, name, name_len)) {
            const char *value = line + name_len + 1;
            const char *trim;

            while (value < end && (*value == ' ' || *value == '\t')) {
                ++value;
            }
            trim = end;
            while (trim > value &&
                   (trim[-1] == ' ' || trim[-1] == '\t')) {
                --trim;
            }
            if (len_out != NULL) {
                *len_out = (size_t)(trim - value);
            }
            return value;
        }
        line = end + 2;
    }
    return NULL;
}

static inline int jhu_loopback_host(const char *host, size_t len)
{
    static const char v4[] = "127.0.0.1";
    size_t host_len;

    if (len == 0) {
        return 0;
    }
    if (len >= 9u && memcmp(host, "localhost", 9u) == 0) {
        host_len = 9u;
    } else if (len >= sizeof(v4) - 1u &&
               memcmp(host, v4, sizeof(v4) - 1u) == 0) {
        host_len = sizeof(v4) - 1u;
    } else if (len >= 5u && memcmp(host, "[::1]", 5u) == 0) {
        host_len = 5u;
    } else {
        return 0;
    }
    if (host_len == len) {
        return 1;
    }
    if (host[host_len] != ':' || host_len + 1u >= len) {
        return 0;
    }
    for (size_t i = host_len + 1u; i < len; ++i) {
        if (host[i] < '0' || host[i] > '9') {
            return 0;
        }
    }
    return 1;
}

static inline int jhu_host_allowed(const char *req)
{
    size_t len = 0;
    const char *host = jhu_header(req, "Host", &len);

    return host != NULL && jhu_loopback_host(host, len);
}

static inline int jhu_origin_allowed(const char *req)
{
    const char *origin;
    const char *host;
    size_t len = 0;
    size_t host_len;

    origin = jhu_header(req, "Origin", &len);
    if (origin == NULL) {
        return 1; /* non-browser clients */
    }
    if (len > 7u && strncmp(origin, "http://", 7u) == 0) {
        host = origin + 7;
        host_len = len - 7u;
    } else if (len > 8u && strncmp(origin, "https://", 8u) == 0) {
        host = origin + 8;
        host_len = len - 8u;
    } else {
        return 0;
    }
    return jhu_loopback_host(host, host_len);
}

static inline int jhu_content_type_json(const char *req)
{
    const char *value;
    size_t len = 0;

    value = jhu_header(req, "Content-Type", &len);
    if (value == NULL || len < 16u ||
        !jhu_ascii_ieq(value, "application/json", 16u)) {
        return 0;
    }
    return len == 16u || value[16] == ';' || value[16] == ' ' ||
           value[16] == '\t';
}

static inline int jhu_content_length(const char *req, size_t *out)
{
    const char *value;
    size_t len = 0;
    size_t result = 0;

    if (out == NULL) {
        return 0;
    }
    *out = 0;
    value = jhu_header(req, "Content-Length", &len);
    if (value == NULL) {
        return 1;
    }
    if (len == 0) {
        return 0;
    }
    for (size_t i = 0; i < len; ++i) {
        if (value[i] < '0' || value[i] > '9') {
            return 0;
        }
        if (result > (SIZE_MAX - (size_t)(value[i] - '0')) / 10u) {
            return 0;
        }
        result = result * 10u + (size_t)(value[i] - '0');
    }
    *out = result;
    return 1;
}

#endif /* JNET_TOOLS_HTTP_UTIL_H */
