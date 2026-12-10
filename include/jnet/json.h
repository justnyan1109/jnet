#ifndef JNET_JSON_H
#define JNET_JSON_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/export.h"

/*
 * Tiny read-only JSON helper for tool configuration and API request bodies.
 * It is deliberately not a general-purpose DOM: callers address values by
 * dotted object path (for example "api.http") and arrays by index.
 */

JNET_API int jnet_json_get_string(const char *json, const char *path, char *out,
                                  size_t cap);
JNET_API int jnet_json_get_uint64(const char *json, const char *path,
                                  uint64_t *out);
JNET_API int jnet_json_get_int(const char *json, const char *path, int *out);
JNET_API int jnet_json_get_bool(const char *json, const char *path, int *out);
JNET_API size_t jnet_json_array_count(const char *json, const char *path);
JNET_API int jnet_json_array_string(const char *json, const char *path,
                                    size_t index, char *out, size_t cap);
/* Parse "host:port" (host may be empty for loopback) into its parts. */
JNET_API int jnet_json_parse_endpoint(const char *text, char *host,
                                      size_t host_cap, uint16_t *port);

#endif /* JNET_JSON_H */
