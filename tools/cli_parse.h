#ifndef JNET_TOOLS_CLI_PARSE_H
#define JNET_TOOLS_CLI_PARSE_H

/*
 * Strict command-line number parsing for the jnet tools.
 *
 * atoi/strtoul silently accept empty strings, trailing garbage and negative
 * numbers cast into unsigned ranges. These helpers reject all of that and
 * report the offending flag on stderr before exiting with status 2.
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static inline int cli_parse_uint(const char *text, uint64_t min, uint64_t max,
                                 uint64_t *out)
{
    char *end = NULL;
    unsigned long long value;

    if (text == NULL || text[0] == '\0' || text[0] == '-' ||
        text[0] == '+' || text[0] == ' ') {
        return -1;
    }
    errno = 0;
    value = strtoull(text, &end, 10);
    if (errno != 0 || end == text || end == NULL || *end != '\0' ||
        (uint64_t)value < min || (uint64_t)value > max) {
        return -1;
    }
    *out = (uint64_t)value;
    return 0;
}

static inline int cli_parse_int(const char *text, int min, int max, int *out)
{
    char *end = NULL;
    long value;

    if (text == NULL || text[0] == '\0' || text[0] == ' ') {
        return -1;
    }
    errno = 0;
    value = strtol(text, &end, 10);
    if (errno != 0 || end == text || end == NULL || *end != '\0' ||
        value < (long)min || value > (long)max) {
        return -1;
    }
    *out = (int)value;
    return 0;
}

static inline void cli_die(const char *flag, const char *text)
{
    fprintf(stderr, "invalid value for %s: %s\n", flag,
            text != NULL ? text : "(null)");
    exit(2);
}

static inline uint16_t cli_u16(const char *flag, const char *text,
                               uint16_t min, uint16_t max)
{
    uint64_t value;

    if (cli_parse_uint(text, min, max, &value) != 0) {
        cli_die(flag, text);
    }
    return (uint16_t)value;
}

static inline uint32_t cli_u32(const char *flag, const char *text,
                               uint32_t min, uint32_t max)
{
    uint64_t value;

    if (cli_parse_uint(text, min, max, &value) != 0) {
        cli_die(flag, text);
    }
    return (uint32_t)value;
}

static inline uint64_t cli_u64(const char *flag, const char *text,
                               uint64_t min, uint64_t max)
{
    uint64_t value;

    if (cli_parse_uint(text, min, max, &value) != 0) {
        cli_die(flag, text);
    }
    return value;
}

static inline int cli_int(const char *flag, const char *text, int min,
                          int max)
{
    int value;

    if (cli_parse_int(text, min, max, &value) != 0) {
        cli_die(flag, text);
    }
    return value;
}

#endif /* JNET_TOOLS_CLI_PARSE_H */
