#include "../tools/cli_parse.h"

#include <stdio.h>
#include <string.h>

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

int main(void)
{
    uint64_t u = 0;
    int i = 0;

    CHECK(cli_parse_uint("0", 0, 65535, &u) == 0 && u == 0);
    CHECK(cli_parse_uint("65535", 0, 65535, &u) == 0 && u == 65535);
    CHECK(cli_parse_uint("1", 1, 1, &u) == 0 && u == 1);

    CHECK(cli_parse_uint("", 0, 65535, &u) != 0);
    CHECK(cli_parse_uint("-1", 0, 65535, &u) != 0);
    CHECK(cli_parse_uint("+1", 0, 65535, &u) != 0);
    CHECK(cli_parse_uint(" 1", 0, 65535, &u) != 0);
    CHECK(cli_parse_uint("1 ", 0, 65535, &u) != 0);
    CHECK(cli_parse_uint("1x", 0, 65535, &u) != 0);
    CHECK(cli_parse_uint("65536", 0, 65535, &u) != 0);
    CHECK(cli_parse_uint("0", 1, 65535, &u) != 0);
    CHECK(cli_parse_uint("18446744073709551616", 0, UINT64_MAX, &u) != 0);

    CHECK(cli_parse_int("-10", -10, 10, &i) == 0 && i == -10);
    CHECK(cli_parse_int("10", -10, 10, &i) == 0 && i == 10);
    CHECK(cli_parse_int("abc", -10, 10, &i) != 0);
    CHECK(cli_parse_int("5x", -10, 10, &i) != 0);
    CHECK(cli_parse_int("-5 ", -10, 10, &i) != 0);
    CHECK(cli_parse_int("11", -10, 10, &i) != 0);
    CHECK(cli_parse_int("", -10, 10, &i) != 0);

    printf("cli parse ok\n");
    return 0;
}
