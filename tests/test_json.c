#include <jnet/json.h>

#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            ++failures;                                                      \
        }                                                                    \
    } while (0)

int main(void)
{
    static const char doc[] =
        "{\n"
        "  \"api\": {\"http\": \"127.0.0.1:7600\", \"token\": \"s3cret\"},\n"
        "  \"listen\": 7500,\n"
        "  \"ok\": true,\n"
        "  \"peers\": [\"10.0.0.1:7501\", \"localhost:7502\"],\n"
        "  \"escaped\": \"a\\n\\u0042\"\n"
        "}\n";
    char buf[64];
    char host[64];
    uint16_t port = 0;
    uint64_t number = 0;
    int boolean = -1;

    CHECK(jnet_json_get_string(doc, "api.http", buf, sizeof(buf)) == 1);
    CHECK(strcmp(buf, "127.0.0.1:7600") == 0);
    CHECK(jnet_json_get_string(doc, "api.token", buf, sizeof(buf)) == 1);
    CHECK(strcmp(buf, "s3cret") == 0);
    CHECK(jnet_json_get_uint64(doc, "listen", &number) == 1);
    CHECK(number == 7500);
    CHECK(jnet_json_get_bool(doc, "ok", &boolean) == 1);
    CHECK(boolean == 1);
    CHECK(jnet_json_get_bool(doc, "missing", &boolean) == 0);
    CHECK(jnet_json_array_count(doc, "peers") == 2);
    CHECK(jnet_json_array_string(doc, "peers", 1, buf, sizeof(buf)) == 1);
    CHECK(strcmp(buf, "localhost:7502") == 0);
    CHECK(jnet_json_get_string(doc, "escaped", buf, sizeof(buf)) == 1);
    CHECK(strcmp(buf, "a\nB") == 0);

    CHECK(jnet_json_parse_endpoint("127.0.0.1:7600", host, sizeof(host),
                                   &port) == 1);
    CHECK(strcmp(host, "127.0.0.1") == 0 && port == 7600);
    CHECK(jnet_json_parse_endpoint(":0", host, sizeof(host), &port) == 1);
    CHECK(strcmp(host, "127.0.0.1") == 0 && port == 0);
    CHECK(jnet_json_parse_endpoint("bad", host, sizeof(host), &port) == 0);
    CHECK(jnet_json_parse_endpoint("127.0.0.1:70000", host, sizeof(host),
                                   &port) == 0);
    CHECK(jnet_json_parse_endpoint("127.0.0.1:7600x", host, sizeof(host),
                                   &port) == 0);
    CHECK(jnet_json_parse_endpoint("127.0.0.1:", host, sizeof(host),
                                   &port) == 0);

    if (failures != 0) {
        fprintf(stderr, "%d json test(s) failed\n", failures);
        return 1;
    }
    printf("json ok\n");
    return 0;
}
