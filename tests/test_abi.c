#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            return 1;                                                        \
        }                                                                    \
    } while (0)

int main(void)
{
    const char *policy = jnet_abi_policy();

    CHECK(JNET_ABI_VERSION != 0);
    CHECK(jnet_abi_version() == JNET_ABI_VERSION);
    CHECK(policy != NULL);
    CHECK(strcmp(policy, "experimental-before-1.0") == 0);
    printf("abi %u\n", (unsigned)jnet_abi_version());
    return 0;
}
