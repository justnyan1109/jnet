#ifndef JNET_ABI_H
#define JNET_ABI_H

#include <stdint.h>

#include "jnet/export.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Public ABI level. This is separate from the library version: patch and
 * minor releases may add fields or functions, but an ABI bump means callers
 * must be rebuilt.
 *
 * Before 1.0 the C ABI is explicitly experimental. See docs/abi.md.
 */
#define JNET_ABI_VERSION 1u

JNET_API uint32_t jnet_abi_version(void);
JNET_API const char *jnet_abi_policy(void);

#ifdef __cplusplus
}
#endif

#endif /* JNET_ABI_H */
