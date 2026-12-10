#ifndef JNET_STATUS_H
#define JNET_STATUS_H

#include "jnet/export.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * jnet uses negative status codes. JNET_OK is always zero.
 *
 * The library never aborts on recoverable errors and never allocates
 * inside error paths without a matching cleanup path.
 */
typedef enum jnet_status {
    JNET_OK                 = 0,
    JNET_ERR_INVALID        = -1,  /* invalid argument or malformed input */
    JNET_ERR_NOMEM          = -2,  /* allocation failed */
    JNET_ERR_NOT_FOUND      = -3,  /* object/route not found */
    JNET_ERR_EXISTS         = -4,  /* duplicate object */
    JNET_ERR_FULL           = -5,  /* bounded queue/table is full */
    JNET_ERR_AGAIN          = -6,  /* temporary condition, retry later */
    JNET_ERR_TIMEOUT        = -7,  /* operation expired */
    JNET_ERR_NO_ROUTE       = -8,  /* destination is unreachable */
    JNET_ERR_PROTOCOL       = -9,  /* peer violated the protocol */
    JNET_ERR_UNSUPPORTED    = -10, /* algorithm/operation not available */
    JNET_ERR_AUTH           = -11, /* authentication failed */
    JNET_ERR_LIMIT          = -12, /* buffer/limit too small */
    JNET_ERR_IO             = -13  /* file/transport I/O failed */
} jnet_status;

JNET_API const char *jnet_status_str(jnet_status status);

#ifdef __cplusplus
}
#endif

#endif /* JNET_STATUS_H */
