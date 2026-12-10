#include "jnet/status.h"

const char *jnet_status_str(jnet_status status)
{
    switch (status) {
    case JNET_OK:              return "ok";
    case JNET_ERR_INVALID:     return "invalid argument";
    case JNET_ERR_NOMEM:       return "out of memory";
    case JNET_ERR_NOT_FOUND:   return "not found";
    case JNET_ERR_EXISTS:      return "already exists";
    case JNET_ERR_FULL:        return "capacity exceeded";
    case JNET_ERR_AGAIN:       return "temporary failure";
    case JNET_ERR_TIMEOUT:     return "timeout";
    case JNET_ERR_NO_ROUTE:    return "no route";
    case JNET_ERR_PROTOCOL:    return "protocol error";
    case JNET_ERR_UNSUPPORTED: return "unsupported";
    case JNET_ERR_AUTH:        return "authentication failed";
    case JNET_ERR_LIMIT:       return "limit exceeded";
    case JNET_ERR_IO:          return "I/O error";
    default:                   return "unknown status";
    }
}
