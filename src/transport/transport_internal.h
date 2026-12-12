#ifndef JNET_TRANSPORT_INTERNAL_H
#define JNET_TRANSPORT_INTERNAL_H

#include "jnet/transport.h"

struct jnet_transport_conn {
    const jnet_transport_ops *ops;
    void *state;
};

struct jnet_transport_listener {
    const jnet_transport_ops *ops;
    void *state;
};

#endif /* JNET_TRANSPORT_INTERNAL_H */
