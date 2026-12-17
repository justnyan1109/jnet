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

#ifdef JNET_HAVE_QUIC
const jnet_transport_ops *jnet_transport_quic_ops(void);
#endif

#ifdef JNET_HAVE_TLS
const jnet_transport_ops *jnet_transport_tls_ops(void);
#endif

#ifdef JNET_FUZZING
void jnet_udp_fuzz_ack(const uint8_t *data, size_t len);
#endif

#endif /* JNET_TRANSPORT_INTERNAL_H */
