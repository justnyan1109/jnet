#include "node_internal.h"

int node_rate_allow(node_rate_bucket *bucket, uint16_t pps, jnet_time_ms now)
{
    if (pps == 0) {
        return 1;
    }
    if (bucket->last_ms == 0) {
        bucket->last_ms = now;
        bucket->tokens = pps;
    } else if (now > bucket->last_ms) {
        uint64_t elapsed = now - bucket->last_ms;
        uint64_t add = (elapsed * pps) / 1000u;

        if (add != 0) {
            uint64_t total = (uint64_t)bucket->tokens + add;

            bucket->tokens = total > pps ? pps : (uint32_t)total;
            bucket->last_ms += (jnet_time_ms)((add * 1000u) / pps);
        }
    }
    if (bucket->tokens == 0) {
        return 0;
    }
    --bucket->tokens;
    return 1;
}
