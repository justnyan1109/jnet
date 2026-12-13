#include "node_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "jnet/trace.h"

int node_is_key_record(const uint8_t *data, size_t len)
{
    return data != NULL && len >= NODE_KEY_HDR &&
           memcmp(data, "JKEY", 4) == 0 && data[4] == 1u &&
           (data[5] == 0u || data[5] == 1u);
}

int node_parse_key_record(const uint8_t *data, size_t len,
                                 const uint8_t **sig, size_t *sig_len,
                                 const uint8_t **pq, size_t *pq_len)
{
    size_t sl;
    size_t pl;

    if (!node_is_key_record(data, len) || data[5] != 0u) {
        return 0;
    }
    sl = node_get_u16(data + 6);
    pl = node_get_u16(data + 8);
    if (sl > JNET_SIG_MAX_PUBLIC_KEY || pl > JNET_SIG_MAX_PUBLIC_KEY ||
        NODE_KEY_HDR + sl + pl != len) {
        return 0;
    }
    *sig = data + NODE_KEY_HDR;
    *sig_len = sl;
    *pq = data + NODE_KEY_HDR + sl;
    *pq_len = pl;
    return 1;
}

static int node_parse_key_chunk(const uint8_t *data, size_t len, uint16_t *xid,
                                uint16_t *total, uint16_t *offset,
                                const uint8_t **chunk, size_t *chunk_len)
{
    if (!node_is_key_record(data, len) || data[5] != 1u ||
        len < NODE_KEY_CHUNK_HDR) {
        return 0;
    }
    *xid = node_get_u16(data + 6);
    *total = node_get_u16(data + 8);
    *offset = node_get_u16(data + 10);
    *chunk = data + NODE_KEY_CHUNK_HDR;
    *chunk_len = len - NODE_KEY_CHUNK_HDR;
    if (*total > NODE_KEY_HDR + 2u * JNET_SIG_MAX_PUBLIC_KEY ||
        (size_t)*offset > *total ||
        *chunk_len > (size_t)*total - *offset) {
        return 0;
    }
    return 1;
}

int node_key_store(jnet_node *node, const uint8_t *sig, size_t sig_len,
                          const uint8_t *pq, size_t pq_len,
                          const jnet_node_id *source, jnet_time_ms now);

static int node_key_assembled(jnet_node *node, const jnet_node_id *src,
                              const uint8_t *record, size_t len,
                              jnet_time_ms now)
{
    const uint8_t *sig;
    const uint8_t *pq;
    size_t sig_len;
    size_t pq_len;

    if (!node_parse_key_record(record, len, &sig, &sig_len, &pq, &pq_len)) {
        return 0;
    }
    return node_key_store(node, sig, sig_len, pq, pq_len, src, now);
}

void node_key_chunk(jnet_node *node, const jnet_node_id *src,
                           const uint8_t *data, size_t len, jnet_time_ms now)
{
    uint16_t xid;
    uint16_t total;
    uint16_t offset;
    const uint8_t *chunk;
    size_t chunk_len;
    size_t i;
    node_key_frag *frag = NULL;

    if (src == NULL ||
        !node_parse_key_chunk(data, len, &xid, &total, &offset, &chunk,
                              &chunk_len)) {
        return;
    }
    for (i = 0; i < NODE_MAX_KEY_FRAGS; ++i) {
        node_key_frag *f = &node->key_frags[i];

        if (f->used && jnet_node_id_equal(&f->src, src) && f->xid == xid) {
            frag = f;
            break;
        }
    }
    if (frag == NULL) {
        for (i = 0; i < NODE_MAX_KEY_FRAGS; ++i) {
            if (!node->key_frags[i].used) {
                frag = &node->key_frags[i];
                break;
            }
        }
    }
    if (frag == NULL) {
        return;
    }
    if (!frag->used || frag->total != total) {
        memset(frag, 0, sizeof(*frag));
        frag->used = 1;
        frag->src = *src;
        frag->xid = xid;
        frag->total = total;
        frag->expires = now + NODE_KEY_FRAG_TTL_MS;
    }
    i = (size_t)offset / NODE_KEY_CHUNK;
    if (i >= 16u || (frag->seen & (1u << i)) != 0) {
        return;
    }
    memcpy(frag->data + offset, chunk, chunk_len);
    frag->seen = (uint16_t)(frag->seen | (1u << i));
    frag->received = (uint16_t)(frag->received + chunk_len);
    if (frag->received == frag->total) {
        (void)node_key_assembled(node, src, frag->data, frag->total, now);
        memset(frag, 0, sizeof(*frag));
    }
}

static jnet_time_ms node_key_ttl(const jnet_node *node)
{
    return node->cfg.key_ttl_ms != 0 ? node->cfg.key_ttl_ms
                                     : (jnet_time_ms)NODE_KEY_TTL_MS;
}

/*
 * Store a self-certifying (sig_pk, pq_pk) pair. node_id is the hash of both
 * keys, so the pair is verified by recomputing it; a bad pair is discarded.
 * Returns 1 when a new entry was added (and should be gossiped).
 */
int node_key_store(jnet_node *node, const uint8_t *sig, size_t sig_len,
                          const uint8_t *pq, size_t pq_len,
                          const jnet_node_id *source, jnet_time_ms now)
{
    jnet_identity tmp;
    size_t i;
    size_t slot = node->key_cap;

    memset(&tmp, 0, sizeof(tmp));
    if (sig_len > sizeof(tmp.sig_pk) || pq_len > sizeof(tmp.pq_pk)) {
        return 0;
    }
    if (sig_len != 0) {
        memcpy(tmp.sig_pk, sig, sig_len);
    }
    tmp.sig_pk_len = sig_len;
    if (pq_len != 0) {
        memcpy(tmp.pq_pk, pq, pq_len);
    }
    tmp.pq_pk_len = pq_len;
    if (jnet_identity_recompute_id(&tmp) != JNET_OK ||
        jnet_node_id_equal(&tmp.id, &node->self) ||
        jnet_node_peer_blocked(node, &tmp.id)) {
        return 0;
    }
    for (i = 0; i < node->key_cap; ++i) {
        node_key *key = &node->keys[i];

        if (key->used && jnet_node_id_equal(&key->id, &tmp.id)) {
            key->expires = now + node_key_ttl(node);
            return 0;
        }
    }
    for (i = 0; i < node->key_cap; ++i) {
        if (!node->keys[i].used) {
            slot = i;
            break;
        }
    }
    if (slot == node->key_cap) {
        jnet_time_ms oldest = node->keys[0].expires;

        slot = 0;
        for (i = 1; i < node->key_cap; ++i) {
            if (node->keys[i].expires < oldest) {
                oldest = node->keys[i].expires;
                slot = i;
            }
        }
    }
    {
        node_key *key = &node->keys[slot];

        memset(key, 0, sizeof(*key));
        key->used = 1;
        key->pending = 1;
        key->id = tmp.id;
        if (source != NULL) {
            key->source = *source;
        }
        if (sig_len != 0) {
            memcpy(key->sig_pk, sig, sig_len);
        }
        key->sig_pk_len = sig_len;
        if (pq_len != 0) {
            memcpy(key->pq_pk, pq, pq_len);
        }
        key->pq_pk_len = pq_len;
        key->expires = now + node_key_ttl(node);
        JNET_TRACE_ID_AT(now, "key", &key->id);
    }
    return 1;
}

void node_send_key(jnet_node *node, const jnet_node_id *peer,
                          const uint8_t *sig, size_t sig_len,
                          const uint8_t *pq, size_t pq_len)
{
    uint8_t record[NODE_KEY_HDR + 2u * JNET_SIG_MAX_PUBLIC_KEY];
    size_t len = node_build_key_record(sig, sig_len, pq, pq_len, record,
                                       sizeof(record));
    uint16_t xid;
    size_t offset;

    if (len == 0 || len > 0xFFFFu) {
        return;
    }
    xid = (uint16_t)(node->key_xid + 1u);
    if (xid == 0) {
        xid = 1;
    }
    node->key_xid = xid;
    for (offset = 0; offset < len; offset += NODE_KEY_CHUNK) {
        uint8_t frame[NODE_KEY_CHUNK_HDR + NODE_KEY_CHUNK];
        size_t chunk = len - offset;

        if (chunk > NODE_KEY_CHUNK) {
            chunk = NODE_KEY_CHUNK;
        }
        memcpy(frame, "JKEY", 4);
        frame[4] = 1u;
        frame[5] = 1u;
        node_put_u16(frame + 6, xid);
        node_put_u16(frame + 8, (uint16_t)len);
        node_put_u16(frame + 10, (uint16_t)offset);
        memcpy(frame + NODE_KEY_CHUNK_HDR, record + offset, chunk);
        (void)node_send_raw(node, peer, frame, NODE_KEY_CHUNK_HDR + chunk);
    }
}


/*
 * Self-signed revocation advisory. A node may permanently retire its own
 * node_id by signing "jnet-revoke-v1" || node_id with its Ed25519 identity
 * key. Peers verify the signature with the key they already authenticated
 * (link handshake or key directory) and treat the id like a local block.
 * This is best-effort and in-memory only; it is not a transparency log and
 * cannot help when an attacker has exclusive control of the key.
 */
void node_rev_message(const jnet_node_id *id, uint8_t out[14 + 32])
{
    static const char domain[] = "jnet-revoke-v1";

    memcpy(out, domain, 14);
    memcpy(out + 14, id->bytes, JNET_NODE_ID_SIZE);
}

static size_t node_build_revocation(const jnet_node_id *id,
                                    const uint8_t *sig, size_t sig_len,
                                    uint8_t *out, size_t cap)
{
    size_t need = NODE_REV_HDR + JNET_NODE_ID_SIZE + sig_len;

    if (out == NULL || sig == NULL || sig_len != NODE_REV_SIG_LEN ||
        cap < need) {
        return 0;
    }
    out[0] = NODE_REV_MAGIC0;
    out[1] = NODE_REV_MAGIC1;
    out[2] = NODE_REV_MAGIC2;
    out[3] = NODE_REV_MAGIC3;
    out[4] = NODE_REV_VERSION;
    out[5] = 0u;
    node_put_u16(out + 6, (uint16_t)sig_len);
    memcpy(out + NODE_REV_HDR, id->bytes, JNET_NODE_ID_SIZE);
    memcpy(out + NODE_REV_HDR + JNET_NODE_ID_SIZE, sig, sig_len);
    return need;
}

static int node_parse_revocation(const uint8_t *data, size_t len,
                                  const jnet_node_id **id,
                                  const uint8_t **sig, size_t *sig_len)
{
    size_t sl;

    if (data == NULL || len < NODE_REV_HDR + JNET_NODE_ID_SIZE ||
        data[0] != NODE_REV_MAGIC0 || data[1] != NODE_REV_MAGIC1 ||
        data[2] != NODE_REV_MAGIC2 || data[3] != NODE_REV_MAGIC3 ||
        data[4] != NODE_REV_VERSION || data[5] != 0u) {
        return 0;
    }
    sl = node_get_u16(data + 6);
    if (sl != NODE_REV_SIG_LEN ||
        NODE_REV_HDR + JNET_NODE_ID_SIZE + sl != len) {
        return 0;
    }
    *id = (const jnet_node_id *)(const void *)(data + NODE_REV_HDR);
    *sig = data + NODE_REV_HDR + JNET_NODE_ID_SIZE;
    *sig_len = sl;
    return 1;
}

const node_key *node_find_key_entry(const jnet_node *node,
                                           const jnet_node_id *id)
{
    size_t i;

    for (i = 0; i < node->key_cap; ++i) {
        const node_key *key = &node->keys[i];

        if (key->used && jnet_node_id_equal(&key->id, id)) {
            return key;
        }
    }
    return NULL;
}

static int node_find_sig_pk(const jnet_node *node, const jnet_node_id *id,
                            uint8_t *sig_pk, size_t *sig_pk_len)
{
    size_t i;

    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        const node_link *link = &node->links[i];

        if (link->used && link->has_peer &&
            jnet_node_id_equal(&link->peer, id) &&
            link->peer_sig_pk_len == 32u) {
            memcpy(sig_pk, link->peer_sig_pk, 32);
            *sig_pk_len = 32;
            return 1;
        }
    }
    for (i = 0; i < node->key_cap; ++i) {
        const node_key *key = &node->keys[i];

        if (key->used && jnet_node_id_equal(&key->id, id) &&
            key->sig_pk_len == 32u) {
            memcpy(sig_pk, key->sig_pk, 32);
            *sig_pk_len = 32;
            return 1;
        }
    }
    return 0;
}

static int node_verify_revocation(const jnet_node *node,
                                  const jnet_node_id *id,
                                  const uint8_t *sig, size_t sig_len)
{
    uint8_t sig_pk[32];
    uint8_t message[14 + 32];
    size_t sig_pk_len = 0;

    if (!node_find_sig_pk(node, id, sig_pk, &sig_pk_len)) {
        return 0;
    }
    node_rev_message(id, message);
    return jnet_crypto_verify(JNET_ALG_SIG_ED25519,
                              sig_pk, sig_pk_len,
                              message, sizeof(message),
                              sig, sig_len) == JNET_OK;
}

node_revocation *node_revocation_find(jnet_node *node,
                                             const jnet_node_id *id)
{
    size_t i;

    for (i = 0; i < node->revoked_count; ++i) {
        if (jnet_node_id_equal(&node->revoked[i].id, id)) {
            return &node->revoked[i];
        }
    }
    return NULL;
}

static int node_hex_decode(const char *text, uint8_t *out, size_t len)
{
    size_t i;

    if (text == NULL || strlen(text) != len * 2u) {
        return 0;
    }
    for (i = 0; i < len; ++i) {
        int hi;
        int lo;
        char a = text[i * 2u];
        char b = text[i * 2u + 1u];

        hi = a >= '0' && a <= '9' ? a - '0'
             : a >= 'a' && a <= 'f' ? a - 'a' + 10
             : a >= 'A' && a <= 'F' ? a - 'A' + 10
                                    : -1;
        lo = b >= '0' && b <= '9' ? b - '0'
             : b >= 'a' && b <= 'f' ? b - 'a' + 10
             : b >= 'A' && b <= 'F' ? b - 'A' + 10
                                    : -1;
        if (hi < 0 || lo < 0) {
            return 0;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static void node_hex_encode(const uint8_t *data, size_t len, char *out)
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < len; ++i) {
        out[i * 2u] = hex[data[i] >> 4];
        out[i * 2u + 1u] = hex[data[i] & 0x0Fu];
    }
    out[len * 2u] = '\0';
}

void node_policy_save(jnet_node *node)
{
    char tmp[512];
    FILE *file;
    size_t i;

    if (node == NULL || node->cfg.blocklist_file[0] == '\0') {
        return;
    }
    if (snprintf(tmp, sizeof(tmp), "%s.tmp", node->cfg.blocklist_file) >=
        (int)sizeof(tmp)) {
        return;
    }
    file = fopen(tmp, "wb");
    if (file == NULL) {
        return;
    }
    fprintf(file, "# jnet policy v1\n");
    for (i = 0; i < node->blocked_count; ++i) {
        char id[65];

        node_hex_encode(node->blocked[i].bytes, JNET_NODE_ID_SIZE, id);
        fprintf(file, "block %s\n", id);
    }
    for (i = 0; i < node->revoked_count; ++i) {
        const node_revocation *rev = &node->revoked[i];
        char id[65];
        char sig[NODE_REV_SIG_LEN * 2u + 1u];
        char source[65];

        node_hex_encode(rev->id.bytes, JNET_NODE_ID_SIZE, id);
        node_hex_encode(rev->sig, NODE_REV_SIG_LEN, sig);
        if (rev->has_source) {
            node_hex_encode(rev->source.bytes, JNET_NODE_ID_SIZE, source);
        } else {
            snprintf(source, sizeof(source), "-");
        }
        fprintf(file, "revoke %s %s %s\n", id, sig, source);
    }
    if (fclose(file) != 0) {
        return;
    }
#ifdef _WIN32
    (void)remove(node->cfg.blocklist_file);
#endif
    (void)rename(tmp, node->cfg.blocklist_file);
}

node_revocation *node_revocation_add(jnet_node *node,
                                            const jnet_node_id *id,
                                            const uint8_t *sig,
                                            const jnet_node_id *source);

jnet_status node_policy_load(jnet_node *node)
{
    FILE *file;
    char line[512];

    if (node == NULL || node->cfg.blocklist_file[0] == '\0') {
        return JNET_OK;
    }
    file = fopen(node->cfg.blocklist_file, "rb");
    if (file == NULL) {
        return JNET_OK;
    }
    while (fgets(line, sizeof(line), file) != NULL) {
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') {
            continue;
        }
        if (strncmp(line, "block ", 6) == 0) {
            char id_text[65];
            jnet_node_id id;

            if (sscanf(line + 6, "%64s", id_text) == 1 &&
                node_hex_decode(id_text, id.bytes, JNET_NODE_ID_SIZE) &&
                node->blocked_count < NODE_MAX_BLOCKED &&
                !jnet_node_id_equal(&id, &node->self)) {
                size_t i;
                int duplicate = 0;

                for (i = 0; i < node->blocked_count; ++i) {
                    if (jnet_node_id_equal(&node->blocked[i], &id)) {
                        duplicate = 1;
                        break;
                    }
                }
                if (!duplicate) {
                    node->blocked[node->blocked_count++] = id;
                }
            }
        } else if (strncmp(line, "revoke ", 7) == 0) {
            char id_text[65];
            char sig_text[129];
            char source_text[65] = "-";
            jnet_node_id id;
            jnet_node_id source;
            uint8_t sig[NODE_REV_SIG_LEN];
            int fields;

            fields = sscanf(line + 7, "%64s %128s %64s", id_text, sig_text,
                            source_text);
            if (fields >= 2 &&
                node_hex_decode(id_text, id.bytes, JNET_NODE_ID_SIZE) &&
                node_hex_decode(sig_text, sig, sizeof(sig))) {
                node_revocation *rev;
                jnet_node_id *source_ptr = NULL;

                if (strcmp(source_text, "-") != 0 &&
                    node_hex_decode(source_text, source.bytes,
                                    JNET_NODE_ID_SIZE)) {
                    source_ptr = &source;
                }
                rev = node_revocation_add(node, &id, sig, source_ptr);
                if (rev != NULL) {
                    rev->pending = 0;
                }
            }
        }
    }
    fclose(file);
    return JNET_OK;
}

node_revocation *node_revocation_add(jnet_node *node,
                                            const jnet_node_id *id,
                                            const uint8_t *sig,
                                            const jnet_node_id *source)
{
    node_revocation *rev;

    rev = node_revocation_find(node, id);
    if (rev != NULL || node->revoked_count >= NODE_MAX_REVOKED) {
        return NULL;
    }
    rev = &node->revoked[node->revoked_count++];
    rev->id = *id;
    rev->pending = 1;
    rev->has_source = source != NULL;
    if (source != NULL) {
        rev->source = *source;
    }
    memcpy(rev->sig, sig, NODE_REV_SIG_LEN);
    return rev;
}

int node_send_revocation_to(jnet_node *node,
                                   const jnet_node_id *dst,
                                   const node_revocation *rev)
{
    uint8_t frame[NODE_REV_HDR + JNET_NODE_ID_SIZE + NODE_REV_SIG_LEN];
    size_t len = node_build_revocation(&rev->id, rev->sig, NODE_REV_SIG_LEN,
                                       frame, sizeof(frame));

    return len != 0 && node_send_raw(node, dst, frame, len) == JNET_OK;
}

int node_broadcast_revocation(jnet_node *node,
                                     const node_revocation *rev,
                                     const jnet_node_id *skip)
{
    size_t i;
    int sent = 0;

    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        const node_link *link = &node->links[i];

        if (!link->used || !link->up || !link->has_peer) {
            continue;
        }
        if (skip != NULL && jnet_node_id_equal(&link->peer, skip)) {
            continue;
        }
        if (node_send_revocation_to(node, &link->peer, rev)) {
            ++sent;
        }
    }
    return sent;
}

int node_handle_revocation(jnet_node *node, const jnet_node_id *src,
                                  const uint8_t *data, size_t len)
{
    const jnet_node_id *id;
    const uint8_t *sig;
    size_t sig_len;
    node_revocation *rev;
    size_t i;

    if (!node_parse_revocation(data, len, &id, &sig, &sig_len)) {
        return 0;
    }
    if (jnet_node_id_equal(id, &node->self) ||
        !node_verify_revocation(node, id, sig, sig_len)) {
        return 1; /* reserved frame: never deliver to the application */
    }
    rev = node_revocation_add(node, id, sig, src);
    if (rev != NULL) {
        for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
            node_link *link = &node->links[i];

            if (link->used && link->has_peer &&
                jnet_node_id_equal(&link->peer, id)) {
                link->blocked = 1;
            }
        }
        node_policy_save(node);
        /* Forwarding is deferred: the deliver callback is not re-entrant. */
    }
    return 1;
}

void node_gossip_tick(jnet_node *node, jnet_time_ms now)
{
    size_t i;
    size_t j;

    for (i = 0; i < node->key_cap; ++i) {
        if (node->keys[i].used && now >= node->keys[i].expires) {
            memset(&node->keys[i], 0, sizeof(node->keys[i]));
        }
    }
    for (i = 0; i < NODE_MAX_KEY_FRAGS; ++i) {
        if (node->key_frags[i].used && now >= node->key_frags[i].expires) {
            memset(&node->key_frags[i], 0, sizeof(node->key_frags[i]));
        }
    }
    if (node->last_key_ms == 0 ||
        (now >= node->last_key_ms &&
         now - node->last_key_ms >= NODE_KEY_BROADCAST_MS)) {
        node->last_key_ms = now;
        node->key_gossip_all = 1;
    }
    for (j = 0; j < JNET_NODE_MAX_LINKS; ++j) {
        node_link *link = &node->links[j];

        if (!link->used || !link->up) {
            continue;
        }
        if (node->key_gossip_all) {
            const jnet_identity *self = node->cfg.identity;

            if (self != NULL) {
                node_send_key(node, &link->peer, self->sig_pk, self->sig_pk_len,
                              self->pq_pk, self->pq_pk_len);
            }
            for (i = 0; i < node->key_cap; ++i) {
                node_key *key = &node->keys[i];

                if (!key->used || jnet_node_id_equal(&key->id, &link->peer)) {
                    continue;
                }
                node_send_key(node, &link->peer, key->sig_pk,
                              key->sig_pk_len, key->pq_pk, key->pq_pk_len);
            }
        } else {
            for (i = 0; i < node->key_cap; ++i) {
                node_key *key = &node->keys[i];

                if (!key->used || !key->pending ||
                    jnet_node_id_equal(&key->id, &link->peer) ||
                    jnet_node_id_equal(&key->source, &link->peer)) {
                    continue;
                }
                node_send_key(node, &link->peer, key->sig_pk,
                              key->sig_pk_len, key->pq_pk, key->pq_pk_len);
            }
        }
    }
    for (i = 0; i < node->key_cap; ++i) {
        node->keys[i].pending = 0;
    }
    node->key_gossip_all = 0;
    for (i = 0; i < node->revoked_count; ++i) {
        node_revocation *rev = &node->revoked[i];

        if (!rev->pending) {
            continue;
        }
        if (node_broadcast_revocation(node, rev,
                                      rev->has_source ? &rev->source
                                                      : NULL) > 0) {
            rev->pending = 0;
        }
    }
}
