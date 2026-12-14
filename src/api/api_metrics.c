#include "api_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int api_metrics(const jnet_api *api, char *body, size_t cap)
{
    size_t used = 0;
    size_t peer_count = jnet_node_peer_stats_count(api->node);
    time_t now = time(NULL);
    long long uptime = now >= api->created ? (long long)(now - api->created) : 0;
    size_t i;

    if (!api_append(body, cap, &used,
                    "# HELP jnet_up 1 when the jnet tool is running.\n"
                    "# TYPE jnet_up gauge\n"
                    "jnet_up{role=\"%s\"} 1\n"
                    "# HELP jnet_uptime_seconds Process uptime in seconds.\n"
                    "# TYPE jnet_uptime_seconds gauge\n"
                    "jnet_uptime_seconds{role=\"%s\"} %lld\n"
                    "# HELP jnet_peers Current transport peers.\n"
                    "# TYPE jnet_peers gauge\n"
                    "jnet_peers{role=\"%s\"} %zu\n"
                    "# HELP jnet_sessions Current E2E sessions.\n"
                    "# TYPE jnet_sessions gauge\n"
                    "jnet_sessions{role=\"%s\"} %zu\n"
                    "# HELP jnet_blocked_peers Local policy blocks.\n"
                    "# TYPE jnet_blocked_peers gauge\n"
                    "jnet_blocked_peers{role=\"%s\"} %zu\n"
                    "# HELP jnet_revoked_peers Received revocation advisories.\n"
                    "# TYPE jnet_revoked_peers gauge\n"
                    "jnet_revoked_peers{role=\"%s\"} %zu\n",
                    api->role, api->role, uptime, api->role,
                    jnet_node_list_peers(api->node, NULL, 0), api->role,
                    jnet_node_session_count(api->node), api->role,
                    jnet_node_blocked_list(api->node, NULL, 0), api->role,
                    jnet_node_revoked_list(api->node, NULL, 0))) {
        return 0;
    }
    {
        jnet_node_nat_stats nat = jnet_node_get_nat_stats(api->node);
        jnet_node_rate_stats rate = jnet_node_get_rate_stats(api->node);

        if (!api_append(body, cap, &used,
                        "# HELP jnet_nat_candidates_received_total Candidate "
                        "records accepted.\n"
                        "# TYPE jnet_nat_candidates_received_total counter\n"
                        "jnet_nat_candidates_received_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_nat_punch_attempts_total Punch probes "
                        "sent.\n"
                        "# TYPE jnet_nat_punch_attempts_total counter\n"
                        "jnet_nat_punch_attempts_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_nat_relay_fallbacks_total RELAY candidate "
                        "fallbacks.\n"
                        "# TYPE jnet_nat_relay_fallbacks_total counter\n"
                        "jnet_nat_relay_fallbacks_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_nat_candidates_seen_total Candidate "
                        "payloads received before rate limiting.\n"
                        "# TYPE jnet_nat_candidates_seen_total counter\n"
                        "jnet_nat_candidates_seen_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_nat_candidates_sent_total Candidate "
                        "payloads sent.\n"
                        "# TYPE jnet_nat_candidates_sent_total counter\n"
                        "jnet_nat_candidates_sent_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_nat_candidates_dropped_total Candidate "
                        "payloads dropped by the soft rate limit.\n"
                        "# TYPE jnet_nat_candidates_dropped_total counter\n"
                        "jnet_nat_candidates_dropped_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_key_records_seen_total Key records "
                        "received before rate limiting.\n"
                        "# TYPE jnet_key_records_seen_total counter\n"
                        "jnet_key_records_seen_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_key_records_dropped_total Key records "
                        "dropped by the soft rate limit.\n"
                        "# TYPE jnet_key_records_dropped_total counter\n"
                        "jnet_key_records_dropped_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_route_lookups_seen_total Lookup frames "
                        "received.\n"
                        "# TYPE jnet_route_lookups_seen_total counter\n"
                        "jnet_route_lookups_seen_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_route_lookups_dropped_total Lookup frames "
                        "dropped by the soft rate limit.\n"
                        "# TYPE jnet_route_lookups_dropped_total counter\n"
                        "jnet_route_lookups_dropped_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_route_announces_seen_total Announce frames "
                        "received.\n"
                        "# TYPE jnet_route_announces_seen_total counter\n"
                        "jnet_route_announces_seen_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_route_announces_dropped_total Announce "
                        "frames dropped by the soft rate limit.\n"
                        "# TYPE jnet_route_announces_dropped_total counter\n"
                        "jnet_route_announces_dropped_total{role=\"%s\"} %llu\n",
                        api->role,
                        (unsigned long long)nat.candidates_received, api->role,
                        (unsigned long long)nat.punch_attempts, api->role,
                        (unsigned long long)nat.relay_fallbacks, api->role,
                        (unsigned long long)nat.candidates_seen, api->role,
                        (unsigned long long)nat.candidates_sent, api->role,
                        (unsigned long long)nat.candidates_dropped,
                        api->role, (unsigned long long)rate.keys_seen,
                        api->role, (unsigned long long)rate.keys_dropped,
                        api->role, (unsigned long long)rate.lookups_seen,
                        api->role, (unsigned long long)rate.lookups_dropped,
                        api->role, (unsigned long long)rate.announces_seen,
                        api->role, (unsigned long long)rate.announces_dropped)) {
            return 0;
        }
    }
    if (!api_append(body, cap, &used,
                    "# HELP jnet_peer_up Peer link state.\n"
                    "# TYPE jnet_peer_up gauge\n"
                    "# HELP jnet_peer_session_established E2E session state.\n"
                    "# TYPE jnet_peer_session_established gauge\n"
                    "# HELP jnet_peer_bytes_sent_total Payload bytes accepted "
                    "by the link.\n"
                    "# TYPE jnet_peer_bytes_sent_total counter\n"
                    "# HELP jnet_peer_bytes_received_total Payload bytes "
                    "delivered by the link.\n"
                    "# TYPE jnet_peer_bytes_received_total counter\n"
                    "# HELP jnet_peer_rtt_milliseconds Peer RTT EWMA.\n"
                    "# TYPE jnet_peer_rtt_milliseconds gauge\n"
                    "# HELP jnet_transport_datagrams_sent_total Datagrams or "
                    "link messages sent.\n"
                    "# TYPE jnet_transport_datagrams_sent_total counter\n"
                    "# HELP jnet_transport_datagrams_received_total Datagrams "
                    "or link messages received.\n"
                    "# TYPE jnet_transport_datagrams_received_total counter\n"
                    "# HELP jnet_transport_retransmits_total Transport "
                    "retransmits.\n"
                    "# TYPE jnet_transport_retransmits_total counter\n"
                    "# HELP jnet_transport_duplicates_total Duplicate transport "
                    "messages.\n"
                    "# TYPE jnet_transport_duplicates_total counter\n"
                    "# HELP jnet_transport_dropped_total Dropped transport "
                    "messages.\n"
                    "# TYPE jnet_transport_dropped_total counter\n")) {
        return 0;
    }
    for (i = 0; i < peer_count; ++i) {
        jnet_node_peer_stats st;
        char id[65];
        char ipv6[64] = "";
        int session;

        if (jnet_node_peer_stats_get(api->node, i, &st) != JNET_OK) {
            continue;
        }
        api_id_hex(&st.id, id);
        api_id_ipv6(&st.id, ipv6);
        session = jnet_node_session_is_established(api->node, &st.id);
        if (!api_append(body, cap, &used,
                        "jnet_peer_up{peer=\"%s\",ipv6=\"%s\",link=\"%u\"} %d\n"
                        "jnet_peer_session_established{peer=\"%s\",ipv6=\"%s\"} %d\n"
                        "jnet_peer_bytes_sent_total{peer=\"%s\",ipv6=\"%s\"} %llu\n"
                        "jnet_peer_bytes_received_total{peer=\"%s\",ipv6=\"%s\"} %llu\n"
                        "jnet_peer_rtt_milliseconds{peer=\"%s\",ipv6=\"%s\"} %u\n",
                        id, ipv6, (unsigned)st.link, st.up ? 1 : 0,
                        id, ipv6, session ? 1 : 0,
                        id, ipv6, (unsigned long long)st.bytes_sent,
                        id, ipv6, (unsigned long long)st.bytes_received,
                        id, ipv6, (unsigned)st.rtt_ms)) {
            return 0;
        }
        if (!api_append(body, cap, &used,
                        "jnet_transport_datagrams_sent_total{peer=\"%s\","
                        "transport=\"%s\"} %llu\n"
                        "jnet_transport_datagrams_received_total{peer=\"%s\","
                        "transport=\"%s\"} %llu\n"
                        "jnet_transport_retransmits_total{peer=\"%s\","
                        "transport=\"%s\"} %llu\n"
                        "jnet_transport_duplicates_total{peer=\"%s\","
                        "transport=\"%s\"} %llu\n"
                        "jnet_transport_dropped_total{peer=\"%s\","
                        "transport=\"%s\"} %llu\n",
                        id, api_transport_name(st.transport),
                        (unsigned long long)st.transport_stats.datagrams_sent,
                        id, api_transport_name(st.transport),
                        (unsigned long long)
                            st.transport_stats.datagrams_received,
                        id, api_transport_name(st.transport),
                        (unsigned long long)st.transport_stats.retransmits,
                        id, api_transport_name(st.transport),
                        (unsigned long long)st.transport_stats.duplicates,
                        id, api_transport_name(st.transport),
                        (unsigned long long)st.transport_stats.dropped)) {
            return 0;
        }
    }
    if (!api_append(body, cap, &used,
                    "# HELP jnet_route_events_total Route diagnostics.\n"
                    "# TYPE jnet_route_events_total counter\n")) {
        return 0;
    }
    {
        int stat;

        for (stat = 1; stat <= (int)JNET_ROUTE_STAT_SIGNED_INFO_BAD;
             ++stat) {
            uint64_t value =
                jnet_node_route_stat(api->node, (jnet_route_stat)stat);

            if (value == 0) {
                continue;
            }
            if (!api_append(body, cap, &used,
                            "jnet_route_events_total{role=\"%s\",event=\"%s\"} %llu\n",
                            api->role,
                            api_route_stat_name((jnet_route_stat)stat),
                            (unsigned long long)value)) {
                return 0;
            }
        }
    }
    {
        size_t count = jnet_node_stream_list(api->node, NULL, 0);
        jnet_node_stream_info *streams = NULL;
        uint64_t retransmits = 0;
        uint64_t sacked = 0;

        if (count != 0) {
            streams = (jnet_node_stream_info *)calloc(
                count, sizeof(*streams));
            if (streams != NULL) {
                size_t written = jnet_node_stream_list(api->node, streams,
                                                       count);
                size_t j;

                for (j = 0; j < written; ++j) {
                    retransmits += streams[j].stats.retransmits;
                    sacked += streams[j].stats.sacked_segments;
                }
                free(streams);
            }
        }
        if (!api_append(body, cap, &used,
                        "# HELP jnet_streams Current stream count.\n"
                        "# TYPE jnet_streams gauge\n"
                        "jnet_streams{role=\"%s\"} %zu\n"
                        "# HELP jnet_stream_retransmits_total Stream retransmits.\n"
                        "# TYPE jnet_stream_retransmits_total counter\n"
                        "jnet_stream_retransmits_total{role=\"%s\"} %llu\n"
                        "# HELP jnet_stream_sacked_segments_total SACKed stream segments.\n"
                        "# TYPE jnet_stream_sacked_segments_total counter\n"
                        "jnet_stream_sacked_segments_total{role=\"%s\"} %llu\n",
                        api->role, count, api->role,
                        (unsigned long long)retransmits, api->role,
                        (unsigned long long)sacked)) {
            return 0;
        }
    }
    return 1;
}

int api_dashboard(char *body, size_t cap)
{
    static const char html[] =
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<title>jnet Access</title><style>"
        "body{font-family:system-ui,sans-serif;max-width:980px;margin:2rem auto;"
        "padding:0 1rem;color:#222}table{border-collapse:collapse;width:100%}"
        "td,th{border-bottom:1px solid #ddd;padding:.35rem;text-align:left}"
        "code{font-size:.85em}input{padding:.35rem;margin:.2rem}"
        "button{padding:.35rem .7rem;margin:.2rem}</style></head><body>"
        "<h1>jnet Access</h1><div id='status'>loading...</div>"
        "<p>API token <input id='token' type='password' size='24'>"
        "<button onclick='saveToken()'>Save</button></p>"
        "<table><thead><tr><th>peer</th><th>link</th><th>up</th><th>rtt</th>"
        "<th>sent</th><th>received</th><th>session</th></tr></thead>"
        "<tbody id='peers'></tbody></table>"
        "<h2>Add peer</h2><input id='host' placeholder='host'>"
        "<input id='port' placeholder='port' size='6'>"
        "<button onclick='addPeer()'>Add</button>"
        "<h2>Close session</h2><input id='peer' placeholder='peer id'>"
        "<button onclick='closeSession()'>Close</button>"
        "<pre id='error' style='color:#b00'></pre><script>"
        "const q=id=>document.getElementById(id);"
        "function tok(){return localStorage.getItem('jnet-token')||''}"
        "function saveToken(){localStorage.setItem('jnet-token',q('token').value);"
        "refresh()}"
        "async function api(path,opt){opt=opt||{};const h=opt.headers||{};"
        "h['Authorization']='Bearer '+tok();if(opt.body)h['Content-Type']="
        "'application/json';opt.headers=h;const r=await fetch(path,opt);"
        "const t=await r.text();if(!r.ok)throw new Error(t);return JSON.parse(t)}"
        "function fmt(n){return n>=1e6?(n/1e6).toFixed(1)+'M':n>=1e3?"
        "(n/1e3).toFixed(1)+'k':String(n)}"
        "async function refresh(){try{const s=await api('/v1/status');"
        "q('status').innerHTML='node <code>'+s.node_id+'</code> | peers '+"
        "s.peers+' | sessions '+s.sessions+' | up '+s.uptime_s+'s';"
        "const p=await api('/v1/peers');q('peers').innerHTML=p.peers.map(x=>"
        "'<tr><td><code>'+x.id.slice(0,12)+'...</code></td><td>'+x.link+'</td>"
        "<td>'+(x.up?'yes':'no')+'</td><td>'+x.rtt_ms+' ms</td><td>'+"
        "fmt(x.bytes_sent)+'</td><td>'+fmt(x.bytes_received)+'</td><td>'+"
        "(x.session?'yes':'no')+'</td></tr>').join('');q('error').textContent=''}"
        "catch(e){q('error').textContent=String(e)}}"
        "async function addPeer(){try{const r=await api('/v1/peers',{method:'POST',"
        "body:JSON.stringify({host:q('host').value,port:Number(q('port').value)})});"
        "q('error').textContent=JSON.stringify(r);refresh()}catch(e){"
        "q('error').textContent=String(e)}}"
        "async function closeSession(){try{await api('/v1/sessions/close',"
        "{method:'POST',body:JSON.stringify({peer:q('peer').value})});refresh()}"
        "catch(e){q('error').textContent=String(e)}}"
        "q('token').value=tok();setInterval(refresh,2000);refresh();"
        "</script></body></html>";
    int n = snprintf(body, cap, "%s", html);

    return n > 0 && (size_t)n < cap;
}
