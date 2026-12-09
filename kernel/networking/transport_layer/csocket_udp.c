#include "csocket_udp.h"
#include "exceptions/irq.h"
#include "data/struct/ring_buffer.h"
#include "networking/transport_layer/socket_bind.h"
#include "networking/transport_layer/udp.h"
#include "networking/internet_layer/ipv4_utils.h"
#include "networking/internet_layer/ipv6_utils.h"
#include "networking/transport_layer/trans_utils.h"
#include "networking/network.h"
#include "networking/firewall.h"
#include "networking/interface_manager.h"
#include "networking/net_logger/net_logger.h"
#include "syscalls/syscalls.h"
#include "std/memory.h"
#include "alloc/allocate.h"

#define UDP_DEFAULT_RING_CAP 64
#define UDP_REPLY_WINDOW_MS 60000
#define UDP_RECENT_TX_COUNT 32
#define UDP_MAX_RING_CAP 1024

typedef struct udp_rx_entry {
    netpkt_t* pkt;
    net_l4_endpoint src;
    uint32_t generation;
    l3_id_t l3_id;
} udp_rx_entry_t;

typedef struct udp_recent_tx {
    net_l4_endpoint remote;
    uint32_t sent_at_ms;
    l3_id_t l3_id;
    uint32_t l3_generation;
    bool match_any_source;
} udp_recent_tx_t;

typedef struct udp_mcast_entry {
    net_l4_endpoint group;
    uint32_t ifmask;
} udp_mcast_entry_t;

typedef struct udp_socket {
    ksocket_t* ownerSocket;
    SocketOptions options;
    SockBindSpec bind_spec;
    uint32_t bind_generation;
    SockBindSpec last_rx_spec;
    uint32_t last_rx_generation;
    net_l4_endpoint remote_ep;
    CRingBuffer rx;
    udp_recent_tx_t recent_tx[UDP_RECENT_TX_COUNT];
    udp_mcast_entry_t* mcast;
    socket_bind_token_t bind_token;
    uint32_t rx_bytes;
    uint16_t local_port;
    uint8_t recent_tx_next;
    uint8_t mcast_count;
    bool connected;
    bool closed;
} udp_socket_t;

static void udp_record_recent_tx(udp_socket_t* s, const net_l4_endpoint* remote, bool match_any_source, l3_id_t l3_id, uint32_t generation) {
    if (!s || !remote || !l3_id || !generation) return;
    uint32_t now_ms = (uint32_t)get_time();
    irq_flags_t irq = irq_save_disable();
    if (s->closed){
        irq_restore(irq);
        return;
    }
    uint8_t newest = (s->recent_tx_next + UDP_RECENT_TX_COUNT - 1) % UDP_RECENT_TX_COUNT;
    uint8_t index = s->recent_tx_next;
    for (uint32_t i = 0; i < UDP_RECENT_TX_COUNT; i++) { 
        index = (index + UDP_RECENT_TX_COUNT - 1) % UDP_RECENT_TX_COUNT;
        udp_recent_tx_t* tx = &s->recent_tx[index];
        if (!tx->l3_id) break;
        if (tx->l3_id != l3_id || tx->l3_generation != generation || tx->match_any_source != match_any_source || !net_ep_equal(&tx->remote, remote)) continue;
        if (index == newest) {
            tx->sent_at_ms = now_ms;
            irq_restore(irq);
            return;
        }
        udp_recent_tx_t entry = *tx;
        while (index != newest) {
            uint8_t next = (index + 1) % UDP_RECENT_TX_COUNT;
            s->recent_tx[index] = s->recent_tx[next];
            index = next;
        }
        entry.sent_at_ms = now_ms;
        s->recent_tx[newest] = entry;
        irq_restore(irq);
        return;
    }
    index = s->recent_tx_next;
    s->recent_tx_next = (index + 1) % UDP_RECENT_TX_COUNT;
    s->recent_tx[index] = (udp_recent_tx_t) {.remote = *remote, .sent_at_ms = now_ms, .l3_id = l3_id, .l3_generation = generation, .match_any_source = match_any_source};
    irq_restore(irq);
}

bool udp_icmp_validate(l3_id_t l3_id, ip_version_t ver, const void* local_ip, const void* remote_ip, uint16_t local_port, uint16_t remote_port, uint8_t type, uint8_t code) {
    if (!l3_id || !local_ip || !remote_ip || !local_port || !remote_port) return false;
    uint8_t ifindex = 0;
    uint32_t generation = 0;
    if (ver == IP_VER4) {
        l3_ipv4_interface_t* l3 = l3_v4(l3_id);
        if (!ipv4_l3_is_ready(l3)) return false;
        ifindex = l3->l2->ifindex;
        generation = l3->generation;
    } else if (ver == IP_VER6) {
        l3_ipv6_interface_t* l3 = l3_v6(l3_id);
        if (!ipv6_l3_is_ready(l3)) return false;
        ifindex = l3->l2->ifindex;
        generation = l3->generation;
    } else return false;
    if (!generation) return false;

    net_l4_endpoint remote;
    make_ep(remote_ip, remote_port, ver, &remote);
    uint32_t now_ms = get_time();
    socket_bind_iter_t iter = {};
    ksocket_t* socket;
    while ((socket = socket_bind_udp_next_fanout(ver, l3_id, ifindex, local_ip, local_port, true, &iter))) {
        udp_socket_t *s = (udp_socket_t*)socket_core_impl(socket);
        bool valid = false;
        irq_flags_t irq = irq_save_disable();
        if (s && !s->closed && s->local_port == local_port) {
            uint8_t index = s->recent_tx_next;
            for (uint32_t i = 0; i < UDP_RECENT_TX_COUNT; i++) {
                index = (index + UDP_RECENT_TX_COUNT - 1) % UDP_RECENT_TX_COUNT;
                const udp_recent_tx_t* tx = &s->recent_tx[index];
                if (!tx->l3_id) break;
                if (tx->match_any_source || tx->l3_id != l3_id || tx->l3_generation != generation) continue;
                if (!net_ep_equal(&tx->remote, &remote)) continue;
                if ((uint32_t)(now_ms - tx->sent_at_ms) > UDP_REPLY_WINDOW_MS) continue;
                uint32_t detail = ((uint32_t)ver << 16) | ((uint32_t)type << 8) | code;
                int32_t pending = 0;
                if (ver == IP_VER4) {
                    if (type == 3) {
                        if (code == 3) pending = SOCK_ERR_CONN_REFUSED;
                        else if (code == 2) pending = SOCK_ERR_PROTO;
                        else if (code == 9 || code == 10 || code == 13 || code == 14 || code == 15) pending = SOCK_ERR_PERM;
                        else if (code <= 12 && code != 4) pending = SOCK_ERR_NO_ROUTE;
                    } else if (type == 11 && code <= 1) pending = SOCK_ERR_TIME_EXCEEDED;
                    else if (type == 12 && code <= 2) pending = SOCK_ERR_PROTO;
                } else if (ver == IP_VER6) {
                    if (type == 1) {
                        if (code == 4) pending = SOCK_ERR_CONN_REFUSED;
                        else if (code == 1 || code == 5 || code == 6) pending = SOCK_ERR_PERM;
                        else if (code == 0 || code == 2 || code == 3 || code == 7 || code == 9) pending = SOCK_ERR_NO_ROUTE;
                        else if (code == 8) pending = SOCK_ERR_PROTO;
                    } else if (type == 3 && code <= 1) pending = SOCK_ERR_TIME_EXCEEDED;
                    else if (type == 4 && code <= 10) pending = SOCK_ERR_PROTO;
                }
                socket_core_note_icmp_error(s->ownerSocket, detail, pending);
                valid = true;
                break;
            }
        }
        irq_restore(irq);
        socket_core_put(socket);
        if (valid) return true;
    }
    return false;
}

static bool udp_socket_mcast_match(udp_socket_t* s, ip_version_t ver, const void* dst_ip_addr, uint8_t ifindex) {
    if (!s || !dst_ip_addr || !ifindex || ifindex > MAX_L2_INTERFACES || (ver != IP_VER4 && ver != IP_VER6)) return false;

    uint32_t bit = 1u << (ifindex - 1);
    uint8_t bytes = ver == IP_VER4 ? 4 : 16;
    for (uint32_t i = 0; i < s->mcast_count; i++) {
        const udp_mcast_entry_t* entry = &s->mcast[i];
        if ((entry->ifmask & bit) && entry->group.ver == ver && memcmp(entry->group.ip, dst_ip_addr, bytes) == 0) return true;
    }

    return false;
}

static void udp_mcast_leave(udp_mcast_entry_t* entry, uint32_t mask) {
    mask &= entry->ifmask;
    if (!mask) return;
    uint32_t v4 = entry->group.ver == IP_VER4 ? be32(rd_be32(entry->group.ip)) : 0;
    uint32_t remaining = mask;
    while (remaining) {
        uint8_t ifindex = __builtin_ctz(remaining)+1;
        if (entry->group.ver == IP_VER4) l2_ipv4_mcast_leave(ifindex, v4);
        else l2_ipv6_mcast_leave(ifindex, entry->group.ip);
        remaining &= remaining - 1;
    }
    entry->ifmask &= ~mask;
}

static bool udp_mcast_target(const SockBindSpec* spec, const net_l4_endpoint* group, const l2_interface_t* l2) {
    if (group->ver == IP_VER4) {
        for (uint8_t slot = 0; slot < MAX_IPV4_PER_INTERFACE; slot++) {
            l3_ipv4_interface_t* v4 = l2->l3_v4[slot];
            if (v4 && v4->mode != IPV4_CFG_DISABLED && socket_bind_match_score(spec, IP_VER4, v4->l3_id, l2->ifindex, &v4->ip)) return true;
        }
    } else {
        bool linkscope = ipv6_is_linkscope_mcast(group->ip);
        for (uint8_t slot = 0; slot < MAX_IPV6_PER_INTERFACE; slot++) {
            l3_ipv6_interface_t* v6 = l2->l3_v6[slot];
            if (!v6 || v6->cfg == IPV6_CFG_DISABLE || (linkscope && !ipv6_is_linklocal(v6->ip))) continue;
            if (v6->dad_state != IPV6_DAD_OK || ipv6_is_unspecified(v6->ip) || ipv6_is_placeholder_gua(v6->ip)) continue;
            if (socket_bind_match_score(spec, IP_VER6, v6->l3_id, l2->ifindex, v6->ip)) return true;
        }
    }
    return false;
}

static bool udp_mcast_join(udp_mcast_entry_t* entry, uint32_t targets) {
    uint32_t v4 = entry->group.ver == IP_VER4 ? be32(rd_be32(entry->group.ip)) : 0;
    uint32_t before = entry->ifmask;
    targets &= ~before;
    while (targets) {
        uint8_t slot = __builtin_ctz(targets);
        uint32_t bit = 1u << slot;
        uint8_t ifindex = slot + 1;
        bool ok = entry->group.ver == IP_VER4 ? l2_ipv4_mcast_join(ifindex, v4) : l2_ipv6_mcast_join(ifindex, entry->group.ip);
        if (!ok) {
            udp_mcast_leave(entry, entry->ifmask & ~before);
            return false;
        }
        entry->ifmask |= bit;
        targets &= targets - 1;
    }
    return true;
}

static int32_t udp_socket_apply_mcast_group(const SockBindSpec* spec, udp_mcast_entry_t* entry) {
    if (spec->kind == BIND_IP) return SOCK_ERR_UNSUP;
    if ((spec->kind == BIND_ANY4 && entry->group.ver != IP_VER4) || (spec->kind == BIND_ANY6 && entry->group.ver != IP_VER6) || (spec->ver && spec->ver != entry->group.ver)) return SOCK_ERR_INVAL;
    if (spec->kind == BIND_L3 && entry->group.ver == IP_VER6 && ipv6_is_linkscope_mcast(entry->group.ip)) {
        l3_ipv6_interface_t* v6 = l3_v6(spec->l3_id);
        if (!v6 || !ipv6_is_linklocal(v6->ip)) return SOCK_ERR_INVAL;
    }

    uint32_t targets = 0;
    for (uint8_t ifindex = 1; ifindex <= MAX_L2_INTERFACES; ifindex++) {
        l2_interface_t* l2 = l2_interface_find_by_index(ifindex);
        if (l2 && udp_mcast_target(spec, &entry->group, l2)) targets |= 1u << (ifindex - 1);
    }
    if (!udp_mcast_join(entry, targets)) return SOCK_ERR_SYS;
    return SOCK_OK;
}

static int32_t udp_socket_join_mcast_groups(udp_socket_t* s, const SockBindSpec* spec) {
    for (uint32_t i = 0; i < s->mcast_count; i++) {
        int32_t rc = udp_socket_apply_mcast_group(spec, &s->mcast[i]);
        if (rc == SOCK_OK) continue;

        for (uint32_t j = 0; j < i; j++) udp_mcast_leave(&s->mcast[j], s->mcast[j].ifmask);
        return rc;
    }

    return SOCK_OK;
}

static int32_t udp_socket_bind_l3(udp_socket_t* s, l3_id_t l3_id, ip_version_t ver, const l2_interface_t* l2, const void* ip) {
    if (!s || !s->ownerSocket || !l3_id) return SOCK_ERR_INVAL;
    int32_t rc = SOCK_OK;
    if (s->closed) rc = SOCK_ERR_STATE;
    else if (!l2_interface_is_operational(l2) || !ip) rc = SOCK_ERR_NO_ROUTE;
    else if (s->local_port) {
        if (!socket_bind_match_score(&s->bind_spec, ver, l3_id, l2->ifindex, ip)) rc = SOCK_ERR_NO_ROUTE;
    } else {
        SockBindSpec spec = {.kind=ver == IP_VER4 ? BIND_ANY4 : BIND_ANY6};
        if (s->connected) {
            spec.kind = BIND_L3;
            spec.l3_id = l3_id;
        }
        socket_bind_token_t token = 0;
        int32_t port = socket_bind_alloc_ephemeral(s->ownerSocket, PROTO_UDP, &spec, s->options.flags & (SOCK_OPT_REUSEADDR | SOCK_OPT_REUSEPORT), &token);
        if (port < 0) rc = SOCK_ERR_NO_PORT;
        else {
            rc = udp_socket_join_mcast_groups(s, &spec);
            if (rc != SOCK_OK) socket_bind_remove(token);
            else {
                if (s->connected) socket_bind_udp_set_remote(token, &s->remote_ep);
            
                s->local_port = (uint16_t)port;
                s->bind_token = token;
                s->bind_spec = spec;
                s->bind_generation = 0;
            }
        }
    }

    return rc;
}

uint32_t socket_udp_input(ksocket_t* socket, ip_version_t ipver, l3_id_t l3_id, const void* src_ip_addr, const void* dst_ip_addr, netpkt_t* pkt, uint16_t src_port, uint16_t dst_port) {
    if (!socket || !pkt || !src_ip_addr || !dst_ip_addr) return 0;
    if (ipver != IP_VER4 && ipver != IP_VER6) return 0;

    udp_socket_t* s = (udp_socket_t*)socket_core_impl(socket);
    if (!s) return 0;

    uint32_t pkt_len = netpkt_len(pkt);
    uint32_t limit = UINT32_MAX;
    if ((s->options.flags & SOCK_OPT_BUF_SIZE) && s->options.buf_size) limit = s->options.buf_size;

    bool multicast = ipver == IP_VER4 ? ipv4_is_multicast(be32(rd_be32(dst_ip_addr))) : ipv6_is_multicast(dst_ip_addr);

    udp_rx_entry_t entry = {0};
    entry.pkt = pkt;
    make_ep(src_ip_addr, src_port, ipver, &entry.src);
    entry.l3_id = l3_id;

    irq_flags_t irq = irq_save_disable();
    if (s->closed || s->local_port != dst_port) {
        irq_restore(irq);
        return 0;
    }
    l2_interface_t* rx_l2 = NULL;
    if (ipver == IP_VER4) {
        l3_ipv4_interface_t* v4 = l3_v4(l3_id);
        if (v4) {
            rx_l2 = v4->l2;
            entry.generation = v4->generation;
        }
    } else {
        l3_ipv6_interface_t* v6 = l3_v6(l3_id);
        if (v6) {
            rx_l2 = v6->l2;
            entry.generation = v6->generation;
        }
    }
    if (!rx_l2 || !entry.generation) {
        irq_restore(irq);
        return 0;
    }
    uint8_t rx_ifindex = rx_l2->ifindex;
    if (multicast && !udp_socket_mcast_match(s, ipver, dst_ip_addr, rx_ifindex)) {
        irq_restore(irq);
        return 0;
    }
    if (s->connected && !net_ep_equal(&s->remote_ep, &entry.src)) {
        irq_restore(irq);
        return 0;
    }
    bool recent_tx_match = false;
    uint32_t recent_tx_time_ms = 0;
    uint8_t index = s->recent_tx_next;
    for (uint32_t i = 0; i < UDP_RECENT_TX_COUNT; i++) {
        index = (index + UDP_RECENT_TX_COUNT - 1) % UDP_RECENT_TX_COUNT;
        udp_recent_tx_t* tx = &s->recent_tx[index];
        if (!tx->l3_id) break;
        if (tx->l3_id != l3_id || tx->l3_generation != entry.generation) continue;
        if (!tx->remote.port || tx->remote.ver != ipver || tx->remote.port != src_port) continue;
        if (tx->match_any_source || net_ep_equal(&tx->remote, &entry.src)) {
            recent_tx_match = true;
            recent_tx_time_ms = tx->sent_at_ms;
            break;
        }
    }
    irq_restore(irq);

    bool related = recent_tx_match && (uint32_t)get_time() - recent_tx_time_ms <= UDP_REPLY_WINDOW_MS;
    if (!firewall_allows(PROTO_UDP, NET_CTRL_FIREWALL_IN, &entry.src, dst_port, related)) return 0;

    if (!s->rx.buffer) {
        uint32_t usable = UDP_DEFAULT_RING_CAP;
        if ((s->options.flags & SOCK_OPT_BUF_SIZE) && s->options.buf_size) {
            usable = s->options.buf_size / MAX_PACKET_SIZE;
            if (usable < 4) usable = 4;
            if (usable > UDP_MAX_RING_CAP) usable = UDP_MAX_RING_CAP;
        }

        udp_rx_entry_t* ring = (udp_rx_entry_t*)zalloc(sizeof(udp_rx_entry_t) * usable);
        if (!ring) return 0;
        irq_flags_t irq = irq_save_disable();
        if (!s->closed && !s->rx.buffer) {
            cring_init(&s->rx, ring, usable, sizeof(udp_rx_entry_t));
            ring = NULL;
        }
        irq_restore(irq);
        if (ring) release(ring);
    }

    irq = irq_save_disable();
    if (s->closed || s->local_port != dst_port || !s->rx.buffer || l3_generation(l3_id) != entry.generation) {
        irq_restore(irq);
        return 0;
    }

    if (multicast && !udp_socket_mcast_match(s, ipver, dst_ip_addr, rx_ifindex)) {
        irq_restore(irq);
        return 0;
    }

    if (s->connected && !net_ep_equal(&s->remote_ep, &entry.src)) {
        irq_restore(irq);
        return 0;
    }

    if (pkt_len > limit || s->rx_bytes > limit - pkt_len) {
        socket->statistics.bytes_dropped += pkt_len;
        irq_restore(irq);
        return 0;
    }

    udp_rx_entry_t* slot = (udp_rx_entry_t*)cring_push_slot(&s->rx);
    if (!slot) {
        socket->statistics.bytes_dropped += pkt_len;
        irq_restore(irq);
        return 0;
    }

    netpkt_ref(pkt);
    *slot = entry;
    s->rx_bytes += pkt_len;
    socket->statistics.received_packets++;
    irq_restore(irq);
    return pkt_len;
}

socket_impl_t udp_socket_create(ksocket_t* owner, const SocketOptions* extra) {
    if (!owner) return NULL;

    SockOptFlags supported = SOCKET_UDP_SUPPORTED_OPTIONS;
    if (extra) {
        if (extra->flags & ~(supported & ~SOCK_OPT_MCAST_LEAVE)) return NULL;
        if ((extra->flags & SOCK_OPT_DEBUG) && extra->debug_level > SOCK_DBG_ALL) return NULL;
        if ((extra->flags & SOCK_OPT_BUF_SIZE) && !extra->buf_size) return NULL;
    }

    udp_socket_t* s = (udp_socket_t*)zalloc(sizeof(*s));
    if (!s) return NULL;
    s->ownerSocket = owner;
    s->remote_ep.ver = IP_VER4;
    s->bind_spec.kind = BIND_ANY;
    s->last_rx_spec.kind = BIND_ANY;
    if (extra) s->options = *extra;
    s->options.multicast_loop = s->options.multicast_loop != 0;
    if (s->options.debug_level == SOCK_DBG_OFF) s->options.flags &= ~SOCK_OPT_DEBUG;
    s->options.flags &= ~(SOCK_OPT_MCAST_JOIN | SOCK_OPT_MCAST_LEAVE);
    s->options.mcast_count = 0;
    s->options.mcast_groups = NULL;

    if (extra && extra->mcast_count) {
        if (!extra->mcast_groups || socket_setopt_udp(s, SOCK_OPT_MCAST_JOIN, extra->mcast_groups, sizeof(net_l4_endpoint) * extra->mcast_count) != SOCK_OK) {
            socket_destroy_udp(s);
            return NULL;
        }
    }

    return s;
}

int32_t socket_bind_udp(socket_impl_t sh, const SockBindSpec* spec_in, uint16_t port) {
    udp_socket_t* s = (udp_socket_t*)sh;
    if (!s || !spec_in) return SOCK_ERR_INVAL;
    irq_flags_t irq = irq_save_disable();

    netlog_socket_event_t ev = {0};
    ev.comp = NETLOG_COMP_UDP;
    ev.action = NETLOG_ACT_BIND;
    ev.pid = socket_core_pid(s->ownerSocket);
    ev.u0 = port;
    ev.bind_spec = *spec_in;
    netlog_socket_event(&s->options, &ev);

    int32_t rc = SOCK_OK;
    if (s->closed) rc = SOCK_ERR_STATE;
    else if (s->local_port) rc = SOCK_ERR_BOUND;
    else if (!s->ownerSocket) rc = SOCK_ERR_SYS;
    else {
        SockBindSpec spec = *spec_in;
        if (!socket_bind_prepare_spec(&spec, PROTO_UDP, s->options.flags)) rc = SOCK_ERR_INVAL;
        else {
            int32_t bind_port = port;
            socket_bind_token_t token = 0;
            if (!bind_port) {
                bind_port = socket_bind_alloc_ephemeral(s->ownerSocket, PROTO_UDP, &spec, s->options.flags & (SOCK_OPT_REUSEADDR | SOCK_OPT_REUSEPORT | SOCK_OPT_BIND_NO_CARRIER), &token);
                if (bind_port < 0) rc = SOCK_ERR_NO_PORT;
            } else if (!socket_bind_insert(s->ownerSocket, PROTO_UDP, &spec, port, s->options.flags & (SOCK_OPT_REUSEADDR | SOCK_OPT_REUSEPORT | SOCK_OPT_BIND_NO_CARRIER), true, &token)) rc = SOCK_ERR_BOUND;

            if (rc == SOCK_OK) {
                rc = udp_socket_join_mcast_groups(s, &spec);
                if (rc != SOCK_OK) socket_bind_remove(token);
                else {
                    if (s->connected) socket_bind_udp_set_remote(token, &s->remote_ep);
                    s->bind_spec = spec;
                    s->bind_token = token;
                    l2_interface_t *bound = spec.kind == BIND_L2 ? l2_interface_find_by_index(spec.ifindex) : NULL;
                    s->bind_generation = bound ? bound->generation : 0;
                    s->local_port = (uint16_t)bind_port;
                }
            }
        }
    }

    irq_restore(irq);
    return rc;
}

int32_t socket_connect_udp(socket_impl_t sh, const net_l4_endpoint* dst) {
    udp_socket_t* s = (udp_socket_t*)sh;
    if (!s) return SOCK_ERR_INVAL;

    netlog_socket_event_t ev = {0};
    ev.comp = NETLOG_COMP_UDP;
    ev.action = NETLOG_ACT_CONNECT;
    ev.pid = socket_core_pid(s->ownerSocket);
    if (dst) ev.dst_ep = *dst;
    netlog_socket_event(&s->options, &ev);

    if (s->closed) return SOCK_ERR_STATE;
    if (!dst || !dst->port) return SOCK_ERR_INVAL;
    if (dst->ver != IP_VER4 && dst->ver != IP_VER6) return SOCK_ERR_INVAL;

    if (dst->ver == IP_VER4) {
        uint32_t dip = be32(rd_be32(dst->ip));
        ipv4_tx_plan_t plan;
        if (!socket_bind_build_ipv4_tx_plan(&s->bind_spec, s->local_port != 0, dip, &plan)) return SOCK_ERR_NO_ROUTE;
        if ((s->options.flags & SOCK_OPT_DONTROUTE) && !ipv4_tx_plan_onlink(&plan, dip)) return SOCK_ERR_NO_ROUTE;
    } else {
        ipv6_tx_plan_t plan;
        if (!socket_bind_build_ipv6_tx_plan(&s->bind_spec, s->local_port != 0, dst->ip, &plan)) return SOCK_ERR_NO_ROUTE;
        if ((s->options.flags & SOCK_OPT_DONTROUTE) && !ipv6_tx_plan_onlink(&plan, dst->ip)) return SOCK_ERR_NO_ROUTE;
    }

    irq_flags_t irq = irq_save_disable();
    if (s->closed) {
        irq_restore(irq);
        return SOCK_ERR_STATE;
    }
    if (s->bind_token) socket_bind_udp_set_remote(s->bind_token, dst);
    s->remote_ep = *dst;
    s->connected = true;
    irq_restore(irq);
    return SOCK_OK;
}

int64_t socket_sendto_udp(socket_impl_t sh, const net_l4_endpoint* dst, const void* buf, uint64_t len) {
    udp_socket_t* s = (udp_socket_t*)sh;
    if (!s || (!buf && len)) return SOCK_ERR_INVAL;
    if (s->closed) return SOCK_ERR_STATE;

    netlog_socket_event_t ev = {0};
    ev.comp = NETLOG_COMP_UDP;
    ev.action = NETLOG_ACT_SENDTO;
    ev.pid = socket_core_pid(s->ownerSocket);
    ev.u1 = (uint32_t)len;
    if (dst) {
        ev.dst_ep = *dst;
        ev.u0 = dst->port;
    }
    netlog_socket_event(&s->options, &ev);

    bool explicit_dst = dst != NULL;
    if (!dst) {
        if (!s->connected) return SOCK_ERR_STATE;
        dst = &s->remote_ep;
    }
    if (!dst->port) return SOCK_ERR_INVAL;
    if (!s->ownerSocket) return SOCK_ERR_SYS;

    net_l4_endpoint d = *dst;
    if (d.ver != IP_VER4 && d.ver != IP_VER6) return SOCK_ERR_INVAL;
    uint64_t max_payload = d.ver == IP_VER4 ? UINT16_MAX - sizeof(ipv4_hdr_t) - sizeof(udp_hdr_t) : UINT16_MAX - sizeof(udp_hdr_t);
    if (len > max_payload) return SOCK_ERR_INVAL;
    if (s->connected && explicit_dst && !net_ep_equal(&d, &s->remote_ep)) return SOCK_ERR_STATE;
    if (!firewall_allows(PROTO_UDP, NET_CTRL_FIREWALL_OUT, &d, s->local_port, false)) return SOCK_ERR_PERM;
    int32_t pending = socket_core_take_error(s->ownerSocket);
    if (pending) return pending;

    sizedptr pay;
    pay.ptr = (uintptr_t)buf;
    pay.size = (uint32_t)len;
    uint8_t ttl = (s->options.flags & SOCK_OPT_TTL) ? s->options.ttl : 0;
    uint8_t dontfrag = (s->options.flags & SOCK_OPT_DONTFRAG) ? 1 : 0;
    bool multicast_loop = !(s->options.flags & SOCK_OPT_MULTICAST_LOOP) || s->options.multicast_loop;

    l3_id_t tx_l3 = 0;
    uint32_t tx_epoch = 0;
    bool multicast = false;

    if (d.ver == IP_VER4) {
        uint32_t dip = be32(rd_be32(d.ip));

        SockBindSpec send_spec = s->bind_spec;
        if (!socket_bind_prepare_spec(&send_spec, PROTO_UDP, 0)) return SOCK_ERR_INVAL;

        bool limited_bcast = ipv4_is_limited_broadcast(dip);
        l3_id_t chosen_l3 = 0;
        uint32_t chosen_generation = 0;
        l3_ipv4_interface_t* bcast_v4 = NULL;

        if (limited_bcast) {
            if (!(s->options.flags & SOCK_OPT_BROADCAST_ALLOWED)) return SOCK_ERR_PERM;

            uint8_t l2_count = l2_interface_count();
            for (uint8_t i = 0; i < l2_count; i++) {
                l2_interface_t* l2 = l2_interface_at(i);
                if (!l2) continue;

                for (uint8_t slot = 0; slot < MAX_IPV4_PER_INTERFACE; slot++) {
                    l3_ipv4_interface_t* v4 = l2->l3_v4[slot];
                    if (!ipv4_l3_is_active(v4) || v4->is_localhost) continue;
                    if (!socket_bind_match_score(&send_spec, IP_VER4, v4->l3_id, l2->ifindex, &v4->ip)) continue;
                    if (!v4->ip && v4->mode != IPV4_CFG_DHCP) continue;
                    if (bcast_v4) return SOCK_ERR_INVAL;
                    chosen_l3 = v4->l3_id;
                    chosen_generation = v4->generation;
                    bcast_v4 = v4;
                }
            }
            if (!bcast_v4) return SOCK_ERR_INVAL;
        } else {
            uint8_t l2_count = l2_interface_count();
            for (uint8_t i = 0; i < l2_count && !bcast_v4; i++) {
                l2_interface_t* l2 = l2_interface_at(i);
                if (!l2) continue;

                for (uint8_t slot = 0; slot < MAX_IPV4_PER_INTERFACE; slot++) {
                    l3_ipv4_interface_t* v4 = l2->l3_v4[slot];
                    if (!ipv4_l3_is_ready(v4) || !v4->mask || v4->is_localhost) continue;
                    if (!socket_bind_match_score(&send_spec, IP_VER4, v4->l3_id, l2->ifindex, &v4->ip)) continue;
                    if (ipv4_broadcast_calc(v4->ip, v4->mask) != dip) continue;
                    chosen_l3 = v4->l3_id;
                    chosen_generation = v4->generation;
                    bcast_v4 = v4;
                    break;
                }
            }
            if (bcast_v4 && !(s->options.flags & SOCK_OPT_BROADCAST_ALLOWED)) return SOCK_ERR_PERM;
        }

        if (bcast_v4) {
            irq_flags_t irq = irq_save_disable();
            bcast_v4 = l3_v4(chosen_l3);
            if (!ipv4_l3_is_active(bcast_v4) || bcast_v4->is_localhost || bcast_v4->generation != chosen_generation) {
                irq_restore(irq);
                return SOCK_ERR_NO_ROUTE;
            }

            bool valid = limited_bcast ? bcast_v4->ip || bcast_v4->mode == IPV4_CFG_DHCP : ipv4_l3_is_ready(bcast_v4) && bcast_v4->mask && ipv4_broadcast_calc(bcast_v4->ip, bcast_v4->mask) == dip;
            if (!valid) {
                irq_restore(irq);
                return SOCK_ERR_NO_ROUTE;
            }

            int32_t bind_rc = udp_socket_bind_l3(s, chosen_l3, IP_VER4, bcast_v4->l2, &bcast_v4->ip);
            if (bind_rc != SOCK_OK) {
                irq_restore(irq);
                return bind_rc;
            }

            net_l4_endpoint src;
            make_ep(&bcast_v4->ip, s->local_port, IP_VER4, &src);
            uint32_t generation = bcast_v4->generation;
            irq_restore(irq);

            ip_tx_opts_t tx = {0};
            tx.scope = IP_TX_BOUND_L3;
            tx.target.l3_id = chosen_l3;
            tx.l3_generation = generation;

            if (!udp_send_segment(&src, &d, pay, &tx, ttl, dontfrag, 0)) return SOCK_ERR_SYS;
            udp_record_recent_tx(s, &d, true, chosen_l3, generation);
            return (int64_t)len;
        }

        ipv4_tx_plan_t plan;
        if (!socket_bind_build_ipv4_tx_plan(&s->bind_spec, s->local_port != 0, dip, &plan)) return SOCK_ERR_NO_ROUTE;
        if ((s->options.flags & SOCK_OPT_DONTROUTE) && !ipv4_tx_plan_onlink(&plan, dip)) return SOCK_ERR_NO_ROUTE;

        tx_l3 = plan.l3_id;
        tx_epoch = plan.l3_epoch;
        multicast = ipv4_is_multicast(dip);
    } else {
        ipv6_tx_plan_t plan;
        if (!socket_bind_build_ipv6_tx_plan(&s->bind_spec, s->local_port != 0, d.ip, &plan)) return SOCK_ERR_NO_ROUTE;
        if ((s->options.flags & SOCK_OPT_DONTROUTE) && !ipv6_tx_plan_onlink(&plan, d.ip)) return SOCK_ERR_NO_ROUTE;

        tx_l3 = plan.l3_id;
        tx_epoch = plan.l3_epoch;
        multicast = ipv6_is_multicast(d.ip);
    }

    irq_flags_t irq = irq_save_disable();
    const void* src_ip = NULL;
    l2_interface_t* l2 = NULL;
    uint32_t generation = 0;
    if (d.ver == IP_VER4) {
        l3_ipv4_interface_t* v4 = l3_v4(tx_l3);
        if (v4 && v4->epoch == tx_epoch) {
            src_ip = &v4->ip;
            l2 = v4->l2;
            generation = v4->generation;
        }
    } else {
        l3_ipv6_interface_t* v6 = l3_v6(tx_l3);
        if (v6 && v6->epoch == tx_epoch) {
            src_ip = v6->ip;
            l2 = v6->l2;
            generation = v6->generation;
        }
    }
    if (!src_ip) {
        irq_restore(irq);
        return SOCK_ERR_NO_ROUTE;
    }
    int32_t bind_rc = udp_socket_bind_l3(s, tx_l3, d.ver, l2, src_ip);
    if (bind_rc != SOCK_OK) {
        irq_restore(irq);
        return bind_rc;
    }

    net_l4_endpoint src;
    make_ep(src_ip, s->local_port, d.ver, &src);
    irq_restore(irq);

    ip_tx_opts_t tx = {0};
    tx.scope = IP_TX_BOUND_L3;
    tx.target.l3_id = tx_l3;
    tx.l3_generation = generation;
    tx.has_multicast_loop = true;
    tx.multicast_loop = multicast_loop;
    if (multicast && (s->options.flags & SOCK_OPT_MULTICAST_HOPS)) {
        tx.has_multicast_hops = true;
        tx.multicast_hops = s->options.multicast_hops;
    }

    if (!udp_send_segment(&src, &d, pay, &tx, ttl, dontfrag, (s->options.flags & SOCK_OPT_DONTROUTE) ? 1 : 0)) return SOCK_ERR_SYS;
    udp_record_recent_tx(s, &d, multicast, tx_l3, generation);
    return (int64_t)len;
} 

int64_t socket_recvfrom_udp(socket_impl_t sh, void* buf, uint64_t len, net_l4_endpoint* out_src) {
    udp_socket_t* s = (udp_socket_t*)sh;
    if (!s || (!buf && len)) return SOCK_ERR_INVAL;

    netlog_socket_event_t ev = {0};
    ev.comp = NETLOG_COMP_UDP;
    ev.action = NETLOG_ACT_RECVFROM;
    ev.pid = socket_core_pid(s->ownerSocket);
    ev.u0 = (uint32_t)len;
    ev.local_port = s->local_port;
    ev.remote_ep = s->remote_ep;
    netlog_socket_event(&s->options, &ev);

    uint32_t start_ms = (uint32_t)get_time();
    netpkt_t* p = NULL;
    net_l4_endpoint se = {0};

    while (1){
        irq_flags_t irq = irq_save_disable();
        udp_rx_entry_t entry;
        if (cring_pop(&s->rx, &entry)) {
            p = entry.pkt;
            se = entry.src;
            s->last_rx_spec.kind = BIND_L3;
            s->last_rx_spec.ver = entry.src.ver;
            s->last_rx_spec.l3_id = entry.l3_id;
            s->last_rx_generation = entry.generation;

            uint32_t pkt_len = p ? netpkt_len(p) : 0;
            if (s->rx_bytes >= pkt_len) s->rx_bytes -= pkt_len;
            else s->rx_bytes = 0;
            irq_restore(irq);
            break;
        }

        bool closed = s->closed;
        SockOptFlags flags = s->options.flags;
        uint32_t timeout_ms = s->options.recv_timeout_ms;
        irq_restore(irq);

        if (closed) return 0;
        int32_t pending = socket_core_take_error(s->ownerSocket);
        if (pending) return pending;
        if (flags & SOCK_OPT_NONBLOCK) return SOCK_ERR_WOULDBLOCK;
        if ((flags & SOCK_OPT_RECV_TIMEOUT) && timeout_ms) {
            uint32_t now_ms = (uint32_t)get_time();
            uint32_t elapsed_ms = now_ms - start_ms;
            if (elapsed_ms >= timeout_ms) return SOCK_ERR_WOULDBLOCK;

            uint32_t wait_ms = timeout_ms - elapsed_ms;
            if (wait_ms > 5) wait_ms = 5;
            msleep(wait_ms);
        }else msleep(5);
    }

    uint32_t pkt_len = p ? netpkt_len(p) : 0;
    uint32_t tocpy = pkt_len;
    if (tocpy > len) tocpy = (uint32_t)len;

    if (tocpy && !netpkt_copyout(p, 0, buf, tocpy)) {
        netpkt_unref(p);
        return SOCK_ERR_SYS;
    }
    if (out_src) *out_src = se;

    if (p) netpkt_unref(p);
    return tocpy;
}

static int32_t udp_socket_mcast_setopt(udp_socket_t *sh, SockOptFlags opt, const void* value, uint32_t len) {
    if (opt != SOCK_OPT_MCAST_JOIN && opt != SOCK_OPT_MCAST_LEAVE) return SOCK_ERR_INVAL;

    if (!value || !len || (len % sizeof(net_l4_endpoint)) != 0) return SOCK_ERR_INVAL;
    uint32_t count = len / sizeof(net_l4_endpoint);
    if (!count || count > 255) return SOCK_ERR_INVAL;

    const net_l4_endpoint* groups = value;
    for (uint32_t i = 0; i < count; i++) {
        net_l4_endpoint group = groups[i];
        if (group.ver == IP_VER4 ? !ipv4_is_multicast(be32(rd_be32(group.ip))) : group.ver != IP_VER6 || !ipv6_is_multicast(group.ip)) return SOCK_ERR_INVAL;
    }

    uint32_t old_count = sh->mcast_count;
    if (opt == SOCK_OPT_MCAST_LEAVE) {  
        uint32_t next = 0;
        for (uint32_t i = 0; i < old_count; i++) {
            bool removing = false;
            for (uint32_t j = 0; j < count; j++) {
                net_l4_endpoint group = groups[j];
                group.port = 0;
                if (net_ep_equal(&sh->mcast[i].group, &group)) {
                    removing = true;
                    break;
                }
            }
            if (removing) udp_mcast_leave(&sh->mcast[i], sh->mcast[i].ifmask);
            else {
                sh->mcast[next] = sh->mcast[i];
                next++;
            }
        }
        sh->mcast_count = next;
        if (!next && sh->mcast) {
            release(sh->mcast);
            sh->mcast = NULL;
        }
        return SOCK_OK;
    }

    uint32_t add_count = 0;
    for (uint32_t i = 0; i < count; i++) {
        net_l4_endpoint group = groups[i];
        group.port = 0;
        bool exists = false;
        for (uint32_t j = 0; j < old_count; j++) if (net_ep_equal(&sh->mcast[j].group, &group)) {
            exists = true;
            break;
        }
        for (uint32_t j = 0; !exists && j < i; j++) {
            net_l4_endpoint previous = groups[j];
            previous.port = 0;
            if (net_ep_equal(&previous, &group)) exists = true;
        }
        if (!exists) add_count++;
    }
    if (!add_count) return SOCK_OK;
    if (old_count + add_count > UINT8_MAX) return SOCK_ERR_INVAL;

    uint32_t capacity = old_count + add_count;
    udp_mcast_entry_t* next = zalloc(sizeof(*next) * capacity);
    if (!next) return SOCK_ERR_SYS;
    if (old_count) memcpy(next, sh->mcast, old_count * sizeof(*next));
    uint32_t next_count = old_count;
    for (uint32_t i = 0; i < count; i++) {
        net_l4_endpoint group = groups[i];
        group.port = 0;
        bool exists = false;
        for (uint32_t j = 0; j < next_count; j++) if (net_ep_equal(&next[j].group, &group)) { exists = true; break; }
        if (exists) continue;

        int32_t rc = SOCK_ERR_INVAL;
        if (next_count < capacity && (group.ver == IP_VER4 ? ipv4_is_multicast(be32(rd_be32(group.ip))) : group.ver == IP_VER6 && ipv6_is_multicast(group.ip))) {
            next[next_count].group = group;
            rc = sh->local_port ? udp_socket_apply_mcast_group(&sh->bind_spec, &next[next_count]) : SOCK_OK;
        }
        if (rc != SOCK_OK) {
            for (uint32_t j = old_count; j < next_count; j++) udp_mcast_leave(&next[j], next[j].ifmask);
            release(next);
            return rc;
        }
        next_count++;
    }

    if (sh->mcast) release(sh->mcast);
    sh->mcast = next;
    sh->mcast_count = next_count;
    return SOCK_OK;
}

int32_t socket_setopt_udp(socket_impl_t sh, SockOptFlags opt, const void* value, uint32_t len) {
    udp_socket_t* s = (udp_socket_t*)sh;
    if (!s) return SOCK_ERR_INVAL;
    if (s->closed) return SOCK_ERR_STATE;

    switch (opt) {
        case SOCK_OPT_BIND_NO_CARRIER:
        case SOCK_OPT_REUSEADDR:
        case SOCK_OPT_REUSEPORT:
            if (s->local_port) return SOCK_ERR_STATE;
            break;
        case SOCK_OPT_NONBLOCK:
        case SOCK_OPT_DONTROUTE:
            break;
        case SOCK_OPT_MCAST_JOIN:
        case SOCK_OPT_MCAST_LEAVE: {
            irq_flags_t irq = irq_save_disable();
            int32_t rc = s->closed ? SOCK_ERR_STATE : udp_socket_mcast_setopt(s, opt, value, len);
            irq_restore(irq);
            return rc;
        }
        case SOCK_OPT_RECV_TIMEOUT:
        case SOCK_OPT_DEBUG:
        case SOCK_OPT_DONTFRAG:
        case SOCK_OPT_BROADCAST_ALLOWED:
        case SOCK_OPT_TTL:
        case SOCK_OPT_MULTICAST_HOPS:
        case SOCK_OPT_MULTICAST_LOOP:
            break;
        case SOCK_OPT_BUF_SIZE:
            if (s->local_port) return SOCK_ERR_STATE;
            break;
        default:
            return SOCK_ERR_INVAL;
    }

    return socket_common_options_set(&s->options, opt, value, len);
}

int32_t socket_getopt_udp(socket_impl_t sh, int32_t opt, void* value, uint32_t* len) {
    udp_socket_t* s = (udp_socket_t*)sh;
    if (!s || !len) return SOCK_ERR_INVAL;

    switch ((uint32_t)opt) {
        case SOCK_GET_REMOTE_ENDPOINT: {
            irq_flags_t irq = irq_save_disable();
            net_l4_endpoint remote = s->remote_ep;
            irq_restore(irq);
            return socket_common_get_value(&remote, sizeof(remote), value, len);
        }
        case SOCK_GET_BIND_SPEC: {
            irq_flags_t irq = irq_save_disable();
            SockBindSpec spec = s->bind_spec;
            irq_restore(irq);
            return socket_common_get_value(&spec, sizeof(spec), value, len);
        }
        case SOCK_GET_LAST_RX_SPEC: {
            irq_flags_t irq = irq_save_disable();
            SockBindSpec spec = {.kind = BIND_ANY};
            if (s->last_rx_generation && l3_generation(s->last_rx_spec.l3_id) == s->last_rx_generation) spec = s->last_rx_spec;
            irq_restore(irq);
            return socket_common_get_value(&spec, sizeof(spec), value, len);
        }
        case SOCK_GET_MCAST_GROUPS: {
            irq_flags_t irq = irq_save_disable();
            uint32_t need = s->mcast_count * sizeof(net_l4_endpoint);
            if (value && *len < need) {
                irq_restore(irq);
                return SOCK_ERR_INVAL;
            }
            if (value) for (uint32_t i = 0; i < s->mcast_count; i++) memcpy((uint8_t*)value + i*sizeof(net_l4_endpoint), &s->mcast[i].group, sizeof(net_l4_endpoint));
            *len = need;
            irq_restore(irq);
            return SOCK_OK;
        }
        case SOCK_GET_OPT_RECV_TIMEOUT:
        case SOCK_GET_OPT_BUF_SIZE:
        case SOCK_GET_OPT_DEBUG:
        case SOCK_GET_OPT_DONTFRAG:
        case SOCK_GET_OPT_BROADCAST_ALLOWED:
        case SOCK_GET_OPT_TTL:
        case SOCK_GET_OPT_MULTICAST_HOPS:
        case SOCK_GET_OPT_MULTICAST_LOOP:
        case SOCK_GET_OPT_NONBLOCK:
        case SOCK_GET_OPT_BIND_NO_CARRIER:
        case SOCK_GET_OPT_DONTROUTE:
        case SOCK_GET_OPT_REUSEADDR:
        case SOCK_GET_OPT_REUSEPORT:
            return socket_common_options_get(&s->options, opt, value, len);
        default:
            break;
    }

    uint32_t v = 0;
    irq_flags_t irq = irq_save_disable();
    switch ((uint32_t)opt) {
        case SOCK_GET_BOUND:
            v = s->local_port != 0;
            break;
        case SOCK_GET_CONNECTED:
            v = s->connected;
            break;
        case SOCK_GET_LOCAL_PORT:
            v = s->local_port;
            break;
        case SOCK_GET_RECV_QUEUED:
            v = s->rx_bytes;
            break;
        case SOCK_GET_SEND_QUEUED:
            v = 0;
            break;
        default:
            irq_restore(irq);
            return SOCK_ERR_UNSUP;
    }

    irq_restore(irq);
    return socket_common_get_value(&v, sizeof(v), value, len);
}

int32_t socket_close_udp(socket_impl_t sh) {
    udp_socket_t* s = (udp_socket_t*)sh;
    if (!s) return SOCK_ERR_INVAL;

    netlog_socket_event_t ev = {0};
    ev.comp = NETLOG_COMP_UDP;
    ev.action = NETLOG_ACT_CLOSE;
    ev.pid = socket_core_pid(s->ownerSocket);

    irq_flags_t irq = irq_save_disable();
    if (s->closed) {
        irq_restore(irq);
        return SOCK_OK;
    }

    CRingBuffer rx = s->rx;
    udp_mcast_entry_t* mcast = s->mcast;
    uint32_t mcast_count = s->mcast_count;
    socket_bind_token_t bind_token = s->bind_token;
    SocketOptions options = s->options;
    ev.local_port = s->local_port;
    ev.remote_ep = s->remote_ep;

    s->closed = true;
    memset(&s->rx, 0, sizeof(s->rx));
    s->rx_bytes = 0;
    s->mcast = NULL;
    s->mcast_count = 0;
    memset(&s->last_rx_spec, 0, sizeof(s->last_rx_spec));
    s->last_rx_spec.kind = BIND_ANY;
    s->last_rx_generation = 0;
    s->bind_token = 0;
    s->bind_generation = 0;
    s->local_port = 0;
    memset(&s->bind_spec, 0, sizeof(s->bind_spec));
    s->bind_spec.kind = BIND_ANY;
    s->connected = false;
    memset(s->recent_tx, 0, sizeof(s->recent_tx));
    s->recent_tx_next = 0;
    memset(&s->remote_ep, 0, sizeof(s->remote_ep));
    s->remote_ep.ver = IP_VER4;

    if (bind_token) socket_bind_remove(bind_token);
    netlog_socket_event(&options, &ev);

    for (uint32_t i = 0; i < mcast_count; i++) udp_mcast_leave(&mcast[i], mcast[i].ifmask);

    if (rx.buffer) {
        udp_rx_entry_t* entry;
        while ((entry = (udp_rx_entry_t*)cring_front(&rx))){
            if (entry->pkt) netpkt_unref(entry->pkt);
            cring_drop(&rx);
        }
        release(rx.buffer);
    } 
    if (mcast) release(mcast);
    irq_restore(irq);
    return SOCK_OK;
}

void socket_destroy_udp(socket_impl_t sh) {
    udp_socket_t* s = (udp_socket_t*)sh;
    if (!s) return;
    socket_close_udp(s);
    release(s);
}

void socket_udp_l3_deleted(socket_impl_t sh, l3_id_t l3_id) {
    udp_socket_t *s = (udp_socket_t*)sh;
    if (!s) return;
    irq_flags_t irq = irq_save_disable();
    bool bound = (s->bind_spec.kind == BIND_L3 || s->bind_spec.kind == BIND_IP) && s->bind_spec.l3_id == l3_id;
    if (bound) (void)socket_close_udp(sh);
    irq_restore(irq);
}

void socket_udp_l2_changed(socket_impl_t sh, uint8_t ifindex, bool deleted) {
    udp_socket_t *s = (udp_socket_t*)sh;
    l2_interface_t* l2 = l2_interface_find_by_index(ifindex);
    if (!s || s->closed || !l2) return;
    uint32_t bit = 1u << (ifindex - 1);
    if (deleted) {
        if (s->bind_spec.kind == BIND_L2 && s->bind_spec.ifindex == ifindex && s->bind_generation == l2->generation) socket_close_udp(sh);
        else for (uint32_t i = 0; i < s->mcast_count; i++) s->mcast[i].ifmask &= ~bit;
        return;
    }
    if (!s->local_port) return;

    for (uint32_t i = 0; i < s->mcast_count; i++) {
        udp_mcast_entry_t* entry = &s->mcast[i];
        if (!udp_mcast_target(&s->bind_spec, &entry->group, l2)) udp_mcast_leave(entry, bit);
        else if (!(entry->ifmask & bit) && !udp_mcast_join(entry, bit)) l2->mcast_refresh = true;
    }
}
