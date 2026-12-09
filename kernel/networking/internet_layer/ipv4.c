#include "ipv4.h"
#include "ipv4_route.h"
#include "networking/link_layer/arp.h"
#include "networking/link_layer/link_utils.h"
#include "networking/internet_layer/icmp.h"
#include "networking/internet_layer/igmp.h"
#include "std/memory.h"
#include "std/string.h"
#include "networking/transport_layer/tcp.h"
#include "networking/transport_layer/udp.h"
#include "console/kio.h"
#include "syscalls/syscalls.h"
#include "exceptions/irq.h"
#include "ipv4_utils.h"
#include "net/network_types.h"
#include "networking/link_layer/nic_types.h"
#include "networking/net_fragbuf.h"
#include "networking/internet_layer/pmtu.h"
#include "networking/interface_manager.h"
#include "networking/network.h"

static uint16_t g_ip_ident = 1;

#define IPV4_REASS_SLOTS 8
typedef struct {
    uint8_t used;
    uint8_t ifindex;
    uint8_t first_header_len;
    uint32_t generation;
    uint16_t ident;
    uint8_t proto;
    uint32_t src;
    uint32_t dst;
    uint32_t last_update_ms;
    uint8_t first_header[60];
    net_fragbuf_t frag;
} ipv4_reass_slot_t;

static ipv4_reass_slot_t g_ipv4_reass[IPV4_REASS_SLOTS];

static void ipv4_reass_free(ipv4_reass_slot_t *s) {
    if (!s) return;
    net_fragbuf_free(&s->frag);
    s->used = 0;
    s->first_header_len = 0;
}

bool ipv4_send_packet(uint32_t dst_ip, uint8_t proto, netpkt_t* pkt, const ip_tx_opts_t* opts, uint8_t ttl, uint8_t dontfrag, uint8_t dontroute) {
    if (!pkt) return false;
    uint32_t seg_len = netpkt_len(pkt);
    if (!seg_len || seg_len > UINT16_MAX - sizeof(ipv4_hdr_t)) {
        netpkt_unref(pkt);
        return false;
    }

    irq_flags_t irq = irq_save_disable(); //TODO lock
    uint8_t ifx = 0;
    uint32_t src_ip = 0;
    uint32_t nh = dst_ip;
    l3_ipv4_interface_t* src_v4 = NULL;
    bool limited = ipv4_is_limited_broadcast(dst_ip);
    bool multicast = ipv4_is_multicast(dst_ip);

    if (limited) {
        if (!opts || opts->scope != IP_TX_BOUND_L3) {
            irq_restore(irq);
            netpkt_unref(pkt);
            return false;
        }

        src_v4 = l3_v4(opts->target.l3_id);
        if (!ipv4_l3_is_active(src_v4)) {
            irq_restore(irq);
            netpkt_unref(pkt);
            return false;
        }

        ifx = src_v4->l2->ifindex;
        src_ip = src_v4->ip;
        nh = IPV4_LIMITED_BROADCAST;
    } else {
        ipv4_tx_plan_t plan;
        if (!ipv4_build_tx_plan(dst_ip, opts, &plan)) {
            irq_restore(irq);
            netpkt_unref(pkt);
            return false;
        }

        src_v4 = l3_v4(plan.l3_id);
        if (!ipv4_l3_is_ready(src_v4)) {
            irq_restore(irq);
            netpkt_unref(pkt);
            return false;
        }

        ifx = src_v4->l2->ifindex;
        src_ip = plan.src_ip;

        if (!multicast) {
            uint32_t route_nh = 0;

            if (dontroute) {
                if (!ipv4_tx_plan_onlink(&plan, dst_ip)) {
                    irq_restore(irq);
                    netpkt_unref(pkt);
                    return false;
                }
            } else if (src_v4->routing_table && ipv4_rt_lookup_in(src_v4->routing_table, dst_ip, &route_nh, NULL, NULL)) {
                if (route_nh) nh = route_nh;
            } else if (!src_v4->mask || ipv4_net(dst_ip, src_v4->mask) != ipv4_net(src_v4->ip, src_v4->mask)) {
                if (!src_v4->gw) {
                    irq_restore(irq);
                    netpkt_unref(pkt);
                    return false;
                }
                nh = src_v4->gw;
            }
        }
    }
    if (opts && opts->l3_generation && opts->l3_generation != src_v4->generation) {
        irq_restore(irq);
        netpkt_unref(pkt);
        return false;
    }

    l2_interface_t* l2 = src_v4->l2;
    uint8_t dst_mac[MAC_ADDR_LEN];
    bool need_arp = false;
    bool is_dbcast = src_v4->mask && nh == dst_ip && ipv4_broadcast_calc(src_v4->ip, src_v4->mask) == dst_ip;
    if (proto == PROTO_TCP && (multicast || limited || is_dbcast)) {
        irq_restore(irq);
        netpkt_unref(pkt);
        return false;
    }

    if (limited || is_dbcast) mac_set_broadcast(dst_mac);
    else if (multicast) ipv4_mcast_to_mac(dst_ip, dst_mac);
    else if (l2->link_kind == NET_LINK_LOOPBACK) mac_clear(dst_mac);
    else need_arp = true;

    uint16_t mtu = l3_ipv4_effective_mtu(src_v4);
    if (proto != PROTO_TCP && !multicast && !limited && !is_dbcast) {
        uint16_t path_mtu = pmtu_get(src_v4->l3_id, src_v4->epoch, IP_VER4, &dst_ip);
        if (path_mtu && path_mtu < mtu) mtu = path_mtu;
    }
    uint32_t hdr_len = sizeof(ipv4_hdr_t);
    uint32_t total = hdr_len + seg_len;

    if (mtu < hdr_len + 8) {
        irq_restore(irq);
        netpkt_unref(pkt);
        return false;
    }

    uint8_t packet_ttl = ttl ? ttl : IP_TTL_DEFAULT;
    uint32_t output = 0;
    if (multicast) {
        packet_ttl = ttl ? ttl : 1;
        if (opts && opts->has_multicast_hops) packet_ttl = opts->multicast_hops;
        bool configured = opts && opts->has_multicast_loop;
        bool enabled = configured && opts->multicast_loop;
        if (enabled && (l2->link_kind != NET_LINK_LOOPBACK || !packet_ttl) && l2_ipv4_mcast_has(l2, dst_ip)) output = packet_ttl ? NETPKT_F_MULTICAST_LOOP : NETPKT_F_LOOPBACK;
        else if (!packet_ttl || (configured && !enabled && l2->link_kind == NET_LINK_LOOPBACK)) {
            irq_restore(irq);
            netpkt_unref(pkt);
            return true;
        }
    }

    l3_id_t l3_id = src_v4->l3_id;
    uint32_t epoch = src_v4->epoch;
    uint32_t generation = l2->generation;
    uint32_t headroom = sizeof(eth_hdr_t);
    if (total > mtu && output != NETPKT_F_LOOPBACK && !dontfrag) {
        headroom += network_get_header_size(ifx);
        if (l2->link_kind == NET_LINK_VLAN) headroom += ETH_VLAN_TAG_LEN;
    }
    uint16_t ident = g_ip_ident++;
    irq_restore(irq);

    ipv4_hdr_t ip = {0};
    ip.identification = bswap16(ident);
    ip.version_ihl = (uint8_t)((IP_VER4 << 4) | IP_IHL_NOOPTS);
    ip.ttl = packet_ttl;
    ip.protocol = proto;
    ip.src_ip = bswap32(src_ip);
    ip.dst_ip = bswap32(dst_ip);

    if (total <= mtu || output == NETPKT_F_LOOPBACK) {
        void* hdrp = netpkt_push_header(pkt, hdr_len);
        if (!hdrp) {
            netpkt_unref(pkt);
            return false;
        }

        ip.total_length = bswap16((uint16_t)total);
        if (dontfrag) ip.flags_frag_offset = bswap16(0x4000);
        ip.header_checksum = bswap16(checksum16(&ip, hdr_len));
        memcpy(hdrp, &ip, sizeof(ip));

        irq = irq_save_disable();
        l3_ipv4_interface_t* current = l3_v4(l3_id);
        bool ok = current && current->epoch == epoch && current->l2 == l2 && l2->generation == generation && ipv4_l3_is_active(current) && current->ip == src_ip;
        netpkt_set_flags(pkt, output);
        if (ok) ok = need_arp ? arp_send_or_queue_on(ifx, nh, pkt) : eth_send_frame_on(ifx, ETHERTYPE_IPV4, dst_mac, pkt);
        else netpkt_unref(pkt);

        irq_restore(irq);
        return ok;
    }

    if (dontfrag) {
        netpkt_unref(pkt);
        return false;
    }

    uint32_t max_chunk = ALIGN_DOWN(mtu - hdr_len, 8);
    uint32_t off = 0;
    const uint8_t* data = (const uint8_t*)netpkt_data(pkt);
    bool ok = true;

    while (off < seg_len) {
        uint32_t remain = seg_len - off;
        uint32_t chunk = remain > max_chunk ? max_chunk : remain;
        uint8_t more = off + chunk < seg_len;
        uint32_t frame_len = hdr_len + chunk;

        netpkt_t* fpkt = netpkt_alloc(frame_len, headroom, 0);
        if (!fpkt) {
            ok = false;
            break;
        }

        void* buf = netpkt_put(fpkt, frame_len);
        if (!buf) {
            netpkt_unref(fpkt);
            ok = false;
            break;
        }

        ip.total_length = bswap16((uint16_t)frame_len);
        uint16_t ff = off / 8;
        if (more) ff |= 0x2000;
        ip.flags_frag_offset = bswap16(ff);
        ip.header_checksum = 0;
        ip.header_checksum = bswap16(checksum16(&ip, hdr_len));

        memcpy(buf, &ip, sizeof(ip));
        memcpy((uint8_t*)buf + hdr_len, data + off, chunk);

        irq = irq_save_disable();
        l3_ipv4_interface_t* current = l3_v4(l3_id);
        if (!current || current->epoch != epoch || current->l2 != l2 || l2->generation != generation || !ipv4_l3_is_active(current) || current->ip != src_ip) {
            irq_restore(irq);
            netpkt_unref(fpkt);
            ok = false;
            break;
        }
        ok = need_arp ? arp_send_or_queue_on(ifx, nh, fpkt) : eth_send_frame_on(ifx, ETHERTYPE_IPV4, dst_mac, fpkt);
        irq_restore(irq);
        if (!ok) break;

        off += chunk;
    }

    if (output == NETPKT_F_MULTICAST_LOOP && ok && off == seg_len){
        void* hdrp = netpkt_push_header(pkt, hdr_len);
        if (hdrp) {
            ip.total_length = bswap16((uint16_t)total);
            ip.flags_frag_offset = 0;
            ip.header_checksum = 0;
            ip.header_checksum = bswap16(checksum16(&ip, hdr_len));
            memcpy(hdrp, &ip, sizeof(ip));
            irq = irq_save_disable();
            l3_ipv4_interface_t* current = l3_v4(l3_id);
            netpkt_set_flags(pkt, NETPKT_F_LOOPBACK);
            if (current && current->epoch == epoch && current->l2 == l2 && l2->generation == generation && ipv4_l3_is_active(current) && current->ip == src_ip) eth_send_frame_on(ifx, ETHERTYPE_IPV4, dst_mac, pkt);
            else netpkt_unref(pkt);
            irq_restore(irq);
            return true;
        }
    }
    netpkt_unref(pkt);
    return ok && off == seg_len;
}

static l4_input_result_t ipv4_deliver_l4(uint8_t ifindex, netpkt_t* pkt, uint32_t l4_off, uint32_t l4_len, uint8_t proto, uint32_t src, uint32_t dst, const uint8_t *ip_header, uint8_t ip_header_len) {
    if (proto != PROTO_TCP && proto != PROTO_UDP && proto != PROTO_ICMP && proto != PROTO_IGMP) return L4_INPUT_DROP;
    l2_interface_t* l2 = l2_interface_find_by_index(ifindex);
    if (!l2) return L4_INPUT_DROP;

    bool multicast = ipv4_is_multicast(dst);
    bool shared_dst = multicast || dst == IPV4_LIMITED_BROADCAST;
    if (shared_dst && (proto == PROTO_TCP || (multicast && !l2_ipv4_mcast_has(l2, dst)))) return L4_INPUT_DROP;

    l3_ipv4_interface_t* cand[MAX_IPV4_PER_INTERFACE];
    int ccount = 0;
    int match_count = 0;
    for (int s = 0; s < (int)N_ARR(l2->l3_v4); s++) {
        l3_ipv4_interface_t* v4 = l2->l3_v4[s];
        if (!ipv4_l3_is_active(v4)) continue;
        cand[ccount++] = v4;
        if (!shared_dst && v4->ip && v4->ip == dst) match_count++;
    }
    if (!ccount) return L4_INPUT_DROP;

    bool checksum_done = false;
    bool include_shared = true;
    l4_input_result_t ret = L4_INPUT_DROP;
    if (shared_dst || match_count) {
        if (proto == PROTO_IGMP || proto == PROTO_ICMP) {
            netpkt_t* l4pkt = netpkt_view(pkt, l4_off, l4_len);
            if (l4pkt) {
                if (proto == PROTO_IGMP) igmp_input(ifindex, src, dst, ip_header, ip_header_len, l4pkt);
                else icmp_input(ifindex, l4pkt, src, dst);
                return L4_INPUT_HANDLED;
            }
            return L4_INPUT_DROP;
        }

        for (int i = 0; i < ccount; i++) {
            l3_ipv4_interface_t* v4 = cand[i];
            if (!shared_dst && v4->ip != dst) continue;
            l3_id_t l3_id = v4->l3_id;
            netpkt_t* l4pkt = netpkt_view(pkt, l4_off, l4_len);
            if (!l4pkt) continue;
            if (proto == PROTO_TCP) {
                return tcp_input(IP_VER4, &src, &dst, l3_id, l4pkt);
            }
            else {
                l4_input_result_t result = udp_input(IP_VER4, &src, &dst, l3_id, l4pkt, include_shared, &checksum_done);
                if (match_count == 1 && result == L4_INPUT_NO_LISTENER && ip_header) icmp_send_port_unreachable(l3_id, src, ip_header, ip_header_len, pkt, l4_off, l4_len);
                if (match_count == 1) return result;
                if (result == L4_INPUT_HANDLED) ret = result;
            }
            include_shared = false;
        }
        return ret;
    }

    if (proto != PROTO_UDP && proto != PROTO_ICMP) return L4_INPUT_DROP;
    for (int i = 0; i < ccount; i++) {
        l3_ipv4_interface_t* v4 = cand[i];
        if (!v4->ip || v4->is_localhost || !v4->mask) continue;
        if (ipv4_broadcast_calc(v4->ip, v4->mask) != dst) continue;

        netpkt_t* l4pkt = netpkt_view(pkt, l4_off, l4_len);
        if (proto == PROTO_ICMP) {
            if (!l4pkt) return L4_INPUT_DROP;
            icmp_input(ifindex, l4pkt, src, dst);
            return L4_INPUT_HANDLED;
        }
        if (!l4pkt) continue;
        if (udp_input(IP_VER4, &src, &dst, v4->l3_id, l4pkt, include_shared, &checksum_done) == L4_INPUT_HANDLED) ret = L4_INPUT_HANDLED;
        include_shared = false;
    }
    return ret;
}

void ipv4_input(uint8_t ifindex, netpkt_t* pkt) {
    if (!pkt) return;
    uint32_t ip_len = netpkt_len(pkt);
    if (ip_len < sizeof(ipv4_hdr_t)) return;

    uint8_t hdr_copy[60];
    if (!netpkt_copyout(pkt, 0, hdr_copy, sizeof(ipv4_hdr_t))) return;
    uint8_t ver = (uint8_t)(hdr_copy[0] >> 4);
    uint8_t ihl = (uint8_t)(hdr_copy[0] & 0x0F);
    if (ver != IP_VER4 || ihl < IP_IHL_NOOPTS) return;

    uint32_t hdr_len = (uint32_t)ihl * 4;
    if (ip_len < hdr_len) return;
    if (hdr_len > sizeof(ipv4_hdr_t) && !netpkt_copyout(pkt, sizeof(ipv4_hdr_t), hdr_copy + sizeof(ipv4_hdr_t), hdr_len - sizeof(ipv4_hdr_t))) return;
    if (checksum16(hdr_copy, hdr_len) != 0) return;
    ipv4_hdr_t ip;
    memcpy(&ip, hdr_copy, sizeof(ip));

    uint16_t ip_totlen = bswap16(ip.total_length);
    if (ip_totlen < hdr_len || ip_totlen > ip_len || !netpkt_trim(pkt, ip_totlen)) return;

    uint32_t src = bswap32(ip.src_ip);
    uint32_t dst = bswap32(ip.dst_ip);

    if (ipv4_is_loopback(src) || ipv4_is_loopback(dst)) {
        l2_interface_t* l2 = l2_interface_find_by_index(ifindex);
        if (!l2 || l2->link_kind != NET_LINK_LOOPBACK) return;
    }

    uint8_t proto = ip.protocol;
    uint32_t l4_len = (uint32_t)ip_totlen - hdr_len;
    uint16_t ff = bswap16(ip.flags_frag_offset);
    if (ff & 0x8000u) return;
    uint32_t off = (uint32_t)(ff & 0x1FFF) * 8;
    uint8_t more = (ff & 0x2000) ? 1 : 0;
    if ((ff & 0x4000u) && (off || more)) return;

    if (off || more) {
        if (!l4_len) return;
        if (more && (l4_len & 7)) return;
        if (off + l4_len > NET_FRAGBUF_DEFAULT_MAX_LEN - sizeof(ipv4_hdr_t)) return;

        l2_interface_t* l2 = l2_interface_find_by_index(ifindex);
        if (!l2) return;
        uint32_t now = (uint32_t)get_time();
        ipv4_reass_slot_t* slot = NULL;
        uint16_t ident = bswap16(ip.identification);

        for (int i = 0; i < IPV4_REASS_SLOTS; i++) {
            ipv4_reass_slot_t* s = &g_ipv4_reass[i];
            if (!s->used) continue;
            l2_interface_t* bound = l2_interface_find_by_index(s->ifindex);
            if (!bound || bound->generation != s->generation || now - s->last_update_ms >= 60000) {
                ipv4_reass_free(s);
                continue;
            }
            if (s->ifindex == ifindex && s->ident == ident && s->proto == proto && s->src == src && s->dst == dst) slot = s;
        }

        if (!slot) {
            for (int i = 0; i < IPV4_REASS_SLOTS; i++) {
                if (g_ipv4_reass[i].used) continue;
                slot = &g_ipv4_reass[i];
                slot->used = 1;
                net_fragbuf_init(&slot->frag);
                slot->ifindex = ifindex;
                slot->generation = l2->generation;
                slot->ident = ident;
                slot->proto = proto;
                slot->src = src;
                slot->dst = dst;
                slot->last_update_ms = now;
                break;
            }
        }

        if (!slot) return;
        if (!off) {
            uint32_t max_len = NET_FRAGBUF_DEFAULT_MAX_LEN - hdr_len;
            if (slot->frag.max_end > max_len) {
                ipv4_reass_free(slot);
                return;
            }
            slot->frag.max_len = max_len;
        }
        if (!net_fragbuf_add(&slot->frag, pkt, hdr_len, off, l4_len, more)) {
            ipv4_reass_free(slot);
            return;
        }

        if (!off) {
            slot->first_header_len = (uint8_t)hdr_len;
            memcpy(slot->first_header, hdr_copy, hdr_len);
        }

        slot->last_update_ms = now;

        if (!net_fragbuf_complete(&slot->frag)) return;
        if (!slot->first_header_len || slot->frag.total_len > NET_FRAGBUF_DEFAULT_MAX_LEN - slot->first_header_len) {
            ipv4_reass_free(slot);
            return;
        }

        netpkt_t* reassembled = net_fragbuf_take_packet(&slot->frag);
        if (!reassembled) {
            ipv4_reass_free(slot);
            return;
        }

        uint8_t first_header[60];
        uint8_t first_header_len = slot->first_header_len;
        if (first_header_len) memcpy(first_header, slot->first_header, first_header_len);
        ipv4_reass_free(slot);
        ipv4_deliver_l4(ifindex, reassembled, 0, netpkt_len(reassembled), proto, src, dst, first_header_len ? first_header : NULL, first_header_len);
        netpkt_unref(reassembled);
        return;
    }

    ipv4_deliver_l4(ifindex, pkt, hdr_len, l4_len, proto, src, dst, hdr_copy, (uint8_t)hdr_len);
}
