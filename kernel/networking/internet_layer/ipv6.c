#include "ipv6.h"
#include "networking/network.h"
#include "ipv6_utils.h"
#include "std/memory.h"
#include "std/string.h"
#include "networking/link_layer/eth.h"
#include "networking/link_layer/link_utils.h"
#include "networking/interface_manager.h"
#include "networking/link_layer/ndp.h"
#include "networking/transport_layer/tcp.h"
#include "networking/transport_layer/udp.h"
#include "net/network_types.h"
#include "console/kio.h"
#include "syscalls/syscalls.h"
#include "exceptions/irq.h"
#include "networking/internet_layer/ipv6_route.h"
#include "networking/internet_layer/icmpv6.h"
#include "math/rng.h"
#include "random/random.h"
#include "net/checksums.h"
#include "networking/link_layer/nic_types.h"
#include "networking/net_fragbuf.h"
#include "networking/internet_layer/pmtu.h"

#define IPV6_MIN_MTU 1280u
#define REASS_SLOTS 8
typedef struct {
    uint8_t used;
    uint8_t ifindex;
    uint32_t generation;
    uint32_t ident;
    uint8_t src[16];
    uint8_t dst[16];
    uint8_t next_header;
    uint32_t l4_off;

    uint32_t start_ms;

    uint8_t have_first;
    uint8_t first_src_mac[6];
    uint8_t first_hop_limit;
    bool first_router_alert;

    uint16_t first_pkt_len;
    uint8_t first_pkt[1280];
    net_fragbuf_t frag;
} reass_slot_t;

typedef struct __attribute__((packed)) {
    uint8_t next_header;
    uint8_t reserved;
    uint16_t offset_flags;
    uint32_t identification;
} ipv6_frag_hdr_t;

static reass_slot_t g_reass[REASS_SLOTS] = {0};
static uint8_t g_reass_active;

static void reass_free(reass_slot_t *s) {
    if (!s) return;
    net_fragbuf_free(&s->frag);
    if (s->used && g_reass_active) g_reass_active--;
    s->used = 0;
    s->have_first = 0;
    s->first_pkt_len = 0;
}

static uint32_t ipv6_error_quote(netpkt_t* pkt, uint8_t* out, uint32_t cap) {
    uint32_t len = netpkt_len(pkt);
    if (len > cap) len = cap;
    return netpkt_copyout(pkt, 0, out, len) ? len : 0;
}

static void icmpv6_send_error(uint8_t ifindex, const uint8_t src_ip[16], const uint8_t dst_ip[16], const uint8_t dst_mac[6], uint8_t type, uint8_t code, uint32_t param32, const uint8_t *invoking, uint32_t invoking_len) {
    if (!ifindex || !src_ip || !dst_ip || !dst_mac || !invoking || !invoking_len) return;
    if (ipv6_is_multicast(src_ip) || ipv6_is_unspecified(src_ip) || ipv6_is_multicast(dst_ip) || ipv6_is_unspecified(dst_ip)) return;

    uint32_t max_invoke = IPV6_MIN_MTU - (uint32_t)sizeof(ipv6_hdr_t);
    uint32_t base = (uint32_t)sizeof(icmpv6_hdr_t) + 4u;
    if (base >= max_invoke) return;

    uint32_t copy = invoking_len;
    if (copy > max_invoke - base) copy = max_invoke - base;

    uint32_t icmp_len = base + copy;
    uint32_t total = (uint32_t)sizeof(ipv6_hdr_t) + icmp_len;
    netpkt_t *pkt = netpkt_alloc( total, (uint32_t)sizeof(eth_hdr_t), 0);
    if (!pkt) return;

    uint8_t *buf = (uint8_t*)netpkt_put(pkt, total);
    if (!buf) {
        netpkt_unref(pkt);
        return;
    }

    ipv6_hdr_t* ip6 = (ipv6_hdr_t*)buf;
    ip6->ver_tc_fl = bswap32((uint32_t)(6u << 28));
    ip6->payload_len = bswap16((uint16_t)icmp_len);
    ip6->next_header = PROTO_ICMPV6;
    ip6->hop_limit = 64;
    ipv6_cpy(ip6->src, src_ip);
    ipv6_cpy(ip6->dst, dst_ip);

    uint8_t* icmp = buf + sizeof(*ip6);
    icmpv6_hdr_t *h = (icmpv6_hdr_t*)icmp;
    h->type = type;
    h->code = code;
    h->checksum = 0;
    wr_be32(icmp + sizeof(icmpv6_hdr_t), param32);
    memcpy(icmp + base, invoking, copy);
    h->checksum = bswap16(checksum16_pipv6(src_ip, dst_ip, PROTO_ICMPV6, icmp, icmp_len));

    eth_send_frame_on(ifindex, ETHERTYPE_IPV6, dst_mac, pkt);
}

static l4_input_result_t ipv6_deliver_l4(uint8_t ifindex, netpkt_t *pkt, uint32_t l4_off, uint32_t l4_len, uint8_t proto, const ipv6_hdr_t* ip6) {
    if (proto != PROTO_TCP && proto != PROTO_UDP) return L4_INPUT_DROP;
    l2_interface_t* l2 = l2_interface_find_by_index(ifindex);
    if (!l2) return L4_INPUT_DROP;

    bool multicast = ipv6_is_multicast(ip6->dst);
    if (multicast && (proto == PROTO_TCP || !l2_ipv6_mcast_has(l2, ip6->dst))) return L4_INPUT_DROP;
    bool linkscope = multicast && ipv6_is_linkscope_mcast(ip6->dst);
    bool include_shared = true;
    bool checksum_done = false;
    l4_input_result_t ret = L4_INPUT_DROP;
    for (uint8_t i = 0; i < (uint8_t)N_ARR(l2->l3_v6); i++){
        l3_ipv6_interface_t* v6 = l2->l3_v6[i];
        if (multicast){
            if (!ipv6_l3_is_active(v6) || ipv6_is_placeholder_gua(v6->ip)) continue;
            if (linkscope && !ipv6_is_linklocal(v6->ip)) continue;
        } else if (!ipv6_l3_is_ready(v6) || ipv6_cmp(v6->ip, ip6->dst) != 0) continue;

        l3_id_t l3_id = v6->l3_id;
        netpkt_t* l4pkt = netpkt_view(pkt, l4_off, l4_len);
        if (!l4pkt) {
            if (!multicast) return L4_INPUT_DROP;
            continue;
        }

        if (proto == PROTO_TCP) {
            return tcp_input(IP_VER6, ip6->src, ip6->dst, l3_id, l4pkt);
        }
        l4_input_result_t result = udp_input(IP_VER6, ip6->src, ip6->dst, l3_id, l4pkt, include_shared, &checksum_done);
        if (!multicast) return result;
        if (result == L4_INPUT_HANDLED) ret = result;
        include_shared = false;
    }
    return ret;
}

bool ipv6_send_packet(const uint8_t dst[16], uint8_t next_header, netpkt_t* pkt, const ip_tx_opts_t* opts, uint8_t hop_limit, uint8_t dontfrag, uint8_t dontroute) {
    if (!dst || !pkt) {
        if (pkt) netpkt_unref(pkt);
        return false;
    }
    if (next_header == PROTO_TCP && ipv6_is_multicast(dst)) {
        netpkt_unref(pkt);
        return false;
    }
    uint32_t seg_len = netpkt_len(pkt);
    if (!seg_len || seg_len > UINT16_MAX) {
        netpkt_unref(pkt);
        return false;
    }

    irq_flags_t irq = irq_save_disable(); //TODO lock
    ipv6_tx_plan_t plan;
    if (!ipv6_build_tx_plan(dst, opts, &plan)) {
        irq_restore(irq);
        netpkt_unref(pkt);
        return false;
    }

    l3_ipv6_interface_t* src_v6 = l3_v6(plan.l3_id);
    if (!ipv6_l3_is_ready(src_v6) || (opts && opts->l3_generation && opts->l3_generation != src_v6->generation)) {
        irq_restore(irq);
        netpkt_unref(pkt);
        return false;
    }

    uint8_t ifx = src_v6->l2->ifindex;
    uint8_t src[16];
    uint8_t nh[16];
    ipv6_cpy(src, plan.src_ip);
    ipv6_cpy(nh, dst);
    bool linklocal = ipv6_is_linklocal(dst);
    bool multicast = ipv6_is_multicast(dst);

    if (ipv6_is_linklocal(src) && !linklocal && !multicast) {
        irq_restore(irq);
        netpkt_unref(pkt);
        return false;
    }

    if (!linklocal && !multicast) {
        if (dontroute) {
            if (!ipv6_tx_plan_onlink(&plan, dst)) {
                irq_restore(irq);
                netpkt_unref(pkt);
                return false;
            }
        } else {
            if (!ipv6_next_hop_for_l3(plan.l3_id, dst, nh)) {
                irq_restore(irq);
                netpkt_unref(pkt);
                return false;
            }
            if (ipv6_is_linklocal(nh)) ndp_note_default_router(ifx, nh);
        }
    }

    l2_interface_t* l2 = src_v6->l2;
    uint8_t dst_mac[6];
    bool need_ndp = false;
    if (multicast) ipv6_multicast_mac(dst, dst_mac);
    else if (l2->link_kind == NET_LINK_LOOPBACK) mac_clear(dst_mac);
    else need_ndp = true;

    uint16_t mtu = l3_ipv6_effective_mtu(src_v6);
    if (mtu < IPV6_MIN_MTU) {
        irq_restore(irq);
        netpkt_unref(pkt);
        return false;
    }
    if (next_header != PROTO_TCP) {
        uint16_t path_mtu = pmtu_get(src_v6->l3_id, src_v6->epoch, IP_VER6, dst);
        if (path_mtu && path_mtu < mtu) mtu = path_mtu;
    }
    if (mtu < IPV6_MIN_MTU) mtu = IPV6_MIN_MTU;
    uint32_t hdr_len = (uint32_t)sizeof(ipv6_hdr_t);
    uint32_t total_l3 = hdr_len + seg_len;

    uint8_t packet_hops = hop_limit ? hop_limit : src_v6->l2->ipv6_default_hop_limit;
    if (!packet_hops) packet_hops = 64;
    uint32_t output = 0;
    if (multicast) {
        packet_hops = hop_limit ? hop_limit : 1;
        if (opts && opts->has_multicast_hops) packet_hops = opts->multicast_hops;
        bool configured = opts && opts->has_multicast_loop;
        bool enabled = configured && opts->multicast_loop;
        bool local_only = !packet_hops || (dst[1] & 0x0F) == 1;
        if (enabled && (local_only || l2->link_kind != NET_LINK_LOOPBACK) && l2_ipv6_mcast_has(l2, dst)) output = local_only ? NETPKT_F_LOOPBACK : NETPKT_F_MULTICAST_LOOP;
        else if (local_only || (configured && !enabled && l2->link_kind == NET_LINK_LOOPBACK)) {
            irq_restore(irq);
            netpkt_unref(pkt);
            return true;
        }
    }

    l3_id_t l3_id = src_v6->l3_id;
    uint32_t epoch = src_v6->epoch;
    uint32_t generation = l2->generation;
    uint32_t headroom = sizeof(eth_hdr_t);
    if (total_l3 > mtu && output != NETPKT_F_LOOPBACK && !dontfrag) { 
        headroom += network_get_header_size(ifx);
        if (l2->link_kind == NET_LINK_VLAN) headroom += ETH_VLAN_TAG_LEN;
    }
    irq_restore(irq);

    ipv6_hdr_t ip6;
    ip6.ver_tc_fl = bswap32(6 << 28);
    ip6.hop_limit = packet_hops;
    ipv6_cpy(ip6.src, src);
    ipv6_cpy(ip6.dst, dst);

    if (total_l3 <= mtu || output == NETPKT_F_LOOPBACK) {
        void* hdrp = netpkt_push_header(pkt, hdr_len);
        if (!hdrp) {
            netpkt_unref(pkt);
            return false;
        }

        ip6.payload_len = bswap16((uint16_t)seg_len);
        ip6.next_header = next_header;
        memcpy(hdrp, &ip6, sizeof(ip6));

        irq = irq_save_disable();
        l3_ipv6_interface_t* current = l3_v6(l3_id);
        bool ok = current && current->epoch == epoch && current->l2 == l2 && l2->generation == generation && ipv6_l3_is_ready(current) && ipv6_cmp(current->ip, src) == 0;
        netpkt_set_flags(pkt, output);
        if (ok) ok = need_ndp ? ndp_send_or_queue_on(ifx, nh, pkt) : eth_send_frame_on(ifx, ETHERTYPE_IPV6, dst_mac, pkt);
        else netpkt_unref(pkt);
        irq_restore(irq);
        return ok;
    }

    uint32_t frag_hdr_len = sizeof(ipv6_frag_hdr_t);
    if (dontfrag || (uint32_t)mtu < hdr_len + frag_hdr_len + 8u) {
        netpkt_unref(pkt);
        return false;
    }

    uint32_t max_chunk = ALIGN_DOWN(mtu - hdr_len - frag_hdr_len, 8);
    rng_t rng;
    rng_init_random(&rng);
    uint32_t ident = rng_next32(&rng);

    ip6.next_header = IPV6_NH_FRAGMENT;

    uint32_t off = 0;
    const uint8_t* data = (const uint8_t*)netpkt_data(pkt);
    bool ok = true;

    while (off < seg_len) {
        uint32_t remain = seg_len - off;
        uint32_t chunk = (remain > max_chunk)? max_chunk : remain;
        bool more = off + chunk < seg_len;

        uint32_t payload_len = frag_hdr_len + chunk;
        uint32_t frame_len = hdr_len + payload_len;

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

        ip6.payload_len = bswap16((uint16_t)payload_len);
        memcpy(buf, &ip6, sizeof(ip6));
        ipv6_frag_hdr_t fh;
        fh.next_header = next_header;
        fh.reserved = 0;
        uint16_t off_flags = off;
        if (more) off_flags |= 0x0001u;
        fh.offset_flags = bswap16(off_flags);
        fh.identification = bswap32(ident);
        memcpy((uint8_t*)buf + hdr_len, &fh, sizeof(fh));

        memcpy((uint8_t*)buf + hdr_len + sizeof(fh), data + off, chunk);

        irq = irq_save_disable();
        l3_ipv6_interface_t* current = l3_v6(l3_id);
        if (!current || current->epoch != epoch || current->l2 != l2 || l2->generation != generation || !ipv6_l3_is_ready(current) || ipv6_cmp(current->ip, src) != 0) {
            irq_restore(irq);
            netpkt_unref(fpkt);
            ok = false;
            break;
        }
        ok = need_ndp ? ndp_send_or_queue_on(ifx, nh, fpkt) : eth_send_frame_on(ifx, ETHERTYPE_IPV6, dst_mac, fpkt);
        irq_restore(irq);
        if (!ok) break;

        off += chunk;
    }

    if (output == NETPKT_F_MULTICAST_LOOP && ok && off == seg_len) {
        void* hdrp = netpkt_push_header(pkt, hdr_len);
        if (hdrp) {
            ip6.payload_len = bswap16((uint16_t)seg_len);
            ip6.next_header = next_header;
            memcpy(hdrp, &ip6, sizeof(ip6));
            irq = irq_save_disable();
            l3_ipv6_interface_t* current = l3_v6(l3_id);
            netpkt_set_flags(pkt, NETPKT_F_LOOPBACK);
            if (current && current->epoch == epoch && current->l2 == l2 && l2->generation == generation && ipv6_l3_is_ready(current) && ipv6_cmp(current->ip, src) == 0) eth_send_frame_on(ifx, ETHERTYPE_IPV6, dst_mac, pkt);
            else netpkt_unref(pkt);
            irq_restore(irq);
            return true;
        }
    }
    netpkt_unref(pkt);
    return ok && off == seg_len;
}

bool ipv6_scan_ext_headers(const netpkt_t* pkt, uint32_t end, uint32_t* l4_off, uint8_t* nh, uint32_t* nh_off, bool* router_alert, bool quote) {
    if (!pkt || !l4_off || !nh || *l4_off > end || end > netpkt_len(pkt)) return false;
    bool after_fragment = !quote && *l4_off != sizeof(ipv6_hdr_t);
    bool first = !after_fragment;
    bool frag_seen = false;
    bool router_alert_seen = false;
    if (first && router_alert) *router_alert = false;

    for(;;) {
        uint8_t h = *nh;
        uint8_t ext[2];
        uint32_t bytes;
        if (h == IPV6_NH_FRAGMENT) {
            if (!quote && !after_fragment) return true;
            if (!quote || frag_seen) return false;
            uint8_t frag[4];
            if (end - *l4_off < 8 || !netpkt_copyout(pkt, *l4_off, frag, sizeof(frag)) || (rd_be16(frag + 2) & 0xFFF8u)) return false;
            frag_seen = true;
            ext[0] = frag[0];
            bytes = 8;
        } else if (h == IPV6_NH_HOP_BY_HOP || h == IPV6_NH_ROUTING || h == IPV6_NH_DEST_OPTS || h == IPV6_NH_AH) {
            if (h == IPV6_NH_HOP_BY_HOP && !first) return false;
            if (h == IPV6_NH_AH && !quote) return false;
            if (end - *l4_off < sizeof(ext) || !netpkt_copyout(pkt, *l4_off, ext, sizeof(ext))) return false;
            bytes = h == IPV6_NH_AH ? (ext[1] + 2u) * 4 : (ext[1] + 1u)*8;
            if (bytes > end - *l4_off || (h == IPV6_NH_AH && (bytes < 12 || (bytes & 7)))) return false;

            if (h == IPV6_NH_ROUTING && !quote) {
                uint8_t seg_left;
                if (!netpkt_copyout(pkt, *l4_off + 3, &seg_left, 1) || seg_left) return false;
            }

            if (h == IPV6_NH_HOP_BY_HOP || h == IPV6_NH_DEST_OPTS) {
                uint32_t pos = 2;
                while (pos < bytes) {
                    uint8_t type;
                    if (!netpkt_copyout(pkt, *l4_off + pos, &type, 1)) return false;
                    if (!type) {
                        pos++;
                        continue;
                    }

                    uint8_t len;
                    if (bytes - pos < 2 || !netpkt_copyout(pkt, *l4_off + pos + 1, &len, 1) || len + 2u > bytes - pos) return false;
                    if (h == IPV6_NH_HOP_BY_HOP && type == 5) {
                        uint8_t value[2];
                        if (router_alert_seen || len != 2 || !netpkt_copyout(pkt, *l4_off + pos + 2, value, sizeof(value))) return false;
                        router_alert_seen = true;
                        if (router_alert) *router_alert = !value[0] && !value[1];
                    }
                    pos += len + 2;
                }
            }
        } else return true;

        first = false;
        if (nh_off) *nh_off = *l4_off;
        *nh = ext[0];
        *l4_off += bytes;
    }
}

static bool ipv6_unknown_nh(uint8_t ifindex, const ipv6_hdr_t* ip6, uint8_t nh, const uint8_t src_mac[6], netpkt_t* pkt, uint32_t nh_off) {
    if (nh == PROTO_TCP || nh == PROTO_UDP || nh == PROTO_ICMPV6 || nh == IPV6_NH_FRAGMENT) return false;
    if (nh == IPV6_NH_NO_NEXT || nh == IPV6_NH_ESP) return true;
    if (ipv6_is_multicast(ip6->dst) || ipv6_is_unspecified(ip6->src) || ipv6_is_multicast(ip6->src)) return true;
    l2_interface_t* l2 = l2_interface_find_by_index(ifindex);
    if (!l2) return true;
    bool local = false;
    for (uint8_t i = 0; i < (uint8_t)N_ARR(l2->l3_v6); i++) {
        l3_ipv6_interface_t* v6 = l2->l3_v6[i];
        if (ipv6_l3_is_ready(v6) && ipv6_cmp(v6->ip, ip6->dst) == 0) {
            local = true;
            break;
        }
    }
    if (!local) return true;
    uint8_t quote[IPV6_MIN_MTU - sizeof(ipv6_hdr_t) - sizeof(icmpv6_hdr_t) - 4];
    uint32_t len = ipv6_error_quote(pkt, quote, sizeof(quote));
    if (len) icmpv6_send_error(ifindex, ip6->dst, ip6->src, src_mac, 4, 1, nh_off, quote, len);
    return true;
}

void ipv6_input(uint8_t ifindex, netpkt_t* pkt, const uint8_t src_mac[6]) {
    if (!pkt) return;
    uint32_t ip_len = netpkt_len(pkt);
    if (ip_len < sizeof(ipv6_hdr_t)) return;

    ipv6_hdr_t ip6_;
    ipv6_hdr_t* ip6 = &ip6_;
    if (!netpkt_copyout(pkt, 0, ip6, sizeof(*ip6))) return;
    uint32_t v = bswap32(ip6->ver_tc_fl);
    if ((v >> 28) != 6) return;
    if (ipv6_is_multicast(ip6->src) || ipv6_is_unspecified(ip6->dst)) return;

    if (ipv6_is_loopback(ip6->src) || ipv6_is_loopback(ip6->dst)) {
        l2_interface_t* l2 = l2_interface_find_by_index(ifindex);
        if (!l2 || l2->link_kind != NET_LINK_LOOPBACK) return;
    }

    if (ipv6_is_multicast(ip6->dst) && (ip6->dst[1] & 0x0F) == 1 && !(netpkt_flags(pkt) & NETPKT_F_LOOPBACK)) return;

    if (g_reass_active) {
        uint32_t now = (uint32_t)get_time();
        for (uint32_t i = 0; i < (uint32_t)N_ARR(g_reass); i++) {
            reass_slot_t *s = &g_reass[i];
            if (!s->used) continue;
            l2_interface_t* bound = l2_interface_find_by_index(s->ifindex);
            if (!bound || bound->generation != s->generation) {
                reass_free(s);
                continue;
            }
            if (now - s->start_ms < 60000u) continue;
            if (s->have_first && s->first_pkt_len)
                icmpv6_send_error(s->ifindex, s->dst, s->src, s->first_src_mac, 3, 1, 0, s->first_pkt, s->first_pkt_len);
            reass_free(s);
        }
    }

    uint16_t payload_len = bswap16(ip6->payload_len);
    uint32_t total_len = sizeof(ipv6_hdr_t) + payload_len;
    if (total_len > ip_len || !netpkt_trim(pkt, total_len)) return;

    if (ipv6_is_linklocal(ip6->src) &&
        !ipv6_is_linklocal(ip6->dst) &&
        !ipv6_is_multicast(ip6->dst) &&
        ip6->next_header != PROTO_ICMPV6){
        bool dst_is_local = false;

        l2_interface_t* l2 = l2_interface_find_by_index(ifindex);
        if (l2) {
            for (int i = 0; i < (int)N_ARR(l2->l3_v6); i++) {
                l3_ipv6_interface_t* v6 = l2->l3_v6[i];
                if (!ipv6_l3_is_active(v6) || ipv6_is_placeholder_gua(v6->ip)) continue;
                if (ipv6_cmp(v6->ip, ip6->dst) == 0) {
                    dst_is_local = true;
                    break;
                }
            }
        }

        if (!dst_is_local) return;
    }

    uint32_t l4_off = sizeof(*ip6);
    uint32_t l4_len;

    if (ipv6_is_linklocal(ip6->dst) && !ipv6_is_unspecified(ip6->src) && !ipv6_is_linklocal(ip6->src)) return;

    uint8_t nh = ip6->next_header;
    bool router_alert = false;

    uint32_t nh_off = offsetof(ipv6_hdr_t, next_header);
    if (!ipv6_scan_ext_headers(pkt, total_len, &l4_off, &nh, &nh_off, &router_alert, false)) return;
    l4_len = total_len - l4_off;

    uint8_t inner_nh = 0;
    uint32_t ident = 0, off = 0, frag_off = 0, frag_len = 0;
    uint8_t more = 0;

    if (nh == IPV6_NH_FRAGMENT) {
        if (l4_len < sizeof(ipv6_frag_hdr_t)) return;

        ipv6_frag_hdr_t fh;
        if (!netpkt_copyout(pkt, l4_off, &fh, sizeof(fh))) return;
        inner_nh = fh.next_header;
        uint16_t off_flags = bswap16(fh.offset_flags);
        ident = bswap32(fh.identification);

        off = off_flags & 0xFFF8u;
        more = off_flags & 1u;

        frag_off = l4_off + sizeof(fh);
        frag_len = l4_len-sizeof(fh);

        if (!off && !more) {
            nh = inner_nh;
            nh_off = l4_off;
            l4_off = frag_off;
            if (!ipv6_scan_ext_headers(pkt, total_len, &l4_off, &nh, &nh_off, &router_alert, false)) return;
            l4_len = total_len - l4_off;
        }
    }

    if (nh == IPV6_NH_FRAGMENT) {
        if (!frag_len) return;

        bool bad_len = more && (frag_len & 7u);
        if (bad_len || off + frag_len > NET_FRAGBUF_DEFAULT_MAX_LEN - (off ? 0 : l4_off - sizeof(*ip6))) {
            uint8_t invoke_buf[sizeof(ipv6_hdr_t) + sizeof(ipv6_frag_hdr_t) + 8];
            uint32_t inv_len = ipv6_error_quote(pkt, invoke_buf, sizeof(invoke_buf));
            if (inv_len) icmpv6_send_error(ifindex, ip6->dst, ip6->src, src_mac, 4, 0, bad_len ? 4u : l4_off + 2, invoke_buf, inv_len);
            return;
        }

        l2_interface_t* l2 = l2_interface_find_by_index(ifindex);
        if (!l2) return;

        reass_slot_t* s = NULL;
        for (uint32_t i = 0; i < (uint32_t)N_ARR(g_reass); i++) {
            reass_slot_t *t = &g_reass[i];
            if (!t->used || t->ifindex != ifindex || t->generation != l2->generation || t->ident != ident) continue;
            if (ipv6_cmp(t->src, ip6->src) || ipv6_cmp(t->dst, ip6->dst)) continue;
            s = t;
            break;
        }

        if (!s) {
            for (uint32_t i = 0; i < (uint32_t)N_ARR(g_reass); i++) {
                reass_slot_t *t = &g_reass[i];
                if (t->used) continue;

                t->used = 1;
                g_reass_active++;
                t->ifindex = ifindex;
                t->generation = l2->generation;
                t->ident = ident;
                ipv6_cpy(t->src, ip6->src);
                ipv6_cpy(t->dst, ip6->dst);
                t->start_ms = (uint32_t)get_time();
                net_fragbuf_init(&t->frag);
                s = t;
                break;
            }
        }

        if (!s) return;

        if (!off) {
            uint32_t ulh_off = frag_off;
            nh_off = l4_off;
            bool valid = ipv6_scan_ext_headers(pkt, total_len, &ulh_off, &inner_nh, &nh_off, NULL, false);
            uint32_t ulh_len = total_len - ulh_off;
            if (valid && ipv6_unknown_nh(ifindex, ip6, inner_nh, src_mac, pkt, nh_off)) {
                reass_free(s);
                return;
            }
            if (valid) {
                if (inner_nh == PROTO_TCP) {
                    uint8_t doff;
                    valid = ulh_len >= 20 && netpkt_copyout(pkt, ulh_off + 12, &doff, 1) && (doff >> 4) >= 5 && ulh_len >= (uint32_t)(doff >> 4) * 4;
                } else if (inner_nh == PROTO_UDP) valid = ulh_len >= 8;
                else if (inner_nh == PROTO_ICMPV6) valid = ulh_len >= 4;
            }

            if (!valid) {
                uint8_t invoke_buf[sizeof(ipv6_hdr_t) + sizeof(ipv6_frag_hdr_t) + 64];
                uint32_t inv_len = ipv6_error_quote(pkt, invoke_buf, sizeof(invoke_buf));
                if (inv_len) icmpv6_send_error(ifindex, ip6->dst, ip6->src, src_mac, 4, 3, 0, invoke_buf, inv_len);
                reass_free(s);
                return;
            }

            if (!s->have_first) {
                uint32_t max_len = NET_FRAGBUF_DEFAULT_MAX_LEN - (l4_off - sizeof(*ip6));
                if (s->frag.max_end > max_len) {
                    reass_free(s);
                    return;
                }
                s->frag.max_len = max_len;
                s->next_header = inner_nh;
                s->l4_off = ulh_off - frag_off;
                s->first_pkt_len = ipv6_error_quote(pkt, s->first_pkt, sizeof(s->first_pkt));
                if (!s->first_pkt_len) {
                    reass_free(s);
                    return;
                }
                mac_copy(s->first_src_mac, src_mac);
                s->first_hop_limit = ip6->hop_limit;
                s->first_router_alert = router_alert;
                s->have_first = 1;
            }
        }

        if (!net_fragbuf_add(&s->frag, pkt, frag_off, off, frag_len, more)) {
            reass_free(s);
            return;
        }
        if (!s->have_first || !net_fragbuf_complete(&s->frag)) return;

        uint32_t payload_off = s->l4_off;
        uint32_t payload_size = s->frag.total_len - payload_off;
        netpkt_t* reassembled = net_fragbuf_take_packet(&s->frag);
        if (reassembled) {
            if (s->next_header == PROTO_ICMPV6) {
                netpkt_t* l4pkt = netpkt_view(reassembled, payload_off, payload_size);
                if (l4pkt) icmpv6_input(ifindex, ip6->src, ip6->dst, s->first_hop_limit, s->first_router_alert, s->first_src_mac, l4pkt);
            } else if (ipv6_deliver_l4(ifindex, reassembled, payload_off, payload_size, s->next_header, ip6) == L4_INPUT_NO_LISTENER && s->next_header == PROTO_UDP) {
                icmpv6_send_error(ifindex, ip6->dst, ip6->src, s->first_src_mac, ICMPV6_DEST_UNREACH, ICMPV6_CODE_PORT_UNREACH, 0, s->first_pkt, s->first_pkt_len);
            }

            netpkt_unref(reassembled);
        }
        reass_free(s);
        return;
    }

    if (ipv6_unknown_nh(ifindex, ip6, nh, src_mac, pkt, nh_off)) return;
    if (nh == PROTO_ICMPV6) {
        netpkt_t* l4pkt = netpkt_view(pkt, l4_off, l4_len);
        if (l4pkt) icmpv6_input(ifindex, ip6->src, ip6->dst, ip6->hop_limit, router_alert, src_mac, l4pkt);
        return;
    }

    if (ipv6_deliver_l4(ifindex, pkt, l4_off, l4_len, nh, ip6) == L4_INPUT_NO_LISTENER && nh == PROTO_UDP) {
        uint8_t invoke_buf[IPV6_MIN_MTU - sizeof(ipv6_hdr_t) - sizeof(icmpv6_hdr_t) - 4];
        uint32_t inv_len = ipv6_error_quote(pkt, invoke_buf, sizeof(invoke_buf));
        if (inv_len) icmpv6_send_error(ifindex, ip6->dst, ip6->src, src_mac, ICMPV6_DEST_UNREACH, ICMPV6_CODE_PORT_UNREACH, 0, invoke_buf, inv_len);
    }
}