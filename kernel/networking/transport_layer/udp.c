#include "udp.h"
#include "net/checksums.h"
#include "networking/interface_manager.h"
#include "networking/internet_layer/ipv4.h"
#include "networking/internet_layer/ipv6.h"
#include "networking/transport_layer/socket_bind.h"
#include "networking/transport_layer/csocket_udp.h"
#include "std/memory.h"
#include "types.h"
#include "networking/internet_layer/ipv4_utils.h"
#include "networking/internet_layer/ipv6_utils.h"

size_t create_udp_segment(uintptr_t buf, const net_l4_endpoint *src, const net_l4_endpoint *dst, sizedptr payload) {
    if (!buf || !src || !dst || src->ver != dst->ver) return 0;
    if ((src->ver != IP_VER4 && src->ver != IP_VER6) || (payload.size && !payload.ptr)) return 0;
    if (payload.size > UINT16_MAX - sizeof(udp_hdr_t)) return 0;

    uint8_t* udp = (uint8_t*)buf;
    uint16_t full_len = (uint16_t)(sizeof(udp_hdr_t) + payload.size);
    wr_be16(udp + offsetof(udp_hdr_t, src_port), src->port);
    wr_be16(udp + offsetof(udp_hdr_t, dst_port), dst->port);
    wr_be16(udp + offsetof(udp_hdr_t, length), full_len);
    wr_be16(udp + offsetof(udp_hdr_t, checksum), 0);
    if (payload.size) memcpy(udp + sizeof(udp_hdr_t), (const void*)payload.ptr, payload.size);

    uint16_t checksum = 0;
    if (src->ver == IP_VER4) {
        uint32_t src_ip = be32(rd_be32(src->ip));
        uint32_t dst_ip = be32(rd_be32(dst->ip));
        checksum = checksum16_pipv4(src_ip, dst_ip, PROTO_UDP, (const uint8_t *)buf, full_len);
    } else checksum = checksum16_pipv6(src->ip, dst->ip, PROTO_UDP, (const uint8_t *)buf, full_len);

    wr_be16(udp + offsetof(udp_hdr_t, checksum), checksum ? checksum : UINT16_MAX);
    return full_len;
}

bool udp_send_segment(const net_l4_endpoint *src, const net_l4_endpoint *dst, sizedptr payload, const ip_tx_opts_t* tx_opts, uint8_t ttl, uint8_t dontfrag, uint8_t dontroute) {
    if (!src || !dst || src->ver != dst->ver) return false;
    if ((src->ver != IP_VER4 && src->ver != IP_VER6) || (payload.size && !payload.ptr)) return false;
    if (payload.size > UINT16_MAX - sizeof(udp_hdr_t)) return false;
    if (src->ver == IP_VER4 && payload.size > UINT16_MAX - sizeof(udp_hdr_t) - sizeof(ipv4_hdr_t)) return false;

    uint32_t udp_len = (uint32_t)(sizeof(udp_hdr_t) + payload.size);
    uint32_t headroom = (uint32_t)sizeof(eth_hdr_t) + (uint32_t)(src->ver == IP_VER4 ? sizeof(ipv4_hdr_t) : sizeof(ipv6_hdr_t));
    netpkt_t* pkt = netpkt_alloc(udp_len, headroom, 0);
    if (!pkt) return false;
    void* buf = netpkt_put(pkt, udp_len);
    if (!buf) {
        netpkt_unref(pkt);
        return false;
    }

    if (!create_udp_segment((uintptr_t)buf, src, dst, payload)) {
        netpkt_unref(pkt);
        return false;
    }

    uint32_t dst_ip = dst->ver == IP_VER4 ? be32(rd_be32(dst->ip)) : 0;
    bool multicast = dst->ver == IP_VER4 ? ipv4_is_multicast(dst_ip) : ipv6_is_multicast(dst->ip);
    
    uint8_t ip_hops = multicast ? 0 : ttl;
    if (src->ver == IP_VER4) return ipv4_send_packet(dst_ip, PROTO_UDP, pkt, tx_opts, ip_hops, dontfrag, dontroute);
    return ipv6_send_packet(dst->ip, PROTO_UDP, pkt, tx_opts, ip_hops, dontfrag, dontroute);
}

l4_input_result_t udp_input(ip_version_t ipver, const void *src_ip_addr, const void *dst_ip_addr, l3_id_t l3_id, netpkt_t* pkt, bool include_shared, bool* checksum_done) {
    if (!pkt) return L4_INPUT_DROP;
    if (!src_ip_addr || !dst_ip_addr || (ipver != IP_VER4 && ipver != IP_VER6)) {
        netpkt_unref(pkt);
        return L4_INPUT_DROP;
    }
    udp_hdr_t hdr;
    if (!netpkt_copyout(pkt, 0, &hdr, sizeof(hdr))) {
        netpkt_unref(pkt);
        return L4_INPUT_DROP;
    }
    uint16_t total = bswap16(hdr.length);
    if (total < sizeof(hdr) || total > netpkt_len(pkt)) {
        netpkt_unref(pkt);
        return L4_INPUT_DROP;
    }
    uint32_t payload_len = total - sizeof(hdr);
    uint32_t dst4 = ipver == IP_VER4 ? be32(rd_be32(dst_ip_addr)) : 0;

    if (ipver == IP_VER6 && !hdr.checksum) {
        netpkt_unref(pkt);
        return L4_INPUT_DROP;
    }
    if (hdr.checksum && (!checksum_done || !*checksum_done)) {
        const uint8_t* data = (const uint8_t*)netpkt_data(pkt);
        uint16_t checksum;
        if (ipver == IP_VER4) {
            uint32_t src_ip = be32(rd_be32(src_ip_addr));
            checksum = checksum16_pipv4(src_ip, dst4, PROTO_UDP, data, total);
        } else checksum = checksum16_pipv6(src_ip_addr, dst_ip_addr, PROTO_UDP, data, total);
        if (checksum) {
            netpkt_unref(pkt);
            return L4_INPUT_DROP;
        }
    }

    if (checksum_done) *checksum_done = true;

    uint16_t dst_port = bswap16(hdr.dst_port);
    uint16_t src_port = bswap16(hdr.src_port);

    l3_ipv4_interface_t *v4 = NULL;
    l3_ipv6_interface_t *v6 = NULL;

    if (ipver == IP_VER4) v4 = l3_v4(l3_id);
    else v6 = l3_v6(l3_id);

    if (!v4 && !v6) {
        netpkt_unref(pkt);
        return L4_INPUT_DROP;
    }

    uint8_t ifx = 0;
    if (v4 && v4->l2) ifx = v4->l2->ifindex;
    else if (v6 && v6->l2) ifx = v6->l2->ifindex;

    bool fanout = false;
    if (ipver == IP_VER4) {
        fanout = ipv4_is_multicast(dst4) || ipv4_is_limited_broadcast(dst4) || (v4 && dst4 == v4->broadcast);
    } else fanout = ipv6_is_multicast(dst_ip_addr);

    socket_bind_iter_t iter = {0};
    ksocket_t* socket;
    if (fanout) socket = socket_bind_udp_next_fanout(ipver, l3_id, ifx, dst_ip_addr, dst_port, include_shared, &iter);
    else socket = socket_bind_lookup(PROTO_UDP, ipver, l3_id, ifx, src_ip_addr, src_port, dst_ip_addr, dst_port);
    if (!socket) {
        netpkt_unref(pkt);
        return L4_INPUT_NO_LISTENER;
    }

    if (!netpkt_pull(pkt, sizeof(hdr)) || !netpkt_trim(pkt, payload_len)) {
        socket_core_put(socket);
        netpkt_unref(pkt);
        return L4_INPUT_DROP;
    }

    do {
        socket_udp_input(socket, ipver, l3_id, src_ip_addr, dst_ip_addr, pkt, src_port, dst_port);
        socket_core_put(socket);
        if (!fanout) break;
        socket = socket_bind_udp_next_fanout(ipver, l3_id, ifx, dst_ip_addr, dst_port, include_shared, &iter);
    } while (socket);

    netpkt_unref(pkt);
    return L4_INPUT_HANDLED;
}
