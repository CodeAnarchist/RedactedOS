#include "eth.h"
#include "networking/interface_manager.h"
#include "networking/network.h"
#include "arp.h"
#include "exceptions/irq.h"
#include "std/memory.h"
#include "networking/internet_layer/ipv4.h"
#include "networking/internet_layer/ipv6.h"

uint16_t eth_parse_type(const netpkt_t* pkt){
    uint16_t type = 0;
    if (!pkt || !netpkt_copyout(pkt, offsetof(eth_hdr_t, ethertype), &type, sizeof(type))) return 0;
    return rd_be16(&type);
}

bool eth_parse_vlan(const netpkt_t* pkt, uint16_t* vlan_id, uint16_t* inner_type) {
    uint8_t tag[ETH_VLAN_TAG_LEN];
    if (!pkt || !vlan_id || !inner_type || !netpkt_copyout(pkt, sizeof(eth_hdr_t), tag, sizeof(tag))) return false;
    *vlan_id = rd_be16(tag) & 0x0FFF;
    *inner_type = rd_be16(tag + 2);
    return true;
}

bool eth_send_frame_on(uint8_t ifindex, uint16_t ethertype, const uint8_t dst_mac[MAC_ADDR_LEN], netpkt_t* pkt){
    if (!pkt) return false;
    irq_flags_t irq = irq_save_disable();
    l2_interface_t* itf = l2_interface_find_by_index(ifindex);

    const uint8_t* src_mac = dst_mac && l2_interface_is_operational(itf) ? network_get_mac(ifindex) : 0;
    if (!src_mac) {
        irq_restore(irq);
        netpkt_unref(pkt);
        return false;
    }

    bool tagged = itf->link_kind == NET_LINK_VLAN;
    uint32_t generation = itf->generation;
    uint16_t vlan_id = itf->vlan_id;
    uint32_t flags = netpkt_flags(pkt);
    bool local_only = flags & NETPKT_F_LOOPBACK;
    bool replicate = (flags & NETPKT_F_MULTICAST_LOOP) && !local_only && itf->link_kind != NET_LINK_LOOPBACK;
    if (flags & NETPKT_F_MULTICAST_LOOP) netpkt_set_flags(pkt, flags & ~NETPKT_F_MULTICAST_LOOP);
    uint32_t driver_headroom = local_only ? 0 : network_get_header_size(ifindex);
    uint8_t hdr[sizeof(eth_hdr_t) + ETH_VLAN_TAG_LEN];
    mac_copy(hdr, dst_mac);
    mac_copy(hdr + MAC_ADDR_LEN, src_mac);
    irq_restore(irq);

    uint32_t head_size = sizeof(eth_hdr_t) + (tagged ? ETH_VLAN_TAG_LEN : 0);
    if (tagged) {
        wr_be16(hdr + 12, ETHERTYPE_VLAN1Q);
        wr_be16(hdr + 14, vlan_id);
        wr_be16(hdr + 16, ethertype);
    } else wr_be16(hdr + 12, ethertype);
    if (driver_headroom && netpkt_headroom(pkt) < head_size + driver_headroom && !netpkt_ensure_headroom(pkt, head_size + driver_headroom)) {
        netpkt_unref(pkt);
        return false;
    }

    uint8_t* hdrp = netpkt_push_header(pkt, head_size);
    if (!hdrp) {
        netpkt_unref(pkt);
        return false;
    }

    memcpy(hdrp, hdr, head_size);
    netpkt_t* local = replicate ? netpkt_view(pkt, 0, netpkt_len(pkt)) : NULL;
    if (local) netpkt_set_flags(local, NETPKT_F_LOOPBACK);
    irq = irq_save_disable();
    itf = l2_interface_find_by_index(ifindex);

    bool ok = false;
    if (l2_interface_is_operational(itf) && itf->generation == generation) {
        ok = net_tx_packet_on(ifindex, pkt) == 0;
        if (ok && local && net_tx_packet_on(ifindex, local) == 0) local = NULL;
    }
    irq_restore(irq);
    if (!ok) netpkt_unref(pkt);
    if (local) netpkt_unref(local);
    return ok;
}

void eth_input(uint8_t ifindex, netpkt_t* pkt) {
    l2_interface_t* input = l2_interface_find_by_index(ifindex);
    if (!pkt || !l2_interface_is_operational(input)) return;

    eth_hdr_t eth;
    if (!netpkt_copyout(pkt, 0, &eth, sizeof(eth))) return;

    uint16_t type = bswap16(eth.ethertype);
    l2_interface_t *logical = input;
    uint32_t header_size = sizeof(eth_hdr_t);

    if (type == ETHERTYPE_VLAN1Q) {
        if (input->dev_kind != NET_DEV_ETH || input->link_kind != NET_LINK_DIRECT) return;
        uint16_t vid = 0;
        if (!eth_parse_vlan(pkt, &vid, &type) || vid == 4095) return;
        logical = vid ? l2_vlan_find(ifindex, vid) : input;
        if (!logical || !l2_interface_is_operational(logical)) return;
        header_size += ETH_VLAN_TAG_LEN;
    }

    if (!netpkt_pull(pkt, header_size)) return;
    switch (type) {
        case ETHERTYPE_ARP:
            arp_input(logical->ifindex, eth.src_mac, pkt);
            break;
        case ETHERTYPE_IPV4:
            ipv4_input(logical->ifindex, pkt);
            break;
        case ETHERTYPE_IPV6:
            ipv6_input(logical->ifindex, pkt, eth.src_mac);
            break;
        case ETHERTYPE_VLAN1AD:
            break;
        default:
            break;
    }
}
