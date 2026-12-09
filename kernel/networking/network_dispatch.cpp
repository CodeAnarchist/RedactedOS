#include "network_dispatch.hpp"
#include "drivers/net_bus.hpp"
#include "networking/link_layer/eth.h"
#include "std/memory.h"
#include "console/kio.h"
#include "networking/internet_layer/ipv4_utils.h"
#include "networking/internet_layer/ipv6_utils.h"
#include "networking/netpkt.h"
#include "networking/link_layer/link_utils.h"
#include "networking/transport_layer/csocket_packet.h"
#include "networking/transport_layer/socket_core.h"
#include "exceptions/irq.h"
#include "exceptions/timer.h"
#include "alloc/allocate.h"
#include "alloc/allocator.hpp"

#define TASK_QUANTUM 32
#define TASK_BATCH_LIMIT 256
#define TX_QUEUE_CAPACITY 1023

inline const NetworkDispatch::NICCtx* NetworkDispatch::nic_for_l2(const l2_interface_t* l2) const {
    if (!l2 || l2->nic_id >= nic_num) return nullptr;
    const NICCtx* nic = &nics[l2->nic_id];
    return nic->l2_ifindex == l2_physical_ifindex(l2) ? nic : nullptr;
}

static uint16_t nic_base_metric(NetDevKind kind, uint32_t speed, uint8_t duplex, uint16_t mtu) {
    if (kind == NET_DEV_LOOPBACK) return 0;
    uint16_t type_cost = 30;
    if (kind == NET_DEV_ETH) type_cost = 20;
    else if (kind == NET_DEV_WIFI) type_cost = 40;

    uint16_t speed_cost = 40;
    if (speed == 0xFFFFFFFFu) speed_cost = 10;
    else if (speed >= 40000u) speed_cost = 0;
    else if (speed >= 10000u) speed_cost = 2;
    else if (speed >= 1000u) speed_cost = 5;
    else if (speed >= 100u) speed_cost = 15;

    uint16_t duplex_cost = 5;
    if (duplex == 1) duplex_cost = 0;
    else if (duplex == 0) duplex_cost = 20;

    uint16_t mtu_cost = 100;
    if (mtu >= 9000u) mtu_cost = 0;
    else if (mtu >= 2000u) mtu_cost = 3;
    else if (mtu >= 1500u) mtu_cost = 5;
    else if (mtu >= 576u) mtu_cost = 15;

    return (uint16_t)(type_cost + speed_cost + duplex_cost + mtu_cost);
}

NetworkDispatch::NetworkDispatch() : nic_num(0)
{
    cring_init(&loop_rx, loop_storage, N_ARR(loop_storage), sizeof(PacketEntry));
}

bool NetworkDispatch::init()
{
    if (net_bus_init() <= 0) return false;
    if (!register_all_from_bus()) return false;

    ifmgr_autoconfig_all_l2();

    dump_interfaces();

    return nic_num > 0;
}

bool NetworkDispatch::enqueue_packet(uint8_t ifindex, netpkt_t* pkt)
{
    if (!pkt || netpkt_len(pkt) < sizeof(eth_hdr_t)) return false;
    irq_flags_t irq = irq_save_disable();
    l2_interface_t* l2 = l2_interface_find_by_index(ifindex);
    void* slot = nullptr;
    uint32_t flags = netpkt_flags(pkt);
    if (!(flags & NETPKT_F_MULTICAST_LOOP) && l2_interface_is_operational(l2)) {
        CRingBuffer* q = &loop_rx;
        if (l2->link_kind != NET_LINK_LOOPBACK && !(flags & NETPKT_F_LOOPBACK)) q = nic_for_l2(l2) ? &nics[l2->nic_id].tx : nullptr;
        if (q && q->buffer) slot = cring_push_slot(q);
        if (slot) new (slot) PacketEntry{pkt, l2->generation, ifindex};
    }
    irq_restore(irq);
    return slot != nullptr;
}

void NetworkDispatch::update_links() {
    for (size_t n = 0; n < nic_num; n++) {
        NICCtx* nic = &nics[n];
        if (!nic->tx.buffer) continue;
        l2_interface_t* l2 = l2_interface_find_by_index(nic->l2_ifindex);
        if (!l2 || l2->link_kind != NET_LINK_DIRECT) continue;

        bool up = nic->drv->get_carrier_up();
        uint32_t speed = nic->drv->get_speed_mbps();
        uint8_t duplex = nic->drv->get_duplex();
        uint16_t mtu = nic->drv->get_mtu();
        uint16_t metric = nic_base_metric(l2->dev_kind, speed, duplex, mtu);
        nic->speed_mbps = speed;
        nic->duplex_mode = duplex;
        if (metric != nic->auto_metric) {
            nic->auto_metric = metric;
            l2_interface_set_metric(l2->ifindex, metric, 1);
            for (uint8_t ix = 1; ix <= MAX_L2_INTERFACES; ix++) {
                l2_interface_t* child = l2_interface_find_by_index(ix);
                if (!child || child->link_kind != NET_LINK_VLAN || child->parent_ifindex != l2->ifindex) continue;
                l2_interface_set_metric(ix, metric, 1);
            }
        }
        l2_interface_update_link(l2->ifindex, up);
    }

    for (uint8_t ix = 1; ix <= MAX_L2_INTERFACES; ix++) {
        l2_interface_t* l2 = l2_interface_find_by_index(ix);
        if (l2 && l2->mcast_refresh) socket_core_mcast_refresh(ix);
    }
}

int NetworkDispatch::net_task()
{
    size_t first = 0;
    uint64_t last_carrier_poll = timer_now_msec();
    for (;;) {
        bool did_work = false;
        uint16_t rx_done[MAX_NIC] = {};
        uint16_t tx_done[MAX_NIC+1] = {};
        bool progress;

        do {
            uint64_t now = timer_now_msec();
            if (now - last_carrier_poll >= 250) { //TODO nic event
                last_carrier_poll = now;
                update_links();
            }
            progress = false;
            for (size_t step = 0; step <= nic_num; step++) {
                size_t n = step ? first + step - 1 : MAX_NIC;
                if (step && n >= nic_num) n -= nic_num;
                NICCtx* nic = step ? &nics[n] : nullptr;
                if (nic && !nic->tx.buffer) continue;
                CRingBuffer* q = nic ? &nic->tx : &loop_rx;
                NetDriver* driver = nic ? nic->drv : nullptr;

                if (driver) {
                    for (uint16_t round = 0; round < TASK_QUANTUM && rx_done[n] < TASK_BATCH_LIMIT; round++, rx_done[n]++) {
                        netpkt_t* pkt = driver->handle_receive_packet();
                        if (!pkt) break;
                        if (netpkt_len(pkt) >= sizeof(eth_hdr_t)) {
                            socket_packet_input(nic->l2_ifindex, pkt);
                            eth_input(nic->l2_ifindex, pkt);
                        }
                        netpkt_unref(pkt);
                        progress = true;
                    }
                    driver->complete_rx_batch();
                    driver->handle_sent_packet();
                }

                for (uint16_t round = 0; round < TASK_QUANTUM && tx_done[n] < TASK_BATCH_LIMIT; round++, tx_done[n]++) {
                    irq_flags_t irq = irq_save_disable(); //TODO lock
                    PacketEntry* e = (PacketEntry*)cring_front(q);
                    if (!e) {
                        irq_restore(irq);
                        break;
                    }

                    netpkt_t* pkt = e->pkt;
                    l2_interface_t* l2 = l2_interface_find_by_index(e->ifindex);
                    bool valid = l2_interface_is_operational(l2) && l2->generation == e->generation;
                    netdev_tx_result_t rc = valid && driver ? driver->send_packet(pkt) : NETDEV_TX_DROP;
                    if (rc == NETDEV_TX_BUSY) {
                        irq_restore(irq);
                        break;
                    }
                    cring_drop(q);
                    if (valid && !driver) {
                        uint8_t ifindex = l2->ifindex;
                        uint8_t physical = l2_physical_ifindex(l2);
                        bool loopback = l2->link_kind == NET_LINK_LOOPBACK;
                        if (loopback) irq_restore(irq);
                        netpkt_set_flags(pkt, NETPKT_F_LOOPBACK);
                        if (loopback) socket_packet_input(ifindex, pkt);
                        eth_input(physical, pkt);
                        if (!loopback) irq_restore(irq);
                    } else irq_restore(irq);

                    if (rc != NETDEV_TX_OK) netpkt_unref(pkt);
                    progress = true;
                }
                if (driver) driver->complete_tx_batch();
            }
            did_work |= progress;
        } while (progress);
        first++;
        if (first >= nic_num) first = 0;

        if (!did_work) msleep(1);//TODO: manage it with an event
    }
}

const char* NetworkDispatch::ifname(uint8_t ifindex) const
{
    l2_interface_t* l2 = l2_interface_find_by_index(ifindex);
    return l2 ? l2->name : nullptr;
}

const uint8_t* NetworkDispatch::mac(uint8_t ifindex) const
{
    const NICCtx* nic = nic_for_l2(l2_interface_find_by_index(ifindex));
    return nic ? nic->mac_addr : 0;
}

uint16_t NetworkDispatch::device_mtu(uint8_t ifindex) const
{
    const NICCtx* nic = nic_for_l2(l2_interface_find_by_index(ifindex));
    return nic ? nic->drv->get_mtu() : 0;
}

uint16_t NetworkDispatch::header_size(uint8_t ifindex) const 
{
    const NICCtx* nic = nic_for_l2(l2_interface_find_by_index(ifindex));
    return nic ? nic->hdr_sz : 0;
}

NetDriver* NetworkDispatch::driver_at(uint8_t ifindex) const
{
    const NICCtx* nic = nic_for_l2(l2_interface_find_by_index(ifindex));
    return nic ? nic->drv : nullptr;
}

bool NetworkDispatch::register_all_from_bus() {
    int n = net_bus_count();
    uint8_t lo_ifindex = 0;

    for (int i = 0; i < n && nic_num < MAX_NIC; i++) {
        NetDriver* drv = net_bus_driver(i);
        const char* name = net_bus_ifname(i);
        if (!name) continue;
        NetDevKind kd = net_bus_get_kind(i);

        NICCtx* c = &nics[nic_num];
        if (kd == NET_DEV_LOOPBACK) {
            if (lo_ifindex) continue;
            if (!drv) drv = &loopback_driver;
        } else {
            if (!drv) continue;
            void* storage = zalloc(TX_QUEUE_CAPACITY * sizeof(PacketEntry));
            if (!storage) continue;
            cring_init(&c->tx, storage, TX_QUEUE_CAPACITY, sizeof(PacketEntry));
        }
        c->drv = drv;

        strncpy(c->hwname_str, net_bus_hw_ifname(i), sizeof(c->hwname_str) - 1);
        c->hwname_str[sizeof(c->hwname_str) - 1] = 0;
        net_bus_get_mac(i, c->mac_addr);
        c->hdr_sz = net_bus_get_header_size(i);
        c->speed_mbps = net_bus_get_speed_mbps(i);
        c->duplex_mode = net_bus_get_duplex(i);
        c->auto_metric = nic_base_metric(kd, c->speed_mbps, c->duplex_mode, net_bus_get_mtu(i));

        uint8_t ix = l2_interface_create(name, (uint8_t)nic_num, c->auto_metric, kd);
        if (ix) {
            c->l2_ifindex = ix;
            if (kd == NET_DEV_LOOPBACK) lo_ifindex = ix;
            else l2_interface_update_link(ix, drv->get_carrier_up());
            nic_num++;
            if (l2_interface_set_up(ix, true)) continue;
            if (!l2_interface_destroy(ix)) continue;
            nic_num--;
            if (kd == NET_DEV_LOOPBACK) lo_ifindex = 0;
        }
        if (c->tx.buffer) release(c->tx.buffer);
        *c = {};
    }
    if (lo_ifindex) l3_init_localhost(lo_ifindex);
    return nic_num > 0;
}

void NetworkDispatch::dump_interfaces()
{
    kprintf("[net]interface dump start");

    for (uint8_t ifx = 1; ifx <= MAX_L2_INTERFACES; ifx++){
        l2_interface_t* l2 = l2_interface_find_by_index(ifx);
        if (!l2) continue;

        const NICCtx* nic = nic_for_l2(l2);
        kprintf("int l2 %u: name=%s up=%u carrier=%u oper=%u gen=%u dev=%u link=%u parent=%u vlan=%u mtu=%u ipv4_count=%u ipv6_count=%u arp=%x nd=%x mcast4=%u mcast6=%u",
                (unsigned)ifx, l2->name, l2->is_up?1:0, (unsigned)l2->carrier_up, (unsigned)l2_interface_is_operational(l2), (unsigned)l2->generation,
                (unsigned)l2->dev_kind, (unsigned)l2->link_kind, (unsigned)l2->parent_ifindex,
                (unsigned)l2->vlan_id, (unsigned)(nic ? nic->drv->get_mtu() : 0),
                (unsigned)l2->ipv4_count, (unsigned)l2->ipv6_count,
                (uint64_t)(uintptr_t)l2->arp_table, (uint64_t)(uintptr_t)l2->nd_table,
                (unsigned)l2->ipv4_mcast_count, (unsigned)l2->ipv6_mcast_count);

        if (nic){
            char macs[18];
            mac_to_string(nic->mac_addr, macs);

            const char* dpx = "unknown";
            if (nic->duplex_mode == 0) dpx = "half";
            else if (nic->duplex_mode == 1) dpx = "full";

            kprintf(" driver: nic_id=%u ifname=%s hw=%s hdr=%u mac=%s drv=%x spd=%u dup=%s",
                    (unsigned)l2->nic_id, l2->name,
                    nic->hwname_str[0] ? nic->hwname_str : "(null)",
                    (unsigned)nic->hdr_sz, macs, (uint64_t)(uintptr_t)nic->drv,
                    (unsigned)nic->speed_mbps, dpx);
        } else {
            kprintf(" driver: none");
        }

        kprintf(" int ipv4:");
        for (int s = 0; s < (int)MAX_IPV4_PER_INTERFACE; ++s){
            l3_ipv4_interface_t* v4 = l2->l3_v4[s];
            if (!v4) continue;

            char ip[16], mask[16], gw[16], bc[16];
            ipv4_to_string(v4->ip, ip);
            ipv4_to_string(v4->mask, mask);
            ipv4_to_string(v4->gw, gw);
            ipv4_to_string(v4->broadcast, bc);

            char dns0[16], dns1[16], ntp0[16], ntp1[16];
            if (v4->runtime_opts_v4.dns[0]) ipv4_to_string(v4->runtime_opts_v4.dns[0], dns0); else { dns0[0]='-'; dns0[1]=0; }
            if (v4->runtime_opts_v4.dns[1]) ipv4_to_string(v4->runtime_opts_v4.dns[1], dns1); else { dns1[0]='-'; dns1[1]=0; }
            if (v4->runtime_opts_v4.ntp[0]) ipv4_to_string(v4->runtime_opts_v4.ntp[0], ntp0); else { ntp0[0]='-'; ntp0[1]=0; }
            if (v4->runtime_opts_v4.ntp[1]) ipv4_to_string(v4->runtime_opts_v4.ntp[1], ntp1); else { ntp1[0]='-'; ntp1[1]=0; }

            kprintf("  - slot=%u l3_id=%u mode=%i ip=%s mask=%s gw=%s bcast=%s "
                    "mtu=%u dns=[%s,%s] ntp=[%s,%s] xid=%u lease=%us t1=%us t2=%us localhost=%u",
                    (unsigned)s, (unsigned)v4->l3_id, (int)v4->mode,
                    ip, mask, gw, bc,
                    (unsigned)v4->runtime_opts_v4.mtu,
                    dns0, dns1,
                    ntp0, ntp1,
                    (unsigned)v4->runtime_opts_v4.xid,
                    (unsigned)v4->runtime_opts_v4.lease,
                    (unsigned)v4->runtime_opts_v4.t1,
                    (unsigned)v4->runtime_opts_v4.t2,
                    v4->is_localhost ? 1u : 0u);
        }


        kprintf(" int ipv6:");
        for (int s = 0; s < (int)MAX_IPV6_PER_INTERFACE; s++){
            l3_ipv6_interface_t* v6 = l2->l3_v6[s];
            if (!v6) continue;

            char ip6[41], gw6[41];
            ipv6_to_string(v6->ip, ip6, (int)sizeof(ip6));
            ipv6_to_string(v6->gateway, gw6, (int)sizeof(gw6));

            uint32_t llc = (v6->kind & IPV6_ADDRK_LINK_LOCAL) ? 1u : 0u;
            uint32_t gua = (v6->kind & IPV6_ADDRK_GLOBAL) ? 1u : 0u;
            uint32_t en = (v6->cfg != IPV6_CFG_DISABLE) ? 1u : 0u;

            kprintf("  - slot=%u l3_id=%u kind=%u cfg=%i llc=%u gua=%u en=%u ip=%s/%u gw=%s vlft=%u plft=%u tsc=%u localhost=%u",
                    (unsigned)s, (unsigned)v6->l3_id, (unsigned)v6->kind, (int)v6->cfg, llc, gua, en,
                    ip6, (unsigned)v6->prefix_len, gw6,
                    (unsigned)v6->valid_lifetime, (unsigned)v6->preferred_lifetime, (unsigned)v6->timestamp_created,
                    v6->is_localhost?1:0);
        }
    }

    kprintf("[net]interface dump end");
}