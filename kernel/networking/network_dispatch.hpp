#pragma once
#include "types.h"
#include "drivers/net_driver.hpp"
#include "drivers/loopback/loopback_driver.hpp"
#include "net/network_types.h"
#include "interface_manager.h"
#include "data/struct/ring_buffer.h"

class NetworkDispatch {
public:
    NetworkDispatch();
    bool init();

    bool enqueue_packet(uint8_t ifindex, netpkt_t* pkt);

    int net_task();
    const char* ifname(uint8_t ifindex) const;
    const uint8_t* mac(uint8_t ifindex) const;
    uint16_t device_mtu(uint8_t ifindex) const;
    uint16_t header_size(uint8_t ifindex) const;
    NetDriver* driver_at(uint8_t ifindex) const;

    void dump_interfaces();

private:
    struct PacketEntry {
        netpkt_t* pkt;
        uint32_t generation;
        uint8_t ifindex;
    };

    struct NICCtx {
        NetDriver* drv;
        CRingBuffer tx;
        uint32_t speed_mbps;
        uint16_t hdr_sz;
        uint16_t auto_metric;
        uint8_t l2_ifindex;
        uint8_t duplex_mode;
        uint8_t mac_addr[6];
        char hwname_str[32];
    };

    static const size_t MAX_NIC = MAX_L2_INTERFACES;

    PacketEntry loop_storage[512];
    CRingBuffer loop_rx;
    LoopbackDriver loopback_driver;
    NICCtx nics[MAX_NIC] = {};
    size_t nic_num;


    bool register_all_from_bus();
    void update_links();
    __attribute__((always_inline)) inline const NICCtx* nic_for_l2(const l2_interface_t* l2) const;
};
