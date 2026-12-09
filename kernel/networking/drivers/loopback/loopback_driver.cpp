#include "loopback_driver.hpp"
#include "networking/link_layer/link_utils.h"

bool LoopbackDriver::init_at(uint64_t pci_addr, uint32_t irq_base_vector){
    (void)pci_addr;
    (void)irq_base_vector;
    return true;
}

netpkt_t* LoopbackDriver::handle_receive_packet(){
    return nullptr;
}

void LoopbackDriver::enable_verbose(){}

netdev_tx_result_t LoopbackDriver::send_packet(netpkt_t* packet){
    return NETDEV_TX_DROP;
}

void LoopbackDriver::get_mac(uint8_t out_mac[6]) const{
    mac_clear(out_mac);
}

uint16_t LoopbackDriver::get_mtu() const{ return 65535; }

uint16_t LoopbackDriver::get_header_size() const{ return 0; }

const char* LoopbackDriver::hw_ifname() const{ return "loopback"; }

uint32_t LoopbackDriver::get_speed_mbps() const{ return 0xFFFFFFFFu; }

uint8_t LoopbackDriver::get_duplex() const{ return 0xFFu; }