#pragma once
#include "types.h"
#include "networking/link_layer/link_utils.h"
#include "networking/interface_manager.h"

#define IPV4_MCAST_ALL_HOSTS 0xE0000001u
#define IPV4_MCAST_ALL_ROUTERS 0xE0000002u
#define IPV4_LIMITED_BROADCAST UINT32_MAX

#ifdef __cplusplus
extern "C" {
#endif

static inline __attribute__((always_inline)) bool ipv4_is_unspecified(uint32_t ip) { return ip == 0; }
static inline __attribute__((always_inline)) bool ipv4_is_loopback(uint32_t ip) { return (ip & 0xFF000000u) == 0x7F000000u; }
static inline __attribute__((always_inline)) bool ipv4_is_multicast(uint32_t ip) { return (ip & 0xF0000000u) == 0xE0000000u; }
static inline __attribute__((always_inline)) bool ipv4_is_link_local(uint32_t ip) { return (ip & 0xFFFF0000u) == 0xA9FE0000u; }
bool ipv4_is_private(uint32_t ip);
static inline __attribute__((always_inline)) bool ipv4_is_cgnat(uint32_t ip) { return (ip & 0xFFC00000u) == 0x64400000u; }
bool ipv4_is_documentation(uint32_t ip);
static inline __attribute__((always_inline)) bool ipv4_is_benchmark(uint32_t ip) { return (ip & 0xFFFE0000u) == 0xC6120000u; }
static inline __attribute__((always_inline)) bool ipv4_is_reserved(uint32_t ip) { return (ip & 0xF0000000u) == 0xF0000000u; }
bool ipv4_is_reserved_special(uint32_t ip);
bool ipv4_is_unicast_global(uint32_t ip);

bool ipv4_l3_is_active(l3_ipv4_interface_t *v4);
bool ipv4_l3_is_ready(l3_ipv4_interface_t *v4);

static inline __attribute__((always_inline)) bool ipv4_mask_is_contiguous(uint32_t mask) {
    if (mask == 0) return true;
    return ((mask | (mask - 1)) == IPV4_LIMITED_BROADCAST);
}
static inline __attribute__((always_inline)) int ipv4_prefix_len(uint32_t mask) {
    return mask == UINT32_MAX ? 32 : __builtin_clz(~mask);
}

static inline __attribute__((always_inline)) uint32_t ipv4_net(uint32_t ip, uint32_t mask) { return ip & mask; }
static inline __attribute__((always_inline)) uint32_t ipv4_broadcast_calc(uint32_t ip, uint32_t mask) { return (mask == 0) ? 0 : ((ip & mask) | ~mask); }

bool ipv4_is_network_address(uint32_t ip, uint32_t mask);
bool ipv4_is_broadcast_address(uint32_t ip, uint32_t mask);
static inline __attribute__((always_inline)) bool ipv4_is_limited_broadcast(uint32_t ip) { return ip == IPV4_LIMITED_BROADCAST; }
bool ipv4_is_directed_broadcast(uint32_t ip, uint32_t mask, uint32_t dst);
bool ipv4_same_subnet(uint32_t a, uint32_t b, uint32_t mask);

void ipv4_to_string(uint32_t ip, char* buf);
bool ipv4_parse(const char* s, uint32_t* out);

void ipv4_mcast_to_mac(uint32_t group, uint8_t out_mac[MAC_ADDR_LEN]);

#ifdef __cplusplus
}
#endif