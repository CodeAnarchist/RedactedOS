#pragma once

#include "types.h"
#include "net/interface_types.h"
#include "net/network_types.h"
#include "networking/link_layer/nic_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MAX_L2_INTERFACES 32
#define MAX_IPV4_PER_INTERFACE 4
#define MAX_IPV6_PER_INTERFACE 4
#define MAX_L3_INTERFACES (MAX_L2_INTERFACES * (MAX_IPV4_PER_INTERFACE + MAX_IPV6_PER_INTERFACE))
#define MAX_IPV4_L3_INTERFACES (MAX_L2_INTERFACES * MAX_IPV4_PER_INTERFACE)
#define MAX_IPV6_L3_INTERFACES (MAX_L2_INTERFACES * MAX_IPV6_PER_INTERFACE)
#define MAX_IPV4_MCAST_PER_INTERFACE 64
#define MAX_IPV6_MCAST_PER_INTERFACE 64

struct l2_interface;
struct l3_ipv4_interface;
struct l3_ipv6_interface;

typedef struct net_runtime_opts {
    uint32_t t1;
    uint32_t t2;
    uint32_t dns[2];
    uint32_t ntp[2];
    uint32_t server_ip;
    uint32_t lease;
    uint32_t lease_start_time;
    uint16_t mtu;
    uint16_t xid;
} net_runtime_opts_t;

typedef struct l2_interface {
    uint32_t generation;
    char name[16];
    uint16_t vlan_id;
    uint16_t base_metric;
    uint16_t ipv6_link_mtu;
    uint8_t ifindex;
    uint8_t nic_id;
    uint8_t parent_ifindex;
    bool is_up;
    bool carrier_up;
    bool mcast_dirty;
    bool mcast_refresh;
    bool suppress_auto_v4;
    bool suppress_auto_v6;
    bool metric_auto;
    NetDevKind dev_kind;
    NetLinkKind link_kind;
    uint8_t ipv6_default_hop_limit;
    void *arp_table;
    void *nd_table;
    struct l3_ipv4_interface *l3_v4[MAX_IPV4_PER_INTERFACE];
    struct l3_ipv6_interface *l3_v6[MAX_IPV6_PER_INTERFACE];
    uint32_t ipv4_mcast[MAX_IPV4_MCAST_PER_INTERFACE];
    uint16_t ipv4_mcast_ref[MAX_IPV4_MCAST_PER_INTERFACE];
    uint8_t ipv6_mcast[MAX_IPV6_MCAST_PER_INTERFACE][16];
    uint16_t ipv6_mcast_ref[MAX_IPV6_MCAST_PER_INTERFACE];
    uint8_t ipv4_count;
    uint8_t ipv6_count;
    uint8_t ipv4_mcast_count;
    uint8_t ipv6_mcast_count;
} l2_interface_t;

typedef struct l3_ipv4_interface {
    l3_id_t l3_id;
    bool is_localhost;
    uint32_t epoch;
    uint32_t generation;
    uint32_t ip;
    uint32_t mask;
    uint32_t gw;
    uint32_t broadcast;
    ipv4_cfg_t mode;
    net_runtime_opts_t runtime_opts_v4;
    void *routing_table;
    l2_interface_t *l2;
} l3_ipv4_interface_t;

typedef struct net_runtime_opts_v6 {
    uint32_t t1;
    uint32_t t2;

    uint8_t dns[2][16];
    uint8_t ntp[2][16];

    uint32_t iaid;

    uint32_t lease;
    uint64_t lease_start_time;

    uint16_t server_id_len;
    uint8_t server_id[128];

    uint8_t pd_prefix[16];
    uint8_t pd_prefix_len;
    uint32_t pd_preferred_lft;
    uint32_t pd_valid_lft;
} net_runtime_opts_v6_t;

typedef struct l3_ipv6_interface {
    l3_id_t l3_id;
    uint8_t prefix_len;
    uint8_t kind;
    uint32_t epoch;
    uint32_t generation;
    ipv6_cfg_t cfg;
    uint8_t ip[16];
    uint8_t gateway[16];
    uint8_t prefix[16];
    uint8_t interface_id[8];
    uint32_t valid_lifetime;
    uint32_t preferred_lifetime;
    uint32_t timestamp_created;
    ipv6_dad_state_t dad_state;
    uint32_t dad_timer_ms;
    uint32_t ra_last_update_ms;
    bool is_localhost;
    uint8_t dad_requested;
    uint8_t dad_probes_sent;
    uint8_t ra_has;
    uint8_t ra_autonomous;
    uint8_t ra_flags;
    uint8_t dhcpv6_stateless;
    uint8_t dhcpv6_stateless_done;
    uint8_t dhcpv6_state;
    void *routing_table;
    l2_interface_t *l2;
    net_runtime_opts_v6_t runtime_opts_v6;
} l3_ipv6_interface_t;

uint8_t l2_interface_create(const char *name, uint8_t nic_id, uint16_t base_metric, NetDevKind dev_kind);
bool l2_interface_destroy(uint8_t ifindex);
uint8_t l2_vlan_create(uint8_t parent_ifindex, uint16_t vlan_id, const char *name);
l2_interface_t *l2_vlan_find(uint8_t parent_ifindex, uint16_t vlan_id);
bool l2_vlan_destroy(uint8_t ifindex);
l2_interface_t *l2_interface_find_by_index(uint8_t ifindex);
uint8_t l2_interface_count(void);
l2_interface_t *l2_interface_at(uint8_t idx);
bool l2_interface_set_up(uint8_t ifindex, bool up);
bool l2_interface_update_link(uint8_t ifindex, bool up);
bool l2_interface_set_metric(uint8_t ifindex, uint16_t metric, bool automatic);
bool l2_interface_is_operational(const l2_interface_t* l2);
bool l2_prepare_arp(uint8_t ifindex);
bool l2_prepare_ndp(uint8_t ifindex);

bool l2_ipv4_mcast_has(const l2_interface_t *l2, uint32_t group);
bool l2_ipv6_mcast_has(const l2_interface_t *l2, const uint8_t group[16]);
bool l2_ipv4_mcast_join(uint8_t ifindex, uint32_t group);
void l2_ipv4_mcast_leave(uint8_t ifindex, uint32_t group);
bool l2_ipv6_mcast_join(uint8_t ifindex, const uint8_t group[16]);
void l2_ipv6_mcast_leave(uint8_t ifindex, const uint8_t group[16]);

l3_id_t l3_ipv4_add_to_interface(uint8_t ifindex, uint32_t ip, uint32_t mask, uint32_t gw, ipv4_cfg_t mode, net_runtime_opts_t *rt);
bool l3_ipv4_update(l3_id_t l3_id, uint32_t ip, uint32_t mask, uint32_t gw, ipv4_cfg_t mode, net_runtime_opts_t *rt);
bool l3_ipv4_remove_from_interface(l3_id_t l3_id);
l3_ipv4_interface_t *l3_ipv4_find_by_ip(uint32_t ip);
uint16_t l3_ipv4_effective_mtu(const l3_ipv4_interface_t *l3);

l3_id_t l3_ipv6_add_to_interface(uint8_t ifindex, const uint8_t ip[16], uint8_t prefix_len, const uint8_t gw[16], ipv6_cfg_t cfg, uint8_t kind);
bool l3_ipv6_update(l3_id_t l3_id, const uint8_t ip[16], uint8_t prefix_len, const uint8_t gw[16], ipv6_cfg_t cfg, uint8_t kind);
bool l3_ipv6_remove_from_interface(l3_id_t l3_id);
l3_ipv6_interface_t *l3_ipv6_find_by_ip(const uint8_t ip[16]);
uint16_t l3_ipv6_effective_mtu(const l3_ipv6_interface_t *l3);
void *l3_find_by_id(l3_id_t id, ip_version_t ver);

static inline l3_ipv4_interface_t* l3_v4(l3_id_t id) {
    return (l3_ipv4_interface_t*)l3_find_by_id(id, IP_VER4);
}

static inline l3_ipv6_interface_t* l3_v6(l3_id_t id) {
    return (l3_ipv6_interface_t*)l3_find_by_id(id, IP_VER6);
}
uint32_t l3_epoch(l3_id_t l3_id);
uint32_t l3_generation(l3_id_t l3_id);
ip_version_t l3_ip_version(l3_id_t l3_id);
l2_interface_t* l3_interface_l2(l3_id_t l3_id, ip_version_t* ver, const void** ip);
l3_ipv6_interface_t *l2_ipv6_ready_linklocal(const l2_interface_t *l2);
bool l2_ipv6_set_link_mtu(uint8_t ifindex, uint16_t mtu);

void l3_init_localhost(uint8_t ifindex);

void ifmgr_autoconfig_all_l2(void);
void ifmgr_autoconfig_l2(uint8_t ifindex);

static inline uint8_t l2_physical_ifindex(const l2_interface_t *l2) {
    if (!l2) return 0;
    if (l2->parent_ifindex) return l2->parent_ifindex;
    return l2->ifindex;
}

#ifdef __cplusplus
}
#endif