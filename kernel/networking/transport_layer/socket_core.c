#include "socket_core.h"
#include "networking/interface_manager.h"
#include "csocket_udp.h"
#include "csocket_tcp.h"
#include "csocket_packet.h"
#include "csocket_raw.h"
#include "exceptions/irq.h"
#include "std/memory.h"
#include "alloc/allocate.h"
#include "syscalls/syscalls.h"

static ksocket_t* sockets[SOCKET_MAX_OPEN];
static uint64_t generations[SOCKET_MAX_OPEN];
static ksocket_t* app_sockets;
static uint32_t free_hint = 1;

bool socket_core_alloc(SocketKind kind, protocol_t protocol, uint16_t pid, ksocket_t** out_socket) {
    if (!out_socket) return false;
    *out_socket = 0;
    bool valid = (kind == SOCKET_KIND_TCP && protocol == PROTO_TCP) || (kind == SOCKET_KIND_UDP && protocol == PROTO_UDP) || (kind == SOCKET_KIND_RAW && (protocol == PROTO_ICMP || protocol == PROTO_ICMPV6 || protocol == PROTO_IGMP)) || ((kind == SOCKET_KIND_PACKET || kind == SOCKET_KIND_CTRL) && protocol == PROTO_NONE);
    if (!valid || (!pid && kind != SOCKET_KIND_TCP)) return false;

    ksocket_t* socket = (ksocket_t*)zalloc(sizeof(ksocket_t));
    if (!socket) return false;

    irq_flags_t irq = irq_save_disable(); //TODO lock

    uint32_t id = free_hint; 
    while (id < SOCKET_MAX_OPEN && sockets[id]) id++;
    if (id == SOCKET_MAX_OPEN) {
        free_hint = id;
        irq_restore(irq);
        release(socket);
        return false;
    }

    uint64_t gen = generations[id] + 1;
    if (gen > (UINT64_MAX >> SOCKET_HANDLE_INDEX_BITS)) gen = 1;
    generations[id] = gen;

    socket->id = id;
    socket->generation = gen;
    socket->pid = pid;
    socket->protocol = protocol;
    socket->kind = kind;
    socket->refs = 2;
    sockets[id] = socket;
    free_hint = id + 1;

    irq_restore(irq);

    *out_socket = socket;
    return true;
}

bool socket_core_attach_impl(ksocket_t* socket, socket_impl_t impl, socket_impl_destroy_fn destroy, socket_impl_close_fn close, socket_impl_setopt_fn setopt, socket_impl_getopt_fn getopt, SockOptFlags supported_options) {
    if (!socket || !impl || !destroy || !close) return false;
    irq_flags_t irq = irq_save_disable(); //TODO lock
    if (socket->closing || socket->owner_exit || socket->visible || socket->impl) {
        irq_restore(irq);
        return false;
    }

    socket->impl = impl;
    socket->destroy = destroy;
    socket->close = close;
    socket->setopt = setopt;
    socket->getopt = getopt;
    socket->supported_options = supported_options;
    socket->visible = true;
    irq_restore(irq);

    return true;
}

static inline __attribute__((always_inline)) ksocket_t* socket_peek(socket_handle_t handle) {
    uint64_t index_mask = ((uint64_t)1 << SOCKET_HANDLE_INDEX_BITS) - 1;
    uint32_t id = (uint32_t)(handle & index_mask);
    uint64_t generation = handle >> SOCKET_HANDLE_INDEX_BITS;
    if (!id || id >= SOCKET_MAX_OPEN || !generation) return NULL;

    ksocket_t* socket = sockets[id];
    if (!socket || !socket->visible || socket->closing || socket->owner_exit || socket->generation != generation) return NULL;
    return socket;
}

ksocket_t* socket_core_get(socket_handle_t handle) {
    irq_flags_t irq = irq_save_disable(); //TODO lock
    ksocket_t* socket = socket_peek(handle);
    if (socket) socket->refs++;
    irq_restore(irq);
    return socket;
}

ksocket_t* socket_core_app_get(socket_handle_t handle, uint16_t pid) {
    if (!pid) return NULL;
    irq_flags_t irq = irq_save_disable(); //TODO lock
    ksocket_t* socket = socket_peek(handle);
    if (socket && (socket->pid != pid || socket->close_wait)) socket = NULL;
    if (socket) {
        if (!socket->app_refs) {
            socket->app_next = app_sockets;
            socket->app_prev = &app_sockets;
            if (app_sockets) app_sockets->app_prev = &socket->app_next;
            app_sockets = socket;
        }
        socket->refs++;
        socket->app_refs++;
    }
    irq_restore(irq);
    return socket;
}

static inline void socket_unref(ksocket_t* socket, uint32_t count) {
    socket->refs -= count;
    if (socket->refs || !socket->closing) return;

    socket_impl_t impl = socket->impl;
    socket_impl_destroy_fn destroy = socket->destroy;
    socket->impl = NULL;
    socket->destroy = NULL;
    socket->close = NULL;
    socket->setopt = NULL;
    socket->getopt = NULL;

    if (destroy && impl) destroy(impl);
    release(socket);
}

static void socket_drop_app_refs(ksocket_t* socket, uint32_t count) {
    if (!count) return;
    socket->app_refs -= count;
    if (!socket->app_refs) {
        *socket->app_prev = socket->app_next;
        if (socket->app_next) socket->app_next->app_prev = socket->app_prev;
        socket->app_next = NULL;
        socket->app_prev = NULL;
    }
    socket_unref(socket, count);
}

void socket_core_app_put(ksocket_t* socket) {
    if (!socket) return;
    irq_flags_t irq = irq_save_disable(); //TODO lock
    if (socket->app_refs) socket_drop_app_refs(socket, 1);
    irq_restore(irq);
}

void socket_core_ref(ksocket_t* socket) {
    if (!socket) return;
    irq_flags_t irq = irq_save_disable(); //TODO lock
    socket->refs++;
    irq_restore(irq);
}

void socket_core_put(ksocket_t* socket) {
    if (!socket) return;
    irq_flags_t irq = irq_save_disable(); //TODO lock
    if (socket->refs > 0) socket_unref(socket, 1);
    irq_restore(irq);
}

int32_t socket_core_close_socket(ksocket_t* socket, bool wait) {
    if (!socket) return SOCK_ERR_INVAL;

    irq_flags_t irq = irq_save_disable(); 
    if (socket->closing) {
        irq_restore(irq);
        return SOCK_OK;
    }
    socket->closing = true;
    socket->close_wait = wait && !socket->owner_exit;
    int32_t ret = SOCK_OK;
    if (socket->close && socket->impl) ret = socket->close(socket->impl);
    if (ret == SOCK_ERR_WOULDBLOCK && socket->close_wait && !socket->owner_exit) {
        socket->closing = false;
        socket->close_wait = true;
        irq_restore(irq);
        return ret;
    }

    socket->visible = false;
    socket->close_wait = false;
    if (socket->id < SOCKET_MAX_OPEN && sockets[socket->id] == socket) {
        sockets[socket->id] = NULL;
        if (socket->id < free_hint) free_hint = socket->id;
    }
    socket_unref(socket, 1);
    irq_restore(irq);
    return ret;
}

void socket_core_close_process(uint16_t pid) {
    if (!pid) return;

    irq_flags_t cleanup_irq = irq_save_disable(); //TODO lock
    for (uint32_t i = 1; i < SOCKET_MAX_OPEN; i++) {
        ksocket_t* socket = sockets[i];
        if (socket && socket->pid== pid) {
            socket->owner_exit = true;
            socket->refs++;
            socket_core_close_socket(socket, false);
            socket_unref(socket, 1);
        }
    }
    for (ksocket_t* socket = app_sockets; socket;) {
        ksocket_t* next = socket->app_next;
        if (socket->pid == pid) {
            socket_drop_app_refs(socket, socket->app_refs);
        }
        socket = next;
    }
    irq_restore(cleanup_irq);
}

int32_t socket_core_close_handle(socket_handle_t handle, uint16_t pid) {
    if (!pid) return SOCK_ERR_INVAL;
    bool waited = false;
    for (;;) {
        irq_flags_t irq = irq_save_disable();
        ksocket_t* socket = socket_peek(handle);
        if (socket && (socket->pid != pid || (!waited && socket->close_wait))) socket = 0;
        if (!socket) {
            irq_restore(irq);
            return waited ? SOCK_OK : SOCK_ERR_INVAL;
        }
        socket->refs++;
        int32_t ret = socket_core_close_socket(socket, true);
        socket_unref(socket, 1);
        irq_restore(irq);
        if (ret != SOCK_ERR_WOULDBLOCK)return ret;
        waited = true;
        msleep(5); //TODO event
    }
}

int32_t socket_core_set_option(ksocket_t* socket, SockOptFlags opt, const void* value, uint32_t len) {
    if (!socket) return SOCK_ERR_INVAL;
    if (!value && len) return SOCK_ERR_INVAL;
    if (!opt || ((uint64_t)opt & ((uint64_t)opt - 1))) return SOCK_ERR_INVAL;
    const SockOptFlags known = SOCKET_TCP_SUPPORTED_OPTIONS | SOCKET_UDP_SUPPORTED_OPTIONS | SOCKET_RAW_SUPPORTED_OPTIONS | SOCKET_PACKET_SUPPORTED_OPTIONS;
    if (!(opt & known)) return SOCK_ERR_INVAL;
    if (!socket->setopt || !socket->impl) return SOCK_ERR_PROTO;
    if (!(opt & socket->supported_options)) return SOCK_ERR_UNSUP;
    irq_flags_t irq = irq_save_disable();
    int32_t rc = socket_core_is_closing(socket) ? SOCK_ERR_STATE : socket->setopt(socket->impl, opt, value, len);
    irq_restore(irq);
    return rc;
}

void socket_core_note_icmp_error(ksocket_t* socket, uint32_t detail, int32_t error) {
    if (!socket || !detail) return;
    irq_flags_t irq = irq_save_disable();
    if (!socket_core_is_closing(socket)) {
        socket->last_icmp_error = detail;
        if (error < 0) socket->pending_error = error;
    }
    irq_restore(irq);
}

int32_t socket_core_take_error(ksocket_t* socket) {
    if (!socket) return 0;
    irq_flags_t irq = irq_save_disable();
    int32_t error = socket->pending_error;
    socket->pending_error = 0;
    irq_restore(irq);
    return error;
}

int32_t socket_core_get_option(ksocket_t* socket, int32_t opt, void* value, uint32_t* len) {
    if (!socket || !len) return SOCK_ERR_INVAL;
    switch (opt) {
        case SOCK_GET_PROTOCOL:
        case SOCK_GET_OWNER_PID:
        case SOCK_GET_BOUND:
        case SOCK_GET_CONNECTED:
        case SOCK_GET_LISTENING:
        case SOCK_GET_LOCAL_PORT:
        case SOCK_GET_REMOTE_ENDPOINT:
        case SOCK_GET_BIND_SPEC:
        case SOCK_GET_LAST_RX_SPEC:
        case SOCK_GET_RECV_QUEUED:
        case SOCK_GET_SEND_QUEUED:
        case SOCK_GET_TCP_STATE:
        case SOCK_GET_TCP_MSS:
        case SOCK_GET_TCP_RTT_MS:
        case SOCK_GET_TCP_RETRANSMITS:
        case SOCK_GET_MCAST_GROUPS:
        case SOCK_GET_OPT_DEBUG:
        case SOCK_GET_OPT_KEEPALIVE:
        case SOCK_GET_OPT_BUF_SIZE:
        case SOCK_GET_OPT_DONTFRAG:
        case SOCK_GET_OPT_TTL:
        case SOCK_GET_OPT_RECV_TIMEOUT:
        case SOCK_GET_OPT_SEND_TIMEOUT:
        case SOCK_GET_OPT_SEND_BUF_SIZE:
        case SOCK_GET_OPT_TCP_NO_DELAY:
        case SOCK_GET_OPT_BROADCAST_ALLOWED:
        case SOCK_GET_OPT_FILTER:
        case SOCK_GET_OPT_NONBLOCK:
        case SOCK_GET_OPT_BIND_NO_CARRIER:
        case SOCK_GET_OPT_DONTROUTE:
        case SOCK_GET_OPT_REUSEADDR:
        case SOCK_GET_OPT_REUSEPORT:
        case SOCK_GET_OPT_TCP_MAXSEG:
        case SOCK_GET_OPT_LINGER:
        case SOCK_GET_OPT_TCP_SACK:
        case SOCK_GET_OPT_TCP_DSACK:
        case SOCK_GET_TCP_URGENT_REMAINING:
        case SOCK_GET_OPT_PACKET_TRUNK:
        case SOCK_GET_TCP_CWND:
        case SOCK_GET_TCP_SSTHRESH:
        case SOCK_GET_TCP_RTO_MS:
        case SOCK_GET_IP_PATH_MTU:
        case SOCK_GET_OPT_TCP_KEEPIDLE:
        case SOCK_GET_OPT_TCP_KEEPINTVL:
        case SOCK_GET_OPT_TCP_KEEPCNT:
        case SOCK_GET_OPT_TCP_USER_TIMEOUT:
        case SOCK_GET_OPT_TCP_QUICKACK:
        case SOCK_GET_OPT_TCP_CORK:
        case SOCK_GET_LAST_ICMP_ERR:
        case SOCK_GET_OPT_TCP_SYNCNT:
        case SOCK_GET_ERROR:
        case SOCK_GET_STATISTICS:
        case SOCK_GET_TYPE:
        case SOCK_GET_OPT_MULTICAST_HOPS:
        case SOCK_GET_OPT_MULTICAST_LOOP:
            break;
        default:
            return SOCK_ERR_INVAL;
    }
    if (!socket->getopt || !socket->impl) return SOCK_ERR_PROTO;
    if (opt == SOCK_GET_STATISTICS) {
        irq_flags_t irq = irq_save_disable();
        int32_t rc = socket_common_get_value(&socket->statistics, sizeof(socket->statistics), value, len);
        irq_restore(irq);
        return rc;
    }
    if (opt == SOCK_GET_LAST_ICMP_ERR) {
        if ((socket->kind != SOCKET_KIND_TCP && socket->kind != SOCKET_KIND_UDP)) return SOCK_ERR_UNSUP;
        irq_flags_t irq = irq_save_disable();
        uint32_t detail = socket->last_icmp_error;
        irq_restore(irq);
        return socket_common_get_value(&detail, sizeof(detail), value, len);
    }
    if (opt == SOCK_GET_ERROR) {
        if (!value) {
            *len = sizeof(int32_t);
            return SOCK_OK;
        }
        if (*len < sizeof(int32_t)) return SOCK_ERR_INVAL;
        int32_t error = socket_core_take_error(socket);
        memcpy(value, &error, sizeof(error));
        *len = sizeof(error);
        return SOCK_OK;
    }

    uint32_t v = 0;
    if (opt == SOCK_GET_PROTOCOL) v = socket->protocol;
    else if (opt == SOCK_GET_OWNER_PID) v = socket->pid;
    else if (opt == SOCK_GET_TYPE) v = socket->kind;
    else return socket->getopt(socket->impl, opt, value, len);

    return socket_common_get_value(&v, sizeof(v), value, len);
}

int32_t socket_common_get_value(const void* data, uint32_t data_len, void* value, uint32_t* len) {
    if ((!data && data_len) || !len) return SOCK_ERR_INVAL;
    if (!value) {
        *len = data_len;
        return SOCK_OK;
    }
    if (*len < data_len) return SOCK_ERR_INVAL;
    if (data_len) memcpy(value, data, data_len);
    *len = data_len;
    return SOCK_OK;
}

int32_t socket_common_options_set(SocketOptions* opts, SockOptFlags opt, const void* value, uint32_t len) {
    if (!opts) return SOCK_ERR_INVAL;

    uint32_t v = 1;
    if (value) {
        if (len != sizeof(uint32_t)) return SOCK_ERR_INVAL;
        memcpy(&v, value, sizeof(v));
    } else if (len || (opt != SOCK_OPT_DONTFRAG && opt != SOCK_OPT_BROADCAST_ALLOWED && opt != SOCK_OPT_PACKET_TRUNK)) return SOCK_ERR_INVAL;

    int32_t rc = SOCK_OK;
    irq_flags_t irq = irq_save_disable();
    switch (opt) {
        case SOCK_OPT_RECV_TIMEOUT:
            opts->recv_timeout_ms = v;
            if (v) opts->flags |= SOCK_OPT_RECV_TIMEOUT;
            else opts->flags &= ~SOCK_OPT_RECV_TIMEOUT;
            break;
        case SOCK_OPT_SEND_TIMEOUT:
            opts->send_timeout_ms = v;
            if (v) opts->flags |= SOCK_OPT_SEND_TIMEOUT;
            else opts->flags &= ~SOCK_OPT_SEND_TIMEOUT;
            break;
        case SOCK_OPT_BUF_SIZE:
            if (!v) rc = SOCK_ERR_INVAL;
            else {
                opts->buf_size = v;
                opts->flags |= SOCK_OPT_BUF_SIZE;
            }
            break;
        case SOCK_OPT_DEBUG:
            if (v > SOCK_DBG_ALL) rc = SOCK_ERR_INVAL;
            else {
                opts->debug_level = (SockDebugLevel)v;
                if (v) opts->flags |= SOCK_OPT_DEBUG;
                else opts->flags &= ~SOCK_OPT_DEBUG;
            }
            break;
        case SOCK_OPT_DONTFRAG:
        case SOCK_OPT_BROADCAST_ALLOWED:
        case SOCK_OPT_NONBLOCK:
        case SOCK_OPT_PACKET_TRUNK:
        case SOCK_OPT_BIND_NO_CARRIER:
        case SOCK_OPT_DONTROUTE:
        case SOCK_OPT_REUSEADDR:
        case SOCK_OPT_REUSEPORT:
            if (v) opts->flags |= opt;
            else opts->flags &= ~opt;
            break;
        case SOCK_OPT_TCP_SACK:
            if (v) opts->flags |= SOCK_OPT_TCP_SACK;
            else opts->flags &= ~(SOCK_OPT_TCP_SACK | SOCK_OPT_TCP_DSACK);
            break;
        case SOCK_OPT_TCP_DSACK:
            if (v) opts->flags |= SOCK_OPT_TCP_SACK | SOCK_OPT_TCP_DSACK;
            else opts->flags &= ~SOCK_OPT_TCP_DSACK;
            break;
        case SOCK_OPT_MULTICAST_LOOP:
            opts->multicast_loop = v != 0;
            opts->flags |= SOCK_OPT_MULTICAST_LOOP;
            break;
        case SOCK_OPT_MULTICAST_HOPS:
            if (v == UINT32_MAX) {
                opts->flags &= ~SOCK_OPT_MULTICAST_HOPS;
                opts->multicast_hops = 0;
            } else if (v > 255) rc = SOCK_ERR_INVAL;
            else {
                opts->multicast_hops = (uint8_t)v;
                opts->flags |= SOCK_OPT_MULTICAST_HOPS;
            }
            break;
        case SOCK_OPT_TTL:
            if (v > 255) rc = SOCK_ERR_INVAL;
            else {
                opts->ttl = (uint8_t)v;
                if (v) opts->flags |= SOCK_OPT_TTL;
                else opts->flags &= ~SOCK_OPT_TTL;
            }
            break;
        default:
            rc = SOCK_ERR_INVAL;
            break;
    }
    irq_restore(irq);
    return rc;
}

int32_t socket_common_options_get(const SocketOptions* opts, int32_t opt, void* value, uint32_t* len) {
    if (!opts || !len) return SOCK_ERR_INVAL;

    uint32_t v = 0;
    int32_t rc = SOCK_OK;
    irq_flags_t irq = irq_save_disable();
    switch ((uint32_t)opt) {
        case SOCK_GET_OPT_RECV_TIMEOUT:
            v = opts->recv_timeout_ms;
            break;
        case SOCK_GET_OPT_SEND_TIMEOUT:
            v = opts->send_timeout_ms;
            break;
        case SOCK_GET_OPT_BUF_SIZE:
            v = opts->buf_size;
            break;
        case SOCK_GET_OPT_DEBUG:
            v = (opts->flags & SOCK_OPT_DEBUG) ? opts->debug_level : SOCK_DBG_OFF;
            break;
        case SOCK_GET_OPT_DONTFRAG:
            v = (opts->flags & SOCK_OPT_DONTFRAG) != 0;
            break;
        case SOCK_GET_OPT_BROADCAST_ALLOWED:
            v = (opts->flags & SOCK_OPT_BROADCAST_ALLOWED) != 0;
            break;
        case SOCK_GET_OPT_NONBLOCK:
            v = (opts->flags & SOCK_OPT_NONBLOCK) != 0;
            break;
        case SOCK_GET_OPT_PACKET_TRUNK:
            v = (opts->flags & SOCK_OPT_PACKET_TRUNK) != 0;
            break;
        case SOCK_GET_OPT_BIND_NO_CARRIER:
            v = (opts->flags & SOCK_OPT_BIND_NO_CARRIER) != 0;
            break;
        case SOCK_GET_OPT_DONTROUTE:
            v = (opts->flags & SOCK_OPT_DONTROUTE) != 0;
            break;
        case SOCK_GET_OPT_REUSEADDR:
            v = (opts->flags & SOCK_OPT_REUSEADDR) != 0;
            break;
        case SOCK_GET_OPT_REUSEPORT:
            v = (opts->flags & SOCK_OPT_REUSEPORT) != 0;
            break;
        case SOCK_GET_OPT_TCP_SACK:
            v = (opts->flags & SOCK_OPT_TCP_SACK) != 0;
            break;
        case SOCK_GET_OPT_TCP_DSACK:
            v = (opts->flags & SOCK_OPT_TCP_DSACK) != 0;
            break;
        case SOCK_GET_OPT_MULTICAST_LOOP:
            v = (opts->flags & SOCK_OPT_MULTICAST_LOOP) ? opts->multicast_loop != 0 : 1;
            break;
        case SOCK_GET_OPT_MULTICAST_HOPS:
            v = (opts->flags & SOCK_OPT_MULTICAST_HOPS) ? opts->multicast_hops : 1;
            break;
        case SOCK_GET_OPT_TTL:
            v = opts->ttl;
            break;
        default:
            rc = SOCK_ERR_INVAL;
            break;
    }
    irq_restore(irq);

    if (rc != SOCK_OK) return rc;
    return socket_common_get_value(&v, sizeof(v), value, len);
}

socket_impl_t socket_core_impl(ksocket_t* socket) {
    return socket ? socket->impl : NULL;
}

protocol_t socket_core_protocol(const ksocket_t* socket) {
    return socket ? socket->protocol : PROTO_NONE;
}

SocketKind socket_core_kind(const ksocket_t* socket) {
    return socket ? socket->kind : 0;
}

uint16_t socket_core_pid(const ksocket_t* socket) {
    return socket ? socket->pid : 0;
}


bool socket_core_is_closing(const ksocket_t* socket) {
    return !socket || socket->closing || socket->close_wait || socket->owner_exit;
}

socket_handle_t socket_core_export_handle(const ksocket_t* socket) {
    if (!socket || !socket->id || !socket->generation) return 0;
    return (socket->generation << SOCKET_HANDLE_INDEX_BITS) | socket->id;
}

void socket_core_l2_deleted(uint8_t ifindex) {
    l2_interface_t* l2 = l2_interface_find_by_index(ifindex);
    if (!l2) return;
    uint32_t generation = l2->generation;
    for (uint32_t i = 1; i < SOCKET_MAX_OPEN; i++) {
        irq_flags_t irq = irq_save_disable();
        ksocket_t *s = sockets[i];
        bool handles_l2 = s && (s->kind == SOCKET_KIND_UDP || s->kind == SOCKET_KIND_TCP || s->kind == SOCKET_KIND_PACKET || s->kind == SOCKET_KIND_RAW);
        if (handles_l2 && s->impl && !s->closing) s->refs++;
        else s = 0;
        irq_restore(irq);
        if (!s) continue;

        if (s->kind == SOCKET_KIND_PACKET) socket_packet_l2_deleted(s->impl, ifindex, generation);
        else if (s->kind == SOCKET_KIND_RAW) socket_raw_l2_deleted(s->impl, ifindex, generation);
        else if (s->kind == SOCKET_KIND_UDP) socket_udp_l2_changed(s->impl, ifindex, true);
        else socket_tcp_l2_deleted(s->impl, ifindex, generation);
        socket_core_put(s);
    }
}

void socket_core_l3_deleted(l3_id_t l3_id) {
    for (uint32_t i = 1; i < SOCKET_MAX_OPEN; i++) {
        irq_flags_t irq = irq_save_disable();
        ksocket_t *s = sockets[i];
        bool handles_l3 = s && (s->kind == SOCKET_KIND_UDP || s->kind == SOCKET_KIND_TCP || s->kind == SOCKET_KIND_RAW);
        if (handles_l3 && s->impl && !s->closing) s->refs++;
        else s = 0;
        irq_restore(irq);
        if (!s) continue;

        if (s->kind == SOCKET_KIND_RAW) socket_raw_l3_deleted(s->impl, l3_id);
        else if (s->kind == SOCKET_KIND_UDP) socket_udp_l3_deleted(s->impl, l3_id);
        else socket_tcp_l3_deleted(s->impl, l3_id);
        socket_core_put(s);
    }
}

void socket_core_mcast_refresh(uint8_t ifindex) {
    irq_flags_t irq = irq_save_disable(); //TODO lock
    l2_interface_t* l2 = l2_interface_find_by_index(ifindex);
    if (l2 && l2->mcast_refresh) {
        l2->mcast_refresh = false;
        for (uint32_t i = 1; i < SOCKET_MAX_OPEN; i++) {
            ksocket_t* socket = sockets[i];
            if (!socket || socket->kind != SOCKET_KIND_UDP || !socket->impl || socket_core_is_closing(socket)) continue;
            socket_udp_l2_changed(socket->impl, ifindex, false);
        }
    }
    irq_restore(irq);
}
