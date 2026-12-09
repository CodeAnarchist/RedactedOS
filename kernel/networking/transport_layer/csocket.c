#include "csocket.h"
#include "csocket_ctrl.h"
#include "csocket_packet.h"
#include "csocket_raw.h"
#include "csocket_tcp.h"
#include "csocket_udp.h"
#include "socket_core.h"
#include "exceptions/irq.h"
#include "process/scheduler.h"
#include "std/memory.h"
static ksocket_t* process_socket_get(socket_handle_t handle) {
    irq_flags_t irq = irq_save_disable();
    process_t* proc = get_current_proc();
    ksocket_t* socket = NULL;
    if (proc && proc->id && proc->state != STOPPED) socket = socket_core_app_get(handle, proc->id);
    irq_restore(irq);
    return socket;
}

static void socket_record_io(ksocket_t* socket, bool sending, int64_t result) {
    irq_flags_t irq = irq_save_disable();   
    SocketStatistics *stats = &socket->statistics;
    bool error = result < 0;
    if (result == SOCK_ERR_WOULDBLOCK) {
        uint32_t nonblock = 0;
        uint32_t len = sizeof(nonblock);
        if (socket_core_get_option(socket, SOCK_GET_OPT_NONBLOCK, &nonblock, &len) == SOCK_OK && nonblock) error = false;
    }
    if (sending) {
        stats->send_calls++;
        if (result >= 0) {
            stats->sent_bytes += (uint64_t)result;
            if (socket->kind == SOCKET_KIND_UDP || socket->kind == SOCKET_KIND_RAW) stats->sent_packets++;
        } else if (error) stats->send_errors++;
    } else {
        stats->receive_calls++;
        if (result >= 0) stats->received_bytes += (uint64_t)result;
        else if (error) stats->receive_errors++;
    }
    irq_restore(irq);
}

socket_handle_t create_socket(SocketKind kind, protocol_t protocol, const SocketOptions* extra){
    SocketOptions default_extra = {0};
    if (!extra) extra = &default_extra;

    //TODO once privileges are available, require them for raw, packet, control sockets. idem for Broadcast/sock options
    if (kind != SOCKET_KIND_UDP && extra->mcast_count) return 0;

    irq_flags_t irq = irq_save_disable();
    process_t* proc = get_current_proc();
    if (!proc || !proc->id || proc->state == STOPPED) {
        irq_restore(irq);
        return 0;
    }
    uint16_t pid = proc->id;
    ksocket_t* socket = NULL;
    if (!socket_core_alloc(kind, protocol, pid, &socket)) {
        irq_restore(irq);
        return 0;
    }

    socket_impl_t impl = NULL;
    socket_impl_destroy_fn destroy = NULL;
    socket_impl_close_fn close = NULL;
    socket_impl_setopt_fn setopt = NULL;
    socket_impl_getopt_fn getopt = NULL;
    SockOptFlags supported = 0;

    if (kind == SOCKET_KIND_UDP) {
        supported = SOCKET_UDP_SUPPORTED_OPTIONS;
        impl = udp_socket_create(socket, extra);
        destroy = socket_destroy_udp;
        close = socket_close_udp;
        setopt = socket_setopt_udp;
        getopt = socket_getopt_udp;
    } else if (kind == SOCKET_KIND_TCP) {
        supported = SOCKET_TCP_SUPPORTED_OPTIONS;
        impl = socket_tcp_create(socket, extra);
        destroy = socket_destroy_tcp;
        close = socket_close_tcp;
        setopt = socket_setopt_tcp;
        getopt = socket_getopt_tcp;
    } else if (kind == SOCKET_KIND_RAW) {
        supported = SOCKET_RAW_SUPPORTED_OPTIONS;
        impl = socket_raw_create(socket, extra);
        destroy = socket_destroy_raw;
        close = socket_close_raw;
        setopt = socket_setopt_raw;
        getopt = socket_getopt_raw;
    } else if (kind == SOCKET_KIND_CTRL) {
        supported = 0;
        impl = socket_ctrl_create(socket, extra);
        destroy = socket_destroy_ctrl;
        close = socket_close_ctrl;
        setopt = socket_setopt_ctrl;
        getopt = socket_getopt_ctrl;
    } else if (kind == SOCKET_KIND_PACKET) {
        supported = SOCKET_PACKET_SUPPORTED_OPTIONS;
        impl = socket_packet_create(socket, extra);
        destroy = socket_destroy_packet;
        close = socket_close_packet;
        setopt = socket_setopt_packet;
        getopt = socket_getopt_packet;
    }
    if (!impl) {
        socket_core_close_socket(socket, false);
        socket_core_put(socket);
        irq_restore(irq);
        return 0;
    }

    if (!socket_core_attach_impl(socket, impl, destroy, close, setopt, getopt, supported)) {
        destroy(impl);
        socket_core_close_socket(socket, false);
        socket_core_put(socket);
        irq_restore(irq);
        return 0;
    }
    socket_handle_t handle = socket_core_export_handle(socket);
    socket_core_put(socket);
    irq_restore(irq);
    return handle;
}

int32_t bind_socket(socket_handle_t handle, const SockBindSpec *spec_in, uint16_t port){
    SockBindSpec spec;
    memset(&spec, 0, sizeof(spec));
    if (spec_in) spec = *spec_in;
    else spec.kind = BIND_ANY;

    ksocket_t* socket = process_socket_get(handle);
    if (!socket) return SOCK_ERR_INVAL;

    int32_t res = SOCK_ERR_PROTO;
    if (socket_core_kind(socket) == SOCKET_KIND_RAW) res = socket_bind_raw(socket_core_impl(socket), &spec);
    else if (socket_core_kind(socket) == SOCKET_KIND_PACKET) res = socket_bind_packet(socket_core_impl(socket), &spec);
    else if (socket_core_kind(socket) == SOCKET_KIND_TCP) res = socket_bind_tcp(socket_core_impl(socket), &spec, port);
    else if (socket_core_kind(socket) == SOCKET_KIND_UDP) res = socket_bind_udp(socket_core_impl(socket), &spec, port);
    else res = SOCK_ERR_UNSUP;

    socket_core_app_put(socket);

    return res;
}

int32_t connect_socket(socket_handle_t handle, const net_l4_endpoint* dst){
    ksocket_t* socket = process_socket_get(handle);
    if (!socket) return SOCK_ERR_INVAL;

    int32_t res = SOCK_ERR_PROTO;
    if (socket_core_kind(socket) == SOCKET_KIND_RAW) res = socket_connect_raw(socket_core_impl(socket), dst);
    else if (socket_core_kind(socket) == SOCKET_KIND_TCP) {
        res = socket_connect_tcp(socket_core_impl(socket), dst);
    } else if (socket_core_kind(socket) == SOCKET_KIND_UDP) res = socket_connect_udp(socket_core_impl(socket), dst);
    else res = SOCK_ERR_UNSUP;

    socket_core_app_put(socket);
    return res;
}

int64_t send_on_socket(socket_handle_t handle, const void* buf, uint64_t len){
    ksocket_t* socket = process_socket_get(handle);
    if (!socket) return SOCK_ERR_INVAL;

    int64_t res = SOCK_ERR_PROTO;
    if (socket_core_kind(socket) == SOCKET_KIND_RAW) res = socket_send_raw(socket_core_impl(socket), buf, len);
    else if (socket_core_kind(socket) == SOCKET_KIND_CTRL) res = socket_send_ctrl(socket_core_impl(socket), buf, len);
    else if (socket_core_kind(socket) == SOCKET_KIND_TCP) res = socket_send_tcp(socket_core_impl(socket), buf, len);
    else if (socket_core_kind(socket) == SOCKET_KIND_UDP) res = socket_sendto_udp(socket_core_impl(socket), NULL, buf, len);
    else res = SOCK_ERR_UNSUP;

    socket_record_io(socket, true, res);
    socket_core_app_put(socket);
    return res;
}

int64_t send_to_socket(socket_handle_t handle, const net_l4_endpoint* dst, const void* buf, uint64_t len){
    ksocket_t* socket = process_socket_get(handle);
    if (!socket) return SOCK_ERR_INVAL;
    if (!dst && socket_core_kind(socket) != SOCKET_KIND_UDP) {
        socket_record_io(socket, true, SOCK_ERR_INVAL);
        socket_core_app_put(socket);
        return SOCK_ERR_INVAL;
    }

    int64_t res = SOCK_ERR_PROTO;
    if (socket_core_kind(socket) == SOCKET_KIND_RAW) res = socket_sendto_raw(socket_core_impl(socket), dst, buf, len);
    else if (socket_core_kind(socket) == SOCKET_KIND_UDP) res = socket_sendto_udp(socket_core_impl(socket), dst, buf, len);
    else res = SOCK_ERR_UNSUP;

    socket_record_io(socket, true, res);
    socket_core_app_put(socket);
    return res;
}

int64_t receive_from_socket(socket_handle_t handle, void* buf, uint64_t len, net_l4_endpoint* out_src){
    ksocket_t* socket = process_socket_get(handle);
    if (!socket) return SOCK_ERR_INVAL;

    int64_t res = SOCK_ERR_PROTO;
    if (socket_core_kind(socket) == SOCKET_KIND_RAW) res = socket_recv_raw(socket_core_impl(socket), buf, len, out_src);
    else if (socket_core_kind(socket) == SOCKET_KIND_CTRL) res = socket_recv_ctrl(socket_core_impl(socket), buf, len);
    else if (socket_core_kind(socket) == SOCKET_KIND_PACKET) res = socket_recv_packet(socket_core_impl(socket), buf, len);
    else if (socket_core_kind(socket) == SOCKET_KIND_TCP) res = socket_recv_tcp(socket_core_impl(socket), buf, len);
    else if (socket_core_kind(socket) == SOCKET_KIND_UDP) res = socket_recvfrom_udp(socket_core_impl(socket), buf, len, out_src);
    else res = SOCK_ERR_UNSUP;

    socket_record_io(socket, false, res);
    socket_core_app_put(socket);
    return res;
}

int32_t set_socket_option(socket_handle_t handle, SockOptFlags opt, const void* value, uint32_t len){
    ksocket_t* socket = process_socket_get(handle);
    if (!socket) return SOCK_ERR_INVAL;
    int32_t res = socket_core_set_option(socket, opt, value, len);
    socket_core_app_put(socket);
    return res;
}

int32_t get_socket_option(socket_handle_t handle, int32_t opt, void* value, uint32_t* len){
    ksocket_t* socket = process_socket_get(handle);
    if (!socket) return SOCK_ERR_INVAL;
    int32_t res = socket_core_get_option(socket, opt, value, len);
    socket_core_app_put(socket);
    return res;
}

int32_t close_socket(socket_handle_t handle){
    process_t* proc = get_current_proc();
    if (!proc || !proc->id || proc->state == STOPPED) return SOCK_ERR_INVAL;
    return socket_core_close_handle(handle, proc->id);
}

int32_t listen_on(socket_handle_t handle, int32_t backlog){
    ksocket_t* socket = process_socket_get(handle);
    if (!socket) return SOCK_ERR_INVAL;

    int32_t res = SOCK_ERR_PROTO;
    if (socket_core_kind(socket) == SOCKET_KIND_TCP) res = socket_listen_tcp(socket_core_impl(socket), backlog);
    else res = SOCK_ERR_UNSUP;

    socket_core_app_put(socket);
    return res;
}

socket_handle_t accept_on_socket(socket_handle_t handle) {
    ksocket_t* listener = process_socket_get(handle);
    if (!listener) return 0;
    socket_handle_t child = 0;
    if (socket_core_kind(listener) == SOCKET_KIND_TCP) child = socket_accept_tcp(socket_core_impl(listener));
    socket_core_app_put(listener);
    return child;
}