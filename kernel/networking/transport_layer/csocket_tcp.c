#include "csocket_tcp.h"
#include "networking/transport_layer/socket_bind.h"
#include "networking/transport_layer/tcp.h"
#include "networking/transport_layer/tcp/tcp_internal.h"
#include "networking/interface_manager.h"
#include "networking/internet_layer/ipv4.h"
#include "networking/internet_layer/ipv4_utils.h"
#include "networking/internet_layer/ipv6_utils.h"
#include "networking/transport_layer/trans_utils.h"
#include "networking/net_logger/net_logger.h"
#include "networking/firewall.h"
#include "syscalls/syscalls.h"
#include "std/memory.h"
#include "alloc/allocate.h"
#include "exceptions/irq.h"
#include "data/struct/ring_buffer.h"

#define TCP_MAX_BACKLOG 128

typedef struct tcp_socket {
    uint16_t localPort;
    net_l4_endpoint remoteEP;
    bool connected;
    ksocket_t* ownerSocket;
    SocketOptions options;
    SockBindSpec bindSpec;
    socket_bind_token_t bindToken;
    uint32_t bind_generation;
    tcp_data flow;
    CRingBuffer pending;
    bool listening;
    bool closed;
    bool close_logged;
    bool linger_wait;
    uint64_t linger_start;
} tcp_socket_t;

static void tcp_socket_reset_connection(tcp_socket_t* s, bool abort_flow) {
    if (!s) return;
    if (abort_flow && s->flow.flow_generation) tcp_flow_abort(&s->flow);

    s->connected = false;
    memset(&s->flow, 0, sizeof(s->flow));
    make_ep(0, 0, IP_VER4, &s->remoteEP);
}

static void tcp_socket_abort_pending(ksocket_t* owner) {
    if (!owner) return;

    tcp_socket_t* child = (tcp_socket_t*)socket_core_impl(owner);
    if (child && child->flow.flow_generation) tcp_socket_reset_connection(child, true);

    socket_core_close_socket(owner, false);
    socket_core_put(owner);
}

static int32_t tcp_socket_connection_state(tcp_socket_t* s) { 
    if (!s) return -1;
    if (!s->flow.flow_generation) {
        tcp_socket_reset_connection(s, false);
        return -1;
    }

    tcp_flow_t* flow = tcp_flow_from_ctx(&s->flow);
    if (!flow) {
        tcp_socket_reset_connection(s, false);
        return -1;
    }

    tcp_state_t state = flow->base.state;
    bool unread = flow->rx.rcv_buf && TCP_SEQ_GT(flow->rx.rcv_data_nxt, flow->rx.rcv_base);
    tcp_flow_put(flow);

    if (state == TCP_ESTABLISHED || state == TCP_CLOSE_WAIT) {
        s->connected = true;
        return 1;
    }

    if (state == TCP_STATE_CLOSED || state == TCP_TIME_WAIT) {
        if (unread) return -1;
        if (tcp_flow_release_closed(&s->flow) == TCP_BUSY) return 0;
        tcp_socket_reset_connection(s, false);
        return -1;
    }

    return 0;
}

socket_impl_t socket_tcp_create(ksocket_t* owner, const SocketOptions* extra) {
    if (!owner) return NULL;

    SockOptFlags supported = SOCKET_TCP_SUPPORTED_OPTIONS;
    if (extra) {
        if (extra->flags & ~supported) return NULL;
        if ((extra->flags & SOCK_OPT_DEBUG) && extra->debug_level > SOCK_DBG_ALL) return NULL;
        if ((extra->flags & SOCK_OPT_BUF_SIZE) && (!extra->buf_size || extra->buf_size > TCP_RCV_BUF_MAX)) return NULL;
        if ((extra->flags & SOCK_OPT_SEND_BUF_SIZE) && !extra->send_buf_size) return NULL;
    }

    tcp_socket_t* s = (tcp_socket_t*)zalloc(sizeof(*s));
    if (!s) return NULL;

    s->ownerSocket = owner;
    s->remoteEP.ver = IP_VER4;
    s->bindSpec.kind = BIND_ANY;
    if (extra) s->options = *extra;
    s->options.mcast_count = 0;
    s->options.mcast_groups = NULL;
    if (s->options.debug_level == SOCK_DBG_OFF) s->options.flags &= ~SOCK_OPT_DEBUG;
    if (!(s->options.flags & SOCK_OPT_TCP_KEEPIDLE)) s->options.tcp_keepidle = 0;
    if (!(s->options.flags & SOCK_OPT_TCP_KEEPINTVL)) s->options.tcp_keepintvl = 0;
    if (!(s->options.flags & SOCK_OPT_TCP_KEEPCNT)) s->options.tcp_keepcnt = 0;
    if (!(s->options.flags & SOCK_OPT_TCP_USER_TIMEOUT)) s->options.tcp_user_timeout_ms = 0;
    if (!(s->options.flags & SOCK_OPT_TCP_SYNCNT)) s->options.tcp_syncnt = 0;
    s->options.flags |= SOCK_OPT_TCP_SACK | SOCK_OPT_TCP_DSACK;
    s->options.flags |= SOCK_OPT_DONTFRAG;
    if (!(s->options.flags & SOCK_OPT_BUF_SIZE)) {
        s->options.flags |= SOCK_OPT_BUF_SIZE;
        s->options.buf_size = TCP_DEFAULT_RCV_BUF;
    }

    s->options.buf_size = tcp_clamp_rcvbuf(s->options.buf_size);
    if (!(s->options.flags & SOCK_OPT_TCP_MAXSEG) || !s->options.tcp_maxseg) {
        s->options.flags &= ~SOCK_OPT_TCP_MAXSEG;
        s->options.tcp_maxseg = 0;
    } else if (s->options.tcp_maxseg < 256u || s->options.tcp_maxseg > TCP_MAX_MSS) {
        release(s);
        return NULL;
    }
    if (!(s->options.flags & SOCK_OPT_LINGER) || !s->options.linger.enabled) {
        s->options.flags &= ~SOCK_OPT_LINGER;
        memset(&s->options.linger, 0, sizeof(s->options.linger));
    } else s->options.linger.enabled = 1;
    if (s->options.flags & SOCK_OPT_TCP_DSACK) s->options.flags |= SOCK_OPT_TCP_SACK;
    if (((s->options.flags & SOCK_OPT_TCP_KEEPIDLE) && (!s->options.tcp_keepidle || s->options.tcp_keepidle > UINT32_MAX / 1000)) || ((s->options.flags & SOCK_OPT_TCP_KEEPINTVL) && 
    (!s->options.tcp_keepintvl || s->options.tcp_keepintvl > UINT32_MAX / 1000)) || ((s->options.flags & SOCK_OPT_TCP_KEEPCNT) && (!s->options.tcp_keepcnt || s->options.tcp_keepcnt > 255))) {
        release(s);
        return NULL;
    }
    if ((s->options.flags & SOCK_OPT_TCP_SYNCNT) && (!s->options.tcp_syncnt || s->options.tcp_syncnt > 255)) {
        release(s);
        return NULL;
    }
    return s;
}

int32_t socket_setopt_tcp(socket_impl_t sh, SockOptFlags opt, const void* value, uint32_t len) {
    tcp_socket_t* s = (tcp_socket_t*)sh;
    if (!s) return SOCK_ERR_INVAL;

    switch (opt) {
        case SOCK_OPT_TCP_KEEPIDLE:
        case SOCK_OPT_TCP_KEEPINTVL:
        case SOCK_OPT_TCP_KEEPCNT:
        case SOCK_OPT_TCP_USER_TIMEOUT:
        case SOCK_OPT_TCP_QUICKACK:
        case SOCK_OPT_TCP_CORK:
        case SOCK_OPT_TCP_SYNCNT: {
            if (!value || len != sizeof(uint32_t)) return SOCK_ERR_INVAL;
            uint32_t v;
            memcpy(&v, value, sizeof(v));
            if ((opt == SOCK_OPT_TCP_KEEPIDLE || opt == SOCK_OPT_TCP_KEEPINTVL) && (v == 0 || v > UINT32_MAX / 1000)) return SOCK_ERR_INVAL;
            if ((opt == SOCK_OPT_TCP_KEEPCNT || opt == SOCK_OPT_TCP_SYNCNT) && (v == 0 || v > 255)) return SOCK_ERR_INVAL;
            switch (opt) {
                case SOCK_OPT_TCP_KEEPIDLE:
                    s->options.tcp_keepidle = v;
                    s->options.flags |= opt;
                    break;
                case SOCK_OPT_TCP_KEEPINTVL:
                    s->options.tcp_keepintvl = v;
                    s->options.flags |= opt;
                    break;
                case SOCK_OPT_TCP_KEEPCNT:
                    s->options.tcp_keepcnt = v; 
                    s->options.flags |= opt;
                    break;
                case SOCK_OPT_TCP_SYNCNT:
                    s->options.tcp_syncnt = v;
                    s->options.flags |= opt;
                    break;
                case SOCK_OPT_TCP_USER_TIMEOUT:
                    s->options.tcp_user_timeout_ms = v;
                    s->options.flags |= opt;
                    break;
                case SOCK_OPT_TCP_QUICKACK:
                case SOCK_OPT_TCP_CORK:
                    if (v) s->options.flags |= opt;
                    else s->options.flags &= ~opt;
                    break;
                default: break;
            }
            if (s->flow.flow_generation) tcp_flow_apply_socket_options(&s->flow, &s->options, opt);
            return SOCK_OK;
        }
        case SOCK_OPT_KEEPALIVE:
        case SOCK_OPT_TCP_NO_DELAY: {
            if (!value || len != sizeof(uint32_t)) return SOCK_ERR_INVAL;
            uint32_t v = 0;
            memcpy(&v, value, sizeof(v));
            if (v) s->options.flags |= opt;
            else s->options.flags &= ~opt;
            if (s->flow.flow_generation) tcp_flow_apply_socket_options(&s->flow, &s->options, opt);
            return SOCK_OK;
        }
        case SOCK_OPT_SEND_BUF_SIZE: {
            if (!value || len != sizeof(uint32_t)) return SOCK_ERR_INVAL;
            uint32_t v = 0;
            memcpy(&v, value, sizeof(v));
            if (!v) return SOCK_ERR_INVAL;
            s->options.send_buf_size = v;
            s->options.flags |= SOCK_OPT_SEND_BUF_SIZE;
            if (s->flow.flow_generation) tcp_flow_apply_socket_options(&s->flow, &s->options, opt);
            return SOCK_OK;
        }
        case SOCK_OPT_BIND_NO_CARRIER:
        case SOCK_OPT_REUSEADDR: {
            if (s->localPort || s->connected || s->listening) return SOCK_ERR_STATE;
            return socket_common_options_set(&s->options, opt, value, len);
        }
        case SOCK_OPT_DONTROUTE: {
            if (s->flow.flow_generation) return SOCK_ERR_STATE;
            return socket_common_options_set(&s->options, opt, value, len);
        }
        case SOCK_OPT_NONBLOCK:
            return socket_common_options_set(&s->options, opt, value, len);
        case SOCK_OPT_TCP_SACK:
        case SOCK_OPT_TCP_DSACK:
            if (s->flow.flow_generation || s->listening) return SOCK_ERR_STATE;
            return socket_common_options_set(&s->options, opt, value, len);
        case SOCK_OPT_TCP_MAXSEG: {
            if (!value || len != sizeof(uint32_t)) return SOCK_ERR_INVAL;
            uint32_t v = 0;
            memcpy(&v, value, sizeof(v));
            if (v && (v < 256u || v > TCP_MAX_MSS)) return SOCK_ERR_INVAL;
            s->options.tcp_maxseg = v;
            if (v) s->options.flags |= SOCK_OPT_TCP_MAXSEG;
            else s->options.flags &= ~SOCK_OPT_TCP_MAXSEG;
            if (s->flow.flow_generation) tcp_flow_apply_socket_options(&s->flow, &s->options, opt);
            return SOCK_OK;
        }
        case SOCK_OPT_LINGER: {
            if (!value || len != sizeof(SocketLinger)) return SOCK_ERR_INVAL;
            SocketLinger linger;
            memcpy(&linger, value, sizeof(linger));
            s->linger_wait = false;
            if (linger.enabled) {
                linger.enabled = 1;
                s->options.linger = linger;
                s->options.flags |= SOCK_OPT_LINGER;
            } else {
                memset(&s->options.linger, 0, sizeof(s->options.linger));
                s->options.flags &= ~SOCK_OPT_LINGER;
            }
            return SOCK_OK;
        }
        case SOCK_OPT_BUF_SIZE: {
            if (!value || len != sizeof(uint32_t)) return SOCK_ERR_INVAL;
            if (s->flow.flow_generation || s->listening) return SOCK_ERR_STATE;
            uint32_t v = 0;
            memcpy(&v, value, sizeof(v));
            if (!v || v > TCP_RCV_BUF_MAX) return SOCK_ERR_INVAL;
            v = tcp_clamp_rcvbuf(v);
            return socket_common_options_set(&s->options, opt, &v, sizeof(v));
        }
        case SOCK_OPT_RECV_TIMEOUT:
        case SOCK_OPT_SEND_TIMEOUT:
        case SOCK_OPT_DEBUG:
            return socket_common_options_set(&s->options, opt, value, len);
        case SOCK_OPT_DONTFRAG:
        case SOCK_OPT_TTL: {
            int32_t rc = socket_common_options_set(&s->options, opt, value, len);
            if (rc != SOCK_OK) return rc;
            if (s->flow.flow_generation) tcp_flow_apply_socket_options(&s->flow, &s->options, opt);
            return SOCK_OK;
        }
        default:
            return SOCK_ERR_INVAL;
    }
}

int32_t socket_getopt_tcp(socket_impl_t sh, int32_t opt, void* value, uint32_t* len) {
    tcp_socket_t* s = (tcp_socket_t*)sh;
    if (!s || !len) return SOCK_ERR_INVAL;

    switch ((uint32_t)opt) {
        case SOCK_GET_REMOTE_ENDPOINT:
            return socket_common_get_value(&s->remoteEP, sizeof(s->remoteEP), value, len);
        case SOCK_GET_BIND_SPEC:
            return socket_common_get_value(&s->bindSpec, sizeof(s->bindSpec), value, len);
        case SOCK_GET_LAST_RX_SPEC: {
            SockBindSpec spec;
            memset(&spec, 0, sizeof(spec));
            spec.kind = BIND_ANY;
            tcp_flow_t* flow = tcp_flow_from_ctx(&s->flow);
            if (flow) {
                if (flow->base.l3_id) {
                    spec.kind = BIND_L3;
                    spec.ver = flow->base.local.ver;
                    spec.l3_id = flow->base.l3_id;
                }
                tcp_flow_put(flow);
            }
            return socket_common_get_value(&spec, sizeof(spec), value, len);
        }
        case SOCK_GET_OPT_LINGER:
            return socket_common_get_value( &s->options.linger, sizeof(s->options.linger), value, len);
        default:
            break;
    }

    uint32_t v = 0;
    switch ((uint32_t)opt) {
        case SOCK_GET_BOUND:
            v = s->localPort != 0;
            break;
        case SOCK_GET_CONNECTED:
            v = tcp_socket_connection_state(s) > 0;
            break;
        case SOCK_GET_LISTENING:
            v = s->listening;
            break;
        case SOCK_GET_LOCAL_PORT:
            v = s->localPort;
            break;
        case SOCK_GET_RECV_QUEUED:
            v = s->flow.flow_generation ? tcp_flow_readable(&s->flow) : 0;
            break;
        case SOCK_GET_SEND_QUEUED: {
            tcp_flow_t* flow = tcp_flow_from_ctx(&s->flow);
            if (flow) {
                v = flow->tx.queued_bytes + flow->tx.nagle_len;
                tcp_flow_put(flow);
            }
            break;
        }
        case SOCK_GET_TCP_STATE: {
            tcp_flow_t* flow = tcp_flow_from_ctx(&s->flow);
            if (flow) {
                v = flow->base.state;
                tcp_flow_put(flow);
            } else v = s->listening ? TCP_LISTEN : TCP_STATE_CLOSED;
            break;
        }
        case SOCK_GET_TCP_MSS: {
            tcp_flow_t* flow = tcp_flow_from_ctx(&s->flow);
            if (flow) {
                v = flow->tx.mss;
                tcp_flow_put(flow);
            }
            break;
        }
        case SOCK_GET_TCP_RTT_MS: {
            tcp_flow_t* flow = tcp_flow_from_ctx(&s->flow);
            if (flow) {
                v = flow->tx.rtt_valid ? flow->tx.srtt : 0;
                tcp_flow_put(flow);
            }
            break;
        }
        case SOCK_GET_TCP_RETRANSMITS: {
            tcp_flow_t* flow = tcp_flow_from_ctx(&s->flow);
            if (flow) {
                for (uint32_t i = 0; i < TCP_MAX_TX_SEGS; ++i) if (flow->tx.txq[i].used) v += flow->tx.txq[i].retransmit_cnt;
                tcp_flow_put(flow);
            }
            break;
        }
        case SOCK_GET_TCP_CWND:
        case SOCK_GET_TCP_SSTHRESH:
        case SOCK_GET_TCP_RTO_MS:
        case SOCK_GET_IP_PATH_MTU: {
            tcp_flow_t* flow = tcp_flow_from_ctx(&s->flow);
            if (!flow) return SOCK_ERR_STATE;
            switch (opt) {
                case SOCK_GET_TCP_CWND:
                    v = flow->tx.cwnd;
                    break;
                case SOCK_GET_TCP_SSTHRESH:
                    v = flow->tx.ssthresh;
                    break;
                case SOCK_GET_TCP_RTO_MS:
                    v = flow->tx.rto;
                    break;
                case SOCK_GET_IP_PATH_MTU:
                    v = flow->tx.path_mss + (sizeof(tcp_hdr_t) + (flow->base.local.ver == IP_VER6 ? sizeof(ipv6_hdr_t) : sizeof(ipv4_hdr_t)));
                    break;
            }
            tcp_flow_put(flow);
            break;
        }
        case SOCK_GET_OPT_TCP_KEEPIDLE:
            if ((s->options.flags & SOCK_OPT_TCP_KEEPIDLE) && s->options.tcp_keepidle) v = s->options.tcp_keepidle;
            else v = SOCKET_DEFAULT_KEEPALIVE_MS / 1000;
            break;
        case SOCK_GET_OPT_TCP_KEEPINTVL:
            v = (s->options.flags & SOCK_OPT_TCP_KEEPINTVL) && s->options.tcp_keepintvl ? s->options.tcp_keepintvl : TCP_KEEPALIVE_INTERVAL_MS / 1000;
            break;
        case SOCK_GET_OPT_TCP_KEEPCNT:
            v = (s->options.flags & SOCK_OPT_TCP_KEEPCNT) && s->options.tcp_keepcnt ? s->options.tcp_keepcnt : TCP_KEEPALIVE_PROBES;
            break;
        case SOCK_GET_OPT_TCP_USER_TIMEOUT:
            v = (s->options.flags & SOCK_OPT_TCP_USER_TIMEOUT) ? s->options.tcp_user_timeout_ms : 0;
            break;
        case SOCK_GET_OPT_TCP_QUICKACK: { 
            tcp_flow_t* flow = tcp_flow_from_ctx(&s->flow);
            v = flow ? flow->timer.quickack : (s->options.flags & SOCK_OPT_TCP_QUICKACK) != 0;
            if (flow) tcp_flow_put(flow);
            break;
        }
        case SOCK_GET_OPT_TCP_CORK:
            v = (s->options.flags & SOCK_OPT_TCP_CORK) != 0;
            break;
        case SOCK_GET_OPT_TCP_SYNCNT:
            v = (s->options.flags & SOCK_OPT_TCP_SYNCNT) && s->options.tcp_syncnt ? s->options.tcp_syncnt : TCP_MAX_RETRANS;
            break;
        case SOCK_GET_TCP_URGENT_REMAINING: {
            tcp_flow_t* flow = tcp_flow_from_ctx(&s->flow);
            if (flow) {
                if (flow->rx.urg_valid && TCP_SEQ_GT(flow->rx.urg_seq, flow->rx.rcv_base)) v = flow->rx.urg_seq - flow->rx.rcv_base;
                tcp_flow_put(flow);
            }
            break;
        }
        case SOCK_GET_OPT_KEEPALIVE:
            v = (s->options.flags & SOCK_OPT_KEEPALIVE) != 0;
            break;
        case SOCK_GET_OPT_TCP_NO_DELAY:
            v = (s->options.flags & SOCK_OPT_TCP_NO_DELAY) != 0;
            break;
        case SOCK_GET_OPT_SEND_BUF_SIZE:
            v = tcp_clamp_sndbuf((s->options.flags & SOCK_OPT_SEND_BUF_SIZE) ? s->options.send_buf_size : 0);
            break;
        case SOCK_GET_OPT_TCP_MAXSEG:
            v = s->options.tcp_maxseg;
            break;
        case SOCK_GET_OPT_RECV_TIMEOUT:
        case SOCK_GET_OPT_SEND_TIMEOUT:
        case SOCK_GET_OPT_BUF_SIZE:
        case SOCK_GET_OPT_DEBUG:
        case SOCK_GET_OPT_DONTFRAG:
        case SOCK_GET_OPT_TTL:
        case SOCK_GET_OPT_NONBLOCK:
        case SOCK_GET_OPT_BIND_NO_CARRIER:
        case SOCK_GET_OPT_DONTROUTE:
        case SOCK_GET_OPT_REUSEADDR:
        case SOCK_GET_OPT_TCP_SACK:
        case SOCK_GET_OPT_TCP_DSACK:
            return socket_common_options_get(&s->options, opt, value, len);
        default:
            return SOCK_ERR_UNSUP;
    }

    return socket_common_get_value(&v, sizeof(v), value, len);
}

int32_t socket_bind_tcp(socket_impl_t sh, const SockBindSpec* spec_in, uint16_t port) {
    tcp_socket_t* s = (tcp_socket_t*)sh;
    if (!s || !spec_in) return SOCK_ERR_INVAL;

    netlog_socket_event_t ev = {0};
    ev.comp = NETLOG_COMP_TCP;
    ev.action = NETLOG_ACT_BIND;
    ev.pid = socket_core_pid(s->ownerSocket);
    ev.u0 = port;
    ev.bind_spec = *spec_in;
    netlog_socket_event(&s->options, &ev);

    irq_flags_t irq = irq_save_disable(); //TODO lock
    int32_t rc = SOCK_OK;
    if (s->closed) rc = SOCK_ERR_STATE;
    else if (s->localPort) rc = SOCK_ERR_BOUND;
    else if (!s->ownerSocket) rc = SOCK_ERR_SYS;
    else {
        SockBindSpec spec = *spec_in;
        if (!socket_bind_prepare_spec(&spec, PROTO_TCP, s->options.flags)) rc = SOCK_ERR_INVAL;
        else {
            int32_t bind_port = port;
            socket_bind_token_t token = 0;
            if (!bind_port) {
                bind_port = socket_bind_alloc_ephemeral(s->ownerSocket, PROTO_TCP, &spec, s->options.flags & (SOCK_OPT_REUSEADDR | SOCK_OPT_BIND_NO_CARRIER), &token);
                if (bind_port < 0) rc = SOCK_ERR_NO_PORT;
            } else if (!socket_bind_insert(s->ownerSocket, PROTO_TCP, &spec, port, s->options.flags & (SOCK_OPT_REUSEADDR | SOCK_OPT_BIND_NO_CARRIER), true, &token)) rc = SOCK_ERR_BOUND;

            if (rc == SOCK_OK) { 
                s->bindSpec = spec;
                s->bindToken = token;
                l2_interface_t *link = spec.kind == BIND_L2 ? l2_interface_find_by_index(spec.ifindex) : NULL;
                s->bind_generation = link ? link->generation : 0;
                s->localPort = (uint16_t)bind_port;
            }
        }
    }
    irq_restore(irq);
    return rc;
}

int32_t socket_listen_tcp(socket_impl_t sh, int32_t backlog) {
    tcp_socket_t* s = (tcp_socket_t*)sh;
    if (!s) return SOCK_ERR_INVAL;
    if (!s->bindToken || s->connected) return SOCK_ERR_STATE;

    int32_t cap = backlog > TCP_MAX_BACKLOG ? TCP_MAX_BACKLOG : backlog;
    if (cap < 1) cap = 1;
    if (s->listening && s->pending.buffer && cring_capacity(&s->pending) == (uint32_t)cap) return SOCK_OK;

    ksocket_t** pending = (ksocket_t**)zalloc(sizeof(ksocket_t*)*cap);
    if (!pending) return SOCK_ERR_SYS;

    irq_flags_t irq = irq_save_disable();
    if (s->closed || socket_core_is_closing(s->ownerSocket) || !socket_bind_tcp_listen(s->bindToken)) {
        irq_restore(irq);
        release(pending);
        return SOCK_ERR_BOUND;
    }
    CRingBuffer old_pending = s->pending;
    uint32_t old_len = cring_size(&old_pending);
    uint32_t keep = old_len < (uint32_t)cap ? old_len : (uint32_t)cap;
    cring_init(&s->pending, pending, (uint32_t)cap, sizeof(ksocket_t*));
    for (uint32_t i = 0; i < keep; i++) {
        ksocket_t** old = (ksocket_t**)cring_front(&old_pending);
        if (!old) break;
        cring_push(&s->pending, old);
        cring_drop(&old_pending);
    }
    s->listening = true;
    irq_restore(irq);

    ksocket_t* owner;
    while (cring_pop(&old_pending, &owner)) {
        if (owner) tcp_socket_abort_pending(owner);
    }
    if (old_pending.buffer) release(old_pending.buffer);
    return SOCK_OK;
}

//TODO replace polling with a socket wait queue when kernel events are present
socket_handle_t socket_accept_tcp(socket_impl_t sh) {
    tcp_socket_t* s = (tcp_socket_t*)sh;
    if (!s) return 0;

    uint32_t start_ms = get_time();
    while (1) {
        irq_flags_t irq = irq_save_disable(); //TODO lock
        if (socket_core_is_closing(s->ownerSocket) || !s->ownerSocket->pid || s->closed || !s->listening || !s->pending.buffer) {
            irq_restore(irq);
            return 0;
        }

        for (uint32_t i = 0; i < cring_size(&s->pending);) {
            ksocket_t** head = (ksocket_t**)cring_at(&s->pending, i);
            ksocket_t* child = head ? *head : NULL;
            tcp_socket_t* client = child ? (tcp_socket_t*)child->impl : NULL;
            if (!child || child->pid || child->app_refs || child->kind != SOCKET_KIND_TCP || !child->visible || socket_core_is_closing(child)) {
                cring_remove(&s->pending, i, &child);
                if (child && !child->pid && child->kind == SOCKET_KIND_TCP && !socket_core_is_closing(child)) tcp_socket_abort_pending(child);
                else if (child) socket_core_put(child);
                continue;
            }
            int32_t state = tcp_socket_connection_state(client);

            if (!state) {
                i++;
                continue;
            }
            cring_remove(&s->pending, i, &child);
            if (state > 0) {
                child->pid = s->ownerSocket->pid;
                socket_handle_t handle = socket_core_export_handle(child);
                socket_core_put(child);
                irq_restore(irq);
                return handle;
            }
            tcp_socket_abort_pending(child);
        }
        irq_restore(irq);

        if (s->options.flags & SOCK_OPT_NONBLOCK) return NULL;
        if ((s->options.flags & SOCK_OPT_RECV_TIMEOUT) && s->options.recv_timeout_ms) {
            uint32_t elapsed = get_time() - start_ms;
            if (elapsed >= s->options.recv_timeout_ms) return NULL;
        }
        msleep(5);
    }
}

int32_t socket_connect_tcp(socket_impl_t sh, const net_l4_endpoint* dst) {
    tcp_socket_t* s = (tcp_socket_t*)sh;
    if (!s) return SOCK_ERR_INVAL;
    if (s->closed) return SOCK_ERR_STATE;

    netlog_socket_event_t ev = {0};
    ev.comp = NETLOG_COMP_TCP;
    ev.action = NETLOG_ACT_CONNECT;
    ev.pid = socket_core_pid(s->ownerSocket);
    if (dst) ev.dst_ep = *dst;
    netlog_socket_event(&s->options, &ev);

    if (s->listening) return SOCK_ERR_STATE;
    if (!dst || !dst->port) return SOCK_ERR_INVAL;
    if (dst->ver != IP_VER4 && dst->ver != IP_VER6) return SOCK_ERR_INVAL;
    if (!firewall_allows(PROTO_TCP, NET_CTRL_FIREWALL_OUT, dst, s->localPort, false)) return SOCK_ERR_PERM;
    if (s->flow.flow_generation) {
        if (s->remoteEP.port && !net_ep_equal(&s->remoteEP, dst)) return SOCK_ERR_STATE;
    } else {
        if (s->connected) return SOCK_ERR_STATE;

        net_l4_endpoint d = *dst;
        l3_id_t chosen_l3 = 0;

        if (d.ver == IP_VER6) {
            if (ipv6_is_unspecified(d.ip) || ipv6_is_multicast(d.ip)) return SOCK_ERR_INVAL;
            ipv6_tx_plan_t p6;
            if (!socket_bind_build_ipv6_tx_plan(&s->bindSpec, s->localPort != 0, d.ip, &p6)) return SOCK_ERR_NO_ROUTE;
            if ((s->options.flags & SOCK_OPT_DONTROUTE) && !ipv6_tx_plan_onlink(&p6, d.ip)) return SOCK_ERR_NO_ROUTE;
            chosen_l3 = p6.l3_id;
        } else if (d.ver == IP_VER4) {
            uint32_t dip = 0;
            memcpy(&dip, d.ip, 4);
            if (ipv4_is_unspecified(dip) || ipv4_is_multicast(dip) || ipv4_is_limited_broadcast(dip)) return SOCK_ERR_INVAL;
            ipv4_tx_plan_t p4;
            if (!socket_bind_build_ipv4_tx_plan(&s->bindSpec, s->localPort != 0, dip, &p4)) return SOCK_ERR_NO_ROUTE;
            if ((s->options.flags & SOCK_OPT_DONTROUTE) && !ipv4_tx_plan_onlink(&p4, dip)) return SOCK_ERR_NO_ROUTE;
            chosen_l3 = p4.l3_id;
        } else return SOCK_ERR_INVAL;

        if (!chosen_l3) return SOCK_ERR_NO_ROUTE;

        if (d.ver == IP_VER4) {
            l3_ipv4_interface_t* v4 = l3_v4(chosen_l3);
            if (!ipv4_l3_is_ready(v4)) return SOCK_ERR_SYS;
            uint32_t dip = 0;
            memcpy(&dip, d.ip, 4);
            if (ipv4_is_directed_broadcast(v4->ip, v4->mask, dip)) return SOCK_ERR_INVAL;
        } else if (d.ver == IP_VER6) {
            l3_ipv6_interface_t* v6 = l3_v6(chosen_l3);
            if (!ipv6_l3_is_ready(v6)) return SOCK_ERR_SYS;
        } else return SOCK_ERR_INVAL;

        bool ephemeral_allocated = false;
        if (s->localPort == 0) {
            if (!s->ownerSocket) return SOCK_ERR_SYS;
            socket_bind_token_t token = 0;
            int32_t p = socket_bind_alloc_ephemeral_l3(s->ownerSocket, PROTO_TCP, chosen_l3, s->options.flags & (SOCK_OPT_REUSEADDR | SOCK_OPT_BIND_NO_CARRIER), &s->bindSpec, &token);
            if (p < 0) return SOCK_ERR_NO_PORT;
            s->localPort = (uint16_t)p;
            s->bindToken = token;
            ephemeral_allocated = true;
        }

        memset(&s->flow, 0, sizeof(s->flow));
        if (!tcp_handshake_l3(chosen_l3, s->localPort, &d, &s->flow, &s->options, socket_core_export_handle(s->ownerSocket))) {
            tcp_socket_reset_connection(s, true);

            if (ephemeral_allocated) {
                if (s->bindToken) {
                    socket_bind_remove(s->bindToken);
                    s->bindToken = 0;
                }
                s->localPort = 0;
                memset(&s->bindSpec, 0, sizeof(s->bindSpec));
                s->bindSpec.kind = BIND_ANY;
            }
            int32_t error = socket_core_take_error(s->ownerSocket);
            return error ? error : SOCK_ERR_SYS;
        }

        s->remoteEP = d;
    }

    uint32_t start_ms = get_time();
    uint32_t timeout_ms = (s->options.flags & SOCK_OPT_SEND_TIMEOUT) ? s->options.send_timeout_ms : 0;

    while (1) {
        if (s->closed || socket_core_is_closing(s->ownerSocket)) return SOCK_ERR_STATE;
        int32_t state = tcp_socket_connection_state(s);
        if (state > 0) break;
        if (state < 0) {
            int32_t error = socket_core_take_error(s->ownerSocket);
            return error ? error : SOCK_ERR_STATE;
        }
        if (s->options.flags & SOCK_OPT_NONBLOCK) return SOCK_ERR_WOULDBLOCK;

        uint32_t now_ms = get_time();
        if (timeout_ms && now_ms - start_ms >= timeout_ms) {
            tcp_socket_reset_connection(s, true);
            return SOCK_ERR_TIMED_OUT;
        }
        msleep(5);
    }

    netlog_socket_event_t ev1 = {0};
    ev1.comp = NETLOG_COMP_TCP;
    ev1.action = NETLOG_ACT_CONNECTED;
    ev1.pid = socket_core_pid(s->ownerSocket);
    ev1.u0 = s->localPort;
    ev1.u1 = s->remoteEP.port;
    ev1.local_port = s->localPort;
    ev1.remote_ep = s->remoteEP;
    netlog_socket_event(&s->options, &ev1);
    return SOCK_OK;
}

int64_t socket_send_tcp(socket_impl_t sh, const void* buf, uint64_t len) {
    tcp_socket_t* s = (tcp_socket_t*)sh;
    if (!s) return SOCK_ERR_INVAL;

    netlog_socket_event_t ev = {0};
    ev.comp = NETLOG_COMP_TCP;
    ev.action = NETLOG_ACT_SEND;
    ev.pid = socket_core_pid(s->ownerSocket);
    ev.u0 = (uint32_t)len;
    ev.local_port = s->localPort;
    ev.remote_ep = s->remoteEP;
    netlog_socket_event(&s->options, &ev);

    int32_t connection_state = tcp_socket_connection_state(s);
    if (connection_state <= 0 || !s->flow.flow_generation) {
        if (connection_state == 0) return SOCK_ERR_WOULDBLOCK;
        int32_t error = socket_core_take_error(s->ownerSocket);
        return error ? error : SOCK_ERR_STATE;
    }
    if (!buf && len) return SOCK_ERR_INVAL;
    if (!len) return 0;

    uint32_t chunk = len > UINT32_MAX ? UINT32_MAX : (uint32_t)len;
    uint32_t start_ms = (uint32_t)get_time();
    while (1) {
        irq_flags_t irq = irq_save_disable();
        if (s->closed || socket_core_is_closing(s->ownerSocket)) {
            irq_restore(irq);
            return SOCK_ERR_STATE;
        }
        tcp_data flow = s->flow;
        irq_restore(irq);
        flow.payload.ptr = (uintptr_t)buf;
        flow.payload.size = chunk;
        flow.flags = (1u << PSH_F) | (1u << ACK_F);

        tcp_result_t res = tcp_flow_send(&flow);
        if (res != TCP_OK && res != TCP_WOULDBLOCK) {
            if (res != TCP_INVALID) return SOCK_ERR_SYS;
            int32_t error = socket_core_take_error(s->ownerSocket);
            return error ? error : SOCK_ERR_STATE;
        }
        if (flow.payload.size) return (int64_t)flow.payload.size;
        if (s->options.flags & SOCK_OPT_NONBLOCK) return SOCK_ERR_WOULDBLOCK;

        if ((s->options.flags & SOCK_OPT_SEND_TIMEOUT) && s->options.send_timeout_ms) {
            uint32_t now_ms = (uint32_t)get_time();
            uint32_t elapsed_ms = now_ms - start_ms;
            if (elapsed_ms >= s->options.send_timeout_ms) return SOCK_ERR_WOULDBLOCK;
            uint32_t wait_ms = s->options.send_timeout_ms - elapsed_ms;
            if (wait_ms > 5) wait_ms = 5;
            msleep(wait_ms);
        }else msleep(5);
    }
}

int64_t socket_recv_tcp(socket_impl_t sh, void* buf, uint64_t len) {
    tcp_socket_t* s = (tcp_socket_t*)sh;
    if (!s) return SOCK_ERR_INVAL;

    netlog_socket_event_t ev = {0};
    ev.comp = NETLOG_COMP_TCP;
    ev.action = NETLOG_ACT_RECV;
    ev.pid = socket_core_pid(s->ownerSocket);
    ev.u0 = (uint32_t)len;
    ev.local_port = s->localPort;
    ev.remote_ep = s->remoteEP;
    netlog_socket_event(&s->options, &ev);

    if (!buf || !len) return 0;
    int32_t connection_state = tcp_socket_connection_state(s);
    if (connection_state < 0 && !tcp_flow_readable(&s->flow)) {
        int32_t error = socket_core_take_error(s->ownerSocket);
        return error ? error : 0;
    }
    if ((connection_state == 0 && !s->connected) || !s->flow.flow_generation) return SOCK_ERR_WOULDBLOCK;

    //TODO add receive low water mark support when socket events exist
    uint32_t start_ms = (uint32_t)get_time();
    while (1) {
        if (s->closed || socket_core_is_closing(s->ownerSocket)) return 0;
        uint32_t readable = tcp_flow_readable(&s->flow);
        bool closed = tcp_flow_recv_closed(&s->flow);
        if (readable || closed) {
            int64_t n = tcp_flow_read(&s->flow, buf, len);
            if (n > 0) return n;
            if (n == TCP_DISCONNECT) {
                int32_t error = socket_core_take_error(s->ownerSocket);
                return error ? error : 0;
            }
            if (n < 0) return SOCK_ERR_STATE;
        }
        if (closed || !s->connected) {
            int32_t error = socket_core_take_error(s->ownerSocket);
            return error ? error : 0;
        }
        if (s->options.flags & SOCK_OPT_NONBLOCK) return SOCK_ERR_WOULDBLOCK;
        if ((s->options.flags & SOCK_OPT_RECV_TIMEOUT) && s->options.recv_timeout_ms) {

            uint32_t now_ms = (uint32_t)get_time();
            uint32_t elapsed_ms = now_ms - start_ms;
            if (elapsed_ms >= s->options.recv_timeout_ms) return SOCK_ERR_WOULDBLOCK;

            uint32_t wait_ms = s->options.recv_timeout_ms - elapsed_ms;
            if (wait_ms > 5) wait_ms = 5;
            msleep(wait_ms);
        }else msleep(5);
    }
}

int32_t socket_close_tcp(socket_impl_t sh) {
    tcp_socket_t* s = (tcp_socket_t*)sh;
    if (!s) return SOCK_ERR_INVAL;
    if (s->closed) return SOCK_OK;

    irq_flags_t irq = irq_save_disable();
    if (!s->close_logged) {
        s->close_logged = true;
        netlog_socket_event_t ev = {0};
        ev.comp = NETLOG_COMP_TCP;
        ev.action = NETLOG_ACT_CLOSE;
        ev.pid = socket_core_pid(s->ownerSocket);
        ev.local_port = s->localPort;
        ev.remote_ep = s->remoteEP;
        netlog_socket_event(&s->options, &ev);
    }
    irq_restore(irq);

    int32_t connection_state = tcp_socket_connection_state(s);
    bool linger = (s->options.flags & SOCK_OPT_LINGER) && s->options.linger.enabled;
    if (s->flow.flow_generation) {
        if (connection_state == 0 && !s->connected) tcp_flow_abort(&s->flow);
        else if (connection_state >= 0) {
            if (linger && s->options.linger.timeout_ms == 0) tcp_flow_abort(&s->flow);
            else {
                bool closed = tcp_flow_is_closed(&s->flow);
                if (connection_state > 0 && !closed && !s->linger_wait) {
                    tcp_result_t flush_rc = tcp_flow_flush(&s->flow);
                    if (flush_rc == TCP_OK || flush_rc == TCP_WOULDBLOCK) {
                        tcp_result_t close_rc = tcp_flow_close(&s->flow);
                        if (close_rc != TCP_OK && close_rc != TCP_INVALID) tcp_flow_abort(&s->flow);
                    } else if (flush_rc != TCP_INVALID) tcp_flow_abort(&s->flow);
                    closed = tcp_flow_is_closed(&s->flow);
                }

                if (linger && !closed && s->ownerSocket->closing && s->ownerSocket->close_wait && !s->ownerSocket->owner_exit && !(s->options.flags & SOCK_OPT_NONBLOCK)) {
                    tcp_flow_t* flow = tcp_flow_from_ctx(&s->flow);
                    bool waiting = flow && flow->base.state != TCP_FIN_WAIT_2;
                    if (flow) tcp_flow_put(flow);
                    if (waiting) {
                        uint64_t now = get_time();
                        if (!s->linger_wait) {
                            s->linger_wait = true;
                            s->linger_start = now;
                        }
                        if (now - s->linger_start < s->options.linger.timeout_ms) return SOCK_ERR_WOULDBLOCK;
                    }
                }

                if (closed) {
                    tcp_result_t release_rc = tcp_flow_release_closed(&s->flow);
                    if (release_rc != TCP_OK && release_rc != TCP_INVALID && release_rc != TCP_BUSY) tcp_flow_abort(&s->flow);
                }
            }
        }
    }

    irq = irq_save_disable();
    CRingBuffer pending = s->pending;
    memset(&s->pending, 0, sizeof(s->pending));
    bool listening = s->listening;
    s->listening = false;
    if (listening) tcp_listener_retire(s->ownerSocket);
    irq_restore(irq);
    if (pending.buffer) {
        ksocket_t* owner;
        while (cring_pop(&pending, &owner)) {
            if (owner) tcp_socket_abort_pending(owner);
        }
        release(pending.buffer);
    }

    if (s->bindToken) {
        socket_bind_remove(s->bindToken);
        s->bindToken = 0;
    }
    s->localPort = 0;
    memset(&s->bindSpec, 0, sizeof(s->bindSpec));
    s->bindSpec.kind = BIND_ANY;
    s->bind_generation = 0;

    //TODO https://www.rfc-editor.org/rfc/rfc9293.html 3.6.1, SHLD-3. should it reset if unread data is discarded?
    tcp_flow_t* flow = tcp_flow_from_ctx(&s->flow);
    if (flow) {
        irq = irq_save_disable();
        flow->base.owner_handle = 0;
        flow->base.orphaned = 1;
        if (flow->base.state == TCP_TIME_WAIT || flow->base.state == TCP_STATE_CLOSED) tcp_flow_release_closed(&s->flow);
        else {
            uint32_t n = 0;
            if (flow->rx.rcv_buf && TCP_SEQ_GT(flow->rx.rcv_data_nxt, flow->rx.rcv_base)) n = flow->rx.rcv_data_nxt - flow->rx.rcv_base;
            if (n){
                uint32_t old_edge = flow->rx.rcv_adv_edge;
                flow->rx.rcv_base += n;
                tcp_update_adv_wnd(flow, 1);
                if (TCP_SEQ_GT(flow->rx.rcv_adv_edge, old_edge)) tcp_send_ack_now(flow);
            }
        }
        irq_restore(irq);
        tcp_flow_put(flow);
    }
    tcp_socket_reset_connection(s, false);
    s->closed = true;
    return SOCK_OK;
}

void socket_tcp_l3_deleted(socket_impl_t sh, l3_id_t l3_id) {
    tcp_socket_t *s = (tcp_socket_t*)sh;
    if (!s) return;
    irq_flags_t irq = irq_save_disable();
    if ((s->bindSpec.kind == BIND_L3 || s->bindSpec.kind == BIND_IP) && s->bindSpec.l3_id == l3_id) {
        tcp_socket_reset_connection(s, true);
        socket_close_tcp(sh);
    }
    irq_restore(irq);
}

void socket_tcp_l2_deleted(socket_impl_t sh, uint8_t ifindex, uint32_t generation) {
    tcp_socket_t *s = (tcp_socket_t*)sh;
    if (!s) return;
    irq_flags_t irq = irq_save_disable();
    if (s->bindSpec.kind == BIND_L2 && s->bindSpec.ifindex == ifindex && s->bind_generation == generation) {
        tcp_socket_reset_connection(s, true);
        socket_close_tcp(sh);
    }
    irq_restore(irq);
}

void socket_destroy_tcp(socket_impl_t sh) {
    tcp_socket_t* s = (tcp_socket_t*)sh;
    if (!s) return;
    if (socket_close_tcp(s) != SOCK_OK) tcp_socket_reset_connection(s, true);
    release(s);
}

const SocketOptions* socket_tcp_options(socket_impl_t sh) {
    tcp_socket_t* s = (tcp_socket_t*)sh;
    if (!s) return NULL;
    return &s->options;
}

int32_t tcp_accept_enqueue(ksocket_t* listener, ip_version_t ipver, l3_id_t l3_id, const void* src_ip_addr, const void* dst_ip_addr, uint16_t src_port, uint16_t dst_port) {
    if (!listener) return SOCK_ERR_STATE;
    tcp_socket_t* s = (tcp_socket_t*)socket_core_impl(listener);
    if (!s) return SOCK_ERR_STATE;
    irq_flags_t irq = irq_save_disable();
    if (socket_core_is_closing(listener) || !s->listening || !s->localPort || s->localPort != dst_port || !s->pending.buffer) {
        irq_restore(irq);
        return SOCK_ERR_STATE;
    }

    for (uint32_t i = 0; i < cring_size(&s->pending);) {
        ksocket_t** item = (ksocket_t**)cring_at(&s->pending, i);
        ksocket_t* owner = item ? *item : NULL;
        tcp_socket_t* client = owner ? (tcp_socket_t*)socket_core_impl(owner) : NULL;
        if (client && !socket_core_is_closing(owner) && tcp_socket_connection_state(client) >= 0) {
            i++;
            continue;
        }

        cring_remove(&s->pending, i, &owner);
        tcp_socket_abort_pending(owner);
    }
    if (cring_is_full(&s->pending)) {
        tcp_stats.acceptq_drop_full++;
        irq_restore(irq);
        return SOCK_ERR_WOULDBLOCK;
    }

    ksocket_t* child_owner = NULL;
    if (!socket_core_alloc(SOCKET_KIND_TCP, PROTO_TCP, 0, &child_owner)) {
        irq_restore(irq);
        return SOCK_ERR_WOULDBLOCK;
    }

    tcp_socket_t* child = (tcp_socket_t*)socket_tcp_create(child_owner, NULL);
    if (!child) {
        socket_core_close_socket(child_owner, false);
        socket_core_put(child_owner);
        irq_restore(irq);
        return SOCK_ERR_WOULDBLOCK;
    }
    child->options = s->options;
    child->options.flags &= ~SOCK_OPT_NONBLOCK;

    child->localPort = dst_port;
    make_ep(src_ip_addr, src_port, ipver, &child->remoteEP);
    child->bindSpec.kind = BIND_IP;
    child->bindSpec.ver = ipver;
    child->bindSpec.l3_id = l3_id;
    if (ipver == IP_VER4) memcpy(child->bindSpec.ip, dst_ip_addr, 4);
    else if (ipver == IP_VER6) ipv6_cpy(child->bindSpec.ip, dst_ip_addr);

    if (!tcp_get_ctx(dst_port, ipver, dst_ip_addr, child->remoteEP.ip, src_port, &child->flow)) {
        socket_destroy_tcp(child);
        socket_core_close_socket(child_owner, false);
        socket_core_put(child_owner);
        irq_restore(irq);
        return SOCK_ERR_STATE;
    }

    if (!socket_core_attach_impl(child_owner, child, socket_destroy_tcp, socket_close_tcp, socket_setopt_tcp, socket_getopt_tcp, SOCKET_TCP_SUPPORTED_OPTIONS)) {
        tcp_socket_reset_connection(child, false);
        socket_destroy_tcp(child);
        socket_core_close_socket(child_owner, false);
        socket_core_put(child_owner);
        irq_restore(irq);
        return SOCK_ERR_STATE;
    }

    child->connected = true;
    if (!cring_push(&s->pending, &child_owner)) {
        tcp_socket_reset_connection(child, false);
        socket_core_close_socket(child_owner, false);
        socket_core_put(child_owner);
        irq_restore(irq);
        tcp_stats.acceptq_drop_full++;
        return SOCK_ERR_WOULDBLOCK;
    }
    tcp_flow_t* flow = tcp_flow_from_ctx(&child->flow);
    if (flow) {
        flow->base.owner_handle = socket_core_export_handle(child_owner);
        tcp_flow_put(flow);
    }

    irq_restore(irq);
    return SOCK_OK;
}
