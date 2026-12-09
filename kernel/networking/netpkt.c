#include "netpkt.h"
#include "memory/memory.h"
#include "alloc/allocate.h"
#include "memory/page_allocator.h"
#include "exceptions/irq.h"

#define NETPKT_F_VIEW 1u
#define NETPKT_F_HEADROOM_SHARED (1 << 3)
#define NETPKT_PUBLIC_FLAGS (NETPKT_F_LOOPBACK | NETPKT_F_MULTICAST_LOOP)
#define NETPKT_META_KEEP_EMPTY_PAGES 2u
#define NETPKT_SMALL_KEEP_EMPTY_PAGES 512
#define NETPKT_PAYLOAD_CACHE_KEEP 8
#define NETPKT_PAYLOAD_CACHE_MAX_BYTES (2 *1024 * 1024ull)
#define NETPKT_MAX_STORAGE_BYTES 131072u
#define NETPKT_PAYLOAD_CLASS_COUNT (NETPKT_MAX_STORAGE_BYTES / PAGE_SIZE) 
#define NETPKT_HEADROOM_SLACK 32u

typedef struct netpkt_buf netpkt_buf_t;

typedef struct meta_slab_page meta_slab_page_t;

struct meta_slab_page {
    meta_slab_page_t* next;
    meta_slab_page_t* prev;
    void* free_list;
    uint16_t in_use;
    uint16_t capacity;
};

#define NETPKT_SMALL_CLASS_BYTES ((PAGE_SIZE - ALIGN_UP(sizeof(meta_slab_page_t), ALIGN_16B)) / 2)

typedef struct meta_slab {
    meta_slab_page_t* partial;
    uint16_t stride;
    uint16_t empty_pages;
    uint16_t keep_empty_pages;
} meta_slab_t;

struct netpkt_buf {
    uintptr_t base;
    uint32_t alloc;
    uint32_t refs;
    netpkt_free_fn free_fn;
    void* free_ctx;
};

struct netpkt {
    netpkt_buf_t* buf;
    uint32_t off;
    uint32_t cap;
    uint32_t head;
    uint32_t len;
    uint32_t refs;
    uint32_t flags;
};

static uint64_t g_netpkt_page_bytes;

static meta_slab_t g_meta_slab_pkt = {.stride=ALIGN_UP(sizeof(netpkt_t), ALIGN_16B), .keep_empty_pages=NETPKT_META_KEEP_EMPTY_PAGES};
static meta_slab_t g_meta_slab_buf = {.stride=ALIGN_UP(sizeof(netpkt_buf_t), ALIGN_16B), .keep_empty_pages=NETPKT_META_KEEP_EMPTY_PAGES};
static uint64_t g_payload_cache_bytes;

static meta_slab_t g_small_slab = {.stride=NETPKT_SMALL_CLASS_BYTES, .keep_empty_pages=NETPKT_SMALL_KEEP_EMPTY_PAGES};
static void* g_payload_cache[NETPKT_PAYLOAD_CLASS_COUNT];
static uint32_t g_payload_cache_count[NETPKT_PAYLOAD_CLASS_COUNT];

static inline __attribute__((always_inline)) void meta_slab_add(meta_slab_page_t** head, meta_slab_page_t* p) {
    p->prev = 0;
    p->next = *head;
    if (*head) (*head)->prev = p;
    *head = p;
}

static inline __attribute__((always_inline)) void meta_slab_remove(meta_slab_page_t** head, meta_slab_page_t* p) {
    if (p->prev) p->prev->next = p->next;
    else *head = p->next;
    if (p->next) p->next->prev = p->prev;
    p->next = 0;
    p->prev = 0;
}

static inline __attribute__((always_inline)) void* meta_slab_alloc(meta_slab_t* s, irq_flags_t* irq) {
    if (!s->partial) {
        if (g_netpkt_page_bytes > NETPKT_MAX_PAGE_BYTES - PAGE_SIZE) return 0;
        g_netpkt_page_bytes += PAGE_SIZE;
        irq_restore(*irq);//TODO lock
        meta_slab_page_t* p = (meta_slab_page_t*)palloc(PAGE_SIZE, MEM_PRIV_KERNEL, MEM_RW | MEM_NORM, true);
        if (!p) {
            *irq = irq_save_disable();
            g_netpkt_page_bytes -= PAGE_SIZE;
            return 0;
        }

        p->free_list = 0;
        p->in_use = 0;
        uint32_t offset = ALIGN_UP(sizeof(*p), ALIGN_16B);
        uint8_t* start = (uint8_t *)p + offset;
        uint32_t cap = (PAGE_SIZE - offset) / s->stride;
        p->capacity = (uint16_t)cap;
        for (uint32_t i = 0; i < cap; i++) {
            void* obj = start + i * s->stride;
            *(void**)obj = p->free_list;
            p->free_list = obj;
        }

        *irq = irq_save_disable();
        meta_slab_add(&s->partial, p);
        s->empty_pages++;
    }

    meta_slab_page_t* page = s->partial;
    void* obj = page->free_list;
    page->free_list = *(void**)obj;
    if (!page->in_use) s->empty_pages--;
    page->in_use++;

    if (page->in_use == page->capacity) {
        meta_slab_remove(&s->partial, page);
    }

    return obj;
}

static inline __attribute__((always_inline))  void meta_slab_free(meta_slab_t* s, void* obj, irq_flags_t* irq) {
    meta_slab_page_t* page = (meta_slab_page_t*)ALIGN_DOWN((uintptr_t)obj, PAGE_SIZE);
    *(void**)obj = page->free_list;
    page->free_list = obj;

    if (page->in_use == page->capacity) meta_slab_add(&s->partial, page);
    page->in_use--;

    if (!page->in_use) {
        if (s->empty_pages < s->keep_empty_pages) s->empty_pages++;
        else {
            meta_slab_remove(&s->partial, page);
            g_netpkt_page_bytes -= (uint64_t)PAGE_SIZE;
            irq_restore(*irq); //TODO lock
            pfree(page, (uint64_t)PAGE_SIZE);
            *irq = irq_save_disable();
        }
    }
}

static inline __attribute__((always_inline)) void* netpkt_payload_alloc(uint32_t cap, irq_flags_t* irq) {
    if (cap == NETPKT_SMALL_CLASS_BYTES) return meta_slab_alloc(&g_small_slab, irq);

    uint32_t cls = cap/PAGE_SIZE - 1;
    if (cls < NETPKT_PAYLOAD_CLASS_COUNT && g_payload_cache[cls]) { 
        void* mem = g_payload_cache[cls];
        g_payload_cache[cls] = *(void**)mem;    
        g_payload_cache_count[cls]--;
        g_payload_cache_bytes -= cap;
        return mem;
    }
    if (g_netpkt_page_bytes > NETPKT_MAX_PAGE_BYTES - cap) return 0; 
    g_netpkt_page_bytes += cap;
    irq_restore(*irq);
    void* mem = palloc(cap, MEM_PRIV_KERNEL, MEM_RW|MEM_NORM, true);
    *irq = irq_save_disable();
    if (!mem) g_netpkt_page_bytes -= cap;
    return mem;
}

static inline __attribute__((always_inline)) void netpkt_payload_free(uintptr_t base, uint32_t cap, irq_flags_t* irq) {
    if (cap == NETPKT_SMALL_CLASS_BYTES) {
        meta_slab_free(&g_small_slab, (void*)base, irq);
        return;
    }

    uint32_t cls = cap/PAGE_SIZE - 1;
    if (cls < NETPKT_PAYLOAD_CLASS_COUNT && g_payload_cache_count[cls] < NETPKT_PAYLOAD_CACHE_KEEP && g_payload_cache_bytes <= NETPKT_PAYLOAD_CACHE_MAX_BYTES - cap) {
        *(void**)base = g_payload_cache[cls];
        g_payload_cache[cls] = (void*)base;
        g_payload_cache_count[cls]++;
        g_payload_cache_bytes += cap;
        return;
    }

    g_netpkt_page_bytes -= cap;
    irq_restore(*irq);
    pfree((void*)base, cap);


    *irq = irq_save_disable();
}

static bool netpkt_realloc_to(netpkt_t* p, uint32_t new_head, uint32_t new_alloc) {
    if (!p) return false;
    if (!p->buf) return false;
    if (p->flags & NETPKT_F_VIEW) return false;

    if (p->len > NETPKT_MAX_ALLOC) return false;
    if (new_alloc > NETPKT_MAX_STORAGE_BYTES || new_head > new_alloc || p->len > new_alloc - new_head) return false;

    uint32_t cap = new_alloc <= NETPKT_SMALL_CLASS_BYTES ? NETPKT_SMALL_CLASS_BYTES : ALIGN_UP(new_alloc, PAGE_SIZE);

    irq_flags_t irq = irq_save_disable();
    void* mem = netpkt_payload_alloc(cap, &irq);
    if (!mem) {
        irq_restore(irq);
        return false;
    }
    netpkt_buf_t* nb = (netpkt_buf_t*)meta_slab_alloc(&g_meta_slab_buf, &irq);
    if (!nb) {
        netpkt_payload_free((uintptr_t)mem, cap, &irq);
        irq_restore(irq);
        return false;
    }
    irq_restore(irq);

    uintptr_t old_data = netpkt_data(p);
    if (p->len && old_data) memcpy((void*)((uintptr_t)mem + (uintptr_t)new_head), (const void*)old_data, p->len);

    nb->base = (uintptr_t)mem;
    nb->alloc = cap;
    nb->refs = 1;
    nb->free_fn = 0;
    nb->free_ctx = 0;

    uintptr_t free_base = 0;
    uint32_t free_alloc = 0;
    netpkt_free_fn free_fn = 0;
    void* free_ctx = 0;

    irq = irq_save_disable();
    netpkt_buf_t* ob = p->buf;
    p->buf = nb;
    p->off = 0;
    p->cap = cap;
    p->head = new_head;
    p->flags &= ~NETPKT_F_HEADROOM_SHARED;

    if (ob) {
        if (ob->refs > 1) ob->refs--;
        else {
            free_base = ob->base;
            free_alloc = ob->alloc;
            free_fn = ob->free_fn;
            free_ctx = ob->free_ctx;
            meta_slab_free(&g_meta_slab_buf, ob, &irq);
        }
    }

    if (free_base && !free_fn) netpkt_payload_free(free_base, free_alloc, &irq);
    irq_restore(irq);
    if (free_base && free_fn) free_fn(free_ctx, free_base);
    return true;
}

netpkt_t* netpkt_alloc(uint32_t data_capacity, uint32_t headroom, uint32_t tailroom) {
    if (data_capacity > NETPKT_MAX_ALLOC) return 0;
    uint64_t alloc = (uint64_t)headroom + (uint64_t)data_capacity + (uint64_t)tailroom;
    if (alloc > (uint64_t)NETPKT_MAX_STORAGE_BYTES) return 0;
    uint32_t cap = alloc <= NETPKT_SMALL_CLASS_BYTES ? NETPKT_SMALL_CLASS_BYTES : ALIGN_UP(alloc, PAGE_SIZE);

    irq_flags_t irq = irq_save_disable();
    void* mem = netpkt_payload_alloc(cap, &irq);
    if (!mem) {
        irq_restore(irq);
        return 0;
    }
    netpkt_buf_t* b = (netpkt_buf_t*)meta_slab_alloc(&g_meta_slab_buf, &irq);
    netpkt_t* p = b ? (netpkt_t*)meta_slab_alloc(&g_meta_slab_pkt, &irq) : 0;
    if (!b || !p) {
        if (b) meta_slab_free(&g_meta_slab_buf, b, &irq);
        netpkt_payload_free((uintptr_t)mem, cap, &irq);
        irq_restore(irq);
        return 0;
    }

    b->base = (uintptr_t)mem;
    b->alloc = cap;
    b->refs = 1;
    b->free_fn = 0;
    b->free_ctx = 0;

    uint32_t slack = cap - alloc;
    if (slack > NETPKT_HEADROOM_SLACK) slack = NETPKT_HEADROOM_SLACK;

    p->buf = b;
    p->off = 0;
    p->cap = cap;
    p->head = headroom + slack;
    p->len = 0;
    p->refs = 1;
    p->flags = 0;
    irq_restore(irq);
    return p;
}

static void netpkt_release_external(void* ctx, uintptr_t base) {
    (void)ctx;
    release((void*)base);
}

netpkt_t* netpkt_wrap(uintptr_t base, uint32_t alloc_size, uint32_t data_off, uint32_t data_len, netpkt_free_fn free_fn, void* ctx) {
    if (!base || !alloc_size || base + alloc_size < base || alloc_size > NETPKT_MAX_STORAGE_BYTES || data_len > NETPKT_MAX_ALLOC || data_off > alloc_size || data_len > alloc_size - data_off) return 0;
    irq_flags_t irq = irq_save_disable();
    netpkt_buf_t* b = (netpkt_buf_t*)meta_slab_alloc(&g_meta_slab_buf, &irq);
    netpkt_t* p = b ? (netpkt_t*)meta_slab_alloc(&g_meta_slab_pkt, &irq) : 0;
    if (!b || !p) {
        if (b) meta_slab_free(&g_meta_slab_buf, b, &irq);
        irq_restore(irq);
        return 0;
    }

    b->base = base;
    b->alloc = alloc_size;
    b->refs = 1;
    b->free_fn = free_fn ? free_fn : netpkt_release_external;
    b->free_ctx = ctx;

    p->buf = b;
    p->off = 0;
    p->cap = alloc_size;
    p->head = data_off;
    p->len = data_len;
    p->refs = 1;
    p->flags = 0;
    irq_restore(irq);
    return p;
}

netpkt_t* netpkt_view(netpkt_t* parent, uint32_t off, uint32_t len) {
    if (!parent) return 0;
    irq_flags_t irq = irq_save_disable();
    if (!parent->buf || off > parent->len || len > parent->len - off) {
        irq_restore(irq);
        return 0;
    }

    uint32_t abs = parent->off + parent->head + off;
    if (abs > parent->buf->alloc || len > parent->buf->alloc -abs) {
        irq_restore(irq);
        return 0;
    }

    netpkt_t* v = (netpkt_t*)meta_slab_alloc(&g_meta_slab_pkt, &irq);
    if (!v) {
        irq_restore(irq);
        return 0;
    }

    if ((parent->flags & NETPKT_F_HEADROOM_SHARED) && parent->buf->refs == 1) parent->flags &= ~NETPKT_F_HEADROOM_SHARED;
    parent->buf->refs++;

    v->buf = parent->buf;
    v->off = (uint32_t)abs;
    v->cap = len;
    v->head = 0;
    v->len = len;
    v->refs = 1;
    v->flags = (parent->flags & NETPKT_F_LOOPBACK) | NETPKT_F_VIEW;
    irq_restore(irq);
    return v;
}

void netpkt_ref(netpkt_t* p){
    if (!p) return;
    irq_flags_t irq = irq_save_disable();
    p->refs++;
    irq_restore(irq);
}

void netpkt_unref(netpkt_t* p) {
    if (!p) return;

    uintptr_t free_base = 0;
    uint32_t free_alloc = 0;
    netpkt_free_fn free_fn = 0;
    void* free_ctx = 0;

    irq_flags_t irq = irq_save_disable();
    if (p->refs > 1) {
        p->refs--;
        irq_restore(irq);
        return;
    }

    netpkt_buf_t* b = p->buf;
    if (b) {
        if (b->refs > 1) b->refs--;
        else {
            free_base = b->base;
            free_alloc = b->alloc;
            free_fn = b->free_fn;
            free_ctx = b->free_ctx;
            meta_slab_free(&g_meta_slab_buf, b, &irq);
        }
    }

    meta_slab_free(&g_meta_slab_pkt, p, &irq);
    if (free_base && !free_fn) netpkt_payload_free(free_base, free_alloc, &irq);
    irq_restore(irq);

    if (free_base && free_fn) free_fn(free_ctx, free_base);
}

uintptr_t netpkt_data(const netpkt_t* p) {
    if (!p) return 0;
    if (!p->buf) return 0;
    return p->buf->base+(uintptr_t)p->off+(uintptr_t)p->head;
}

uint32_t netpkt_len(const netpkt_t* p) {
    return p ? p->len : 0;
}

uint32_t netpkt_flags(const netpkt_t* p) {
    return p ? p->flags & NETPKT_PUBLIC_FLAGS : 0;
}

void netpkt_set_flags(netpkt_t* p, uint32_t flags) {
    if (p) p->flags = (p->flags & ~NETPKT_PUBLIC_FLAGS) | (flags & NETPKT_PUBLIC_FLAGS);
}

bool netpkt_copyout(const netpkt_t* p, uint32_t off, void* dst, uint32_t len) {
    if (!p || !dst) return false;
    if (off > p->len) return false;
    if (len > p->len - off) return false;
    if (!len) return true;

    if (!p->buf) return false;
    uintptr_t src = p->buf->base + p->off + p->head;
    if (!src) return false;

    uint8_t* d = (uint8_t*)dst;
    const uint8_t* s = (const uint8_t*)(src + off);
    switch (len) {
        case 1:
            d[0] = s[0];
            break;
        case 2:
            d[0] = s[0];
            d[1] = s[1];
            break;
        case 4:
            d[0] = s[0];
            d[1] = s[1];
            d[2] = s[2];
            d[3] = s[3];
            break;
        case 8:
            d[0] = s[0];
            d[1] = s[1];
            d[2] = s[2];
            d[3] = s[3];
            d[4] = s[4];
            d[5] = s[5];
            d[6] = s[6];
            d[7] = s[7];
            break;
        default:
            memcpy(dst, s, len);
            break;
    }
    return true;
}

uint32_t netpkt_headroom(const netpkt_t* p) {
    return p ? p->head : 0;
}

uint32_t netpkt_tailroom(const netpkt_t* p) {
    if (!p) return 0;
    if (p->head > p->cap || p->len > p->cap - p->head) return 0;
    return p->cap - p->head - p->len;
}

bool netpkt_ensure_headroom(netpkt_t* p, uint32_t need) {
    if (!p || need > NETPKT_MAX_STORAGE_BYTES) return false;
    irq_flags_t irq = irq_save_disable();
    if (!p->buf || (p->flags & NETPKT_F_VIEW)) {
        irq_restore(irq);
        return false;
    }

    if (p->head >= need && p->buf->refs == 1) {
        irq_restore(irq);
        return true;
    }

    if (need < p->head) need = p->head;
    uint32_t add = need - p->head;
    uint32_t tail = p->head <= p->cap && p->len <= p->cap - p->head ? p->cap - p->head - p->len : 0;
    if (add && p->buf->refs == 1 && !p->buf->free_fn && tail >= add) {
        uintptr_t old_data = p->buf->base + (uintptr_t)p->off + (uintptr_t)p->head;
        if (p->len) memmove((void*)(old_data + (uintptr_t)add), (const void*)old_data, p->len);
        p->head += add;
        irq_restore(irq);
        return true;
    }

    uint32_t alloc = p->cap + add;
    irq_restore(irq);

    return netpkt_realloc_to(p, need, alloc);
}

bool netpkt_ensure_tailroom(netpkt_t* p, uint32_t need) {
    if (!p || need > NETPKT_MAX_STORAGE_BYTES) return false;
    irq_flags_t irq = irq_save_disable();
    if (!p->buf || (p->flags & NETPKT_F_VIEW)) {
        irq_restore(irq);
        return false;
    }

    uint32_t tail = p->head <= p->cap && p->len <= p->cap - p->head ? p->cap - p->head - p->len : 0;
    if (tail >= need && p->buf->refs == 1) {
        irq_restore(irq);
        return true;
    }

    uint32_t new_head = p->head;
    uint32_t alloc = p->cap + (need > tail ? need - tail : 0);
    irq_restore(irq);
    return netpkt_realloc_to(p, new_head, alloc);
}

static inline __attribute__((always_inline)) void* netpkt_add_front(netpkt_t* p, uint32_t bytes, bool header) {
    if (!p) return 0;
    if (!bytes) return (void*)netpkt_data(p);
    if ((p->flags & NETPKT_F_VIEW) || bytes > NETPKT_MAX_ALLOC - p->len) return 0;

    irq_flags_t irq = irq_save_disable();
    if (!p->buf || bytes > p->head || (p->buf->refs != 1 && (!header || p->refs != 1 || (p->flags & NETPKT_F_HEADROOM_SHARED) || p->buf->free_fn))) {
        irq_restore(irq);
        if (!netpkt_ensure_headroom(p, bytes)) return 0;

        irq = irq_save_disable();
        if (!p->buf || bytes > p->head || bytes > NETPKT_MAX_ALLOC - p->len) {
            irq_restore(irq);
            return 0;
        }
    }
    p->head -= bytes;
    p->len += bytes;
    void* out = (void*)(p->buf->base + p->off + p->head);
    irq_restore(irq);
    return out;
}

void* netpkt_push(netpkt_t* p, uint32_t bytes) {
    return netpkt_add_front(p, bytes, false);
}

void* netpkt_push_header(netpkt_t* p, uint32_t bytes) {
    return netpkt_add_front(p, bytes, true);
}

void* netpkt_put(netpkt_t* p, uint32_t bytes) {
    if (!p) return 0;
    if ((p->flags & NETPKT_F_VIEW) && bytes) return 0;
    if (!bytes) return (void*)(netpkt_data(p) + (uintptr_t)p->len);
    if (bytes > NETPKT_MAX_ALLOC - p->len) return 0;

    irq_flags_t irq = irq_save_disable();
    if (p->buf && p->buf->refs == 1 && p->head <= p->cap && p->len <= p->cap - p->head) {
        uint32_t tail = p->cap - p->head - p->len;
        if (bytes <= tail) {
            uintptr_t out = p->buf->base + (uintptr_t)p->off + (uintptr_t)p->head + (uintptr_t)p->len;
            p->len += bytes;
            irq_restore(irq);
            return (void*)out;
        }
    }
    irq_restore(irq);

    if (!netpkt_ensure_tailroom(p, bytes)) return 0;

    irq = irq_save_disable();
    if (!p->buf || bytes > netpkt_tailroom(p) || bytes > NETPKT_MAX_ALLOC - p->len) {
        irq_restore(irq);
        return 0;
    }
    uintptr_t out = p->buf->base+(uintptr_t)p->off + (uintptr_t)p->head + (uintptr_t)p->len;
    p->len += bytes;
    irq_restore(irq);
    return (void*)out;
}

bool netpkt_pull(netpkt_t* p, uint32_t bytes) {
    if (!p) return false;
    irq_flags_t irq = irq_save_disable();
    if (bytes > p->len) {
        irq_restore(irq);
        return false;
    }
    if (bytes && !(p->flags & NETPKT_F_VIEW) && p->buf->refs > 1) p->flags |= NETPKT_F_HEADROOM_SHARED;
    p->head += bytes;
    p->len -= bytes;
    irq_restore(irq);
    return true;
}

bool netpkt_trim(netpkt_t* p, uint32_t new_len) {
    if (!p) return false;
    irq_flags_t irq = irq_save_disable();
    if (new_len > p->len) {
        irq_restore(irq);
        return false;
    }
    p->len = new_len;
    irq_restore(irq);
    return true;
}
