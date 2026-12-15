#include "job_manager.h"
#include "process/process.h"
#include "process/scheduler.h"
#include "data/struct/linked_list.h"
#include "memory/mmu.h"
#include "memory/addr.h"
#include "memory/memory.h"
#include "filesystem/filesystem.h"
#include "process/stack_manager.h"
#include "exceptions/irq.h"
#include "exceptions/exception_handler.h"

job_id_t job_id_counter = 1;

// #define JOB_DEBUG

#ifdef JOB_DEBUG
#define job_print(...) print(__VA_ARGS__)
#else
#define job_print(...)
#endif

sizedptr job_kstack = {};
extern int syscall_depth;
extern u64 job_save_kernel(job_application_t application, system_module* mod, thread_t* kthread);
extern void save_kstack(uptr stack);
extern void job_restore_kernel(paddr_t ttbr1, thread_t *ctx) __attribute__((noreturn));

typedef struct {
    thread_t *requester;
    thread_t *worker;
    thread_t kernel_ctx;
    int depth;
    job_id_t id;
    job_buffer buffers[8];
    size_t buffer_count;
    job_types type;
    system_module *mod;
} job_state_t;

linked_list_t *job_list;

void *job_page = 0;

void* job_man_alloc(size_t size){
    return allocate(job_page, size, page_alloc);
}

job_state_t* job_alloc(){
    if (!job_page) job_page = page_alloc(PAGE_SIZE);
    if (!job_list) job_list = linked_list_create_alloc(job_man_alloc, release);
    job_state_t *job = job_man_alloc(sizeof(job_state_t));
    if (!job) return 0;
    *job = (job_state_t){.id = job_id_counter++};
    linked_list_push(job_list, job);
    return job;
}

bool prepare_thread(job_state_t *job, system_module *mod, job_application_t application, process_t *proc, thread_t *t){
    uptr entry = 0;
    switch (application.type){
        case job_stat: entry = (uptr)mod->getstat; break;
        case job_readdir: entry = (uptr)mod->readdir; break;
        case job_open: entry = (uptr)mod->open; break;
        case job_close: entry = (uptr)mod->close; break;
        case job_read: entry = (uptr)mod->read; break;
        case job_write: entry = (uptr)mod->write; break;
        case job_trunc: entry = (uptr)mod->truncate; break;
        case job_transform: entry = (uptr)mod->transform; break;
        default: print("[JOB error] unknown type %i",application.type); return false;
    }
    if (!entry) return false;
    if (!proc || !new_thread(proc, t, proc->spsr, entry)) return false;
    size_t total_size = 0;
    for (size_t i = 0; i < application.buffer_count; i++)
        total_size += application.buffers[i].worker_ptr.size;
    size_t num_pages = count_pages(total_size, PAGE_SIZE);
    uptr buffers = mm_alloc_mmap(&proc->mm, total_size, MEM_RW, VMA_KIND_SPECIAL, 0);
    uptr pbuffers = (uptr)palloc_inner(total_size, MEM_PRIV_SHARED, MEM_RW, true, false);
    for (size_t i = 0; i < num_pages; i++){
        int st = 0;
        if (!mmu_translate(proc->mm.ttbr0, buffers + (i * PAGE_SIZE), &st) || st){
            mmu_map_4kb(proc->mm.ttbr0, buffers + (i * PAGE_SIZE), pbuffers + (i * PAGE_SIZE), MAIR_IDX_NORMAL, MEM_RW, MEM_PRIV_USER);
            register_proc_memory(PHYS_TO_VIRT(pbuffers + (i * PAGE_SIZE)), pbuffers + (i * PAGE_SIZE), MEM_RW, MEM_PRIV_KERNEL);
        }
        //TODO: buffers created for the fsus are not cleaned up
    }
    memset((void*)PHYS_TO_VIRT(pbuffers), 0, total_size);
    job_print("[JOB debug] buffers will go to %llx - %llx",buffers,pbuffers);
    uptr next_addr_pa = PHYS_TO_VIRT(pbuffers);
    uptr next_addr_va = buffers;
    
    for (size_t i = 0; i < application.buffer_count; i++){
        job_buffer buf = application.buffers[i];
        job->buffers[job->buffer_count++] = buf;
        if (buf.sync & copy_on_start && buf.worker_ptr.ptr)
            memcpy((void*)next_addr_pa, (void*)buf.worker_ptr.ptr, buf.worker_ptr.size);
        t->regs[buf.arg_num] = next_addr_va;
        job->buffers[i].worker_ptr.ptr = next_addr_va;
        if (buf.explicit_size)
            t->regs[buf.arg_num+1] = buf.worker_ptr.size;
        next_addr_pa += buf.worker_ptr.size;
        next_addr_va += buf.worker_ptr.size;
    }
    return true;
}

u64 job_run(job_application_t application, system_module* mod){
    if (syscall_depth > 1 || (syscall_depth && get_current_privilege())) return 0;
    irq_flags_t irq = irq_save_disable();
    thread_t kthread = {};
    u64 ret = job_save_kernel(application, mod, &kthread);
    irq_restore(irq);
    return ret;
}

u64 create_new_job(job_application_t application, system_module *mod, thread_t *kthread){
    process_t *requesting_proc = get_proc_by_pid(application.requesting_pid);
    if (!requesting_proc){
        print("[JOB error] Unknown requesting proc %i",application.requesting_pid);
        return 0;
    }
    thread_t* requester = get_current_thread();
    process_t *fs_owner = get_proc_by_pid(application.worker_pid);
    if (!requester || requester->pid != requesting_proc->id || requester->tid != application.requesting_tid || requester->state != RUNNING || !fs_owner || fs_owner->state == STOPPED || fs_owner->pending_reset) return 0;
    uptr *newttbr1 = 0;
    if (!requester->special_mm && !is_privileged(requesting_proc)) {
        kthread->stack_info = new_stack(get_kernel_proc());
        if (!kthread->stack_info.top) return 0;
        newttbr1 = mmu_new_ttbr();
        if (!newttbr1){
            free_registered(get_kernel_proc()->alloc_map, (void*)(kthread->stack_info.top - kthread->stack_info.size));
            return 0;
        }
    }
    job_state_t *job = job_alloc();
    if (!job){
        if (newttbr1) mmu_free_ttbr(newttbr1);
        if (kthread->stack_info.top) free_registered(get_kernel_proc()->alloc_map, (void*)(kthread->stack_info.top - kthread->stack_info.size));
        return 0;
    }
    job->depth = syscall_depth;
    job->type = application.type;
    job->mod = mod;
    job->requester = requester;
    thread_t *new_t = alloc_thread(fs_owner);
    if (!prepare_thread(job, mod, application, fs_owner, new_t)){
        print("[JOB error] failed to prepare thread for job %i",job->id);
        release(new_t);
        release(linked_list_remove(job_list, job_list->tail));
        if (newttbr1) mmu_free_ttbr(newttbr1);
        if (kthread->stack_info.top) free_registered(get_kernel_proc()->alloc_map, (void*)(kthread->stack_info.top - kthread->stack_info.size));
        return 0;
    }
    job_print("[JOB debug] Sync between %i - %i will happen with job %i of type %i using thread %i",requester->pid,application.worker_pid,job->id,application.type,new_t->tid);
    new_t->job_id = job->id;
    job->worker = new_t;
    job_print("[JOB debug] kstack has been saved to %llx - %x",kthread->stack_info.top,kthread->stack_info.size);
    memcpy(&job->kernel_ctx, kthread, sizeof(thread_t));
    job->kernel_ctx.job_id = job->id;
    if (newttbr1){
        mmu_copy(newttbr1, mmu_default_ttbr(), 0);
        uptr base = (uptr)ksp - kstack_max;
        uptr stack = kthread->stack_info.top-kstack_max;
        for (uptr a = 0; a < kstack_max; a += PAGE_SIZE){
            mmu_replace(newttbr1, base + a, dmap_kva_to_pa(stack + a));
        }
        save_kstack(kthread->stack_info.top);
        requester->special_mm = newttbr1;
    }
    if (!schedule_thread(fs_owner, new_t)) panic("sched fail", job->id);
    requester->state = BLOCKED;
    switch_proc(YIELD);
    return 0;
}

job_state_t* get_job_state(job_id_t job_id){
    for (linked_list_node_t *cur = job_list->head; cur && cur->data; cur = cur->next){
        job_state_t *job = cur->data;
        if (job->id == job_id) return job;
    }
    return 0;
}

void* quick_translate(thread_t *thread, process_t *proc, uptr ptr){
    int status = 0;
    if (ptr & HIGH_VA) {
        uptr addr = mmu_translate(thread->special_mm, ptr, &status);
        return status ? 0 : (void*)PHYS_TO_VIRT(addr);
    }
    uptr addr = mmu_translate(proc->mm.ttbr0, ptr, &status);
    if (status){
        uint64_t esr = (0x24ULL << 26) | 0x7ULL;
        if (!mm_try_handle_page_fault(proc, thread, ptr, esr)) return 0;

        addr = mmu_translate((uint64_t*)proc->mm.ttbr0, ptr, &status);
        if (status) return 0;
    }
    return (void*)PHYS_TO_VIRT(addr);
}

extern uptr cpec;

void fulfill_job(job_id_t job_id, u64 ret, thread_t *thread){
    job_state_t *st = get_job_state(job_id);
    if (!st) {
        print("[JOB error] Could not find id %i",job_id);
        return;
    }
    if (thread->job_id != job_id || st->worker != thread){
        print("[JOB error] termination request by wrong thread %i",thread->tid);
        return;
    }
    process_t *proc = get_proc_by_pid(st->requester->pid);
    for (size_t i = 0; i < st->buffer_count; i++){
        job_buffer buf = st->buffers[i];
        if (buf.sync & copy_on_end && buf.worker_ptr.ptr){
            job_print("[JOB debug] Copy buffer %llx into %llx",buf.worker_ptr.ptr,buf.orig_ptr.ptr);
            size_t size = buf.orig_ptr.size;
            uptr src = buf.worker_ptr.ptr;
            uptr page = buf.orig_ptr.ptr;
            while (size) {
                job_print("[JOB debug] doing translation for %llx",page);
                void* addr = quick_translate(st->requester, proc, page);
                if (!addr){
                    print("[JOB error] failed to translate destination va %llx",page);
                    ret = 0;
                    break;
                }
                size_t amount = PAGE_SIZE - (page & (PAGE_SIZE-1));
                if (amount > size) amount = size;
                memcpy(addr, (void*)src, amount);
                src += amount;
                page += amount;
                size -= amount;
            }
        }
    }
    job_print("[JOB] %i fulfilled by %i with return value %llx",job_id,thread->tid,thread->regs[0]);
    st->kernel_ctx.PROC_X0 = ret;
    cpec = (uptr)st->requester;

    thread->state = STOPPED;
    st->requester->state = RUNNING;
    syscall_depth = st->depth;
    prepare_process_restore(proc);
    if (is_privileged(proc)) {
        mmu_swap_ttbr(0);
        mmu_ttbr0_enable_user();
    }

    uptr *ttbr1 = st->requester->special_mm;
    if (!ttbr1) ttbr1 = mmu_default_ttbr();
    job_restore_kernel(pt_va_to_pa(ttbr1), &st->kernel_ctx);
}