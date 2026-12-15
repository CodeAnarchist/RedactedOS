#include "asm.inc"
#include "process/context_regs.inc"
func job_save_kernel

    stp x17, x18, [sp, #-80]!
    mov x18, x2
    
    // Save general-purpose registers x1-x30
    save_regs 0, x30

    mov x17, sp
    adr x16, .Ljob_resume
    stp x17, x16, [x18, #(8 * 31)]
    mrs x17, spsr_el1
    str x17, [x18, #(8 * 33)]
    ldr x18, [x18, #(8 * 18)]
    bl create_new_job

.Ljob_resume:
    restore_fprs 0, x30
    add sp, sp, #80
    ret
endfunc job_save_kernel

func save_kstack //x0 = new stack
adrp x2, ksp
add  x2, x2, :lo12:ksp

mov x1, sp
sub x2, x2, x1

sub x0,x0,x2

b memcpy
endfunc save_kstack


func job_restore_kernel
    mov x18, x1
    // Restore general-purpose registers
    ldr x9, [x18, #(8 * 0)]
    restore_gprs 0

    ldr x17, [x18, #(8 * 33)]
    msr spsr_el1, x17

    ldr x15, [x18, #(8 * 31)]

    ldr x10, [x18, #(8 * 32)]
    ldr x18, [x18, #(8 * 18)]

    bl restore_kttbr
    mov sp, x15
    mov x0, x9
    br x10
endfunc job_restore_kernel

//x0 = phyTTBR1
func restore_kttbr
    dsb ish
    msr ttbr1_el1, x0
    isb
    dsb ishst
    tlbi vmalle1is
    dsb ish
    isb

    ret
endfunc restore_kttbr

func switch_proc_kstack
    mov x9, x0
    mov x0, x1
    bl restore_kttbr
    adrp x16, ksp
    add x16, x16, :lo12:ksp
    mov sp, x16
    mov x0, x9
    b switch_proc
endfunc switch_proc_kstack

