#include "asm.inc"
#include "sysregs.h"
#include "context_regs.inc"

func save_pc_interrupt
    mrs x1, elr_el1
    str x1, [x0, #(8 * 32)]

    ret
endfunc save_pc_interrupt

func restore_context_ttbr1
    bl restore_kttbr

func restore_context
    adrp x18, cpec
    add x18, x18, :lo12:cpec
    ldr x18, [x18]
    // Restore general-purpose registers
    restore_regs 1

    ldr x17, [x18, #(8 * 33)]
    msr spsr_el1, x17
    lsr     x17, x17, #2
    and     x17, x17, #0b11

    cmp     x17, #1
    b.eq    1f
    cmp     x17, #0
    b.eq    2f

    b       3f

1:  ldr x17, [x18, #(8 * 31)]
    mov     sp, x17
    b       3f

2:  ldr x17, [x18, #(8 * 31)]
    msr     sp_el0, x17

3:
    ldr x17, [x18, #(8 * 32)]
    msr elr_el1, x17
    ldr x17, [x18, #(8 * 17)]
    ldr x18, [x18, #(8 * 18)]

    eret
endfunc restore_context
endfunc restore_context_ttbr1

func kernel_suspend_ctx
    stp x17, x18, [sp, #-80]!
    mrs x17, daif
    msr daifset, #0xf
    isb
    adrp x18, cpec
    add x18, x18, :lo12:cpec
    ldr x18, [x18]
    save_regs 0, x17

    mov x16, #(SPSR_EL1h | 0x3c0) //DAIF
    str x16, [x18, #(8 * 33)]
    mov x17, sp
    adr x16, .Lkernel_resume
    stp x17, x16, [x18, #(8 * 31)]

    ldr x18, [x18, #(8 * 18)]
    mov x16, x0
    mov x0, x1
    blr x16
    b restore_context

.Lkernel_resume:
    restore_fprs 0, x17
    add sp, sp, #80
    msr daif, x17
    isb
    ret
endfunc kernel_suspend_ctx
