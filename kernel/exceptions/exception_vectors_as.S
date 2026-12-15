#include "asm.inc"
#include "process/context_regs.inc"

.macro save_ctx
    msr daifset, #2
    msr spsel, #1

    stp x17, x18, [sp, #-16]!
    mrs     x18, spsr_el1
    and     x18, x18, #0xF
    cmp     x18, #0x5
    b.eq    1f
    mrs     x17, sp_el0
    b 2f
1:
    add x17, sp, #16
2:
    adrp x18, cpec
    add x18, x18, :lo12:cpec
    ldr x18, [x18]

3:
    
// Save general-purpose registers x1-x30
    save_regs 1

// SP
str x17, [x18, #(8 * 31)]

//Status bits
mrs x17, spsr_el1
str x17, [x18, #(8 * 33)]

add sp, sp, #16

mrs x17, spsr_el1
lsr x17, x17, #2
and x17, x17,#0b11
cmp x17, #0
b.ne 4f
adrp x18, ksp
add x18, x18, :lo12:ksp
mov sp, x18
4:
.endm

.section .vectors, "a", %progbits
.align 11
.global exception_vectors

exception_vectors:

.macro vector_slot handler
    b \handler
    .space 0x80 - 4
.endm

    vector_slot sync_el0_handler_as      // EL1t sync
    vector_slot irq_el1_asm_handler       // EL1t irq
    vector_slot fiq_el1_handler       // EL1t fiq
    vector_slot error_el1_handler     // EL1t serror

    vector_slot sync_el0_handler_as      // EL1h sync
    vector_slot irq_el1_asm_handler       // EL1h irq
    vector_slot fiq_el1_handler       // EL1h fiq
    vector_slot error_el1_handler     // EL1h serror

    vector_slot sync_el0_handler_as      // EL0_64 sync
    vector_slot irq_el1_asm_handler       // EL0_64 irq
    vector_slot fiq_el1_handler       // EL0_64 fiq
    vector_slot error_el1_handler     // EL0_64 serror

    vector_slot sync_el0_handler_as      // EL0_32 sync
    vector_slot irq_el1_asm_handler       // EL0_32 irq
    vector_slot fiq_el1_handler       // EL0_32 fiq
    vector_slot error_el1_handler     // EL0_32 serror

func irq_el1_asm_handler
    save_ctx 

    b irq_el1_handler
    eret
endfunc irq_el1_asm_handler

func sync_el0_handler_as
    save_ctx

    b sync_el0_handler_c
    eret
endfunc sync_el0_handler_as
