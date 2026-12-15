#pragma once

.macro save_gprs full=1
    .if \full
        stp x0, x1, [x18, #(8 * 0)]
        stp x2, x3, [x18, #(8 * 2)]
        stp x4, x5, [x18, #(8 * 4)]
        stp x6, x7, [x18, #(8 * 6)]
        stp x8, x9, [x18, #(8 * 8)]
        stp x10, x11, [x18, #(8 * 10)]
        stp x12, x13, [x18, #(8 * 12)]
        stp x14, x15, [x18, #(8 * 14)]
        str x16,      [x18, #(8 * 16)]
        ldr x16, [sp, #0]
        str x16, [x18, #(8 * 17)]
    .endif

    ldr x16, [sp, #8]
    str x16, [x18, #(8 * 18)]
    str      x19, [x18, #(8 * 19)]
    stp x20, x21, [x18, #(8 * 20)]
    stp x22, x23, [x18, #(8 * 22)]
    stp x24, x25, [x18, #(8 * 24)]
    stp x26, x27, [x18, #(8 * 26)]
    stp x28, x29, [x18, #(8 * 28)]
    str x30,      [x18,#(8 * 30)] 
.endm

.macro restore_gprs full=1
    .if \full
        ldp x0, x1, [x18, #(8 * 0)]
        ldp x2, x3, [x18, #(8 * 2)]
        ldp x4, x5, [x18, #(8 * 4)]
        ldp x6, x7, [x18, #(8 * 6)]
        ldp x8, x9, [x18, #(8 * 8)]
        ldp x10, x11, [x18, #(8 * 10)]
        ldp x12, x13, [x18, #(8 * 12)]
        ldp x14, x15, [x18, #(8 * 14)]
        ldr x16,      [x18, #(8 * 16)]
    .endif
    ldr      x19, [x18, #(8 * 19)]
    ldp x20, x21, [x18, #(8 * 20)]
    ldp x22, x23, [x18, #(8 * 22)]
    ldp x24, x25, [x18, #(8 * 24)]
    ldp x26, x27, [x18, #(8 * 26)]
    ldp x28, x29, [x18, #(8 * 28)]
    .if \full
        ldr x30,      [x18, #(8 * 30)]    
    .endif
.endm

.macro fprs op, full
    .if \full
        \op q0, q1, [x16, #(16 * 0)]
        \op q2, q3, [x16, #(16 * 2)]
        \op q4, q5, [x16, #(16 * 4)]
        \op q6, q7, [x16, #(16 * 6)]
        \op q8, q9, [x16, #(16 * 8)]
        \op q10, q11, [x16, #(16 * 10)]
        \op q12, q13, [x16, #(16 * 12)]
        \op q14, q15, [x16, #(16 * 14)]
        \op q16, q17, [x16, #(16 * 16)]
        \op q18, q19, [x16, #(16 * 18)]
        \op q20, q21, [x16, #(16 * 20)]
        \op q22, q23, [x16, #(16 * 22)]
        \op q24, q25, [x16, #(16 * 24)]
        \op q26, q27, [x16, #(16 * 26)]
        \op q28, q29, [x16, #(16 * 28)]
        \op q30, q31, [x16, #(16 * 30)]
    .else
        \op d8, d9, [sp, #0]
        \op d10, d11, [sp, #16]
        \op d12, d13, [sp, #32]
        \op d14, d15, [sp, #48]
    .endif
.endm

.macro save_fprs full=1, extra=xzr
    .if \full
        ldr x16, [x18, #(8 * 34)]
        fprs stp, 1
        mrs x0, fpcr
        str x0, [x16, #(16 * 32)]
        mrs x0, fpsr
        str x0, [x16, #(16 * 32 + 8)]
    .else
        fprs stp, 0
        mrs x16, fpcr
        stp x16, \extra, [sp, #64]
    .endif
.endm

.macro restore_fprs full=1, extra=xzr
    .if \full
        ldr x16, [x18, #(8 * 34)]
        fprs ldp, 1
        ldr x0, [x16, #(16 * 32)]
        msr fpcr, x0
        ldr x0, [x16, #(16 * 32 + 8)]
        msr fpsr, x0
    .else
        fprs ldp, 0
        ldp x16, \extra, [sp, #64]
        msr fpcr, x16
    .endif
.endm

.macro save_regs full=1, extra=xzr
    save_gprs \full
    save_fprs \full, \extra
.endm

.macro restore_regs full=1, extra=xzr
    restore_fprs \full, \extra
    restore_gprs \full
.endm
