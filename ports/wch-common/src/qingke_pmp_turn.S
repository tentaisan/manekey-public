    .section .text.ch32v305_pmp_turn,"ax",@progbits
    .balign 4
    .ifdef MANEKEY_PMP_BOOT_STACK_SWITCH
    manekey_pmp_boot_stack_switch
    .endif

    .global ch32v305_pmp_turn
ch32v305_pmp_turn:
    # Suspend M-mode on its own ABI stack. No U registers survive into Rust.
    addi sp, sp, -112
    csrrci t0, mstatus, 8
    fence.i
    sw t0, 0(sp)
    csrr t0, mtvec
    sw t0, 4(sp)
    csrr t0, mscratch
    sw t0, 8(sp)
    csrr t0, 0x804
    sw t0, 12(sp)
    sw ra, 16(sp)
    sw gp, 20(sp)
    sw tp, 24(sp)
    sw a0, 28(sp)
    sw s0, 32(sp)
    sw s1, 36(sp)
    sw s2, 40(sp)
    sw s3, 44(sp)
    sw s4, 48(sp)
    sw s5, 52(sp)
    sw s6, 56(sp)
    sw s7, 60(sp)
    sw s8, 64(sp)
    sw s9, 68(sp)
    sw s10, 72(sp)
    sw s11, 76(sp)

    # GINTENR is U-writable on V4F. Mask sources at the M-only PFIC,
    # leaving NMI and the exception path enabled, and preserve pending bits.
    li t0, 0xe000e000
    addi t1, sp, 80
    addi t2, t1, 32
    lw t3, 0(t0)
    andi t3, t3, -16
    j .Lmask_source
.Lnext_source:
    lw t3, 0(t0)
.Lmask_source:
    sw t3, 0(t1)
    sw t3, 0x180(t0)
    addi t0, t0, 4
    addi t1, t1, 4
    bne t1, t2, .Lnext_source
    fence iorw, iorw
    fence.i

    csrw 0x804, zero
    la t0, .Luser_trap
    csrw mtvec, t0
    csrr t1, mtvec
    bne t0, t1, .Lvector_error
    csrw mscratch, sp
    li t0, 0x1888
    csrc mstatus, t0
    mv t6, a0
    lw t0, 128(t6)
    csrw mepc, t0
    lw ra, 4(t6)
    lw sp, 8(t6)
    lw gp, 12(t6)
    lw tp, 16(t6)
    lw t0, 20(t6)
    lw t1, 24(t6)
    lw t2, 28(t6)
    lw s0, 32(t6)
    lw s1, 36(t6)
    lw a0, 40(t6)
    lw a1, 44(t6)
    lw a2, 48(t6)
    lw a3, 52(t6)
    lw a4, 56(t6)
    lw a5, 60(t6)
    lw a6, 64(t6)
    lw a7, 68(t6)
    lw s2, 72(t6)
    lw s3, 76(t6)
    lw s4, 80(t6)
    lw s5, 84(t6)
    lw s6, 88(t6)
    lw s7, 92(t6)
    lw s8, 96(t6)
    lw s9, 100(t6)
    lw s10, 104(t6)
    lw s11, 108(t6)
    lw t3, 112(t6)
    lw t4, 116(t6)
    lw t5, 120(t6)
    lw t6, 124(t6)
    mret

    .balign 4
.Luser_trap:
    # The first store occurs on the M-mode stack, even on a bad U-mode SP.
    csrrw sp, mscratch, sp
    csrci mstatus, 8
    fence.i
    addi sp, sp, -16
    sw t6, 0(sp)
    lw t6, 44(sp)
    sw t0, 20(t6)
    csrr t0, mscratch
    sw t0, 8(t6)
    lw t0, 0(sp)
    sw t0, 124(t6)
    csrr t0, mepc
    sw t0, 128(t6)
    sw ra, 4(t6)
    sw gp, 12(t6)
    sw tp, 16(t6)
    sw t1, 24(t6)
    sw t2, 28(t6)
    sw s0, 32(t6)
    sw s1, 36(t6)
    sw a0, 40(t6)
    sw a1, 44(t6)
    sw a2, 48(t6)
    sw a3, 52(t6)
    sw a4, 56(t6)
    sw a5, 60(t6)
    sw a6, 64(t6)
    sw a7, 68(t6)
    sw s2, 72(t6)
    sw s3, 76(t6)
    sw s4, 80(t6)
    sw s5, 84(t6)
    sw s6, 88(t6)
    sw s7, 92(t6)
    sw s8, 96(t6)
    sw s9, 100(t6)
    sw s10, 104(t6)
    sw s11, 108(t6)
    sw t3, 112(t6)
    sw t4, 116(t6)
    sw t5, 120(t6)
    addi sp, sp, 16
    csrr a0, mcause
    # Complete the exception in hardware before restoring the suspended M
    # context. Keep interrupts masked until its vector and stack are restored.
    la t0, .Lreturn_machine
    csrw mepc, t0
    li t0, 0x88
    csrc mstatus, t0
    li t0, 0x1800
    csrs mstatus, t0
    mret
.Lvector_error:
    li a0, -1
.Lreturn_machine:
    lw t0, 4(sp)
    csrw mtvec, t0
    lw t0, 8(sp)
    csrw mscratch, t0
    lw t0, 12(sp)
    csrw 0x804, t0
    li t0, 0xe000e100
    addi t1, sp, 80
    addi t2, t1, 32
.Lrestore_source:
    lw t3, 0(t1)
    sw t3, 0(t0)
    addi t0, t0, 4
    addi t1, t1, 4
    bne t1, t2, .Lrestore_source
    fence iorw, iorw
    lw ra, 16(sp)
    lw gp, 20(sp)
    lw tp, 24(sp)
    lw s0, 32(sp)
    lw s1, 36(sp)
    lw s2, 40(sp)
    lw s3, 44(sp)
    lw s4, 48(sp)
    lw s5, 52(sp)
    lw s6, 56(sp)
    lw s7, 60(sp)
    lw s8, 64(sp)
    lw s9, 68(sp)
    lw s10, 72(sp)
    lw s11, 76(sp)
    lw t0, 0(sp)
    addi sp, sp, 112
    csrw mstatus, t0
    ret
