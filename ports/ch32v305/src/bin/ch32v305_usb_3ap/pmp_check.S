    .section .pmp_check.code,"ax",@progbits
    .balign 4
    .global ch32v305_pmp_public_probe
ch32v305_pmp_public_probe:
    # The only callers run before the actual frontend and pass known addresses.
    # a0 selects RW demonstration (0) or a single representative read (1).
    bnez a0, .Lread
    sw a3, 0(a1)
    sw a3, 0(a2)
    lw a1, 0(a1)
    lw a2, 0(a2)
    ecall
.Lread:
    lw t0, 0(a1)
    # V4F reports load exceptions asynchronously. A normal return still fails
    # qualification if the denied access has not raised a fault by then.
    fence r, r
    nop
    nop
    nop
    nop
    ecall
    unimp
