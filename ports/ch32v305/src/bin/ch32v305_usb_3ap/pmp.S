    .equ MANEKEY_PMP_BOOT_STACK_SWITCH, 1
    .macro manekey_pmp_boot_stack_switch
    .global ch32v305_pmp_start
ch32v305_pmp_start:
    # Only a private static is passed from the boot stack. It never returns.
    la sp, __pmp_machine_stack
    tail ch32v305_pmp_loop
    .endm
