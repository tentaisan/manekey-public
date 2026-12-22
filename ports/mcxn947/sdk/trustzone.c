#include <arm_cmse.h>
#include <stdbool.h>
#include <string.h>
#include "fsl_common.h"

extern const uint8_t manekey_cpu1_image_start[], manekey_cpu1_image_end[];
extern void manekey_usb_worker_initialize(void);
extern void manekey_up_led(bool waiting);
extern void USB_DeviceClockInit(void);

typedef void __attribute__((cmse_nonsecure_call)) NonsecureTurn(void);
static NonsecureTurn *worker_turn;

enum {
    SHARED_RAM = 0x2004c000u,
    WORKER_RAM = 0x2004e000u,
    WORKER_DATA = 0x2005b000u,
    WORKER_RAM_END = 0x20068000u,
    WORKER_METADATA = 0x300u,
};

static void region(uint32_t slot, uint32_t start, uint32_t end)
{
    SAU->RNR = slot;
    SAU->RBAR = start & SAU_RBAR_BADDR_Msk;
    SAU->RLAR = ((end - 1u) & SAU_RLAR_LADDR_Msk) | SAU_RLAR_ENABLE_Msk;
}

static bool rules(volatile uint32_t *registers, unsigned count, uint32_t value)
{
    for (unsigned i = 0; i < count; ++i) registers[i] = value;
    for (unsigned i = 0; i < count; ++i)
        if (registers[i] != value) return false;
    return true;
}

static bool attribute_memory(void)
{
    if ((SAU->TYPE & SAU_TYPE_SREGION_Msk) < 2) return false;
    const uint32_t control = AHBSC->MISC_CTRL_REG;
    if ((control & AHBSC_MISC_CTRL_REG_WRITE_LOCK_MASK) !=
        AHBSC_MISC_CTRL_REG_WRITE_LOCK(2)) return false;

    /* Keep all Flash aliases and owner RAM private on the bus. The last
     * 16 KiB of SRAMF and the following banks contain shared/USB RAM. */
    const uint32_t secure = 0x33333333u;
    if (!rules(AHBSC->FLASH00_MEM_RULE, ARRAY_SIZE(AHBSC->FLASH00_MEM_RULE), secure) ||
        !rules(AHBSC->FLASH01_MEM_RULE, ARRAY_SIZE(AHBSC->FLASH01_MEM_RULE), secure) ||
        !rules(AHBSC->RAMX_MEM_RULE, ARRAY_SIZE(AHBSC->RAMX_MEM_RULE), secure) ||
        !rules(&AHBSC->RAMA_MEM_RULE, 1, secure) ||
        !rules(&AHBSC->RAMB_MEM_RULE, 1, secure) ||
        !rules(AHBSC->RAMC_MEM_RULE, ARRAY_SIZE(AHBSC->RAMC_MEM_RULE), secure) ||
        !rules(AHBSC->RAMD_MEM_RULE, ARRAY_SIZE(AHBSC->RAMD_MEM_RULE), secure) ||
        !rules(AHBSC->RAME_MEM_RULE, ARRAY_SIZE(AHBSC->RAME_MEM_RULE), secure) ||
        !rules(AHBSC->RAMF_MEM_RULE, 1, secure) ||
        !rules(&AHBSC->RAMF_MEM_RULE[1], 1, 0x00003333u) ||
        !rules(AHBSC->RAMG_MEM_RULE, ARRAY_SIZE(AHBSC->RAMG_MEM_RULE), 0) ||
        !rules(&AHBSC->RAMH_MEM_RULE, 1, 0)) return false;

    /* USB MMIO is the worker's sole peripheral window. Restrict the ELS,
     * PKC and FMU aliases on the bus as well as in the CPU's SAU. */
    const uint32_t usb_mask = AHBSC_AIPS_BRIDGE_GROUP4_MEM_RULE1_USBHSPHY_MASK |
                              AHBSC_AIPS_BRIDGE_GROUP4_MEM_RULE1_USBHS_MASK;
    const uint32_t els_mask = AHBSC_AIPS_BRIDGE_GROUP0_MEM_RULE2_ELS_MASK |
                              AHBSC_AIPS_BRIDGE_GROUP0_MEM_RULE2_ELS_ALIAS1_MASK |
                              AHBSC_AIPS_BRIDGE_GROUP0_MEM_RULE2_ELS_ALIAS2_MASK |
                              AHBSC_AIPS_BRIDGE_GROUP0_MEM_RULE2_ELS_ALIAS3_MASK;
    if (!rules(&AHBSC->AIPS_BRIDGE_GROUP4_MEM_RULE1, 1,
               AHBSC->AIPS_BRIDGE_GROUP4_MEM_RULE1 & ~usb_mask) ||
        !rules(&AHBSC->AIPS_BRIDGE_GROUP0_MEM_RULE2, 1,
               AHBSC->AIPS_BRIDGE_GROUP0_MEM_RULE2 | els_mask) ||
        !rules(&AHBSC->AIPS_BRIDGE_GROUP0_MEM_RULE0, 1,
               AHBSC->AIPS_BRIDGE_GROUP0_MEM_RULE0 | AHBSC_AIPS_BRIDGE_GROUP0_MEM_RULE0_FMU0_MASK) ||
        !rules(&AHBSC->APB_PERIPHERAL_GROUP1_MEM_RULE1, 1,
               AHBSC->APB_PERIPHERAL_GROUP1_MEM_RULE1 | AHBSC_APB_PERIPHERAL_GROUP1_MEM_RULE1_PKC_MASK))
        return false;

    /* USB and PKC use distinct bus master IDs. Preserve the SDK's
     * required complementary fields when updating their attributes. */
    const uint32_t master_mask = AHBSC_MASTER_SEC_LEVEL_PKC_MASK |
                                 AHBSC_MASTER_SEC_LEVEL_USB_HS_MASK;
    const uint32_t master_value = AHBSC_MASTER_SEC_LEVEL_PKC(3) |
                                  AHBSC_MASTER_SEC_LEVEL_USB_HS(0);
    AHBSC->MASTER_SEC_LEVEL = (AHBSC->MASTER_SEC_LEVEL & ~master_mask) | master_value;
    AHBSC->MASTER_SEC_ANTI_POL_REG =
        (AHBSC->MASTER_SEC_ANTI_POL_REG & ~master_mask) | (~master_value & master_mask);

    const uint32_t misc_mask = AHBSC_MISC_CTRL_REG_ENABLE_SECURE_CHECKING_MASK |
                               AHBSC_MISC_CTRL_REG_DISABLE_VIOLATION_ABORT_MASK |
                               AHBSC_MISC_CTRL_REG_IDAU_ALL_NS_MASK;
    const uint32_t misc_value = AHBSC_MISC_CTRL_REG_ENABLE_SECURE_CHECKING(1) |
                                AHBSC_MISC_CTRL_REG_DISABLE_VIOLATION_ABORT(2) |
                                AHBSC_MISC_CTRL_REG_IDAU_ALL_NS(2);
    const uint32_t duplicate = AHBSC->MISC_CTRL_DP_REG;
    AHBSC->MISC_CTRL_REG = (control & ~misc_mask) | misc_value;
    AHBSC->MISC_CTRL_DP_REG = (duplicate & ~misc_mask) | misc_value;
    if ((AHBSC->MISC_CTRL_REG & misc_mask) != misc_value ||
        (AHBSC->MISC_CTRL_DP_REG & misc_mask) != misc_value ||
        (AHBSC->MASTER_SEC_LEVEL & master_mask) != master_value ||
        (AHBSC->MASTER_SEC_ANTI_POL_REG & master_mask) != (~master_value & master_mask))
        return false;

    SAU->CTRL = 0;
    for (uint32_t slot = 0; slot < (SAU->TYPE & SAU_TYPE_SREGION_Msk); ++slot) {
        SAU->RNR = slot;
        SAU->RLAR = 0;
    }
    region(0, SHARED_RAM, WORKER_RAM_END);
    region(1, USBPHY_BASE_NS, USBHS1__USBC_BASE_NS + 0x1000u);
    SAU->CTRL = SAU_CTRL_ENABLE_Msk;
    __DSB();
    __ISB();
    return true;
}

bool manekey_start_nonsecure(void)
{
    const uintptr_t length = (uintptr_t)manekey_cpu1_image_end - (uintptr_t)manekey_cpu1_image_start;
    if (length < WORKER_METADATA + 9u * sizeof(uintptr_t) ||
        length > WORKER_DATA - WORKER_RAM) return false;
    uintptr_t image[9];
    memcpy(image, manekey_cpu1_image_start + WORKER_METADATA, sizeof(image));
    const uintptr_t vectors = image[0], stack = image[1], stack_limit = image[2];
    const uintptr_t load = image[3], data = image[4], data_end = image[5];
    const uintptr_t bss = image[6], bss_end = image[7], entry = image[8];
    if (vectors != WORKER_RAM || stack != WORKER_RAM_END ||
        stack_limit != WORKER_RAM_END - 0x1000u || data != WORKER_DATA ||
        data_end < data || bss < data_end || bss_end < bss || bss_end > stack_limit ||
        load < WORKER_RAM || load > WORKER_RAM + length ||
        data_end - data > WORKER_RAM + length - load ||
        (entry & 1u) == 0 || entry < WORKER_RAM || entry >= WORKER_RAM + length) return false;

    USB_DeviceClockInit();
    if (!attribute_memory()) return false;
    if (!cmse_check_address_range((void *)SHARED_RAM, WORKER_RAM_END - SHARED_RAM,
                                  CMSE_NONSECURE | CMSE_MPU_READWRITE) ||
        cmse_check_address_range((void *)0x30000000u, 32, CMSE_NONSECURE | CMSE_MPU_READ) ||
        cmse_check_address_range((void *)0x20000000u, 32, CMSE_NONSECURE | CMSE_MPU_READ) ||
        cmse_check_address_range((void *)0x101c0000u, 32, CMSE_NONSECURE | CMSE_MPU_READ) ||
        cmse_check_address_range((void *)0x001c0000u, 32, CMSE_NONSECURE | CMSE_MPU_READ))
        return false;
    memcpy((void *)WORKER_RAM, manekey_cpu1_image_start, length);
    memcpy((void *)data, (const void *)load, data_end - data);
    memset((void *)bss, 0, WORKER_RAM_END - bss);
    manekey_usb_worker_initialize();
    SCB_NS->VTOR = vectors;
    __TZ_set_MSP_NS(stack);
    __TZ_set_MSPLIM_NS(stack_limit);
    /* The SDK USB driver masks its local interrupts. SAU and AHBSC
     * constrain privileged Non-secure accesses to the same windows. */
    __TZ_set_CONTROL_NS(0);
    __TZ_set_PRIMASK_NS(0);
    NVIC_SetTargetState(USB1_HS_IRQn);
    __DSB();
    __ISB();
    worker_turn = cmse_nsfptr_create((NonsecureTurn *)entry);
    return true;
}

bool manekey_usb_worker_request(void)
{
    if (worker_turn == NULL) return false;
    worker_turn();
    return true;
}

void manekey_usb_worker_idle(void) {}

_Noreturn void manekey_usb_worker_fail(void)
{
    __disable_irq();
    manekey_up_led(false);
    for (;;) __WFI();
}
