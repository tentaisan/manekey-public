#include "ble_resources.h"

struct peripheral { uint32_t base; uint8_t word, bit; };
#define MG24_PERIPHERALS(X) \
    X(0x50004000, 0, 1, EMU, EMU) X(0x50008000, 0, 2, CMU, CMU) \
    X(0x50010000, 0, 3, HFRCO0, HFRCO0) X(0x50018000, 0, 4, FSRCO, FSRCO) \
    X(0x5001c000, 0, 5, DPLL0, DPLL0) X(0x50020000, 0, 6, LFXO, LFXO) \
    X(0x50024000, 0, 7, LFRCO, LFRCO) X(0x50028000, 0, 8, ULFRCO, ULFRCO) \
    X(0x50038000, 0, 11, PRS, PRS) X(0x5003c000, 0, 12, GPIO, GPIO) \
    X(0x5007c000, 0, 25, SYSCFG, SYSCFG) X(0x50080000, 0, 26, BURAM, BURAM) \
    X(0x50094000, 0, 28, DCDC, DCDC) X(0x50098000, 0, 29, HOSTMAILBOX, HOSTMAILBOX) \
    X(0x500a8000, 0, 31, SYSRTC0, SYSRTC) X(0x54000000, 1, 2, RADIOAES, RADIOAES) \
    X(0x5a000000, 1, 13, HFRCOEM23, HFRCO1) X(0x5a004000, 1, 14, HFXO0, HFXO0)
#if defined(__arm__)
#include "em_device.h"
#include <stddef.h>
#define CHECK_RESOURCE(address, word, bit, device, ppu) \
    _Static_assert(device##_NS_BASE == address, "SDK peripheral address changed"); \
    _Static_assert(SMU_PPUSATD##word##_##ppu == (UINT32_C(1) << bit), "SDK PPU changed");
MG24_PERIPHERALS(CHECK_RESOURCE)
_Static_assert(SMU_PPUSATD1_AHBRADIO == (1u << 21), "SDK radio PPU changed");
#if defined(MANEKEY_MG24_TZ_LAYOUT_CANDIDATE)
_Static_assert(CMU_BASE == CMU_NS_BASE && GPIO_BASE == GPIO_NS_BASE
               && SYSRTC0_BASE == SYSRTC0_NS_BASE,
               "TZ RAIL candidate requires NS CMU, GPIO and SYSRTC aliases");
_Static_assert(SMU_PPUSATD0_CMU == (1u << 2) && SMU_PPUSATD0_GPIO == (1u << 12)
               && SMU_PPUSATD0_SYSRTC == (1u << 31)
               && SMU_BMPUSATD0_SEEXTDMA == (1u << 8), "SDK TZ candidate attribution changed");
_Static_assert(SMU_PPUPATD0_CMU == (1u << 2) && SMU_PPUPATD0_LFRCO == (1u << 7)
               && SMU_PPUPATD0_GPIO == (1u << 12) && SMU_PPUPATD1_HFXO0 == (1u << 14)
               && SMU_PPUPATD0_SYSRTC == (1u << 31)
               && _SMU_BMPUPATD0_MASK == 0x1ffu, "SDK TZ candidate privilege layout changed");
_Static_assert(SMU_STATUS_SMULOCK == 1u && SMU_STATUS_SMUPRGERR == 2u
               && _SMU_STATUS_MASK == 3u, "SDK SMU status definition changed");
_Static_assert(SMU_S_BASE + offsetof(SMU_TypeDef, IF) == 0x4400800cu
               && SMU_S_CFGNS_BASE + offsetof(SMU_CFGNS_TypeDef, NSIF) == 0x4400c00cu,
               "SDK PPU fault register addresses changed");
_Static_assert(offsetof(SMU_TypeDef, STATUS) == 0x04u
               && offsetof(SMU_TypeDef, PPUSATD0) == 0x60u
               && offsetof(SMU_TypeDef, PPUSATD1) == 0x64u
               && offsetof(SMU_TypeDef, PPUPATD0) == 0x40u
               && offsetof(SMU_TypeDef, PPUPATD1) == 0x44u
               && offsetof(SMU_TypeDef, BMPUPATD0) == 0x150u
               && offsetof(SMU_TypeDef, BMPUSATD0) == 0x170u
               && offsetof(SMU_TypeDef, ESAUMRB01) == 0x270u
               && offsetof(SMU_TypeDef, ESAUMRB12) == 0x274u
               && offsetof(SMU_TypeDef, ESAUMRB45) == 0x280u
               && offsetof(SMU_TypeDef, ESAUMRB56) == 0x284u,
               "SDK SMU attribute offsets changed");
_Static_assert((SMU_IF_PPUPRIV | SMU_IF_PPUINST | SMU_IF_PPUSEC) == 0x10005u
               && (SMU_NSIF_PPUNSPRIV | SMU_NSIF_PPUNSINST) == 0x5u
               && SMU_PPUSATD1_SMUCFGNS == (1u << 4),
               "SDK PPU fault flags changed");
#endif
_Static_assert(_SMU_PPUSATD0_MASK == UINT32_MAX && _SMU_PPUSATD1_MASK == 0x003fffff
               && _SMU_BMPUSATD0_MASK == 0x1ff, "SDK reset inventory changed");
_Static_assert(RDMEM_SEQRAM_NS_MEM_BASE == 0xb0000000
               && RDMEM_SEQRAM_NS_MEM_END == 0xb0003fff
               && RDMEM_FRCRAM_NS_MEM_BASE == 0xb0004000
               && RDMEM_FRCRAM_NS_MEM_END == 0xb0004fff, "SDK radio memory changed");
#undef CHECK_RESOURCE
#endif
/* Fixed EFR32MG24B220 device header: each includes SET/CLR/TGL aliases.
 * Deliberately omit MSC, SMU, SEMAILBOX, LDMA, UART and unused timers. */
static const struct peripheral peripherals[] __attribute__((section(".rodata.mg24_ble_resources"))) = {
#define RESOURCE(address, word, bit, device, ppu) {address, word, bit},
    MG24_PERIPHERALS(RESOURCE)
#undef RESOURCE
};
static const struct manekey_mg24_ns_window windows[8] __attribute__((section(".rodata.mg24_ble_resources"))) = {
    {0x50004000, 0x5003ffff},
    {0x5007c000, 0x50083fff}, {0x50094000, 0x500abfff},
    {0x54000000, 0x54003fff},
    {0x5a000000, 0x5a007fff}, {0xb0000000, 0xb0004fff},
    /* Fixed RAIL image also writes BUFC SET/CLR aliases at +0x1000/+0x2000. */
    {0xb8000000, 0xb803ffff}, {0xba000000, 0xba002fff},
};

int manekey_mg24_ble_resources_build(struct manekey_mg24_ble_resources *output,
    const uint32_t secure[2], uint32_t masters) {
    if (output == NULL || secure == NULL || secure[0] != UINT32_MAX
        || secure[1] != 0x003fffffu || masters != 0x1ffu) return 0;
    struct manekey_mg24_ble_resources plan = { .secure_peripherals = {
        UINT32_MAX, 0x003fffffu }, .secure_bus_masters = masters };
    for (size_t i = 0; i < 8; ++i) plan.windows[i] = windows[i];
    for (size_t i = 0; i < sizeof(peripherals) / sizeof(peripherals[0]); ++i) {
        const struct peripheral *p = &peripherals[i];
        plan.secure_peripherals[p->word] &= ~(UINT32_C(1) << p->bit);
    }
    plan.secure_peripherals[1] &= ~(UINT32_C(1) << 21); // AHBRADIO only.
    *output = plan;
    return 1;
}

int manekey_mg24_ble_resources_build_fenced(struct manekey_mg24_ble_resources *output,
    const uint32_t secure[2], uint32_t masters) {
    if (masters != 0) return 0;
    struct manekey_mg24_ble_resources plan;
    if (output == NULL || !manekey_mg24_ble_resources_build(&plan, secure, 0x1ffu)) return 0;
    plan.secure_bus_masters = 0;
    *output = plan;
    return 1;
}

#if defined(MANEKEY_MG24_TZ_LAYOUT_CANDIDATE)
int manekey_mg24_ble_resources_build_tz_candidate(struct manekey_mg24_ble_resources *output,
    const uint32_t secure[2], uint32_t masters) {
    if (output == NULL || masters != (UINT32_C(1) << 8)) return 0;
    struct manekey_mg24_ble_resources plan;
    if (!manekey_mg24_ble_resources_build(&plan, secure, 0x1ffu)) return 0;
    plan.secure_peripherals[0] |= (UINT32_C(1) << 2) | (UINT32_C(1) << 12)
        | (UINT32_C(1) << 31);
    plan.secure_bus_masters = masters;
    *output = plan;
    return 1;
}

int manekey_mg24_ble_resources_build_tz_rail_candidate(struct manekey_mg24_ble_resources *output,
    const uint32_t secure[2], uint32_t masters) {
    if (output == NULL || masters != (UINT32_C(1) << 8)) return 0;
    struct manekey_mg24_ble_resources plan;
    if (!manekey_mg24_ble_resources_build(&plan, secure, 0x1ffu)) return 0;
    /* PPU values keep the fixed RAIL GPIO/CMU/SYSRTC NS aliases accessible.
     * This must never be mistaken for NS CPU or bus-master isolation. */
    plan.secure_bus_masters = masters;
    *output = plan;
    return 1;
}
#endif

int manekey_mg24_ble_resource_contains(const struct manekey_mg24_ble_resources *plan,
    uint32_t address) {
    if (plan == NULL) return 0;
    int aperture = 0;
    for (size_t i = 0; i < 8; ++i) {
        if (address >= plan->windows[i].first && address <= plan->windows[i].last)
            aperture = 1;
    }
    if (!aperture) return 0;
    if (address >= 0xb0000000 && address <= 0xb0004fff) return 1;
    if ((address >= 0xb8000000 && address <= 0xb803ffff)
        || (address >= 0xba000000 && address <= 0xba002fff))
        return (plan->secure_peripherals[1] & (UINT32_C(1) << 21)) == 0;
    for (size_t i = 0; i < sizeof(peripherals) / sizeof(peripherals[0]); ++i) {
        const struct peripheral *p = &peripherals[i];
        if (address >= p->base && address - p->base < 0x4000u)
            return (plan->secure_peripherals[p->word] & (UINT32_C(1) << p->bit)) == 0;
    }
    return 0;
}
