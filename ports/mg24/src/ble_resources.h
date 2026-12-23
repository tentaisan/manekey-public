#ifndef MANEKEY_MG24_BLE_RESOURCES_H
#define MANEKEY_MG24_BLE_RESOURCES_H
#include <stdint.h>
#include <stddef.h>

struct manekey_mg24_ns_window { uint32_t first, last; };
struct manekey_mg24_ble_resources {
    struct manekey_mg24_ns_window windows[8];
    uint32_t secure_peripherals[2];
    uint32_t secure_bus_masters;
};
/* Builds the Secure resource plan for the SDK Non-secure MMIO aliases.
 * Requires the audited reset attribution. It never writes SAU/SMU, enables
 * DMA/IRQs, or grants permission to execute the stack.
 * The output must be valid and disjoint from the input; failure leaves it intact. */
int manekey_mg24_ble_resources_build(struct manekey_mg24_ble_resources *output,
    const uint32_t secure_peripherals[2], uint32_t secure_bus_masters);
/* Value-only plan after a separately verified composite DMA fence. */
int manekey_mg24_ble_resources_build_fenced(struct manekey_mg24_ble_resources *output,
    const uint32_t secure_peripherals[2], uint32_t secure_bus_masters);
#if defined(MANEKEY_MG24_TZ_LAYOUT_CANDIDATE)
/* Offline values only: this does not add NS code/RAM/NSC windows, install
 * attribution, exclude Flash-reading DMA, or qualify the radio stack. */
int manekey_mg24_ble_resources_build_tz_candidate(struct manekey_mg24_ble_resources *output,
    const uint32_t secure_peripherals[2], uint32_t secure_bus_masters);
/* Alternative PPU/BMPU values for the fixed RAIL NS aliases. The windows in
 * this result are NOT a complete TZ SAU plan. Secure ownership, NS MPU/vector
 * locks, physical UP, DMA exclusion and recovery require separate qualification. */
int manekey_mg24_ble_resources_build_tz_rail_candidate(struct manekey_mg24_ble_resources *output,
    const uint32_t secure_peripherals[2], uint32_t secure_bus_masters);
#endif
/* Checks a CPU resource address against the SAU aperture and, for MMIO, PPU.
 * SEQRAM/FRCRAM are memory, not PPU-controlled peripherals.
 * This is an inventory query, not a hardware security check or DMA permission. */
int manekey_mg24_ble_resource_contains(const struct manekey_mg24_ble_resources *plan,
    uint32_t address);
/* One-shot resource installer. Requires installed RAM vectors, masked
 * privileged Secure Thread, idle reset attribution and disabled IRQs/SysTick.
 * After ANY failure, caller must stop; do not retry or reset active DMA.
 * No cleanup is provided: recovery requires independent quiescence evidence. */
int manekey_mg24_ble_resources_install(void);
#endif
