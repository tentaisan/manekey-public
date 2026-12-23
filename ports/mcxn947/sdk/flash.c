/* Bank 1 application media uses ROM erase and the SDK FMU phrase driver. */
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "fsl_flash.h"
#include "mflash_drv.h"
#include "fsl_cache_lpcac.h"
#include "fsl_device_registers.h"

/* The SDK defines this function in the FMU build but omits its declaration. */
extern int32_t mflash_drv_phrase_program(uint32_t address, uint32_t *data);

enum { MEDIA_START = 0x001c0000u, MEDIA_END = 0x00200000u, SECTOR = 8192u, PHRASE = 16u };
static flash_config_t flash_config;
static bool ready;
static bool failed;

static bool within_media(uint32_t address, uint32_t length)
{
    return address >= MEDIA_START && address < MEDIA_END && length <= MEDIA_END - address;
}

bool manekey_mcxn947_flash_init(void)
{
    if (ready || failed) {
        return false;
    }
    if (FLASH_Init(&flash_config) != kStatus_FLASH_Success ||
        flash_config.PFlashBlockBase != 0 || flash_config.PFlashTotalSize != MEDIA_END ||
        flash_config.PFlashSectorSize != SECTOR || mflash_drv_init() != kStatus_Success) {
        failed = true;
        return false;
    }
    ready = true;
    return true;
}

bool manekey_mcxn947_flash_read(uint32_t address, uint8_t *out, uint32_t length)
{
    if (!ready || failed || !within_media(address, length)) {
        return false;
    }
#ifdef MANEKEY_TRUSTZONE
    /* The physical offset passed to ROM/FMU is unchanged. The CPU reads
     * the protected Bank 1 through the Secure alias. */
    address |= 0x10000000u;
#endif
    memcpy(out, (const void *)(uintptr_t)address, length);
    return true;
}

static bool finish(status_t status, uint32_t irq_mask)
{
    /* Invalidate all three read paths used by the SDK Flash IAP example. */
    const uint32_t speculation = SYSCON->NVM_CTRL &
        (SYSCON_NVM_CTRL_DIS_FLASH_SPEC_MASK | SYSCON_NVM_CTRL_DIS_DATA_SPEC_MASK);
    if (!(SYSCON->NVM_CTRL & (SYSCON_NVM_CTRL_DIS_MBECC_ERR_INST_MASK |
                               SYSCON_NVM_CTRL_DIS_MBECC_ERR_DATA_MASK))) {
        SYSCON->NVM_CTRL |= SYSCON_NVM_CTRL_DIS_FLASH_SPEC_MASK | SYSCON_NVM_CTRL_DIS_DATA_SPEC_MASK;
        SYSCON->NVM_CTRL = (SYSCON->NVM_CTRL &
            ~(SYSCON_NVM_CTRL_DIS_FLASH_SPEC_MASK | SYSCON_NVM_CTRL_DIS_DATA_SPEC_MASK)) | speculation;
    }
    if (!(SYSCON->NVM_CTRL & SYSCON_NVM_CTRL_DIS_FLASH_CACHE_MASK)) {
        SYSCON->NVM_CTRL |= SYSCON_NVM_CTRL_CLR_FLASH_CACHE_MASK;
        SYSCON->NVM_CTRL &= ~SYSCON_NVM_CTRL_CLR_FLASH_CACHE_MASK;
    }
    if (!(SYSCON->LPCAC_CTRL & SYSCON_LPCAC_CTRL_DIS_LPCAC_MASK)) {
        L1CACHE_InvalidateCodeCache();
    }
    __DSB();
    __ISB();
    __set_PRIMASK(irq_mask);
    if (status != kStatus_FLASH_Success) {
        failed = true;
    }
    return !failed;
}

bool manekey_mcxn947_flash_erase(uint32_t address)
{
    if (!ready || failed || address % SECTOR != 0 || !within_media(address, SECTOR)) {
        return false;
    }
    uint32_t irq_mask = __get_PRIMASK();
    __disable_irq();
    status_t status = FLASH_Erase(&flash_config, address, SECTOR, kFLASH_ApiEraseKey);
    return finish(status, irq_mask);
}

bool manekey_mcxn947_flash_program(uint32_t address, const uint8_t *data, uint32_t length)
{
    if (!ready || failed || length == 0 || address % PHRASE != 0 || length % PHRASE != 0 ||
        !within_media(address, length)) {
        return false;
    }
    for (uint32_t offset = 0; offset < length; offset += PHRASE) {
        /* ROM takes a RAM source. Leave all-FF phrases physically erased. */
        uint32_t phrase[PHRASE / sizeof(uint32_t)];
        memcpy(phrase, data + offset, sizeof(phrase));
        if ((phrase[0] & phrase[1] & phrase[2] & phrase[3]) == UINT32_MAX) {
            continue;
        }
        uint32_t irq_mask = __get_PRIMASK();
        __disable_irq();
        status_t status = mflash_drv_phrase_program(address + offset, phrase);
        /* The SDK phrase helper checks completion, so also check the final FMU result. */
        if (FMU0->FSTAT & (FMU_FSTAT_ACCERR_MASK | FMU_FSTAT_PVIOL_MASK |
                          FMU_FSTAT_CMDABT_MASK | FMU_FSTAT_FAIL_MASK)) {
            status = kStatus_Fail;
        }
        volatile uint32_t *clear = phrase;
        for (unsigned i = 0; i < PHRASE / sizeof(uint32_t); ++i) clear[i] = 0;
        if (!finish(status, irq_mask)) {
            return false;
        }
    }
    return true;
}
