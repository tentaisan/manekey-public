/* Offline composition candidate; SDK/radio ownership remains unqualified. */
#include "tz_ns_ble_startup.h"
#include "nvm3_generic.h"
#ifdef MANEKEY_MG24_TZ_NS_ITS_CANDIDATE
#include "tz_its_ns_candidate.h"
static manekey_mg24_tz_its_ns global_its;
static manekey_its_owner global_its_callbacks;
extern int32_t manekey_mg24_tz_its(uint32_t);
#endif
extern int manekey_mg24_random_fill(uint8_t *, size_t);

int manekey_mg24_tz_ns_ble_prepare(struct manekey_mg24_tz_ns_ble_startup *s,
    uint32_t (*gateway)(uint32_t), uint32_t (*rng_gateway)(uint32_t),
    struct manekey_mg24_ble_runtime *runtime,
    manekey_mg24_scope_executor execute, void *scope_owner) {
    if (!s || !gateway || !rng_gateway || !runtime || !execute || !scope_owner || s->state) return 0;
    /* Latch failure before publication; never discard a live C binding. */
    s->state = 1;
    if (!manekey_mg24_tz_ns_rng_bind(rng_gateway)
        || manekey_mg24_random_fill(&s->entropy_check, sizeof(s->entropy_check)) != 0)
        return 0;
    *(volatile uint8_t *)&s->entropy_check = 0;
    if (!manekey_mg24_tz_pskey_ns_owner(&s->pskey, gateway, &s->callbacks)
        || !manekey_mg24_pskey_bind(&s->callbacks)
        || nvm3_open(nvm3_defaultHandle, nvm3_defaultInit) != ECODE_NVM3_OK
        || manekey_mg24_tz_ble_init(&s->ble, runtime, execute, scope_owner) != 0)
        return 0;
    s->state = 2;
    return 1;
}

static struct manekey_mg24_tz_ns_ble_startup global_startup;
#ifdef MANEKEY_MG24_TZ_NS_LOCAL_BOOT
static unsigned global_boot;
#endif
int manekey_mg24_tz_ns_ble_prepare_global(uint32_t (*gateway)(uint32_t),
    uint32_t (*rng_gateway)(uint32_t), struct manekey_mg24_ble_runtime *runtime,
    manekey_mg24_scope_executor execute, void *scope_owner) {
    return manekey_mg24_tz_ns_ble_prepare(&global_startup, gateway, rng_gateway,
                                          runtime, execute, scope_owner);
}
void *manekey_mg24_tz_ns_ble_owner(void) {
#ifdef MANEKEY_MG24_TZ_NS_LOCAL_BOOT
    if (global_boot != 2) return NULL;
#endif
    return global_startup.state == 2 ? &global_startup.ble : NULL;
}

#ifdef MANEKEY_MG24_TZ_NS_LOCAL_BOOT
#include "ble_board_startup.h"
extern int32_t psa_crypto_init(void);
int manekey_mg24_tz_ns_ble_boot(uint32_t (*gateway)(uint32_t),
    uint32_t (*rng_gateway)(uint32_t), manekey_mg24_scope_executor execute,
    void *scope_owner) {
    if (!gateway || !rng_gateway || !execute || !scope_owner || global_boot) return 0;
    global_boot = 1; /* failure is sticky; all owners remain retained */
    if (manekey_mg24_tz_clock_prepare() != 0) return 0;
    struct manekey_mg24_tz_board *board = manekey_mg24_tz_board_owner();
    if (!board || !manekey_mg24_tz_ns_ble_prepare_global(gateway, rng_gateway,
            &board->runtime, execute, scope_owner)) return 0;
#ifdef MANEKEY_MG24_TZ_NS_ITS_CANDIDATE
    /* Retain both objects for the whole SDK lifetime; this is not a Flash or
     * DMA serialization proof. Failed boot leaves the binding in place. */
    if (!manekey_mg24_tz_its_ns_owner(&global_its, manekey_mg24_tz_its, &global_its_callbacks)
        || !manekey_mg24_its_bind(&global_its_callbacks)) return 0;
#endif
    if (psa_crypto_init() != 0 || manekey_mg24_tz_board_start(board) != 0) return 0;
    global_boot = 2;
    return 1;
}
#endif
