/* RAM-resident BLE entry and physical presence for the selected board. */
#include "em_device.h"
#include "ble_board_startup.h"
#include "ble_resources.h"
#include "ble_vectors.h"
#include "ble_radio_stop.h"
#include "nvm3_generic.h"
#include "sli_protocol_crypto.h"
#include "ble_event.h"
#include "em_gpio.h"
#include "em_cmu.h"
#include "sl_sleeptimer.h"
#include "ble_deadline.h"

#if defined(MANEKEY_MG24_COMPOSITE_TURN) && (!defined(MANEKEY_MG24_DMA_FENCE) || defined(MANEKEY_MG24_SCOPED_POLL) || !defined(MANEKEY_MG24_GATT_PROFILE_RUNTIME))
#error "Composite turns require the non-scoped DMA-fenced GATT runtime"
#endif

static uint32_t ui_frequency;
uint32_t manekey_mg24_ui_init(void) {
    if (__get_IPSR() != 0 || ui_frequency != 0) return 0;
    uint32_t frequency = sl_sleeptimer_get_timer_frequency();
    if (frequency == 0) return 0;
    CMU_ClockEnable(cmuClock_GPIO, true);
    /* Fixed XIAO board definition: PA7 active-low LED, D2=PC2 external UP. */
    GPIO_PinModeSet(gpioPortA, 7, gpioModePushPull, 1);
    GPIO_PinModeSet(gpioPortC, 2, gpioModeInputPull, 1);
    ui_frequency = frequency;
    return 1;
}
uint32_t manekey_mg24_ui_pressed(void) {
    return ui_frequency != 0 && GPIO_PinInGet(gpioPortC, 2) == 0;
}
uint64_t manekey_mg24_ui_millis(void) {
    if (ui_frequency == 0) return 0;
    uint64_t ticks = sl_sleeptimer_get_tick_count64();
    return (ticks / ui_frequency) * 1000u + (ticks % ui_frequency) * 1000u / ui_frequency;
}
void manekey_mg24_ui_led(uint32_t on) {
    if (ui_frequency == 0) return;
    if (on == 1) GPIO_PinOutClear(gpioPortA, 7);
    else GPIO_PinOutSet(gpioPortA, 7);
}

#ifndef MANEKEY_MG24_RTOS_CANDIDATE
static struct manekey_mg24_ble_runtime runtime;
static enum manekey_mg24_board_stage board_stage;
static sl_bt_msg_t event;
static int ram_started;
extern uint32_t sli_radioaes_mask;
#ifdef MANEKEY_MG24_GATT_PROFILE_RUNTIME
extern sl_status_t manekey_mg24_ble_register_profile(struct manekey_mg24_gatt_handles *);
extern uint32_t manekey_mg24_ble_deliver(void *, const struct manekey_mg24_event *,
                                      const uint8_t *, size_t,
                                      const struct manekey_mg24_gatt_handles *);
extern uint32_t manekey_mg24_ble_tick(void *, uint8_t, uint16_t);
#ifdef MANEKEY_MG24_SCOPED_POLL
extern uint32_t manekey_mg24_ble_tick_scoped(void *, uint8_t, uint16_t, void *);
#endif
extern sl_status_t manekey_mg24_ble_advertising(uint8_t *, size_t *, uint8_t *, size_t *);
extern uint32_t manekey_mg24_ble_ui_start(void);
#ifdef MANEKEY_MG24_COMPOSITE_TURN
/* The callback owns pacing and must return without starting a scope when idle.
 * A nonzero status stops and retains all owners, not a recovery request. */
extern uint32_t manekey_mg24_composite_turn(void *, uint64_t);
#endif
#endif
#ifdef MANEKEY_MG24_TZ_LAYOUT_CANDIDATE
static volatile uint32_t *const markers = (volatile uint32_t *)0x20014000u;
#else
static volatile uint32_t *const markers = (volatile uint32_t *)0x2001f000u;
#endif

static _Noreturn void manekey_mg24_ble_ram_stop(uint32_t stage, uint32_t status) {
    __disable_irq();
    manekey_mg24_ui_led(0);
    markers[0] = 0x4d4742ef;
    markers[1] = stage;
    markers[2] = status;
    /* Radio/DMA and all owners stay alive. No implicit reset or cleanup claim. */
    for (;;) __NOP();
}

#if defined(MANEKEY_MG24_COMPOSITE_TURN) && !defined(MANEKEY_MG24_DMA_FENCE)
#error "Composite radio requires its boot-installed DMA fence"
#endif

static uint32_t ram_run(void *link, manekey_mg24_scope_executor execute, void *scope_owner) {
#ifdef MANEKEY_MG24_SCOPED_POLL
    if (execute == NULL || scope_owner == NULL) manekey_mg24_ble_ram_stop(1, 0x41);
#endif
#ifndef MANEKEY_MG24_GATT_PROFILE_RUNTIME
    (void)link;
#endif
    if (ram_started || __get_IPSR() != 0 || __get_PRIMASK() != 1
        || !manekey_mg24_ble_vectors_ready()) manekey_mg24_ble_ram_stop(1, 0);
    ram_started = 1;
    markers[0] = 0x4d474201; // Running, NEVER a successful cleanup marker.
    markers[1] = 2;
    Ecode_t opened = nvm3_open(nvm3_defaultHandle, nvm3_defaultInit);
    if (opened != ECODE_NVM3_OK) manekey_mg24_ble_ram_stop(2, opened);
    CMU_S->CLKEN1_SET = CMU_CLKEN1_SMU;
    __DSB();
    markers[1] = 3;
#if defined(MANEKEY_MG24_SCOPED_POLL) || defined(MANEKEY_MG24_DMA_FENCE)
    /* Cold setup only, before SDK/radio start. Do not change EN/CHEN or data.
     * Keep status buses observable instead of trusting clock-disabled zeros. */
    CMU_S->CLKEN0_SET = CMU_CLKEN0_LDMA;
    CMU_S->CLKEN1_SET = CMU_CLKEN1_MSC;
    __DSB();
    if (LDMA_S->EN != 0 || LDMA_S->CHEN != 0
        || (LDMA_S->STATUS & (LDMA_STATUS_ANYBUSY | LDMA_STATUS_ANYREQ)) != 0)
        manekey_mg24_ble_ram_stop(3, 0x30);
#endif
#if defined(MANEKEY_MG24_DMA_FENCE) && defined(MANEKEY_MG24_COMPOSITE_TURN)
    /* Composite boot installs the fence before its first SE transaction. */
    extern uint32_t manekey_mg24_ble_dma_fence_ready(void);
    if (manekey_mg24_ble_dma_fence_ready() != 1) manekey_mg24_ble_ram_stop(3, 0x31);
#endif
    if (!manekey_mg24_ble_resources_install()) manekey_mg24_ble_ram_stop(3, 0);
#if defined(MANEKEY_MG24_DMA_FENCE) && !defined(MANEKEY_MG24_COMPOSITE_TURN)
    /* Explicit cold qualification only: no Flash writes and no new lock. All
     * SRAM becomes DMA-visible; this does not create a trusted RAM boundary. */
    extern uint32_t manekey_mg24_ble_dma_fence_install(void);
    if (manekey_mg24_ble_dma_fence_install() != 1) manekey_mg24_ble_ram_stop(3, 0x31);
#endif
    markers[1] = 4;
    if (sli_radioaes_mask != 0) manekey_mg24_ble_ram_stop(4, 1);
    sli_aes_seed_mask(); // Sole PSA/SE owner was initialized by the Rust caller.
    if (sli_radioaes_mask == 0) manekey_mg24_ble_ram_stop(4, 2);
    CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
    if ((DWT->CTRL & DWT_CTRL_NOCYCCNT_Msk) != 0) manekey_mg24_ble_ram_stop(5, 0);
    DWT->CYCCNT = 0;
    DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
    __DSB(); __ISB();
    if ((DWT->CTRL & DWT_CTRL_CYCCNTENA_Msk) == 0) manekey_mg24_ble_ram_stop(5, 1);
    markers[1] = 6;
#ifdef MANEKEY_MG24_GATT_PROFILE_RUNTIME
    runtime.register_gatt = manekey_mg24_ble_register_profile;
    runtime.advertising_data = manekey_mg24_ble_advertising;
#endif
    __enable_irq();
    sl_status_t status = manekey_mg24_ble_board_start(&runtime, &board_stage);
    markers[7] = board_stage;
    if (status != SL_STATUS_OK) manekey_mg24_ble_ram_stop(6, status);
#ifdef MANEKEY_MG24_GATT_PROFILE_RUNTIME
    if (manekey_mg24_ble_ui_start() != 0) manekey_mg24_ble_ram_stop(6, 0x24);
#endif
#ifdef MANEKEY_MG24_COMPOSITE_TURN
    /* The SDK board clock is now established, but no SDK event is polled yet. */
    extern uint32_t manekey_mg24_composite_start(void);
    if (manekey_mg24_composite_start() != 0) manekey_mg24_ble_ram_stop(6, 0x26);
#endif
    markers[1] = 7;
#ifdef MANEKEY_MG24_GATT_PROFILE_RUNTIME
    struct manekey_mg24_ble_deadline deadline;
#ifdef MANEKEY_MG24_COMPOSITE_TURN
    if (!manekey_mg24_ble_deadline_start_unbounded(&deadline, sl_sleeptimer_get_tick_count64(),
            DWT->CYCCNT, sl_sleeptimer_get_timer_frequency()))
#else
    if (!manekey_mg24_ble_deadline_start(&deadline, sl_sleeptimer_get_tick_count64(),
            DWT->CYCCNT, sl_sleeptimer_get_timer_frequency()))
#endif
        manekey_mg24_ble_ram_stop(7, 0x25);
#ifdef MANEKEY_MG24_SCOPED_POLL
    struct manekey_mg24_ble_turn turn = {
        sl_sleeptimer_get_tick_count64(), sl_sleeptimer_get_timer_frequency()};
#endif
#endif
    for (;;) {
#ifdef MANEKEY_MG24_SCOPED_POLL
        /* Do not repeatedly halt an idle advertiser. IRQs remain enabled and no
         * SDK/storage callback is invoked while waiting. Check both clocks even
         * on waiting iterations, so a stopped/regressing timer fails closed. */
        if (!manekey_mg24_ble_turn_ready(&turn, sl_sleeptimer_get_tick_count64(),
                runtime.phase == MG24_BLE_CONNECTED)) goto check_deadline;
#endif
        bool available;
        if (execute != NULL) {
            status = manekey_mg24_ble_poll_scoped(&runtime, &event, &available, execute, scope_owner);
        } else {
            status = manekey_mg24_ble_poll(&runtime, &event, &available);
        }
        markers[3] = runtime.phase;
        markers[4] = runtime.last_event;
        markers[10] = runtime.last_operation;
        markers[11] = manekey_mg24_gatt_stage();
        markers[5] = runtime.generation;
        markers[6] = runtime.connection;
        markers[8] = DWT->CYCCNT;
        if (status != SL_STATUS_OK) manekey_mg24_ble_ram_stop(7, status);
#ifdef MANEKEY_MG24_GATT_PROFILE_RUNTIME
        uint32_t delivery = 0;
        if (available) {
            struct manekey_mg24_event decoded;
            uint8_t payload[255];
            int recognized = manekey_mg24_decode_event(&event,
                4 + SL_BT_MSG_LEN(event.header), &decoded, payload, sizeof(payload));
            if (recognized < 0) manekey_mg24_ble_ram_stop(7, 0x21);
            if (recognized == 1) {
                delivery = manekey_mg24_ble_deliver(link, &decoded, payload,
                    decoded.length, &runtime.gatt);
                if (delivery > 1) manekey_mg24_ble_ram_stop(7, 0x22);
            }
        }
        if (available && SL_BT_MSG_ID(event.header) == sl_bt_evt_gatt_server_user_write_request_id) {
            /* Acknowledge only copied/queued writes, before sending notifications. */
            status = sl_bt_gatt_server_send_user_write_response(
                event.data.evt_gatt_server_user_write_request.connection,
                event.data.evt_gatt_server_user_write_request.characteristic, delivery == 1 ? 0 : 0x0e);
            if (status != SL_STATUS_OK) manekey_mg24_ble_ram_stop(7, status);
        }
#ifdef MANEKEY_MG24_SCOPED_POLL
        uint32_t tick_status = manekey_mg24_ble_tick_scoped(link, runtime.connection,
            runtime.gatt.attributes[1], scope_owner);
#else
        uint32_t tick_status = manekey_mg24_ble_tick(link, runtime.connection, runtime.gatt.attributes[1]);
#endif
        if (tick_status != 0) manekey_mg24_ble_ram_stop(7, tick_status);
#endif
#ifdef MANEKEY_MG24_SCOPED_POLL
        turn.completed = sl_sleeptimer_get_tick_count64();
check_deadline: ;
#endif
        /* A cycle deadline bounds successive polls, not a stuck SDK call. A
         * supervisor must preserve RAM on timeout/fault until RF/DMA are idle. */
#ifdef MANEKEY_MG24_GATT_PROFILE_RUNTIME
        unsigned expired = manekey_mg24_ble_deadline_poll(
            &deadline, sl_sleeptimer_get_tick_count64(), DWT->CYCCNT);
        if (expired > 1) manekey_mg24_ble_ram_stop(7, 0x25u + expired);
        bool done = expired == 1;
#else
        bool done = DWT->CYCCNT >= 0x40000000u;
#endif
#ifdef MANEKEY_MG24_COMPOSITE_TURN
        if (!done) {
            uint32_t composite_status = manekey_mg24_composite_turn(link, sl_sleeptimer_get_tick_count64());
            if (composite_status != 0) manekey_mg24_ble_ram_stop(7, composite_status);
        }
#endif
        if (done) {
            uint16_t tx = 0, rx = 0, crc = 0, failures = 0;
            /* Public metadata only; read once without resetting SDK counters.
             * This does not prove reception by a peer or successful GATT. */
            markers[13] = sl_bt_system_get_counters(0, &tx, &rx, &crc, &failures);
            markers[14] = (uint32_t)tx | ((uint32_t)rx << 16);
            markers[15] = (uint32_t)crc | ((uint32_t)failures << 16);
            __disable_irq();
            markers[1] = 8;
            if (!manekey_mg24_ble_radio_stop(&markers[9])) manekey_mg24_ble_ram_stop(8, 1);
            manekey_mg24_ui_led(0);
            return 1; // Only this path may release the Rust owners and original stack.
        }
    }
}
uint32_t manekey_mg24_ble_ram_run(void *link) { return ram_run(link, NULL, NULL); }
#ifdef MANEKEY_MG24_SCOPED_POLL
uint32_t manekey_mg24_ble_ram_run_scoped(void *link,
    manekey_mg24_scope_executor execute, void *owner) {
    if (execute == NULL || owner == NULL) manekey_mg24_ble_ram_stop(1, 0x41);
    return ram_run(link, execute, owner);
}
#endif
#endif /* !MANEKEY_MG24_RTOS_CANDIDATE */
