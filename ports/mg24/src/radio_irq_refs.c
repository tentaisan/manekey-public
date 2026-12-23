/* Radio interrupt bindings for the platform vector installer. */
#include <stdint.h>
#include "em_device.h"
#include "sl_bt_api.h"
#include "ble_vectors.h"

#define RADIO_IRQS(X) \
  X(EMUDG, 29) X(AGC, 30) X(BUFC, 31) X(FRC_PRI, 32) X(FRC, 33) \
  X(MODEM, 34) X(PROTIMER, 35) X(RAC_RSM, 36) X(RAC_SEQ, 37) \
  X(HOSTMAILBOX, 38) X(SYNTH, 39) X(SYSRTC_SEQ, 68) X(RFECA0, 70) X(RFECA1, 71)
#define DECLARE(name, number) \
  _Static_assert(name##_IRQn == number, "device IRQ numbering mismatch"); \
  extern void name##_IRQHandler(void);
RADIO_IRQS(DECLARE)
#undef DECLARE
#ifdef MANEKEY_MG24_BOARD_STARTUP
extern void HFXO0_IRQHandler(void);
extern void SYSRTC_APP_IRQHandler(void);
#endif
#ifdef MANEKEY_MG24_UART_IRQ_CANDIDATE
#ifndef MANEKEY_MG24_BOARD_STARTUP
#error "UART IRQ candidate requires board startup"
#endif
_Static_assert(USART0_RX_IRQn == 9, "UART RX IRQ number changed");
extern void manekey_mg24_composite_uart_rx_irq(void);
#endif


/* The RTOS owns PendSV; the bare-metal SDK dispatch must not be substituted. */
#ifdef MANEKEY_MG24_RTOS_CANDIDATE
extern void PendSV_Handler(void);
#define MG24_PENDSV_HANDLER PendSV_Handler
#else
void mg24_ble_pendsv(void) { sl_bt_priority_handle(); }
#define MG24_PENDSV_HANDLER mg24_ble_pendsv
#endif
_Static_assert(sizeof(struct manekey_mg24_irq_binding) == 8, "M33 IRQ reference ABI");
_Static_assert(SYSRTC_APP_IRQn == 67 && PendSV_IRQn == -2, "separate APP/SEQ/PendSV roles");
#define REFERENCE(name, number) { name##_IRQn, name##_IRQHandler },
const struct manekey_mg24_irq_binding mg24_radio_irq_refs[] = {
  RADIO_IRQS(REFERENCE)
  { PendSV_IRQn, MG24_PENDSV_HANDLER },
#ifdef MANEKEY_MG24_BOARD_STARTUP
  { HFXO0_IRQn, HFXO0_IRQHandler },
  { SYSRTC_APP_IRQn, SYSRTC_APP_IRQHandler },
#endif
#ifdef MANEKEY_MG24_UART_IRQ_CANDIDATE
  { USART0_RX_IRQn, manekey_mg24_composite_uart_rx_irq },
#endif
};
#undef REFERENCE
#ifdef MANEKEY_MG24_BOARD_STARTUP
_Static_assert(HFXO0_IRQn == 44 && SYSRTC_APP_IRQn == 67, "board IRQ roles");
_Static_assert(sizeof(mg24_radio_irq_refs) / sizeof(mg24_radio_irq_refs[0]) == MANEKEY_MG24_IRQ_COUNT, "board IRQ count");
#else
_Static_assert(sizeof(mg24_radio_irq_refs) / sizeof(mg24_radio_irq_refs[0]) == 15,
               "fourteen radio IRQs plus PendSV reference required");
#endif
const size_t mg24_radio_irq_count = sizeof(mg24_radio_irq_refs) / sizeof(mg24_radio_irq_refs[0]);
