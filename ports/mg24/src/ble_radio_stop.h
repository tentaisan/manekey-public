#ifndef MANEKEY_MG24_BLE_RADIO_STOP_H
#define MANEKEY_MG24_BLE_RADIO_STOP_H
#include <stdint.h>
/* Exclusive masked Thread, after SDK calls have returned. One abort request,
 * bounded polls; no force shutdown, reset, attribution change or buffer reuse.
 * Caller provides four public observation words. False requires RAM preservation.
 * True proves only sampled radio/AES idle, not the whole firmware goal. */
int manekey_mg24_ble_radio_stop(volatile uint32_t observation[4]);
#endif
