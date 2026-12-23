#ifndef MANEKEY_MG24_TZ_LAYOUT_CANDIDATE
#error "MG24 TrustZone receive FIFO is an unqualified offline candidate"
#endif
#include "rail.h"

/* This FIFO is DMA-visible and must not be treated as confidential memory. */
uint8_t manekey_mg24_tz_rx_fifo[512] __attribute__((section(".radio_dma.rx"), aligned(4)));

RAIL_Status_t RAILCb_SetupRxFifo(RAIL_Handle_t handle) {
    uint16_t size = sizeof(manekey_mg24_tz_rx_fifo);
    RAIL_Status_t status = RAIL_SetRxFifo(handle, manekey_mg24_tz_rx_fifo, &size);
    if (status != RAIL_STATUS_NO_ERROR) return status;
    return size == sizeof(manekey_mg24_tz_rx_fifo) ? RAIL_STATUS_NO_ERROR : RAIL_STATUS_INVALID_PARAMETER;
}
