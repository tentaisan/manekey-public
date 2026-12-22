/* Interface used by the Gecko SDK Bluetooth Task adaptation. */
#ifndef MANEKEY_MG24_TASK_BLUETOOTH_H
#define MANEKEY_MG24_TASK_BLUETOOTH_H
#include "sl_bt_api.h"
#define SL_BT_COMPONENT_ADVERTISERS 0
#define SL_BT_COMPONENT_CONNECTIONS 0
void sl_bt_init(void);
void sl_bt_process_event(sl_bt_msg_t *event);
#endif
