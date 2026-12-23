#ifndef MANEKEY_MG24_BLE_GATT_H
#define MANEKEY_MG24_BLE_GATT_H
#include "sl_bt_api.h"
#include <stddef.h>

#define MANEKEY_MG24_GATT_ATTRIBUTES 4
struct manekey_mg24_gatt_attribute {
    uuid_128 uuid;
    uint16_t properties, security, max_length;
    uint8_t value_type;
    size_t length;
    const uint8_t *value;
};
struct manekey_mg24_gatt_profile {
    uint8_t service_uuid[2];
    struct manekey_mg24_gatt_attribute attributes[MANEKEY_MG24_GATT_ATTRIBUTES];
};
struct manekey_mg24_gatt_handles {
    uint16_t service, attributes[MANEKEY_MG24_GATT_ATTRIBUTES];
};
enum manekey_mg24_gatt_stage {
    MG24_GATT_VALIDATE = 1, MG24_GATT_SESSION = 2, MG24_GATT_SERVICE = 3,
    MG24_GATT_ADD_ATTRIBUTE = 0x10, MG24_GATT_START_ATTRIBUTE = 0x20,
    MG24_GATT_START_SERVICE = 0x30, MG24_GATT_COMMIT = 0x31
};
/* Serialized diagnostic observation; abort never overwrites the failing stage. */
uint32_t manekey_mg24_gatt_stage(void);
/* Thread-only, exclusive SDK owner, after boot and before advertising. Values
 * are provided by the common profile owner; no authorization or framing here.
 * Input and output objects must be disjoint and live for the entire call.
 * Call once per database lifetime. Any failure requires explicit owner recovery,
 * even when abort succeeds. Output stays unchanged until commit succeeds.
 * An abort failure is returned separately; never silently retry a transaction. */
sl_status_t manekey_mg24_gatt_register(const struct manekey_mg24_gatt_profile *profile,
    struct manekey_mg24_gatt_handles *output, sl_status_t *abort_status);
#endif
