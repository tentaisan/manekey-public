#include "ble_gatt.h"
static volatile uint32_t last_stage;
uint32_t manekey_mg24_gatt_stage(void) { return last_stage; }
#if defined(__arm__)
#include "em_device.h"
_Static_assert(sizeof(struct manekey_mg24_gatt_attribute) == 32
    && offsetof(struct manekey_mg24_gatt_attribute, length) == 24
    && offsetof(struct manekey_mg24_gatt_attribute, value) == 28
    && offsetof(struct manekey_mg24_gatt_profile, attributes) == 4
    && sizeof(struct manekey_mg24_gatt_handles) == 10, "M33 Rust GATT ABI changed");
#endif
_Static_assert(SL_BT_GATTDB_CHARACTERISTIC_WRITE == 8
    && SL_BT_GATTDB_CHARACTERISTIC_NOTIFY == 16 && SL_BT_GATTDB_CHARACTERISTIC_READ == 2
    && SL_BT_GATTDB_ENCRYPTED_READ == 1 && SL_BT_GATTDB_ENCRYPTED_WRITE == 8
    && SL_BT_GATTDB_ENCRYPTED_NOTIFY == 64
    && sl_bt_gattdb_fixed_length_value == 1 && sl_bt_gattdb_variable_length_value == 2
    && sl_bt_gattdb_user_managed_value == 3, "Rust SDK GATT values changed");

sl_status_t manekey_mg24_gatt_register(const struct manekey_mg24_gatt_profile *p,
    struct manekey_mg24_gatt_handles *output, sl_status_t *abort_status) {
    last_stage = MG24_GATT_VALIDATE;
    if (p == NULL || output == NULL || abort_status == NULL) return SL_STATUS_NULL_POINTER;
    *abort_status = SL_STATUS_OK;
#if defined(__arm__)
    if (__get_IPSR() != 0) return SL_STATUS_INVALID_STATE;
#endif
    for (size_t i = 0; i < MANEKEY_MG24_GATT_ATTRIBUTES; ++i) {
        const struct manekey_mg24_gatt_attribute *a = &p->attributes[i];
        if (a->max_length == 0 || a->max_length > 512 || a->length > a->max_length
            || (a->length != 0 && a->value == NULL)
            || a->value_type < sl_bt_gattdb_fixed_length_value
            || a->value_type > sl_bt_gattdb_user_managed_value
            || (a->value_type == sl_bt_gattdb_user_managed_value && a->length != 0))
            return SL_STATUS_INVALID_PARAMETER;
    }
    uint16_t session;
    struct manekey_mg24_gatt_handles handles = {0};
    last_stage = MG24_GATT_SESSION;
    sl_status_t status = sl_bt_gattdb_new_session(&session);
    if (status != SL_STATUS_OK) return status;
    last_stage = MG24_GATT_SERVICE;
    status = sl_bt_gattdb_add_service(session, sl_bt_gattdb_primary_service, 0,
        sizeof(p->service_uuid), p->service_uuid, &handles.service);
    if (status != SL_STATUS_OK) goto failed;
    for (size_t i = 0; i < MANEKEY_MG24_GATT_ATTRIBUTES; ++i) {
        const struct manekey_mg24_gatt_attribute *a = &p->attributes[i];
        last_stage = MG24_GATT_ADD_ATTRIBUTE + (uint32_t)i;
        status = sl_bt_gattdb_add_uuid128_characteristic(session, handles.service,
            a->properties, a->security, 0, a->uuid, a->value_type,
            a->max_length, a->length, a->value, &handles.attributes[i]);
        if (status != SL_STATUS_OK) goto failed;
    }
    /* The SDK rejects characteristic start until its parent service is started. */
    last_stage = MG24_GATT_START_SERVICE;
    status = sl_bt_gattdb_start_service(session, handles.service);
    if (status != SL_STATUS_OK) goto failed;
    for (size_t i = 0; i < MANEKEY_MG24_GATT_ATTRIBUTES; ++i) {
        last_stage = MG24_GATT_START_ATTRIBUTE + (uint32_t)i;
        status = sl_bt_gattdb_start_characteristic(session, handles.attributes[i]);
        if (status != SL_STATUS_OK) goto failed;
    }
    last_stage = MG24_GATT_COMMIT;
    status = sl_bt_gattdb_commit(session);
    if (status != SL_STATUS_OK) goto failed;
    *output = handles;
    return SL_STATUS_OK;
failed:
    *abort_status = sl_bt_gattdb_abort(session);
    return status;
}
