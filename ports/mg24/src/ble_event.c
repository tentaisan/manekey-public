#include "ble_event.h"
#include "sl_bt_api.h"

_Static_assert(sl_bt_evt_connection_opened_id == 0x000600a0, "Rust opened id");
_Static_assert(sl_bt_evt_connection_closed_id == 0x010600a0, "Rust closed id");
_Static_assert(sl_bt_evt_connection_parameters_id == 0x020600a0, "Rust parameters id");
_Static_assert(sl_bt_evt_gatt_mtu_exchanged_id == 0x000900a0, "Rust MTU id");
_Static_assert(sl_bt_evt_gatt_server_user_write_request_id == 0x020a00a0, "Rust write id");
_Static_assert(sl_bt_evt_gatt_server_characteristic_status_id == 0x030a00a0, "Rust status id");
_Static_assert(sl_bt_evt_sm_bonding_failed_id == 0x040f00a0, "Rust bonding failure id");

_Static_assert(sizeof(struct manekey_mg24_event) == 16, "normalized event ABI");
_Static_assert(_Alignof(struct manekey_mg24_event) == 4, "normalized alignment");
_Static_assert(offsetof(struct manekey_mg24_event, attribute) == 4, "attribute ABI");
_Static_assert(offsetof(struct manekey_mg24_event, offset) == 6, "offset ABI");
_Static_assert(offsetof(struct manekey_mg24_event, reason) == 8, "reason ABI");
_Static_assert(offsetof(struct manekey_mg24_event, length) == 10, "length ABI");
_Static_assert(offsetof(struct manekey_mg24_event, connection) == 12, "connection ABI");
_Static_assert(offsetof(struct manekey_mg24_event, opcode) == 13, "opcode ABI");
_Static_assert(offsetof(struct manekey_mg24_event, reserved) == 14, "reserved ABI");

int manekey_mg24_decode_event(const void *message, size_t available,
                            struct manekey_mg24_event *out,
                            uint8_t *payload, size_t capacity)
{
  if (out == NULL) { return -1; }
  memset(out, 0, sizeof(*out));
  if (message == NULL || available < 4) { return -1; }
  uint32_t header;
  memcpy(&header, message, sizeof(header));
  size_t length = SL_BT_MSG_LEN(header);
  if (length > SL_BGAPI_MAX_PAYLOAD_SIZE || available < 4 + length) { return -1; }
  uint32_t id = SL_BT_MSG_ID(header);
  struct manekey_mg24_event result = {0};
  result.id = id;
  const uint8_t *body = (const uint8_t *)message + 4;
  if (id == sl_bt_evt_connection_opened_id) {
    if (length != sizeof(sl_bt_evt_connection_opened_t)) { return -1; }
    sl_bt_evt_connection_opened_t opened;
    memcpy(&opened, body, sizeof(opened));
    /* A handle identifies this link; it does not prove encryption or identity. */
    result.connection = opened.connection;
  } else if (id == sl_bt_evt_connection_parameters_id) {
    if (length != sizeof(sl_bt_evt_connection_parameters_t)) { return -1; }
    sl_bt_evt_connection_parameters_t parameters;
    memcpy(&parameters, body, sizeof(parameters));
    result.connection = parameters.connection;
    result.opcode = parameters.security_mode;
  } else if (id == sl_bt_evt_gatt_mtu_exchanged_id) {
    if (length != sizeof(sl_bt_evt_gatt_mtu_exchanged_t)) { return -1; }
    sl_bt_evt_gatt_mtu_exchanged_t exchanged;
    memcpy(&exchanged, body, sizeof(exchanged));
    result.connection = exchanged.connection;
    result.reason = exchanged.mtu;
  } else if (id == sl_bt_evt_gatt_server_characteristic_status_id) {
    if (length != sizeof(sl_bt_evt_gatt_server_characteristic_status_t)) { return -1; }
    sl_bt_evt_gatt_server_characteristic_status_t status;
    memcpy(&status, body, sizeof(status));
    result.connection = status.connection;
    result.attribute = status.characteristic;
    result.opcode = status.status_flags;
    result.offset = status.client_config_flags;
  } else if (id == sl_bt_evt_sm_bonding_failed_id) {
    if (length != sizeof(sl_bt_evt_sm_bonding_failed_t)) { return -1; }
    sl_bt_evt_sm_bonding_failed_t failure;
    memcpy(&failure, body, sizeof(failure));
    result.connection = failure.connection;
    result.reason = failure.reason;
  } else if (id == sl_bt_evt_connection_closed_id) {
    if (length != sizeof(sl_bt_evt_connection_closed_t)) { return -1; }
    sl_bt_evt_connection_closed_t closed;
    memcpy(&closed, body, sizeof(closed));
    result.connection = closed.connection;
    result.reason = closed.reason;
  } else if (id == sl_bt_evt_gatt_server_user_write_request_id) {
    const size_t prefix = offsetof(sl_bt_evt_gatt_server_user_write_request_t, value)
                          + offsetof(uint8array, data);
    if (length < prefix) { return -1; }
    uint8_t count = body[offsetof(sl_bt_evt_gatt_server_user_write_request_t, value)];
    if (length - prefix != count) { return -1; }
    if (count > capacity || (count != 0 && payload == NULL)) { return -2; }
    /* Copy scalars rather than taking aligned references to packed members. */
    result.connection = body[offsetof(sl_bt_evt_gatt_server_user_write_request_t, connection)];
    result.opcode = body[offsetof(sl_bt_evt_gatt_server_user_write_request_t, att_opcode)];
    memcpy(&result.attribute, body + offsetof(sl_bt_evt_gatt_server_user_write_request_t, characteristic), 2);
    memcpy(&result.offset, body + offsetof(sl_bt_evt_gatt_server_user_write_request_t, offset), 2);
    result.length = count;
    if (count != 0) { memcpy(payload, body + prefix, count); }
  } else {
    return 0;
  }
  *out = result;
  return 1;
}
