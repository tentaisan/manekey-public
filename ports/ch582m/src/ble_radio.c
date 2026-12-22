/* CH582M GATT and radio adapter for the pinned WCH BLE ABI. */
#include "CH58x_common.h"
#include "CH58xBLE_LIB.h"

#ifndef MANEKEY_CH582_FIDO_FRAGMENT_BYTES
#define MANEKEY_CH582_FIDO_FRAGMENT_BYTES 20
#endif
enum {
    FRAGMENT = MANEKEY_CH582_FIDO_FRAGMENT_BYTES,
    INBOX = 4,
    SNV_BASE = 0x7e00,
    SNV_BLOCK = 256
};
enum { CONTROL = 2, STATUS = 4, CCC = 5, LENGTH = 7, BITFIELD = 9 };
#ifndef MANEKEY_CH582_RADIO_HEAP_BYTES
#define MANEKEY_CH582_RADIO_HEAP_BYTES 6144
#endif
#ifndef MANEKEY_CH582_RADIO_TX_PER_EVENT
#define MANEKEY_CH582_RADIO_TX_PER_EVENT 1
#endif
static uint32_t radio_heap[MANEKEY_CH582_RADIO_HEAP_BYTES / sizeof(uint32_t)];
static uint16_t connection = INVALID_CONNHANDLE;
static uint32_t generation;
static uint8_t fault;
static uint8_t allow_pairing;
static uint8_t closing;
#if MANEKEY_CH582_FIDO_FRAGMENT_BYTES > 20
/* Fit four default-MTU fragments or two maximum-sized fragments. */
static uint8_t inbox_data[2 * FRAGMENT];
static uint8_t inbox_lengths[INBOX];
static uint8_t used;
static uint8_t count, cancel_pending;
static uint8_t app_task = INVALID_TASK_ID;
enum { UPDATE_LINK = 1, INTERVAL_100_MS = 80, SUPERVISION_10_S = 1000 };
#else
static struct { uint8_t len, bytes[FRAGMENT]; } inbox[INBOX];
static uint8_t head, count, cancel_pending;
#endif
static gattCharCfg_t ccc[GATT_MAX_NUM_CONN];

extern uint32_t manekey_ch582_ble_seed(void);
extern uint32_t manekey_ch582_ble_nv_read(uint32_t, uint32_t, uint32_t *);
extern uint32_t manekey_ch582_ble_nv_write(uint32_t, uint32_t, uint32_t *);
extern int manekey_ch582_ble_key(uint8_t *, uint8_t *);
extern int manekey_ch582_ble_dh(uint8_t *, uint8_t *, uint8_t *, uint8_t *);
extern int manekey_ch582_ble_f4(uint8_t *, uint8_t *, uint8_t *, uint8_t, uint8_t *);
extern int manekey_ch582_ble_g2(uint8_t *, uint8_t *, uint8_t *, uint8_t *, uint32_t *);
extern int manekey_ch582_ble_f5(uint8_t *, uint8_t *, uint8_t *, uint8_t, uint8_t *,
                               uint8_t, uint8_t *, uint8_t *, uint8_t *);
extern int manekey_ch582_ble_f6(uint8_t *, uint8_t *, uint8_t *, uint8_t *, uint8_t *,
                               uint8_t, uint8_t *, uint8_t, uint8_t *, uint8_t *);
static gapEccCBs_t secure_connections = {
    manekey_ch582_ble_key, manekey_ch582_ble_dh, manekey_ch582_ble_f4,
    manekey_ch582_ble_g2, manekey_ch582_ble_f5, manekey_ch582_ble_f6,
};

static uint8_t properties[] = {
    GATT_PROP_WRITE, GATT_PROP_NOTIFY, GATT_PROP_READ,
    GATT_PROP_READ | GATT_PROP_WRITE
};
static const uint8_t control_length[] = { FRAGMENT >> 8, FRAGMENT & 0xff };
static uint8_t revision_bitfield;
static gattAttrType_t service;
static uint8_t advertising_data[7];

#define ATTR(uuid, perms, value) { { 2, uuid }, perms, 0, (uint8_t *)(value) }
static gattAttribute_t attributes[] = {
    ATTR(primaryServiceUUID, GATT_PERMIT_READ, &service),
    ATTR(characterUUID, GATT_PERMIT_READ, &properties[0]),
    { { 16, NULL }, GATT_PERMIT_WRITE | GATT_PERMIT_ENCRYPT_WRITE, 0, NULL },
    ATTR(characterUUID, GATT_PERMIT_READ, &properties[1]),
    { { 16, NULL }, 0, 0, NULL },
    ATTR(clientCharCfgUUID, GATT_PERMIT_READ | GATT_PERMIT_WRITE | GATT_PERMIT_ENCRYPT_WRITE, ccc),
    ATTR(characterUUID, GATT_PERMIT_READ, &properties[2]),
    { { 16, NULL }, GATT_PERMIT_READ, 0, (uint8_t *)control_length },
    ATTR(characterUUID, GATT_PERMIT_READ, &properties[3]),
    { { 16, NULL }, GATT_PERMIT_READ | GATT_PERMIT_WRITE | GATT_PERMIT_ENCRYPT_WRITE, 0, &revision_bitfield },
};

static const uint8_t device_info_uuid[] = { DEVINFO_SERV_UUID & 0xff, DEVINFO_SERV_UUID >> 8 };
static const uint8_t model_uuid[] = { MODEL_NUMBER_UUID & 0xff, MODEL_NUMBER_UUID >> 8 };
static const gattAttrType_t device_info_service = { 2, device_info_uuid };
static const uint8_t model_name[] = "ManeKey CH582M";
static gattAttribute_t device_info_attributes[] = {
    ATTR(primaryServiceUUID, GATT_PERMIT_READ, &device_info_service),
    ATTR(characterUUID, GATT_PERMIT_READ, &properties[2]),
    ATTR(model_uuid, GATT_PERMIT_READ, model_name),
};

static uint8_t secured(uint16_t handle)
{
    return !fault && !closing && handle != INVALID_CONNHANDLE && handle == connection &&
           linkDB_State(handle, LINK_ENCRYPTED) && linkDB_State(handle, LINK_BOUND);
}

static uint8_t ready(void)
{
    return secured(connection) && GATTServApp_ReadCharCfg(connection, ccc) == GATT_CLIENT_CFG_NOTIFY;
}

#if MANEKEY_CH582_FIDO_FRAGMENT_BYTES > 20
/* Reset both the byte budget and the logical queue at session changes. */
#define RESET_INBOX() (used = count = cancel_pending = 0)
#else
#define RESET_INBOX() (head = count = cancel_pending = 0)
#endif

#if MANEKEY_CH582_FIDO_FRAGMENT_BYTES > 20
uint8_t manekey_ch582_ble_fragment_limit(void)
{
    if (connection == INVALID_CONNHANDLE) return 20;
    uint16_t mtu = ATT_GetMTU(connection);
    if (mtu <= ATT_MTU_SIZE) return 20;
    uint16_t limit = mtu - 3; /* ATT opcode and attribute handle. */
    return limit < FRAGMENT ? limit : FRAGMENT;
}
#endif

static uint8_t read_attr(uint16_t handle, gattAttribute_t *attr, uint8_t *value,
                         uint16_t *len, uint16_t offset, uint16_t capacity, uint8_t method)
{
    (void)method;
    *len = 0;
    if (offset != 0) return ATT_ERR_ATTR_NOT_LONG;
    if (attr == &attributes[CCC]) {
        if (capacity < 2) return ATT_ERR_INVALID_VALUE_SIZE;
        value[0] = GATTServApp_ReadCharCfg(handle, ccc);
        value[1] = 0;
        *len = 2;
        return SUCCESS;
    }
    uint16_t size;
    if (attr == &attributes[LENGTH]) size = sizeof(control_length);
    else if (attr == &attributes[BITFIELD]) size = 1;
    else if (attr == &device_info_attributes[2]) size = sizeof(model_name) - 1;
    else return ATT_ERR_ATTR_NOT_FOUND;
    if (capacity < size) return ATT_ERR_INVALID_VALUE_SIZE;
    tmos_memcpy(value, attr->pValue, size);
    *len = size;
    return SUCCESS;
}

static uint8_t write_attr(uint16_t handle, gattAttribute_t *attr, uint8_t *value,
                          uint16_t len, uint16_t offset, uint8_t method)
{
    if (method != ATT_WRITE_REQ && method != ATT_WRITE_CMD) return ATT_ERR_UNSUPPORTED_REQ;
    if (!secured(handle)) return ATT_ERR_INSUFFICIENT_ENCRYPT;
    if (offset != 0) return ATT_ERR_INVALID_OFFSET;
    if (attr == &attributes[CCC]) {
        uint8_t status = GATTServApp_ProcessCCCWriteReq(handle, attr, value, len, offset, GATT_CLIENT_CFG_NOTIFY);
        if (status == SUCCESS) {
            RESET_INBOX();
            ++generation;
        }
        return status;
    }
    if (attr == &attributes[BITFIELD]) {
        if (len != 1 || value[0] != revision_bitfield) return ATT_ERR_INVALID_VALUE;
        return SUCCESS;
    }
    if (attr != &attributes[CONTROL]) return ATT_ERR_WRITE_NOT_PERMITTED;
    if (!ready()) return ATT_ERR_WRITE_NOT_PERMITTED;
    if (!len || len > FRAGMENT) return ATT_ERR_INVALID_VALUE_SIZE;
#if MANEKEY_CH582_FIDO_FRAGMENT_BYTES > 20
    if (len > manekey_ch582_ble_fragment_limit()) return ATT_ERR_INVALID_VALUE_SIZE;
#endif
    // Keep a complete CANCEL deliverable even while notifications are backlogged.
    if (len == 3 && value[0] == 0xbe && value[1] == 0 && value[2] == 0) {
#if MANEKEY_CH582_FIDO_FRAGMENT_BYTES > 20
        RESET_INBOX();
#else
        head = count = 0;
#endif
        cancel_pending = 1;
        return SUCCESS;
    }
    if (count == INBOX || cancel_pending) return ATT_ERR_INSUFFICIENT_RESOURCES;
#if MANEKEY_CH582_FIDO_FRAGMENT_BYTES > 20
    if (len > sizeof(inbox_data) - used) return ATT_ERR_INSUFFICIENT_RESOURCES;
    inbox_lengths[count] = len;
    tmos_memcpy(inbox_data + used, value, len);
    used += len;
#else
    unsigned tail = (head + count) % INBOX;
    inbox[tail].len = len;
    tmos_memcpy(inbox[tail].bytes, value, len);
#endif
    ++count;
    return SUCCESS;
}

static gattServiceCBs_t callbacks = { read_attr, write_attr, NULL };
static gattServiceCBs_t device_info_callbacks = { read_attr, NULL, NULL };

static void reset_link(uint16_t handle)
{
    connection = handle;
    closing = 0;
    RESET_INBOX();
    GATTServApp_InitCharCfg(INVALID_CONNHANDLE, ccc);
    ++generation;
}

static void reopen_advertising(void)
{
    reset_link(INVALID_CONNHANDLE);
    uint8_t advertise = 1;
    if (GAPRole_SetParameter(GAPROLE_ADVERT_ENABLED, sizeof(advertise), &advertise) != SUCCESS)
        fault = 1;
}

static void on_role(gapRole_States_t state, gapRoleEvent_t *event)
{
    if ((state & GAPROLE_STATE_ADV_MASK) == GAPROLE_ERROR) fault = 1;
    if (event == NULL) return;
    if (event->gap.opcode == GAP_LINK_ESTABLISHED_EVENT && event->linkCmpl.hdr.status == SUCCESS) {
        reset_link(event->linkCmpl.connectionHandle);
#if MANEKEY_CH582_FIDO_FRAGMENT_BYTES > 20
        if (event->linkCmpl.connInterval > INTERVAL_100_MS && app_task != INVALID_TASK_ID)
            tmos_start_task(app_task, UPDATE_LINK, MS1_TO_SYSTEM_TIME(4000));
#endif
    } else if (event->gap.opcode == GAP_LINK_TERMINATED_EVENT &&
               connection == event->linkTerminate.connectionHandle) {
#if MANEKEY_CH582_FIDO_FRAGMENT_BYTES > 20
        tmos_stop_task(app_task, UPDATE_LINK);
        tmos_clear_event(app_task, UPDATE_LINK);
#endif
        reopen_advertising();
    }
}

static gapRolesCBs_t role_callbacks = { .pfnStateChange = on_role };
static void on_pair(uint16_t handle, uint8_t state, uint8_t status)
{
    if (state == GAPBOND_PAIRING_STATE_COMPLETE && status != SUCCESS) {
        GAPRole_TerminateLink(handle);
    }
}
static gapBondCBs_t bond_callbacks = { .pairStateCB = on_pair };

static uint16_t discard_messages(uint8_t task, uint16_t events)
{
    if (events & SYS_EVENT_MSG) {
        uint8_t *message = tmos_msg_receive(task);
        if (message) tmos_msg_deallocate(message);
    }
#if MANEKEY_CH582_FIDO_FRAGMENT_BYTES > 20
    if (events & UPDATE_LINK) {
        if (connection != INVALID_CONNHANDLE && !closing) {
            /* A rejected request leaves the existing connection parameters in use. */
            GAPRole_PeripheralConnParamUpdateReq(connection, INTERVAL_100_MS, INTERVAL_100_MS,
                                                0, SUPERVISION_10_S, task);
        }
        events &= ~UPDATE_LINK;
    }
#endif
    return events & ~SYS_EVENT_MSG;
}

static uint8_t bond_parameter(uint16_t id, uint8_t value)
{
    return GAPBondMgr_SetParameter(id, 1, &value);
}

uint8_t manekey_ch582_ble_start(const uint8_t uuids[4][16], const uint8_t service_uuid[2],
                              uint8_t bit,
                              uint8_t *advert, uint16_t advert_len,
                              uint8_t *scan, uint16_t scan_len)
{
    bleConfig_t config = { 0 };
    uint32_t mac[2] = { 0 };
    // The common encoder emits Flags first, then the complete 16-bit service list.
    if (advert_len != sizeof(advertising_data) || advert[0] != 2 || advert[1] != GAP_ADTYPE_FLAGS)
        return 5;
    if (GetMACAddress(mac) != 0) return 1;
    tmos_memcpy(config.MacAddr, mac, sizeof(config.MacAddr));
    uint8_t nonzero = 0, not_erased = 0;
    for (unsigned i = 0; i < sizeof(config.MacAddr); ++i) {
        nonzero |= config.MacAddr[i];
        not_erased |= config.MacAddr[i] ^ 0xff;
    }
    if (!nonzero || !not_erased) return 2;

    config.MEMAddr = (uintptr_t)radio_heap;
    config.MEMLen = sizeof(radio_heap);
    config.BufNumber = 5;
    config.BufMaxLen = 73;  /* Secure Connections requires more than 69. */
    config.TxNumEvent = MANEKEY_CH582_RADIO_TX_PER_EVENT;
    config.TxPower = LL_TX_POWEER_0_DBM;
    config.SelRTCClock = 1; /* Internal 32 kHz RC, calibrated at startup. */
    config.ConnectNumber = 1;
    config.SNVAddr = SNV_BASE;
    config.SNVBlock = SNV_BLOCK;
    config.SNVNum = 1;      /* Two adjacent blocks reserved for SDK housekeeping. */
    config.srandCB = manekey_ch582_ble_seed;
    config.readFlashCB = manekey_ch582_ble_nv_read;
    config.writeFlashCB = manekey_ch582_ble_nv_write;
    if (BLE_LibInit(&config) != SUCCESS) return 3;

    sys_safe_access_enable();
    R8_CK32K_CONFIG = (R8_CK32K_CONFIG & ~(RB_CLK_OSC32K_XT | RB_CLK_XT32K_PON)) | RB_CLK_INT32K_PON;
    sys_safe_access_disable();
    LSECFG_Current(LSE_RCur_100);
    Calibration_LSI(Level_64);
    RTC_InitTime(2020, 1, 1, 0, 0, 0);
    if (TMOS_TimerInit(NULL) != SUCCESS || GAPRole_PeripheralInit() != SUCCESS) return 4;
    GAPBondMgr_EccInit(&secure_connections);

    service.len = 2;
    service.uuid = service_uuid;
    attributes[CONTROL].type.uuid = uuids[0];
    attributes[STATUS].type.uuid = uuids[1];
    attributes[LENGTH].type.uuid = uuids[2];
    attributes[BITFIELD].type.uuid = uuids[3];
    revision_bitfield = bit;
    tmos_memcpy(advertising_data, advert, sizeof(advertising_data));
    advertising_data[2] = GAP_ADTYPE_FLAGS_BREDR_NOT_SUPPORTED;
    reset_link(INVALID_CONNHANDLE);

    uint8_t advertise = 1;
    if (bond_parameter(GAPBOND_PERI_PAIRING_MODE, GAPBOND_PAIRING_MODE_NO_PAIRING) ||
        bond_parameter(GAPBOND_PERI_IO_CAPABILITIES, GAPBOND_IO_CAP_NO_INPUT_NO_OUTPUT) ||
        bond_parameter(GAPBOND_PERI_BONDING_ENABLED, 1) ||
        bond_parameter(GAPBOND_PERI_SC_PROTECTION, 1) ||
        bond_parameter(GAPBOND_ERASE_AUTO, 0) ||
        GAPRole_SetParameter(GAPROLE_ADVERT_ENABLED, sizeof(advertise), &advertise) ||
        GAPRole_SetParameter(GAPROLE_ADVERT_DATA, sizeof(advertising_data), advertising_data) ||
        GAPRole_SetParameter(GAPROLE_SCAN_RSP_DATA, scan_len, scan) ||
        GGS_AddService(GATT_ALL_SERVICES) ||
        GGS_SetParameter(GGS_DEVICE_NAME_ATT, sizeof(model_name) - 1, (void *)model_name) ||
        GATTServApp_AddService(GATT_ALL_SERVICES) ||
        GATTServApp_RegisterService(attributes, sizeof(attributes) / sizeof(attributes[0]),
                                    GATT_MAX_ENCRYPT_KEY_SIZE, &callbacks) ||
        GATTServApp_RegisterService(device_info_attributes,
                                    sizeof(device_info_attributes) / sizeof(device_info_attributes[0]),
                                    GATT_MAX_ENCRYPT_KEY_SIZE, &device_info_callbacks)) return 5;

    uint8_t task = TMOS_ProcessEventRegister(discard_messages);
#if MANEKEY_CH582_FIDO_FRAGMENT_BYTES > 20
    app_task = task;
#endif
    if (task == INVALID_TASK_ID || GAPRole_PeripheralStartDevice(task, &bond_callbacks, &role_callbacks))
        return 6;
    return 0;
}

void manekey_ch582_ble_pump(void) { TMOS_SystemProcess(); }

uint8_t manekey_ch582_ble_connected(void) { return connection != INVALID_CONNHANDLE; }

uint8_t manekey_ch582_ble_pairing(uint8_t enabled)
{
    uint8_t bonded = 0;
    if (GAPBondMgr_GetParameter(GAPBOND_BOND_COUNT, &bonded) != SUCCESS) return 2;
    if (bonded != 0) enabled = 0;
    if (allow_pairing != enabled) {
        uint8_t mode = enabled ? GAPBOND_PAIRING_MODE_WAIT_FOR_REQ : GAPBOND_PAIRING_MODE_NO_PAIRING;
        if (bond_parameter(GAPBOND_PERI_PAIRING_MODE, mode) != SUCCESS) return 2;
        allow_pairing = enabled;
        advertising_data[2] = GAP_ADTYPE_FLAGS_BREDR_NOT_SUPPORTED |
                              (enabled ? GAP_ADTYPE_FLAGS_GENERAL : 0);
        if (GAPRole_SetParameter(GAPROLE_ADVERT_DATA, sizeof(advertising_data), advertising_data) != SUCCESS)
            fault = 1;
    }
    return allow_pairing;
}

uint32_t manekey_ch582_ble_session(void)
{
    return generation * 2 + ready();
}

uint8_t manekey_ch582_ble_take(uint8_t out[FRAGMENT])
{
    if (!ready() || count == 0) return 0;
#if MANEKEY_CH582_FIDO_FRAGMENT_BYTES > 20
    uint8_t len = inbox_lengths[0];
    tmos_memcpy(out, inbox_data, len);
    used -= len;
    for (unsigned i = 0; i < used; ++i) inbox_data[i] = inbox_data[i + len];
    for (unsigned i = 1; i < count; ++i) inbox_lengths[i - 1] = inbox_lengths[i];
#else
    uint8_t len = inbox[head].len;
    tmos_memcpy(out, inbox[head].bytes, len);
    head = (head + 1) % INBOX;
#endif
    --count;
    return len;
}

uint8_t manekey_ch582_ble_take_cancel(void)
{
    uint8_t cancel = cancel_pending;
    cancel_pending = 0;
    return cancel;
}

uint8_t manekey_ch582_ble_notify(const uint8_t *value, uint16_t len)
{
    if (!ready() || len > FRAGMENT) return 2;
#if MANEKEY_CH582_FIDO_FRAGMENT_BYTES > 20
    if (len > manekey_ch582_ble_fragment_limit()) return 2;
#endif
    attHandleValueNoti_t notification = { 0 };
    notification.handle = attributes[STATUS].handle;
    notification.len = len;
    notification.pValue = GATT_bm_alloc(connection, ATT_HANDLE_VALUE_NOTI, len, NULL, 0);
    if (!notification.pValue) return 0;
    tmos_memcpy(notification.pValue, value, len);
    uint8_t status = GATT_Notification(connection, &notification, FALSE);
    if (status == SUCCESS) return 1;
    GATT_bm_free((gattMsg_t *)&notification, ATT_HANDLE_VALUE_NOTI);
    return status == bleMemAllocError || status == bleNoResources || status == blePending ? 0 : 2;
}

void manekey_ch582_ble_reject(void)
{
    if (connection == INVALID_CONNHANDLE || closing) return;
    // Stop CTAP immediately, but retain the handle until the SDK reports termination.
    closing = 1;
    RESET_INBOX();
    ++generation;
    if (GAPRole_TerminateLink(connection) != SUCCESS) {
        if (linkDB_Up(connection)) fault = 1;
        else reopen_advertising();
    }
}
