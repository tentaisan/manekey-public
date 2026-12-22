/* SDK USB device binding. Application messages are serviced by the Rust owner. */
#include <stdbool.h>
#include <string.h>
#include "fsl_common.h"
#include "usb_device_config.h"
#include "usb.h"
#include "usb_device.h"
#include <usb_device_ch9.h>
#include "composite.h"

void USB_DeviceClockInit(void);
void USB_DeviceIsrEnable(void);
extern uint32_t manekey_usb_descriptor(uint8_t type, uint8_t index, uint16_t interface,
                                      bool high_speed, uint8_t *out, uint32_t capacity);

usb_device_composite_struct_t g_UsbDeviceComposite;
static uint8_t configuration;
static uint32_t generation = 1;
static uint32_t ccid_abort;
static bool high_speed;

enum { FIDO_OUT = 0x01, FIDO_IN = 0x81, CCID_OUT = 0x02, CCID_IN = 0x82 };
enum { IDLE, ACTIVE, READY };
enum { BAD_TRANSFER = 0xffffffffu };
typedef struct {
    uint8_t ep;
    uint8_t state;
    uint16_t length;
    uint8_t *buffer;
} pipe_t;

USB_DMA_NONINIT_DATA_ALIGN(USB_DATA_ALIGN_SIZE) static uint8_t fido_out[64];
USB_DMA_NONINIT_DATA_ALIGN(USB_DATA_ALIGN_SIZE) static uint8_t fido_in[64];
USB_DMA_NONINIT_DATA_ALIGN(USB_DATA_ALIGN_SIZE) static uint8_t ccid_out[512];
USB_DMA_NONINIT_DATA_ALIGN(USB_DATA_ALIGN_SIZE) static uint8_t ccid_in[512];
USB_DMA_NONINIT_DATA_ALIGN(USB_DATA_ALIGN_SIZE) static uint8_t control[128];
static pipe_t pipes[] = {
    {FIDO_OUT, IDLE, 0, fido_out}, {FIDO_IN, IDLE, 0, fido_in},
    {CCID_OUT, IDLE, 0, ccid_out}, {CCID_IN, IDLE, 0, ccid_in},
};

static void clear_data(uint8_t *buffer, uint32_t len)
{
    volatile uint8_t *p = buffer;
    while (len-- != 0) *p++ = 0;
}

static pipe_t *find_pipe(uint8_t address)
{
    for (unsigned i = 0; i < ARRAY_SIZE(pipes); ++i)
        if (pipes[i].ep == address) return &pipes[i];
    return NULL;
}

static uint16_t max_packet(uint8_t ep)
{
    return (ep & 0x0f) == 2 && high_speed ? 512 : 64;
}

static usb_status_t completed(usb_device_handle handle,
                              usb_device_endpoint_callback_message_struct_t *message, void *param)
{
    (void)handle;
    pipe_t *pipe = param;
    if (pipe->state != ACTIVE) return kStatus_USB_Success;
    if ((pipe->ep & 0x80) || message->length == BAD_TRANSFER ||
        message->length > max_packet(pipe->ep))
    {
        clear_data(pipe->buffer, max_packet(pipe->ep));
        pipe->state = IDLE;
    }
    else
    {
        pipe->length = (uint16_t)message->length;
        pipe->state = READY;
    }
    return kStatus_USB_Success;
}

/* Bus reset already stops endpoint DMA. SET_CONFIGURATION stops it explicitly. */
static void reset_pipes(void)
{
    configuration = 0;
    generation++;
    ccid_abort = 0;
    for (unsigned i = 0; i < ARRAY_SIZE(pipes); ++i)
    {
        pipes[i].state = IDLE;
        clear_data(pipes[i].buffer, (pipes[i].ep & 0x0f) == 2 ? 512 : 64);
    }
}

static usb_status_t device_event(usb_device_handle handle, uint32_t event, void *param)
{
    (void)param;
    if (event == kUSB_DeviceEventBusReset)
    {
        uint8_t speed = USB_SPEED_FULL;
        reset_pipes();
        USB_DeviceGetStatus(handle, kUSB_DeviceStatusSpeed, &speed);
        high_speed = speed == USB_SPEED_HIGH;
        return USB_DeviceControlPipeInit(handle);
    }
    return kStatus_USB_InvalidRequest;
}

uint32_t manekey_usb_start(void)
{
    USB_DeviceClockInit();
    if (USB_DeviceInit(CONTROLLER_ID, device_event, &g_UsbDeviceComposite.deviceHandle) !=
        kStatus_USB_Success) return 0;
    USB_DeviceIsrEnable();
    SDK_DelayAtLeastUs(5000, SDK_DEVICE_MAXIMUM_CPU_CLOCK_FREQUENCY);
    return USB_DeviceRun(g_UsbDeviceComposite.deviceHandle) == kStatus_USB_Success;
}


uint32_t manekey_usb_generation(void)
{
    uint32_t irq = DisableGlobalIRQ();
    uint32_t value = generation;
    EnableGlobalIRQ(irq);
    return value;
}

uint32_t manekey_usb_take_abort(uint32_t current)
{
    uint32_t irq = DisableGlobalIRQ();
    uint32_t result = current == generation ? ccid_abort : 0;
    ccid_abort = 0;
    EnableGlobalIRQ(irq);
    return result;
}

/* The Rust caller supplies ordinary RAM. Only SDK-owned aligned buffers face DMA. */
int32_t manekey_usb_read(uint8_t ep, uint32_t current, uint8_t *out, uint32_t capacity)
{
    int32_t result = -1;
    uint32_t irq = DisableGlobalIRQ();
    pipe_t *pipe = find_pipe(ep);
    if (configuration && current == generation && pipe && !(ep & 0x80))
    {
        if (pipe->state == READY && pipe->length <= capacity)
        {
            result = pipe->length;
            memcpy(out, pipe->buffer, pipe->length);
            clear_data(pipe->buffer, max_packet(ep));
            pipe->state = IDLE;
        }
        /* Back-pressure until the next poll. An accepted packet belongs to this generation. */
        else if (pipe->state == IDLE)
        {
            pipe->state = ACTIVE;
            if (USB_DeviceRecvRequest(g_UsbDeviceComposite.deviceHandle, ep, pipe->buffer,
                                      max_packet(ep)) != kStatus_USB_Success) pipe->state = IDLE;
        }
    }
    EnableGlobalIRQ(irq);
    return result;
}

uint32_t manekey_usb_write(uint8_t ep, uint32_t current, const uint8_t *data, uint32_t len)
{
    uint32_t result = 0;
    uint32_t irq = DisableGlobalIRQ();
    pipe_t *pipe = find_pipe(ep);
    if (configuration && current == generation && pipe && (ep & 0x80) &&
        pipe->state == IDLE && len <= max_packet(ep))
    {
        memcpy(pipe->buffer, data, len);
        pipe->state = ACTIVE;
        if (USB_DeviceSendRequest(g_UsbDeviceComposite.deviceHandle, ep, pipe->buffer, len)
            == kStatus_USB_Success) result = 1;
        else
        {
            clear_data(pipe->buffer, len);
            pipe->state = IDLE;
        }
    }
    EnableGlobalIRQ(irq);
    return result;
}

uint32_t manekey_usb_bulk_size(void)
{
    uint32_t irq = DisableGlobalIRQ();
    uint32_t size = max_packet(CCID_IN);
    EnableGlobalIRQ(irq);
    return size;
}

usb_status_t USB_DeviceSetConfigure(usb_device_handle handle, uint8_t value)
{
    if (value > 1) return kStatus_USB_InvalidRequest;
    if (configuration)
    {
        for (unsigned i = 0; i < ARRAY_SIZE(pipes); ++i)
        {
            USB_DeviceCancel(handle, pipes[i].ep);
            USB_DeviceDeinitEndpoint(handle, pipes[i].ep);
        }
    }
    reset_pipes();
    if (!value) return kStatus_USB_Success;
    unsigned i = 0;
    for (; i < ARRAY_SIZE(pipes); ++i)
    {
        pipe_t *pipe = &pipes[i];
        bool bulk = (pipe->ep & 0x0f) == 2;
        usb_device_endpoint_init_struct_t endpoint = {
            .maxPacketSize = max_packet(pipe->ep), .endpointAddress = pipe->ep,
            .transferType = bulk ? USB_ENDPOINT_BULK : USB_ENDPOINT_INTERRUPT,
            .zlt = 0U, .interval = bulk ? 0 : (high_speed ? 6 : 4)
        };
        usb_device_endpoint_callback_struct_t callback = {
            .callbackFn = completed, .callbackParam = pipe
        };
        if (USB_DeviceInitEndpoint(handle, &endpoint, &callback) != kStatus_USB_Success)
        {
            while (i != 0) USB_DeviceDeinitEndpoint(handle, pipes[--i].ep);
            return kStatus_USB_Error;
        }
    }
    configuration = value;
    return kStatus_USB_Success;
}

usb_status_t USB_DeviceGetConfigure(usb_device_handle handle, uint8_t *value)
{
    (void)handle;
    *value = configuration;
    return kStatus_USB_Success;
}

usb_status_t USB_DeviceSetInterface(usb_device_handle handle, uint8_t interface, uint8_t alternate)
{
    (void)handle;
    return configuration && interface < 2 && alternate == 0
        ? kStatus_USB_Success : kStatus_USB_InvalidRequest;
}

usb_status_t USB_DeviceGetInterface(usb_device_handle handle, uint8_t interface, uint8_t *alternate)
{
    *alternate = 0;
    return USB_DeviceSetInterface(handle, interface, 0);
}

usb_status_t USB_DeviceGetDescriptor(usb_device_handle handle,
                                    usb_setup_struct_t *setup, uint32_t *len, uint8_t **buffer)
{
    (void)handle;
    *len = manekey_usb_descriptor(setup->wValue >> 8, (uint8_t)setup->wValue,
                                  setup->wIndex, high_speed, control, sizeof(control));
    *buffer = control;
    return *len ? kStatus_USB_Success : kStatus_USB_InvalidRequest;
}

usb_status_t USB_DeviceGetSetupBuffer(usb_device_handle handle, usb_setup_struct_t **setup)
{
    (void)handle;
    static uint32_t words[2];
    *setup = (usb_setup_struct_t *)words;
    return kStatus_USB_Success;
}

usb_status_t USB_DeviceConfigureEndpointStatus(usb_device_handle handle, uint8_t ep, uint8_t stalled)
{
    if (!find_pipe(ep) && (ep & 0x7f)) return kStatus_USB_InvalidRequest;
    return stalled ? USB_DeviceStallEndpoint(handle, ep) : USB_DeviceUnstallEndpoint(handle, ep);
}

usb_status_t USB_DeviceConfigureRemoteWakeup(usb_device_handle handle, uint8_t enable)
{
    (void)handle; (void)enable;
    return kStatus_USB_InvalidRequest;
}

usb_status_t USB_DeviceGetClassReceiveBuffer(usb_device_handle handle, usb_setup_struct_t *setup,
                                            uint32_t *len, uint8_t **buffer)
{
    (void)handle; (void)setup; (void)len; (void)buffer;
    return kStatus_USB_InvalidRequest;
}

usb_status_t USB_DeviceProcessClassRequest(usb_device_handle handle, usb_setup_struct_t *setup,
                                          uint32_t *len, uint8_t **buffer)
{
    (void)handle;
    if (configuration && setup->bmRequestType == 0x21 && setup->wIndex == 1 &&
        setup->bRequest == 1 && setup->wLength == 0 && (setup->wValue & 0xff) == 0)
    {
        ccid_abort = 0x10000u | setup->wValue;
        *len = 0;
        *buffer = NULL;
        return kStatus_USB_Success;
    }
    if (configuration && setup->bmRequestType == 0x21 && setup->wIndex == 0 &&
        setup->bRequest == 0x0a && setup->wLength == 0 && (setup->wValue & 0xff) == 0)
    {
        *len = 0;
        *buffer = NULL;
        return kStatus_USB_Success;
    }
    return kStatus_USB_InvalidRequest;
}
