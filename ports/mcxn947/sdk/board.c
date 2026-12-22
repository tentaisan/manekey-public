#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "board.h"
#include "fsl_clock.h"
#include "fsl_gpio.h"
#include "fsl_lpuart.h"
#include "fsl_port.h"
#include "mcuxClExample_ELS_Helper.h"
#include "mcuxClExample_Session_Helper.h"
#include "mcuxClEcc.h"
#include "mcuxClRandomModes.h"
#include "mcuxClRandom.h"
#include "mcuxClPkc_Types.h"
#include "fsl_debug_console.h"

void BOARD_InitHardware(void);
extern void manekey_run(void);
#ifdef MANEKEY_TASK
extern void manekey_start_tasks(void);
#endif
#ifdef MANEKEY_DUAL_CORE
extern bool manekey_start_cpu1(void);
#endif
#ifdef MANEKEY_TRUSTZONE
extern bool manekey_start_nonsecure(void);
#endif

static volatile uint64_t ticks;
static bool entropy_ready;

#ifdef MANEKEY_TASK
void vApplicationTickHook(void)
#else
void SysTick_Handler(void)
#endif
{
    ticks++;
}

uint64_t manekey_now_ms(void)
{
    uint32_t mask = DisableGlobalIRQ();
    uint64_t value = ticks;
    EnableGlobalIRQ(mask);
    return value;
}

bool manekey_sw2_pressed(void)
{
    return GPIO_PinRead(BOARD_SW2_GPIO, BOARD_SW2_GPIO_PIN) == 0;
}

void manekey_up_led(bool waiting)
{
    if (waiting) LED_RED_ON();
    else LED_RED_OFF();
}

int32_t manekey_uart_read(void)
{
    uint32_t status = LPUART_GetStatusFlags(LPUART4);
    uint32_t errors = status & (kLPUART_RxOverrunFlag | kLPUART_NoiseErrorFlag |
                               kLPUART_FramingErrorFlag | kLPUART_ParityErrorFlag);
    if (errors) {
        LPUART_ClearStatusFlags(LPUART4, errors);
        LPUART_EnableRx(LPUART4, false);
        LPUART_EnableRx(LPUART4, true);
        return -2;
    }
    return status & kLPUART_RxDataRegFullFlag ? LPUART_ReadByte(LPUART4) : -1;
}

void manekey_uart_write(const uint8_t *bytes, uint32_t len)
{
    LPUART_WriteBlocking(LPUART4, bytes, len);
}

/* Only this thread owns ELS. Its DMA buffer stays allocated if completion
 * becomes uncertain and no further ELS commands are submitted. */
static _Alignas(16) uint8_t random_block[64];

static bool wait_for_els(void)
{
    MCUX_CSSL_FP_FUNCTION_CALL_BEGIN(result, token,
        mcuxClEls_LimitedWaitForOperation(8000000, MCUXCLELS_ERROR_FLAGS_CLEAR));
    if (result != MCUXCLELS_STATUS_OK ||
        token != MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClEls_LimitedWaitForOperation)) return false;
    MCUX_CSSL_FP_FUNCTION_CALL_END();
    return true;
}

static bool read_random(void)
{
    MCUX_CSSL_FP_FUNCTION_CALL_BEGIN(result, token,
        mcuxClEls_Rng_DrbgRequest_Async(random_block, sizeof(random_block)));
    if (result != MCUXCLELS_STATUS_OK_WAIT ||
        token != MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClEls_Rng_DrbgRequest_Async)) return false;
    MCUX_CSSL_FP_FUNCTION_CALL_END();
    return wait_for_els();
}

bool manekey_entropy(uint8_t *output, uint32_t length)
{
    if (!entropy_ready) return false;
    for (uint32_t i = 0; i < length;) {
        if (!read_random()) {
            entropy_ready = false;
            return false;
        }
        volatile uint8_t *source = random_block;
        for (uint32_t j = 0; j < sizeof(random_block); ++j) {
            if (i < length) output[i++] = source[j];
            source[j] = 0;
        }
    }
    return true;
}

static bool init_entropy(void)
{
    return mcuxClExample_Els_Init(MCUXCLELS_RESET_DO_NOT_CANCEL);
}

int main(void)
{
    BOARD_InitHardware();
    CLOCK_EnableClock(kCLOCK_Port0);
    CLOCK_EnableClock(kCLOCK_Gpio0);
    const port_pin_config_t button = {
        .pullSelect = kPORT_PullUp, .mux = kPORT_MuxAsGpio, .inputBuffer = kPORT_InputBufferEnable,
    };
    const gpio_pin_config_t input = {kGPIO_DigitalInput, 0};
    const gpio_pin_config_t output = {kGPIO_DigitalOutput, 1};
    PORT_SetPinConfig(PORT0, BOARD_SW2_GPIO_PIN, &button);
    PORT_SetPinMux(PORT0, BOARD_LED_RED_GPIO_PIN, kPORT_MuxAsGpio);
    GPIO_PinInit(BOARD_SW2_GPIO, BOARD_SW2_GPIO_PIN, &input);
    GPIO_PinInit(BOARD_LED_RED_GPIO, BOARD_LED_RED_GPIO_PIN, &output);
    SystemCoreClockUpdate();
#ifndef MANEKEY_TASK
    if (SysTick_Config(SystemCoreClock / 1000U) != 0) {
        PRINTF("ManeKey clock unavailable\r\n");
        for (;;) __WFI();
    }
#endif
    entropy_ready = init_entropy();
#ifdef MANEKEY_DUAL_CORE
    if (!manekey_start_cpu1()) {
        PRINTF("ManeKey CPU1 initialization failed\r\n");
        for (;;) __WFI();
    }
#endif
#ifdef MANEKEY_TRUSTZONE
    if (!manekey_start_nonsecure()) {
        PRINTF("ManeKey Non-secure initialization failed\r\n");
        for (;;) __WFI();
    }
#endif
#if defined(MANEKEY_TASK)
    manekey_start_tasks();
#else
    manekey_run();
#endif
    for (;;) __WFI();
}

/* Submitted buffers stay allocated even if ELS completion becomes uncertain. */
static _Alignas(16) uint8_t hash_input[64];
static _Alignas(16) uint8_t hash_state[32];

static bool start_hash(bool first)
{
    mcuxClEls_HashOption_t options = {0};
    options.bits.hashmd = MCUXCLELS_HASH_MODE_SHA_256;
    options.bits.hashini = first ? MCUXCLELS_HASH_INIT_ENABLE : MCUXCLELS_HASH_INIT_DISABLE;
    options.bits.hashld = first ? MCUXCLELS_HASH_LOAD_DISABLE : MCUXCLELS_HASH_LOAD_ENABLE;
    options.bits.hashoe = MCUXCLELS_HASH_OUTPUT_ENABLE;
    MCUX_CSSL_FP_FUNCTION_CALL_BEGIN(result, token,
        mcuxClEls_Hash_Async(options, hash_input, sizeof(hash_input), hash_state));
    if (result != MCUXCLELS_STATUS_OK_WAIT ||
        token != MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClEls_Hash_Async)) return false;
    MCUX_CSSL_FP_FUNCTION_CALL_END();
    return wait_for_els();
}

bool manekey_sha256_block(const uint8_t block[64], uint8_t digest[32], bool first)
{
    if (!entropy_ready) return false;
    for (unsigned i = 0; i < sizeof(hash_input); ++i) hash_input[i] = block[i];
    for (unsigned i = 0; i < sizeof(hash_state); ++i) hash_state[i] = digest[i];
    if (!start_hash(first)) {
        entropy_ready = false;
        return false;
    }
    volatile uint8_t *input = hash_input;
    volatile uint8_t *state = hash_state;
    for (unsigned i = 0; i < sizeof(hash_input); ++i) input[i] = 0;
    for (unsigned i = 0; i < sizeof(hash_state); ++i) {
        digest[i] = state[i];
        state[i] = 0;
    }
    return true;
}

static _Alignas(16) uint8_t aes_key[32];
static _Alignas(16) uint8_t aes_in[16];
static _Alignas(16) uint8_t aes_out[16];

static void erase_bytes(void *memory, size_t length)
{
    volatile uint8_t *bytes = memory;
    while (length-- != 0) *bytes++ = 0;
}


static bool start_aes(bool decrypt)
{
    mcuxClEls_CipherOption_t options = {0};
    options.bits.cphmde = MCUXCLELS_CIPHERPARAM_ALGORITHM_AES_ECB;
    options.bits.dcrpt = decrypt ? MCUXCLELS_CIPHER_DECRYPT : MCUXCLELS_CIPHER_ENCRYPT;
    options.bits.extkey = MCUXCLELS_CIPHER_EXTERNAL_KEY;
    MCUX_CSSL_FP_FUNCTION_CALL_BEGIN(result, token,
        mcuxClEls_Cipher_Async(options, 0, aes_key, sizeof(aes_key),
                              aes_in, sizeof(aes_in), NULL, aes_out));
    if (result != MCUXCLELS_STATUS_OK_WAIT ||
        token != MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClEls_Cipher_Async)) return false;
    MCUX_CSSL_FP_FUNCTION_CALL_END();
    return wait_for_els();
}

bool manekey_aes_block(const uint8_t key[32], uint8_t block[16], bool decrypt)
{
    if (!entropy_ready) return false;
    memcpy(aes_key, key, sizeof(aes_key));
    memcpy(aes_in, block, sizeof(aes_in));
    if (!start_aes(decrypt)) {
        entropy_ready = false;
        return false;
    }
    memcpy(block, aes_out, sizeof(aes_out));
    erase_bytes(aes_key, sizeof(aes_key));
    erase_bytes(aes_in, sizeof(aes_in));
    erase_bytes(aes_out, sizeof(aes_out));
    return true;
}

/* SEC1 secp256r1 domain parameters, used by SDK PointMult. */
static const uint8_t point_a[32] = {
    0xff,0xff,0xff,0xff,0,0,0,1, 0,0,0,0,0,0,0,0,
    0,0,0,0,0xff,0xff,0xff,0xff, 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfc
};
static const uint8_t point_b[32] = {
    0x5a,0xc6,0x35,0xd8,0xaa,0x3a,0x93,0xe7, 0xb3,0xeb,0xbd,0x55,0x76,0x98,0x86,0xbc,
    0x65,0x1d,0x06,0xb0,0xcc,0x53,0xb0,0xf6, 0x3b,0xce,0x3c,0x3e,0x27,0xd2,0x60,0x4b
};
static const uint8_t point_p[32] = {
    0xff,0xff,0xff,0xff,0,0,0,1, 0,0,0,0,0,0,0,0,
    0,0,0,0,0xff,0xff,0xff,0xff, 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff
};
static const uint8_t point_n[32] = {
    0xff,0xff,0xff,0xff,0,0,0,0, 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xbc,0xe6,0xfa,0xad,0xa7,0x17,0x9e,0x84, 0xf3,0xb9,0xca,0xc2,0xfc,0x63,0x25,0x51
};

static bool run_point(mcuxClSession_Handle_t session, const mcuxClEcc_PointMult_Param_t *args)
{
    MCUX_CSSL_FP_FUNCTION_CALL_BEGIN(result, token, mcuxClRandom_ncInit(session));
    if (result != MCUXCLRANDOM_STATUS_OK ||
        token != MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClRandom_ncInit)) return false;
    MCUX_CSSL_FP_FUNCTION_CALL_END();
    MCUX_CSSL_FP_FUNCTION_CALL_BEGIN(result, token, mcuxClEcc_PointMult(session, args));
    if (result != MCUXCLECC_STATUS_OK ||
        token != MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClEcc_PointMult)) return false;
    MCUX_CSSL_FP_FUNCTION_CALL_END();
    return true;
}

bool manekey_p256_point(const uint8_t scalar[32], const uint8_t peer[64], uint8_t output[64])
{
    if (!entropy_ready) return false;
    mcuxClSession_Descriptor_t descriptor;
    mcuxClSession_Handle_t session = &descriptor;
    MCUXCLEXAMPLE_ALLOCATE_AND_INITIALIZE_SESSION(session,
        MCUXCLCORE_MAX(MCUXCLECC_POINTMULT_WACPU_SIZE, MCUXCLRANDOMMODES_NCINIT_WACPU_SIZE),
        MCUXCLECC_POINTMULT_WAPKC_SIZE(32, 32));

    MCUXCLBUFFER_INIT_RO(a, NULL, point_a, 32);
    MCUXCLBUFFER_INIT_RO(b, NULL, point_b, 32);
    MCUXCLBUFFER_INIT_RO(p, NULL, point_p, 32);
    MCUXCLBUFFER_INIT_RO(n, NULL, point_n, 32);
    MCUXCLBUFFER_INIT_RO(d, NULL, scalar, 32);
    MCUXCLBUFFER_INIT_RO(q, NULL, peer, 64);
    MCUXCLBUFFER_INIT(r, NULL, output, 64);
    const mcuxClEcc_PointMult_Param_t args = {
        .curveParam = {
            .pA = a, .pB = b, .pP = p, .pN = n, .misc = mcuxClEcc_DomainParam_misc_Pack(32, 32),
        },
        .pScalar = d, .pPoint = q, .pResult = r, .optLen = 0,
    };
    const bool ok = run_point(session, &args);
    const bool clean = mcuxClExample_Session_Clean(session);
    erase_bytes(cpuWaBuffer, sizeof(cpuWaBuffer));
    if (!ok || !clean) entropy_ready = false;
    return ok && clean;
}

static bool sign_rng_init(mcuxClSession_Handle_t session, mcuxClRandom_Context_t context)
{
    MCUX_CSSL_FP_FUNCTION_CALL_BEGIN(result, token,
        mcuxClRandom_init(session, context, mcuxClRandomModes_Mode_ELS_Drbg));
    if (result != MCUXCLRANDOM_STATUS_OK ||
        token != MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClRandom_init)) return false;
    MCUX_CSSL_FP_FUNCTION_CALL_END();
    MCUX_CSSL_FP_FUNCTION_CALL_BEGIN(result, token, mcuxClRandom_ncInit(session));
    if (result != MCUXCLRANDOM_STATUS_OK ||
        token != MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClRandom_ncInit)) return false;
    MCUX_CSSL_FP_FUNCTION_CALL_END();
    return true;
}

static bool sign_p256(mcuxClSession_Handle_t session, const mcuxClEcc_Sign_Param_t *args)
{
    MCUX_CSSL_FP_FUNCTION_CALL_BEGIN(result, token, mcuxClEcc_Sign(session, args));
    if (result != MCUXCLECC_STATUS_OK ||
        token != MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClEcc_Sign)) return false;
    MCUX_CSSL_FP_FUNCTION_CALL_END();
    return true;
}

bool manekey_p256_sign(const uint8_t scalar[32], const uint8_t generator[64],
                       const uint8_t digest[32], uint8_t output[64])
{
    if (!entropy_ready) return false;
    mcuxClSession_Descriptor_t descriptor;
    mcuxClSession_Handle_t session = &descriptor;
    MCUXCLEXAMPLE_ALLOCATE_AND_INITIALIZE_SESSION(session,
        MCUXCLCORE_MAX(MCUXCLECC_SIGN_WACPU_SIZE,
            MCUXCLCORE_MAX(MCUXCLRANDOMMODES_INIT_WACPU_SIZE, MCUXCLRANDOMMODES_NCINIT_WACPU_SIZE)),
        MCUXCLECC_SIGN_WAPKC_SIZE_256);
    uint32_t rng_context = 0;
    _Alignas(4) uint8_t private_key[32];
    memcpy(private_key, scalar, sizeof(private_key));
    MCUXCLBUFFER_INIT_RO(a, NULL, point_a, 32);
    MCUXCLBUFFER_INIT_RO(b, NULL, point_b, 32);
    MCUXCLBUFFER_INIT_RO(p, NULL, point_p, 32);
    MCUXCLBUFFER_INIT_RO(n, NULL, point_n, 32);
    MCUXCLBUFFER_INIT_RO(g, NULL, generator, 64);
    MCUXCLBUFFER_INIT_RO(h, NULL, digest, 32);
    MCUXCLBUFFER_INIT(s, NULL, output, 64);
    const mcuxClEcc_Sign_Param_t args = {
        .curveParam = {
            .pA = a, .pB = b, .pP = p, .pN = n, .pG = g,
            .misc = mcuxClEcc_DomainParam_misc_Pack(32, 32),
        },
        .pHash = h, .pPrivateKey = private_key, .pSignature = s,
        .optLen = mcuxClEcc_Sign_Param_optLen_Pack(32),
        .pMode = &mcuxClEcc_ECDSA_ProtocolDescriptor,
    };
    const bool signed_ok = sign_rng_init(session, (mcuxClRandom_Context_t)&rng_context)
                           && sign_p256(session, &args);
    const bool clean = mcuxClExample_Session_Clean(session);
    erase_bytes(private_key, sizeof(private_key));
    erase_bytes(&rng_context, sizeof(rng_context));
    erase_bytes(cpuWaBuffer, sizeof(cpuWaBuffer));
    if (!signed_ok || !clean) {
        entropy_ready = false;
        erase_bytes(output, 64);
        return false;
    }
    return true;
}
