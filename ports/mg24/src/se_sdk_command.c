/* Trusted SDK boundary. Never pass through configuration/OTP/debug commands. */
#include "sl_se_manager_config.h"
#include "sl_se_manager.h"
#include "sli_se_manager_internal.h"
#include <stddef.h>
#include <stdint.h>
#if defined(MANEKEY_MG24_HSE_PLAIN_SIGN_ARM_OFFLINE)
#if !defined(__arm__)
#error "offline Arm sign policy is exclusive and Arm-only"
#endif
#if defined(MANEKEY_MG24_HSE_LIMITED_CANDIDATE)
__asm__(".global __ManeKeyHseSignPolicyLimitedCandidate\n.equ __ManeKeyHseSignPolicyLimitedCandidate, 1");
#else
__asm__(".global __ManeKeyHseSignPolicyUnqualified\n.equ __ManeKeyHseSignPolicyUnqualified, 1");
#endif
#endif
extern uint32_t manekey_mg24_se_execute(const uint32_t *, size_t, uint32_t *);
_Static_assert(SE_MAX_PARAMETERS == 4, "Pinned command parameter ABI");
#if defined(__arm__)
_Static_assert(sizeof(void *) == 4 && sizeof(SE_Command_t) == 32, "Pinned M33 command ABI");
_Static_assert(sizeof(SE_DataTransfer_t) == 12 && offsetof(SE_DataTransfer_t, data) == 0
               && offsetof(SE_DataTransfer_t, next) == 4 && offsetof(SE_DataTransfer_t, length) == 8,
               "Pinned M33 transfer descriptor ABI");
#endif

static int external_key(uint32_t spec) {
  uint32_t mode = spec & 0x0c000000u;
  return (mode == 0 || mode == 0x08000000u) && (spec & 0x00ff0000u) == 0;
}
#if defined(MANEKEY_MG24_HSE_PLAIN_SIGN_ARM_OFFLINE)
/* Host-only format audit. Descriptor address/alias/lifetime checks are a
 * separate gate; following untrusted pointers here is not safe. */
static int disjoint(const volatile void *a, size_t a_len, const volatile void *b, size_t b_len) {
  if (a_len == 0 || b_len == 0) return 1;
  uintptr_t a_start = (uintptr_t)a, b_start = (uintptr_t)b;
  if (a_start > UINTPTR_MAX - a_len || b_start > UINTPTR_MAX - b_len) return 0;
  return a_start + a_len <= b_start || b_start + b_len <= a_start;
}
static int candidate_span(const volatile void *p, size_t n) {
#if defined(MANEKEY_MG24_HSE_PLAIN_SIGN_ARM_OFFLINE)
  uintptr_t start = (uintptr_t)p;
#ifdef MANEKEY_MG24_TZ_LAYOUT_CANDIDATE
  const uintptr_t end = 0x20014000u;
#else
  const uintptr_t end = 0x2001f000u;
#endif
  return !(start & 3u) && start >= 0x20002000u && start < end
    && n <= end - start;
#else
  (void)n;
  return p != NULL;
#endif
}
static int sign_input(const SE_DataTransfer_t *auth, size_t key_size) {
  /* SDK plaintext metadata has length zero and leaves data uninitialized. */
  size_t auth_size = key_size == 32u ? 0u : 8u;
  if (!candidate_span(auth, sizeof(*auth)) || (auth_size != 0 && auth->data == NULL)
      || auth->length != (auth_size | SE_DATATRANSFER_REALIGN)
      || auth->next == NULL || auth->next == (void *)SE_DATATRANSFER_STOP) return 0;
  const SE_DataTransfer_t *key = auth->next;
  if (!candidate_span(key, sizeof(*key)) || !candidate_span(key->data, key_size)
      || key->length != (key_size | SE_DATATRANSFER_REALIGN)
      || key->next == NULL || key->next == (void *)SE_DATATRANSFER_STOP) return 0;
  const SE_DataTransfer_t *digest = key->next;
  return candidate_span(digest, sizeof(*digest)) && candidate_span(digest->data, 32u)
    && digest->length == (32u | SE_DATATRANSFER_REALIGN)
    && digest->next == (void *)SE_DATATRANSFER_STOP;
}
static int sign_disjoint(const SE_DataTransfer_t *auth, const SE_DataTransfer_t *output, size_t key_size) {
  const SE_DataTransfer_t *key = auth->next, *digest = key->next;
  const volatile void *data[] = {key_size == 32u ? NULL : auth->data, key->data, digest->data, output->data};
  const size_t size[] = {key_size == 32u ? 0u : 8u, key_size, 32u, 64u};
  const void *nodes[] = {auth, key, digest, output};
  for (size_t i = 0; i < 4; ++i) {
    for (size_t j = i + 1; j < 4; ++j) {
      if (!disjoint(data[i], size[i], data[j], size[j])
          || !disjoint(nodes[i], sizeof(*auth), nodes[j], sizeof(*auth))) return 0;
    }
    for (size_t j = 0; j < 4; ++j) {
      if (!disjoint(nodes[i], sizeof(*auth), data[j], size[j])) return 0;
    }
  }
  return 1;
}
#endif
static int allowed(const SE_Command_t *cmd) {
  uint32_t base = cmd->command & 0xffff0000u;
  uint32_t options = cmd->command & 0xffffu;
  if (cmd->num_parameters == 0 || cmd->num_parameters > SE_MAX_PARAMETERS || !external_key(cmd->parameters[0])) return 0;
  switch (base) {
#if defined(MANEKEY_MG24_HSE_PLAIN_SIGN_ARM_OFFLINE)
    case SLI_SE_COMMAND_SIGNATURE_SIGN:
      /* Pinned SDK, separate host-only policy for each key representation. */
#define AUDIT_KEYSPEC 0x8000441fu
#define AUDIT_KEY_SIZE 32u
      return options == 0 && cmd->num_parameters == 2
        && cmd->parameters[0] == AUDIT_KEYSPEC && cmd->parameters[1] == 32u
        && sign_input(cmd->data_in, AUDIT_KEY_SIZE)
        && candidate_span(cmd->data_out, sizeof(*cmd->data_out))
        && candidate_span(cmd->data_out->data, 64u)
        && cmd->data_out->next == (void *)SE_DATATRANSFER_STOP
        && cmd->data_out->length == (64u | SE_DATATRANSFER_REALIGN)
        && sign_disjoint(cmd->data_in, cmd->data_out, AUDIT_KEY_SIZE);
#undef AUDIT_KEYSPEC
#undef AUDIT_KEY_SIZE
#endif
    case SLI_SE_COMMAND_WRAP_KEY:
    case SLI_SE_COMMAND_UNWRAP_KEY:
    case SLI_SE_COMMAND_CREATE_KEY:
    case SLI_SE_COMMAND_READPUB_KEY:
    case SLI_SE_COMMAND_AES_CCM_ENCRYPT:
    case SLI_SE_COMMAND_AES_CCM_DECRYPT:
      return options == 0;
    case SLI_SE_COMMAND_AES_CMAC:
      return (options & ~3u) == 0;
    case SLI_SE_COMMAND_DH:
      return options == 0 && cmd->num_parameters >= 2 && external_key(cmd->parameters[1]);
    case SLI_SE_COMMAND_AES_ENCRYPT:
    case SLI_SE_COMMAND_AES_DECRYPT:
      /* SDK streaming CMAC uses CBC ADD encryption for whole input blocks. */
      if (base == SLI_SE_COMMAND_AES_ENCRYPT
          && options == (SLI_SE_COMMAND_OPTION_MODE_CBC | SLI_SE_COMMAND_OPTION_CONTEXT_ADD)) {
        return cmd->num_parameters == 2 && cmd->parameters[1] != 0
          && (cmd->parameters[1] & 15u) == 0;
      }
      return (options & ~0x303u) == 0 && ((options & 0x300u) == 0x100u || (options & 0x300u) == 0x300u);
    default: return 0;
  }
}
/* Link with --wrap=sli_se_execute_and_wait only after the full path is audited.
 * SDK-created context, descriptor chains and all DMA data must be valid and
 * exclusive through return. This is NOT an untrusted raw-command interface.
 * The Rust executor never returns after an uncertain submitted transaction. */
sl_status_t __wrap_sli_se_execute_and_wait(sl_se_command_context_t *ctx) {
  if (ctx == NULL || !allowed(&ctx->command)) return SL_STATUS_INVALID_PARAMETER;
  const SE_Command_t *cmd = &ctx->command;
  uint32_t words[7] = {cmd->command, (uint32_t)(uintptr_t)cmd->data_in, (uint32_t)(uintptr_t)cmd->data_out};
  for (size_t i = 0; i < cmd->num_parameters; ++i) words[3+i] = cmd->parameters[i];
  uint32_t response = 0;
  if (manekey_mg24_se_execute(words, 3+cmd->num_parameters, &response) != 1) return SL_STATUS_BUSY;
  return sli_se_to_sl_status((SE_Response_t)(response & SE_RESPONSE_MASK));
}
