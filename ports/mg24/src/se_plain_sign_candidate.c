/* Candidate SDK bridge. Not qualified for device DMA or product linking. */
#if defined(__arm__) || defined(__thumb__)
#if !defined(MANEKEY_MG24_PLAIN_SIGN_BRIDGE_ARM_OFFLINE)
#error "MG24 plaintext signing bridge requires offline-only Arm build"
#endif
#if defined(MANEKEY_MG24_HSE_LIMITED_CANDIDATE)
__asm__(".global __ManeKeyHseSignLimitedCandidate\n.equ __ManeKeyHseSignLimitedCandidate, 1");
#else
__asm__(".global __ManeKeyHseSignUnqualified\n.equ __ManeKeyHseSignUnqualified, 1");
#endif
#else
#error "MG24 plaintext signing bridge requires host audit"
#endif
#include "sl_se_manager_signature.h"
#include <stdint.h>
#include <string.h>

static void wipe(void *p, size_t n) {
  volatile uint8_t *b = p;
  while (n--) *b++ = 0;
}

/* The caller retains ownership until return. A real executor must never return
 * while completion is uncertain; this function cannot establish DMA safety. */
int manekey_mg24_plain_sign_candidate(const uint8_t private_key[32],
                                      const uint8_t digest[32], uint8_t out[64]) {
  if (!private_key || !digest || !out) return 0;
  _Alignas(4) uint8_t key_copy[32], digest_copy[32], signature[64] = {0};
  sl_se_command_context_t ctx = SL_SE_COMMAND_CONTEXT_INIT;
  sl_se_key_descriptor_t key = {0};
  memcpy(key_copy, private_key, sizeof(key_copy));
  memcpy(digest_copy, digest, sizeof(digest_copy));
  memset(out, 0, 64);
  key.type = SL_SE_KEY_TYPE_ECC_P256;
  key.flags = SL_SE_KEY_FLAG_ASYMMETRIC_BUFFER_HAS_PRIVATE_KEY
              | SL_SE_KEY_FLAG_ASYMMETRIC_SIGNING_ONLY;
  key.storage.method = SL_SE_KEY_STORAGE_EXTERNAL_PLAINTEXT;
  key.storage.location.buffer.pointer = key_copy;
  key.storage.location.buffer.size = sizeof(key_copy);
  sl_status_t status = sl_se_ecc_sign(&ctx, &key, SL_SE_HASH_SHA256, true,
                                      digest_copy, sizeof(digest_copy),
                                      signature, sizeof(signature));
  if (status == SL_STATUS_OK) memcpy(out, signature, sizeof(signature));
  wipe(signature, sizeof(signature));
  wipe(digest_copy, sizeof(digest_copy));
  wipe(key_copy, sizeof(key_copy));
  wipe(&key, sizeof(key));
  wipe(&ctx, sizeof(ctx));
  return status == SL_STATUS_OK;
}
