#ifndef MANEKEY_MG24_COMPOSITE_TZ_VENEER_H
#define MANEKEY_MG24_COMPOSITE_TZ_VENEER_H
#include <stdint.h>

typedef uint32_t (*manekey_mg24_tz_callback)(const void *, uint32_t);
typedef uint64_t (*manekey_mg24_tz_clock_callback)(const void *);
typedef uint32_t (*manekey_mg24_tz_receipt_callback)(const void *, uint32_t, uint32_t, uint32_t, uint32_t);

#ifdef MANEKEY_MG24_TZ_NS_PSKEY_CANDIDATE
/* Secure boot only. The retained owner and callback must remain valid, with
 * SDK, Flash, HSE and DMA ownership separately serialized and qualified. */
int manekey_mg24_tz_bind_pskey(const void *owner, manekey_mg24_tz_callback callback);
uint32_t manekey_mg24_tz_pskey(uint32_t descriptor);
int manekey_mg24_tz_bind_rng(const void *owner, manekey_mg24_tz_callback callback);
uint32_t manekey_mg24_tz_rng(uint32_t descriptor);
int manekey_mg24_tz_bind_completion(const void *owner, manekey_mg24_tz_callback callback);
uint32_t manekey_mg24_tz_completion(void);
#endif

/* Secure boot only; owner and callbacks must remain valid permanently. */
int manekey_mg24_tz_bind(const void *owner, manekey_mg24_tz_callback ctap,
                         manekey_mg24_tz_callback apdu, manekey_mg24_tz_callback event,
                         manekey_mg24_tz_callback pump, manekey_mg24_tz_callback notify, manekey_mg24_tz_callback uart,
                         manekey_mg24_tz_clock_callback clock, manekey_mg24_tz_receipt_callback receipt);
#ifdef MANEKEY_MG24_TZ_NS_ITS_CANDIDATE
typedef int32_t (*manekey_mg24_tz_its_callback)(const void *, uint32_t);
/* Separate entry lock is not exclusion against other gateways or DMA. */
int manekey_mg24_tz_bind_its(const void *owner, manekey_mg24_tz_its_callback callback);
int32_t manekey_mg24_tz_its(uint32_t descriptor);
#endif

#ifdef MANEKEY_MG24_TZ_NS_BOND_IMPORT_CANDIDATE
typedef int32_t (*manekey_mg24_tz_bond_import_callback)(const void *, uint32_t);
int manekey_mg24_tz_bind_bond_import(const void *owner, manekey_mg24_tz_bond_import_callback callback);
int32_t manekey_mg24_tz_bond_import(uint32_t descriptor);
int manekey_mg24_tz_bind_bond_ecb(const void *owner, manekey_mg24_tz_bond_import_callback callback);
int32_t manekey_mg24_tz_bond_ecb(uint32_t descriptor);
#endif

#ifdef MANEKEY_MG24_TZ_NS_IRK_CANDIDATE
typedef int32_t (*manekey_mg24_tz_irk_callback)(const void *, uint32_t);
int manekey_mg24_tz_bind_irk(const void *owner, manekey_mg24_tz_irk_callback callback);
int32_t manekey_mg24_tz_irk(uint32_t descriptor);
#endif

/* Never returns, including if publication or NS startup fails. */
_Noreturn void manekey_mg24_tz_publish(const void *owner, manekey_mg24_tz_callback ctap,
                                        manekey_mg24_tz_callback apdu, manekey_mg24_tz_callback event,
                                        manekey_mg24_tz_callback pump, manekey_mg24_tz_callback notify, manekey_mg24_tz_callback uart,
                                        manekey_mg24_tz_clock_callback clock, manekey_mg24_tz_receipt_callback receipt);

#endif
