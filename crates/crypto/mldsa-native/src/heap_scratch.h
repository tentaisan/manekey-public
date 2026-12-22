#include <stddef.h>

void *manekey_mldsa_scratch_alloc(size_t size);
void manekey_mldsa_scratch_free(void *pointer, size_t size);

#define MLD_CONFIG_CUSTOM_ALLOC_FREE
#define MLD_CUSTOM_ALLOC(v, T, N) T *v = (T *)manekey_mldsa_scratch_alloc(sizeof(T) * (N))
#define MLD_CUSTOM_FREE(v, T, N) manekey_mldsa_scratch_free(v, sizeof(T) * (N))
